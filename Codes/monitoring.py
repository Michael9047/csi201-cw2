#!/usr/bin/env python3
"""Task 3: one correlated flow/port poller and per-interval monitoring graphs."""
import csv
from datetime import datetime
import sys
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub

from sdn_events import EventStatsSample
from common import ensure_csv
from config import MONITOR_INTERVAL, STATS_TIMEOUT, P_TABLE_MISS, MONITORING_CSV, PORT_MONITORING_CSV

CSV_HEADER = ['timestamp','dpid','active_flows','flow_packets','flow_bytes',
              'avg_flow_duration_s','port_rx_pkts','port_tx_pkts',
              'port_rx_bytes','port_tx_bytes','interval_rx_bytes','interval_tx_bytes',
              'interval_rx_pkts','sample_id','session_id','interval_s']

PORT_HEADER = ['time_s','dpid','port','rx_packets','tx_packets','rx_bytes',
               'tx_bytes','packet_rate','throughput_bps','active_flows',
               'timestamp','sample_id','session_id']


class Monitoring(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _EVENTS = [EventStatsSample]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapaths = {}
        self.pending = {}
        self.cycle = None
        self.previous = {}
        self.previous_port_stats = {}
        self.start_time = time.monotonic()
        self.sample_id = self.session_id = 0
        self.last_poll = time.monotonic()
        ensure_csv(MONITORING_CSV, CSV_HEADER)
        ensure_csv(PORT_MONITORING_CSV, PORT_HEADER)
        self.threads.append(hub.spawn(self._loop))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features_handler(self, ev):
        dp = ev.msg.datapath
        if not self.datapaths:
            self.session_id += 1
            self.last_poll = time.monotonic()
            self.start_time = self.last_poll
        self.datapaths[dp.id] = dp

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def _disconnected(self, ev):
        dp = ev.datapath
        if self.datapaths.get(dp.id) is dp:
            self.datapaths.pop(dp.id, None)
            self.clear_switch_state(dp.id)
            self.pending.clear()
            self.cycle = None

    def clear_switch_state(self, dpid):
        self.previous.pop(dpid, None)
        for key in list(self.previous_port_stats):
            if key[0] == dpid:
                del self.previous_port_stats[key]

    def _loop(self):
        while True:
            hub.sleep(MONITOR_INTERVAL)
            self._poll()

    def _poll(self):
        now = time.monotonic()
        if self.cycle is not None:
            self.logger.error('Incomplete statistics sample %s discarded', self.sample_id)
            self.cycle = None
            self.pending.clear()
        start, self.last_poll = self.last_poll, now
        if not self.datapaths:
            return
        self.sample_id += 1
        self.cycle = {'sample_id':self.sample_id, 'session_id':self.session_id,
                      'window_start':start, 'cutoff':now, 'epoch':time.time(),
                      'interval_s':now-start, 'switches':{
                          dpid:{'flow_stats':[], 'port_stats':[], 'flow_received':False, 'port_received':False}
                          for dpid in self.datapaths}}
        for datapath in list(self.datapaths.values()):
            self._request_stats(datapath)
        hub.spawn_after(STATS_TIMEOUT, self._expire, self.sample_id)

    def _request_stats(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        port_req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        flow_req = parser.OFPFlowStatsRequest(datapath)
        datapath.set_xid(port_req)
        datapath.set_xid(flow_req)
        pending = self.cycle['switches'][datapath.id]
        pending['port_xid'] = port_req.xid
        pending['flow_xid'] = flow_req.xid
        self.pending[(datapath.id, port_req.xid)] = 'ports'
        self.pending[(datapath.id, flow_req.xid)] = 'flows'
        datapath.send_msg(port_req)
        datapath.send_msg(flow_req)

    def _expire(self, sample_id):
        if self.cycle is not None and self.cycle['sample_id'] == sample_id:
            self.logger.error('Statistics timeout for sample %s', sample_id)
            self.cycle = None
            self.pending.clear()

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        ofproto = datapath.ofproto
        if self.cycle is None:
            return
        pending = self.cycle['switches'].get(dpid)
        if pending is None or pending['flow_received']:
            return
        if msg.xid != pending['flow_xid']:
            return
        pending['flow_stats'].extend(msg.body)
        if msg.flags & ofproto.OFPMPF_REPLY_MORE:
            return
        pending['flow_received'] = True
        self.pending.pop((dpid, msg.xid), None)
        self._process_stats(datapath)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        ofproto = datapath.ofproto
        if self.cycle is None:
            return
        pending = self.cycle['switches'].get(dpid)
        if pending is None or pending['port_received']:
            return
        if msg.xid != pending['port_xid']:
            return
        pending['port_stats'].extend(msg.body)
        if msg.flags & ofproto.OFPMPF_REPLY_MORE:
            return
        pending['port_received'] = True
        self.pending.pop((dpid, msg.xid), None)
        self._process_stats(datapath)

    def _process_stats(self, datapath):
        pending = self.cycle['switches'].get(datapath.id)
        if pending is None:
            return
        if not (pending['port_received'] and pending['flow_received']):
            return
        if all(row['port_received'] and row['flow_received']
               for row in self.cycle['switches'].values()):
            self._complete()

    def _port_rows(self, dpid, ports, active_count, cycle):
        elapsed = cycle['cutoff']-self.start_time
        rows = []
        for stat in ports:
            port_no = stat.port_no
            total_packets = stat.rx_packets + stat.tx_packets
            total_bytes = stat.rx_bytes + stat.tx_bytes
            key = (dpid, port_no)
            packet_rate = 0.0
            throughput_bps = 0.0
            if key in self.previous_port_stats:
                prev_packets, prev_bytes, prev_time = self.previous_port_stats[key]
                delta_t = elapsed-prev_time
                if delta_t > 0 and total_packets >= prev_packets and total_bytes >= prev_bytes:
                    packet_rate = (total_packets-prev_packets)/delta_t
                    throughput_bps = 8*(total_bytes-prev_bytes)/delta_t
                else:
                    self.logger.warning('Counter reset or invalid sample on switch %s port %s', dpid, port_no)
            self.previous_port_stats[key] = (total_packets, total_bytes, elapsed)
            rows.append([elapsed, dpid, port_no, stat.rx_packets, stat.tx_packets,
                stat.rx_bytes, stat.tx_bytes, packet_rate, throughput_bps, active_count,
                datetime.fromtimestamp(cycle['epoch']).isoformat(timespec='milliseconds'),
                cycle['sample_id'], cycle['session_id']])
        return rows

    def _complete(self):
        cycle, self.cycle = self.cycle, None
        sample = {key:value for key,value in cycle.items() if key != 'switches'}
        sample['switches'] = {}
        rows = []
        port_rows = []
        for dpid, raw in cycle['switches'].items():
            flows = [flow for flow in raw['flow_stats'] if flow.priority != P_TABLE_MISS]
            ports = [port for port in raw['port_stats'] if port.port_no < ofproto_v1_3.OFPP_MAX]
            active_count = 0
            for stat in raw['flow_stats']:
                if stat.priority > 0:
                    active_count += 1
            port_rows.extend(self._port_rows(dpid, ports, active_count, cycle))
            current = {key:sum(getattr(port, key) for port in ports)
                       for key in ['rx_packets','tx_packets','rx_bytes','tx_bytes']}
            previous = self.previous.get(dpid, dict.fromkeys(current, 0))
            delta = {key:max(0, value-previous[key]) for key,value in current.items()}
            self.previous[dpid] = current
            forward_fives = set()
            for flow in flows:
                match = dict(flow.match.items())
                fields = ['ipv4_src','ipv4_dst','tcp_src','tcp_dst','ip_proto']
                if match.get('ip_proto') == 6 and all(key in match for key in fields):
                    forward_fives.add(tuple(match[key] for key in fields))
            sample['switches'][dpid] = {'active_flows':active_count,
                'forward_fives':forward_fives, 'rx_packets_delta':delta['rx_packets'],
                'flow_packets':sum(flow.packet_count for flow in flows)}
            duration = sum(flow.duration_sec+flow.duration_nsec/1e9 for flow in flows)
            rows.append([datetime.fromtimestamp(cycle['epoch']).isoformat(timespec='milliseconds'),
                dpid, active_count, sum(flow.packet_count for flow in flows),
                sum(flow.byte_count for flow in flows), duration/len(flows) if flows else 0,
                current['rx_packets'],current['tx_packets'],current['rx_bytes'],current['tx_bytes'],
                delta['rx_bytes'],delta['tx_bytes'],delta['rx_packets'],cycle['sample_id'],
                cycle['session_id'],cycle['interval_s']])
        with open(PORT_MONITORING_CSV, 'a', newline='') as stream:
            csv.writer(stream).writerows(port_rows)
        with open(MONITORING_CSV, 'a', newline='') as stream:
            csv.writer(stream).writerows(rows)
        self.pending.clear()
        self.send_event_to_observers(EventStatsSample(sample))


from plotting import _group_by_timestamp, plot_monitoring


if __name__ == '__main__':
    try:
        if len(sys.argv) != 3 or sys.argv[1] != '--plot':
            raise ValueError('usage: python3 monitoring.py --plot monitoring.csv')
        plot_monitoring(sys.argv[2])
    except (ValueError,OSError,ImportError) as error:
        print('ERROR: '+str(error),file=sys.stderr)
        sys.exit(1)
