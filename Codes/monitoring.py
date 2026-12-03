#!/usr/bin/env python3
"""Task 3: one correlated flow/port poller and per-interval monitoring graphs."""
import csv
from datetime import datetime
import os
import sys
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub

from sdn_events import EventStatsSample
from common import ensure_csv
from config import MONITOR_INTERVAL, STATS_TIMEOUT, P_TABLE_MISS, MONITORING_CSV

CSV_HEADER = ['timestamp','dpid','active_flows','flow_packets','flow_bytes',
              'avg_flow_duration_s','port_rx_pkts','port_tx_pkts',
              'port_rx_bytes','port_tx_bytes','interval_rx_bytes','interval_tx_bytes',
              'interval_rx_pkts','sample_id','session_id','interval_s']


class Monitoring(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _EVENTS = [EventStatsSample]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapaths = {}
        self.pending = {}
        self.cycle = None
        self.previous = {}
        self.sample_id = self.session_id = 0
        self.last_poll = time.monotonic()
        ensure_csv(MONITORING_CSV, CSV_HEADER)
        self.threads.append(hub.spawn(self._loop))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features_handler(self, ev):
        dp = ev.msg.datapath
        if not self.datapaths:
            self.session_id += 1
            self.last_poll = time.monotonic()
        self.datapaths[dp.id] = dp

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def _disconnected(self, ev):
        dp = ev.datapath
        if self.datapaths.get(dp.id) is dp:
            self.datapaths.pop(dp.id, None)
            self.previous.pop(dp.id, None)
            self.pending.clear()
            self.cycle = None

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
                          dpid:{'flows':[], 'ports':[], 'done':set()}
                          for dpid in self.datapaths}}
        for dp in list(self.datapaths.values()):
            for kind, request in [('flows', dp.ofproto_parser.OFPFlowStatsRequest(dp)),
                                  ('ports', dp.ofproto_parser.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY))]:
                dp.set_xid(request)
                self.pending[(dp.id, request.xid)] = kind
                dp.send_msg(request)
        hub.spawn_after(STATS_TIMEOUT, self._expire, self.sample_id)

    def _expire(self, sample_id):
        if self.cycle is not None and self.cycle['sample_id'] == sample_id:
            self.logger.error('Statistics timeout for sample %s', sample_id)
            self.cycle = None
            self.pending.clear()

    def _reply(self, msg, kind):
        key = (msg.datapath.id, msg.xid)
        if self.cycle is None or self.pending.get(key) != kind:
            return  # Includes duplicate finals, stale cycles and other apps' requests.
        data = self.cycle['switches'][msg.datapath.id]
        data[kind].extend(msg.body)
        if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
            return
        self.pending.pop(key)
        data['done'].add(kind)
        if all(data['done'] == {'flows','ports'} for data in self.cycle['switches'].values()):
            self._complete()

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply)
    def _flow_stats_reply_handler(self, ev):
        self._reply(ev.msg, 'flows')

    @set_ev_cls(ofp_event.EventOFPPortStatsReply)
    def _port_stats_reply_handler(self, ev):
        self._reply(ev.msg, 'ports')

    def _complete(self):
        cycle, self.cycle = self.cycle, None
        sample = {key:value for key,value in cycle.items() if key != 'switches'}
        sample['switches'] = {}
        rows = []
        for dpid, raw in cycle['switches'].items():
            flows = [flow for flow in raw['flows'] if flow.priority != P_TABLE_MISS]
            ports = [port for port in raw['ports'] if port.port_no < ofproto_v1_3.OFPP_MAX]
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
            sample['switches'][dpid] = {'active_flows':len(flows),
                'forward_fives':forward_fives, 'rx_packets_delta':delta['rx_packets'],
                'flow_packets':sum(flow.packet_count for flow in flows)}
            duration = sum(flow.duration_sec+flow.duration_nsec/1e9 for flow in flows)
            rows.append([datetime.fromtimestamp(cycle['epoch']).isoformat(timespec='milliseconds'),
                dpid, len(flows), sum(flow.packet_count for flow in flows),
                sum(flow.byte_count for flow in flows), duration/len(flows) if flows else 0,
                current['rx_packets'],current['tx_packets'],current['rx_bytes'],current['tx_bytes'],
                delta['rx_bytes'],delta['tx_bytes'],delta['rx_packets'],cycle['sample_id'],
                cycle['session_id'],cycle['interval_s']])
        with open(MONITORING_CSV, 'a', newline='') as stream:
            csv.writer(stream).writerows(rows)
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
