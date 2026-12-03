#!/usr/bin/env python3
"""Task 2/4: learning, policy, stats-corroborated per-source SYN rate and mitigation."""
from collections import Counter, deque
import csv
import os
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import packet, ethernet, ether_types, ipv4, tcp, udp

from common import ensure_csv, write_json
from sdn_events import EventStatsSample
from config import (SERVER_IP, DENIED_TO_SERVER, MONITOR_INTERVAL, DETECT_THRESHOLD,
    MITIGATION_TIMEOUT, IDLE_TIMEOUT, P_TABLE_MISS, P_L2_FORWARD, P_L3_DENY,
    P_IDS_DROP, SECURITY_EVENTS_CSV, CONTROLLER_STATE_JSON, BARRIER_TIMEOUT)

_ETH_LLDP = 0x88CC
_FLOW_SEEN_TTL = 60.0
SECURITY_HEADER = ['timestamp','source_ip','measured_rate','threshold','action',
                   'alert_epoch','mitigation_epoch','status','sample_id',
                   'confirmed_switches','session_id','mitigation_response_s',
                   'alert_monotonic','mitigation_monotonic']


class NetGuardianController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.ready = set()
        self.seen_tcp_flows = {}
        self.pending_syn = deque()
        self.active_flows = {}
        self.pending_mitigations = {}
        self.mitigations = {}
        self.barriers = {}
        self.flow_mods = {}
        self.session_id = 0
        ensure_csv(SECURITY_EVENTS_CSV, SECURITY_HEADER)
        self._dump_state()
        self.threads.append(hub.spawn(self._watchdog))

    def start(self):
        if app_manager.lookup_service_brick('Monitoring') is None:
            raise RuntimeError('Start both apps: ryu-manager controller.py monitoring.py')
        return super().start()

    def _dump_state(self):
        write_json(CONTROLLER_STATE_JSON, {'format':1,'pid':os.getpid(),
            'session_id':self.session_id, 'connected':sorted(self.datapaths),
            'ready':sorted(self.ready), 'seen_tcp_flows':len(self.seen_tcp_flows),
            'pending_syn':len(self.pending_syn),
            'pending_mitigations':len(self.pending_mitigations),
            'mitigations':list(self.mitigations)})

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
        parser = datapath.ofproto_parser
        instructions = [parser.OFPInstructionActions(datapath.ofproto.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority, match=match,
            instructions=instructions, idle_timeout=idle_timeout, hard_timeout=hard_timeout)
        datapath.set_xid(mod)
        if datapath.send_msg(mod) is False:
            raise RuntimeError('Switch disconnected before FlowMod was queued')
        return mod

    def _barrier(self, dp, purpose, source=None):
        request = dp.ofproto_parser.OFPBarrierRequest(dp)
        dp.set_xid(request)
        self.barriers[(dp.id,request.xid)] = (purpose,source)
        dp.send_msg(request)

    @staticmethod
    def _build_match(parser, in_port, eth, ip_pkt, tp_pkt):
        """Build a flow match specific enough that each new TCP connection
        (a new five-tuple) is a distinct flow entry -> table miss -> Packet_In.
        """
        attrs = {"in_port": in_port, "eth_src": eth.src, "eth_dst": eth.dst}
        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            attrs["eth_type"] = 0x0806
        elif ip_pkt is not None:
            attrs["eth_type"] = 0x0800
            attrs["ipv4_src"] = ip_pkt.src
            attrs["ipv4_dst"] = ip_pkt.dst
            attrs["ip_proto"] = ip_pkt.proto
            if isinstance(tp_pkt, tcp.tcp):
                attrs["tcp_src"] = tp_pkt.src_port
                attrs["tcp_dst"] = tp_pkt.dst_port
            elif isinstance(tp_pkt, udp.udp):
                attrs["udp_src"] = tp_pkt.src_port
                attrs["udp_dst"] = tp_pkt.dst_port
        else:
            attrs["eth_type"] = eth.ethertype
        return parser.OFPMatch(**attrs)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features_handler(self, ev):
        dp = ev.msg.datapath
        if not self.datapaths:
            self.session_id += 1
        self.datapaths[dp.id] = dp
        self.mac_to_port[dp.id] = {}
        self.add_flow(dp, P_TABLE_MISS, dp.ofproto_parser.OFPMatch(),
            [dp.ofproto_parser.OFPActionOutput(dp.ofproto.OFPP_CONTROLLER,dp.ofproto.OFPCML_NO_BUFFER)])
        self._barrier(dp, 'ready')
        self._dump_state()
        self.logger.info('switch %s connected (OpenFlow 1.3)',dp.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def _disconnected(self, ev):
        dp = ev.datapath
        if self.datapaths.get(dp.id) is not dp:
            return
        self.datapaths.pop(dp.id)
        self.mac_to_port.pop(dp.id,None)
        self.active_flows.pop(dp.id,None)
        self.ready.discard(dp.id)
        for source, pending in list(self.pending_mitigations.items()):
            if dp.id in pending['waiting']:
                self._fail_mitigation(source,'switch disconnected before confirmation')
        self.barriers = {key:value for key,value in self.barriers.items() if key[0] != dp.id}
        self.flow_mods = {key:value for key,value in self.flow_mods.items() if key[0] != dp.id}
        if not self.datapaths:
            self.seen_tcp_flows.clear()
            self.pending_syn.clear()
            self.pending_mitigations.clear()
            self.mitigations.clear()
            self.active_flows.clear()
            self.barriers.clear()
            self.flow_mods.clear()
        self._dump_state()

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match.get("in_port", ofproto.OFPP_ANY)

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)
        if not eth:
            return
        eth = eth[0]

        # ignore LLDP to avoid loops
        if eth.ethertype == _ETH_LLDP:
            return

        dst, src = eth.dst, eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # (a) L2 learning: record source MAC -> ingress port
        self.mac_to_port[dpid][src] = in_port
        self.logger.info("learned %s -> port %d (dpid %d)", src, in_port, dpid)

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        tp_pkt = tcp_pkt or udp_pkt

        # Count initiator SYNs only; never attribute h7 reply flows to a client.
        if (ip_pkt is not None and tcp_pkt is not None
                and ip_pkt.dst == SERVER_IP and ip_pkt.src != SERVER_IP
                and ip_pkt.src not in DENIED_TO_SERVER
                and tcp_pkt.bits & 2 and not tcp_pkt.bits & 16):
            self._observe_syn(ip_pkt, tcp_pkt, dpid)

        # (c) Task 2: Layer-3 policy (Guest h6 -> h7 is denied)
        if (ip_pkt is not None and ip_pkt.dst == SERVER_IP
                and ip_pkt.src in DENIED_TO_SERVER):
            match = parser.OFPMatch(eth_type=0x0800,
                                    ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst)
            self.add_flow(datapath, P_L3_DENY, match, [],
                          idle_timeout=IDLE_TIMEOUT)
            self.logger.info("POLICY DENY: %s -> %s dropped", ip_pkt.src,
                             ip_pkt.dst)
            return  # do not forward this packet

        # (d) Layer-2 forwarding (per-flow for TCP so new flows are visible)
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
            actions = [parser.OFPActionOutput(out_port)]
            match = self._build_match(parser, in_port, eth, ip_pkt, tp_pkt)
            self.add_flow(datapath, P_L2_FORWARD, match, actions,
                          idle_timeout=IDLE_TIMEOUT)
        else:
            out_port = ofproto.OFPP_FLOOD
            actions = [parser.OFPActionOutput(out_port)]

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    def _observe_syn(self, ip_pkt, tcp_pkt, dpid):
        five = (ip_pkt.src,ip_pkt.dst,tcp_pkt.src_port,tcp_pkt.dst_port,6)
        existing = self.seen_tcp_flows.get(five)
        if existing is not None:
            existing['dpids'].add(dpid)
            return
        observed = {'time':time.monotonic(),'five':five,'dpids':{dpid}}
        self.seen_tcp_flows[five] = observed
        self.pending_syn.append(observed)

    @set_ev_cls(EventStatsSample)
    def _stats_sample(self, ev):
        sample = ev.sample
        interval = sample['interval_s']
        if interval <= 0 or not sample['switches']:
            return
        self.active_flows = {dpid:data['active_flows'] for dpid,data in sample['switches'].items()}
        counts = Counter()
        while self.pending_syn and self.pending_syn[0]['time'] <= sample['cutoff']:
            observed = self.pending_syn.popleft()
            if observed['time'] < sample['window_start']:
                self.logger.warning('New-flow observation fell in an incomplete statistics window')
                continue
            # Packet_In supplies identity/time. The corresponding complete
            # switch sample must confirm a forward entry or ingress activity.
            confirmed = any(dpid in sample['switches'] and
                (observed['five'] in sample['switches'][dpid]['forward_fives'] or
                 sample['switches'][dpid]['rx_packets_delta'] > 0)
                for dpid in observed['dpids'])
            if confirmed:
                counts[observed['five'][0]] += 1
            else:
                self.logger.warning('SYN lacks corroborating switch statistics: %s',observed['five'])
        for source, count in counts.items():
            rate = count/interval
            self.logger.info('FLOW RATE source=%s new_flows=%s interval=%.6fs rate=%.6f threshold=%s sample=%s',
                             source,count,interval,rate,DETECT_THRESHOLD,sample['sample_id'])
            if (rate > DETECT_THRESHOLD and source not in self.pending_mitigations
                    and time.monotonic() >= self.mitigations.get(source,0)):
                self._trigger_alert(source,rate,sample['sample_id'])
        now = time.monotonic()
        self.seen_tcp_flows = {five:observed for five,observed in self.seen_tcp_flows.items()
                              if now-observed['time'] <= _FLOW_SEEN_TTL}
        self._dump_state()

    def _trigger_alert(self, src_ip, rate, sample_id=0):
        if src_ip == SERVER_IP or not self.datapaths:
            raise ValueError('Mitigation requires a client source and connected switches')
        now = time.monotonic()
        pending = {'source':src_ip,'rate':rate,'sample_id':sample_id,
            'alert_epoch':time.time(),'alert_mono':now,'deadline':now+BARRIER_TIMEOUT,
            'waiting':set(self.datapaths),'confirmed':set()}
        self.pending_mitigations[src_ip] = pending
        self.logger.warning('IDS ALERT timestamp=%.6f source=%s rate=%.6f > threshold=%s',
                            pending['alert_epoch'],src_ip,rate,DETECT_THRESHOLD)
        try:
            for dp in list(self.datapaths.values()):
                match = dp.ofproto_parser.OFPMatch(eth_type=0x800,ipv4_src=src_ip,ipv4_dst=SERVER_IP)
                mod = self.add_flow(dp,P_IDS_DROP,match,[],hard_timeout=MITIGATION_TIMEOUT)
                self.flow_mods[(dp.id,mod.xid)] = src_ip
                self._barrier(dp,'mitigation',src_ip)
        except RuntimeError as error:
            self._fail_mitigation(src_ip,str(error))
        self._dump_state()

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply(self, ev):
        msg = ev.msg
        purpose, source = self.barriers.pop((msg.datapath.id,msg.xid),(None,None))
        if purpose == 'ready':
            self.ready.add(msg.datapath.id)
            self._dump_state()
        elif purpose == 'mitigation' and source in self.pending_mitigations:
            pending = self.pending_mitigations[source]
            pending['waiting'].discard(msg.datapath.id)
            pending['confirmed'].add(msg.datapath.id)
            if not pending['waiting']:
                self.pending_mitigations.pop(source)
                confirmed_epoch = time.time()
                confirmed_mono = time.monotonic()
                self.mitigations[source] = confirmed_mono+MITIGATION_TIMEOUT
                self._write_security(pending,'MITIGATED',confirmed_epoch,
                                     confirmed_mono-pending['alert_mono'])
                self._forget_requests(source)
                self.logger.info('MITIGATION CONFIRMED source=%s switches=%s response=%.6fs',
                                 source,sorted(pending['confirmed']),confirmed_mono-pending['alert_mono'])
                self._dump_state()

    @set_ev_cls(ofp_event.EventOFPErrorMsg)
    def _error(self, ev):
        msg = ev.msg
        source = self.flow_mods.get((msg.datapath.id,msg.xid))
        self.logger.error('OpenFlow error dp=%s xid=%s type=%s code=%s',
                          msg.datapath.id,msg.xid,msg.type,msg.code)
        if source in self.pending_mitigations:
            self._fail_mitigation(source,'switch rejected FlowMod')

    def _write_security(self, pending, status, confirmed_epoch='', response=''):
        # Epochs support inter-process correlation; response uses a monotonic clock.
        with open(SECURITY_EVENTS_CSV,'a',newline='') as stream:
            csv.writer(stream).writerow([
                time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(pending['alert_epoch'])),
                pending['source'],'%.9f'%pending['rate'],DETECT_THRESHOLD,
                'DROP %s -> %s'%(pending['source'],SERVER_IP),
                '%.9f'%pending['alert_epoch'],('%.9f'%confirmed_epoch) if confirmed_epoch != '' else '',
                status,pending['sample_id'],' '.join(map(str,sorted(pending['confirmed']))),self.session_id,
                ('%.9f'%response) if response != '' else '',
                '%.9f'%pending['alert_mono'],
                ('%.9f'%(pending['alert_mono']+response)) if response != '' else ''])

    def _forget_requests(self, source):
        self.flow_mods = {key:value for key,value in self.flow_mods.items() if value != source}
        self.barriers = {key:value for key,value in self.barriers.items() if value[1] != source}

    def _fail_mitigation(self, source, reason):
        pending = self.pending_mitigations.pop(source,None)
        if pending is not None:
            self._write_security(pending,'FAILED: '+reason)
            self._forget_requests(source)
            self.logger.error('MITIGATION FAILED source=%s reason=%s',source,reason)
            self._dump_state()

    def _watchdog(self):
        while True:
            hub.sleep(.1)
            now = time.monotonic()
            for source,pending in list(self.pending_mitigations.items()):
                if now > pending['deadline']:
                    self._fail_mitigation(source,'barrier confirmation timeout')
            expired = [source for source,deadline in self.mitigations.items() if now >= deadline]
            for source in expired:
                self.mitigations.pop(source)
            if expired:
                self._dump_state()
