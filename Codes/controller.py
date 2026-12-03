#!/usr/bin/env python3
"""Task 2 + Task 4 - Ryu SDN controller for NetGuardian.

Implements, in one Ryu app:
  * Layer-2 learning switch (MAC -> port table per switch, Packet_In handling,
    per-flow forwarding with idle_timeout=5, persistent table-miss rule);
  * Layer-3 enterprise policy (Table 2): Guest h6 -> h7 is DROPped;
  * Intrusion detection: new TCP flows identified by the five-tuple, a
    configurable new-flow creation rate over a configurable interval;
  * Automatic mitigation: high-priority DROP rule with a finite hard_timeout
    so h8 is automatically restored.

Run together with the monitoring app:
    ryu-manager controller.py monitoring.py
"""
import csv
import os
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import packet, ethernet, ether_types, ipv4, tcp, udp

from config import (
    SERVER_IP, DENIED_TO_SERVER,
    IDLE_TIMEOUT, MONITOR_INTERVAL, DETECT_THRESHOLD, MITIGATION_TIMEOUT,
    P_TABLE_MISS, P_L2_FORWARD, P_L3_DENY, P_IDS_DROP,
    SECURITY_EVENTS_CSV,
)

# drop Link-Layer Discovery Protocol (0x88cc) to avoid broadcast loops
_ETH_LLDP = 0x88CC
# five-tuple entries older than this (seconds) are pruned from the seen cache
_FLOW_SEEN_TTL = 60.0


class NetGuardianController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(NetGuardianController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}           # dpid -> {mac: in_port}
        self.datapaths = {}             # dpid -> datapath object
        # IDS state ---------------------------------------------------------
        self.seen_tcp_flows = {}        # five-tuple -> epoch (first seen)
        self.new_flow_total = 0         # new TCP flows in the current interval
        self.new_flow_by_src = {}       # src_ip -> count in current interval
        self.active_flows = {}          # dpid -> last active flow count (stats)
        self.last_mitigation_epoch = 0.0  # cooldown: no re-alert while active
        self._init_security_csv()
        # detection loop runs as a green thread in the Ryu event loop
        self.monitor_thread = hub.spawn(self._ids_loop)

    # ------------------------------------------------------------------ util
    @staticmethod
    def _init_security_csv():
        if not os.path.exists(SECURITY_EVENTS_CSV):
            with open(SECURITY_EVENTS_CSV, "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["timestamp", "source_ip", "measured_rate",
                            "threshold", "action", "alert_epoch",
                            "mitigation_epoch"])

    def add_flow(self, datapath, priority, match, actions,
                 idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = []
        if actions:
            inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                                 actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst,
                                idle_timeout=idle_timeout,
                                hard_timeout=hard_timeout)
        datapath.send_msg(mod)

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

    # ------------------------------------------------------------- switches
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        self.datapaths[datapath.id] = datapath
        self.mac_to_port.setdefault(datapath.id, {})

        # table-miss: priority 0 -> send to CONTROLLER, never expires.
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, P_TABLE_MISS, match, actions)
        self.logger.info("switch %016x connected (OpenFlow 1.3); table-miss "
                         "installed", datapath.id)

    # ------------------------------------------------------------ packet in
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

        # (b) Task 4: five-tuple tracking for new TCP flows
        if ip_pkt is not None and tcp_pkt is not None:
            five = (ip_pkt.src, ip_pkt.dst, tcp_pkt.src_port,
                    tcp_pkt.dst_port, 6)
            now = time.time()
            if five not in self.seen_tcp_flows:
                self.seen_tcp_flows[five] = now
                self.new_flow_total += 1
                self.new_flow_by_src[ip_pkt.src] = \
                    self.new_flow_by_src.get(ip_pkt.src, 0) + 1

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

    # --------------------------------------------------------------- stats
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        datapath = ev.msg.datapath
        active = 0
        for stat in ev.msg.body:
            if stat.priority != P_TABLE_MISS:
                active += 1
        self.active_flows[datapath.id] = active

    # ----------------------------------------------------------- IDS loop
    def _ids_loop(self):
        while True:
            hub.sleep(MONITOR_INTERVAL)
            # (a) corroborate with OpenFlow flow statistics (Task 3)
            for datapath in self.datapaths.values():
                datapath.send_msg(datapath.ofproto_parser
                                  .OFPFlowStatsRequest(datapath))
            # (b) evaluate the new-flow creation rate
            interval = float(MONITOR_INTERVAL) or 1.0
            rate = self.new_flow_total / interval
            top_src = None
            if self.new_flow_by_src:
                top_src = max(self.new_flow_by_src,
                              key=self.new_flow_by_src.get)
            if rate > DETECT_THRESHOLD and \
                    time.time() - self.last_mitigation_epoch >= MITIGATION_TIMEOUT:
                self._trigger_alert(top_src or "unknown", rate)
            # reset the interval counters
            self.new_flow_total = 0
            self.new_flow_by_src = {}
            self._prune_seen_flows()

    def _prune_seen_flows(self):
        now = time.time()
        stale = [k for k, ts in self.seen_tcp_flows.items()
                 if now - ts > _FLOW_SEEN_TTL]
        for k in stale:
            del self.seen_tcp_flows[k]

    def _trigger_alert(self, src_ip, rate):
        alert_epoch = time.time()
        self.last_mitigation_epoch = alert_epoch
        # install a high-priority DROP on every switch for src_ip -> h7
        for datapath in self.datapaths.values():
            parser = datapath.ofproto_parser
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip,
                                    ipv4_dst=SERVER_IP)
            self.add_flow(datapath, P_IDS_DROP, match, [],
                          hard_timeout=MITIGATION_TIMEOUT)
        mitigation_epoch = time.time()

        msg = ("IDS ALERT: %s rate %.2f new-flows/s > threshold %d; "
               "DROP installed (hard_timeout=%ds)"
               % (src_ip, rate, DETECT_THRESHOLD, MITIGATION_TIMEOUT))
        self.logger.warning(msg)
        print(msg, flush=True)

        with open(SECURITY_EVENTS_CSV, "a", newline="") as f:
            w = csv.writer(f)
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S",
                                      time.localtime(alert_epoch)),
                        src_ip, "%.2f" % rate, DETECT_THRESHOLD,
                        "DROP %s -> %s" % (src_ip, SERVER_IP),
                        "%.6f" % alert_epoch, "%.6f" % mitigation_epoch])
