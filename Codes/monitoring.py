#!/usr/bin/env python3
"""Task 3 - Network monitoring (Ryu app) + graph generation.

Run as a Ryu app (alongside controller.py) to periodically collect OpenFlow
flow and port statistics from every switch, record them in CSV, and produce
the two required labelled graphs.

    ryu-manager controller.py monitoring.py        # collect stats -> CSV

    python3 monitoring.py --plot monitoring.csv    # make the two graphs
"""
import csv
import os
import sys
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub

from config import MONITOR_INTERVAL, P_TABLE_MISS, MONITORING_CSV

CSV_HEADER = ["timestamp", "dpid", "active_flows", "flow_packets",
              "flow_bytes", "avg_flow_duration_s", "port_rx_pkts",
              "port_tx_pkts", "port_rx_bytes", "port_tx_bytes"]


def _empty_acc():
    return {"flows": 0, "packets": 0, "bytes": 0, "dur": 0.0, "flow_n": 0,
            "port_rx_pkts": 0, "port_tx_pkts": 0,
            "port_rx_bytes": 0, "port_tx_bytes": 0}


class Monitoring(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(Monitoring, self).__init__(*args, **kwargs)
        self.datapaths = {}
        self.acc = {}                 # dpid -> accumulated stats (one interval)
        self.pending_ts = time.strftime("%Y-%m-%d %H:%M:%S")
        self._init_csv()
        self.monitor_thread = hub.spawn(self._loop)

    @staticmethod
    def _init_csv():
        if not os.path.exists(MONITORING_CSV):
            with open(MONITORING_CSV, "w", newline="") as f:
                csv.writer(f).writerow(CSV_HEADER)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _switch_features_handler(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
        self.acc.setdefault(dp.id, _empty_acc())

    # -------------------------------------------------------------- loop
    def _loop(self):
        while True:
            hub.sleep(MONITOR_INTERVAL)
            # flush data accumulated during the previous interval
            self._flush()
            self.pending_ts = time.strftime("%Y-%m-%d %H:%M:%S")
            for dp in self.datapaths.values():
                parser = dp.ofproto_parser
                dp.send_msg(parser.OFPFlowStatsRequest(dp))
                dp.send_msg(parser.OFPPortStatsRequest(dp, 0,
                                                       dp.ofproto.OFPP_ANY))

    def _flush(self):
        if not self.acc:
            return
        with open(MONITORING_CSV, "a", newline="") as f:
            w = csv.writer(f)
            for dpid, a in self.acc.items():
                avg_dur = (a["dur"] / a["flow_n"]) if a["flow_n"] else 0.0
                w.writerow([self.pending_ts, dpid, a["flows"], a["packets"],
                            a["bytes"], "%.4f" % avg_dur,
                            a["port_rx_pkts"], a["port_tx_pkts"],
                            a["port_rx_bytes"], a["port_tx_bytes"]])
        for a in self.acc.values():
            a.update(_empty_acc())

    # ------------------------------------------------------------ replies
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        dp = ev.msg.datapath
        a = self.acc.setdefault(dp.id, _empty_acc())
        for stat in ev.msg.body:
            if stat.priority == P_TABLE_MISS:      # skip table-miss
                continue
            a["flows"] += 1
            a["packets"] += stat.packet_count
            a["bytes"] += stat.byte_count
            a["dur"] += stat.duration_sec + stat.duration_nsec / 1e9
            a["flow_n"] += 1

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev):
        dp = ev.msg.datapath
        a = self.acc.setdefault(dp.id, _empty_acc())
        for stat in ev.msg.body:
            a["port_rx_pkts"] += stat.rx_packets
            a["port_tx_pkts"] += stat.tx_packets
            a["port_rx_bytes"] += stat.rx_bytes
            a["port_tx_bytes"] += stat.tx_bytes


# --------------------------------------------------------------------------
# Graph generation (standalone; called via `python3 monitoring.py --plot`)
# --------------------------------------------------------------------------
def _group_by_timestamp(csv_path):
    """Return (timestamps, active_flows_sum, bytes_sum) aggregated per interval."""
    ts, flows, vol = [], [], []
    agg = {}
    with open(csv_path, newline="") as f:
        for row in csv.DictReader(f):
            t = row["timestamp"]
            agg.setdefault(t, [0, 0])
            agg[t][0] += int(row["active_flows"])
            agg[t][1] += int(row["flow_bytes"])
    for t in sorted(agg):
        ts.append(t)
        flows.append(agg[t][0])
        vol.append(agg[t][1])
    return ts, flows, vol


def plot_monitoring(csv_path=MONITORING_CSV,
                    out_flows="active_flows.png",
                    out_volume="traffic_volume.png"):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError as e:
        print("ERROR: matplotlib is not available (%s). "
              "Generate the graphs from %s with gnuplot instead "
              "(columns: active_flows, flow_bytes)." % (e, csv_path),
              flush=True)
        return False

    ts, flows, vol = _group_by_timestamp(csv_path)
    x = list(range(len(ts)))
    if not x:
        print("no monitoring data to plot", flush=True)
        return False

    plt.figure(figsize=(8, 4))
    plt.plot(x, flows, marker="o", color="tab:blue")
    plt.xlabel("monitoring interval")
    plt.ylabel("active OpenFlow flows")
    plt.title("Active OpenFlow flows over time")
    plt.xticks(x, ts, rotation=45, fontsize=7)
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(out_flows, dpi=150)

    plt.figure(figsize=(8, 4))
    plt.plot(x, vol, marker="o", color="tab:orange")
    plt.xlabel("monitoring interval")
    plt.ylabel("traffic volume (bytes)")
    plt.title("Traffic volume over time")
    plt.xticks(x, ts, rotation=45, fontsize=7)
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(out_volume, dpi=150)

    print("plots written: %s, %s" % (out_flows, out_volume), flush=True)
    return True


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--plot":
        plot_monitoring(sys.argv[2])
    else:
        sys.exit("usage: python3 monitoring.py --plot <monitoring.csv>")
