#!/usr/bin/env python3
"""Task 5 - System integration and performance evaluation.

One functional verification pass (Tasks 1-4), then five independent runs
measuring the four metrics in Table 3, with averages written to results.csv.

Requires controller.py + monitoring.py to be running first:
    ryu-manager controller.py monitoring.py

Then:
    sudo python3 experiment.py                    # full run
    sudo python3 experiment.py --functional-only  # verification only
    sudo python3 experiment.py --eval-only --runs 5
"""
import argparse
import csv
import os
import re
import time

from mininet.log import setLogLevel

from topology import build_net
from config import (CONTROLLER_IP, CONTROLLER_PORT, SERVER_IP,
                    TCP_SERVER_PORT, DETECT_THRESHOLD, MITIGATION_TIMEOUT,
                    SECURITY_EVENTS_CSV, MONITORING_CSV, RESULTS_CSV)

TCP_TOOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "tcp_tools.py")
SWITCHES = ["s1", "s2", "s3"]


# --------------------------------------------------------------------------
# robust small helpers (never raise on missing tools / missing data)
# --------------------------------------------------------------------------
def ping_rtt(net, src, dst_ip, count=10):
    """Return average RTT in ms, or None if the ping could not be parsed."""
    try:
        out = net.get(src).cmd("ping -c %d %s" % (count, dst_ip))
        m = re.search(r"min/avg/max/mdev = [\d.]+/([\d.]+)/", out)
        if m:
            return float(m.group(1))
        m = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/[\d.]+", out)
        return float(m.group(1)) if m else None
    except Exception as e:
        print("    ping_rtt error: %s" % e, flush=True)
        return None


def ping_ok(net, src, dst_ip, count=3, timeout=1):
    try:
        out = net.get(src).cmd("ping -c %d -W %d %s" % (count, timeout, dst_ip))
        return " 0% packet loss" in out
    except Exception:
        return False


def count_active_flows(net):
    """Sum non-table-miss flow entries across s1-s3 via ovs-ofctl.

    Returns 0 (and warns) if ovs-ofctl is unavailable.
    """
    total = 0
    for s in SWITCHES:
        try:
            out = net.get(s).cmd("ovs-ofctl -O OpenFlow13 dump-flows %s" % s)
        except Exception:
            continue
        for line in out.splitlines():
            if "priority=" in line and "priority=0" not in line:
                total += 1
    return total


def drop_rule_present(net, src_ip, dst_ip=SERVER_IP, priority=40):
    """True if a DROP rule for src_ip -> dst_ip at `priority` is installed."""
    needle_src = "nw_src=%s" % src_ip
    needle_prio = "priority=%d" % priority
    for s in SWITCHES:
        try:
            out = net.get(s).cmd("ovs-ofctl -O OpenFlow13 dump-flows %s" % s)
        except Exception:
            continue
        for line in out.splitlines():
            if needle_src in line and needle_prio in line and "actions=drop" in line:
                return True
    return False


def file_line_count(path):
    if not os.path.exists(path):
        return 0
    try:
        with open(path) as f:
            return sum(1 for _ in f)
    except Exception:
        return 0


def tail_lines(path, start_line):
    lines = []
    if not os.path.exists(path):
        return lines
    try:
        with open(path) as f:
            for i, line in enumerate(f):
                if i >= start_line:
                    lines.append(line.rstrip("\n"))
    except Exception:
        pass
    return lines


def _start_server(net, port):
    net.get("h7").cmd("pkill -f tcp_tools.py >/dev/null 2>&1; "
                      "python3 %s server %d >/tmp/tcp_server.log 2>&1 &"
                      % (TCP_TOOLS, port))
    time.sleep(0.6)


def _attack_log_tail(net, n=3):
    out = net.get("h8").cmd("tail -n %d /tmp/attack.log 2>/dev/null" % n)
    return out.strip()


# --------------------------------------------------------------------------
# attack -> detection -> mitigation measurement (with retry)
# --------------------------------------------------------------------------
def run_attack_and_measure(net, rate, duration, timeout_extra=20):
    """Launch a controlled h8->h7 attack and return detection/mitigation
    timing plus the peak active-flow count observed. Returns None on timeout.
    """
    _start_server(net, TCP_SERVER_PORT)
    start_line = file_line_count(SECURITY_EVENTS_CSV)
    t0 = time.time()

    net.get("h8").cmd("python3 %s attack %s %d %d %d >/tmp/attack.log 2>&1 &"
                      % (TCP_TOOLS, SERVER_IP, TCP_SERVER_PORT, rate, duration))

    alert = None
    peak_flows = 0
    deadline = time.time() + duration + timeout_extra
    while time.time() < deadline:
        peak_flows = max(peak_flows, count_active_flows(net))
        new_lines = tail_lines(SECURITY_EVENTS_CSV, start_line)
        if new_lines:
            alert = new_lines[0]
            break
        time.sleep(0.4)

    net.get("h8").cmd("pkill -f tcp_tools.py >/dev/null 2>&1")
    if alert is None:
        print("    no alert detected; attack log tail: %r"
              % _attack_log_tail(net), flush=True)
        return None

    parts = [p.strip() for p in alert.split(",")]
    alert_epoch = float(parts[5])
    mitigation_epoch = float(parts[6])
    return {
        "detection": alert_epoch - t0,
        "mitigation": mitigation_epoch - alert_epoch,
        "peak_flows": peak_flows,
        "alert": alert,
    }


def run_attack_with_retry(net, rate, duration, retries=2):
    for attempt in range(1, retries + 1):
        res = run_attack_and_measure(net, rate, duration)
        if res is not None:
            return res
        print("    (attempt %d/%d failed, retrying)" % (attempt, retries),
              flush=True)
    return None


def verify_mitigation(net):
    blocked = not ping_ok(net, "h8", SERVER_IP)
    legit = ping_ok(net, "h1", SERVER_IP)
    drop_seen = drop_rule_present(net, "10.0.3.99")
    return blocked, legit, drop_seen


# --------------------------------------------------------------------------
# functional verification (once)
# --------------------------------------------------------------------------
def functional_verify(net, attack_rate=None, duration=5):
    print("=" * 70)
    print("FUNCTIONAL VERIFICATION (Tasks 1-4, once)")
    print("=" * 70)

    # (1) topology + reachability
    try:
        loss = net.pingAll()
        print("[1] reachability: pingall loss = %.1f%%" % (loss * 100),
              flush=True)
    except Exception as e:
        print("[1] reachability: pingall error %s" % e, flush=True)

    # (2) MAC learning + flow rule installation
    net.get("h1").cmd("ping -c 2 %s >/dev/null 2>&1" % SERVER_IP)
    time.sleep(0.5)
    print("[2] active OpenFlow flows (MAC learning/forwarding): %d"
          % count_active_flows(net), flush=True)

    # (3) Layer-3 policy
    h1_ok = ping_ok(net, "h1", SERVER_IP)
    h6_ok = ping_ok(net, "h6", SERVER_IP)
    print("[3] L3 policy: h1->h7 ok=%s, h6->h7 blocked=%s"
          % (h1_ok, not h6_ok), flush=True)

    # (4) monitoring (CSV is written by the separately-running monitoring app)
    print("[4] monitoring: data accumulating in %s" % MONITORING_CSV, flush=True)

    # (5)+(6) attack -> detect -> block -> legitimate -> restore
    rate = attack_rate or DETECT_THRESHOLD * 4
    res = run_attack_with_retry(net, rate=rate, duration=duration)
    if res is None:
        print("[5] FAIL: no security alert was generated", flush=True)
        return
    blocked, legit, drop_seen = verify_mitigation(net)
    print("[5] attack detected in %.3fs, mitigated in %.3fs"
          % (res["detection"], res["mitigation"]), flush=True)
    print("    -> DROP rule visible in flow table: %s" % drop_seen, flush=True)
    print("    -> h8 blocked during mitigation: %s" % blocked, flush=True)
    print("    -> legitimate h1 still reaches h7: %s" % legit, flush=True)
    print("    -> waiting %ds for mitigation timeout ..." % MITIGATION_TIMEOUT,
          flush=True)
    time.sleep(MITIGATION_TIMEOUT + 2)
    restored = ping_ok(net, "h8", SERVER_IP)
    print("[6] h8 restored after timeout: %s" % restored, flush=True)
    print("=" * 70, flush=True)


# --------------------------------------------------------------------------
# performance evaluation (five independent runs)
# --------------------------------------------------------------------------
def _mean(vals):
    vals = [v for v in vals if v is not None]
    return round(sum(vals) / len(vals), 3) if vals else float("nan")


def run_evaluation(net, runs=5, attack_rate=None, duration=5):
    rate = attack_rate or DETECT_THRESHOLD * 4
    header = ["run", "avg_rtt_ms", "active_openflow_flows",
              "intrusion_detection_s", "mitigation_response_s"]
    rows = []
    print("\nPERFORMANCE EVALUATION (%d independent runs)" % runs, flush=True)

    for i in range(1, runs + 1):
        print("\n--- run %d/%d ---" % (i, runs), flush=True)
        rtt = ping_rtt(net, "h1", SERVER_IP, count=10)
        res = run_attack_with_retry(net, rate=rate, duration=duration)
        if res is None:
            print("    run %d: FAILED (no alert) -> marked invalid" % i,
                  flush=True)
            rows.append([i, rtt if rtt is not None else float("nan"),
                         count_active_flows(net), float("nan"), float("nan")])
        else:
            rows.append([i, rtt if rtt is not None else float("nan"),
                         res["peak_flows"],
                         round(res["detection"], 3),
                         round(res["mitigation"], 3)])
            print("    RTT=%s ms, active_flows=%d, detection=%.3fs, "
                  "mitigation=%.3fs"
                  % (rtt, res["peak_flows"], res["detection"],
                     res["mitigation"]), flush=True)
        # wait for the previous mitigation rule to expire before the next run
        time.sleep(MITIGATION_TIMEOUT + 2)

    avg = ["average",
           _mean([r[1] for r in rows]),
           _mean([r[2] for r in rows]),
           _mean([r[3] for r in rows]),
           _mean([r[4] for r in rows])]

    with open(RESULTS_CSV, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
        w.writerow(avg)

    print("\nRESULTS (see %s)" % RESULTS_CSV, flush=True)
    print(" | ".join(header), flush=True)
    for r in rows:
        print(" | ".join(str(x) for x in r), flush=True)
    print(" | ".join(str(x) for x in avg), flush=True)


def main():
    ap = argparse.ArgumentParser(description="Task 5 integration + evaluation")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--rate", type=float, default=None,
                    help="attack connections/sec (default: 4x threshold)")
    ap.add_argument("--duration", type=int, default=5)
    ap.add_argument("--functional-only", action="store_true")
    ap.add_argument("--eval-only", action="store_true")
    args = ap.parse_args()

    if args.functional_only and args.eval_only:
        ap.error("--functional-only and --eval-only are mutually exclusive")

    setLogLevel("info")
    net = build_net(CONTROLLER_IP, CONTROLLER_PORT)
    try:
        if not args.eval_only:
            functional_verify(net, attack_rate=args.rate,
                              duration=args.duration)
        if not args.functional_only:
            run_evaluation(net, runs=args.runs, attack_rate=args.rate,
                           duration=args.duration)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
