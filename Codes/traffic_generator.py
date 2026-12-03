#!/usr/bin/env python3
"""Task 3 - Traffic generation (ICMP / normal TCP / controlled high-rate TCP).

Uses a live Mininet network (the Task 1 topology) to generate traffic, with
configurable rate, duration, destination host and TCP destination port.

    sudo python3 traffic_generator.py --mode icmp
    sudo python3 traffic_generator.py --mode tcp   --src h1 --rate 10  --duration 10 --port 5001
    sudo python3 traffic_generator.py --mode attack --src h8 --rate 50  --duration 10 --port 5001

`attack` opens ~`rate` distinct TCP connections per second from h8 to h7,
producing the controlled high-rate (new-flow) traffic the detector catches.
"""
import argparse
import os
import time

from mininet.log import setLogLevel, info

from topology import build_net
from config import (CONTROLLER_IP, CONTROLLER_PORT, SERVER_IP,
                    TCP_SERVER_PORT, DEFAULT_DURATION, DEFAULT_RATE)

TCP_TOOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "tcp_tools.py")


def _start_server(net, port):
    h7 = net.get("h7")
    h7.cmd("pkill -f tcp_tools.py >/dev/null 2>&1; "
           "python3 %s server %d >/tmp/tcp_server.log 2>&1 &" % (TCP_TOOLS, port))
    time.sleep(0.6)


def run_icmp(net, src, dst_ip, count=5, interval=0.2):
    out = net.get(src).cmd("ping -c %d -i %s %s" % (count, interval, dst_ip))
    print(out, flush=True)
    return out


def run_normal_tcp(net, src, dst_ip, port, duration):
    _start_server(net, port)
    out = net.get(src).cmd("python3 %s client %s %d %d"
                           % (TCP_TOOLS, dst_ip, port, duration))
    print(out, flush=True)
    return out


def run_attack(net, src, dst_ip, port, rate, duration):
    _start_server(net, port)
    out = net.get(src).cmd("python3 %s attack %s %d %d %d"
                           % (TCP_TOOLS, dst_ip, port, rate, duration))
    print(out, flush=True)
    return out


def main():
    ap = argparse.ArgumentParser(description="NetGuardian traffic generator")
    ap.add_argument("--mode", required=True, choices=["icmp", "tcp", "attack"])
    ap.add_argument("--src", default="h1", help="source host (attack: use h8)")
    ap.add_argument("--dst", default=SERVER_IP, help="destination IP")
    ap.add_argument("--port", type=int, default=TCP_SERVER_PORT)
    ap.add_argument("--rate", type=float, default=DEFAULT_RATE,
                    help="tcp: Mbps-ish; attack: new connections/second")
    ap.add_argument("--duration", type=int, default=DEFAULT_DURATION)
    ap.add_argument("--count", type=int, default=5, help="ICMP packet count")
    args = ap.parse_args()

    setLogLevel("info")
    net = build_net(CONTROLLER_IP, CONTROLLER_PORT)
    try:
        if args.mode == "icmp":
            run_icmp(net, args.src, args.dst, args.count)
        elif args.mode == "tcp":
            run_normal_tcp(net, args.src, args.dst, args.port, args.duration)
        else:  # attack
            run_attack(net, args.src, args.dst, args.port,
                       args.rate, args.duration)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
