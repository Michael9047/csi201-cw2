#!/usr/bin/env python3
"""Task 3: ICMP packets/s, TCP 1024-byte writes/s, attack connections/s."""
import argparse
import math
from pathlib import Path
import subprocess
import sys
import time

from common import host_command, ping_counts, positive, port_number
from topology import build_net
from config import (CONTROLLER_IP, CONTROLLER_PORT, SERVER_IP, HOSTS,
                    TCP_SERVER_PORT, DEFAULT_DURATION, DEFAULT_RATE)

TCP_TOOLS = str(Path(__file__).resolve().with_name('tcp_tools.py'))


def destination(value):
    if value in HOSTS:
        return HOSTS[value][0]
    if value not in [ip for ip, _ in HOSTS.values()]:
        raise ValueError('destination must be a topology host name or one of its IPs')
    return value


def _start_server(net, port, dst_ip=SERVER_IP):
    dst_ip = destination(dst_ip)
    host_name = next(name for name, (ip, _) in HOSTS.items() if ip == dst_ip)
    services = getattr(net, '_tcp_servers', {})
    net._tcp_servers = services
    key = (host_name, port)
    if key in services and services[key].poll() is None:
        return services[key]
    log_path = Path(TCP_TOOLS).parent/('tcp-server-%s-%d.log' % key)
    with log_path.open('w') as log:
        process = net.get(host_name).popen(['python3', '-u', TCP_TOOLS, 'server', str(port)],
                                         stdout=log, stderr=subprocess.STDOUT)
    services[key] = process
    if not hasattr(net, '_cw2_processes'):
        net._cw2_processes = []
    net._cw2_processes.append(process)
    deadline = time.monotonic()+3
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('TCP server failed: '+log_path.read_text())
        if 'server listening' in log_path.read_text():
            return process
        time.sleep(.02)
    raise RuntimeError('TCP server did not become ready')


def run_icmp(net, src, dst_ip, count=5, interval=.2, duration=None):
    interval = positive(interval)
    if duration is not None:
        duration = positive(duration)
    limit = count
    if duration is not None:
        timed_count = max(1, math.ceil(duration/interval))
        limit = timed_count if count is None else min(count, timed_count)
    if limit is None or limit <= 0:
        raise ValueError('ICMP requires a positive count or duration')
    started = time.monotonic()
    out = host_command(net.get(src), ['ping','-n','-c',str(limit),'-i',str(interval),
                       '-W','1',destination(dst_ip)], (duration or limit*interval)+3)
    sent, received = ping_counts(out)
    if sent != limit or received != sent:
        raise RuntimeError('ICMP experiment lost packets:\n'+out)
    if count is None and duration is not None:
        time.sleep(max(0, started+duration-time.monotonic()))
    print(out, flush=True)
    return out


def run_normal_tcp(net, src, dst_ip, port, duration, rate=DEFAULT_RATE):
    duration, rate = positive(duration), positive(rate)
    dst_ip = destination(dst_ip)
    _start_server(net, port, dst_ip)
    out = host_command(net.get(src), ['python3',TCP_TOOLS,'client',dst_ip,str(port),
                       str(duration),'--rate',str(rate)], duration+7)
    print(out, flush=True)
    return out


def run_attack(net, src, dst_ip, port, rate, duration):
    duration, rate = positive(duration), positive(rate)
    dst_ip = destination(dst_ip)
    _start_server(net, port, dst_ip)
    out = host_command(net.get(src), ['python3',TCP_TOOLS,'attack',dst_ip,str(port),
                       str(rate),str(duration)], duration+3)
    print(out, flush=True)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', required=True, choices=['icmp','tcp','attack'])
    parser.add_argument('--src', choices=sorted(HOSTS))
    parser.add_argument('--dst', type=destination, default=SERVER_IP)
    parser.add_argument('--port', type=port_number, default=TCP_SERVER_PORT)
    parser.add_argument('--rate', type=positive, default=DEFAULT_RATE,
                        help='icmp packets/s; tcp 1024-byte writes/s; attack connections/s')
    parser.add_argument('--duration', type=positive, default=DEFAULT_DURATION)
    parser.add_argument('--count', type=int, help='optional ICMP packet cap')
    args = parser.parse_args()
    if args.count is not None and (args.count <= 0 or args.mode != 'icmp'):
        parser.error('--count must be positive and is only supported for ICMP')
    src = args.src or ('h8' if args.mode == 'attack' else 'h1')
    net = None
    try:
        net = build_net(CONTROLLER_IP, CONTROLLER_PORT)
        if args.mode == 'icmp':
            run_icmp(net, src, args.dst, args.count, 1.0/args.rate, args.duration)
        elif args.mode == 'tcp':
            run_normal_tcp(net, src, args.dst, args.port, args.duration, args.rate)
        else:
            run_attack(net, src, args.dst, args.port, args.rate, args.duration)
    except (RuntimeError, ValueError, OSError) as error:
        print('ERROR: '+str(error), file=sys.stderr, flush=True)
        return 1
    finally:
        if net is not None:
            net.stop()
    return 0


if __name__ == '__main__':
    sys.exit(main())
