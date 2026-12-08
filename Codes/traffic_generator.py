#!/usr/bin/env python3
"""ICMP packets/s and short TCP connection attempts/s, inside hosts or via Mininet."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

from common import host_command, ping_counts, positive, port_number, write_json
from config import (CONTROLLER_IP, CONTROLLER_PORT, SERVER_IP, HOSTS,
                    TCP_SERVER_PORT, DEFAULT_DURATION, DEFAULT_RATE,
                    DEFAULT_TCP_RATE, DEFAULT_ATTACK_RATE)

TCP_TOOLS = str(Path(__file__).resolve().with_name('tcp_tools.py'))
WORKER = str(Path(__file__).resolve())
TCP_PAYLOAD = b'Network traffic\n'


def destination(value):
    if value in HOSTS:
        return HOSTS[value][0]
    if value not in [ip for ip, _ in HOSTS.values()]:
        raise ValueError('destination must be a topology host name or one of its IPs')
    return value


def _pace(next_send, deadline):
    time.sleep(max(0, min(next_send, deadline)-time.monotonic()))


def _report(kind, count, successes, sent_bytes, start, rate):
    elapsed = time.monotonic()-start
    result = {'type':kind, 'attempts':count, 'successes':successes,
              'bytes':sent_bytes, 'elapsed_s':elapsed,
              'requested_rate':rate, 'actual_attempts_s':count/elapsed}
    print('TRAFFIC_RESULT '+json.dumps(result, sort_keys=True), flush=True)
    return result


def icmp_traffic(dst, rate, duration, count=None):
    rate, duration = positive(rate), positive(duration)
    interval = 1.0 / rate
    attempted = received = 0
    start = time.monotonic()
    deadline, next_send = start+duration, start
    while time.monotonic() < deadline and (count is None or attempted < count):
        reply = subprocess.run(
            ['ping', '-n', '-c', '1', '-W', '1', dst],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=2
        )
        sent, successful = ping_counts(reply.stdout)
        attempted += sent
        received += successful
        next_send = max(next_send+interval, time.monotonic())
        _pace(next_send, deadline)
    if count is None:
        _pace(deadline, deadline)
    print('%d packets transmitted, %d received' % (attempted, received), flush=True)
    result = _report('icmp', attempted, received, 0, start, rate)
    if not attempted or received != attempted:
        raise RuntimeError('ICMP experiment did not receive every requested probe')
    return result


def tcp_traffic(dst, port, rate, duration, start_file=None, *, allow_partial=False):
    rate, duration, port = positive(rate), positive(duration), port_number(port)
    interval = 1.0 / rate
    count = successes = sent_bytes = 0
    last_error = None
    start = time.monotonic()
    if start_file:
        write_json(start_file, {'epoch':time.time(), 'monotonic':start})
    deadline, next_send = start+duration, start
    while time.monotonic() < deadline:
        count += 1
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(max(.001, min(.25, deadline-time.monotonic())))
                sock.connect((dst, port))
                sock.sendall(TCP_PAYLOAD)
                successes += 1
                sent_bytes += len(TCP_PAYLOAD)
        except OSError as error:
            last_error = str(error)
        next_send = max(next_send+interval, time.monotonic())
        _pace(next_send, deadline)
    result = _report('tcp', count, successes, sent_bytes, start, rate)
    if count != successes:
        print('TCP failed attempts=%d last_error=%s' % (count-successes,last_error), flush=True)
    if not successes:
        raise RuntimeError('No TCP payload was sent; verify destination and listener')
    if not allow_partial and successes != count:
        raise RuntimeError('Normal TCP partial success: %d/%d sends' % (successes,count))
    return result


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
    if count is not None and count <= 0:
        raise ValueError('ICMP count must be positive')
    duration = positive(duration) if duration is not None else max(1, count*interval+2)
    command = ['python3', WORKER, '--in-host', '--type', 'icmp',
               '--dst', destination(dst_ip), '--rate', str(1/interval),
               '--duration', str(duration)]
    if count is not None:
        command += ['--count', str(count)]
    out = host_command(net.get(src), command, duration+4)
    sent, received = ping_counts(out)
    if not sent or sent != received or (count is not None and sent > count):
        raise RuntimeError('ICMP experiment lost probes:\n'+out)
    print(out, flush=True)
    return out


def _run_tcp(net, src, dst_ip, port, duration, rate, mode):
    duration, rate = positive(duration), positive(rate)
    dst_ip = destination(dst_ip)
    _start_server(net, port, dst_ip)
    out = host_command(net.get(src), ['python3', WORKER, '--in-host', '--type', mode,
        '--dst', dst_ip, '--port', str(port), '--duration', str(duration), '--rate', str(rate)], duration+4)
    print(out, flush=True)
    return out


def run_normal_tcp(net, src, dst_ip, port, duration, rate=DEFAULT_TCP_RATE):
    return _run_tcp(net, src, dst_ip, port, duration, rate, 'tcp')


def run_attack(net, src, dst_ip, port, rate, duration):
    return _run_tcp(net, src, dst_ip, port, duration, rate, 'attack')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', '--type', dest='mode', required=True,
                        choices=['icmp', 'tcp', 'attack'])
    parser.add_argument('--in-host', action='store_true', help='send only; do not create a network')
    parser.add_argument('--src', choices=sorted(HOSTS))
    parser.add_argument('--dst', type=destination, default=SERVER_IP)
    parser.add_argument('--port', type=port_number, default=TCP_SERVER_PORT)
    parser.add_argument('--rate', type=positive, help='ICMP packets/s or TCP connection attempts/s')
    parser.add_argument('--duration', type=positive, default=DEFAULT_DURATION)
    parser.add_argument('--count', type=int, help='optional ICMP packet cap')
    parser.add_argument('--start-file', help='write TCP start time for measurement')
    args = parser.parse_args()
    if args.count is not None and (args.count <= 0 or args.mode != 'icmp'):
        parser.error('--count must be positive and is only supported for ICMP')
    if args.in_host and args.src:
        parser.error('in-host source is the host running this command; omit --src')
    if args.start_file and (not args.in_host or args.mode == 'icmp'):
        parser.error('--start-file requires an in-host TCP experiment')
    rate = args.rate or {'icmp':DEFAULT_RATE, 'tcp':DEFAULT_TCP_RATE, 'attack':DEFAULT_ATTACK_RATE}[args.mode]
    src = args.src or ('h8' if args.mode == 'attack' else 'h1')
    net = None
    try:
        if args.in_host:
            if args.mode == 'icmp':
                icmp_traffic(args.dst, rate, args.duration, args.count)
            else:
                tcp_traffic(args.dst, args.port, rate, args.duration, args.start_file,
                            allow_partial=args.mode == 'attack')
        else:
            from topology import build_net
            net = build_net(CONTROLLER_IP, CONTROLLER_PORT)
            if args.mode == 'icmp':
                run_icmp(net, src, args.dst, args.count, 1.0/rate, args.duration)
            else:
                _run_tcp(net, src, args.dst, args.port, args.duration, rate, args.mode)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        print('ERROR: '+str(error), file=sys.stderr, flush=True)
        return 1
    finally:
        if net is not None:
            net.stop()
    return 0


if __name__ == '__main__':
    sys.exit(main())
