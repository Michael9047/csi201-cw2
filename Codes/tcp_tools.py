#!/usr/bin/env python3
"""TCP server, paced payload client and paced distinct-connection generator."""
import argparse
import json
from pathlib import Path
import socket
import sys
import threading
import time

from common import positive, port_number


def _handle(conn):
    with conn:
        try:
            while conn.recv(65536):
                pass
        except OSError:
            pass


def server(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('0.0.0.0', port))
        listener.listen(256)
        print('tcp_tools: server listening on %d' % port, flush=True)
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()


def _wait(next_send, deadline):
    delay = min(next_send, deadline)-time.monotonic()
    if delay > 0:
        time.sleep(delay)


def client(host, port, duration, rate=10.0):
    """Send one 1024-byte application write per tick; rate is writes/second."""
    duration, rate = positive(duration), positive(rate)
    with socket.create_connection((host, port), timeout=min(5, duration)) as sock:
        sock.settimeout(min(2, duration))
        start = time.monotonic()
        deadline, next_send = start+duration, start
        sent = 0
        while time.monotonic() < deadline:
            sock.sendall(b'x'*1024)
            sent += 1024
            next_send = max(next_send+1.0/rate, time.monotonic())
            _wait(next_send, deadline)
    print('tcp_tools: client sent %d bytes in %gs (rate=%g writes/s)' %
          (sent, duration, rate), flush=True)
    return sent


def attack(host, port, rate, duration, start_file=None):
    """One fresh source socket per attempt; no catch-up bursts after a timeout."""
    duration, rate = positive(duration), positive(rate)
    start = time.monotonic()
    if start_file:
        path = Path(start_file)
        temp = path.with_suffix('.tmp')
        temp.write_text(json.dumps({'epoch':time.time(), 'monotonic':start}))
        temp.replace(path)
    deadline, next_send = start+duration, start
    attempts = successes = 0
    while time.monotonic() < deadline:
        attempts += 1
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(max(.001, min(.25, deadline-time.monotonic())))
                sock.connect((host, port))
                successes += 1
        except OSError:
            pass  # A mitigated connection is an expected failed attempt.
        next_send = max(next_send+1.0/rate, time.monotonic())
        _wait(next_send, deadline)
    print('tcp_tools: attack opened %d connections in %gs '
          '(attempts=%d, successful=%.2f conn/s, requested=%g attempts/s)' %
          (successes, duration, attempts, successes/duration, rate), flush=True)
    if successes == 0:
        raise RuntimeError('No TCP connection succeeded; verify destination and listener')
    return successes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    service = sub.add_parser('server')
    service.add_argument('port', type=port_number)
    for mode in ['client', 'attack']:
        command = sub.add_parser(mode)
        command.add_argument('host')
        command.add_argument('port', type=port_number)
        if mode == 'attack':
            command.add_argument('rate', type=positive)
        command.add_argument('duration', type=positive)
        if mode == 'client':
            command.add_argument('--rate', type=positive, default=10.0)
        else:
            command.add_argument('--start-file')
    args = parser.parse_args()
    try:
        if args.mode == 'server':
            server(args.port)
        elif args.mode == 'client':
            client(args.host, args.port, args.duration, args.rate)
        else:
            attack(args.host, args.port, args.rate, args.duration, args.start_file)
    except (OSError, RuntimeError, ValueError) as error:
        print('ERROR: '+str(error), file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
