#!/usr/bin/env python3
"""TCP listener and compatible entry points for the shared short-connection worker."""
import argparse
import socket
import sys
import threading

from common import positive, port_number
from config import DEFAULT_TCP_RATE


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


def client(host, port, duration, rate=DEFAULT_TCP_RATE):
    from traffic_generator import tcp_traffic
    return tcp_traffic(host, port, rate, duration)


def attack(host, port, rate, duration, start_file=None):
    from traffic_generator import tcp_traffic
    return tcp_traffic(host, port, rate, duration, start_file, allow_partial=True)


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
            command.add_argument('--rate', type=positive, default=DEFAULT_TCP_RATE)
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
