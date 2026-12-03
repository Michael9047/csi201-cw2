#!/usr/bin/env python3
"""Pure-stdlib TCP helpers used by traffic_generator.py / experiment.py.

No third-party packages are required. Run on Mininet hosts via
    hX.cmd("python3 /path/to/tcp_tools.py <cmd> ...")

Commands:
    server <port>              -- accept + close connections forever
    client <host> <port> <sec> -- one persistent connection (normal TCP)
    attack <host> <port> <rate> <sec>
                               -- open ~<rate> new connections/sec (new flows)
"""
import socket
import sys
import threading
import time


def _handle(conn):
    """Read (and discard) until the peer closes, so a normal client can push
    sustained traffic while the server stays available for other connections."""
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(256)
    print("tcp_tools: server listening on %d" % port, flush=True)
    while True:
        try:
            conn, _ = s.accept()
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()
        except Exception:
            pass


def client(host, port, duration):
    """One persistent TCP connection held open for `duration` seconds."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect((host, port))
    start = time.time()
    sent = 0
    while time.time() - start < duration:
        try:
            s.sendall(b"x" * 1024)
            sent += 1024
            time.sleep(0.1)
        except Exception:
            break
    s.close()
    print("tcp_tools: client sent %d bytes in %ds" % (sent, duration), flush=True)


def attack(host, port, rate, duration):
    """Open ~`rate` distinct TCP connections per second for `duration` secs.

    Every connect() uses a fresh ephemeral source port, so each connection is
    a distinct TCP five-tuple -> a new flow that the controller observes.
    """
    deadline = time.time() + duration
    interval = 1.0 / max(float(rate), 1e-9)
    count = 0
    next_t = time.time()
    while time.time() < deadline:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((host, port))
            s.close()
            count += 1
        except Exception:
            pass
        next_t += interval
        sleep = next_t - time.time()
        if sleep > 0:
            time.sleep(sleep)
    eff = count / max(duration, 1e-9)
    print("tcp_tools: attack opened %d connections in %ds (%.2f conn/s)"
          % (count, duration, eff), flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: tcp_tools.py {server|client|attack} ...")
    cmd = sys.argv[1]
    if cmd == "server":
        server(int(sys.argv[2]))
    elif cmd == "client":
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    elif cmd == "attack":
        attack(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]))
    else:
        sys.exit("unknown command: %s" % cmd)
