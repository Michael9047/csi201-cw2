#!/usr/bin/env python3
"""Task 1 - Enterprise SDN Network Deployment (Mininet).

Deploys the Fig. 1 topology: c0 (remote controller), s1-s3 (OpenFlow 1.3)
and h1-h8, with the IP/MAC assignments from Table 1.

    sudo python3 topology.py            # deploy + drop into the Mininet CLI
    sudo python3 topology.py --pingall  # deploy + run pingall first
"""
import argparse
import subprocess
import time

from common import stop_process

from mininet.net import Mininet
from mininet.node import Host, RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

from config import CONTROLLER_IP, CONTROLLER_PORT, HOSTS, NET_PREFIX, OF13

# ---------------------------------------------------------------------------
# Fig. 1 wiring (confirmed):
#   s1 : Administration        (h1, h2)
#   s2 : Staff & Engineering   (h3, h4, h5)
#   s3 : Services & Guest      (h6, h7, h8)   [+ server h7, test host h8]
#   switch interconnect: s1 -- s2 -- s3  (linear)
# ---------------------------------------------------------------------------
HOST_TO_SWITCH = {
    "h1": "s1", "h2": "s1",
    "h3": "s2", "h4": "s2", "h5": "s2",
    "h6": "s3", "h7": "s3", "h8": "s3",
}
SWITCH_LINKS = [("s1", "s2"), ("s2", "s3")]
SWITCHES = ["s1", "s2", "s3"]


class EnterpriseNet(Mininet):
    def stop(self):
        for process in getattr(self, '_cw2_processes', []):
            stop_process(process)
        self._cw2_processes = []
        super().stop()


def build_net(ip=CONTROLLER_IP, port=CONTROLLER_PORT):
    """Start Mininet with the enterprise topology and return the live net."""
    setLogLevel("info")
    net = EnterpriseNet(
        topo=None,
        build=False,
        controller=None,
        autoSetMacs=False
    )
    try:
        c0 = net.addController(
            'c0', controller=RemoteController, ip=ip, port=port
        )
        for name, (host_ip, mac) in HOSTS.items():
            net.addHost(name, cls=Host, ip='%s/%d' % (host_ip, NET_PREFIX), mac=mac)
        for name in SWITCHES:
            net.addSwitch(
                name, cls=OVSKernelSwitch, protocols=OF13, failMode='secure'
            )
        for host, switch in HOST_TO_SWITCH.items():
            net.addLink(net.get(host), net.get(switch))
        for first, second in SWITCH_LINKS:
            net.addLink(net.get(first), net.get(second))

        net.build()
        c0.start()
        for switch in net.switches:
            switch.start([c0])
        deadline = time.monotonic()+20
        while time.monotonic() < deadline:
            ready = True
            for switch in net.switches:
                if not switch.connected():
                    ready = False
                    break
                rules = subprocess.check_output(
                    ['ovs-ofctl', '-O', OF13, 'dump-flows', switch.name],
                    universal_newlines=True, timeout=2)
                if 'priority=0' not in rules or 'CONTROLLER' not in rules:
                    ready = False
                    break
            if ready:
                info("*** NetGuardian topology ready (all switches OpenFlow 1.3)\n")
                return net
            time.sleep(.1)
        raise RuntimeError('Switches/table-miss did not become ready within 20 seconds')
    except Exception:
        net.stop()
        raise

def main():
    ap = argparse.ArgumentParser(description="Task 1 - enterprise SDN topology")
    ap.add_argument("--ip", default=CONTROLLER_IP, help="remote controller IP")
    ap.add_argument("--port", type=int, default=CONTROLLER_PORT, help="controller port")
    ap.add_argument("--pingall", action="store_true", help="run pingAll() after start")
    args = ap.parse_args()

    net = build_net(args.ip, args.port)
    try:
        if args.pingall and net.pingAll() != 0:
            raise RuntimeError('Topology connectivity check failed')
        CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
