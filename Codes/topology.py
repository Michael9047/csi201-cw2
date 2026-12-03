#!/usr/bin/env python3
"""Task 1 - Enterprise SDN Network Deployment (Mininet).

Deploys the Fig. 1 topology: c0 (remote controller), s1-s3 (OpenFlow 1.3)
and h1-h8, with the IP/MAC assignments from Table 1.

    sudo python3 topology.py            # deploy + drop into the Mininet CLI
    sudo python3 topology.py --pingall  # deploy + run pingall first
"""
import argparse

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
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


class OF13Switch(OVSSwitch):
    """OVS switch pinned to OpenFlow 1.3 (class-level, applied at startup)."""
    protocols = OF13


class EnterpriseTopo(Topo):
    def build(self):
        for s in SWITCHES:
            self.addSwitch(s)
        for h, s in HOST_TO_SWITCH.items():
            self.addHost(h)
            self.addLink(h, s)
        for a, b in SWITCH_LINKS:
            self.addLink(a, b)


def build_net(ip=CONTROLLER_IP, port=CONTROLLER_PORT):
    """Start Mininet with the enterprise topology and return the live net."""
    setLogLevel("info")
    topo = EnterpriseTopo()
    net = Mininet(topo=topo,
                  controller=lambda name: RemoteController(name, ip=ip, port=port),
                  switch=OF13Switch,
                  autoSetMacs=False)
    net.start()

    # Assign the fixed IP and MAC from Table 1.
    for h, (ip_addr, mac) in HOSTS.items():
        node = net.get(h)
        node.setMAC(mac)
        node.setIP(ip_addr, prefixLen=NET_PREFIX)

    # Double-guard: force the OVS bridges to OpenFlow 1.3.
    for s in SWITCHES:
        net.get(s).cmd("ovs-vsctl set Bridge %s protocols=%s" % (s, OF13))

    info("*** NetGuardian enterprise topology deployed (OpenFlow 1.3)\n")
    return net


def main():
    ap = argparse.ArgumentParser(description="Task 1 - enterprise SDN topology")
    ap.add_argument("--ip", default=CONTROLLER_IP, help="remote controller IP")
    ap.add_argument("--port", type=int, default=CONTROLLER_PORT, help="controller port")
    ap.add_argument("--pingall", action="store_true", help="run pingAll() after start")
    args = ap.parse_args()

    net = build_net(args.ip, args.port)
    if args.pingall:
        net.pingAll()
    CLI(net)          # let the user run nodes/net/dump/pingall interactively
    net.stop()


if __name__ == "__main__":
    main()
