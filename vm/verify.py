"""Environment smoke check, run with sudo in the VM's Codes directory.

Start ryu.app.simple_switch_13 for 'connectivity', or the coursework controller
and monitoring apps for 'policy'. This does not replace the five-run evaluation.
"""
import argparse
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path.cwd()))
from topology import build_net

parser = argparse.ArgumentParser()
parser.add_argument('mode', choices=['connectivity', 'policy'])
args = parser.parse_args()
net = build_net()
try:
    # Enforcing OF1.3 after bridge creation can trigger a reconnect/backoff.
    deadline = time.monotonic() + 20
    while not all(switch.connected() for switch in net.switches):
        if time.monotonic() >= deadline:
            raise RuntimeError(subprocess.check_output(
                ['ovs-vsctl', 'show'], text=True))
        time.sleep(0.5)
    print('NODES:', ' '.join(node.name for node in net.values()))
    for switch in net.switches:
        protocols = subprocess.check_output(
            ['ovs-vsctl', 'get', 'Bridge', switch.name, 'protocols'], text=True)
        assert 'OpenFlow13' in protocols, protocols
        assert switch.connected(), switch.name + ' controller disconnected'
    if args.mode == 'connectivity':
        loss = net.pingAll()
        assert loss == 0, 'pingall loss: %s%%' % loss
    else:
        for source, target, allowed in [('h1', 'h7', True),
                                        ('h6', 'h7', False),
                                        ('h6', 'h1', True)]:
            output = net.get(source).cmd(
                'ping -c 3 -W 1 ' + net.get(target).IP())
            print(source, '->', target, output, flush=True)
            received = ' 0 received' not in output and '100% packet loss' not in output
            assert received == allowed, source + ' -> ' + target
    print('ENVIRONMENT CHECK PASSED:', args.mode, flush=True)
finally:
    net.stop()
