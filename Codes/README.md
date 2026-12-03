# NetGuardian — CSI201 Coursework II

See [the repository README](../README.md) for the module map, measurement definitions,
local setup, version history and acceptance workflow. Requirements: Python 3,
Mininet, Open vSwitch, Ryu and matplotlib.

Run commands from this directory. Start the controller before the network:

```bash
# Terminal A (activate the local Ryu venv first)
ryu-manager --ofp-tcp-listen-port 6633 controller.py monitoring.py

# Terminal B: select ONE topology owner
sudo python3 topology.py
sudo python3 traffic_generator.py --mode icmp --src h1 --dst h7 --rate 5 --duration 3
sudo python3 traffic_generator.py --mode tcp --src h1 --dst h7 --rate 20 --duration 5 --port 5001
sudo python3 traffic_generator.py --mode attack --src h8 --dst h7 --rate 50 --duration 6
sudo python3 experiment.py --functional-only
sudo python3 experiment.py --eval-only --runs 5
```

The lines under Terminal B are alternatives or sequential experiments, not concurrent
commands. Task 1 all-host reachability uses `ryu.app.simple_switch_13` instead of
the policy controller, because h6→h7 is intentionally denied by the project.

`--rate` means ICMP packets/s, TCP 1024-byte application writes/s, or distinct TCP
connection attempts/s. Positive fractional values are supported. `--dst` accepts a
known host name or its assigned IP; the TCP listener is placed on that selected host.

Monitoring outputs `monitoring.csv`, `active_flows.png` and `traffic_volume.png`:

```bash
python3 monitoring.py --plot monitoring.csv
```

`plotting.py` exposes the Python plotting function used by monitoring and experiment. Security evidence is in
`security_events.csv`; only `status=MITIGATED` rows have completed confirmations.
FAILED rows have no mitigation completion time. Old incompatible CSV schemas are
preserved under a `.legacy-<timestamp>.csv` name.

Priority/timeout definitions:

| Priority | Purpose | Timeout |
|---|---|---|
| 0 | table-miss → controller | persistent |
| 10 | learned per-flow forwarding | idle=5s |
| 30 | h6→h7 policy DROP | idle=5s |
| 40 | detected source→h7 mitigation DROP | hard=30s |

Mitigation uses a hard timeout so it lasts through idle periods; it is distinct
from ordinary learned/policy rules. Each performance run reconstructs the topology,
checks that controller state reset, and stores independent evidence in `runs/`.
