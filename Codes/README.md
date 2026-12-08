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
sudo python3 traffic_generator.py --mode tcp --src h1 --dst h7 --rate 5 --duration 5 --port 5001
sudo python3 traffic_generator.py --mode attack --src h8 --dst h7 --rate 50 --duration 6
sudo python3 experiment.py --functional-only
sudo python3 experiment.py --eval-only --runs 5
```

The lines under Terminal B are alternatives or sequential experiments, not concurrent
commands. Task 1 all-host reachability uses `ryu.app.simple_switch_13` instead of
the policy controller, because h6→h7 is intentionally denied by the project.

`--rate` means ICMP packets/s or TCP connection attempts/s in both normal and
high-rate modes. Each TCP attempt connects, sends `Network traffic\n`, and closes.
Normal TCP defaults to 5 attempts/s; attack mode defaults to 80 attempts/s.
`TRAFFIC_RESULT` records attempts, successes, payload bytes and actual attempts/s. Positive fractional values are supported. `--dst` accepts a
known host name or its assigned IP; the TCP listener is placed on that selected host.

Monitoring outputs the complete per-switch `monitoring.csv`, a separate per-port
`port_monitoring.csv`, and `active_flows.png` / `traffic_volume.png`. Port rates use
RX+TX counter differences; the required volume graph uses RX bytes per interval,
not bps. Graphs show each switch against elapsed seconds and separate sessions:

```bash
python3 monitoring.py --plot monitoring.csv
```

`plotting.py` exposes the Python plotting function used by monitoring and experiment. Security evidence is in
`security_events.csv`; only `status=MITIGATED` rows have completed confirmations.
FAILED rows have no mitigation completion time. Old incompatible CSV schemas are
preserved under a `.legacy-<timestamp>.csv` name.

Normal TCP requires every attempted send to succeed. The high-rate mode tolerates
partial failures during mitigation but still fails if nothing was sent. A successful
send describes the local socket. ICMP count caps the number of probes within the
duration. A lost reply fails the test.

Each quantitative trial checks normal TCP, selective blocking and natural recovery.
The active entry metric is the maximum sum across the three switches at one complete
poll, through recovery. See peak_sample_id in metadata.json. The per-run directory
contains both monitoring CSVs, the security log, both traffic logs and plots.
The results CSV stores RTT in milliseconds and both response times in seconds.

Priority and timeout definitions

| Priority | Purpose | Timeout |
|---|---|---|
| 0 | table-miss → controller | persistent |
| 10 | learned per-flow forwarding | idle=5s |
| 30 | h6→h7 policy DROP | idle=5s |
| 40 | detected source→h7 mitigation DROP | hard=30s |

Mitigation uses a hard timeout so it lasts through idle periods; it is distinct
from ordinary learned/policy rules. Each performance run reconstructs the topology,
checks that controller state reset, and stores independent evidence in `runs/`.

Classroom-style host execution in an already running Mininet CLI:

```bash
# The topology directory must be accessible inside the host namespace.
h7 python3 tcp_tools.py server 5001 > /tmp/cw2-manual-server.log 2>&1 &
h1 python3 traffic_generator.py --in-host --type tcp --dst h7 --rate 5 --duration 5
h8 python3 traffic_generator.py --in-host --type attack --dst h7 --rate 50 --duration 6
h1 python3 traffic_generator.py --in-host --type icmp --dst h7 --rate 5 --duration 3
```

`--in-host` never creates a topology or starts a listener. The existing standalone
`--mode` entry still creates and cleans up one network and starts the chosen TCP
listener. `tcp_tools.py client/attack` are compatibility wrappers around the same
TCP worker, with no second traffic-generation loop. Stop a manually started server
before reusing its port. Source mapping is documented in `../CLASSROOM_CODE_SOURCES.md`.
