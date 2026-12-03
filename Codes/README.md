# NetGuardian — CSI201 Coursework II (Codes)

Enterprise SDN Management Platform. Python 3 + Mininet + Open vSwitch +
OpenFlow 1.3 + Ryu. No third-party packages required.

## Files

| File | Task | Purpose |
|---|---|---|
| `config.py` | — | Shared IP/MAC, timeouts, thresholds, priorities, output paths |
| `topology.py` | 1 | Deploy Fig. 1 topology (c0, s1–s3, h1–h8) with OpenFlow 1.3 |
| `controller.py` | 2 + 4 | L2 learning switch + L3 policy + intrusion detection + mitigation |
| `monitoring.py` | 3 | Flow/port statistics → CSV → two labelled graphs |
| `traffic_generator.py` | 3 | ICMP / normal TCP / controlled high-rate TCP |
| `tcp_tools.py` | 3/4 | stdlib TCP server/client/attack helper |
| `experiment.py` | 5 | Integration + one functional pass + 5-run evaluation |

## Run book (all commands from inside `Codes/`)

```bash
# Terminal A — start the controller + monitoring (keep running)
ryu-manager controller.py monitoring.py

# Terminal B — deploy topology / interact
sudo python3 topology.py --pingall
#   mininet> nodes | net | dump | pingall

# Terminal C — traffic (one at a time; controller must be up)
sudo python3 traffic_generator.py --mode icmp
sudo python3 traffic_generator.py --mode tcp   --src h1 --rate 10 --duration 10 --port 5001
sudo python3 traffic_generator.py --mode attack --src h8 --rate 50 --duration 10 --port 5001

# Terminal D — evidence (while rules are active)
ovs-ofctl -O OpenFlow13 dump-flows s1
ovs-ofctl -O OpenFlow13 dump-flows s2
ovs-ofctl -O OpenFlow13 dump-flows s3
ovs-ofctl -O OpenFlow13 dump-ports s3
ovs-vsctl list Bridge s1 | grep protocols      # => OpenFlow13

# Terminal B — Task 5 integration + evaluation (controller still running)
sudo python3 experiment.py --runs 5

# After a monitoring run, generate the two graphs
python3 monitoring.py --plot monitoring.csv
```

## Outputs

- `monitoring.csv`       — per-interval flow + port statistics
- `security_events.csv`  — IDS alerts (timestamp, source IP, rate, threshold)
- `results.csv`          — 5 runs x 4 metrics + averages
- `active_flows.png`     — active OpenFlow flows over time
- `traffic_volume.png`   — traffic volume over time

## Flow-table priorities

```
40  IDS mitigation DROP   ipv4 src=h8 dst=h7   hard_timeout=30
30  policy DROP           ipv4 src=h6 dst=h7   idle_timeout=5
10  L2/per-flow forward   (learned match)      idle_timeout=5
 0  table-miss -> CONTROLLER                   never expires
```

## Notes / gotchas

1. The controller must be running *before* the switches connect, otherwise
   `pingall` will show loss (no flows). Start Terminal A first.
2. `experiment.py` waits `MITIGATION_TIMEOUT + 2s` between runs so the
   previous DROP rule expires and h8 is restored before the next run.
3. Graphs require `matplotlib` in the VM (`python3 -c "import matplotlib"`).
   If it is missing, use the CSV with gnuplot instead (the two columns you
   need are `active_flows` and `flow_bytes`).
4. Detection is *new-flow based*: the attack opens many distinct TCP
   connections/sec (distinct source ports → distinct five-tuples), not one
   fat bandwidth pipe.
