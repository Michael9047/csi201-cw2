#!/usr/bin/env python3
"""NetGuardian shared configuration.

Single source of truth for IPs, MACs, timeouts, thresholds, priorities and
output-file paths. Every module imports from here so that changing a value in
one place keeps the whole platform consistent.
"""
import os

# ---------------------------------------------------------------------------
# Controller / environment
# ---------------------------------------------------------------------------
CONTROLLER_IP   = "127.0.0.1"     # c0 (Ryu listens on the same host)
CONTROLLER_PORT = 6633            # Ryu default OpenFlow port
OF13            = "OpenFlow13"    # protocol string used by OVS
NET_PREFIX      = 16              # /16 subnet prefix for every host

# ---------------------------------------------------------------------------
# Host table (Table 1): host -> (IP, MAC)
# ---------------------------------------------------------------------------
HOSTS = {
    "h1": ("10.0.1.11", "00:00:00:00:01:11"),
    "h2": ("10.0.1.12", "00:00:00:00:01:12"),
    "h3": ("10.0.2.21", "00:00:00:00:02:11"),
    "h4": ("10.0.2.22", "00:00:00:00:02:12"),
    "h5": ("10.0.2.23", "00:00:00:00:02:13"),
    "h6": ("10.0.3.31", "00:00:00:00:03:11"),
    "h7": ("10.0.3.40", "00:00:00:00:03:20"),
    "h8": ("10.0.3.99", "00:00:00:00:03:99"),
}

# ---------------------------------------------------------------------------
# Logical roles (used by policy + IDS)
# ---------------------------------------------------------------------------
SERVER_IP = "10.0.3.40"      # h7 - protected Enterprise Server
GUEST_IP  = "10.0.3.31"      # h6 - policy Deny (Table 2)
TEST_IP   = "10.0.3.99"      # h8 - security test host (IDS attack source)

# ---------------------------------------------------------------------------
# Enterprise communication policy (Table 2)
#   Allow: everything by default; Guest (h6) -> h7 is explicitly denied.
# ---------------------------------------------------------------------------
ALLOWED_TO_SERVER = ["10.0.1.11", "10.0.1.12",      # Administrators h1, h2
                     "10.0.2.21", "10.0.2.22",      # Staff h3, h4
                     "10.0.2.23"]                   # Engineering h5
DENIED_TO_SERVER  = ["10.0.3.31"]                   # Guest h6 -> h7

# ---------------------------------------------------------------------------
# Timeouts / intervals / thresholds (all configurable)
# ---------------------------------------------------------------------------
IDLE_TIMEOUT       = 5        # sec; every dynamic flow entry (table-miss excluded)
MONITOR_INTERVAL   = 2        # sec; monitoring + detection interval
DETECT_THRESHOLD   = 20       # new flows per second; detection threshold
MITIGATION_TIMEOUT = 30       # sec; hard_timeout of the IDS DROP rule

# ---------------------------------------------------------------------------
# Traffic generation defaults
# ---------------------------------------------------------------------------
TCP_SERVER_PORT  = 5001       # TCP port that h7 listens on
DEFAULT_DURATION = 10         # sec; experiment duration
DEFAULT_RATE     = 20.0       # ICMP packets/s
DEFAULT_TCP_RATE = 5.0        # normal TCP connection attempts/s
DEFAULT_ATTACK_RATE = DETECT_THRESHOLD * 4.0

# ---------------------------------------------------------------------------
# Flow-table priorities (higher wins; critical for correctness)
# ---------------------------------------------------------------------------
P_TABLE_MISS  = 0             # table-miss -> CONTROLLER, never expires
P_L2_FORWARD  = 10            # L2 / per-flow forwarding (idle_timeout=5)
P_L3_DENY     = 30            # policy  h6 -> h7  DROP (idle_timeout=5)
P_IDS_DROP    = 40            # IDS mitigation h8 -> h7 DROP (hard_timeout)

# ---------------------------------------------------------------------------
# Output files (written next to this file regardless of the shell CWD)
# ---------------------------------------------------------------------------
BASE_DIR = os.environ.get("NETGUARDIAN_OUTPUT_DIR", os.path.dirname(os.path.abspath(__file__)))
os.makedirs(BASE_DIR, exist_ok=True)
MONITORING_CSV      = os.path.join(BASE_DIR, "monitoring.csv")
PORT_MONITORING_CSV = os.path.join(BASE_DIR, "port_monitoring.csv")
SECURITY_EVENTS_CSV = os.path.join(BASE_DIR, "security_events.csv")
RESULTS_CSV         = os.path.join(BASE_DIR, "results.csv")

CONTROLLER_STATE_JSON = os.path.join(BASE_DIR, "controller_state.json")
BARRIER_TIMEOUT = 3.0
STATS_TIMEOUT = 1.5
