"""Mininet acceptance checks against the source snapshot in the working directory."""
import argparse
import csv
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path.cwd()))
from topology import build_net, HOST_TO_SWITCH, SWITCH_LINKS
from config import HOSTS, SERVER_IP
import traffic_generator as tg

args = argparse.ArgumentParser()
args.add_argument('mode', choices=['topology', 'policy', 'monitor', 'low', 'medium', 'high', 'mixed', 'mixed-high'])
mode = args.parse_args().mode
out = Path.cwd().parent
checks = []

def record(name, passed, detail):
    row = {'check': name, 'passed': bool(passed), 'detail': detail}
    checks.append(row)
    print(json.dumps(row, ensure_ascii=False), flush=True)

def flows(switch):
    return subprocess.check_output(['ovs-ofctl', '-O', 'OpenFlow13', 'dump-flows', switch], text=True)

def entries(switch):
    return [line for line in flows(switch).splitlines()
            if 'priority=' in line and not re.search(r'priority=0(?:,| )', line)]

def ping(host, dst, count=3):
    text = net.get(host).cmd('ping -n -c %d -i 0.2 -W 1 %s' % (count, dst))
    match = re.search(r'(\d+) packets transmitted, (\d+) received', text)
    return (int(match.group(1)), int(match.group(2)), text) if match else (0, 0, text)

def alert_rows():
    path = Path('security_events.csv')
    return list(csv.DictReader(path.open())) if path.exists() else []

net = build_net()
try:
    initial = [switch.connected() for switch in net.switches]
    record('build_net waits until every switch is ready', all(initial), initial)
    deadline = time.monotonic()+20
    while not all(s.connected() for s in net.switches) and time.monotonic()<deadline:
        time.sleep(.2)
    record('controller connected within 20 seconds', all(s.connected() for s in net.switches),
           subprocess.check_output(['ovs-vsctl', 'show'], text=True))
    if mode == 'topology':
        actual = {h.name: [h.IP(), h.MAC(), int(h.defaultIntf().prefixLen)] for h in net.hosts}
        record('Table 1 IP/MAC/prefix matches for all hosts',
               all(actual[h] == [ip, mac, 16] for h, (ip, mac) in HOSTS.items()), actual)
        actual_links = sorted(sorted([link.intf1.node.name, link.intf2.node.name]) for link in net.links)
        expected_links = sorted(sorted(pair) for pair in list(HOST_TO_SWITCH.items())+SWITCH_LINKS)
        record('Fig 1 links match exactly', actual_links == expected_links, actual_links)
        loss = net.pingAll()
        record('Task 1 all 56 directed probes succeed', loss == 0, {'loss_percent': loss})
        for s in net.switches:
            protocol = subprocess.check_output(['ovs-vsctl', 'get', 'Bridge', s.name, 'protocols'], text=True)
            record(s.name+' OpenFlow13 and forwarding entries', 'OpenFlow13' in protocol and len(entries(s.name))>0, flows(s.name))
    elif mode == 'policy':
        for host in ['h1','h2','h3','h4','h5']:
            sent, received, text = ping(host, SERVER_IP)
            record(host+' authorized to h7', sent==3 and received==3, text)
        sent, received, text = ping('h6', SERVER_IP)
        record('h6 to h7 fully blocked', sent==3 and received==0, text)
        rules = flows('s3')
        (out/'policy-before-expiry.txt').write_text(rules)
        policy = [line for line in rules.splitlines() if 'priority=30' in line and 'nw_src=10.0.3.31' in line]
        record('policy DROP visible with idle_timeout=5', any('actions=drop' in l and 'idle_timeout=5' in l for l in policy), policy)
        sent, received, text = ping('h6', '10.0.1.11')
        record('h6 to nonprotected h1 allowed', sent==3 and received==3, text)
        time.sleep(7)
        after = {s.name: flows(s.name) for s in net.switches}
        record('table-miss remains on all switches', all('priority=0' in text and 'CONTROLLER' in text for text in after.values()), after)
        record('tested IPv4 forwarding rules expire while idle',
               all(not any('priority=10' in line and 'nw_src=10.0.1.11' in line for line in text.splitlines()) for text in after.values()), after)
    elif mode == 'monitor':
        for s in net.switches:
            subprocess.check_call(['ovs-ofctl', '-O', 'OpenFlow13', 'add-flow', s.name,
                'cookie=0xa11d,priority=123,ip,nw_src=192.0.2.1,actions=drop'])
        time.sleep(10)
        samples = []
        for _ in range(3):
            actual = {str(i): len(entries('s'+str(i))) for i in [1,2,3]}
            rows = list(csv.DictReader(Path('monitoring.csv').open()))
            latest = {}
            for row in rows:
                latest[row['dpid']] = row
            samples.append({'actual_non_table_miss':actual, 'latest_csv':latest})
            time.sleep(2)
        record('CSV flow counts agree with actual active entries',
               all(all(int(sample['latest_csv'][i]['active_flows']) == n for i,n in sample['actual_non_table_miss'].items()) for sample in samples), samples)
        record('CSV records all required columns and three switches',
               set(latest)=={'1','2','3'} and all(k in latest['1'] for k in ['timestamp','dpid','flow_packets','flow_bytes','avg_flow_duration_s','active_flows','port_rx_bytes','port_tx_bytes']), list(latest['1']))
    else:
        rate = {'low':1, 'medium':12, 'high':50, 'mixed':12, 'mixed-high':50}[mode]
        duration = 6
        tg._start_server(net, 5001)
        if mode in ['mixed', 'mixed-high']:
            legit_log = (out/'legitimate-tcp.log').open('w')
            legitimate = net.get('h1').popen(['python3', tg.TCP_TOOLS, 'client', SERVER_IP, '5001', '8'], stdout=legit_log, stderr=subprocess.STDOUT)
            time.sleep(.2)
        start_rows = len(alert_rows())
        t0 = time.time()
        with (out/'attack.log').open('w') as log:
            attack = net.get('h8').popen(['python3', tg.TCP_TOOLS, 'attack', SERVER_IP, '5001', str(rate), str(duration)], stdout=log, stderr=subprocess.STDOUT)
            deadline = time.monotonic()+duration+3
            observed = []
            while time.monotonic()<deadline:
                observed = alert_rows()[start_rows:]
                if observed:
                    break
                time.sleep(.1)
            if mode in ['high', 'mixed-high']:
                record('high-rate h8 traffic triggers alert', bool(observed), observed)
                if observed:
                    details = {s.name: flows(s.name) for s in net.switches}
                    record('h8 mitigation DROP installed on switch', any('priority=40' in line and 'nw_src=10.0.3.99' in line and 'nw_dst=10.0.3.40' in line and 'actions=drop' in line for text in details.values() for line in text.splitlines()), details)
                    sent, received, text = ping('h8', SERVER_IP)
                    record('h8 completely blocked during mitigation', sent==3 and received==0, text)
                    sent, received, text = ping('h1', SERVER_IP)
                    record('legitimate h1 remains fully reachable', sent==3 and received==3, text)
                    expiry = float(observed[0]['mitigation_epoch'])+31
                    while time.time()<expiry:
                        time.sleep(min(1,expiry-time.time()))
                    sent, received, text = ping('h8', SERVER_IP)
                    record('h8 recovers after mitigation timeout', sent==3 and received==3, text)
            else:
                record('below-threshold %d conn/s does not alert'%rate, not observed,
                       {'configured_conn_s':rate, 'elapsed_s':time.time()-t0, 'alerts':observed})
                if mode == 'mixed' and observed:
                    record('protected h7 not misidentified as attacker', observed[0]['source_ip'] != SERVER_IP, observed)
                    record('chosen mitigation blocks h8 as intended', ping('h8', SERVER_IP)[1] == 0, flows('s3'))
            try:
                attack.wait(timeout=10)
            except subprocess.TimeoutExpired:
                attack.terminate()
                attack.wait(timeout=3)
        traffic = (out/'attack.log').read_text()
        print(traffic, flush=True)
        if mode in ['low','medium','mixed']:
            match = re.search(r'^TRAFFIC_RESULT (.+)$',traffic,re.MULTILINE)
            result = json.loads(match.group(1)) if match else {}
            record('below-threshold traffic actually sent',attack.returncode==0 and
                   result.get('successes',0)>0 and result.get('successes')==result.get('attempts'),result)
        if mode in ['mixed', 'mixed-high']:
            try:
                legitimate.wait(timeout=12)
            except subprocess.TimeoutExpired:
                legitimate.terminate()
                legitimate.wait(timeout=3)
            legit_log.close()
            text = (out/'legitimate-tcp.log').read_text()
            sent = re.search(r'^TRAFFIC_RESULT (.+)$', text, re.MULTILINE)
            payload = json.loads(sent.group(1)) if sent else {}
            record('concurrent legitimate TCP sends data without traceback', legitimate.returncode == 0 and payload.get('bytes',0) > 0 and payload.get('successes',0) == payload.get('attempts') and 'Traceback' not in text, text)
finally:
    net.stop()
    (out/'results.json').write_text(json.dumps(checks, ensure_ascii=False, indent=2))
