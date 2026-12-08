#!/usr/bin/env python3
"""Task 5: strict functional acceptance and independently reset evaluation runs.

Start ryu-manager controller.py monitoring.py first. Every run rebuilds the
network and verifies the controller has cleared all per-topology IDS state.
"""
import argparse
import csv
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time
import uuid

from common import host_command, ping_counts, positive, stop_process, write_json
from config import (HOSTS, SERVER_IP, TEST_IP, CONTROLLER_IP, CONTROLLER_PORT,
                    TCP_SERVER_PORT, DETECT_THRESHOLD, MONITOR_INTERVAL,
                    MITIGATION_TIMEOUT, BARRIER_TIMEOUT, CONTROLLER_STATE_JSON,
                    SECURITY_EVENTS_CSV, MONITORING_CSV, RESULTS_CSV, PORT_MONITORING_CSV, P_IDS_DROP)
from topology import build_net
from traffic_generator import TCP_TOOLS, TCP_PAYLOAD, _start_server, run_icmp, run_normal_tcp

SWITCHES = ['s1','s2','s3']
RESULT_HEADER = ['run','avg_rtt_ms','active_openflow_flows','intrusion_detection_s','mitigation_response_s']


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_csv(path):
    if not Path(path).is_file():
        return []
    with open(path,newline='') as stream:
        return [row for row in csv.DictReader(stream) if None not in row.values()]


def controller_state():
    try:
        state = json.loads(Path(CONTROLLER_STATE_JSON).read_text())
        os.kill(int(state['pid']),0)
        return state
    except (OSError,ValueError,KeyError) as error:
        raise RuntimeError('A live project controller is required; start controller.py monitoring.py') from error


def wait_controller_idle(timeout=8):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        state = controller_state()
        if (not state['connected'] and not state['seen_tcp_flows'] and
                not state['pending_syn'] and not state['pending_mitigations'] and
                not state['mitigations']):
            return state
        time.sleep(.1)
    raise RuntimeError('Controller state did not reset after topology shutdown')


def ping_result(net, src, dst_ip, count=3, timeout=1):
    process = net.get(src).popen(['ping','-n','-c',str(count),'-i','.1','-W',str(timeout),dst_ip],
                               stdout=subprocess.PIPE,stderr=subprocess.STDOUT,universal_newlines=True)
    try:
        output,_ = process.communicate(timeout=count*(timeout+.1)+2)
    except subprocess.TimeoutExpired:
        stop_process(process)
        raise RuntimeError('Ping process exceeded its deadline')
    sent,received = ping_counts(output)
    _require(sent==count,'Ping did not send the requested number of probes')
    return sent,received,output


def ping_ok(net, src, dst_ip, count=3, timeout=1):
    sent,received,_ = ping_result(net,src,dst_ip,count,timeout)
    return sent==received


def ping_rtt(net, src, dst_ip, count=10):
    sent,received,output = ping_result(net,src,dst_ip,count)
    _require(sent==received,'RTT measurement lost probes')
    match = re.search(r'min/avg/max/mdev = [\d.]+/([\d.]+)/',output)
    _require(match is not None,'Cannot parse RTT statistics')
    result = float(match.group(1))
    _require(math.isfinite(result) and result>=0,'Invalid RTT measurement')
    return result


def flow_dump(net, switch):
    return host_command(net.get(switch), ['ovs-ofctl','-O','OpenFlow13','dump-flows',switch],3)


def count_active_flows(net):
    return sum(1 for switch in SWITCHES for line in flow_dump(net,switch).splitlines()
               if re.search(r'priority=(?!0(?:,|\s))\d+',line))


def drop_rule_present(net, src_ip, dst_ip=SERVER_IP, priority=P_IDS_DROP):
    patterns = [r'(?:^|[ ,])nw_src='+re.escape(src_ip)+r'(?:,|\s)',
                r'(?:^|[ ,])nw_dst='+re.escape(dst_ip)+r'(?:,|\s)',
                r'priority='+str(priority)+r'(?:,|\s)',r'actions=drop\s*$']
    return any(all(re.search(pattern,line) for pattern in patterns)
               for switch in SWITCHES for line in flow_dump(net,switch).splitlines())


def verify_mitigation(net):
    sent,received,_ = ping_result(net,'h8',SERVER_IP)
    return sent>0 and received==0, ping_ok(net,'h1',SERVER_IP), drop_rule_present(net,TEST_IP)


def run_attack_and_measure(net, rate, duration, timeout_extra=8):
    rate,duration = positive(rate),positive(duration)
    _start_server(net,TCP_SERVER_PORT)
    token = uuid.uuid4().hex
    output_root = Path(RESULTS_CSV).parent
    start_file = output_root/('attack-'+token+'.start.json')
    log_path = output_root/('attack-'+token+'.log')
    previous = len(read_csv(SECURITY_EVENTS_CSV))
    with log_path.open('w') as log:
        attack = net.get('h8').popen(['python3',TCP_TOOLS,'attack',SERVER_IP,str(TCP_SERVER_PORT),
            str(rate),str(duration),'--start-file',str(start_file)],stdout=log,stderr=subprocess.STDOUT)
    net._cw2_processes.append(attack)
    deadline = time.monotonic()+duration+timeout_extra+BARRIER_TIMEOUT
    while time.monotonic() < deadline:
        if start_file.exists():
            started = json.loads(start_file.read_text())
            for row in read_csv(SECURITY_EVENTS_CSV)[previous:]:
                if row.get('source_ip') != TEST_IP or float(row['alert_epoch']) < started['epoch']:
                    continue
                _require(row.get('status')=='MITIGATED','Mitigation failed: '+row.get('status','missing status'))
                confirmed = set(row['confirmed_switches'].split())
                _require(confirmed=={'1','2','3'},'Not all switches confirmed the blocking rules')
                detection = float(row['alert_monotonic'])-started['monotonic']
                mitigation = float(row['mitigation_response_s'])
                _require(detection>=0 and mitigation>0,'Invalid monotonic security timing')
                return {'detection':detection,'mitigation':mitigation,'finish_by':started['monotonic']+duration,
                        'alert':row,'process':attack,'log_path':str(log_path)}
        if attack.poll() not in [None,0]:
            raise RuntimeError('Traffic process failed:\n'+log_path.read_text())
        time.sleep(.05)
    stop_process(attack)
    raise RuntimeError('No confirmed security alert before timeout:\n'+log_path.read_text())


def run_attack_with_retry(net, rate, duration, retries=1):
    if retries != 1:
        raise ValueError('Retry from a new, independently reset run; do not reuse a failed trial')
    return run_attack_and_measure(net,rate,duration)


def finish_attack(result):
    try:
        remaining = max(0, result['finish_by'] - time.monotonic())
        code = result['process'].wait(timeout=remaining+3)
    except subprocess.TimeoutExpired:
        stop_process(result['process'])
        raise RuntimeError('Traffic process did not finish')
    _require(code==0,'Traffic process failed:\n'+Path(result['log_path']).read_text())


def wait_monitoring(start_epoch, timeout=2*MONITOR_INTERVAL+3):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        rows = read_csv(MONITORING_CSV)
        grouped = {}
        for row in rows:
            if datetime.fromisoformat(row['timestamp']).timestamp() < start_epoch:
                continue
            key = (row['session_id'],row['sample_id'])
            group = grouped.setdefault(key,{})
            _require(row['dpid'] not in group,'Duplicate switch in a monitoring sample')
            group[row['dpid']] = row
        for group in grouped.values():
            if set(group)=={'1','2','3'}:
                for row in group.values():
                    for field in ['active_flows','flow_packets','flow_bytes','avg_flow_duration_s',
                                  'interval_rx_bytes','interval_tx_bytes','interval_s']:
                        value = float(row[field])
                        _require(math.isfinite(value) and value>=0,'Invalid monitoring value: '+field)
                return group
        time.sleep(.1)
    raise RuntimeError('No fresh complete monitoring sample from all three switches')


def peak_sample(rows):
    """Largest simultaneous sample sum, including mitigation and recovery."""
    groups = {}
    _require(len({r['session_id'] for r in rows}) == 1, 'Expected one monitoring session')
    for row in rows:
        sample = groups.setdefault(int(row['sample_id']), {})
        switch = row['dpid']
        value = int(row['active_flows'])
        _require(switch not in sample and value >= 0, 'Invalid or duplicate switch count')
        sample[switch] = value
    _require(all(set(g) == {'1','2','3'} for g in groups.values()), 'Incomplete switch sample')
    return max(((sum(g.values()), i) for i,g in groups.items()), key=lambda pair:pair[0])


def verify_recovery(net, alert):
    # A workload longer than one ban may have triggered another confirmed rule.
    session = alert['session_id']
    deadline = time.monotonic()+MITIGATION_TIMEOUT+BARRIER_TIMEOUT+2*MONITOR_INTERVAL+5
    while time.monotonic() < deadline:
        events = [e for e in read_csv(SECURITY_EVENTS_CSV)
                  if e['session_id']==session and e['source_ip']==TEST_IP
                  and float(e['alert_epoch'])>=float(alert['alert_epoch'])]
        _require(events and all(e['status']=='MITIGATED' for e in events),'Missing or failed mitigation')
        expiry = float(events[-1]['mitigation_monotonic'])+MITIGATION_TIMEOUT
        if time.monotonic() >= expiry and not drop_rule_present(net,TEST_IP):
            _require(ping_ok(net,'h8',SERVER_IP),'h8 did not recover after mitigation timeout')
            print('RECOVERY PASS: DROP expired and h8 reached h7',flush=True)
            return
        time.sleep(.25)
    raise RuntimeError('Mitigation DROP did not expire')


def functional_verify(net, attack_rate=None, duration=5):
    print('FUNCTIONAL VERIFICATION (strict acceptance)',flush=True)
    started = time.time()
    for host,(ip,mac) in HOSTS.items():
        _require(net.get(host).IP()==ip and net.get(host).MAC()==mac,'Host configuration mismatch: '+host)
    for host in ['h1','h2','h3','h4','h5']:
        _require(ping_ok(net,host,SERVER_IP),'Authorized host cannot reach h7: '+host)
    sent,received,_ = ping_result(net,'h6',SERVER_IP)
    _require(sent>0 and received==0,'Guest traffic was not completely blocked')
    _require(ping_ok(net,'h6',HOSTS['h1'][0]),'Guest cannot reach an unprotected host')
    print('[1-3] host configuration, learning, policies: PASS',flush=True)
    _require(count_active_flows(net)>0,'No installed non-table-miss rules')
    run_icmp(net,'h1',SERVER_IP,count=3)
    run_normal_tcp(net,'h1',SERVER_IP,TCP_SERVER_PORT,1,rate=10)
    wait_monitoring(started)
    print('[4] ICMP, normal TCP and complete flow/port CSV sample: PASS',flush=True)
    before = len(read_csv(SECURITY_EVENTS_CSV))
    run_normal_tcp(net,'h8',SERVER_IP,TCP_SERVER_PORT,2*MONITOR_INTERVAL+1,rate=1)
    time.sleep(MONITOR_INTERVAL+.2)
    _require(len(read_csv(SECURITY_EVENTS_CSV))==before,'Low-rate traffic triggered an alert')
    result = run_attack_with_retry(net,attack_rate or DETECT_THRESHOLD*4,duration)
    _require(all(verify_mitigation(net)),'Blocking rule, blocked h8 or legitimate communication check failed')
    finish_attack(result)
    print('[5] detection, confirmed DROP and legitimate communication: PASS',flush=True)
    verify_recovery(net,result['alert'])
    print('[6] timeout-based recovery: PASS',flush=True)
    return True


def _mean(values):
    if not values or any(value is None or not math.isfinite(float(value)) for value in values):
        raise ValueError('Every reported run must have finite valid measurements')
    return statistics.mean(values)


def _archive_csv(source, target, start_row, last_sample=None):
    rows = read_csv(source)[start_row:]
    if last_sample is not None:
        rows = [r for r in rows if int(r['sample_id']) <= last_sample]
    _require(bool(rows),'No evidence rows to archive: '+source)
    with open(source,newline='') as stream:
        header = next(csv.reader(stream))
    with open(target,'w',newline='') as stream:
        writer = csv.DictWriter(stream,fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


def run_evaluation(runs=5, attack_rate=None, duration=5):
    rate = positive(attack_rate or DETECT_THRESHOLD*4)
    _require(runs>0,'Run count must be positive')
    rows = []
    batch = datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]
    batch_dir = Path(RESULTS_CSV).parent/'runs'/batch
    batch_dir.mkdir(parents=True)
    print('INDEPENDENT PERFORMANCE RUNS: '+str(batch_dir),flush=True)
    for number in range(1,runs+1):
        directory = batch_dir/('run-%02d'%number)
        directory.mkdir()
        metadata = {'run':number,'run_id':batch+'/'+str(number),'status':'STARTED',
                    'rate':rate,'duration':duration,'threshold':DETECT_THRESHOLD,
                    'monitor_interval':MONITOR_INTERVAL,
                    'traffic_model':'short TCP connections with one payload per attempt',
                    'rate_unit':'connection attempts/s','payload_bytes':len(TCP_PAYLOAD),
                    'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in Path(__file__).parent.glob('*.py')}}
        net = None
        try:
            before_state = wait_controller_idle()
            before_monitor = len(read_csv(MONITORING_CSV))
            before_ports = len(read_csv(PORT_MONITORING_CSV))
            before_security = len(read_csv(SECURITY_EVENTS_CSV))
            net = build_net(CONTROLLER_IP,CONTROLLER_PORT)
            state = controller_state()
            _require(state['session_id']>before_state['session_id'],'Controller reused the previous topology session')
            metadata['session_id'] = state['session_id']
            _require(ping_ok(net,'h1',SERVER_IP),'Warm-up failed')
            rtt = ping_rtt(net,'h1',SERVER_IP)
            normal = run_normal_tcp(net,'h1',SERVER_IP,TCP_SERVER_PORT,2)
            (directory/'normal.log').write_text(normal)
            measured = run_attack_with_retry(net,rate,duration)
            _require(all(verify_mitigation(net)),'Independent run failed mitigation acceptance')
            finish_attack(measured)
            verify_recovery(net,measured['alert'])
            # Seal both traces at the first complete poll after the recovery probe.
            final_group = wait_monitoring(time.time())
            last = int(final_group['1']['sample_id'])
            _archive_csv(MONITORING_CSV,directory/'monitoring.csv',before_monitor,last)
            _archive_csv(PORT_MONITORING_CSV,directory/'port_monitoring.csv',before_ports,last)
            _archive_csv(SECURITY_EVENTS_CSV,directory/'security_events.csv',before_security)
            samples = read_csv(directory/'monitoring.csv')
            peak, peak_id = peak_sample(samples)
            metadata.update(recovered=True, peak_sample_id=peak_id, last_sample_id=last,
                flow_metric='Maximum sum of non-table-miss entries across complete polls through recovery')
            from plotting import plot_monitoring
            plot_monitoring(str(directory/'monitoring.csv'),str(directory/'active_flows.png'),str(directory/'traffic_volume.png'))
            row = [number,rtt,peak,measured['detection'],measured['mitigation']]
            _require(all(math.isfinite(float(value)) and value>=0 for value in row),'Nonfinite performance value')
            rows.append(row)
            shutil_log = Path(measured['log_path']).read_text()
            (directory/'attack.log').write_text(shutil_log)
            metadata.update(status='PASS',metrics=dict(zip(RESULT_HEADER,row)))
            print('RUN %d PASS RTT=%.6fms flows=%d detection=%.9fs mitigation=%.9fs'%tuple(row),flush=True)
        except Exception as error:
            metadata.update(status='FAIL',error=str(error))
            raise
        finally:
            if net is not None:
                net.stop()
            try:
                metadata['reset_state'] = wait_controller_idle()
            except RuntimeError as error:
                metadata.update(status='FAIL',reset_error=str(error))
                write_json(directory/'metadata.json',metadata)
                raise
            write_json(directory/'metadata.json',metadata)
    average = ['average']+[_mean([row[index] for row in rows]) for index in range(1,len(RESULT_HEADER))]
    for target in [batch_dir/'results.csv',Path(RESULTS_CSV)]:
        with target.open('w',newline='') as stream:
            writer = csv.writer(stream)
            writer.writerow(RESULT_HEADER)
            writer.writerows(rows+[average])
    print('RESULTS: '+str(batch_dir/'results.csv'),flush=True)
    print('AVERAGE: '+repr(average),flush=True)
    return rows,average


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runs',type=int,default=5)
    parser.add_argument('--rate',type=positive)
    parser.add_argument('--duration',type=positive,default=5)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--functional-only',action='store_true')
    mode.add_argument('--eval-only',action='store_true')
    args = parser.parse_args()
    if args.runs<=0:
        parser.error('--runs must be positive')
    try:
        if not args.eval_only:
            wait_controller_idle()
            net = build_net(CONTROLLER_IP,CONTROLLER_PORT)
            try:
                functional_verify(net,args.rate,args.duration)
            finally:
                net.stop()
            wait_controller_idle()
        if not args.functional_only:
            run_evaluation(args.runs,args.rate,args.duration)
    except (RuntimeError,ValueError,OSError) as error:
        print('FAIL: '+str(error),file=sys.stderr,flush=True)
        return 1
    return 0


if __name__=='__main__':
    sys.exit(main())
