#!/usr/bin/env python3
"""Run stages 3-5 inside the CW2 Ubuntu VM. Does not change implementation.

Mac: limactl shell cw2 python3 /mnt/cw2/vm/validate.py
Exit 0: every acceptance check passed. Exit 1: checks completed with failures.
Each invocation creates a new source snapshot and evidence directory.
"""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time

PROJECT = Path(__file__).resolve().parent.parent
HARNESS = PROJECT/'vm/validation'
# Prefer an explicit Ryu environment. The classroom image may install Ryu system-wide.
legacy = Path.home()/'cw2-env/venv/bin'
RYU = os.environ.get('NG_RYU_MANAGER') or shutil.which('ryu-manager') or str(legacy/'ryu-manager')
bin_dir = Path(RYU).parent
RYU_PYTHON = os.environ.get('NG_RYU_PYTHON') or str(
    next((bin_dir/name for name in ('python','python3') if (bin_dir/name).is_file()),sys.executable))
STAMP = datetime.now().strftime('%Y%m%d-%H%M%S-%f')
ROOT = Path.home()/('cw2-validation-'+STAMP)
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
checks = []


def check(stage, name, passed, detail):
    row = dict(stage=stage, check=name, passed=bool(passed), detail=detail)
    checks.append(row)
    print(('PASS' if passed else 'FAIL')+' ['+str(stage)+'] '+name, flush=True)


def run(command, cwd, log, timeout):
    started = time.monotonic()
    with log.open('w') as stream:
        try:
            process = subprocess.Popen(command, cwd=cwd, stdout=stream,
                                       stderr=subprocess.STDOUT, env=ENV,
                                       start_new_session=True)
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            code = 124
            # A sudo parent can leave its root-owned children behind if only
            # that parent is killed. Target this command's dedicated group.
            subprocess.run(['sudo', '-n', 'kill', '-TERM', '--', '-'+str(process.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=5)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                subprocess.run(['sudo', '-n', 'kill', '-KILL', '--', '-'+str(process.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=5)
                process.wait(timeout=3)
            stream.write('\nVALIDATION TIMEOUT\n')
    elapsed = time.monotonic()-started
    log.with_suffix('.status.json').write_text(json.dumps(dict(command=[str(x) for x in command], process_group=process.pid, returncode=code, elapsed_s=elapsed), indent=2))
    return code, elapsed, log.read_text(errors='replace')


def snapshot(name):
    directory = ROOT/name
    codes = directory/'Codes'
    codes.mkdir(parents=True)
    for path in (ROOT/'source').glob('*.py'):
        shutil.copyfile(path, codes/path.name)
    return directory, codes


def cleanup(directory, controller):
    if controller is not None:
        controller.terminate()
        try:
            controller.wait(timeout=5)
        except subprocess.TimeoutExpired:
            controller.kill()
            controller.wait(timeout=5)
    run(['sudo', '-n', 'mn', '-c'], directory, directory/'cleanup.log', 20)


def with_controller(name, apps, callback):
    directory, codes = snapshot(name)
    controller = None
    try:
        with (directory/'controller.log').open('w') as log:
            controller = subprocess.Popen([RYU, '--ofp-tcp-listen-port', '6633', *apps], cwd=codes, stdout=log, stderr=subprocess.STDOUT, env=ENV)
            deadline = time.monotonic()+12
            while True:
                if controller.poll() is not None:
                    raise RuntimeError('Controller exited: '+(directory/'controller.log').read_text())
                try:
                    with socket.create_connection(('127.0.0.1', 6633), timeout=.3):
                        break
                except OSError:
                    if time.monotonic()>deadline:
                        raise RuntimeError('Controller did not listen within 12 seconds')
                    time.sleep(.2)
            return callback(directory, codes)
    finally:
        cleanup(directory, controller)


def client_output(text):
    found = re.search(r'^TRAFFIC_RESULT (.+)$', text, re.MULTILINE)
    return json.loads(found.group(1)) if found else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stages', type=int, nargs='+', choices=[3,4,5], default=[3,4,5])
    parser.add_argument('--performance-runs',type=int,default=0)
    parser.add_argument('--modes', nargs='+', default=['topology','policy','monitor','low','medium','high','mixed','mixed-high'])
    selection = parser.parse_args()
    if not sys.platform.startswith('linux'):
        raise SystemExit('Run inside Ubuntu: limactl shell cw2 python3 /mnt/cw2/vm/validate.py')
    if subprocess.check_output(['sudo','-n','ovs-vsctl','list-br'], text=True).strip():
        raise SystemExit('Existing OVS topology detected; finish it before validation.')
    for port in [6633,6653]:
        with socket.socket() as sock:
            if sock.connect_ex(('127.0.0.1',port))==0:
                raise SystemExit('A controller is already listening on '+str(port))
    ROOT.mkdir()
    frozen=ROOT/'source'
    frozen.mkdir()
    for path in (PROJECT/'Codes').glob('*.py'):
        shutil.copyfile(path,frozen/path.name)
    meta = {'started_utc':datetime.now(timezone.utc).isoformat(), 'source':str(PROJECT/'Codes'),
            'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(frozen.glob('*.py'))}}
    (ROOT/'metadata.json').write_text(json.dumps(meta,indent=2))
    print('EVIDENCE='+str(ROOT),flush=True)

    # Stage 3: real CLI entries, each with its own controller and topology.
    definitions = [
        ('icmp-destination', ['--mode','icmp','--src','h2','--dst','10.0.2.23','--count','5'], 25),
        ('tcp-rate1', ['--mode','tcp','--src','h1','--rate','1','--duration','3'], 25),
        ('tcp-rate100', ['--mode','tcp','--src','h1','--dst','h5','--rate','100','--duration','3'], 25),
        ('tcp-duration2-port5002', ['--mode','tcp','--src','h1','--port','5002','--duration','2'], 25),
        ('tcp-duration4-port5002', ['--mode','tcp','--src','h1','--port','5002','--duration','4'], 25),
        ('tcp-other-destination', ['--mode','tcp','--src','h1','--dst','10.0.2.23','--duration','2'], 25),
        ('tcp-unreachable', ['--mode','tcp','--src','h6','--dst','h7','--duration','1'], 25),
        ('icmp-cap', ['--mode','icmp','--src','h1','--dst','h7','--duration','.6','--rate','2','--count','5'],25),
        ('tcp-invalid', ['--mode','tcp','--src','h1','--dst','10.99.0.1','--duration','1'], 25),
        ('attack-fractional', ['--mode','attack','--src','h8','--rate','0.5','--duration','1'], 15),
    ]
    outputs = {}
    for name, arguments, limit in (definitions if 3 in selection.stages else []):
        print('RUN '+name,flush=True)
        def exercise(directory, codes):
            result = run(['sudo','-n','env','PYTHONDONTWRITEBYTECODE=1','python3','-u','traffic_generator.py',*arguments], codes,directory/'cli.log',limit)
            outputs[name] = result
            code, elapsed, text = result
            if name=='tcp-unreachable':
                check(4,'unreachable child failure returns nonzero without hanging',code==1 and 'Host command failed' in text and (client_output(text) or {}).get('successes')==0,{'code':code,'elapsed_s':elapsed})
            elif name=='tcp-invalid':
                check(4,'invalid destination rejected before deployment',code==2 and 'invalid destination' in text,text)
            elif name=='icmp-cap':
                data=client_output(text) or {}
                check(3,'ICMP duration may end before the count cap',code==0 and 0<data.get('attempts',0)<5 and data.get('successes')==data.get('attempts'),data)
            elif name=='icmp-destination':
                found = re.search(r'(\d+) packets transmitted, (\d+) received',text)
                check(3,'ICMP selected source and destination work',code==0 and found and found.groups()==('5','5'),{'code':code,'log':str(directory/'cli.log')})
            elif name=='attack-fractional':
                check(3,'fractional rate terminates within bounded experiment duration',code==0 and elapsed<12 and client_output(text) is not None,{'code':code,'elapsed_s':elapsed})
            else:
                check(3,name+' successfully transmits',code==0 and client_output(text) is not None and 'Traceback' not in text,{'code':code,'client':client_output(text)})
        try:
            with_controller('stage3-'+name,['controller.py','monitoring.py'],exercise)
        except Exception as error:
            check(3,name+' harness completed',False,str(error))
    if 3 in selection.stages:
        lo = client_output(outputs.get('tcp-rate1',(None,None,''))[2])
        hi = client_output(outputs.get('tcp-rate100',(None,None,''))[2])
        check(3,'TCP requested rate changes actual short-connection attempts and bytes',bool(lo and hi) and hi['attempts']>5*lo['attempts'] and hi['bytes']>5*lo['bytes'],{'rate1':lo,'rate100':hi})
        two = client_output(outputs.get('tcp-duration2-port5002',(None,None,''))[2])
        four = client_output(outputs.get('tcp-duration4-port5002',(None,None,''))[2])
        check(3,'duration 2 to 4 seconds approximately doubles traffic on alternate port',bool(two and four) and 1.7<four['bytes']/max(two['bytes'],1)<2.3,{'two_seconds':two,'four_seconds':four})

    # Stage 4: actual functions receive controlled packet/reply/error events.
    if 4 in selection.stages:
        directory, codes = snapshot('stage4-controlled')
        code, _, _ = run([RYU_PYTHON,str(HARNESS/'controlled.py'),str(codes),str(directory)],codes,directory/'controlled.log',30)
        result_file=directory/'controlled-results.json'
        check(4,'controlled checks execute and produce JSON',code==0 and result_file.exists(),{'returncode':code})
        if result_file.exists():
            for row in json.loads(result_file.read_text()):
                check(4,row['check'],row['conforms'],{'expected':row['expected'],'observed':row['observed'],'detail':row.get('detail')})

    # Stage 5: real topology, policy, monitoring and security acceptance.
    for mode in (selection.modes if 5 in selection.stages else []):
        print('RUN stage5 '+mode,flush=True)
        def exercise(directory,codes):
            code,_,_=run(['sudo','-n','env','PYTHONDONTWRITEBYTECODE=1','python3','-u',str(HARNESS/'runtime.py'),mode],codes,directory/'runtime.log',120)
            result=directory/'results.json'
            check(5,mode+' checks complete',code==0 and result.exists(),{'returncode':code})
            if result.exists():
                for row in json.loads(result.read_text()):
                    check(5,mode+': '+row['check'],row['passed'],row['detail'])
            if mode=='monitor':
                code,_,_=run([RYU_PYTHON,'monitoring.py','--plot','monitoring.csv'],codes,directory/'plot.log',30)
                check(5,'two labelled monitoring graph files are generated',code==0 and all((codes/name).is_file() for name in ['active_flows.png','traffic_volume.png']),{'returncode':code})
        try:
            apps=['ryu.app.simple_switch_13'] if mode=='topology' else ['controller.py','monitoring.py']
            with_controller('stage5-'+mode,apps,exercise)
        except Exception as error:
            check(5,mode+' harness completed',False,str(error))


    if selection.performance_runs:
        if selection.performance_runs < 1:
            raise ValueError('--performance-runs must be positive')
        print('RUN strict integration and independent performance evaluation',flush=True)
        def exercise(directory,codes):
            code,_,_=run(['sudo','-n','env','PYTHONDONTWRITEBYTECODE=1','python3','-u',
                         'experiment.py','--runs',str(selection.performance_runs)],
                        codes,directory/'experiment.log',180+95*selection.performance_runs)
            check(6,'strict integration and performance command succeeds',code==0,{'returncode':code})
            result=codes/'results.csv'
            if not result.exists():
                check(6,'independent performance results exist',False,str(result))
                return
            rows=list(csv.DictReader(result.open()))
            trials=[row for row in rows if row['run']!='average']
            check(6,'all requested independent runs and average are present',
                  len(trials)==selection.performance_runs and len(rows)==selection.performance_runs+1,
                  {'rows':rows})
            import math
            check(6,'all four metrics are finite and confirmed mitigation time is positive',
                  all(all(math.isfinite(float(row[field])) and float(row[field])>=0
                          for field in ['avg_rtt_ms','active_openflow_flows','intrusion_detection_s','mitigation_response_s'])
                      and float(row['mitigation_response_s'])>0 for row in rows),rows)
            metadata=[json.loads(path.read_text()) for path in codes.glob('runs/*/run-*/metadata.json')]
            sessions=[row.get('session_id') for row in metadata]
            check(6,'every run has a distinct session and verified clean reset',
                  len(metadata)==selection.performance_runs and len(set(sessions))==selection.performance_runs
                  and all(row['status']=='PASS' and row.get('recovered') and not row['reset_state']['connected']
                          and not row['reset_state']['seen_tcp_flows'] for row in metadata),metadata)
        try:
            with_controller('stage6-integration',['controller.py','monitoring.py'],exercise)
        except Exception as error:
            check(6,'integration harness completed',False,str(error))


if __name__=='__main__':
    fatal = None
    try:
        main()
    except Exception as error:
        fatal = repr(error)
        if ROOT.exists():
            check('runner','unhandled runner error',False,fatal)
        else:
            raise
    if ROOT.exists():
        status = {'completed':fatal is None,'passed':fatal is None and all(row['passed'] for row in checks),
                  'checks':checks,'evidence_directory':str(ROOT)}
        (ROOT/'summary.json').write_text(json.dumps(status,ensure_ascii=False,indent=2))
        lines=['# CW2 自动验收结果','', '执行完成：'+str(status['completed']),
               '验收通过：'+str(status['passed']),'', '| 阶段 | 检查 | 结果 |','|---|---|---|']
        lines.extend('| %s | %s | %s |'%(row['stage'],row['check'],'PASS' if row['passed'] else 'FAIL') for row in checks)
        (ROOT/'summary.md').write_text('\n'.join(lines)+'\n')
        print('SUMMARY='+str(ROOT/'summary.json'),flush=True)
        print('CHECKS=%d PASS=%d FAIL=%d'%(len(checks),sum(row['passed'] for row in checks),sum(not row['passed'] for row in checks)),flush=True)
        raise SystemExit(0 if status['passed'] else 1)
