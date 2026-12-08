"""Refresh the existing LaTeX report from one complete validate.py evidence folder.

Usage: python3 vm/report_data.py EVIDENCE [REPORT_DIRECTORY]
Uses only the Python standard library. Check the environment, screenshots and
interpretation separately. Numerical changes do not establish team authorship.
"""
import argparse
import csv
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re
import statistics

ROOT = Path(__file__).resolve().parents[1]

def require(condition, message):
    if not condition:
        raise ValueError(message)

def rows(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))

def load(path):
    return json.loads(path.read_text())

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def samples(records):
    require(len({r['session_id'] for r in records})==1,'Expected one session')
    groups={}
    for row in records:
        group=groups.setdefault(int(row['sample_id']),{})
        require(row['dpid'] not in group,'Duplicate switch')
        group[row['dpid']]=row
    for group in groups.values():
        require(set(group)=={'1','2','3'},'Incomplete poll')
        require(len({r['timestamp'] for r in group.values()})==1,'Mixed poll timestamps')
    return groups

def total(group,key):
    return sum(int(row[key]) for row in group.values())

def traffic(path):
    match=re.search(r'^TRAFFIC_RESULT (.+)$',path.read_text(),re.M)
    require(match,'Missing traffic record in '+str(path))
    return json.loads(match.group(1))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence',type=Path)
    parser.add_argument('report',nargs='?',type=Path,default=ROOT/'paper')
    args=parser.parse_args()
    root=args.evidence
    target=args.report/'data'
    require((args.report/'main.tex').exists(),'Select the report containing main.tex')
    summary=load(root/'summary.json')
    require(summary['completed'] and summary['passed'] and all(x['passed'] for x in summary['checks']),'Validation incomplete')
    hashes={p.name:digest(p) for p in (ROOT/'Codes').glob('*.py')}
    require(hashes==load(root/'metadata.json')['source_sha256'],'Different source revision')
    require(all(digest(root/'source'/k)==v for k,v in hashes.items()),'Snapshot changed')
    integrated=root/'stage6-integration'/'Codes'
    batches=list((integrated/'runs').glob('*/results.csv'))
    require(len(batches)==1,'Expected one complete batch')
    results=batches[0]
    records=rows(results)
    require([r['run'] for r in records]==['1','2','3','4','5','average'],'Expected five ordered runs')
    require(results.read_bytes()==(integrated/'results.csv').read_bytes(),'Result copies disagree')
    keys=['avg_rtt_ms','active_openflow_flows','intrusion_detection_s','mitigation_response_s']
    values=[[float(row[k]) for k in keys] for row in records]
    require(all(math.isfinite(v) and v>=0 for row in values for v in row),'Invalid metrics')
    require(all(math.isclose(statistics.mean(col[:-1]),col[-1]) for col in zip(*values)),'Incorrect mean')
    sessions=set()
    audit=[]
    window_rows=[]
    for record in records[:-1]:
        folder=results.parent/('run-%02d'%int(record['run']))
        meta=load(folder/'metadata.json')
        session=str(meta['session_id'])
        require(meta['status']=='PASS' and meta['recovered'] and session not in sessions,'Session or recovery failed')
        require(meta['source_sha256']==hashes and (meta['rate'],meta['duration'],meta['threshold'],meta['monitor_interval'])==(80,5,20,2),'Unexpected configuration')
        require(not any(meta['reset_state'][k] for k in ['connected','seen_tcp_flows','pending_syn','pending_mitigations','mitigations']),'Incomplete reset')
        sessions.add(session)
        trace=rows(folder/'monitoring.csv')
        series=samples(trace)
        peak=max(total(g,'active_flows') for g in series.values())
        require(peak==int(record[keys[1]])==total(series[meta['peak_sample_id']],'active_flows'),'Peak mismatch')
        require(max(series)==meta['last_sample_id'] and trace[0]['session_id']==session,'Wrong trace')
        ports=rows(folder/'port_monitoring.csv')
        require({(r['session_id'],r['sample_id'],r['dpid']) for r in ports}=={(r['session_id'],r['sample_id'],r['dpid']) for r in trace},'Missing port sample')
        events=rows(folder/'security_events.csv')
        require(len(events)==1,'Unexpected event count')
        ev=events[0]
        require(ev['session_id']==session and ev['status']=='MITIGATED' and set(ev['confirmed_switches'].split())=={'1','2','3'},'Missing switch confirmation')
        require(math.isclose(float(ev['mitigation_response_s']),float(record[keys[3]]),abs_tol=1e-9),'Confirmation mismatch')
        require(all(float(meta['metrics'][k])==float(record[k]) for k in keys),'Metadata mismatch')
        normal=traffic(folder/'normal.log')
        require(normal['successes']==normal['attempts']>0,'Normal workload incomplete')
        alert_id=int(ev['sample_id'])
        interval=series[alert_id]
        n=round(float(ev['measured_rate'])*float(interval['1']['interval_s']))
        at_alert=total(interval,'active_flows')
        peak_id=meta['peak_sample_id']
        window_rows.append(f"{record['run']} & {alert_id} & {n} & {at_alert} & {peak_id} & {peak}"+r'\\')
        audit.append(dict(session=session,new_tuples=n,at_alert=at_alert,peak=peak,peak_sample=meta['peak_sample_id'],alert_sample=ev['sample_id'],last_sample=meta['last_sample_id']))
    normal=root/'stage3-tcp-duration4-port5002'
    high=root/'stage5-high'
    require((root/'stage5-mixed-high/results.json').exists(),'Missing concurrent test')
    files={'results.csv':results}
    output={'windows.tex':'\n'.join(window_rows)+'\n'}
    metrics={}
    for name,folder in [('normal',normal),('high',high)]:
        for suffix,source in [('monitoring','monitoring'),('security','security_events')]:
            files[name+'_'+suffix+'.csv']=folder/'Codes'/(source+'.csv')
        groups=samples(rows(files[name+'_monitoring.csv']))
        times=[datetime.fromisoformat(g['1']['timestamp']) for g in groups.values()]
        data=['t entries kb']
        for stamp,g in zip(times,groups.values()):
            data.append('%.6f %d %.3f'%((stamp-times[0]).total_seconds(),total(g,'active_flows'),total(g,'interval_rx_bytes')/1000))
        output[name+'.dat']='\n'.join(data)+'\n'
        metrics[name.title()+'Peak']=max(total(g,'active_flows') for g in groups.values())
        if name=='normal':
            require(not rows(files['normal_security.csv']),'Normal trace triggered alert')
            continue
        events=rows(files['high_security.csv'])
        require(len(events)==1 and events[0]['status']=='MITIGATED','Expected one high-rate event')
        ev=events[0]
        group=groups[int(ev['sample_id'])]
        require(ev['session_id']==group['1']['session_id'] and ev['source_ip']=='10.0.3.99' and set(ev['confirmed_switches'].split())=={'1','2','3'},'Event mismatch')
        dt=float(group['1']['interval_s'])
        rate=float(ev['measured_rate'])
        count=round(rate*dt)
        require(abs(count/dt-rate)<1e-6 and rate>float(ev['threshold'])==20,'Invalid decision')
        metrics.update(AlertTime='%.6f'%(datetime.fromisoformat(group['1']['timestamp'])-times[0]).total_seconds(),
            AlertCount=count,AlertInterval='%.6f'%dt,AlertRate='%.3f'%rate,AlertStamp=ev['timestamp'],
            AlertDelay='%.3f'%(1000*float(ev['mitigation_response_s'])),AlertVolume='%.3f'%(total(group,'interval_rx_bytes')/1000))
        lines=['Sample '+ev['sample_id']+' & s1 & s2 & s3'+r'\\\midrule']
        for label,key in [('Active entries','active_flows'),('Flow packets','flow_packets'),('Flow bytes','flow_bytes'),('Mean entry age (s)','avg_flow_duration_s'),('Port RX packets','port_rx_pkts'),('Port RX bytes','port_rx_bytes'),('Port TX bytes','port_tx_bytes'),('Interval RX bytes','interval_rx_bytes')]:
            fmt='.4f' if key=='avg_flow_duration_s' else ',.0f'
            lines.append(label+' & '+' & '.join(format(float(group[j][key]),fmt) for j in '123')+r'\\')
        output['sample.tex']='\n'.join(lines)+'\n'
    burst=traffic(high/'attack.log')
    mixed=traffic(root/'stage5-mixed-high'/'legitimate-tcp.log')
    require(mixed['successes']==mixed['attempts']>0 and burst['successes']>0,'Invalid mixed or high traffic')
    metrics.update(HighAttempts=burst['attempts'],HighSuccess=burst['successes'],MixedSuccess=mixed['successes'])
    sent=traffic(normal/'cli.log')
    require(sent['attempts']==sent['successes']>0 and sent['bytes']==16*sent['successes'],'Wrong normal workload')
    metrics.update(NormalSuccess=sent['successes'],NormalAttempts=sent['attempts'],NormalBytes=sent['bytes'])
    metrics.update(FirstCount=audit[0]['new_tuples'],LastCount=audit[-1]['new_tuples'],
                   FirstAlertEntries=audit[0]['at_alert'],FirstPeak=audit[0]['peak'],
                   FirstAlertPoll=audit[0]['alert_sample'],FirstPeakPoll=audit[0]['peak_sample'])
    metrics['LaterPeaks']=sum(int(r['peak_sample'])>int(r['alert_sample']) for r in audit)
    for row in values:
        row[-1]*=1000
    for name,col in zip(['RTT','Peak','Detection','Mitigation'],zip(*values)):
        for prefix,f in [('Mean',statistics.mean),('Min',min),('Max',max)]:
            metrics[prefix+name]=format(col[-1] if prefix=='Mean' else f(col[:-1]),('.1f' if prefix=='Mean' else '.0f') if name=='Peak' else '.4f')
    lines=[]
    for i,row in enumerate(values+[[statistics.stdev(c) for c in zip(*values[:-1])]]):
        label=str(i+1) if i<5 else (r'\midrule\textbf{Mean}' if i==5 else 'SD')
        lines.append(label+' & '+' & '.join(format(v,('.0f' if i<5 else '.1f') if j==1 else '.4f') for j,v in enumerate(row))+r'\\')
    output['results_table.tex']='\n'.join(lines)+'\n'
    output['metrics.tex']=''.join(r'\newcommand{\%s}{%s}'%(k,v)+'\n' for k,v in metrics.items())
    output['provenance.json']=json.dumps(dict(batch=results.parent.name,source_sha256=hashes,runs=audit,
        files={k:dict(source=str(p.relative_to(root)),sha256=digest(p)) for k,p in files.items()}),indent=2)+'\n'
    target.mkdir(exist_ok=True)
    for key,p in files.items():
        (target/key).write_bytes(p.read_bytes())
    for key,s in output.items():
        (target/key).write_text(s)
    print('Verified five runs and refreshed',target)
    print(output['results_table.tex'])
    print('Review environment.tex, team.tex, screenshots and interpretation before submission.')

if __name__=='__main__':
    main()
