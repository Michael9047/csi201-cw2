"""Regression checks: packets, multipart replies, barriers and failure handling.

Uses real application handlers with controlled Ryu messages; real Mininet cases
are in runtime.py. Every failed expectation remains a failed acceptance check.
"""
import contextlib
import csv
import io
import json
import logging
import math
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace as NS
from unittest.mock import patch

source = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2])
sys.path.insert(0,str(source))
import controller as ctrl
import monitoring as mon
import experiment as exp
import common
from ryu.ofproto import ofproto_v1_3 as ofp
from ryu.ofproto import ofproto_v1_3_parser as parser
from ryu.lib.packet import packet, ethernet, ipv4, tcp

results = []

def record(name, passed, detail=None):
    row = {'check':name,'expected':True,'observed':bool(passed),
           'conforms':bool(passed),'detail':detail}
    results.append(row)
    print(json.dumps(row,ensure_ascii=False),flush=True)


def raises(function, exception=(RuntimeError,ValueError)):
    try:
        function()
    except exception:
        return True
    return False


class DP:
    ofproto = ofp
    ofproto_parser = parser
    def __init__(self, dpid=3):
        self.id = dpid
        self.sent = []
        self.xid = 0
    def set_xid(self, message):
        self.xid += 1
        message.xid = self.xid
    def send_msg(self, message):
        self.sent.append(message)
        return True


counter = 0
sandbox = tempfile.TemporaryDirectory(prefix='cw2-controlled-')
root = Path(sandbox.name)


def controller(dpids=(3,)):
    global counter
    counter += 1
    ctrl.CONTROLLER_STATE_JSON = str(root/('state-%d.json'%counter))
    ctrl.SECURITY_EVENTS_CSV = str(root/('security-%d.csv'%counter))
    c = object.__new__(ctrl.NetGuardianController)
    c.logger = logging.getLogger('controlled')
    c.datapaths = {dpid:DP(dpid) for dpid in dpids}
    c.mac_to_port = {}
    c.denied_pairs = {(ip, ctrl.SERVER_IP) for ip in ctrl.DENIED_TO_SERVER}
    c.ready = set(dpids)
    c.seen_tcp_flows = {}
    c.pending_syn = ctrl.deque()
    c.active_flows = {}
    c.pending_mitigations = {}
    c.mitigations = {}
    c.barriers = {}
    c.flow_mods = {}
    c.session_id = 1
    common.ensure_csv(ctrl.SECURITY_EVENTS_CSV,ctrl.SECURITY_HEADER)
    return c


def deliver(c, port, reverse=False, client='10.0.3.99', dpid=3):
    p = packet.Packet()
    client_mac = '00:00:00:00:01:11' if client == '10.0.1.11' else '00:00:00:00:03:99'
    p.add_protocol(ethernet.ethernet(src='00:00:00:00:03:20' if reverse else client_mac,
        dst=client_mac if reverse else '00:00:00:00:03:20',ethertype=0x800))
    p.add_protocol(ipv4.ipv4(src='10.0.3.40' if reverse else client,
        dst=client if reverse else '10.0.3.40',proto=6))
    p.add_protocol(tcp.tcp(src_port=5001 if reverse else port,
        dst_port=port if reverse else 5001,bits=18 if reverse else 2))
    p.serialize()
    c._packet_in_handler(NS(msg=NS(datapath=c.datapaths[dpid],data=bytes(p.data),
        match={'in_port':2 if reverse else 3},buffer_id=ofp.OFP_NO_BUFFER)))


def sample(c, confirmed=True):
    cutoff = time.monotonic()
    data = {'sample_id':1,'session_id':1,'interval_s':2.0,
            'cutoff':cutoff,'window_start':cutoff-2,'switches':{dpid:{
                'active_flows':len(c.seen_tcp_flows),
                'forward_fives':set(c.seen_tcp_flows) if confirmed else set(),
                'rx_packets_delta':100 if confirmed else 0,'flow_packets':100 if confirmed else 0}
                for dpid in c.datapaths}}
    c._stats_sample(NS(sample=data))


# Direction, deduplication, per-source rate and exact threshold boundary.
c = controller((1,3))
for index in range(24):
    deliver(c,40000+index)
    deliver(c,40000+index,reverse=True)
deliver(c,40000,dpid=1)
record('Packet_In deduplicates initiator five-tuples across switches',len(c.seen_tcp_flows)==24)
alerts = []
c._trigger_alert = lambda src,rate,sample_id=0,elapsed=None: alerts.append((src,rate))
sample(c)
record('12 client connections/s exclude server replies and do not alert',not alerts)
for count, expected in [(40,False),(41,True)]:
    c = controller()
    for index in range(count): deliver(c,40000+index)
    alerts = []
    c._trigger_alert = lambda src,rate,sample_id=0,elapsed=None: alerts.append((src,rate))
    sample(c)
    record('exact threshold: %d initiator flows per two seconds'%count,
           bool(alerts)==expected and (not alerts or alerts==[('10.0.3.99',count/2)]),alerts)
c = controller()
for index in range(100):
    deliver(c,40000+index)
    deliver(c,40000+index,reverse=True)
deliver(c,45000,client='10.0.1.11')
deliver(c,45000,reverse=True,client='10.0.1.11')
alerts = []
c._trigger_alert = lambda src,rate,sample_id=0,elapsed=None: alerts.append((src,rate))
sample(c)
record('mixed traffic identifies only the high-rate initiating client',alerts==[('10.0.3.99',50.0)],alerts)
c = controller()
for index in range(41): deliver(c,40000+index)
alerts = []
c._trigger_alert = lambda src,rate,sample_id=0,elapsed=None: alerts.append((src,rate))
sample(c,confirmed=False)
record('IDS requires corroborating switch statistics',not alerts)

# Correlate real flow/port handlers by xid, final flag and request generation.
m = object.__new__(mon.Monitoring)
m.logger = logging.getLogger('controlled-monitor')
dp = DP()
m.datapaths = {3:dp}
m.pending = {}
m.cycle = None
m.previous = {}
m.previous_port_stats = {}
m.start_time = time.monotonic()-2
m.sample_id = 0
m.session_id = 1
m.last_poll = time.monotonic()-2
captured = []
m.send_event_to_observers = lambda ev: captured.append(ev.sample)
mon.MONITORING_CSV = str(root/'monitoring.csv')
mon.PORT_MONITORING_CSV = str(root/'port_monitoring.csv')
common.ensure_csv(mon.PORT_MONITORING_CSV, mon.PORT_HEADER)
common.ensure_csv(mon.MONITORING_CSV,mon.CSV_HEADER)
stat = NS(priority=10,packet_count=3,byte_count=252,duration_sec=1,duration_nsec=0,
          match={'eth_type':0x800,'ip_proto':6,'ipv4_src':'10.0.3.99','ipv4_dst':'10.0.3.40','tcp_src':40000,'tcp_dst':5001})
port = NS(port_no=1,rx_packets=10,tx_packets=8,rx_bytes=1000,tx_bytes=800)
m._poll()
flow_xid = next(key[1] for key,value in m.pending.items() if value=='flows')
port_xid = next(key[1] for key,value in m.pending.items() if value=='ports')
def reply(kind,xid,body,flags=0):
    handler = m._flow_stats_reply_handler if kind=='flows' else m._port_stats_reply_handler
    handler(NS(msg=NS(datapath=dp,xid=xid,body=body,flags=flags)))
reply('flows',999,[stat])
reply('flows',flow_xid,[stat])
reply('flows',flow_xid,[stat])
record('sampling waits for both flow and port replies',not captured)
reply('ports',port_xid,[port])
record('foreign and duplicate flow replies cannot double count',captured[-1]['switches'][3]['active_flows']==1)
m._poll()
flow_xid = next(key[1] for key,value in m.pending.items() if value=='flows')
port_xid = next(key[1] for key,value in m.pending.items() if value=='ports')
reply('flows',flow_xid,[stat],ofp.OFPMPF_REPLY_MORE)
reply('ports',port_xid,[port])
record('multipart sample waits for final part',len(captured)==1)
reply('flows',flow_xid,[stat])
record('multipart entries are assembled once',len(captured)==2 and captured[-1]['switches'][3]['active_flows']==2)
rows = list(csv.DictReader(open(mon.MONITORING_CSV)))
record('unchanged port counters produce zero interval bytes',int(rows[-1]['interval_rx_bytes'])==0)

# Barrier success, missing confirmation, switch error and timeout.
c = controller((1,2,3))
c._trigger_alert('10.0.3.99',50,1)
security = Path(ctrl.SECURITY_EVENTS_CSV)
record('mitigation timestamp is absent before switch confirmation',len(list(csv.DictReader(security.open())))==0)
requests = list(c.barriers.items())
for (dpid,xid),_ in requests[:-1]: c._barrier_reply(NS(msg=NS(datapath=c.datapaths[dpid],xid=xid)))
record('mitigation waits for every affected switch',len(list(csv.DictReader(security.open())))==0)
(dpid,xid),_ = requests[-1]
c._barrier_reply(NS(msg=NS(datapath=c.datapaths[dpid],xid=xid)))
rows = list(csv.DictReader(security.open()))
record('mitigation records confirmed switches and positive monotonic time',
       len(rows)==1 and rows[0]['status']=='MITIGATED' and
       set(rows[0]['confirmed_switches'].split())=={'1','2','3'} and
       float(rows[0]['mitigation_response_s'])>0,rows)
c = controller()
c._trigger_alert('10.0.3.99',50)
(dpid,xid),_ = next(iter(c.flow_mods.items()))
c._error(NS(msg=NS(datapath=c.datapaths[dpid],xid=xid,type=1,code=1)))
rows = list(csv.DictReader(open(ctrl.SECURITY_EVENTS_CSV)))
record('switch errors cannot be reported as successful mitigation',rows[-1]['status'].startswith('FAILED') and rows[-1]['mitigation_epoch']=='')
c = controller()
c._trigger_alert('10.0.3.99',50)
for pending in c.pending_mitigations.values(): pending['deadline']=time.monotonic()-1
try:
    with patch.object(ctrl.hub,'sleep',side_effect=[None,StopIteration]): c._watchdog()
except StopIteration:
    pass
rows = list(csv.DictReader(open(ctrl.SECURITY_EVENTS_CSV)))
record('barrier timeout is an explicit failed mitigation',rows[-1]['status'].startswith('FAILED') and not c.pending_mitigations)

# Reset and strict verifier failure paths.
c = controller()
deliver(c,40000)
c.mitigations['10.0.3.99']=time.monotonic()+30
c._disconnected(NS(datapath=c.datapaths[3]))
state = json.loads(Path(ctrl.CONTROLLER_STATE_JSON).read_text())
record('last disconnect clears all per-run IDS and MAC state',
       not state['connected'] and not state['seen_tcp_flows'] and not state['pending_syn'] and not state['mitigations'] and not c.mac_to_port)
wrong = ' cookie=0x0, priority=40,ip,nw_src=10.0.3.99,nw_dst=10.0.1.11 actions=drop'
with patch.object(exp,'flow_dump',return_value=wrong):
    record('DROP for another destination rejected',not exp.drop_rule_present(None,'10.0.3.99'))
with patch.object(exp,'ping_result',side_effect=[(3,2,''),(3,3,'')]), patch.object(exp,'drop_rule_present',return_value=True):
    record('partial packet loss is not complete mitigation',not exp.verify_mitigation(None)[0])
record('invalid means are explicitly rejected',raises(lambda:exp._mean([1,float('nan')])))
record('missing monitoring samples cause explicit failure',raises(lambda:exp.wait_monitoring(time.time(),timeout=.01)))
class Host:
    def IP(self): return 'invalid'
    def MAC(self): return 'invalid'
class Net:
    def get(self,name): return Host()
with contextlib.redirect_stdout(io.StringIO()):
    failed = raises(lambda:exp.functional_verify(Net()))
record('failed integration produces explicit failure status/exception',failed)
class ProcessHost:
    def popen(self,args,**kwargs):
        return subprocess.Popen([sys.executable,'-c','import sys; print("intentional child failure"); sys.exit(7)'],**kwargs)
record('failed child exit status propagates to caller',raises(lambda:common.host_command(ProcessHost(),['ignored'],2)))
record('zero negative and nonfinite rates are rejected',all(raises(lambda x=x:common.positive(x),ValueError) for x in [0,-1,float('nan'),float('inf')]))
record('ping counts retain exact transmitted and received values',common.ping_counts('3 packets transmitted, 2 received, 33% packet loss')==(3,2))

# Distinguish same numeric sample/session IDs after a controller restart.
from plotting import _group_by_timestamp
csv_path = root/'restarted-monitor.csv'
header = ['timestamp','dpid','sample_id','session_id','active_flows','interval_rx_bytes']
fixture = [dict(zip(header,[timestamp,dpid,1,1,1,10]))
           for timestamp in ['2026-12-04T01:00:00.000','2026-12-04T01:01:00.000']
           for dpid in [1,2,3]]
with csv_path.open('w',newline='') as stream:
    writer=csv.DictWriter(stream,fieldnames=header)
    writer.writeheader()
    writer.writerows(fixture)
timestamps,flows,volume = _group_by_timestamp(str(csv_path))
record('plots preserve distinct samples after controller restart',len(timestamps)==2 and flows==[3,3] and volume==[30,30])
with csv_path.open('a',newline='') as stream:
    csv.DictWriter(stream,fieldnames=header).writerow(fixture[-1])
record('plots reject duplicate switch rows within the same sample',raises(lambda:_group_by_timestamp(str(csv_path)),ValueError))

# Exercise the actual CLI parser and loopback server before network scenarios.
for script in ['tcp_tools.py','traffic_generator.py']:
    probe = subprocess.run([sys.executable,str(source/script),'--help'],capture_output=True,text=True,timeout=5)
    record(script+' CLI starts without missing imports',probe.returncode==0,probe.stderr)
with socket.socket() as reserve:
    reserve.bind(('127.0.0.1',0))
    port_number = reserve.getsockname()[1]
with (root/'listener.log').open('w') as log:
    listener = subprocess.Popen([sys.executable,'-u',str(source/'tcp_tools.py'),'server',str(port_number)],stdout=log,stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic()+3
        while 'server listening' not in (root/'listener.log').read_text():
            if listener.poll() is not None or time.monotonic()>deadline:
                raise RuntimeError('Loopback listener did not start')
            time.sleep(.02)
        client = subprocess.run([sys.executable,str(source/'tcp_tools.py'),'client','127.0.0.1',str(port_number),'.3','--rate','10'],capture_output=True,text=True,timeout=3)
        stats = [json.loads(line.split(' ',1)[1]) for line in client.stdout.splitlines() if line.startswith('TRAFFIC_RESULT ')]
        record('normal TCP sends one short payload per successful connection',
               client.returncode==0 and len(stats)==1 and stats[0]['successes']>=2
               and stats[0]['attempts']==stats[0]['successes']
               and stats[0]['bytes']==stats[0]['successes']*len(__import__('traffic_generator').TCP_PAYLOAD),
               {'returncode':client.returncode,'stats':stats,'stderr':client.stderr})
    finally:
        common.stop_process(listener)

(output/'controlled-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
sandbox.cleanup()
raise SystemExit(0 if all(row['conforms'] for row in results) else 1)
