"""CSV graph generation; usable with system Python without importing Ryu."""
import csv
from config import MONITORING_CSV

def _group_by_timestamp(csv_path):
    grouped = {}
    with open(csv_path, newline='') as stream:
        reader = csv.DictReader(stream)
        required = {'timestamp','dpid','sample_id','session_id','active_flows','interval_rx_bytes'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError('CSV must use the correlated sample/interval-byte schema')
        for row in reader:
            key = (row['timestamp'],row['session_id'],row['sample_id'])
            sample = grouped.setdefault(key, {'timestamp':row['timestamp'],'switches':{}})
            if row['dpid'] in sample['switches']:
                raise ValueError('Duplicate switch row in a monitoring sample')
            sample['switches'][row['dpid']] = (int(row['active_flows']),int(row['interval_rx_bytes']))
    ordered = sorted(grouped.values(), key=lambda sample:sample['timestamp'])
    if not ordered:
        raise ValueError('No monitoring data to plot')
    return ([sample['timestamp'] for sample in ordered],
            [sum(value[0] for value in sample['switches'].values()) for sample in ordered],
            [sum(value[1] for value in sample['switches'].values()) for sample in ordered])


def plot_monitoring(csv_path=MONITORING_CSV, out_flows='active_flows.png', out_volume='traffic_volume.png'):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    timestamps, flows, volume = _group_by_timestamp(csv_path)
    for values, ylabel, title, output in [
        (flows,'active non-table-miss entries','Active OpenFlow flows over time',out_flows),
        (volume,'physical-port RX bytes per interval','Aggregate switch ingress traffic over time',out_volume)]:
        figure, axis = plt.subplots(figsize=(9,4))
        axis.plot(range(len(values)), values, marker='o')
        axis.set(xlabel='monitoring sample',ylabel=ylabel,title=title)
        step = max(1,len(values)//12)
        axis.set_xticks(list(range(0,len(values),step)))
        axis.set_xticklabels(timestamps[::step],rotation=45,fontsize=7)
        axis.grid(True)
        figure.tight_layout()
        figure.savefig(output,dpi=150)
        plt.close(figure)
    print('plots written: %s, %s' % (out_flows,out_volume),flush=True)
    return True
