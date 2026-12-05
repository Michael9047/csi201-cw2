"""CSV plotting without Ryu; separate curves for switches and network sessions."""
import csv
from datetime import datetime
from config import MONITORING_CSV


def _read_samples(csv_path):
    grouped = {}
    with open(csv_path, newline='') as stream:
        reader = csv.DictReader(stream)
        required = {'timestamp','dpid','sample_id','session_id','active_flows','interval_rx_bytes'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError('CSV must use the correlated sample/interval-byte schema')
        for row in reader:
            datetime.fromisoformat(row['timestamp'])
            key = (row['timestamp'], row['session_id'], row['sample_id'])
            sample = grouped.setdefault(key, {'timestamp':row['timestamp'],
                'session_id':row['session_id'], 'sample_id':int(row['sample_id']), 'switches':{}})
            if row['dpid'] in sample['switches']:
                raise ValueError('Duplicate switch row in a monitoring sample')
            values = (int(row['active_flows']), int(row['interval_rx_bytes']))
            if min(values) < 0:
                raise ValueError('Negative monitoring value')
            sample['switches'][row['dpid']] = values
    ordered = sorted(grouped.values(), key=lambda sample:sample['timestamp'])
    if not ordered:
        raise ValueError('No monitoring data to plot')
    return ordered


def _group_by_timestamp(csv_path):
    samples = _read_samples(csv_path)
    return ([sample['timestamp'] for sample in samples],
            [sum(value[0] for value in sample['switches'].values()) for sample in samples],
            [sum(value[1] for value in sample['switches'].values()) for sample in samples])


def plot_monitoring(csv_path=MONITORING_CSV, out_flows='active_flows.png', out_volume='traffic_volume.png'):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    samples = _read_samples(csv_path)
    sessions = []
    for sample in samples:
        if (not sessions or sample['session_id'] != sessions[-1][-1]['session_id']
                or sample['sample_id'] <= sessions[-1][-1]['sample_id']):
            sessions.append([])
        sessions[-1].append(sample)

    for field, ylabel, title, output in [
        (0, 'Active non-table-miss flow entries', 'Active Flows vs Time', out_flows),
        (1, 'Physical-port RX bytes per interval', 'Traffic Volume vs Time', out_volume)]:
        plt.figure(figsize=(10, 5))
        for segment, session in enumerate(sessions, 1):
            origin = datetime.fromisoformat(session[0]['timestamp'])
            dpids = sorted({dpid for sample in session for dpid in sample['switches']})
            for dpid in dpids:
                data = [sample for sample in session if dpid in sample['switches']]
                times = [(datetime.fromisoformat(sample['timestamp'])-origin).total_seconds() for sample in data]
                values = [sample['switches'][dpid][field] for sample in data]
                label = 'Switch %s' % dpid
                if len(sessions) > 1:
                    label += ' / session %s segment %s' % (session[0]['session_id'], segment)
                if field == 0:
                    plt.step(times, values, where='post', label=label)
                else:
                    plt.plot(times, values, marker='o', markersize=3, label=label)
        plt.xlabel('Time from first sample in each session (s)')
        plt.ylabel(ylabel)
        plt.title(title)
        plt.legend()
        plt.grid(True)
        plt.tight_layout()
        plt.savefig(output, dpi=300)
        plt.close()
    print('plots written: %s, %s' % (out_flows, out_volume), flush=True)
    return True
