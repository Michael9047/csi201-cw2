#!/usr/bin/env python3
"""Prepare report figures/tables from one archived, verified source snapshot."""
import argparse
import csv
import hashlib
import json
import shutil
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EVIDENCE = ROOT / 'vm/evidence/classroom-refactor-20261205/final'
plt.rcParams.update({'font.family': 'DejaVu Serif', 'font.size': 8,
                     'axes.spines.top': False, 'axes.spines.right': False,
                     'pdf.fonttype': 42, 'savefig.bbox': 'tight'})


def rows(path):
    with path.open(newline='') as f:
        return list(csv.DictReader(f))


def copy_data(source, target):
    dest = HERE / 'data' / target
    shutil.copyfile(source, dest)
    return {'source': str(source.relative_to(ROOT)), 'copy': str(dest.relative_to(HERE)),
            'sha256': hashlib.sha256(dest.read_bytes()).hexdigest()}


def box(ax, x, y, text, width=.9, height=.45, color='#edf2f7'):
    ax.add_patch(FancyBboxPatch((x-width/2, y-height/2), width, height,
                              boxstyle='round,pad=0.03', facecolor=color,
                              edgecolor='#344054', linewidth=.8, zorder=3))
    ax.text(x, y, text, ha='center', va='center', fontsize=8, zorder=4)


def topology():
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    ax.set(xlim=(-.65, 5.05), ylim=(-1.65, 2.2)); ax.axis('off')
    box(ax, 2, 1.75, 'c0: Ryu', 1.2)
    for x, switch in [(0, 's1'), (2, 's2'), (4, 's3')]:
        ax.plot([2, x], [1.5, .25], '--', color='#667085', linewidth=.8)
        box(ax, x, 0, switch)
    ax.plot([0, 4], [0, 0], color='#344054', linewidth=1)
    groups = [(0, ['h1', 'h2']), (2, ['h3', 'h4', 'h5']), (4, ['h6', 'h7', 'h8'])]
    for center, hosts in groups:
        for i, host in enumerate(hosts):
            x = center+(i-(len(hosts)-1)/2)*.58
            ax.plot([center, x], [-.25, -.86], color='#344054', linewidth=.8)
            box(ax, x, -1.04, host, .43, .33,
                '#e7f2eb' if host == 'h7' else '#f9e9e7' if host in ['h6', 'h8'] else '#ffffff')
    ax.text(0, -1.57, 'Administration', ha='center', fontsize=7)
    ax.text(2, -1.57, 'Staff / engineering', ha='center', fontsize=7)
    ax.text(4, -1.57, 'Guest / server / test', ha='center', fontsize=7)
    fig.savefig(HERE/'figures/topology.pdf'); plt.close(fig)


def workflow():
    fig, ax = plt.subplots(figsize=(3.5, 2.6))
    ax.set(xlim=(-.1, 3.4), ylim=(-.3, 3.7)); ax.axis('off')
    items = [(3.3, 'Packet_In: initial SYN identity + time'),
             (2.5, 'Complete flow / port sample: corroborate'),
             (1.7, 'Deduplicate per source; rate > threshold'),
             (.9, 'Alert; priority-40 DROP on s1-s3'),
             (.1, 'Barrier replies; 30 s hard-timeout recovery')]
    for i, (y, label) in enumerate(items):
        box(ax, 1.65, y, label, 3.35, .48)
        if i:
            ax.annotate('', xy=(1.65, y+.27), xytext=(1.65, y+.52),
                        arrowprops={'arrowstyle': '->', 'lw': .9})
    fig.savefig(HERE/'figures/workflow.pdf'); plt.close(fig)


def monitoring(normal, high):
    # Two independent scenarios, each with its own time origin. Never splice sessions.
    fig, axes = plt.subplots(2, 1, figsize=(3.5, 3.5), sharex=True)
    for name, path, color, marker in [('Normal TCP scenario', normal, '#166b8a', 'o'),
                                     ('High-rate / recovery scenario', high, '#aa4c36', 's')]:
        samples = defaultdict(list)
        for row in rows(path):
            samples[(row['timestamp'], row['session_id'], row['sample_id'])].append(row)
        ordered = sorted(samples.items())
        origin = datetime.fromisoformat(ordered[0][0][0])
        t = [(datetime.fromisoformat(k[0])-origin).total_seconds() for k, _ in ordered]
        active = [sum(int(r['active_flows']) for r in rr) for _, rr in ordered]
        volume = [sum(int(r['interval_rx_bytes']) for r in rr)/1000 for _, rr in ordered]
        axes[0].plot(t, active, color=color, marker=marker, markersize=3, label=name)
        axes[1].plot(t, volume, color=color, marker=marker, markersize=3)
        if name.startswith('High'):
            event = rows(path.parent/'high_security.csv')[0]
            alert = (datetime.fromtimestamp(float(event['alert_epoch']))-origin).total_seconds()
            for ax in axes:
                ax.axvline(alert, color=color, linestyle=':', linewidth=.8)
            axes[0].annotate('High-rate alert', xy=(alert, max(active)),
                             xytext=(alert+6, max(active)*.5), fontsize=7,
                             arrowprops={'arrowstyle': '->', 'lw': .7})
    axes[0].set_ylabel('Active flow entries')
    axes[1].set_ylabel('Port RX volume (kB / interval)')
    axes[1].set_xlabel('Seconds from first sample in each scenario')
    axes[0].legend(fontsize=6.5, loc='upper right')
    for ax in axes: ax.grid(axis='y', alpha=.2)
    fig.tight_layout(pad=.6)
    fig.savefig(HERE/'figures/monitoring.pdf'); plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=EVIDENCE)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    metadata = json.loads((evidence/'metadata.json').read_text())
    summary = json.loads((evidence/'summary.json').read_text())
    if not summary.get('passed'):
        raise ValueError('Report data requires a passing final batch')
    for name in ['figures', 'data']: (HERE/name).mkdir(exist_ok=True)
    provenance = [copy_data(evidence/'stage6-integration/Codes/results.csv', 'results.csv')]
    for scenario, stem in [('stage3-tcp-duration4-port5002', 'normal'), ('stage5-high', 'high')]:
        base = evidence/scenario/'Codes'
        provenance.append(copy_data(base/'monitoring.csv', stem+'_monitoring.csv'))
        provenance.append(copy_data(base/'security_events.csv', stem+'_security.csv'))
    values = rows(HERE/'data/results.csv')
    actual = [r for r in values if r['run'] != 'average']
    if len(actual) != 5: raise ValueError('Expected exactly five measured runs')
    out = []
    for row in values:
        label = 'Mean' if row['run'] == 'average' else row['run']
        out.append(f"{label} & {float(row['avg_rtt_ms']):.4f} & "
                   f"{float(row['active_openflow_flows']):.1f} & "
                   f"{float(row['intrusion_detection_s']):.6f} & "
                   f"{1000*float(row['mitigation_response_s']):.6f} " + r'\\')
    table = '\\begin{tabular}{@{}lrrrr@{}}\\toprule\n'
    table += 'Run & RTT & Peak entries & Detection & Mitigation' + r'\\' + '\n'
    table += ' & (ms) & (count) & (s) & confirm. (ms)' + r'\\' + '\\midrule\n'
    table += '\n'.join(out)+'\n'+'\\bottomrule\\end{tabular}\n'
    (HERE/'data/results_table.tex').write_text(table)
    provenance.append({'source_sha256':metadata['source_sha256'], 'checks_passed':len(summary['checks']),
                       'evidence_directory':str(evidence.relative_to(ROOT))})
    metrics = []
    for field, stem, factor, precision in [
        ('avg_rtt_ms','RTT',1,4), ('active_openflow_flows','Flows',1,1),
        ('intrusion_detection_s','Detection',1,6), ('mitigation_response_s','Mitigation',1000,6)]:
        numbers = [float(row[field])*factor for row in actual]
        for name, value in [('Mean',sum(numbers)/len(numbers)), ('Min',min(numbers)), ('Max',max(numbers))]:
            metrics.append('\\newcommand{\\'+name+stem+'}{'+format(value,'.%df'%precision)+'}')
    import re
    text = (evidence/'stage5-mixed-high/legitimate-tcp.log').read_text()
    mixed = json.loads(re.search(r'^TRAFFIC_RESULT (.+)$',text,re.MULTILINE).group(1))
    high = rows(HERE/'data/high_security.csv')[0]
    extra = {'ValidationChecks':len(summary['checks']), 'MixedConnections':mixed['successes'],
             'MixedBytes':mixed['bytes'], 'ObservedHighRate':format(float(high['measured_rate']),'.2f')}
    for name, value in extra.items():
        metrics.append('\\newcommand{\\'+name+'}{'+str(value)+'}')
    (HERE/'data/metrics.tex').write_text('\n'.join(metrics)+'\n')
    (HERE/'data/provenance.json').write_text(json.dumps(provenance, indent=2)+'\n')
    topology(); workflow()
    monitoring(HERE/'data/normal_monitoring.csv', HERE/'data/high_monitoring.csv')
    print('Generated 3 vector figures and a five-run LaTeX results table from archived CSV.')


if __name__ == '__main__': main()
