"""Shared validation, subprocess and evidence helpers (standard library only)."""
import csv
import json
import math
from pathlib import Path
import re
import subprocess
import time


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ValueError('value must be finite and greater than zero')
    return number


def port_number(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError('port must be between 1 and 65535')
    return number


def ping_counts(output):
    match = re.search(r'(\d+) packets transmitted,\s*(\d+) received', output)
    if not match:
        raise RuntimeError('Cannot parse ping output: '+output)
    return tuple(map(int, match.groups()))


def host_command(host, command, timeout):
    process = host.popen([str(arg) for arg in command], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, universal_newlines=True)
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate()
        raise RuntimeError('Host command timed out: %r\n%s' % (command, output))
    if process.returncode:
        raise RuntimeError('Host command failed (%d): %r\n%s' %
                           (process.returncode, command, output))
    return output


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def ensure_csv(path, header):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        with path.open(newline='') as stream:
            existing = next(csv.reader(stream), None)
        if existing == header:
            return
        path.rename(path.with_name(path.stem+'.legacy-'+str(time.time_ns())+path.suffix))
    with path.open('w', newline='') as stream:
        csv.writer(stream).writerow(header)


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix+'.tmp')
    temp.write_text(json.dumps(data, sort_keys=True, indent=2))
    temp.replace(path)
