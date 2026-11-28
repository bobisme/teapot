#!/usr/bin/env python3
"""ABBA capture comparison for the frozen bn-26wq workload.

Runs only after ten quiet project-device/CPU samples. Raw logs and one-second
host samples stay under the workspace target; each benchmark cleans its own
project and backup when it exits normally.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


DEVICE = Path('/sys/block/nvme1n1/stat')


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def sample():
    load = float(Path('/proc/loadavg').read_text().split()[0])
    psi = float(Path('/proc/pressure/cpu').read_text().splitlines()[0].split('avg10=')[1].split()[0])
    fields = [int(x) for x in DEVICE.read_text().split()]
    return {'time': time.time(), 'load1': load, 'cpu_psi_avg10': psi,
            'read_sectors': fields[2], 'write_sectors': fields[6], 'active_ms': fields[9]}


def quiet(a, b):
    dt = b['time'] - a['time']
    if dt <= 0 or dt > 1.75:
        return False
    bytes_per_s = 512 * ((b['read_sectors'] - a['read_sectors']) + (b['write_sectors'] - a['write_sectors'])) / dt
    active_ms_per_s = (b['active_ms'] - a['active_ms']) / dt
    return b['load1'] <= 12 and b['cpu_psi_avg10'] <= 0.20 and bytes_per_s <= 5 * (1 << 20) and active_ms_per_s <= 50


def wait_quiet(path, deadline):
    good = 0
    prev = sample()
    with path.open('a') as log:
        while time.monotonic() < deadline:
            time.sleep(1)
            cur = sample()
            log.write(json.dumps({'sample': cur, 'quiet': quiet(prev, cur)}) + '\n')
            log.flush()
            good = good + 1 if quiet(prev, cur) else 0
            if good >= 10:
                return cur
            prev = cur
    raise TimeoutError('no ten-second quiet-device window before deadline')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--control', type=Path, required=True)
    p.add_argument('--full', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--wait-minutes', type=int, default=10)
    p.add_argument('--arms', default='control,full,full,control',
                   help='comma-separated arm order; use full,control to resume a reverse pair')
    p.add_argument('--start-number', type=int, default=1)
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    binaries = {'control': args.control.resolve(), 'full': args.full.resolve()}
    arms = args.arms.split(',')
    if not arms or any(arm not in binaries for arm in arms):
        p.error('--arms must contain only control and full')
    for number, arm in enumerate(arms, args.start_number):
        prefix = args.out / f'{number}-{arm}'
        before = wait_quiet(prefix.with_suffix('.preflight.jsonl'), time.monotonic() + args.wait_minutes * 60)
        env = os.environ.copy()
        env.update(STORE_BENCH_RUN='1', STORE_BENCH_BODY_PERCENT='25', STORE_BENCH_MAX_MB='12000')
        start = time.monotonic()
        with prefix.with_suffix('.log').open('w') as log, prefix.with_suffix('.samples.jsonl').open('w') as samples:
            proc = subprocess.Popen([str(binaries[arm])], stdout=log, stderr=subprocess.STDOUT, env=env)
            while proc.poll() is None:
                samples.write(json.dumps(sample()) + '\n')
                samples.flush()
                time.sleep(1)
            code = proc.wait()
        result = {'arm': arm, 'exit_code': code, 'preflight': before, 'duration_s': time.monotonic() - start,
                  'binary_sha256': sha(binaries[arm]), 'log_sha256': sha(prefix.with_suffix('.log')),
                  'samples_sha256': sha(prefix.with_suffix('.samples.jsonl'))}
        prefix.with_suffix('.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result), flush=True)
        if code != 0:
            raise SystemExit(code)


if __name__ == '__main__':
    main()
