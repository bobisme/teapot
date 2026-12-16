#!/usr/bin/env python3
"""bn-3mos qualification: the 100,000-flow store benchmark at schema 24.

Builds the release benchmark binary (`cargo bench --no-run --locked`), then
runs it once on the frozen bn-26wq/bn-1u2z workload (100,000 flows, eight
capture threads, 25 % body scale, indexer on, no pacing, 12 GB disk guard)
with `STORE_BENCH_MIGRATE=1`, which also times the schema 23 to 24 upgrade
of the same project and checks every answer again afterwards.

By default it first waits for ten quiet one-second samples (load1 <= 12,
CPU PSI some avg10 <= 0.20, the project device under 5 MiB/s and 50 ms busy
a second: bn-1u2z's preflight). `--no-wait` runs at once and records the
host state, for a diagnostic run on a busy machine; such a run is not
qualification evidence.

Everything is written under --out (default: <repo>/target/bn-3mos-qualify):
the raw log, one-second host samples, and a JSON summary with the binary,
Cargo.lock and log SHA-256, the commit, the host load before, during and
after, and the report lines the gate reads.

    python3 experiments/bn-3mos/qualify.py              # waits for quiet
    python3 experiments/bn-3mos/qualify.py --no-wait    # diagnostic
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[2]

# Report lines the gate reads (substring match on the benchmark's output).
KEYS = (
    '== store_100k', 'capture:', 'unpaused', 'send-to-commit', 'backlog',
    'drain', 'indexed at', 'peak RSS', 'peak disk', 'body:"invalid credentials"',
    'body:"add to basket"', '"login"', 'login ', 'migrated', 'version 23 project',
    '## ', 'verify', 'differ', 'mismatch', 'Body text', 'body_text',
)


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def device_stat(path):
    """The /sys stat file of the block device holding `path`."""
    st = os.stat(path)
    return Path(f'/sys/dev/block/{os.major(st.st_dev)}:{os.minor(st.st_dev)}/stat')


def sample(dev):
    load = [float(x) for x in Path('/proc/loadavg').read_text().split()[:3]]
    psi = float(Path('/proc/pressure/cpu').read_text().splitlines()[0].split('avg10=')[1].split()[0])
    out = {'time': time.time(), 'load1': load[0], 'load5': load[1], 'load15': load[2],
           'cpu_psi_avg10': psi}
    if dev.exists():
        fields = [int(x) for x in dev.read_text().split()]
        out.update(read_sectors=fields[2], write_sectors=fields[6], active_ms=fields[9])
    return out


def quiet(a, b):
    dt = b['time'] - a['time']
    if dt <= 0 or dt > 1.75 or 'active_ms' not in b:
        return False
    io = 512 * ((b['read_sectors'] - a['read_sectors']) + (b['write_sectors'] - a['write_sectors'])) / dt
    busy = (b['active_ms'] - a['active_ms']) / dt
    return b['load1'] <= 12 and b['cpu_psi_avg10'] <= 0.20 and io <= 5 * (1 << 20) and busy <= 50


def wait_quiet(dev, log_path, minutes):
    deadline = time.monotonic() + minutes * 60
    good, prev = 0, sample(dev)
    with log_path.open('a') as log:
        while time.monotonic() < deadline:
            time.sleep(1)
            cur = sample(dev)
            ok = quiet(prev, cur)
            log.write(json.dumps({'sample': cur, 'quiet': ok}) + '\n')
            log.flush()
            good = good + 1 if ok else 0
            if good >= 10:
                return cur
            prev = cur
    raise SystemExit(f'no ten-second quiet window in {minutes} minutes (see {log_path})')


def build():
    cmd = ['cargo', 'bench', '--locked', '-p', 'teapot-store', '--bench', 'store_100k',
           '--no-run', '--message-format=json']
    out = subprocess.run(cmd, cwd=REPO, check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        msg = json.loads(line)
        if msg.get('reason') == 'compiler-artifact' and msg['target']['name'] == 'store_100k' \
                and msg.get('executable'):
            return Path(msg['executable'])
    raise SystemExit('cargo did not report the store_100k executable')


def git(*args):
    return subprocess.run(['git', *args], cwd=REPO, capture_output=True, text=True).stdout.strip()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--out', type=Path, default=REPO / 'target' / 'bn-3mos-qualify')
    p.add_argument('--no-wait', action='store_true', help='run now and record the host state')
    p.add_argument('--wait-minutes', type=int, default=30)
    p.add_argument('--binary', type=Path, help='a prebuilt store_100k binary (default: build it)')
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime('%Y%m%dT%H%M%S')
    prefix = args.out / stamp
    binary = (args.binary or build()).resolve()
    dev = device_stat(REPO / 'target')
    before = sample(dev) if args.no_wait else wait_quiet(dev, prefix.with_suffix('.preflight.jsonl'),
                                                         args.wait_minutes)
    env = os.environ.copy()
    env.update(STORE_BENCH_RUN='1', STORE_BENCH_BODY_PERCENT='25', STORE_BENCH_MAX_MB='12000',
               STORE_BENCH_MIGRATE='1')
    log_path, samples_path = prefix.with_suffix('.log'), prefix.with_suffix('.samples.jsonl')
    start = time.monotonic()
    peak = {'load1': 0.0, 'cpu_psi_avg10': 0.0}
    with log_path.open('w') as log, samples_path.open('w') as samples:
        proc = subprocess.Popen([str(binary)], cwd=REPO, stdout=log, stderr=subprocess.STDOUT, env=env)
        while proc.poll() is None:
            s = sample(dev)
            for k in peak:
                peak[k] = max(peak[k], s[k])
            samples.write(json.dumps(s) + '\n')
            samples.flush()
            time.sleep(1)
        code = proc.wait()
    after = sample(dev)
    lines = [l.rstrip() for l in log_path.read_text().splitlines()
             if any(k in l for k in KEYS)]
    summary = {
        'qualifying': not args.no_wait,
        'exit_code': code,
        'duration_s': round(time.monotonic() - start, 1),
        'commit': git('rev-parse', 'HEAD'),
        'tree_dirty': bool(git('status', '--porcelain', '--untracked-files=no')),
        'binary': str(binary),
        'binary_sha256': sha(binary),
        'cargo_lock_sha256': sha(REPO / 'Cargo.lock'),
        'bench_source_sha256': sha(REPO / 'crates/teapot-store/benches/store_100k.rs'),
        'log_sha256': sha(log_path),
        'samples_sha256': sha(samples_path),
        'host_before': before,
        'host_peak': peak,
        'host_after': after,
        'report': lines,
    }
    prefix.with_suffix('.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))
    if args.no_wait:
        print('\nDIAGNOSTIC RUN (--no-wait): not qualification evidence; rerun on a quiet host.',
              file=sys.stderr)
    sys.exit(code)


if __name__ == '__main__':
    main()
