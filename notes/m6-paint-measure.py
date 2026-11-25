"""Measure the release TUI on a fresh 100k-row project. See notes/m2-tick.md."""

import argparse
import bisect
import csv
from contextlib import ExitStack
from decimal import Decimal
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import time


ROW_COUNT = 100_000
TARGET_RATE = 5_000
P95_LIMIT_MS = 50
SECOND = 1_000_000_000
WARMUP = 15
DURATION = 30


def seed(project):
    # The CLI initialized this disposable project. Use the same summary row
    # fixture as the 100k attach integration test, without captured bodies.
    with sqlite3.connect(project / ".teapot/project.db") as conn:
        conn.execute(
            """WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < ?)
               INSERT INTO flows (id,state,origin,provenance,started_at,scheme,host,
                                  host_rev,port,method,path,status,noise)
               SELECT i,'complete','proxy','relayed',0,'http','example.test',
                      'tset.elpmaxe',80,'GET','/seed',200,'none' FROM n""",
            (ROW_COUNT,),
        )


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def observe_tail(tail, path):
    with path.open("w") as log:
        for line in tail.stdout:
            log.write(f"{time.monotonic_ns()} {line}")


def run(args):
    project, output = args.project.resolve(), args.output.resolve()
    if project.exists():
        raise SystemExit("project must be a new disposable directory")
    output.mkdir(parents=True)
    workspace = args.workspace.resolve()
    release = workspace / "target/release"
    harness = workspace / "spikes/s2/target/release/harness"
    with tempfile.TemporaryDirectory(prefix="tp-rt-", dir="/tmp") as runtime, ExitStack() as stack:
        # Clean inherited proxy/TUI settings and isolate CA/runtime state.
        env = {"PATH": os.environ["PATH"], "HOME": runtime, "XDG_RUNTIME_DIR": runtime}

        def cli(*cmd):
            raw = subprocess.check_output(
                [release / "teapot", "--project", project, *cmd, "--json"],
                env=env, text=True, timeout=60,
            )
            return json.loads(raw.splitlines()[-1])

        def child(cmd, name, capture_stdout=False):
            stdout = subprocess.PIPE if capture_stdout else stack.enter_context(
                (output / f"{name}.stdout").open("w")
            )
            stderr = stack.enter_context((output / f"{name}.stderr").open("w"))
            process = stack.enter_context(subprocess.Popen(
                cmd, env=env, stdout=stdout, stderr=stderr, text=True,
            ))
            stack.callback(stop, process)
            return process

        cli("projects", "init", project)
        seed(project)
        origin = child([release / "teapot-testbed"], "testbed", capture_stdout=True)
        plain = origin.stdout.readline().split()
        if len(plain) != 2 or plain[0] != "plain":
            raise RuntimeError(f"unexpected testbed startup: {plain}")
        started = cli("proxy", "start", "--no-enforce", "--detach", "--listen", "127.0.0.1:0")
        engine = started["proxy"]["engine"]
        stack.callback(cli, "proxy", "stop")
        tail = child(
            [release / "teapot", "--project", project, "flows", "tail", "--json"],
            "tail", capture_stdout=True,
        )
        reader = threading.Thread(target=observe_tail, args=(tail, output / "tail.jsonl"))
        reader.start()
        stack.callback(reader.join, 10)
        stack.callback(stop, tail)
        time.sleep(2)
        tui = child([
            harness, "--paint-marker", "--cols", "160", "--rows", "48",
            "--warmup", str(WARMUP), "--duration", str(DURATION), "--interval-ms", "100",
            "--out", output / "paint", "--", release / "teapot", "--project", project,
        ], "harness")
        load = None
        if not args.idle:
            time.sleep(5)
            command = [
                "oha", "-z", "45s", "-w", "-c", str(args.concurrency),
                "-x", f"http://{engine['listener']}", "--output-format", "json",
            ]
            if args.qps:
                command.extend(["-q", str(args.qps)])
            load = child([*command, f"{plain[1]}/hello"], "oha")
        if tui.wait(timeout=90) or (load is not None and load.wait(timeout=90)):
            raise RuntimeError("measurement process failed; see retained stdout and stderr")
        status = cli("proxy", "status")
        (output / "proxy-status.json").write_text(json.dumps(status, indent=2) + "\n")


def report(output):
    prefixes = ("monotonic start ns", "measurement start ns", "measurement end ns", "missed key paints")
    metrics = {}
    for line in (output / "paint.txt").read_text().splitlines():
        key, _, value = line.partition(": ")
        if key in prefixes:
            metrics[key] = int(value)
        if line.startswith("key-to-paint all:"):
            print(line)

    completions = []
    seen = set()
    gaps = 0
    with (output / "tail.jsonl").open() as tail:
        for line in tail:
            stamp, raw = line.split(" ", 1)
            item = json.loads(raw)
            if item.get("item") == "gap":
                gaps += 1
            if item.get("item") == "flow" and item["id"] not in seen:
                seen.add(item["id"])
                completions.append(int(stamp))

    def arrivals(start, end):
        return bisect.bisect_left(completions, end) - bisect.bisect_left(completions, start)

    start = metrics["measurement start ns"]
    rates = [arrivals(t, t + SECOND) for t in range(start, start + DURATION * SECOND, SECOND)]
    with (output / "paint.samples.csv").open() as csv_file:
        samples = list(csv.DictReader(csv_file))
    rows = [int(row["rows"]) for row in samples if row["rows"]]
    epochs = sorted({int(row["store_epoch"]) for row in samples if row["store_epoch"]})
    sequences = [int(row["end_seq"]) for row in samples if row["end_seq"]]
    source_gaps = [int(row["source_gaps"]) for row in samples if row.get("source_gaps")]
    key_rates = []
    paint_times = []
    for sample in samples:
        key_ns = metrics["monotonic start ns"] + int(Decimal(sample["t_s"]) * SECOND)
        key_rates.append(arrivals(key_ns - SECOND, key_ns))
        paint_times.append(key_ns + int(Decimal(sample["latency_ms"]) * 1_000_000))
    latencies = sorted(float(row["latency_ms"]) for row in samples)
    p95 = latencies[((len(latencies) - 1) * 95 + 50) // 100] if latencies else None
    capture_load_qualified = (
        metrics["measurement end ns"] >= start + DURATION * SECOND
        and len(rows) == len(samples) > 0 and min(rows) >= ROW_COUNT
        and gaps == 0 and min(rates) >= TARGET_RATE
    )
    # Each store replacement increments the epoch and can jump the sequence
    # by an entire snapshot. Count only an uninterrupted epoch.
    applied = None
    applied_bins = []
    if len(epochs) == 1 and len(sequences) == len(samples) > 1:
        elapsed = Decimal(samples[-1]["t_s"]) - Decimal(samples[0]["t_s"])
        applied = float((sequences[-1] - sequences[0]) / elapsed)
        for t in range(start, start + DURATION * SECOND, SECOND):
            # Count only between paints wholly inside each bin. Leave a
            # microsecond margin for the latency field's decimal rounding.
            first = bisect.bisect_left(paint_times, t + 1000)
            last = bisect.bisect_right(paint_times, t + SECOND - 1000) - 1
            applied_bins.append(sequences[last] - sequences[first] if first < last else 0)
    bridge_load_qualified = (
        capture_load_qualified and bool(applied_bins) and min(applied_bins) >= TARGET_RATE
        and len(source_gaps) == len(samples)
        and source_gaps[0] == source_gaps[-1] and all(row["loading"] == "0" for row in samples)
    )
    result = {
        "distinct_completions_observed": len(completions),
        "tail_gaps_reported": gaps,
        "completed_flows_by_second": rates,
        "observed_rates_before_keys_min_max": [min(key_rates), max(key_rates)] if key_rates else None,
        "keys_with_at_least_5000_preceding_flows": sum(rate >= TARGET_RATE for rate in key_rates),
        "sample_count": len(samples),
        "missed_key_paints": metrics["missed key paints"],
        "sampled_rows_min_max": [min(rows), max(rows)] if rows else None,
        "store_epochs": epochs,
        "end_seq_first_last": [sequences[0], sequences[-1]] if sequences else None,
        "bridge_gaps_first_last": [source_gaps[0], source_gaps[-1]] if source_gaps else None,
        "keys_during_loading": sum(row.get("loading") == "1" for row in samples) if source_gaps else None,
        "applied_rows_per_second_same_epoch": applied,
        "applied_rows_by_second_lower_bound": applied_bins,
        "p95_ms": p95,
        "capture_load_qualified": capture_load_qualified,
        "bridge_load_qualified": bridge_load_qualified,
        "latency_target_met": (
            bridge_load_qualified and metrics["missed key paints"] == 0 and p95 <= P95_LIMIT_MS
        ),
    }
    (output / "qualification.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("project", type=Path, help="new disposable project directory")
    parser.add_argument("output", type=Path, help="new output directory")
    parser.add_argument("--concurrency", type=int, default=128)
    parser.add_argument("--qps", type=int, help="optional offered request-rate cap")
    parser.add_argument("--idle", action="store_true")
    args = parser.parse_args()
    print("Host load averages", os.getloadavg(), flush=True)
    run(args)
    report(args.output)
