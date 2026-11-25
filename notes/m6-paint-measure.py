"""Measure the release TUI on a fresh 100k-row project. See notes/m2-tick.md."""

import argparse
import bisect
import csv
from contextlib import ExitStack
from collections import Counter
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
DRAIN = 10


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
    release = args.release_dir.resolve() if args.release_dir else workspace / "target/release"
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
        if args.tail_observer:
            tail = child(
                [release / "teapot", "--project", project, "flows", "tail", "--json"],
                "tail", capture_stdout=True,
            )
            reader = threading.Thread(target=observe_tail, args=(tail, output / "tail.jsonl"))
            reader.start()
            stack.callback(reader.join, 10)
            stack.callback(stop, tail)
            time.sleep(2)
        before = time.monotonic_ns()
        unix_ns = time.time_ns()
        after = time.monotonic_ns()
        (output / "clock-offset-ns").write_text(str(unix_ns - (before + after) // 2))
        tui = child([
            harness, "--paint-marker", "--cols", "160", "--rows", "48",
            "--warmup", str(WARMUP), "--duration", str(DURATION + DRAIN), "--interval-ms", "100",
            "--out", output / "paint", "--", "env", f"TEAPOT_DEBUG_BRIDGE_TRACE={output / 'bridge.jsonl'}",
            release / "teapot", "--project", project,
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
            if args.intentional_gap:
                time.sleep(WARMUP - 5 + 10)
                started_ns = time.monotonic_ns()
                cli("scope", "add", "example.test")
                (output / "reset-window-ns").write_text(
                    json.dumps([started_ns, time.monotonic_ns()]) + "\n"
                )
        if tui.wait(timeout=90) or (load is not None and load.wait(timeout=90)):
            raise RuntimeError("measurement process failed; see retained stdout and stderr")
        status = cli("proxy", "status")
        (output / "proxy-status.json").write_text(json.dumps(status, indent=2) + "\n")


def percentiles(values):
    values = sorted(values)
    if not values:
        return None
    return {
        **{f"p{p}": values[((len(values) - 1) * p + 50) // 100] for p in (50, 95, 99)},
        "max": values[-1],
    }


def bridge_report(output, completions, start, end):
    path = output / "bridge.jsonl"
    if not path.exists():
        raise RuntimeError("missing bridge trace; build the instrumented teapot release binary")
    offset = int((output / "clock-offset-ns").read_text())
    events = []
    with path.open() as trace:
        for line in trace:
            event = json.loads(line)
            event["ns"] -= offset
            events.append(event)
    report = {}
    observed = {flow_id: stamp for flow_id, stamp in completions.items() if start <= stamp < end}
    reset_path = output / "reset-window-ns"
    reset = json.loads(reset_path.read_text()) if reset_path.exists() else None
    for certified in (False, True):
        trace = [event for event in events if event["certified"] is certified]
        window = [event for event in trace if start <= event["ns"] < end]
        batches = [event["data"] for event in window if event["stage"] == "batch"]
        settled = [event for event in trace if event["stage"] == "settled" and event["ns"] < start]
        streams = {event["stream"] for event in window}
        steady = settled[-1]["stream"] if settled else None
        uninterrupted = len(streams) == 1 and steady in streams and not any(
            event["stage"] in {"gap", "ended"} for event in window
        ) and not any(batch["loading"] for batch in batches)
        applied = {}
        duplicates = 0
        for event in trace:
            if event["stage"] != "batch" or event["stream"] != steady:
                continue
            for flow_id in event["data"]["final_ids"]:
                if flow_id in applied and start <= event["ns"] < end:
                    duplicates += 1
                applied.setdefault(flow_id, event["ns"])
        bins = [0] * DURATION
        unexpected = 0
        for flow_id, stamp in applied.items():
            if start <= stamp < end:
                bins[(stamp - start) // SECOND] += 1
                unexpected += flow_id not in completions
        label = "certified" if certified else "display"
        report[label] = {
            "steady_stream": steady,
            "window_streams": sorted(streams),
            "uninterrupted": uninterrupted,
            "source_gaps": dict(Counter(
                event["data"]["source"] for event in window if event["stage"] == "gap"
            )),
            "settled": [event["data"] for event in trace if event["stage"] == "settled"],
            "snapshot_page_us": percentiles([
                event["data"]["elapsed_us"] for event in trace if event["stage"] == "page"
            ]),
            "batch_sizes": percentiles([batch["requested"] for batch in batches]),
            "dial_us": percentiles([batch["dial_us"] for batch in batches]),
            "lookup_us": percentiles([batch["lookup_us"] for batch in batches]),
            "apply_us": percentiles([batch["apply_us"] for batch in batches]),
            "pending_max": max((batch["pending"] for batch in batches), default=None),
            "pending_last": batches[-1]["pending"] if batches else None,
            "distinct_final_updates_by_second": bins,
            "duplicate_final_updates": duplicates,
            "unmatched_final_updates": unexpected,
            "observed_window_completions_pending_at_end": sum(
                applied.get(flow_id, end) >= end for flow_id in observed
            ),
            "observed_window_completions_missing_after_drain": len(observed.keys() - applied.keys()),
        }
        if reset:
            planned = [
                event for event in window if event["ns"] >= reset[0] and event["stage"] == "gap"
            ]
            recovered = [
                event for event in window if event["ns"] >= reset[0] and event["stage"] == "settled"
            ]
            if planned and recovered:
                latest = recovered[-1]
                final_ids = [
                    flow_id for event in trace
                    if event["stream"] == latest["stream"] and event["ns"] >= latest["ns"]
                    and event["stage"] == "batch"
                    for flow_id in event["data"]["final_ids"]
                ]
                final = set(final_ids)
                expected = {flow_id for flow_id, stamp in observed.items() if stamp >= latest["ns"]}
                report[label]["intentional_gap_recovery"] = {
                    "gap_sources": [event["data"]["source"] for event in planned],
                    "gap_to_settled_ms": (latest["ns"] - planned[0]["ns"]) / 1_000_000,
                    "pending_at_settled": latest["data"]["pending"],
                    "live_final_rows_after_settle_and_drain": len(final),
                    "duplicate_final_rows_after_settle": len(final_ids) - len(final),
                    "observed_completions_after_settle": len(expected),
                    "missing_after_drain": len(expected - final),
                }
    return report


def report(output, project, tail_observer):
    prefixes = ("monotonic start ns", "measurement start ns", "measurement end ns", "missed key paints")
    metrics = {}
    for line in (output / "paint.txt").read_text().splitlines():
        key, _, value = line.partition(": ")
        if key in prefixes:
            metrics[key] = int(value)
        if line.startswith("key-to-paint all:"):
            print(line)

    if tail_observer:
        seen = {}
        gaps = 0
        with (output / "tail.jsonl").open() as tail:
            for line in tail:
                stamp, raw = line.split(" ", 1)
                item = json.loads(raw)
                if item.get("item") == "gap":
                    gaps += 1
                if item.get("item") == "flow":
                    seen.setdefault(item["id"], int(stamp))
    else:
        # The engine is stopped. Read persisted responses independently of
        # both follower sockets, using the capture's recorded end times.
        offset = int((output / "clock-offset-ns").read_text())
        database = (project.resolve() / ".teapot/project.db").as_uri()
        with sqlite3.connect(f"{database}?mode=ro", uri=True) as conn:
            seen = dict(conn.execute(
                """SELECT id, ended_at - ? FROM flows WHERE id > ? AND state = 'complete'
                   AND status = 200 AND ended_at IS NOT NULL""",
                (offset, ROW_COUNT),
            ))
        gaps = 0
    completions = sorted(seen.values())
    generator_path = output / "oha.stdout"
    successful_requests = None
    if generator_path.exists():
        successful_requests = json.loads(generator_path.read_text())["statusCodeDistribution"].get("200", 0)

    def arrivals(start, end):
        return bisect.bisect_left(completions, end) - bisect.bisect_left(completions, start)

    start = metrics["measurement start ns"]
    end = start + DURATION * SECOND
    rates = [arrivals(t, t + SECOND) for t in range(start, start + DURATION * SECOND, SECOND)]
    with (output / "paint.samples.csv").open() as csv_file:
        samples = [row for row in csv.DictReader(csv_file) if (
            metrics["monotonic start ns"] + int(Decimal(row["t_s"]) * SECOND) < end
        )]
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
    with (output / "paint.proc.csv").open() as sample_file:
        rss = list(csv.DictReader(sample_file))
    p95 = latencies[((len(latencies) - 1) * 95 + 50) // 100] if latencies else None
    capture_load_qualified = (
        metrics["measurement end ns"] >= start + DURATION * SECOND
        and len(rows) == len(samples) > 0 and min(rows) >= ROW_COUNT
        and gaps == 0 and min(rates) >= TARGET_RATE
        and successful_requests == len(completions)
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
    bridge = bridge_report(output, seen, start, end)
    display = bridge["display"]
    bridge_load_qualified = (
        capture_load_qualified and display["uninterrupted"] and len(epochs) == 1
        and (not bridge["certified"]["window_streams"] or bridge["certified"]["uninterrupted"])
        and min(display["distinct_final_updates_by_second"]) >= TARGET_RATE
        and display["duplicate_final_updates"] == 0
        and display["unmatched_final_updates"] == 0
        and display["observed_window_completions_missing_after_drain"] == 0
        and len(source_gaps) == len(samples)
        and source_gaps[0] == source_gaps[-1] and all(row["loading"] == "0" for row in samples)
    )
    recovery = [item.get("intentional_gap_recovery") for item in bridge.values()]
    recovery_qualified = None
    if (output / "reset-window-ns").exists():
        recovery_qualified = (
            capture_load_qualified and all(
                item is not None and item["gap_sources"] == ["bus"]
                and item["observed_completions_after_settle"] > 0
                and item["duplicate_final_rows_after_settle"] == item["missing_after_drain"] == 0
                for item in recovery
            )
        )
    result = {
        "distinct_completions_observed": len(completions),
        "generator_successful_requests": successful_requests,
        "completion_source": "legacy-tail" if tail_observer else "persisted-flow-end",
        "tail_gaps_reported": gaps if tail_observer else None,
        "completed_flows_by_second": rates,
        "observed_rates_before_keys_min_max": [min(key_rates), max(key_rates)] if key_rates else None,
        "keys_with_at_least_5000_preceding_flows": sum(rate >= TARGET_RATE for rate in key_rates),
        "sample_count": len(samples),
        "missed_key_paints": metrics["missed key paints"],
        "sampled_rows_min_max": [min(rows), max(rows)] if rows else None,
        "sampled_peak_tui_rss_kib": max((int(row["rss_kib"]) for row in rss), default=None),
        "sampled_peak_tui_rss_kib_in_window": max((
            int(row["rss_kib"]) for row in rss
            if start <= metrics["monotonic start ns"] + int(Decimal(row["t_s"]) * SECOND) < end
        ), default=None),
        "store_epochs": epochs,
        "end_seq_first_last": [sequences[0], sequences[-1]] if sequences else None,
        "bridge_gaps_first_last": [source_gaps[0], source_gaps[-1]] if source_gaps else None,
        "keys_during_loading": sum(row.get("loading") == "1" for row in samples) if source_gaps else None,
        "applied_rows_per_second_same_epoch": applied,
        "applied_rows_by_second_lower_bound": applied_bins,
        "bridge": bridge,
        "paint_latency_ms": percentiles(latencies),
        "p95_ms": p95,
        "capture_load_qualified": capture_load_qualified,
        "bridge_load_qualified": bridge_load_qualified,
        "intentional_gap_recovery_qualified": recovery_qualified,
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
    parser.add_argument("--release-dir", type=Path, help="use retained release binaries")
    parser.add_argument("--concurrency", type=int, default=128)
    parser.add_argument("--qps", type=int, help="optional offered request-rate cap")
    parser.add_argument("--idle", action="store_true")
    parser.add_argument("--intentional-gap", action="store_true", help="trigger an engine reset during capture")
    parser.add_argument("--report-only", action="store_true", help="read an existing project and output directory")
    parser.add_argument("--tail-observer", action="store_true", help="use the legacy CLI tail instead of persisted flows")
    args = parser.parse_args()
    if not args.report_only:
        print("Host load averages", os.getloadavg(), flush=True)
        run(args)
    report(args.output, args.project, args.tail_observer)
