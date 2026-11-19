//! Pass mark 1: for each of 100 seeds, two runs with the same seed give an identical
//! HTTP-level trace. Also: different seeds give different interleavings.

use std::collections::HashSet;
use std::time::Instant;

use teapot_spike_s4::*;

/// Runs `sc` twice per seed for 100 seeds; asserts same-seed identity; returns the number
/// of distinct completion orders across seeds.
fn hundred_seeds(name: &str, sc: &Scenario) -> usize {
    let t0 = Instant::now();
    let mut orders = HashSet::new();
    let mut fingerprints = HashSet::new();
    let mut misses = Vec::new();
    let mut strict_misses = Vec::new();
    // Digest over all 100 traces: compare between processes (HashMap seeds differ).
    let mut digest = 0u64;
    for seed in 0..100u64 {
        let a = run_scenario(seed, sc);
        let b = run_scenario(seed, sc);
        // Sanity: the scenario really ran and every request succeeded.
        assert_eq!(
            a.trace.requests.len(),
            sc.clients * sc.requests,
            "seed {seed}"
        );
        assert!(
            a.trace
                .requests
                .iter()
                .all(|r| r.outcome == "ok" && r.status == 200)
        );
        assert!(
            a.trace
                .handlers
                .iter()
                .all(|(_, h, cancelled)| h == "Clean" && !cancelled)
        );
        if a.trace != b.trace {
            misses.push(seed);
        }
        // Stricter than the pass mark: the lab's own schedule and the ciphertext byte
        // counts at every connection end are identical too.
        if a.report.trace_fingerprint != b.report.trace_fingerprint
            || a.report.steps_total != b.report.steps_total
            || a.wire != b.wire
            || a.client_wire != b.client_wire
        {
            strict_misses.push(seed);
        }
        orders.insert(a.trace.order());
        fingerprints.insert(a.report.trace_fingerprint);
        digest = fnv1a(format!("{digest}{:?}{:?}", a.trace, a.wire).as_bytes());
    }
    let wall = t0.elapsed();
    eprintln!(
        "[{name}] 100 seeds x 2 runs: wall {wall:?}; same-seed trace mismatches {misses:?}; \
         schedule/ciphertext mismatches {strict_misses:?}; \
         distinct completion orders {}; distinct lab trace fingerprints {}; digest {digest:016x}",
        orders.len(),
        fingerprints.len()
    );
    assert!(
        misses.is_empty(),
        "[{name}] same seed gave different traces: {misses:?}"
    );
    assert!(
        strict_misses.is_empty(),
        "[{name}] same seed, different schedule: {strict_misses:?}"
    );
    orders.len()
}

#[test]
fn pass_mark_100_seeds_identical_trace() {
    // 4 clients x 5 keep-alive requests, CONNECT + TLS both legs, 1 virtual worker.
    let distinct = hundred_seeds("default", &Scenario::default());
    assert!(
        distinct > 50,
        "the seed barely changes the interleaving: {distinct}"
    );
}

#[test]
fn pass_mark_100_seeds_four_workers_short_io() {
    // Harder: 4 virtual workers and every read/write on every leg cut to 1..=7 bytes.
    let sc = Scenario {
        workers: 4,
        chop: Some(7),
        ..Scenario::default()
    };
    let distinct = hundred_seeds("workers=4 chop=7", &sc);
    assert!(distinct > 20, "{distinct}");
}

/// The determinism hazard found by this spike, kept as a measurement rather than a pass
/// mark: with ECDSA certificates (what spike 1 and plan 6.3 use), signature lengths vary
/// with OS randomness, so under short reads the number of polls, and hence the schedule,
/// varies between two runs with the same seed. Run with `--ignored --nocapture`.
#[test]
#[ignore]
fn measure_ecdsa_vs_ed25519_matrix() {
    for keys in [KeyAlg::EcdsaP256, KeyAlg::Ed25519] {
        for (workers, chop) in [
            (1usize, None),
            (4, None),
            (1, Some(64)),
            (4, Some(7)),
            (1, Some(1)),
        ] {
            let sc = Scenario {
                workers,
                chop,
                keys,
                ..Scenario::default()
            };
            let t0 = Instant::now();
            let (mut trace_diff, mut sched_diff, mut wire_diff) = (0, 0, 0);
            let mut orders = HashSet::new();
            for seed in 0..100u64 {
                let a = run_scenario(seed, &sc);
                let b = run_scenario(seed, &sc);
                trace_diff += usize::from(a.trace != b.trace);
                sched_diff += usize::from(
                    a.report.trace_fingerprint != b.report.trace_fingerprint
                        || a.report.steps_total != b.report.steps_total,
                );
                wire_diff += usize::from(a.wire != b.wire || a.client_wire != b.client_wire);
                orders.insert(a.trace.order());
            }
            eprintln!(
                "{keys:?} workers={workers} chop={chop:?}: wall {:?}, seeds with same-seed \
                 trace mismatch {trace_diff}, schedule mismatch {sched_diff}, ciphertext \
                 byte-count mismatch {wire_diff}, distinct orders {}",
                t0.elapsed(),
                orders.len()
            );
        }
    }
}
