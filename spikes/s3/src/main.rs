//! Benchmark: hook round trip, idle and while 50 checks wait on 2 s responses.
//!
//! Usage: cargo run --release -- [calls_per_run] [rounds] [paced_calls]

use std::sync::Arc;
use std::time::{Duration, Instant};

use asupersync::Cx;
use spike_s3::check::{CheckHost, CheckMsg};
use spike_s3::hook::{HookHost, Summary, measure, summarize};
use spike_s3::{CHECK_SCRIPT, HOOK_SCRIPT, runtime};

const WORKERS: usize = 4;
const CHECKS: usize = 50;
const IO_DELAY: Duration = Duration::from_secs(2);
/// Each unpaced run lasts at least this long, so the loaded runs span several
/// rounds of check completions and relaunches.
const MIN_WALL: Duration = Duration::from_secs(6);

fn line(label: &str, s: Summary, failures: usize, wall: Duration) {
    println!(
        "{label:<28} n={:>7} p50={:>7.1}us p95={:>7.1}us p99={:>7.1}us max={:>9.1}us mean={:>7.1}us fail={failures} wall={:.2}s",
        s.n,
        s.p50,
        s.p95,
        s.p99,
        s.max,
        s.mean,
        wall.as_secs_f64()
    );
}

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("numeric argument"))
        .collect();
    let n = args.first().copied().unwrap_or(100_000);
    let rounds = args.get(1).copied().unwrap_or(3);
    let paced = args.get(2).copied().unwrap_or(5_000);

    asupersync::runtime::metrics::reset();
    let rt = runtime(WORKERS);
    let snap = rt.io_reactor_capability_snapshot();
    println!(
        "asupersync reactor backend: {:?} (selection fallback: {:?})",
        snap.backend(),
        snap.selection_fallback()
    );

    let hook = Arc::new(HookHost::start(HOOK_SCRIPT, 1024).expect("hook script"));
    let checks = Arc::new(CheckHost::start(CHECK_SCRIPT, rt.handle(), IO_DELAY).expect("check script"));

    let h2 = hook.clone();
    let c2 = checks.clone();
    rt.block_on(async move {
        let cx = Cx::current().expect("cx in block_on");
        let mut task = cx
            .spawn(move |cx| async move { bench(&cx, &h2, &c2, n, rounds, paced).await })
            .expect("spawn bench task");
        task.join(&cx).await.expect("bench task");
    });

    let st = checks.stats();
    println!(
        "checks: finished={} ops_issued={} late_ignored={} errors={} waiting={} lua_live_coroutines={}",
        st.finished, st.ops_issued, st.late_ignored, st.errors, st.waiting, st.lua_live_coroutines
    );
    println!("hook late replies: {}", hook.late_replies());
    println!("asupersync metrics: {}", asupersync::runtime::metrics::snapshot());
}

async fn wait_for_waiting(cx: &Cx, checks: &CheckHost, want: usize) {
    for _ in 0..100 {
        if checks.stats().waiting == want {
            return;
        }
        asupersync::time::sleep(cx.now(), Duration::from_millis(20)).await;
    }
    panic!("checks never reached {want} waiting");
}

async fn bench(cx: &Cx, hook: &HookHost, checks: &CheckHost, n: usize, rounds: usize, paced: usize) {
    // Warm up.
    let (_, f) = measure(cx, hook, 20_000, None, Duration::ZERO).await;
    assert_eq!(f, 0, "warm-up failures");

    let mut idle_p95 = Vec::new();
    let mut load_p95 = Vec::new();
    let mut idle_p50 = Vec::new();
    let mut load_p50 = Vec::new();
    let mut job = 100;
    for r in 0..rounds {
        let t0 = Instant::now();
        let (mut s, f) = measure(cx, hook, n, None, MIN_WALL).await;
        let wall = t0.elapsed();
        let sum = summarize(&mut s);
        line(&format!("round {r} idle"), sum, f, wall);
        idle_p95.push(sum.p95);
        idle_p50.push(sum.p50);

        job += 1;
        checks.send(CheckMsg::Start {
            job,
            check: "probe".into(),
            count: CHECKS,
            relaunch: true,
        });
        wait_for_waiting(cx, checks, CHECKS).await;
        let before = checks.stats();
        let t0 = Instant::now();
        let (mut s, f) = measure(cx, hook, n, None, MIN_WALL).await;
        let wall = t0.elapsed();
        let after = checks.stats();
        let sum = summarize(&mut s);
        line(&format!("round {r} 50 checks waiting"), sum, f, wall);
        println!(
            "    checks during run: waiting before={} after={} finished+relaunched={} errors={}",
            before.waiting,
            after.waiting,
            after.finished - before.finished,
            after.errors
        );
        load_p95.push(sum.p95);
        load_p50.push(sum.p50);
        checks.send(CheckMsg::Cancel { job });
        wait_for_waiting(cx, checks, 0).await;
    }

    if paced > 0 {
        let gap = Some(Duration::from_millis(1));
        let t0 = Instant::now();
        let (mut s, f) = measure(cx, hook, paced, gap, Duration::ZERO).await;
        line("paced 1ms idle", summarize(&mut s), f, t0.elapsed());
        job += 1;
        checks.send(CheckMsg::Start {
            job,
            check: "probe".into(),
            count: CHECKS,
            relaunch: true,
        });
        wait_for_waiting(cx, checks, CHECKS).await;
        let t0 = Instant::now();
        let (mut s, f) = measure(cx, hook, paced, gap, Duration::ZERO).await;
        line("paced 1ms 50 checks waiting", summarize(&mut s), f, t0.elapsed());
        checks.send(CheckMsg::Cancel { job });
        wait_for_waiting(cx, checks, 0).await;
    }

    let spread = |v: &[f64]| {
        let lo = v.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        (lo, hi)
    };
    let (il, ih) = spread(&idle_p95);
    let (ll, lh) = spread(&load_p95);
    let (il50, ih50) = spread(&idle_p50);
    let (ll50, lh50) = spread(&load_p50);
    println!("idle   p95 range {il:.1}..{ih:.1}us  p50 range {il50:.1}..{ih50:.1}us");
    println!("loaded p95 range {ll:.1}..{lh:.1}us  p50 range {ll50:.1}..{lh50:.1}us");
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    println!(
        "mean p95 idle={:.1}us loaded={:.1}us diff={:+.1}us; noise floor (idle p95 spread)={:.1}us",
        mean(&idle_p95),
        mean(&load_p95),
        mean(&load_p95) - mean(&idle_p95),
        ih - il
    );
}
