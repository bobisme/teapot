//! `s2`: the spike TUI. See RESULTS.md for how it is driven.

use std::sync::atomic::Ordering;

use ftui_runtime::{App, ScreenMode};
use teapot_spike_s2::app::{App as Spike, Config};
use teapot_spike_s2::bridge::{spawn_engine, ProducerConfig, Shared};

struct Args {
    rate: u64,
    tick_ms: u64,
    store_cap: usize,
    prefill: usize,
    sparse: bool,
    naive: bool,
    trace: Option<std::path::PathBuf>,
    stats: Option<std::path::PathBuf>,
    winch_wake: bool,
}

fn parse() -> Args {
    let mut a = Args {
        rate: 5000,
        tick_ms: 33,
        store_cap: 100_000,
        prefill: 100_000,
        sparse: false,
        naive: false,
        trace: None,
        stats: None,
        winch_wake: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().expect("missing value");
        match k.as_str() {
            "--rate" => a.rate = v().parse().unwrap(),
            "--tick-ms" => a.tick_ms = v().parse().unwrap(),
            "--store-cap" => a.store_cap = v().parse().unwrap(),
            "--prefill" => a.prefill = v().parse().unwrap(),
            "--sparse" => a.sparse = true,
            "--naive" => a.naive = true,
            "--trace" => a.trace = Some(v().into()),
            "--stats" => a.stats = Some(v().into()),
            "--winch-wake" => a.winch_wake = true,
            other => panic!("unknown arg {other}"),
        }
    }
    a
}

fn main() -> std::io::Result<()> {
    let a = parse();
    teapot_spike_s2::set_os_thread_name("s2-ui");
    let shared = Shared::new(a.store_cap, a.naive);
    shared.winch_wake.store(a.winch_wake, Ordering::Relaxed);
    let handles = spawn_engine(
        shared.clone(),
        ProducerConfig {
            rate: a.rate,
            prefill: a.prefill,
            sparse: a.sparse,
            trace: a.trace.clone(),
        },
    );
    let summary = {
        let model = Spike::new(
            shared.clone(),
            Config {
                tick_ms: a.tick_ms,
                store_cap: a.store_cap,
            },
        );
        // ftui 0.7.0 `Program::run` consumes the model, so the summary is
        // gathered through a shared cell instead.
        let out = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let mut model = model;
        model.summary_out = Some(out.clone());
        App::new(model)
            .screen_mode(ScreenMode::AltScreen)
            .with_mouse()
            .run()?;
        let s = out.lock().unwrap().clone();
        s
    };
    shared.shutdown.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    let line = format!(
        "{summary} produced={} committed={} dirty_sent={} dirty_acked={} producer_blocked_ms={}\n",
        shared.produced.load(Ordering::Relaxed),
        shared.committed.load(Ordering::Relaxed),
        shared.dirty_sent.load(Ordering::Relaxed),
        shared.dirty_acked.load(Ordering::Relaxed),
        shared.producer_blocked_ns.load(Ordering::Relaxed) / 1_000_000
    );
    if let Some(p) = a.stats {
        std::fs::write(p, &line)?;
    } else {
        eprint!("{line}");
    }
    Ok(())
}
