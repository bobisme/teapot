//! bn-26qc: what the per-instruction limiter costs. An `#[ignore]`d
//! measurement (it asserts nothing about time, WORKER rule 11).
//!
//! The same Lua loop runs in a bare `mlua::Lua`, and in one with the
//! limiter installed (`Limiter::install`: the global hook every
//! `INSTRUCTION_STEP` = 1,000 instructions, and the wrapped `xpcall`), the
//! way both of the engine's states run. Each call is bracketed by
//! `Limiter::fresh` and `settle` as the hook host does. Interleaved rounds;
//! prints ns per call and the overhead.
//!
//! ```sh
//! cargo test -p teapot-lua --release --test limiter_bench -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use mlua::Lua;
use teapot_lua::limits::{Budget, Limiter, Raise};

fn raise() -> Raise {
    Raise {
        limit: |_| mlua::Error::runtime("limit"),
        stop: || mlua::Error::runtime("stop"),
        top_level: |_| "limit".to_owned(),
    }
}

/// ns per call over `calls` calls.
fn per_call(lua: &Lua, limiter: Option<&Limiter>, n: i64, calls: u32) -> f64 {
    let f: mlua::Function = lua
        .load("return function(n) local x = 0 for i = 1, n do x = x + i % 7 end return x end")
        .eval()
        .expect("chunk");
    let began = Instant::now();
    for _ in 0..calls {
        if let Some(l) = limiter {
            l.fresh(lua);
        }
        let _: i64 = f.call(n).expect("call");
        if let Some(l) = limiter {
            l.settle(lua);
        }
    }
    began.elapsed().as_secs_f64() * 1e9 / f64::from(calls)
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

#[test]
#[ignore = "a measurement; see the module doc"]
fn limiter_cost() {
    let bare = Lua::new();
    let hooked = Lua::new();
    let limiter = Limiter::install(
        &hooked,
        Budget::new(u64::MAX / 2),
        Arc::new(AtomicBool::new(false)),
        raise(),
    )
    .expect("install");
    println!(
        "{:>10} {:>10} {:>14} {:>10}",
        "loop n", "bare ns", "limited ns", "overhead"
    );
    // About 4 VM instructions an iteration: 10 is a tiny hook, 250 about a
    // thousand instructions (one hook hit), 250,000 about a million.
    for (n, calls) in [
        (10_i64, 200_000_u32),
        (250, 100_000),
        (25_000, 2_000),
        (250_000, 200),
    ] {
        let _ = per_call(&bare, None, n, calls / 10);
        let _ = per_call(&hooked, Some(&limiter), n, calls / 10);
        let mut b = Vec::new();
        let mut h = Vec::new();
        for _ in 0..7 {
            b.push(per_call(&bare, None, n, calls));
            h.push(per_call(&hooked, Some(&limiter), n, calls));
        }
        let (b, h) = (median(b), median(h));
        println!("{n:>10} {b:>10.0} {h:>14.0} {:>9.1}%", (h - b) / b * 100.0);
    }
}
