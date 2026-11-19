//! Spike 3 tests. Run with `cargo test --release`.

use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::runtime::Runtime;
use spike_s3::check::{CheckHost, CheckMsg, CheckStats};
use spike_s3::hook::{Flow, HookHost, HookOutcome};
use spike_s3::{CHECK_SCRIPT, HOOK_SCRIPT, runtime};

/// Runs `f` as an asupersync task (not the `block_on` root) and returns its output.
fn on_runtime<T, F, Fut>(rt: &Runtime, f: F) -> T
where
    T: Send + 'static,
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        let mut h = cx.spawn(f).expect("spawn");
        h.join(&cx).await.expect("join")
    })
}

fn wait_until(checks: &CheckHost, what: &str, timeout: Duration, pred: impl Fn(&CheckStats) -> bool) -> CheckStats {
    let start = Instant::now();
    loop {
        let s = checks.stats();
        if pred(&s) {
            return s;
        }
        assert!(start.elapsed() < timeout, "timed out waiting for {what}: {s:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn reactor_is_platform_backend() {
    let rt = runtime(2);
    let backend = rt.io_reactor_capability_snapshot().backend();
    let name = format!("{backend:?}");
    assert!(name == "Epoll" || name == "IoUring", "reactor backend {name}");
    // A sleep inside a task registers with the runtime's timer driver rather
    // than the process-global fallback timer thread.
    on_runtime(&rt, move |cx: Cx| async move {
        let cx = &cx;
        asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
    });
    assert_eq!(asupersync::runtime::metrics::snapshot().timer_threads_spawned, 0);
}

#[test]
fn hook_round_trip_edits_flow() {
    let rt = runtime(2);
    let host = std::sync::Arc::new(HookHost::start(HOOK_SCRIPT, 16).expect("load"));
    let h = host.clone();
    let out = on_runtime(&rt, move |cx: Cx| async move {
        let cx = &cx;
        h.call(cx, Flow::sample(), Duration::from_secs(1)).await
    });
    match out {
        HookOutcome::Done(f) => {
            assert_eq!(f.headers.len(), 5);
            assert_eq!(f.headers[4], ("X-Debug".to_string(), "1".to_string()));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn hook_network_call_is_an_error_not_a_block() {
    let script = r#"
      local t = require("teapot")
      t.on("request", function(flow)
        if flow.method == "GET" then
          -- caught: the hook can see the error and carry on
          local ok, err = pcall(t.http.send, { url = "https://example.test/" })
          flow.headers[#flow.headers + 1] = { "X-Send-Ok", tostring(ok) }
          flow.headers[#flow.headers + 1] = { "X-Send-Err", tostring(err) }
          local ok2 = pcall(t.cmd, "flows.replay", {})
          flow.headers[#flow.headers + 1] = { "X-Cmd-Ok", tostring(ok2) }
        else
          -- uncaught: the hook fails
          t.http.send{ url = "https://example.test/" }
        end
      end)
    "#;
    let rt = runtime(2);
    let host = std::sync::Arc::new(HookHost::start(script, 16).expect("load"));
    let h = host.clone();
    let (caught, uncaught, elapsed) = on_runtime(&rt, move |cx: Cx| async move {
        let cx = &cx;
        let t0 = Instant::now();
        let mut get = Flow::sample();
        get.method = "GET".into();
        let caught = h.call(cx, get, Duration::from_secs(5)).await;
        let uncaught = h.call(cx, Flow::sample(), Duration::from_secs(5)).await;
        (caught, uncaught, t0.elapsed())
    });
    match caught {
        HookOutcome::Done(f) => {
            let get = |k: &str| f.headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            assert_eq!(get("X-Send-Ok").as_deref(), Some("false"));
            assert!(get("X-Send-Err").unwrap_or_default().contains("not available in hooks"));
            assert_eq!(get("X-Cmd-Ok").as_deref(), Some("false"));
        }
        other => panic!("unexpected {other:?}"),
    }
    match uncaught {
        HookOutcome::LuaError(e) => assert!(e.contains("t.http.send is not available in hooks"), "{e}"),
        other => panic!("unexpected {other:?}"),
    }
    // Both calls returned at once, far inside the 5 s deadline.
    assert!(elapsed < Duration::from_millis(100), "took {elapsed:?}");
}

#[test]
fn hook_deadline_times_out_and_late_reply_is_dropped() {
    let script = r#"
      local t = require("teapot")
      t.on("request", function(flow)
        if flow.url == "slow" then
          local t0 = os.clock()
          while os.clock() - t0 < 0.15 do end
        end
      end)
    "#;
    let rt = runtime(2);
    let host = std::sync::Arc::new(HookHost::start(script, 16).expect("load"));
    let h = host.clone();
    let (slow, slow_time, next) = on_runtime(&rt, move |cx: Cx| async move {
        let cx = &cx;
        let mut f = Flow::sample();
        f.url = "slow".into();
        let t0 = Instant::now();
        let slow = h.call(cx, f, Duration::from_millis(20)).await;
        let slow_time = t0.elapsed();
        // The next call queues behind the slow hook, then succeeds.
        let next = h.call(cx, Flow::sample(), Duration::from_secs(1)).await;
        (slow, slow_time, next)
    });
    assert!(matches!(slow, HookOutcome::TimedOut), "{slow:?}");
    assert!(slow_time < Duration::from_millis(100), "deadline took {slow_time:?}");
    assert!(matches!(next, HookOutcome::Done(_)), "{next:?}");
    assert_eq!(host.late_replies(), 1);
}

#[test]
fn hook_instruction_limit_stops_runaway_hook() {
    let script = r#"
      local t = require("teapot")
      t.on("request", function(flow) while true do end end)
    "#;
    let rt = runtime(2);
    let host = std::sync::Arc::new(HookHost::start(script, 16).expect("load"));
    let h = host.clone();
    let out = on_runtime(&rt, move |cx: Cx| async move { h.call(&cx, Flow::sample(), Duration::from_secs(5)).await });
    match out {
        HookOutcome::LuaError(e) => assert!(e.contains("instruction limit"), "{e}"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn fifty_checks_wait_concurrently() {
    let rt = runtime(2);
    let delay = Duration::from_millis(300);
    let checks = CheckHost::start(CHECK_SCRIPT, rt.handle(), delay).expect("load");
    let t0 = Instant::now();
    checks.send(CheckMsg::Start { job: 1, check: "probe".into(), count: 50, relaunch: false });
    let s = wait_until(&checks, "50 waiting", Duration::from_secs(1), |s| s.waiting == 50);
    assert_eq!(s.ops_issued, 50);
    let s = wait_until(&checks, "50 finished", Duration::from_secs(5), |s| s.finished == 50);
    let took = t0.elapsed();
    // Concurrent: about one delay, not fifty.
    assert!(took < delay * 3, "took {took:?}");
    assert_eq!(s.errors, 0);
    assert_eq!(s.waiting, 0);
    assert!(s.results.iter().all(|r| r.contains("200")), "{:?}", s.results);
    checks.shutdown();
}

#[test]
fn cancel_drops_coroutines_and_ignores_late_completions() {
    let rt = runtime(2);
    let delay = Duration::from_millis(200);
    let checks = CheckHost::start(CHECK_SCRIPT, rt.handle(), delay).expect("load");
    let baseline = checks.stats().lua_used_memory;

    let mut max_mem = 0;
    for cycle in 0..10u64 {
        let job = 10 + cycle;
        // Job to cancel: 50 two-step checks, each waiting on its first response.
        checks.send(CheckMsg::Start { job, check: "two-step".into(), count: 50, relaunch: true });
        // A job that is left alone must be unaffected.
        let keep = 1000 + cycle;
        checks.send(CheckMsg::Start { job: keep, check: "two-step".into(), count: 3, relaunch: false });
        wait_until(&checks, "53 waiting", Duration::from_secs(1), |s| s.waiting == 53);

        checks.send(CheckMsg::Cancel { job });
        let s = checks.stats();
        assert_eq!(s.waiting, 3, "only the kept job's coroutines remain");
        // The cancelled coroutines are unreachable and collected by Lua.
        assert_eq!(s.lua_live_coroutines, 3, "Lua still holds cancelled coroutines");

        // Late completions for the 50 cancelled coroutines arrive and are ignored;
        // the kept job runs both steps and finishes.
        let want_late = 50 * (cycle + 1);
        let want_fin = 3 * (cycle + 1);
        let s = wait_until(&checks, "late completions", Duration::from_secs(3), |s| {
            s.late_ignored == want_late && s.finished == want_fin && s.waiting == 0
        });
        assert_eq!(s.errors, 0);
        assert_eq!(s.lua_live_coroutines, 0);
        assert!(s.results.iter().all(|r| r.contains("400")), "{:?}", s.results);
        max_mem = max_mem.max(s.lua_used_memory);
    }
    // No growth across ten cancel cycles beyond a small allowance.
    let end = checks.stats().lua_used_memory;
    assert!(end < baseline + 16 * 1024, "lua memory {baseline} -> {end} (max {max_mem})");
    checks.shutdown();
}
