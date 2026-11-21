//! Lab tests of bn-30oe (M3, notes/m3-layout.md).
//!
//! Flows continue unedited and tagged; the 20th consecutive failure
//! disables (one log line, one bus event); a disabled script is not called;
//! reload re-enables; counters per script and per hook are bounded and
//! shown by the health report (`proxy status --json`).
//!
//! Through the production exchange driver and the engine's own Lua stage,
//! with a real hook thread (`lua_edit::flow_through`).

use teapot_engine::capture::bus::{BusConfig, EngineEvent, Event, EventBus, EventKind, Item};
use teapot_engine::lua::health::DISABLED;
use teapot_engine::lua::stage::ERROR_TAG;
use teapot_engine::obs::counters::Counters;
use teapot_store::config::lua::LuaConfig;

use crate::lua_edit::{Flowed, RESPONSE, flow_through};
use crate::lua_stage::{HANG_GUARD, ScriptHost, on_runtime};

/// Raises an error on every request, on line 3 of its file.
const FAILS: &str = "local t = require('teapot')\n\
t.on('request', function(f)\n\
  error('boom\\27[31m')\n\
end)\n";

/// Adds a header to every request and reads the response.
const FINE: &str = "local t = require('teapot')\n\
t.on('request', function(f)\n\
  f.request.headers:set('X-Fine', '1')\n\
end)\n";

/// Fails on a POST, then works: the counter is of failures in a row.
const SOMETIMES: &str = "local t = require('teapot')\n\
local n = 0\n\
t.on('request', function(f)\n\
  n = n + 1\n\
  if n % 3 == 0 then error('every third') end\n\
end)\n";

fn host(scripts: &[(&str, &str)]) -> ScriptHost {
    ScriptHost::load_with(
        scripts,
        LuaConfig {
            hook_deadline: HANG_GUARD,
            ..LuaConfig::default()
        },
    )
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn health_of(host: &ScriptHost, name: &str) -> teapot_engine::lua::health::ScriptHealth {
    host.lua
        .health()
        .report()
        .scripts
        .into_iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no health for {name}"))
}

#[test]
fn a_failing_hook_leaves_the_flow_unedited_and_tagged() {
    let failing = host(&[("fails", FAILS)]);
    let flowed = flow_through(&failing);
    assert!(
        flowed.tags.contains(&format!("{ERROR_TAG}:fails")),
        "{:?}",
        flowed.tags
    );
    assert_eq!(
        text(&flowed.upstream),
        "POST /v1/items?x=1 HTTP/1.1\r\nHost: app.example.test\r\nx-Odd-CASE: spaced\r\nX-Dup: 1\r\nx-dup: 2\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"a\":[1,2]}",
        "the request goes out unedited"
    );
    assert_eq!(flowed.client, RESPONSE, "the response comes back whole");
    assert!(text(&flowed.upstream).starts_with("POST /v1/items"));
    let h = health_of(&failing, "fails");
    assert_eq!((h.total.calls, h.total.errors), (1, 1));
    assert_eq!(h.state, "running");
    let last = h.last_failure.expect("a failure");
    assert_eq!(
        (last.hook.as_str(), last.kind.as_str()),
        ("request", "error")
    );
    assert_eq!(last.line, Some(3));
    assert!(last.message.contains("boom"), "{}", last.message);
    assert!(
        !last.message.contains('\u{1b}'),
        "escaped: {}",
        last.message
    );
}

#[test]
fn the_twentieth_failure_in_a_row_disables_and_reload_enables() {
    let host = host(&[("fails", FAILS), ("afine", FINE)]);
    let bus = EventBus::new(BusConfig::default(), Counters::shared());
    let events = bus.subscribe_thread(None);
    host.lua.health().bind_bus(bus);
    for n in 1..=19 {
        let flowed = flow_through(&host);
        assert!(flowed.calls >= 1, "flow {n}: the hook is called");
        assert!(
            flowed.tags.contains(&format!("{ERROR_TAG}:fails")),
            "flow {n}"
        );
    }
    assert_eq!(health_of(&host, "fails").state, "running");
    assert_eq!(health_of(&host, "fails").consecutive_failures, 19);
    // The 20th failure disables it.
    let twentieth = flow_through(&host);
    assert!(twentieth.tags.contains(&format!("{ERROR_TAG}:fails")));
    let h = health_of(&host, "fails");
    assert_eq!(h.state, DISABLED);
    assert_eq!((h.total.calls, h.total.errors), (20, 20));
    let report = host.lua.health().report();
    assert_eq!((report.disable_after, report.disabled), (20, 1));
    // The healthy script before it (load order is by name) was never counted as failing, and still runs.
    let fine = health_of(&host, "afine");
    assert_eq!(
        (
            fine.total.calls,
            fine.total.errors,
            fine.consecutive_failures
        ),
        (20, 0, 0)
    );
    assert!(
        text(&twentieth.upstream).contains("X-Fine: 1"),
        "the other script edits"
    );

    // A disabled script is not called: no tag, no error counted.
    let after = flow_through(&host);
    assert!(
        !after.tags.iter().any(|t| t.starts_with(ERROR_TAG)),
        "{:?}",
        after.tags
    );
    assert!(text(&after.upstream).contains("X-Fine: 1"));
    assert_eq!(health_of(&host, "fails").total.calls, 20);
    assert_eq!(health_of(&host, "afine").total.calls, 21);

    // One bus event, once, with the reason.
    let mut items = Vec::new();
    events.drain_into(&mut items, usize::MAX);
    let disabled: Vec<(String, String)> = items
        .iter()
        .filter_map(|i| match i {
            Item::Event(Event {
                kind: EventKind::Engine(EngineEvent::ScriptDisabled { script, reason }),
                ..
            }) => Some((script.clone(), reason.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(disabled.len(), 1, "{disabled:?}");
    assert_eq!(disabled[0].0, "fails");
    assert!(disabled[0].1.contains("20 failures"), "{}", disabled[0].1);
    assert!(
        disabled[0].1.contains("scripts reload"),
        "{}",
        disabled[0].1
    );

    // `scripts reload` enables it again and zeroes the counters.
    on_runtime(async |cx| {
        host.lua.reload_scripts(cx, None).await.expect("reload");
    });
    let h = health_of(&host, "fails");
    assert_eq!((h.state.as_str(), h.total.calls), ("running", 0));
    let flowed = flow_through(&host);
    assert!(
        flowed.tags.contains(&format!("{ERROR_TAG}:fails")),
        "called again"
    );
    assert_eq!(health_of(&host, "fails").consecutive_failures, 1);
}

#[test]
fn a_success_resets_the_run_and_the_threshold_is_a_setting() {
    // Every third call fails: never two in a row, so never disabled; with a
    // threshold of 1 the first failure disables.
    let steady = host(&[("sometimes", SOMETIMES)]);
    for _ in 0..30 {
        flow_through(&steady);
    }
    let h = health_of(&steady, "sometimes");
    assert_eq!((h.total.calls, h.total.errors), (30, 10));
    assert_eq!(h.state, "running");

    let strict = ScriptHost::load_with(
        &[("fails", FAILS)],
        LuaConfig {
            hook_deadline: HANG_GUARD,
            disable_after: 1,
            ..LuaConfig::default()
        },
    );
    flow_through(&strict);
    assert_eq!(health_of(&strict, "fails").state, DISABLED);
}

#[test]
fn counters_are_per_hook_and_bounded() {
    let both = host(&[(
        "both",
        "local t = require('teapot')\n\
         t.on('request', function(f) end)\n\
         t.on('response', function(f) error('late') end)\n",
    )]);
    for _ in 0..300 {
        let Flowed { calls, .. } = flow_through(&both);
        assert_eq!(calls, 2);
    }
    let h = health_of(&both, "both");
    assert_eq!((h.total.calls, h.total.errors), (600, 300));
    let by: Vec<(&str, u64, u64)> = h
        .hooks
        .iter()
        .map(|x| (x.hook.as_str(), x.counts.calls, x.counts.errors))
        .collect();
    assert_eq!(by, [("request", 300, 0), ("response", 300, 300)]);
    assert!(h.p95_us.is_some(), "a round trip was timed");
    // The response hook failed 300 times but each failure follows a
    // request call that ran without error: the run never reaches 20.
    assert_eq!(h.state, "running");
}

/// Holds the hook thread for a few hundred milliseconds on every request (a
/// counted loop: `os.clock` is process CPU time and runs fast when tests share
/// the process).
const STALLS: &str = "local t = require('teapot')\n\
t.on('request', function(f)\n\
  for i = 1, 6e7 do end\n\
end)\n";

#[test]
fn a_staller_is_disabled_and_its_healthy_neighbour_is_not() {
    // The deadline floor (50 ms) is real time here: the hook thread is a
    // real thread. Nothing below asserts a duration; tags and counters say
    // who was blamed (WORKER rule 11).
    let host = ScriptHost::load_with(
        &[("astall", STALLS), ("zfine", FINE)],
        LuaConfig {
            hook_deadline: std::time::Duration::from_millis(50),
            hook_instructions: 10_000_000_000,
            disable_after: 3,
            ..LuaConfig::default()
        },
    );
    // Flows during the stall run into the deadline, unedited and tagged.
    for n in 1..=3 {
        let flowed = flow_through(&host);
        assert!(
            flowed.tags.iter().any(|t| t == "script-timeout:astall"),
            "flow {n}: {:?}",
            flowed.tags
        );
        assert!(
            !text(&flowed.upstream).contains("X-Fine"),
            "flow {n} unedited"
        );
    }
    assert_eq!(health_of(&host, "astall").state, DISABLED);
    assert!(health_of(&host, "astall").total.timeouts >= 3);
    let fine = health_of(&host, "zfine");
    assert_eq!(fine.state, "running");
    assert_eq!(
        (
            fine.consecutive_failures,
            fine.total.timeouts,
            fine.total.busy
        ),
        (0, 0, 0),
        "a neighbour waiting behind the staller is not blamed"
    );
    // The calls already queued behind the staller drain (each holds the
    // thread 200 ms); then flows are not delayed and the healthy script edits.
    let mut clean = None;
    for _ in 0..200 {
        let flowed = flow_through(&host);
        if !flowed.tags.iter().any(|t| t.starts_with("script-timeout")) {
            clean = Some(flowed);
            break;
        }
    }
    let flowed = clean.expect("the thread freed up");
    assert!(
        text(&flowed.upstream).contains("X-Fine: 1"),
        "the healthy script edits"
    );
    assert!(
        !flowed.tags.iter().any(|t| t.starts_with("script-")),
        "{:?}",
        flowed.tags
    );
    let fine = health_of(&host, "zfine");
    assert_eq!(
        (fine.state.as_str(), fine.consecutive_failures),
        ("running", 0)
    );
    assert_eq!(host.lua.health().report().disabled, 1);
}

#[test]
fn a_script_that_errors_every_call_does_not_stop_the_later_scripts() {
    // bn-9lfc: "a-fails" runs first and raises on every request; "b-fine"
    // runs after it. Its edit reaches the peer on every flow, the flow is
    // tagged for the first only, only the first is charged, the first is
    // disabled at the threshold and the second never is.
    let host = host(&[("a-fails", FAILS), ("b-fine", FINE)]);
    for n in 1..=20 {
        let flowed = flow_through(&host);
        assert!(
            text(&flowed.upstream).contains("X-Fine: 1"),
            "flow {n}: the second script's edit reaches the peer"
        );
        assert!(
            flowed.tags.contains(&format!("{ERROR_TAG}:a-fails")),
            "flow {n}: {:?}",
            flowed.tags
        );
        assert!(
            !flowed.tags.contains(&format!("{ERROR_TAG}:b-fine")),
            "flow {n}: {:?}",
            flowed.tags
        );
        let fine = health_of(&host, "b-fine");
        assert_eq!((fine.total.errors, fine.consecutive_failures), (0, 0));
        assert_eq!(fine.total.calls, n);
    }
    let fails = health_of(&host, "a-fails");
    assert_eq!((fails.total.calls, fails.total.errors), (20, 20));
    assert_eq!(fails.state, DISABLED);
    assert_eq!(health_of(&host, "b-fine").state, "running");
    // Disabled: no more tag, the second script still edits.
    let after = flow_through(&host);
    assert!(!after.tags.iter().any(|t| t.starts_with(ERROR_TAG)));
    assert!(text(&after.upstream).contains("X-Fine: 1"));
    assert_eq!(health_of(&host, "b-fine").state, "running");
}

#[test]
fn a_failing_scripts_edits_do_not_reach_the_peer_but_the_later_ones_do() {
    // bn-9lfc: the first script edits, then raises; the second edits.
    const EDITS_THEN_FAILS: &str = "local t = require('teapot')\n\
t.on('request', function(f)\n\
  f.request.headers:set('X-Half', '1')\n\
  error('late')\n\
end)\n";
    let host = host(&[("a-half", EDITS_THEN_FAILS), ("b-fine", FINE)]);
    let flowed = flow_through(&host);
    let upstream = text(&flowed.upstream);
    assert!(upstream.contains("X-Fine: 1"), "{upstream}");
    assert!(!upstream.contains("X-Half"), "{upstream}");
    assert!(flowed.tags.contains(&format!("{ERROR_TAG}:a-half")));
}
