//! Lab tests of bn-3vtc (M3, notes/m3-layout.md).
//!
//! Load order and override, a syntax error leaves the others running, 1,000
//! flows during 20 reloads see old or new, never neither or both.
//!
//! These run on the real asupersync runtime, as `lua_host.rs` does and for
//! its reasons: both Lua states are real OS threads. What a hook ran is
//! read from its call's outcome: the test scripts append their mark to
//! `_G.trace` and a last script, `zz-report`, raises `_G.trace` as its
//! error (flow edits, which would carry tags, are bn-1plx's). No wall-clock
//! bound is asserted (WORKER rule 11); the 30 s values are hang guards.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use teapot_engine::capture::bus::{BusConfig, EngineEvent, Event, EventBus, EventKind, Item};
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::HookRequest;
use teapot_engine::lua::loader::{ScriptDirs, ScriptSet, ScriptStatus, untrusted};
use teapot_engine::lua::trust::Verdict;
use teapot_engine::obs::counters::Counters;
use teapot_lua::error::outside_coroutine;
use teapot_lua::handoff::{HookEvent, HookOutcome};
use teapot_lua::hook::StopOutcome;
use teapot_lua::ops::{Caller, Job, JobId, JobKind};
use teapot_lua::script::Source;
use teapot_lua::{ErrorKind, ScriptError};
use teapot_store::config::lua::LuaConfig;

/// Only a hang guard (WORKER rule 11).
const HANG_GUARD: Duration = Duration::from_secs(30);

fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

/// A Lua host whose hook deadline is only a hang guard: a slow CI runner
/// must not turn a call into a timeout (which would look like "neither").
fn host() -> Lua {
    Lua::start(&LuaConfig {
        hook_deadline: HANG_GUARD,
        // `zz-report` raises on every call on purpose (its error is the
        // trace); the hook thread would turn it off after 20 failures in a
        // row (bn-2eis), so the threshold is as high as the config allows.
        disable_after: 1_000_000,
        ..LuaConfig::default()
    })
}

struct Dirs {
    _tmp: tempfile::TempDir,
    user: PathBuf,
    project: PathBuf,
}

impl Dirs {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = tmp.path().join("config/teapot/scripts");
        let project = tmp.path().join("project/.teapot/scripts");
        std::fs::create_dir_all(&user).expect("user");
        std::fs::create_dir_all(&project).expect("project");
        Self {
            _tmp: tmp,
            user,
            project,
        }
    }

    fn script_dirs(&self) -> ScriptDirs {
        ScriptDirs {
            user: Some(self.user.clone()),
            project: Some(self.project.clone()),
        }
    }
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(format!("{name}.lua")), text).expect("write");
}

/// A script that appends `mark` to `_G.trace` on every request.
fn tracer(mark: &str) -> String {
    format!(
        "local t = require('teapot')\nt.on('request', function()\n  _G.trace = (_G.trace or '') .. '{mark};'\nend)\n"
    )
}

/// Raises what the hooks before it traced, and clears it for the next call.
const REPORT: &str = "local t = require('teapot')
t.on('request', function()
  local trace = _G.trace or ''
  _G.trace = ''
  error(trace, 0)
end)
";

/// Sends one `request` call matched in the set running now and returns
/// what its hooks traced.
async fn trace(cx: &Cx, lua: &Lua) -> String {
    let set = lua.scripts();
    let Some(plan) = set.table.plan(HookEvent::Request, None) else {
        return String::new();
    };
    let reply = lua
        .hook()
        .call(
            cx,
            HookRequest {
                generation: plan.generation,
                event: plan.event,
                hooks: plan.hooks,
                flow: plan.flow,
            },
        )
        .await;
    match reply.outcome {
        // bn-9lfc: a plain error no longer ends the call: it is listed.
        HookOutcome::Done(change)
            if change.failed.len() == 1 && change.failed[0].script == "zz-report" =>
        {
            change.failed[0].message.clone()
        }
        other => panic!("not the report's error: {other:?}"),
    }
}

fn status<'a>(set: &'a ScriptSet, name: &str, source: Source) -> &'a ScriptStatus {
    &set.scripts
        .iter()
        .find(|e| e.id.name == name && e.id.source == source)
        .unwrap_or_else(|| panic!("{name} ({source}) not listed: {:?}", set.scripts))
        .status
}

fn failure<'a>(set: &'a ScriptSet, name: &str, source: Source) -> (&'a ScriptError, bool) {
    match status(set, name, source) {
        ScriptStatus::Failed {
            error,
            previous_running,
        } => (error, *previous_running),
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn load_order_and_override_with_a_script_in_each_place() {
    let dirs = Dirs::new();
    write(&dirs.user, "common", &tracer("user-common"));
    write(&dirs.user, "u-only", &tracer("user"));
    write(&dirs.project, "common", &tracer("project-common"));
    write(&dirs.project, "p-only", &tracer("project"));
    write(&dirs.project, "zz-report", REPORT);
    let lua = host();
    let bus = EventBus::new(BusConfig::default(), Counters::shared());
    let events = bus.subscribe_thread(None);
    on_runtime(async |cx| {
        // Untrusted, no project script runs, and none replaces the user's
        // script of its name (bn-2o5i lead decision).
        let set = lua
            .load_scripts(cx, dirs.script_dirs(), Some(&bus))
            .await
            .expect("load");
        assert_eq!(
            status(&set, "common", Source::Project),
            &ScriptStatus::Untrusted {
                changed: false,
                would_override: Some(Source::User)
            }
        );
        assert_eq!(
            status(&set, "p-only", Source::Project),
            &ScriptStatus::Untrusted {
                changed: false,
                would_override: None
            }
        );
        assert_eq!(status(&set, "u-only", Source::User), &ScriptStatus::Loaded);
        assert_eq!(status(&set, "common", Source::User), &ScriptStatus::Loaded);
        let names: Vec<&str> = set
            .running
            .iter()
            .filter(|id| id.source != Source::Bundled)
            .map(|id| id.name.as_str())
            .collect();
        assert_eq!(names, ["common", "u-only"]);

        // Trusted: user, then project, and the project's `common` replaces
        // the user's.
        lua.set_script_trust(Arc::new(|_| Verdict::Trusted));
        let set = lua.reload_scripts(cx, Some(&bus)).await.expect("reload");
        assert_eq!(trace(cx, &lua).await, "user;project-common;project;");
        assert_eq!(
            status(&set, "common", Source::User),
            &ScriptStatus::Overridden {
                by: Source::Project
            }
        );
        assert_eq!(set.generation.0, 2);
        lua.set_script_trust(untrusted());
    });
    let mut items = Vec::new();
    events.drain_into(&mut items, usize::MAX);
    let changed: Vec<u64> = items
        .iter()
        .filter_map(|i| match i {
            Item::Event(Event {
                kind: EventKind::Engine(EngineEvent::ScriptsChanged { generation }),
                ..
            }) => Some(*generation),
            _ => None,
        })
        .collect();
    assert_eq!(changed, [1, 2], "ScriptsChanged once per load");
    lua.stop();
}

#[test]
fn a_syntax_error_in_one_script_does_not_stop_the_others() {
    let dirs = Dirs::new();
    write(&dirs.user, "a", &tracer("a"));
    write(
        &dirs.user,
        "broken",
        "local t = require('teapot')\n\nt.on('request', function()\n  if then\nend)\n",
    );
    write(&dirs.user, "c", &tracer("c"));
    write(&dirs.user, "zz-report", REPORT);
    let lua = host();
    on_runtime(async |cx| {
        let set = lua
            .load_scripts(cx, dirs.script_dirs(), None)
            .await
            .expect("load");
        assert_eq!(trace(cx, &lua).await, "a;c;");
        // What `scripts list` shows (bn-3j1u): the file and the line.
        let entry = set.entry("broken").expect("listed");
        assert_eq!(
            entry.id.path.as_deref(),
            Some(dirs.user.join("broken.lua").as_path())
        );
        let (error, kept) = failure(&set, "broken", Source::User);
        assert_eq!((error.kind, error.line), (ErrorKind::Syntax, Some(4)));
        assert!(!kept);

        // A broken new revision of a running script keeps the old one, in
        // both states.
        write(
            &dirs.user,
            "a",
            &format!("{}\nerror('a v2 is broken')", tracer("a2")),
        );
        let set = lua.reload_scripts(cx, None).await.expect("reload");
        let (error, kept) = failure(&set, "a", Source::User);
        assert_eq!(error.message, "a v2 is broken");
        assert!(kept, "the previous revision runs");
        assert_eq!(set.entry("a").expect("a").registrations.hooks.len(), 1);
        assert_eq!(trace(cx, &lua).await, "a;c;");
    });
    lua.stop();
}

#[test]
fn the_same_file_is_loaded_into_both_states_and_a_top_level_yield_fails_it() {
    let dirs = Dirs::new();
    write(
        &dirs.user,
        "counted",
        &format!("_G.loads = (_G.loads or 0) + 1\n{}", tracer("counted")),
    );
    write(&dirs.user, "yields", "local x = 1\ncoroutine.yield(x)\n");
    write(
        &dirs.user,
        "zz-report",
        &REPORT.replace(
            "local trace = _G.trace or ''",
            "local trace = (_G.trace or '') .. 'loads=' .. tostring(_G.loads)",
        ),
    );
    let lua = host();
    on_runtime(async |cx| {
        let set = lua
            .load_scripts(cx, dirs.script_dirs(), None)
            .await
            .expect("load");
        // The hook state ran the file's top level once.
        assert_eq!(trace(cx, &lua).await, "counted;loads=1");
        // So did the check state.
        let (tx, rx) = std::sync::mpsc::channel();
        lua.submit(Job {
            id: JobId(1),
            kind: JobKind::Eval {
                chunk: "return _G.loads".to_owned(),
            },
            caller: Caller {
                script: None,
                depth: 0,
            },
            done: Box::new(move |r| {
                let _ = tx.send(r);
            }),
        })
        .expect("submitted");
        let loads = rx.recv_timeout(HANG_GUARD).expect("answered").expect("ran");
        assert_eq!(loads, serde_json::json!(1));
        let (error, kept) = failure(&set, "yields", Source::User);
        assert_eq!(error.message, outside_coroutine("coroutine.yield"));
        assert!(!kept);
        let names: Vec<&str> = set
            .running
            .iter()
            .filter(|id| id.source != Source::Bundled)
            .map(|id| id.name.as_str())
            .collect();
        assert_eq!(names, ["counted", "zz-report"]);
    });
    lua.stop();
}

/// The mark of revision `n` of the flipping scripts.
const fn mark(n: u64) -> &'static str {
    if n.is_multiple_of(2) { "old" } else { "new" }
}

#[test]
fn a_thousand_flows_during_twenty_reloads_see_the_old_or_the_new_hooks() {
    const FLOWS: u64 = 1_000;
    const RELOADS: u64 = 20;
    // A reload starts only after this many more flows ran, so the reloads
    // are spread over the flows (not all before or after them).
    const PER_RELOAD: u64 = FLOWS / (RELOADS + 1);
    let dirs = Dirs::new();
    // Two scripts change together at each reload: a flow that saw half of
    // a set would trace one old mark and one new one.
    let flip = |n: u64| {
        write(&dirs.user, "flip-a", &tracer(&format!("{}-a", mark(n))));
        write(&dirs.user, "flip-b", &tracer(&format!("{}-b", mark(n))));
    };
    flip(0);
    write(&dirs.user, "zz-report", REPORT);
    let lua = Arc::new(host());
    on_runtime(async |cx| {
        lua.load_scripts(cx, dirs.script_dirs(), None)
            .await
            .expect("load");
    });
    let ran = Arc::new(AtomicU64::new(0));
    let reloads_done = Arc::new(AtomicBool::new(false));
    let traffic = {
        let lua = Arc::clone(&lua);
        let ran = Arc::clone(&ran);
        let done = Arc::clone(&reloads_done);
        std::thread::spawn(move || {
            on_runtime(async |cx| {
                // Each flow with whether the last reload had returned before
                // it was matched. A flow matched before then may run the
                // previous set's hooks (it runs "the set it was matched in,
                // or the one that replaced it", teapot_lua::loader), so only
                // a flow matched after it is bound to the last revision; the
                // loop ends after at least one such flow (bn-3j6h).
                let mut seen = Vec::new();
                loop {
                    let after_reloads = done.load(Ordering::Acquire);
                    seen.push((after_reloads, trace(cx, &lua).await));
                    if ran.fetch_add(1, Ordering::Relaxed) + 1 >= FLOWS && after_reloads {
                        break;
                    }
                }
                seen
            })
        })
    };
    on_runtime(async |cx| {
        for n in 1..=RELOADS {
            while ran.load(Ordering::Relaxed) < n * PER_RELOAD {
                asupersync::time::sleep(cx.now(), Duration::from_micros(200)).await;
            }
            flip(n);
            let set = lua.reload_scripts(cx, None).await.expect("reload");
            assert_eq!(set.generation.0, n + 1);
            let user = set
                .running
                .iter()
                .filter(|id| id.source != Source::Bundled)
                .count();
            assert_eq!(user, 3, "{:?}", set.scripts);
        }
    });
    reloads_done.store(true, Ordering::Release);
    let seen = traffic.join().expect("traffic");
    assert!(seen.len() as u64 >= FLOWS);
    let old = "old-a;old-b;";
    let new = "new-a;new-b;";
    let bad: Vec<&String> = seen
        .iter()
        .map(|(_, t)| t)
        .filter(|t| *t != old && *t != new)
        .collect();
    assert!(bad.is_empty(), "flows saw neither or both: {bad:?}");
    // Both revisions ran, and every flow matched after the last reload
    // returned saw the last revision (the loop ends with one: at least one).
    assert!(seen.iter().any(|(_, t)| t == old) && seen.iter().any(|(_, t)| t == new));
    let last = if mark(RELOADS) == "old" { old } else { new };
    let after: Vec<&String> = seen.iter().filter(|(a, _)| *a).map(|(_, t)| t).collect();
    assert!(!after.is_empty() && seen.last().is_some_and(|(a, _)| *a));
    assert!(
        after.iter().all(|t| *t == last),
        "after the reloads: {after:?}"
    );
    // The reloads happened while the flows ran.
    let before_last = seen.len() as u64 - 1;
    assert!(before_last >= RELOADS * PER_RELOAD);
    let lua = Arc::into_inner(lua).expect("the only handle");
    lua.stop();
    assert_eq!(lua.hook().stop(), StopOutcome::AlreadyStopped);
}
