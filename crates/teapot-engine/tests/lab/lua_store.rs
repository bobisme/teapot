//! Lab tests of bn-1gbx (M3, notes/m3-layout.md).
//!
//! `t.store` against a real engine and its project database: a value set in
//! a hook is read in the check state, a value set in the check state is
//! read in a hook, both survive `scripts reload` and an engine restart, and
//! the caps raise Lua errors naming them. The Lua side alone is tested in
//! `teapot-lua` (`api/store/tests.rs`), the engine's store, scope and log
//! without Lua in `teapot-engine` (`lua/access/tests.rs`).
//!
//! The check-state reads run as `lua eval`-style jobs whose caller is the
//! script (`Caller::script`): that is what a command of the script runs as
//! (bn-6keo, not merged when this was written, registers the commands
//! themselves). The hooks are called through the engine's hook caller, as
//! the pipeline stage (bn-39op) calls them; each test hook reports what it
//! read by raising it, so the test reads it from the call's outcome.
//!
//! The engine and both Lua states run on real threads, so this is a
//! real-runtime test; every wait is a hang guard (rule 11).

use std::path::Path;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use serde_json::{Value, json};
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::call::HookRequest;
use teapot_lua::handoff::{HookEvent, HookOutcome};
use teapot_lua::ops::{Caller, Job, JobId, JobKind, JobResult};
use teapot_store::project::ProjectDir;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(60);

/// The script under test: counts its request hooks in `t.store`, and
/// reports (by raising) what it read, own write and the check state's.
const COUNTER: &str = r"
local t = require('teapot')
t.store.set('top', 'loaded')
t.on('request', function()
  local n = (t.store.get('hits') or 0) + 1
  t.store.set('hits', n)
  if t.store.get('hits') ~= n then error('its own write was not seen', 0) end
  error('hits=' .. n .. ' from_check=' .. tostring(t.store.get('from_check')), 0)
end)
";

fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(1)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
    next_job: u64,
}

impl Running {
    fn start(root: &Path) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        let scripts = root.join("config/teapot/scripts");
        std::fs::create_dir_all(&scripts).expect("scripts dir");
        std::fs::write(scripts.join("counter.lua"), COUNTER).expect("script");
        std::fs::write(
            project.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
            .with("XDG_CONFIG_HOME", root.join("config"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        let running = Self {
            started,
            thread,
            next_job: 1,
        };
        for _ in 0..600 {
            if running
                .started
                .engine
                .lua
                .scripts()
                .entry("counter")
                .is_some()
            {
                return running;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the script never loaded");
    }

    /// Runs `chunk` in the check state as a job of the `counter` script.
    fn eval(&mut self, chunk: &str) -> JobResult {
        let id = JobId(self.next_job);
        self.next_job += 1;
        let (tx, rx) = mpsc::channel();
        self.started
            .engine
            .lua
            .submit(Job {
                id,
                kind: JobKind::Eval {
                    chunk: format!("local t = require('teapot') {chunk}"),
                },
                caller: Caller {
                    script: Some("counter".to_owned()),
                    depth: 0,
                },
                done: Box::new(move |r| {
                    let _ = tx.send(r);
                }),
            })
            .expect("queued");
        rx.recv_timeout(GUARD).expect("the job finished")
    }

    /// Calls the `request` hooks once and returns what the hook reported.
    fn hook(&self) -> String {
        let lua = &self.started.engine.lua;
        on_runtime(async |cx| {
            let plan = lua
                .scripts()
                .table
                .plan(HookEvent::Request, None)
                .expect("a request hook");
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
                    if change.failed.len() == 1 && change.failed[0].script == "counter" =>
                {
                    change.failed[0].message.clone()
                }
                other => panic!("not the hook's report: {other:?}"),
            }
        })
    }

    fn reload(&self) {
        let lua = &self.started.engine.lua;
        on_runtime(async |cx| lua.reload_scripts(cx, None).await).expect("reloaded");
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

fn ok(result: JobResult) -> Value {
    result.unwrap_or_else(|e| panic!("the job failed: {e}"))
}

#[test]
fn a_value_set_in_a_hook_is_read_in_the_check_state_and_survives_reload_and_restart() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut engine = Running::start(tmp.path());

    // Hook to check: the hook's own write is seen at once, in the hook and
    // then in the check state.
    assert_eq!(engine.hook(), "hits=1 from_check=nil");
    assert_eq!(ok(engine.eval("return t.store.get('hits')")), json!(1));
    assert_eq!(
        ok(engine.eval("return t.store.get('top')")),
        json!("loaded")
    );
    // Check to hook.
    ok(engine.eval("t.store.set('from_check', { ok = true }) return true"));
    ok(engine.eval("t.store.set('from_check', 'x') return true"));
    assert_eq!(engine.hook(), "hits=2 from_check=x");
    // Three keys in all: nothing else was stored.
    let keys = engine.started.engine.lua.access().store().stats().keys;
    assert_eq!(keys, 3, "hits, top, from_check");

    // `scripts reload` keeps the values.
    engine.reload();
    assert_eq!(engine.hook(), "hits=3 from_check=x");
    assert_eq!(
        ok(engine.eval("return t.store.keys()")),
        json!(["from_check", "hits", "top"])
    );
    engine.stop();

    // On disk after a clean stop.
    let project = ProjectDir::new(tmp.path().join("p"));
    let conn = teapot_store::open::open_read(&project).expect("open");
    let rows = teapot_store::script_store::load(&conn).expect("rows");
    drop(conn);
    let rows: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|r| (r.script.as_str(), r.key.as_str(), r.value.as_str()))
        .collect();
    assert_eq!(
        rows,
        [
            ("counter", "from_check", "\"x\""),
            ("counter", "hits", "3"),
            ("counter", "top", "\"loaded\"")
        ]
    );

    // And after a restart.
    let mut engine = Running::start(tmp.path());
    assert_eq!(ok(engine.eval("return t.store.get('hits')")), json!(3));
    assert_eq!(engine.hook(), "hits=4 from_check=x");
    engine.stop();
}

#[test]
fn the_caps_raise_lua_errors_naming_them() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut engine = Running::start(tmp.path());
    let value = ok(engine.eval(
        r"local ok, e = pcall(t.store.set, 'big', string.rep('x', 70000))
          return { ok, tostring(e) }",
    ));
    assert_eq!(value[0], false);
    let message = value[1].as_str().expect("message");
    assert!(message.contains("at most 65536 bytes"), "{message}");

    let full = ok(engine.eval(
        r"local v = string.rep('x', 60000)
          for i = 1, 17 do t.store.set('k' .. i, v) end
          local ok, e = pcall(t.store.set, 'k18', v)
          return { ok, tostring(e), #t.store.keys() }",
    ));
    assert_eq!(full[0], false);
    let message = full[1].as_str().expect("message");
    assert!(message.contains("at most 1048576 bytes"), "{message}");
    // 17 values, `top`, and nothing of the refused write.
    assert_eq!(full[2], 18);

    let key = ok(engine.eval(
        r"local ok, e = pcall(t.store.get, string.rep('k', 300)) return { ok, tostring(e) }",
    ));
    assert_eq!(key[0], false);
    assert!(
        key[1]
            .as_str()
            .expect("message")
            .contains("at most 256 bytes"),
        "{key}"
    );
    engine.stop();
}
