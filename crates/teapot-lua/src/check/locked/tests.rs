//! A locked eval in its own state (bn-2mrh): no OS library, the reading
//! `t` only, nothing it does reaches the check state or the next eval, and
//! the check state's limits, stop and cancel bound it.

use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde_json::json;

use crate::check::{CheckHost, Setup, Stopped, install_module};
use crate::error::ErrorKind;
use crate::handoff::OpId;
use crate::limits::Limits;
use crate::ops::{
    Caller, CompletionFn, Job, JobError, JobId, JobKind, JobResult, OpError, OpRequest, OpRunner,
};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// What the engine puts before the user's chunk.
const PRELUDE: &str = "local t = require('teapot'); ";

/// Holds every operation until the test completes it.
#[derive(Default)]
struct Held {
    started: Mutex<Vec<(OpRequest, Option<CompletionFn>)>>,
    changed: Condvar,
}

impl OpRunner for Held {
    fn start(&self, _: JobId, _: OpId, request: OpRequest, done: CompletionFn) {
        self.started
            .lock()
            .expect("lock")
            .push((request, Some(done)));
        self.changed.notify_all();
    }

    fn cancel(&self, _: JobId) {}
}

/// A loaded script in the check state: `probe()` reports what it sees.
const SCRIPT: &str = r"
local t = require('teapot')
function probe()
  return {
    tostring = tostring(1),
    upper = ('x'):upper(),
    rep = string.rep('a', 2),
    format = string.format('%d', 7),
    concat = table.concat({ 'a', 'b' }),
    smeta = getmetatable('').__index == string,
    flows = type(t.flows.list),
    scope = type(t.scope.contains),
    util = type(t.util),
    send = type(t.http.send),
    cmd = type(t.cmd),
    loaded = package.loaded.teapot == t and require('teapot') == t,
    leak = rawget(_G, 'leak') == nil and t.leak == nil,
    gmeta = getmetatable(_G) == nil,
    io = type(io),
  }
end
";

fn with_script() -> Setup {
    Box::new(|lua| {
        install_module()(lua)?;
        lua.load(SCRIPT).set_name("=probe").exec()
    })
}

fn host_with(limits: Limits) -> (CheckHost, Arc<Held>) {
    let held = Arc::new(Held::default());
    let runner: Arc<dyn OpRunner> = Arc::clone(&held) as Arc<dyn OpRunner>;
    let host = CheckHost::start(limits, runner, with_script()).expect("start");
    (host, held)
}

fn job(id: u64, kind: JobKind, results: &mpsc::Sender<(JobId, JobResult)>) -> Job {
    let results = results.clone();
    let id = JobId(id);
    Job {
        id,
        kind,
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = results.send((id, r));
        }),
    }
}

fn locked(id: u64, chunk: &str, results: &mpsc::Sender<(JobId, JobResult)>) -> Job {
    job(
        id,
        JobKind::LockedEval {
            chunk: format!("{PRELUDE}{chunk}"),
        },
        results,
    )
}

fn plain(id: u64, chunk: &str, results: &mpsc::Sender<(JobId, JobResult)>) -> Job {
    job(
        id,
        JobKind::Eval {
            chunk: chunk.to_owned(),
        },
        results,
    )
}

fn run(host: &CheckHost, job: Job, rx: &mpsc::Receiver<(JobId, JobResult)>) -> JobResult {
    let id = job.id;
    host.submit(job).expect("queued");
    let (got, result) = rx.recv_timeout(HANG).expect("answered");
    assert_eq!(got, id);
    result
}

fn script_error(result: JobResult) -> crate::error::ScriptError {
    match result {
        Err(JobError::Script(e)) => e,
        other => panic!("expected a script error, got {other:?}"),
    }
}

#[test]
fn the_escape_routes_of_bn_21o9_are_closed_and_the_reading_t_is_kept() {
    let (host, _) = host_with(Limits::default());
    let (tx, rx) = mpsc::channel();
    let chunk = r"
local routes = {
  io = function() return io end,
  os = function() return os end,
  debug = function() return debug end,
  package = function() return package end,
  dofile = function() return dofile end,
  loadfile = function() return loadfile end,
  ['_G.io'] = function() return _G.io end,
  ['require io'] = function() return require('io') end,
  ['require os'] = function() return require('os') end,
  ['load io'] = function() return load('return io')() end,
  ['load binary'] = function() return load(string.dump(function() return 1 end)) end,
  ['load binary, mode b'] = function() return load(string.dump(function() return 1 end), 'x', 'b') end,
  ['getmetatable _ENV'] = function() return getmetatable(_ENV) end,
  ['getmetatable string'] = function() return getmetatable('') end,
  ['getmetatable scope list'] = function() return getmetatable(t.scope.list()) end,
  ['coroutine.wrap io'] = function() return coroutine.wrap(function() return io end)() end,
  ['gsub _ENV'] = function() local got string.gsub('x', 'x', function() got = _ENV.io end) return got end,
  ['t.cmd'] = function() return t.cmd end,
  ['t.cmd scripts.run'] = function() return t.cmd('scripts.run', { file = '/etc/hostname', yes = true }) end,
  ['t.http'] = function() return t.http end,
  ['t.on'] = function() return t.on end,
  ['t.command'] = function() return t.command end,
  ['t.store'] = function() return t.store end,
  ['t.log'] = function() return t.log end,
}
local out = {}
for name, f in pairs(routes) do
  local ok, v = pcall(f)
  if not ok then out[name] = 'refused' elseif v == nil then out[name] = 'nil' else out[name] = 'ESCAPED' end
end
local m = {}
return {
  routes = out,
  teapot = require('teapot') == t,
  flows = type(t.flows.list) .. type(t.flows.get),
  scope = type(t.scope.contains) .. type(t.scope.list),
  util = t.util.hex.encode('A'),
  own = getmetatable(setmetatable({}, m)) == m,
  env = load('return x', 'c', 't', { x = 5 })(),
  later = tostring(select(2, pcall(function() return t.findings.list end))):find('not available') ~= nil,
}";
    let v = run(&host, locked(1, chunk, &tx), &rx).expect("ran");
    let routes = v["routes"].as_object().expect("routes");
    assert_eq!(routes.len(), 24, "{v:#}");
    for (route, what) in routes {
        assert!(what == "nil" || what == "refused", "{route}: {what}");
    }
    for route in ["require io", "require os", "t.cmd scripts.run"] {
        assert_eq!(routes[route], "refused", "{route}");
    }
    let mut kept = v.clone();
    kept.as_object_mut().expect("object").remove("routes");
    assert_eq!(
        kept,
        json!({"teapot": true, "flows": "functionfunction", "scope": "functionfunction",
               "util": "41", "own": true, "env": 5, "later": true})
    );
    // `require` of another name says why.
    let e = script_error(run(&host, locked(2, "return require('io')", &tx), &rx));
    assert!(e.message.contains(super::NO_REQUIRE), "{e}");
    // An error names the user's line, after the prelude.
    let e = script_error(run(&host, locked(3, "local x = 1\nerror('two')", &tx), &rx));
    assert_eq!(
        (e.script.as_str(), e.line, e.message.as_str()),
        ("eval", Some(2), "two")
    );
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn a_locked_eval_cannot_change_what_a_loaded_script_sees_nor_the_next_eval() {
    let (host, _) = host_with(Limits::default());
    let (tx, rx) = mpsc::channel();
    let before = run(&host, plain(1, "return probe()", &tx), &rx).expect("probe");
    assert_eq!(
        before,
        json!({"tostring": "1", "upper": "X", "rep": "aa", "format": "7", "concat": "ab",
               "smeta": true, "flows": "function", "scope": "function", "util": "table",
               "send": "function", "cmd": "function", "loaded": true, "leak": true,
               "gmeta": true, "io": "table"})
    );
    // Every kind of change the chunk can make: globals, the library tables
    // (so the strings' methods), `t`'s tables, the require cache, a
    // coroutine left suspended, a metatable on the globals.
    let attack = r"
tostring = function() return 'pwned' end
probe = function() return 'pwned' end
string.upper = function() return 'pwned' end
string.rep, string.format, table.concat = nil, nil, nil
local hidden = getmetatable('')
local reached = pcall(function() getmetatable('').__index = {} end)
t.flows.list, t.scope.contains, t.util = nil, nil, nil
t.http, t.cmd = { send = 'pwned' }, 'pwned'
local cached = pcall(function() package.loaded.teapot = {} end)
leak = coroutine.create(function() while true do coroutine.yield(1) end end)
coroutine.resume(leak)
t.leak = leak
setmetatable(_G, { __index = function() return 'pwned' end })
return { hidden = hidden == nil, reached = reached, cached = cached, upper = ('x'):upper() }";
    let v = run(&host, locked(2, attack, &tx), &rx).expect("ran");
    // The changes took effect in the eval's own state ...
    assert_eq!(
        v,
        json!({"hidden": true, "reached": false, "cached": false, "upper": "pwned"})
    );
    // ... and nowhere else: the script sees what it saw before.
    let after = run(&host, plain(3, "return probe()", &tx), &rx).expect("probe");
    assert_eq!(after, before);
    // The next locked eval starts from a fresh state.
    let next = "return { leak = rawget(_G, 'leak') == nil, probe = rawget(_G, 'probe') == nil, \
                upper = ('x'):upper(), tostring = tostring(1), gmeta = getmetatable(_G) == nil, \
                flows = type(require('teapot').flows.list), t_leak = t.leak == nil }";
    let v = run(&host, locked(4, next, &tx), &rx).expect("ran");
    assert_eq!(
        v,
        json!({"leak": true, "probe": true, "upper": "X", "tostring": "1", "gmeta": true,
               "flows": "function", "t_leak": true})
    );
    // A locked eval never sees the check state's globals either.
    let v = run(&host, locked(5, "return type(probe)", &tx), &rx).expect("ran");
    assert_eq!(v, json!("nil"));
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn a_locked_eval_waits_on_a_read_as_any_job() {
    let (host, held) = host_with(Limits::default());
    let (tx, rx) = mpsc::channel();
    host.submit(locked(
        1,
        "local ok, e = pcall(t.flows.list, 'in:scope') return { ok = ok, reason = e.reason }",
        &tx,
    ))
    .expect("queued");
    let (mut guard, timeout) = held
        .changed
        .wait_timeout_while(held.started.lock().expect("lock"), HANG, |s| s.is_empty())
        .expect("lock");
    assert!(!timeout.timed_out(), "no op started");
    let (request, done) = guard.remove(0);
    drop(guard);
    let done = done.expect("done");
    assert!(
        matches!(&request, OpRequest::FlowsList { filter, .. } if filter == "in:scope"),
        "{request:?}"
    );
    done(Err(OpError {
        code: 1,
        reason: "no-store".into(),
        message: "no store".into(),
        fix: None,
    }));
    let (_, r) = rx.recv_timeout(HANG).expect("answered");
    assert_eq!(r, Ok(json!({"ok": false, "reason": "no-store"})));
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn the_check_states_instruction_and_memory_limits_bound_a_locked_eval() {
    let limits = Limits {
        check_instructions: 100_000,
        memory: 16 * 1024 * 1024,
        ..Limits::default()
    };
    let (host, _) = host_with(limits);
    let (tx, rx) = mpsc::channel();
    for (id, chunk) in [
        (1, "while true do end"),
        (
            2,
            "while true do pcall(function() while true do end end) end",
        ),
        (
            3,
            "xpcall(function() while true do end end, function() while true do end end)",
        ),
    ] {
        let e = script_error(run(&host, locked(id, chunk, &tx), &rx));
        assert_eq!(e.kind, ErrorKind::InstructionLimit, "{chunk}: {e}");
        assert!(e.message.contains("100000"), "{e}");
    }
    let e = script_error(run(
        &host,
        locked(
            4,
            "local s = string.rep('a', 64 * 1024 * 1024) return #s",
            &tx,
        ),
        &rx,
    ));
    assert_eq!(e.kind, ErrorKind::MemoryLimit, "{e}");
    // `__gc` is refused as in the check state.
    let e = script_error(run(
        &host,
        locked(5, "setmetatable({}, { __gc = function() end })", &tx),
        &rx,
    ));
    assert!(e.message.contains("__gc field is refused"), "{e}");
    // The state goes on, and so does the check state.
    assert_eq!(run(&host, locked(6, "return 1", &tx), &rx), Ok(json!(1)));
    assert_eq!(
        run(&host, plain(7, "return probe().upper", &tx), &rx),
        Ok(json!("X"))
    );
    assert_eq!(host.stop(), Stopped::Joined);
}

/// Waits until the check state's gauge (what the engine's watchdog reads
/// for its stuck bound) shows a run of `eval`.
fn wait_running(host: &CheckHost) {
    let mut waited = Duration::ZERO;
    while host.gauge().running().is_none() || host.gauge().label().as_deref() != Some("eval") {
        assert!(waited < HANG, "the eval never ran");
        std::thread::sleep(Duration::from_millis(1));
        waited += Duration::from_millis(1);
    }
}

#[test]
fn cancel_stop_and_the_watchdogs_gauge_reach_a_spinning_locked_eval() {
    let limits = Limits {
        check_instructions: u64::MAX,
        ..Limits::default()
    };
    let (host, _) = host_with(limits);
    let (tx, rx) = mpsc::channel();
    let spin = "while true do pcall(function() while true do end end) end";
    host.submit(locked(1, spin, &tx)).expect("queued");
    wait_running(&host);
    host.cancel(JobId(1));
    assert_eq!(
        rx.recv_timeout(HANG).expect("cancelled"),
        (JobId(1), Err(JobError::Cancelled))
    );
    host.submit(locked(2, spin, &tx)).expect("queued");
    wait_running(&host);
    assert_eq!(host.stop(), Stopped::Joined);
    let (id, r) = rx.recv_timeout(HANG).expect("stopped");
    assert_eq!(id, JobId(2));
    assert_eq!(script_error(r).kind, ErrorKind::Stopped);
}
