//! Lab tests of bn-2f2m (M3, notes/m3-layout.md): the Lua host fault
//! suite, batch two: the cases the M3 reviews deferred to it.
//!
//! The harnesses are `lua_faults.rs`'s ([`Host`], [`exchanges_through`],
//! [`real_engine::Running`]). Case 6 (a send the pass refuses) is in
//! `lua_http.rs`, beside its harness; the cases that need a real process
//! (a `scripts run` cancelled by its client, `t.store` after a SIGKILL) are
//! CLI tests (`crates/teapot/tests/cli/lua_faults.rs`); the `t.log` line in
//! the TUI's log view is a TUI test (`crates/teapot-tui/tests/sim/lua_log.rs`);
//! the `flow_error` warn line is a unit test in `engine/lua/events.rs`.
//!
//! No assertion reads the wall clock (WORKER rule 11): a wait for a real
//! thread polls a condition under a 30 s hang guard.
//!
//! Owner: bn-2f2m.

use std::collections::HashSet;
use std::sync::{Arc, mpsc};

use proptest::prelude::*;
use teapot_engine::lua::loader::ScriptStatus;
use teapot_engine::lua::next_job_id;
use teapot_engine::lua::runner::stop_job;
use teapot_engine::lua::stage::ERROR_TAG;
use teapot_engine::pipeline::stage::{Stage, StageSlot};
use teapot_engine::rules::stage::RulesStage;
use teapot_engine::rules::{LoadContext, Rules};
use teapot_lua::access::ScriptStore;
use teapot_lua::ops::{Caller, Job, JobId, JobKind, JobResult};
use teapot_store::config::lua::LuaConfig;

use crate::lua_edit::RESPONSE;
use crate::lua_faults::real_engine::{Running, upstream};
use crate::lua_faults::{
    FINE, Host, REQUEST, exchanges, exchanges_through, lua_path, text, tight, unedited, wait_until,
};
use crate::lua_stage::HANG_GUARD;

/// Submits `chunk` as a `lua eval` job (the path `lua eval` takes, without
/// the prelude) and waits for its result.
fn eval(host: &Host, chunk: &str) -> JobResult {
    let (tx, rx) = mpsc::channel();
    let _ = host.lua.submit(Job {
        id: next_job_id(),
        kind: JobKind::Eval {
            chunk: chunk.to_owned(),
        },
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    });
    rx.recv_timeout(HANG_GUARD).expect("the job ended")
}

// ---- 1. an operation inside the script's own coroutine (bn-1qnr) ---------------------

/// bn-1qnr: a yielding call inside a coroutine the script made itself would
/// yield to the script, not the host: before bn-2f2m the operation never
/// started and the script got its own request back as a value (`pcall`
/// said true, the value was a userdata), a lost operation. Now it raises
/// the documented error, the job ends, and the next job runs; the same
/// call from the job itself still works.
#[test]
fn an_operation_inside_a_scripts_own_coroutine_raises_the_documented_error_and_no_op_is_lost() {
    let host = Host::load(&[("b-fine", FINE)], &tight());
    for (what, chunk) in [
        (
            "coroutine.wrap",
            "local t = require('teapot')\nlocal co = coroutine.wrap(function() return t.flows.list('') end)\nlocal ok, e = pcall(co)\nreturn { ok = ok, e = tostring(e) }",
        ),
        (
            "coroutine.create",
            "local t = require('teapot')\nlocal co = coroutine.create(function() return t.cmd('proxy.status', {}) end)\nlocal ok, e = coroutine.resume(co)\nreturn { ok = ok, e = tostring(e) }",
        ),
        (
            "a wrap inside pcall inside a wrap",
            "local t = require('teapot')\nlocal outer = coroutine.wrap(function()\n  return pcall(coroutine.wrap(function() return t.http.send({ url = 'http://app.example.test/' }) end))\nend)\nlocal ok, e = outer()\nreturn { ok = ok, e = tostring(e) }",
        ),
    ] {
        let value = eval(&host, chunk).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(value["ok"], serde_json::json!(false), "{what}: {value}");
        let e = value["e"].as_str().unwrap_or_default();
        assert!(
            e.contains("cannot be called inside a coroutine the script made"),
            "{what}: {e}"
        );
    }
    // Not caught: the job fails with it, and ends.
    let failed = eval(
        &host,
        "local t = require('teapot')\nreturn coroutine.wrap(function() return t.flows.list('') end)()",
    );
    let error = format!("{:?}", failed.expect_err("the job failed"));
    assert!(
        error.contains("t.flows.list cannot be called inside a coroutine"),
        "{error}"
    );
    // The job's own call still yields to the host: on a host with no engine
    // nothing answers the op, so the job waits on it until cancelled.
    let (tx, rx) = mpsc::channel();
    let own = next_job_id();
    let _ = host.lua.submit(Job {
        id: own,
        kind: JobKind::Eval {
            chunk: "local t = require('teapot')\nlocal ok, e = pcall(t.flows.list, '')\nreturn { ok = ok, e = tostring(e) }".to_owned(),
        },
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    });
    host.lua.cancel_job(own);
    assert_eq!(
        rx.recv_timeout(HANG_GUARD).expect("ended"),
        Err(teapot_lua::ops::JobError::Cancelled),
        "it was waiting on its operation"
    );
    // A script's coroutine for anything else is fine.
    let plain = eval(
        &host,
        "local co = coroutine.wrap(function(a) local b = coroutine.yield(a + 1) return b * 2 end)\nreturn { co(1), co(5) }",
    );
    assert_eq!(plain.expect("ran"), serde_json::json!([2, 10]));
}

// ---- 2. the re-match counter (bn-3vtc)------------------------------------------------

/// bn-3vtc: a hook call queued across a reload (planned against the old set,
/// run after the hook state committed the new one) is matched again in the
/// new set, and counted (`Lua::rematched_calls`). The window is held open as
/// in `lua_faults.rs`: the new revision's check-state `start` hook waits
/// for a file. Each flow in the window counts once; none outside it.
#[test]
fn every_call_run_after_the_hook_state_committed_a_reload_is_counted_as_rematched() {
    let host = Host::load(
        &[("a-fine", FINE)],
        &LuaConfig {
            check_instructions: u64::MAX,
            ..tight()
        },
    );
    for _ in 0..5 {
        let flowed = host.flow();
        assert!(text(&flowed.upstream).contains("X-Fine: 1"));
    }
    assert_eq!(host.lua.rematched_calls(), 0, "no reload yet");
    let (committed, go) = (host.mark("committed"), host.mark("go"));
    host.write(
        "d-gate",
        &format!(
            "local t = require('teapot')
t.on('start', function(info)
  if info.role == 'hook' then io.open({}, 'w'):close() return end
  while not io.open({}) do end
end)
",
            lua_path(&committed),
            lua_path(&go)
        ),
    );
    let during = std::thread::scope(|s| {
        let reloading = s.spawn(|| host.reload());
        wait_until("the hook state to commit", || committed.exists());
        let generation = host.lua.scripts().generation;
        let during = exchanges(&host.lua, &vec![REQUEST.to_vec(); 7], RESPONSE);
        assert_eq!(
            host.lua.scripts().generation,
            generation,
            "the window was open"
        );
        std::fs::write(&go, "").expect("go");
        let set = reloading.join().expect("reload");
        assert_eq!(
            set.entry("d-gate").map(|e| e.status.clone()),
            Some(ScriptStatus::Loaded)
        );
        during
    });
    for flowed in &during {
        assert!(
            text(&flowed.upstream).contains("X-Fine: 1"),
            "matched again, not dropped"
        );
    }
    assert_eq!(host.lua.rematched_calls(), 7, "one per call in the window");
    for _ in 0..5 {
        let _ = host.flow();
    }
    assert_eq!(host.lua.rematched_calls(), 7, "none after the swap");
}

// ---- 3. one job id allocator (bn-3j1u) ------------------------------------------------

/// bn-3j1u: every Lua job (script commands, `scripts run`, `lua eval`: all
/// through `lua::commands::run_job`) takes its id from `lua::next_job_id`,
/// and the stop path's id is the same number (`runner::stop_job`). Taken
/// from many threads at once, no two ids are equal, in either space.
#[test]
fn job_ids_taken_from_many_threads_at_once_never_collide_in_the_lua_or_the_stop_space() {
    let ids: Vec<JobId> = std::thread::scope(|s| {
        // All spawned before any is joined, so they take ids at once.
        let mut takers = Vec::new();
        for _ in 0..16 {
            takers.push(s.spawn(|| (0..2_000).map(|_| next_job_id()).collect::<Vec<_>>()));
        }
        let mut all = Vec::new();
        for taker in takers {
            all.extend(taker.join().expect("taker"));
        }
        all
    });
    let lua: HashSet<u64> = ids.iter().map(|id| id.0).collect();
    let stop: HashSet<u64> = ids.iter().map(|id| stop_job(*id).0).collect();
    assert_eq!(lua.len(), ids.len());
    assert_eq!(stop.len(), ids.len());
    assert!(!lua.contains(&0), "0 is never a job");
}

// ---- 4. t.store through a real command and a real hook (bn-1gbx) -----------------------

/// bn-1gbx: on one engine, a script command and the same script's pipeline
/// hook share one `t.store`: what the command writes the next flow's hook
/// reads, and what the hook counts the command reads.
#[test]
fn a_script_command_and_its_pipeline_hook_on_one_engine_see_the_same_store() {
    const KV: &str = "local t = require('teapot')
t.command('kv.put', { help = 'Writes k; returns the hook count', mutates = false, level = 1 }, function()
  t.store.set('k', 'from-command')
  return t.store.get('hits') or 0
end)
t.on('request', function(flow)
  t.store.set('hits', (t.store.get('hits') or 0) + 1)
  flow.request.headers:set('X-K', tostring(t.store.get('k')))
end)
";
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = Running::start(
        tmp.path(),
        "[proxy]\nport = 0\nworkers = 2\n\n[[scope]]\nhost = \"127.0.0.1\"\n",
        &[("kv", KV)],
    );
    let (up, heads) = upstream();
    assert!(running.get(up, "/a").ends_with("ok"));
    assert_eq!(running.call("kv.put"), serde_json::json!(1));
    assert!(running.get(up, "/b").ends_with("ok"));
    assert!(running.get(up, "/c").ends_with("ok"));
    assert_eq!(running.call("kv.put"), serde_json::json!(3));
    let seen = heads.lock().expect("heads").clone();
    assert!(seen[0].contains("X-K: nil\r\n"), "{}", seen[0]);
    assert!(seen[1].contains("X-K: from-command\r\n"), "{}", seen[1]);
    assert!(seen[2].contains("X-K: from-command\r\n"), "{}", seen[2]);
    let engine = Arc::clone(&running.started.engine);
    assert_eq!(
        engine.lua.access().store().get("kv", "hits"),
        Some(serde_json::json!(3))
    );
    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);
}

// ---- 5. stage order (bn-39op) ---------------------------------------------------------

const SEES_RULES: &str = "local t = require('teapot')
t.on('request', function(flow)
  flow.request.headers:set('X-Lua', 'saw-' .. tostring(flow.request.headers:get('X-Rule')))
end)
t.on('response', function(flow)
  flow.response.headers:set('X-Lua-Resp', 'saw-' .. tostring(flow.response.headers:get('X-Rule-Resp')))
end)
";

const RULES: &str = "[[rules]]
name = \"req\"
kind = \"set-header\"
header = \"X-Rule\"
value = \"1\"

[[rules]]
name = \"resp\"
kind = \"set-header\"
direction = \"response\"
header = \"X-Rule-Resp\"
value = \"1\"
";

/// bn-39op end to end on a real engine: on the way out the rules run, then
/// the Lua request hook (which sees the rule's header), then the send (the
/// peer gets both); on the way back the rules run, then the Lua response
/// hook (which sees the rule's response header), then the client.
#[test]
fn rules_run_before_the_lua_hooks_in_both_directions_and_the_hook_sees_the_rules_edit() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = Running::start(
        tmp.path(),
        &format!("[proxy]\nport = 0\nworkers = 2\n\n[[scope]]\nhost = \"127.0.0.1\"\n\n{RULES}"),
        &[("sees", SEES_RULES)],
    );
    let (up, heads) = upstream();
    let reply = running.get(up, "/order");
    let seen = heads.lock().expect("heads").clone();
    assert!(seen[0].contains("X-Rule: 1\r\n"), "{}", seen[0]);
    assert!(seen[0].contains("X-Lua: saw-1\r\n"), "{}", seen[0]);
    assert!(reply.contains("X-Rule-Resp: 1\r\n"), "{reply}");
    assert!(reply.contains("X-Lua-Resp: saw-1\r\n"), "{reply}");
    assert!(reply.ends_with("ok"), "{reply}");
    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);
}

/// The same order whatever order the stages are handed over in: the
/// pipeline sorts them by slot (`Stages::new`), rules first.
#[test]
fn the_stage_order_is_the_slots_not_the_order_they_are_installed_in() {
    let host = Host::load(&[("sees", SEES_RULES)], &tight());
    let config = teapot_store::config::Config::parse_with(
        std::path::Path::new("config.toml"),
        RULES,
        teapot_store::config::SECTIONS,
    )
    .expect("config.toml");
    let section: teapot_store::config::rules::Rules = config.section().expect("rules");
    let root = tempfile::tempdir().expect("root");
    let approvals = teapot_engine::approval::ApprovalStore::new(root.path().join("state"));
    let rules = Rules::load(
        &section,
        &LoadContext {
            project_id: "lua-faults-more",
            project_root: root.path(),
            approvals: &approvals,
        },
    );
    let scope = {
        let mut s = teapot_core::scope::Scope::default();
        s.add(teapot_core::scope::ScopeEntry::parse(crate::lua_stage::APP).expect("entry"))
            .expect("scope");
        teapot_engine::gate::scope::ScopeSnapshot::new(s)
    };
    let lua: Arc<dyn Stage> = Arc::new(host.lua.stage(scope.clone()));
    let rules: Arc<dyn Stage> = Arc::new(RulesStage::new(rules, scope));
    // Lua handed over first.
    let flowed = exchanges_through(
        &[(StageSlot::Lua, lua), (StageSlot::Rules, rules)],
        &[REQUEST.to_vec()],
        RESPONSE,
    )
    .remove(0);
    let up = text(&flowed.upstream);
    assert!(
        up.contains("X-Rule: 1\r\n") && up.contains("X-Lua: saw-1\r\n"),
        "{up}"
    );
    let back = text(&flowed.client);
    assert!(
        back.contains("X-Rule-Resp: 1\r\n") && back.contains("X-Lua-Resp: saw-1\r\n"),
        "{back}"
    );
}

// ---- 8. a property over edit sequences and return values --------------------------------

/// The plan's script: applies the edits in `t.store.get('plan')` in order,
/// then returns the planned value (any return value is ignored).
const PLANNED: &str = "local t = require('teapot')
t.on('request', function(flow)
  local plan = t.store.get('plan')
  for _, op in ipairs(plan.ops) do
    if op.kind == 'set' then flow.request.headers:set(op.name, op.value)
    else flow.request.headers:remove(op.name) end
  end
  if plan.ret == 1 then return 42 elseif plan.ret == 2 then return {} elseif plan.ret == 3 then return flow end
end)
";

const NAMES: [&str; 3] = ["X-A", "X-B", "Bad Name"];
const VALUES: [&str; 3] = ["1", "two", "v\r\nInjected: 1"];

/// One plan: the edits (set or remove, name index, value index) and the
/// return value's kind.
type Plan = (Vec<(bool, usize, usize)>, u8);

fn ops() -> impl Strategy<Value = Plan> {
    (
        proptest::collection::vec((any::<bool>(), 0..3_usize, 0..3_usize), 0..8),
        0..4_u8,
    )
}

/// Runs each plan through one host and checks the flow against the model.
fn check_plans(host: &Host, clean: &[u8], plans: &[Plan]) {
    let store = host.lua.access().store();
    for (ops, ret) in plans {
        // `remove` of a bad name is not an edit worth modelling: only valid
        // names are removed.
        let json_ops: Vec<_> = ops
            .iter()
            .map(|&(set, n, v)| {
                if set {
                    serde_json::json!({ "kind": "set", "name": NAMES[n], "value": VALUES[v] })
                } else {
                    serde_json::json!({ "kind": "remove", "name": NAMES[n % 2] })
                }
            })
            .collect();
        store
            .set(
                "planned",
                "plan",
                serde_json::json!({ "ops": json_ops, "ret": ret }),
            )
            .expect("plan");
        let invalid = ops.iter().any(|&(set, n, v)| set && (n == 2 || v == 2));
        let flowed = host.flow();
        assert_eq!(flowed.client, RESPONSE, "{ops:?}");
        if invalid {
            assert_eq!(
                flowed.upstream, clean,
                "{ops:?}: the failing hook's edits are dropped"
            );
            assert!(
                flowed.tagged(&format!("{ERROR_TAG}:planned")),
                "{ops:?}: {:?}",
                flowed.tags
            );
            continue;
        }
        assert!(!flowed.any_script_tag(), "{ops:?}: {:?}", flowed.tags);
        let up = text(&flowed.upstream);
        for name in &NAMES[..2] {
            let last = ops.iter().rev().find(|&&(set, n, _)| {
                if set {
                    n < 2 && NAMES[n] == *name
                } else {
                    NAMES[n % 2] == *name
                }
            });
            let lines: Vec<_> = up
                .lines()
                .filter(|l| {
                    l.to_ascii_lowercase()
                        .starts_with(&format!("{}:", name.to_ascii_lowercase()))
                })
                .collect();
            match last {
                Some(&(true, _, v)) => {
                    assert_eq!(lines, [format!("{name}: {}", VALUES[v])], "{ops:?}\n{up}");
                }
                _ => assert!(lines.is_empty(), "{ops:?}\n{up}"),
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 8, ..ProptestConfig::default() })]

    /// Any sequence of header sets and removes, any return value: a flow
    /// whose edits are all valid carries exactly the last edit of each
    /// header; one with an invalid edit goes on unedited and tagged; the
    /// response is always whole.
    #[test]
    fn any_edit_sequence_is_applied_whole_or_not_at_all(plans in proptest::collection::vec(ops(), 1..12)) {
        let host = Host::load(&[("planned", PLANNED)], &tight());
        let clean = unedited();
        check_plans(&host, &clean.upstream, &plans);
    }
}

// ---- 9. refused script sends leave a bounded record (bn-17me) ---------------------------

/// How many refused sends the loop makes.
const LOOP: u64 = 10_000;

/// A script command that sends [`LOOP`] requests out of scope (an address
/// literal, so nothing is resolved), each with a different query, and
/// counts the refusals it caught.
const PROBE: &str = "local t = require('teapot')
t.command('probe.loop', { help = 'Sends out of scope in a loop', mutates = false, level = 1 }, function()
  local refused = 0
  for i = 1, 10000 do
    local ok, e = pcall(t.http.send, { url = 'http://192.0.2.1/p?token=s3cret' .. i })
    if not ok and e.reason == 'out-of-scope' then refused = refused + 1 end
  end
  return refused
end)
";

/// bn-17me on a real engine: a script looping over 10,000 refused sends
/// stores a bounded number of audit rows (the first at once, repeats as
/// counted rows: one per period of the engine clock and one at the stop)
/// whose counts add up to exactly 10,000. `scripts list` and `proxy
/// status` show the count while the engine runs.
#[test]
fn ten_thousand_refused_sends_store_a_bounded_number_of_rows_with_the_exact_count() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = Running::start(
        tmp.path(),
        "[proxy]\nport = 0\nworkers = 2\n\n[[scope]]\nhost = \"127.0.0.1\"\n",
        &[("probe", PROBE)],
    );
    assert_eq!(running.call("probe.loop"), serde_json::json!(LOOP));

    let listed = running.call("scripts.list");
    let row = listed
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["name"] == "probe"))
        .cloned()
        .expect("the probe row");
    assert_eq!(row["refused_sends"], serde_json::json!(LOOP), "{row}");
    let note = row["note"].as_str().expect("a note");
    assert!(
        note.contains("10000 refused sends, the last out-of-scope to http://192.0.2.1:80"),
        "{note}"
    );
    let status = running.call("proxy.status");
    let totals = &status["health"]["script_refusals"];
    assert_eq!(totals["total"], serde_json::json!(LOOP), "{status}");
    let (rows, pending) = (
        totals["rows"].as_u64().expect("rows"),
        totals["pending"].as_u64().expect("pending"),
    );
    assert!(rows >= 1 && pending < LOOP, "{totals}");

    let project = teapot_store::project::ProjectDir::new(tmp.path().join("p"));
    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);

    let conn = teapot_store::open::open_read(&project).expect("store");
    let written: Vec<teapot_store::audit::Event> = teapot_store::audit::recent(&conn, 100_000)
        .expect("audit rows")
        .into_iter()
        .filter(|e| e.command == teapot_engine::lua::refusals::COMMAND)
        .collect();
    let args: Vec<serde_json::Value> = written
        .iter()
        .map(|e| serde_json::from_str(&e.args).expect("args"))
        .collect();
    let counted: u64 = args
        .iter()
        .map(|a| a["count"].as_u64().expect("count"))
        .sum();
    assert_eq!(counted, LOOP, "exact: {args:#?}");
    // Bounded: the first row, one per period the loop spanned (by the
    // rows' own engine-clock times), and one at the stop.
    let time = |a: &serde_json::Value, key: &str| {
        time::OffsetDateTime::parse(
            a[key].as_str().expect("time"),
            &time::format_description::well_known::Rfc3339,
        )
        .expect("rfc3339")
    };
    let span = time(args.last().expect("a row"), "last_at") - time(&args[0], "first_at");
    let periods =
        span.whole_seconds().unsigned_abs() / teapot_engine::lua::refusals::FLUSH_PERIOD.as_secs();
    assert!(
        (written.len() as u64) <= 2 + periods + 1,
        "{} rows over {span}",
        written.len()
    );
    assert_eq!(args[0]["count"], serde_json::json!(1));
    assert_eq!(args[0]["repeats"], serde_json::json!(false));
    for (row, a) in written.iter().zip(&args) {
        assert_eq!(row.exit_code, 4);
        assert_eq!(row.reason.as_deref(), Some("out-of-scope"));
        assert_eq!(row.client_id.as_deref(), Some("script:probe"));
        assert_eq!(
            a["destination"],
            serde_json::json!({ "scheme": "http", "host": "192.0.2.1", "port": 80 })
        );
        assert!(!row.args.contains("s3cret"), "{}", row.args);
    }
}
