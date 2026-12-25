//! A passive call in the check state (bn-hga0): every operation that sends
//! or changes anything is answered `not-in-passive` before the runner sees
//! it, reads reach the runner, the budget spans the call's resumes, and the
//! result is what `run` returned.

use std::sync::mpsc;
use std::time::Duration;

use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Timing, WireBytes,
};

use super::*;
use crate::error::not_in_passive;
use crate::handoff::{BodyState, FlowSnapshot};
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, JobResult};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// Records every operation that reaches it and answers each at once.
#[derive(Default)]
struct Recording {
    seen: Mutex<Vec<OpRequest>>,
}

impl OpRunner for Recording {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let answer = match &request {
            OpRequest::FlowsGet { .. } => OpValue::Flow(Box::new(snapshot())),
            OpRequest::Sessions(_) => OpValue::SessionList(Vec::new()),
            _ => OpValue::Json(serde_json::json!({})),
        };
        self.seen.lock().expect("lock").push(request);
        done(Ok(answer));
    }

    fn cancel(&self, _job: JobId) {}
}

const PROBE: &str = r#"local t = require("teapot")
local function try(name, f, ...)
  local ok, e = pcall(f, ...)
  if ok then return { name = name, ok = true } end
  if type(e) ~= "table" then return { name = name, ok = false, text = tostring(e) } end
  return { name = name, ok = false, code = e.code, reason = e.reason, message = e.message, fix = e.fix, text = tostring(e) }
end
t.check.passive{
  id = "probe.all", title = "Tries every API", severity = "info",
  run = function(flow)
    local out = {
      try("t.http.send", t.http.send, { method = "GET", url = "http://127.0.0.1:9/x" }),
      try("t.http.send_all", t.http.send_all, { { method = "GET", url = "http://127.0.0.1:9/y" } }),
      try("t.cmd mutating", t.cmd, "flows.replay", { flow = "1" }),
      try("t.cmd script", t.cmd, "probe.other", {}),
      try("t.sessions.check", t.sessions.check, "alice"),
      try("t.sessions.get values", t.sessions.get, "alice", { values = true }),
      try("flow:tag", function() flow:tag("x") end),
    }
    return { results = out, path = flow.request.path, host = flow.request.host }
  end,
}
t.check.passive{
  id = "probe.reads", title = "Reads", severity = "info",
  run = function(flow)
    t.flows.get("1")
    t.cmd("scope.list")
    t.sessions.list()
    return { done = true }
  end,
}
t.check.passive{
  id = "probe.spin", title = "Spins", severity = "info",
  run = function(flow)
    local n = 0
    while true do n = n + 1 end
  end,
}
t.check.passive{
  id = "probe.waits", title = "Spins between reads", severity = "info",
  run = function(flow)
    for _ = 1, 50 do
      local n = 0
      for i = 1, 20000 do n = n + i end
      t.flows.get("1")
    end
    return { done = true }
  end,
}
t.check.passive{
  id = "probe.sends", title = "Sends, uncaught", severity = "info",
  run = function(flow) t.http.send{ method = "GET", url = "http://127.0.0.1:9/z" } end,
}
t.check.passive{
  id = "probe.caught", title = "Catches, then fails", severity = "info",
  run = function(flow)
    pcall(t.http.send, { method = "GET", url = "http://127.0.0.1:9/z" })
    error("something else")
  end,
}
t.check.passive{
  id = "probe.catches", title = "Asks, catches, goes on", severity = "info",
  run = function(flow)
    local ok, e = pcall(t.flows.get, "1")
    return { got = ok, text = tostring(e), state = pcall(function() return flow.state end) }
  end,
}
t.check.passive{
  id = "probe.sessions", title = "Reads what no flow changes", severity = "info",
  run = function(flow)
    t.sessions.list()
    return { path = flow.request.path }
  end,
}
t.check.passive{
  id = "probe.report", title = "Reports", severity = "low",
  run = function(flow)
    return { { detail = { seen = flow.request.path } } }
  end,
}
"#;

fn loaded() -> Setup {
    Box::new(|lua: &Lua| {
        check_setup(&[])(lua)?;
        let file = ScriptFile::new(
            ScriptId::new("probe", Source::User, None),
            PROBE.as_bytes().to_vec(),
        );
        let prepared = prepare(lua, Generation(1), &[file], &|| {});
        assert!(prepared[0].is_ok(), "{:?}", prepared[0]);
        commit(
            lua,
            Generation(1),
            &[Planned {
                name: "probe".to_owned(),
                choice: Choice::New,
            }],
        )
        .map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

fn snapshot() -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(7),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: Scheme::Https,
                host: "shop.example.com".to_owned(),
                port: 443,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: "GET".into(),
                    target: "/cart?id=3".into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            },
            request_sent: None,
            response: None,
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: BodyState::None,
        response_body: BodyState::None,
        in_scope: true,
    }
}

fn passive(
    id: u64,
    check: &str,
    instructions: u64,
    results: &mpsc::Sender<(JobId, JobResult)>,
) -> Job {
    let results = results.clone();
    let id = JobId(id);
    Job {
        id,
        kind: JobKind::Passive(Box::new(PassiveCall {
            script: "probe".to_owned(),
            check: check.to_owned(),
            flow: Arc::new(snapshot()),
            instructions,
            read_only_commands: Arc::from(vec!["scope.list".to_owned()]),
            open: None,
        })),
        caller: Caller {
            script: Some("probe".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = results.send((id, r));
        }),
    }
}

fn start(runner: &Arc<Recording>) -> CheckHost {
    let runner: Arc<dyn OpRunner> = Arc::clone(runner) as Arc<dyn OpRunner>;
    CheckHost::start(Limits::default(), runner, loaded()).expect("start")
}

#[test]
fn every_send_and_change_raises_not_in_passive_and_nothing_reaches_the_runner() {
    let runner = Arc::new(Recording::default());
    let host = start(&runner);
    let (tx, rx) = mpsc::channel();
    host.submit(passive(1, "probe.all", 1_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    let value = result.expect("run returned");
    assert_eq!(value["path"], "/cart");
    assert_eq!(value["host"], "shop.example.com");
    let results = value["results"].as_array().expect("results");
    assert_eq!(results.len(), 7);
    for (r, api) in results.iter().zip([
        "t.http.send",
        "t.http.send_all",
        "t.cmd",
        "t.cmd",
        "t.sessions.check",
        "t.sessions.get with values = true",
    ]) {
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["code"], 1, "{r}");
        assert_eq!(r["reason"], "not-in-passive", "{r}");
        assert_eq!(r["message"], not_in_passive(api), "{r}");
        assert_eq!(
            r["text"],
            not_in_passive(api),
            "tostring is the message: {r}"
        );
        assert!(r.get("fix").is_none_or(serde_json::Value::is_null), "{r}");
    }
    // The flow object is read-only: an edit raises (its own error).
    assert_eq!(results[6]["ok"], false, "{}", results[6]);
    assert!(
        runner.seen.lock().expect("lock").is_empty(),
        "an operation of a passive call reached the runner"
    );
    host.stop();
}

#[test]
fn reads_reach_the_runner_and_the_same_send_from_a_job_does_too() {
    let runner = Arc::new(Recording::default());
    let host = start(&runner);
    let (tx, rx) = mpsc::channel();
    host.submit(passive(1, "probe.reads", 1_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    assert_eq!(result.expect("ran"), serde_json::json!({"done": true}));
    let seen = runner.seen.lock().expect("lock").clone();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert!(matches!(seen[0], OpRequest::FlowsGet { .. }));
    assert!(matches!(&seen[1], OpRequest::Cmd { name, .. } if name == "scope.list"));
    assert!(matches!(seen[2], OpRequest::Sessions(SessionsOp::List)));
    // The control: outside a passive call the same send reaches the runner.
    host.submit(Job {
        id: JobId(2),
        kind: JobKind::Eval {
            chunk: "local t = require('teapot') t.http.send{ method = 'GET', url = 'http://127.0.0.1:9/x' } return 1"
                .to_owned(),
        },
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send((JobId(2), r));
        }),
    })
    .expect("queued");
    let _ = rx.recv_timeout(HANG).expect("done");
    assert!(matches!(
        runner.seen.lock().expect("lock").last(),
        Some(OpRequest::HttpSend(_))
    ));
    host.stop();
}

#[test]
fn a_store_read_on_a_flow_in_progress_is_an_ask_and_ends_the_call() {
    use crate::handoff::Asked;
    let runner = Arc::new(Recording::default());
    let host = start(&runner);
    let (tx, rx) = mpsc::channel();
    let mut n = 0;
    let mut run = |check: &str| {
        n += 1;
        let asked = Asked::default();
        let mut job = passive(n, check, 1_000_000, &tx);
        if let JobKind::Passive(call) = &mut job.kind {
            call.open = Some(asked.clone());
        }
        host.submit(job).expect("queued");
        let (_, result) = rx.recv_timeout(HANG).expect("done");
        (result, asked.get())
    };
    // What the store holds of a flow in progress may change: the read never
    // reaches the runner, and a script that catches it does not take the ask
    // back.
    let (result, asked) = run("probe.reads");
    assert_eq!((result.is_err(), asked), (true, true));
    let (result, asked) = run("probe.catches");
    let value = result.expect("it caught both");
    assert_eq!((&value["got"], asked), (&serde_json::json!(false), true));
    assert_eq!(value["text"], crate::flow::edit::STOPPED);
    assert_eq!(value["state"], false);
    assert!(runner.seen.lock().expect("lock").is_empty());
    // Neither a session list nor the request asks.
    let (result, asked) = run("probe.sessions");
    assert_eq!((result.is_ok(), asked), (true, false));
    host.stop();
}

#[test]
fn the_budget_is_per_call_across_resumes_and_names_the_key() {
    let runner = Arc::new(Recording::default());
    let host = start(&runner);
    let (tx, rx) = mpsc::channel();
    // A spin ends at its budget; the state goes on.
    host.submit(passive(1, "probe.spin", 50_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    let Err(JobError::Script(e)) = result else {
        panic!("{result:?}")
    };
    assert_eq!(e.kind, ErrorKind::InstructionLimit);
    assert!(
        e.message.contains("passive check probe.spin ran more than 50000 Lua instructions on one flow (limit [checks] passive-instructions)"),
        "{}",
        e.message
    );
    // 50 resumes of about 60,000 instructions each: under the per-resume
    // limit every time, over a 1,000,000 call budget in all.
    host.submit(passive(2, "probe.waits", 1_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    let Err(JobError::Script(e)) = result else {
        panic!("{result:?}")
    };
    assert_eq!(e.kind, ErrorKind::InstructionLimit, "{e:?}");
    // With room for all of it, the same call finishes.
    host.submit(passive(3, "probe.waits", 100_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    assert_eq!(result.expect("ran"), serde_json::json!({"done": true}));
    // The next call is checked as usual.
    host.submit(passive(4, "probe.report", 1_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    assert_eq!(
        result.expect("ran"),
        serde_json::json!([{"detail": {"seen": "/cart"}}])
    );
    host.stop();
}

#[test]
fn an_unknown_check_fails_its_call_only() {
    let runner = Arc::new(Recording::default());
    let host = start(&runner);
    let (tx, rx) = mpsc::channel();
    host.submit(passive(1, "probe.none", 1_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    let Err(JobError::Script(e)) = result else {
        panic!("{result:?}")
    };
    assert!(e.message.contains("probe.none"), "{}", e.message);
    host.stop();
}

#[test]
fn an_uncaught_send_ends_the_call_refused_with_its_reason() {
    let runner = Arc::new(Recording::default());
    let host = start(&runner);
    let (tx, rx) = mpsc::channel();
    host.submit(passive(1, "probe.sends", 1_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    let Err(JobError::Refused(e)) = result else {
        panic!("{result:?}")
    };
    assert_eq!((e.code, e.reason.as_str()), (1, "not-in-passive"));
    assert_eq!(e.message, not_in_passive("t.http.send"));
    // Caught, and then a different error: that error, not the refusal.
    host.submit(passive(2, "probe.caught", 1_000_000, &tx))
        .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    let Err(JobError::Script(e)) = result else {
        panic!("{result:?}")
    };
    assert!(e.message.ends_with("something else"), "{}", e.message);
    assert!(runner.seen.lock().expect("lock").is_empty());
    host.stop();
}
