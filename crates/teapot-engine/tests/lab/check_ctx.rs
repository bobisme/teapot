//! Lab tests of the active check context (`ctx:send`, `ctx:baseline`,
//! `ctx:differs`, `ctx:report`; `teapot_engine::lua::ops::check`). Owner:
//! bn-2hj1 (M5, notes/m5-layout.md).
//!
//! Each test runs a real engine (`engine::run`) on its own threads with
//! user scripts from a private XDG config directory, a base flow through
//! the proxy to the testbed on loopback (simulated endpoints only), and a
//! scan job started in the engine with [`run_active`] called as a scan
//! calls it. Every count is the testbed's own recorder (per instance), the
//! peer side. The only waits are hang guards.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_core::points::{self, Location};
use teapot_core::scan::Profile;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::jobs::JobSpec;
use teapot_engine::lua::ops::check::{
    ActiveOutcome, ActiveRun, ActiveTarget, active_calls_of, run_active,
};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::{JobError, OpValue};
use teapot_lua::templates::{Kind, render};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

struct Lab {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    testbed: Testbed,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

/// One run as a test asks for it.
struct Ask {
    flow: FlowId,
    check: &'static str,
    /// The point: its location and name.
    point: Option<(Location, &'static str)>,
    options: points::Options,
}

impl Ask {
    fn new(flow: FlowId, check: &'static str, point: (Location, &'static str)) -> Self {
        Self {
            flow,
            check,
            point: Some(point),
            options: points::Options::default(),
        }
    }
}

impl Lab {
    fn start(scripts: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        let dir = root.join("config/teapot/scripts");
        std::fs::create_dir_all(&dir).expect("scripts dir");
        for (name, text) in scripts {
            std::fs::write(dir.join(format!("{name}.lua")), text).expect("script");
        }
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
        let mut opts = EngineOptions::new(ProjectDir::new(&project), env);
        opts.handle_signals = false;
        opts.log = None;
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(opts, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        let testbed = Testbed::start().expect("testbed");
        let lab = Self {
            _tmp: tmp,
            project,
            testbed,
            started,
            thread,
        };
        lab.ok("scope.add", &json!({"target": "127.0.0.1"}));
        lab
    }

    fn ok(&self, command: &str, args: &Value) -> Value {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
        .unwrap_or_else(|e| panic!("{command}: {e:?}"))
        .value
    }

    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    /// One GET through the proxy to the testbed; the stored flow's id once
    /// it can be read.
    fn base(&self, path: &str) -> FlowId {
        let origin = self.testbed.http_addr();
        let before = self.flow_count();
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            GUARD,
        );
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 "), "a response");
        let deadline = Instant::now() + GUARD;
        // By its target: under load the newest row need not be this one.
        let sql = format!(
            "SELECT coalesce(max(flow_id), 0) FROM messages WHERE target LIKE '%{}'",
            path.replace('\'', "''")
        );
        loop {
            let id = self.query(&sql);
            let flow = FlowId(u64::try_from(id).expect("an id"));
            if id > 0
                && self.flow_count() > before
                && matches!(
                    flows::get(&*self.started.engine, flow),
                    Ok(OpValue::Flow(f)) if f.flow.response.is_some()
                )
            {
                return flow;
            }
            assert!(Instant::now() < deadline, "the base flow was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One number from the store.
    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    /// One text from the store.
    fn text(&self, sql: &str) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, String>(0))
            .expect(sql)
    }

    fn flow_count(&self) -> i64 {
        self.query("SELECT count(*) FROM flows")
    }

    fn findings(&self) -> i64 {
        self.query("SELECT count(*) FROM findings")
    }

    /// Runs each ask as a scan does, all in one scan job, at once; the
    /// outcomes in order and the calls left registered after them.
    fn run(&self, asks: Vec<Ask>, max_requests: u64) -> (Vec<ActiveOutcome>, usize) {
        let rx = self.spawn(asks, max_requests);
        rx.recv_timeout(GUARD)
            .expect("the runs returned")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn spawn(
        &self,
        asks: Vec<Ask>,
        max_requests: u64,
    ) -> mpsc::Receiver<Result<(Vec<ActiveOutcome>, usize), String>> {
        let engine = Arc::clone(&self.started.engine);
        let (tx, rx) = mpsc::channel();
        self.started
            .engine
            .tasks
            .0
            .try_spawn_with_cx(move |cx| async move {
                let result = async {
                    let registry = engine.checks.registry(&engine.lua.scripts());
                    let handle = engine
                        .jobs
                        .start(
                            &cx,
                            JobSpec::new("scan", json!({})).max_requests(max_requests),
                        )
                        .await
                        .map_err(|e| format!("job: {e}"))?;
                    let mut runs = Vec::new();
                    for ask in asks {
                        let Ok(OpValue::Flow(snapshot)) = flows::get(&*engine, ask.flow) else {
                            return Err(format!("flow {} not readable", ask.flow.0));
                        };
                        let target = ActiveTarget::from_snapshot(Arc::new(*snapshot), &ask.options)
                            .map_err(|e| e.to_string())?;
                        let point = match ask.point {
                            None => None,
                            Some((location, name)) => Some(
                                target
                                    .points
                                    .iter()
                                    .find(|p| p.location == location && p.name == name)
                                    .cloned()
                                    .ok_or_else(|| {
                                        format!(
                                            "no point {name} in flow {} ({:?}): {:?}",
                                            ask.flow.0,
                                            target.request.line.as_ref().map(|l| {
                                                String::from_utf8_lossy(l.target.as_ref())
                                                    .into_owned()
                                            }),
                                            target
                                                .points
                                                .iter()
                                                .map(|p| p.id.as_str())
                                                .collect::<Vec<_>>()
                                        )
                                    })?,
                            ),
                        };
                        let entry = registry
                            .get(ask.check)
                            .ok_or_else(|| format!("no check {}", ask.check))?;
                        runs.push(ActiveRun {
                            job: handle.job_ref(),
                            session: None,
                            script: entry.origin.script().unwrap_or_default().to_owned(),
                            check: entry.check.clone(),
                            profile: Profile::Standard,
                            target: Arc::new(target),
                            point,
                            baseline: None,
                            probe: None,
                            on_finding: None,
                            readback: None,
                        });
                    }
                    let futures = runs.into_iter().map(|run| {
                        let engine = Arc::clone(&engine);
                        let cx = cx.clone();
                        async move { run_active(&cx, &engine, run).await }
                    });
                    let outcomes = join_all(futures.collect()).await;
                    let left = active_calls_of(handle.job_ref().id());
                    let _ = handle.finish(json!({}));
                    Ok((outcomes, left))
                }
                .await;
                let _ = tx.send(result);
            })
            .expect("spawn");
        rx
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// Polls every future to the end, together (no runtime helper needed).
async fn join_all<F: std::future::Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut slots: Vec<Option<std::pin::Pin<Box<F>>>> =
        futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut out: Vec<Option<F::Output>> = slots.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (slot, done) in slots.iter_mut().zip(out.iter_mut()) {
            if let Some(f) = slot {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => {
                        *done = Some(v);
                        *slot = None;
                    }
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().map(|v| v.expect("ready")).collect()
}

fn value(outcome: &ActiveOutcome) -> &Value {
    outcome
        .result
        .as_ref()
        .unwrap_or_else(|e| panic!("the run failed: {e}"))
}

const CHECKS: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.three", title = "Three sends", severity = "info", payloads = 5,
  run = function(ctx)
    local out = {}
    for i = 1, 3 do
      local ok, r = pcall(ctx.send, ctx, ctx.point:with("v" .. i))
      if ok then
        out[#out + 1] = { status = r.status, class = r.class, flow = r.flow }
      else
        out[#out + 1] = { error = r.reason, code = r.code }
      end
    end
    return out
  end,
}
t.check.active{
  id = "lab.ceiling", title = "Past its payloads", severity = "info", payloads = 2,
  run = function(ctx)
    local out = {}
    for i = 1, 3 do
      local r = ctx:send(ctx.point:with("c" .. i))
      out[#out + 1] = { class = r.class, refused = r.refused }
    end
    return out
  end,
}
t.check.active{
  id = "lab.host", title = "Rewrites the Host", severity = "info",
  run = function(ctx)
    local r = ctx:send(ctx.point:with("evil.example"))
    return { class = r.class, refused = r.refused, message = r.message, flow = r.flow }
  end,
}
t.check.active{
  id = "lab.challenge", title = "Compares a challenge", severity = "high", payloads = 2,
  run = function(ctx)
    local a = ctx:send(ctx.point:with("1"))
    local b = ctx:send(ctx.point:with("2"))
    local d1, v1 = ctx:differs(a, b)
    local d2, v2 = ctx:differs(b, a)
    if d1 or d2 then
      ctx:report{ confidence = "firm", evidence = { a, b }, detail = { compared = true } }
    end
    return { a_blocked = a.blocked, a_class = a.class, a_status = a.status,
             b_status = b.status, b_class = b.class, d1 = d1, d2 = d2,
             v1 = v1.class, v2 = v2.class }
  end,
}
t.check.active{
  id = "lab.sleep", title = "Waits on a slow answer", severity = "info",
  run = function(ctx)
    ctx:send(ctx.point:with("1 AND SLEEP(5)"))
    return { done = true }
  end,
}
t.check.active{
  id = "lab.bomb", title = "Reads a bomb", severity = "info", payloads = 2,
  run = function(ctx)
    local r = ctx:send(ctx.point:with("64"))
    local ok, e = pcall(ctx.send, ctx, ctx.point:with("1\r\nX-Injected: 1"))
    return { class = r.class, status = r.status, len = #r.body, truncated = r.truncated,
             length = r.length, second = ok and e.class or e.reason }
  end,
}
t.check.active{
  id = "lab.report", title = "Reports a difference", severity = "low", baselines = 2,
  run = function(ctx)
    local base = ctx:baseline()
    local r = ctx:send(ctx.point:with("zzz-different-zzz"))
    local different = ctx:differs(base, r)
    local rep = ctx:report{ confidence = "tentative", evidence = { base, r },
                            detail = { different = different } }
    return { samples = base.samples, flows = #base.flows, finding = rep.finding, new = rep.new }
  end,
}
t.check.active{
  id = "lab.unstored", title = "Reads back undeclared", severity = "info",
  run = function(ctx)
    local r = ctx:send(ctx.point:with("u1"))
    local rb = ctx:readback{ r }
    return { refused = rb.refused, read = rb.read, pages = #rb.pages }
  end,
}
t.check.active{
  id = "lab.stored", title = "Reads back twice", severity = "info", stored = true,
  run = function(ctx)
    local r = ctx:send(ctx.point:with(ctx:marker()))
    local one = ctx:readback{ r }
    local two = ctx:readback{ r }
    return { first = one.refused == nil, read = one.read, unread = one.unread,
             pages = #one.pages, second = two.refused }
  end,
}
t.check.active{
  id = "lab.noread", title = "Never reads back", severity = "info", stored = true,
  run = function(ctx)
    ctx:send(ctx.point:with(ctx:marker()))
    return { done = true }
  end,
}
"#;

// ---- The budget: refused sends cost nothing, the peer counts what was sent -----------

#[test]
fn three_sends_on_a_budget_of_two_reach_the_peer_twice_and_raise_budget() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?q=hi");
    let before = lab.requests();
    let (outcomes, left) = lab.run(vec![Ask::new(flow, "lab.three", (Location::Query, "q"))], 2);
    let out = value(&outcomes[0]);
    assert_eq!(out[0]["class"], "answered", "{out}");
    assert_eq!(out[0]["status"], 200, "{out}");
    assert_eq!(out[1]["class"], "answered", "{out}");
    assert_eq!(out[2]["error"], "budget", "{out}");
    assert_eq!(out[2]["code"], 4, "{out}");
    assert_eq!(lab.requests() - before, 2, "the peer counts two");
    assert_eq!(outcomes[0].sent, 2);
    assert!(outcomes[0].ended.is_some());
    assert_eq!(left, 0);
    // The flows are the scan's, with the job.
    let scan: i64 =
        lab.query("SELECT count(*) FROM flows WHERE origin = 'scan' AND job IS NOT NULL");
    assert_eq!(scan, 2);
    lab.stop();
}

#[test]
fn a_send_past_the_declared_payloads_is_refused_and_never_sent() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?q=hi");
    let before = lab.requests();
    let (outcomes, _) = lab.run(
        vec![Ask::new(flow, "lab.ceiling", (Location::Query, "q"))],
        100,
    );
    let out = value(&outcomes[0]);
    assert_eq!(out[0]["class"], "answered", "{out}");
    assert_eq!(out[1]["class"], "answered", "{out}");
    assert_eq!(out[2]["class"], "refused", "{out}");
    assert_eq!(out[2]["refused"], "payload-ceiling", "{out}");
    assert_eq!(lab.requests() - before, 2);
    lab.stop();
}

// ---- The gate: a payload that rewrites the Host is refused ---------------------------

#[test]
fn a_payload_that_rewrites_the_host_is_refused_and_the_peer_receives_nothing() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/host/safe");
    let before = (lab.requests(), lab.testbed.recorder().connection_count());
    let mut ask = Ask::new(flow, "lab.host", (Location::Header, "host"));
    ask.options = points::Options {
        headers: vec!["Host".to_owned()],
        session_cookies: Vec::new(),
    };
    let (outcomes, _) = lab.run(vec![ask], 100);
    let out = value(&outcomes[0]);
    assert_eq!(out["class"], "refused", "{out}");
    // The base flow came through the proxy in absolute form: the gate refuses
    // a Host that disagrees with the target's authority before its scope
    // test (either way, nothing is written).
    assert_eq!(out["refused"], "host-disagrees", "{out}");
    assert!(out["flow"].is_null(), "{out}");
    assert!(
        !out["message"].as_str().unwrap_or_default().contains("evil"),
        "no payload in the message: {out}"
    );
    assert_eq!(
        (lab.requests(), lab.testbed.recorder().connection_count()),
        before,
        "the peer received nothing"
    );
    assert_eq!(outcomes[0].refused, 1);
    lab.stop();
}

// ---- A challenge is blocked, and comparing it reports nothing ------------------------

#[test]
fn a_challenged_response_is_blocked_and_a_check_that_compares_it_reports_nothing() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    // The base request is the client's first (challenged), the check's first
    // send its second (challenged), its second send the page.
    let flow = lab.base("/app/challenge?client=lab-ctx-challenge&first=2&x=0");
    let (outcomes, _) = lab.run(
        vec![Ask::new(flow, "lab.challenge", (Location::Query, "x"))],
        100,
    );
    let out = value(&outcomes[0]);
    assert_eq!(out["a_blocked"], true, "{out}");
    assert_eq!(out["a_class"], "blocked", "{out}");
    assert_eq!(out["a_status"], 403, "{out}");
    assert_eq!(out["b_status"], 200, "{out}");
    assert_eq!(out["b_class"], "answered", "{out}");
    assert_eq!(
        (&out["d1"], &out["d2"]),
        (&json!(false), &json!(false)),
        "{out}"
    );
    assert_eq!(
        (&out["v1"], &out["v2"]),
        (&json!("blocked"), &json!("blocked")),
        "{out}"
    );
    assert_eq!(outcomes[0].findings, Vec::<i64>::new());
    assert_eq!(lab.findings(), 0);
    lab.stop();
}

// ---- teapot stop during 20 parked sends ----------------------------------------------

#[test]
fn teapot_stop_during_twenty_parked_sends_sends_nothing_more_and_drops_every_run() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/sqli/time?id=1");
    let before = lab.requests();
    let asks = (0..20)
        .map(|_| Ask::new(flow, "lab.sleep", (Location::Query, "id")))
        .collect();
    let rx = lab.spawn(asks, 1_000);
    // Wait until the peer holds some sends (the rest wait for the host's
    // lane), then stop.
    let deadline = Instant::now() + GUARD;
    while lab.requests() == before {
        assert!(Instant::now() < deadline, "no send reached the peer");
        std::thread::sleep(Duration::from_millis(20));
    }
    lab.ok("stop", &json!({}));
    let (outcomes, left) = rx
        .recv_timeout(GUARD)
        .expect("the runs returned")
        .unwrap_or_else(|e| panic!("{e}"));
    let at_stop = (lab.requests(), lab.testbed.recorder().bytes_in());
    assert_eq!(outcomes.len(), 20);
    for o in &outcomes {
        assert!(
            matches!(
                &o.result,
                Err(JobError::Script(_) | JobError::Cancelled | JobError::Refused(_))
            ),
            "every run ended by the stop: {:?}",
            o.result
        );
    }
    assert_eq!(left, 0, "every call is gone");
    let sent = at_stop.0 - before;
    assert!(sent < 20, "the parked sends never went: {sent}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        (lab.requests(), lab.testbed.recorder().bytes_in()),
        at_stop,
        "no new bytes after the stop"
    );
    lab.stop();
}

// ---- Hostile answers are bounded -----------------------------------------------------

#[test]
fn a_hostile_body_is_cut_and_a_hostile_payload_is_escaped() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/bomb?mib=1&enc=gzip");
    let (outcomes, _) = lab.run(
        vec![Ask::new(flow, "lab.bomb", (Location::Query, "mib"))],
        100,
    );
    let out = value(&outcomes[0]);
    assert_eq!(out["class"], "answered", "{out}");
    assert_eq!(out["status"], 200, "{out}");
    assert_eq!(
        out["len"],
        json!(teapot_lua::api::check_ctx::MAX_BODY),
        "{out}"
    );
    assert_eq!(out["truncated"], true, "{out}");
    assert!(
        out["length"].as_u64().is_some_and(|l| l < 1024 * 1024),
        "{out}"
    );
    assert_eq!(
        out["second"], "answered",
        "CR and LF are escaped in a query: {out}"
    );
    lab.stop();
}

// ---- A report through the recorder ---------------------------------------------------

#[test]
fn a_report_records_one_finding_with_the_point_the_job_and_the_runs_flows() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?q=hi");
    let (outcomes, _) = lab.run(
        vec![Ask::new(flow, "lab.report", (Location::Query, "q"))],
        100,
    );
    let out = value(&outcomes[0]);
    assert_eq!(out["samples"], 2, "{out}");
    assert_eq!(out["flows"], 2, "{out}");
    assert_eq!(out["new"], true, "{out}");
    assert_eq!(outcomes[0].baselines, 2);
    assert_eq!(outcomes[0].findings.len(), 1);
    assert_eq!(lab.findings(), 1);
    let source = lab.text("SELECT source FROM findings");
    assert_eq!(source, "active");
    let evidence: i64 = lab.query("SELECT count(*) FROM finding_evidence");
    assert_eq!(evidence, 3, "two baseline flows and the response");
    lab.stop();
}

// ---- ctx:readback (bn-3bhm) -----------------------------------------------------------

#[test]
fn a_read_back_is_refused_unless_declared_and_after_the_first_and_never_sends() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?q=hi");
    let before = lab.requests();
    let (outcomes, _) = lab.run(
        vec![Ask::new(flow, "lab.unstored", (Location::Query, "q"))],
        100,
    );
    let out = value(&outcomes[0]);
    assert_eq!(out["refused"], "readback-not-declared", "{out}");
    assert_eq!(out["pages"], 0, "{out}");
    assert_eq!(lab.requests() - before, 1, "the submission only");
    assert_eq!((outcomes[0].readbacks, outcomes[0].unread), (0, 0));

    // A stored check outside a scan: no redirect and no pages known, so
    // nothing is read and the run is unevaluated; the second read-back is
    // refused and sends nothing.
    let before = lab.requests();
    let (outcomes, _) = lab.run(
        vec![Ask::new(flow, "lab.stored", (Location::Query, "q"))],
        100,
    );
    let out = value(&outcomes[0]);
    assert_eq!(out["first"], true, "{out}");
    assert_eq!(
        (&out["read"], &out["pages"]),
        (&json!(0), &json!(0)),
        "{out}"
    );
    assert_eq!(out["second"], "readback-once", "{out}");
    assert_eq!(lab.requests() - before, 1, "the submission only");
    assert_eq!(outcomes[0].readbacks, 0);
    assert_eq!(outcomes[0].unread, 1, "read nothing: unevaluated");
    lab.stop();
}

#[test]
fn a_stored_check_that_sends_and_never_reads_back_is_unevaluated() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?q=hi");
    let (outcomes, _) = lab.run(
        vec![Ask::new(flow, "lab.noread", (Location::Query, "q"))],
        100,
    );
    value(&outcomes[0]);
    assert_eq!(outcomes[0].sent, 1);
    assert_eq!(outcomes[0].unread, 1, "never a clean negative");
    lab.stop();
}

// ---- The `scripts new active-check` template through the real ctx --------------------

#[test]
fn the_active_check_template_reports_a_reflected_marker_and_nothing_where_none_echoes() {
    let template = render(Kind::ActiveCheck, "demo").expect("template");
    let lab = Lab::start(&[("demo", &template)]);
    let echoing = lab.base("/app/vuln/xss/html?q=hi");
    let quiet = lab.base("/app/vuln/sqli/safe?id=1");
    let (outcomes, _) = lab.run(
        vec![
            Ask::new(echoing, "custom.demo", (Location::Query, "q")),
            Ask::new(quiet, "custom.demo", (Location::Query, "id")),
        ],
        100,
    );
    value(&outcomes[0]);
    value(&outcomes[1]);
    assert_eq!(outcomes[0].findings.len(), 1, "the echoing endpoint");
    assert_eq!(
        outcomes[1].findings,
        Vec::<i64>::new(),
        "the quiet endpoint"
    );
    assert_eq!(lab.findings(), 1);
    let confidence = lab.text("SELECT confidence FROM findings");
    assert_eq!(confidence, "tentative");
    lab.stop();
}
