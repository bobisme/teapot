//! Lab tests of the scan job (`teapot_engine::scan::run`, `scan
//! start|status|stop`). Owner: bn-8gw9 (M5, notes/m5-layout.md); bn-zjj3
//! (reproductions) and bn-2ouu (`--macro`) add their tests here after it.
//!
//! Each test runs a real engine (`engine::run`) on its own threads with lab
//! checks (`lab.*`) from a private XDG config directory, captures a base
//! flow through the proxy to the testbed on loopback, and drives the scan
//! through the control socket as the CLI does (`Confirmation::Yes`: the
//! tests pass `--yes`). Every count is the testbed's own recorder, the peer
//! side, never the scan's own numbers. The only waits are on conditions,
//! each under the hang guard.
//!
//! - `a_silent_endpoint_gets_exactly_the_estimate_and_skips_the_gated_check`:
//!   the peer's count equals the dry run's `exact_if_silent`, and the
//!   silent point is counted in `probe.skipped_silent`.
//! - `a_budget_of_100_stops_at_100_at_the_peer_and_waits_to_exit_3`: the
//!   job ends `budget`, `--wait` fails the gate `incomplete`.
//! - `a_dry_run_shows_the_estimate_beside_the_units_left_and_sends_nothing`.
//! - `a_post_endpoint_is_not_probed_without_methods_all`: none at the
//!   peer; the dry run with `--methods all` counts the state-changing
//!   sends, and the scan with it reaches the peer.
//! - `a_url_with_no_history_is_refused_with_crawl_start`.
//! - `a_selection_out_of_scope_is_refused_with_scope_add`.
//! - `teapot_stop_mid_scan_sends_nothing_more_and_the_job_is_stopped`.
//! - `a_reported_verify_condition_is_kept_in_the_findings_detail` (bn-29js).
//! - `one_check_at_one_endpoint`: the helper a check author copies.
//! - `authz_*` (bn-3twn): the built-in `authz.idor` with `--sessions
//!   alice,bob`: the planted IDOR, its three controls, the confirming
//!   reference, no sessions, `--methods all`, a budget, a paused session.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{
    Advice, ClientKind, CollectItems, CommandError, Confirmation, Envelope, Exit,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::OpValue;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The lab checks: small, each for one property.
const CHECKS: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.gated", title = "Needs a reaction", severity = "info", payloads = 4,
  points = { "query" }, needs_reaction = true,
  run = function(ctx)
    for i = 1, 4 do ctx:send(ctx.point:with("g" .. i)) end
    return {}
  end,
}
t.check.active{
  id = "lab.many", title = "Sends many", severity = "info", payloads = 300,
  points = { "query" },
  run = function(ctx)
    for i = 1, 300 do ctx:send(ctx.point:with("m" .. i)) end
    return {}
  end,
}
t.check.active{
  id = "lab.slow", title = "Waits on slow answers", severity = "info", payloads = 20,
  points = { "query" },
  run = function(ctx)
    for i = 1, 20 do ctx:send(ctx.point:with("1 AND SLEEP(5)")) end
    return {}
  end,
}
t.check.active{
  id = "lab.verify", title = "Reports with a condition", severity = "medium", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("v1"))
    ctx:report{ confidence = "firm", evidence = { r },
                detail = { verify = "status:" .. r.status } }
    return {}
  end,
}
t.check.active{
  id = "lab.once", title = "Sends once", severity = "low", payloads = 1,
  points = { "query", "body" },
  run = function(ctx)
    ctx:send(ctx.point:with("o1"))
    return {}
  end,
}
t.check.active{
  id = "lab.boom", title = "Sends once and errors", severity = "info", payloads = 1,
  points = { "query" },
  run = function(ctx)
    ctx:send(ctx.point:with("e1"))
    error("boom")
  end,
}
t.check.active{
  id = "lab.report", title = "Reports once", severity = "low", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("p1"))
    ctx:report{ confidence = "firm", evidence = { r }, detail = { tag = "report" } }
    return {}
  end,
}
t.check.active{
  id = "lab.report-cut", title = "Reports, then waits", severity = "medium",
  payloads = 2, points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("c1"))
    ctx:report{ confidence = "firm", evidence = { r }, detail = { tag = "cut" } }
    ctx:send(ctx.point:with("SLEEP(10)"))
    return {}
  end,
}
t.check.active{
  id = "lab.timing4", title = "Times beside other pipelines", severity = "high",
  timing = true, payloads = 0, points = { "query" },
  run = function(ctx)
    ctx:timing{ control = "timing-c",
                delays = { { ctx.point:with("timing-a"), 0.05 }, { "timing-b", 0.1 } } }
    return {}
  end,
}
"#;

struct Lab {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    testbed: Testbed,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Lab {
    fn start(scripts: &[(&str, &str)]) -> Self {
        Self::start_with(scripts, "")
    }

    /// `config` is appended to the project's `config.toml`.
    fn start_with(scripts: &[(&str, &str)], config: &str) -> Self {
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
            format!("[proxy]\nport = 0\nworkers = 2\n{config}"),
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

    /// One command through the control socket, as the CLI sends it with
    /// `--yes`.
    fn call(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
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
    }

    fn ok(&self, command: &str, args: &Value) -> Value {
        self.call(command, args)
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
            .value
    }

    /// Requests the testbed received (its own counter).
    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    /// One request through the proxy to the testbed; the stored flow's id
    /// once it can be read.
    fn capture(&self, method: &str, path: &str, body: &str) -> FlowId {
        self.capture_with(method, path, body, &[])
    }

    /// [`Self::capture`] with more request headers (bn-zjj3).
    fn capture_with(
        &self,
        method: &str,
        path: &str,
        body: &str,
        headers: &[(String, String)],
    ) -> FlowId {
        self.capture_at(self.testbed.http_addr(), method, path, body, headers)
    }

    /// One request through the proxy to `origin` (bn-1b46: a peer of the
    /// test's own); the stored flow's id once it can be read.
    fn capture_at(
        &self,
        origin: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: &str,
        headers: &[(String, String)],
    ) -> FlowId {
        let mut extra = String::new();
        for (name, value) in headers {
            extra.push_str(name);
            extra.push_str(": ");
            extra.push_str(value);
            extra.push_str("\r\n");
        }
        let before = self.query("SELECT count(*) FROM flows");
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            GUARD,
        );
        let head = if body.is_empty() {
            extra
        } else {
            format!(
                "content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n{extra}",
                body.len()
            )
        };
        write!(
            stream,
            "{method} http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\n{head}connection: close\r\n\r\n{body}"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 "), "a response");
        let deadline = Instant::now() + GUARD;
        let sql = format!(
            "SELECT coalesce(max(flow_id), 0) FROM messages WHERE target LIKE '%{}'",
            path.replace('\'', "''")
        );
        loop {
            let id = self.query(&sql);
            let flow = FlowId(u64::try_from(id).expect("an id"));
            if id > 0
                && self.query("SELECT count(*) FROM flows") > before
                && matches!(
                    flows::get(&*self.started.engine, flow),
                    Ok(OpValue::Flow(f)) if f.flow.response.is_some()
                )
            {
                return flow;
            }
            assert!(Instant::now() < deadline, "the flow was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn base(&self, path: &str) -> FlowId {
        self.capture("GET", path, "")
    }

    /// `GET path` through the proxy to `origin` (bn-1b46: a peer of the
    /// test's own).
    fn base_at(&self, origin: std::net::SocketAddr, path: &str) -> FlowId {
        self.capture_at(origin, "GET", path, "", &[])
    }

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    fn text(&self, sql: &str) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, String>(0))
            .expect(sql)
    }

    /// Waits until scan `job` is no longer running; its status then.
    fn ended(&self, job: u64) -> Value {
        let deadline = Instant::now() + GUARD;
        loop {
            let status = self.ok("scan.status", &json!({"job": job}));
            if !matches!(status["state"].as_str(), Some("running" | "ending")) {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "scan {job} never ended: {status}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// For check authors: runs ONE check against ONE captured endpoint in a
/// real scan (`scan start <flow> --checks <id> --profile thorough --wait
/// --yes`) and gives the scan's result and the requests the peer received
/// while it ran. `thorough` sends a check's payloads even where the probe
/// saw no reaction.
fn scan_one(lab: &Lab, check: &str, flow: FlowId) -> (Value, u64) {
    let before = lab.requests();
    let report = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": check,
                    "profile": "thorough", "wait": true}),
        )
        .unwrap_or_else(|e| panic!("scan of {check}: {e:?}"))
        .value;
    (report, lab.requests() - before)
}

// ---- Exactness at a silent endpoint ---------------------------------------------------

#[test]
fn a_silent_endpoint_gets_exactly_the_estimate_and_skips_the_gated_check() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    // `page` is silent on this page (scan_probe.rs): no reflection, no
    // error, no change.
    let flow = lab.base("/app/vuln/xss/html?page=1");
    let args = json!({"target": flow.0.to_string(), "checks": "lab.gated"});
    let mut dry = args.clone();
    dry["dry_run"] = json!(true);
    let before = lab.requests();
    let plan = lab.ok("scan.start", &dry);
    assert_eq!(lab.requests(), before, "a dry run sends nothing");
    let exact = plan["plan"]["requests"]["exact_if_silent"]
        .as_u64()
        .expect("exact");
    assert_eq!(plan["plan"]["points"], 1, "{plan}");
    // One endpoint baseline and the probes of one point; the gated
    // payloads are in the upper bound only.
    assert_eq!(exact, 3 + 3, "{plan}");
    let mut run = args;
    run["wait"] = json!(true);
    let envelope = lab.call("scan.start", &run).expect("the scan ran");
    let report = envelope.value;
    assert_eq!(envelope.exit, Exit::Success, "{report}");
    assert_eq!(
        lab.requests() - before,
        exact,
        "the peer's count is the silent estimate exactly: {report}"
    );
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["complete"], true, "{report}");
    assert_eq!(report["probe"]["silent"], 1, "{report}");
    assert_eq!(report["probe"]["skipped_silent"], 1, "{report}");
    assert_eq!(report["progress"]["work_ran"], 0, "{report}");
    assert_eq!(report["progress"]["work_skipped"][0]["reason"], "silent");
    let id = report["job"].as_u64().expect("job");
    // The job's row is the result: the same numbers without the live table.
    let status = lab.ok("scan.status", &json!({"job": id}));
    assert_eq!(status["probe"], report["probe"]);
    // bn-3ba1 (review th-38zkag): the decision is recorded as the item's
    // outcome, with its reason, and is no check run.
    assert_eq!(
        lab.text(&format!(
            "SELECT group_concat(json_extract(detail, '$.check') || ' ' || \
             json_extract(detail, '$.skipped')) FROM endpoint_tests \
             WHERE job = {id} AND kind = 'scanned'"
        )),
        "lab.gated silent",
        "{report}"
    );
    lab.stop();
}

/// bn-3ba1: a check that takes only POST, at a GET endpoint.
const POST_ONLY: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.posts", title = "Takes POST only", severity = "info", payloads = 1,
  points = { "query" }, methods = { "POST" },
  run = function(ctx)
    ctx:send(ctx.point:with("p1"))
    return {}
  end,
}
"#;

#[test]
fn a_check_that_does_not_take_the_method_leaves_a_recorded_decision() {
    // bn-3ba1 (review th-38zkag): the skip is a decision about the item,
    // so the item has a recorded outcome, and nothing was sent for it.
    let lab = Lab::start(&[("lab", POST_ONLY)]);
    let flow = lab.base("/app/vuln/xss/html?page=1");
    let report = lab.ok(
        "scan.start",
        &json!({"target": flow.0.to_string(), "checks": "lab.posts", "wait": true}),
    );
    assert_eq!(report["progress"]["work_ran"], 0, "{report}");
    let skipped = report["progress"]["work_skipped"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["reason"] == "check-method"))
        .unwrap_or_else(|| panic!("no check-method skip: {report}"));
    assert_eq!(skipped["count"], 1, "{report}");
    let id = report["job"].as_u64().expect("job");
    assert_eq!(
        lab.text(&format!(
            "SELECT group_concat(json_extract(detail, '$.check') || ' ' || \
             json_extract(detail, '$.skipped') || ' ' || coalesce(point_id, '-')) \
             FROM endpoint_tests WHERE job = {id} AND kind = 'scanned'"
        )),
        "lab.posts check-method p1:query:page",
        "{report}"
    );
    lab.stop();
}

// ---- The request budget ---------------------------------------------------------------

/// The bundled active checks, by family.
const BUNDLED: &str = "xss,sqli,cmdi,traversal,ssti,xxe,redirect,crlf,exposed,host,cors";

/// bn-36jp: the bundled checks at one silent query point. In `standard`
/// the checks that wait for a reaction send nothing there, the timing
/// checks screen on the lane and never take a measurement (one is at
/// least 6 requests): bn-a86r gave sqli.time a ladder of delay shapes, so
/// in `standard` it screens three of them (the payloads ceiling), while
/// cmdi.time still screens its one. `redirect.open`, which does not wait,
/// sends its three shapes. `thorough` sends every check's set: more than
/// twice as much. Before bn-36jp `standard` sent what `thorough` sends
/// here, every point's timing measurement included.
#[test]
fn a_silent_point_at_standard_gets_the_probes_the_timing_screens_and_the_ungated_checks() {
    let lab = Lab::start_with(&[], "\n[jobs]\nrate = 1000\n");
    let flow = lab.base("/app/vuln/xss/html?page=1");
    let scan = |profile: &str| {
        let before = lab.requests();
        let args = json!({"target": flow.0.to_string(), "checks": BUNDLED,
                          "points": "query", "profile": profile});
        let mut dry = args.clone();
        dry["dry_run"] = json!(true);
        let plan = lab.call("scan.start", &dry).expect("the dry run");
        let mut run = args;
        run["wait"] = json!(true);
        let envelope = lab.call("scan.start", &run).expect("the scan ran");
        (plan, envelope, lab.requests() - before)
    };

    let (plan, standard, sent) = scan("standard");
    let report = &standard.value;
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    assert_eq!(report["probe"]["silent"], 1, "{report}");
    assert_eq!(report["probe"]["skipped_silent"], 1, "{report}");
    // Baselines, probes, sqli.time's three standard screens, cmdi.time's
    // one screen, redirect's three shapes.
    assert_eq!(sent, 3 + 3 + 3 + 1 + 3, "{report}");
    // The estimate counts redirect's declared ceiling (8) and sqli.time's
    // declared standard ceiling (3 screens), not the three a value that is
    // not a URL takes.
    let exact = plan.value["plan"]["requests"]["exact_if_silent"]
        .as_u64()
        .expect("exact");
    assert_eq!(exact, 3 + 3 + 3 + 1 + 8, "{}", plan.value);
    // The dry run says how long the plan takes at the rate, and what waits.
    assert_eq!(plan.value["plan"]["wall"]["rate"], 1000, "{}", plan.value);
    let kinds =
        |e: &Envelope| -> Vec<String> { e.advice.iter().map(|a| a.kind.to_string()).collect() };
    for kind in ["wall-time", "reaction-gated"] {
        assert!(kinds(&plan).contains(&kind.to_owned()), "{:?}", plan.advice);
    }
    // The skipped point is named with the command that sends to it. bn-1fva:
    // the line holds the call's `checks` (registered families) and
    // `points` (a fixed class), which the record keeps, so the stored
    // report has the line too.
    let stored = report["probe"]["command"].as_str().expect("a stored line");
    assert!(
        stored.contains(&format!("--checks {BUNDLED}"))
            && stored.contains("--points query")
            && stored.contains("--profile thorough"),
        "{report}"
    );
    let silent = standard
        .advice
        .iter()
        .find(|a| a.kind == "skipped-silent")
        .unwrap_or_else(|| panic!("{:?}", standard.advice));
    assert!(
        silent.message.contains(&format!("`{stored}`")),
        "{}",
        silent.message
    );

    let (_, thorough, all) = scan("thorough");
    assert_eq!(thorough.value["state"], "completed", "{}", thorough.value);
    assert!(
        thorough.value["probe"]["command"].is_null(),
        "{}",
        thorough.value
    );
    assert!(all >= 2 * sent, "thorough {all}, standard {sent}");
    lab.stop();
}

#[test]
fn a_budget_of_100_stops_at_100_at_the_peer_and_waits_to_exit_3() {
    // bn-2358: the job rate is lifted from the default 10 requests a second
    // (100 sends took 10 s); the budget, not the pacing, is under test, and
    // a fast scan is the harder case for stopping at exactly 100.
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let flow = lab.base("/app/vuln/xss/html?page=1");
    let before = lab.requests();
    let envelope = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": "lab.many",
                    "max_requests": 100, "wait": true}),
        )
        .expect("the scan ran");
    let report = envelope.value;
    assert_eq!(
        lab.requests() - before,
        100,
        "exactly 100 at the peer: {report}"
    );
    assert_eq!(report["state"], "budget", "{report}");
    assert_eq!(report["reason"], "budget-requests", "{report}");
    assert_eq!(report["complete"], false, "{report}");
    assert_eq!(report["incomplete"], "budget", "{report}");
    assert_eq!(envelope.exit, Exit::GateFailed, "{report}");
    assert!(
        envelope
            .advice
            .iter()
            .any(|a| a.kind == "gate-failed" && a.message.starts_with("incomplete:")),
        "{:?}",
        envelope.advice
    );
    lab.stop();
}

// ---- The dry run ---------------------------------------------------------------------

#[test]
fn a_dry_run_shows_the_estimate_beside_the_units_left_and_sends_nothing() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?page=1");
    let before = lab.requests();
    let envelope = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": "lab.many", "dry_run": true}),
        )
        .expect("a dry run");
    let report = &envelope.value;
    assert_eq!(lab.requests(), before, "the peer saw nothing");
    assert_eq!(report["state"], "planned");
    assert_eq!(report["job"], Value::Null);
    // 3 baselines, 3 probes, 300 payloads (not gated: exact).
    assert_eq!(
        report["plan"]["requests"]["exact_if_silent"], 306,
        "{report}"
    );
    assert!(report["plan"].get("units_left").is_some(), "{report}");
    let dry = envelope
        .advice
        .iter()
        .find(|a| a.kind == "dry-run")
        .expect("the dry-run advice");
    assert!(
        dry.message.contains("306") && dry.message.contains("unmetered (no pass ceiling)"),
        "{}",
        dry.message
    );
    assert_eq!(
        lab.query("SELECT count(*) FROM jobs WHERE kind = 'scan'"),
        0,
        "no job"
    );
    lab.stop();
}

// ---- Methods --------------------------------------------------------------------------

#[test]
fn a_post_endpoint_is_not_probed_without_methods_all() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.capture("POST", "/app/vuln/xss/html?page=1", "a=1");
    let target = flow.0.to_string();
    let before = lab.requests();
    let refused = lab
        .call(
            "scan.start",
            &json!({"target": target, "checks": "lab.once"}),
        )
        .expect_err("nothing to scan");
    assert_eq!(refused.reason(), "nothing-to-scan", "{refused:?}");
    assert!(
        refused
            .fix()
            .is_some_and(|f| f.contains("--methods all --yes")),
        "{refused:?}"
    );
    assert_eq!(lab.requests(), before, "no probe, no payload");
    let dry = lab.ok(
        "scan.start",
        &json!({"target": target, "checks": "lab.once", "dry_run": true}),
    );
    assert!(dry["methods"]["points"].as_u64() > Some(0), "{dry}");
    assert!(
        dry["methods"]["command"]
            .as_str()
            .is_some_and(|c| c.ends_with("--methods all --yes")),
        "{dry}"
    );
    let all = lab.call(
        "scan.start",
        &json!({"target": target, "checks": "lab.once", "methods": "all", "dry_run": true}),
    );
    let all = all.expect("a dry run");
    let changing = all.value["plan"]["state_changing"]["exact_if_silent"]
        .as_u64()
        .expect("count");
    assert_eq!(
        changing,
        all.value["plan"]["requests"]["exact_if_silent"]
            .as_u64()
            .expect("count"),
        "every send of a POST-only plan changes state"
    );
    assert!(changing > 0);
    assert!(
        all.advice
            .iter()
            .any(|a| a.kind == "state-changing" && a.message.contains(&changing.to_string())),
        "{:?}",
        all.advice
    );
    assert_eq!(lab.requests(), before, "dry runs send nothing");
    let ran = lab.ok(
        "scan.start",
        &json!({"target": target, "checks": "lab.once", "methods": "all", "wait": true}),
    );
    assert_eq!(lab.requests() - before, changing, "{ran}");
    lab.stop();
}

// ---- No history -----------------------------------------------------------------------

#[test]
fn a_url_with_no_history_is_refused_with_crawl_start() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let origin = lab.testbed.http_addr();
    let before = lab.requests();
    let refused = lab
        .call(
            "scan.start",
            &json!({"target": format!("http://{origin}/app/never/")}),
        )
        .expect_err("no history");
    assert_eq!(refused.reason(), "no-history", "{refused:?}");
    assert_eq!(refused.exit(), Exit::Usage);
    assert!(
        refused
            .fix()
            .is_some_and(|f| f.starts_with("teapot crawl start http://")),
        "{refused:?}"
    );
    assert_eq!(lab.requests(), before);
    lab.stop();
}

// ---- Out of scope ---------------------------------------------------------------------

#[test]
fn a_selection_out_of_scope_is_refused_with_scope_add() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?page=1");
    lab.ok("scope.remove", &json!({"target": "127.0.0.1"}));
    let before = lab.requests();
    let refused = lab
        .call("scan.start", &json!({"target": flow.0.to_string()}))
        .expect_err("out of scope");
    assert_eq!(refused.reason(), "out-of-scope", "{refused:?}");
    assert_eq!(refused.exit(), Exit::Refused);
    assert_eq!(refused.fix(), Some("teapot scope add 127.0.0.1"));
    assert_eq!(lab.requests(), before);
    lab.stop();
}

// ---- teapot stop mid-scan -------------------------------------------------------------

#[test]
fn teapot_stop_mid_scan_sends_nothing_more_and_the_job_is_stopped() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/sqli/time?id=1");
    let before = lab.requests();
    let started = lab.ok(
        "scan.start",
        &json!({"target": flow.0.to_string(), "checks": "lab.slow"}),
    );
    let job = started["job"].as_u64().expect("a job id");
    // The baseline and probes (6), then the first slow payload is at the
    // peer: stop while the check runs.
    let deadline = Instant::now() + GUARD;
    while lab.requests() < before + 7 {
        assert!(Instant::now() < deadline, "the check never sent");
        std::thread::sleep(Duration::from_millis(20));
    }
    lab.ok("stop", &json!({}));
    let status = lab.ended(job);
    let at_stop = (lab.requests(), lab.testbed.recorder().bytes_in());
    assert_eq!(status["state"], "stopped", "{status}");
    assert_eq!(status["complete"], false, "{status}");
    assert_eq!(status["incomplete"], "stopped", "{status}");
    assert!(
        at_stop.0 - before < 6 + 20,
        "the rest of the payloads never went"
    );
    // A condition to wait on would be a send; there is none, so this
    // looks again after a pause.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        (lab.requests(), lab.testbed.recorder().bytes_in()),
        at_stop,
        "no new bytes after the stop"
    );
    let jobs = lab.ok("jobs.list", &json!({}));
    let listed: Vec<&Value> = jobs
        .as_array()
        .expect("rows")
        .iter()
        .filter(|j| j["kind"] == "scan")
        .collect();
    assert_eq!(
        listed.len(),
        1,
        "one job per scan, not one per check: {jobs}"
    );
    assert_eq!(listed[0]["state"], "stopped", "{jobs}");
    lab.stop();
}

// ---- detail.verify (bn-29js) ------------------------------------------------------------

#[test]
fn a_reported_verify_condition_is_kept_in_the_findings_detail() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?page=1");
    let (report, _) = scan_one(&lab, "lab.verify", flow);
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    assert_eq!(report["findings"]["by_severity"]["medium"], 1, "{report}");
    let verify = lab.text("SELECT json_extract(detail, '$.verify') FROM findings");
    assert_eq!(verify, "status:200");
    lab.stop();
}

// ---- authz.idor (bn-3twn) ---------------------------------------------------------------
//
// alice and bob log in to the testbed straight (not through the proxy);
// their `sid` cookies become sessions (bob's also carries a marked header on
// the testbed's origin); a flow is recorded as alice with `requests send
// --session alice`; the scan runs `authz.idor` alone with `--sessions
// alice,bob`. Each test takes the testbed's turn (`testbed_spa::turn`: the
// app state is per process, and it resets it). Per endpoint the peer gets
// the scan's 3 baselines, alice 3 times, bob once and anonymous once (8),
// and alice once more when a cell is a small difference (9 at most).

/// bob's extra header value: never in a finding, a report or a result row.
const AUTHZ_MARK: &str = "MARKER-authz-idor-6d0b2f";

fn exchange(at: std::net::SocketAddr, request: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs `user` in, straight to the testbed; the `sid` value.
fn testbed_login(at: std::net::SocketAddr, user: &str) -> String {
    let form = exchange(
        at,
        &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let marker = "name=\"csrf_token\" value=\"";
    let start = form.find(marker).expect("a token") + marker.len();
    let token = &form[start..start + form[start..].find('"').expect("quote")];
    let body = format!("username={user}&password={user}-pass-1&csrf_token={token}&next=%2Fapp%2F");
    let posted = exchange(
        at,
        &format!(
            "POST /app/login HTTP/1.1\r\nHost: {at}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .unwrap_or_else(|| panic!("no session cookie: {posted}"));
    line["set-cookie: sid=".len()..]
        .split(';')
        .next()
        .expect("value")
        .trim()
        .to_owned()
}

impl Lab {
    /// alice and bob as sessions; their `sid` values.
    fn authz_sessions(&self) -> Vec<String> {
        let at = self.testbed.http_addr();
        let mut sids = Vec::new();
        for user in ["alice", "bob"] {
            let sid = testbed_login(at, user);
            let mut args = json!({
                "name": user,
                "domain": ["127.0.0.1"],
                "cookie": [format!("sid={sid}")],
            });
            if user == "bob" {
                args["origin"] = json!([format!("http://{at}")]);
                args["header"] = json!([format!("X-Lab-Mark: {AUTHZ_MARK}")]);
            }
            self.ok("sessions.create", &args);
            sids.push(sid);
        }
        sids
    }

    /// `GET path` sent as `session` (`requests send --session`); the stored
    /// flow once it can be read.
    fn send_as(&self, session: &str, path: &str) -> FlowId {
        self.send_as_with(session, "GET", path, None)
    }

    /// [`Self::send_as`] with a method and a form body.
    fn send_as_with(&self, session: &str, method: &str, path: &str, body: Option<&str>) -> FlowId {
        let url = format!("http://{}{path}", self.testbed.http_addr());
        let mut args = json!({"method": method, "url": url, "session": session});
        if let Some(body) = body {
            args["body"] = json!(body);
            args["header"] = json!(["Content-Type: application/x-www-form-urlencoded"]);
        }
        let sent = self.ok("requests.send", &args);
        let id = FlowId(sent["flow"].as_u64().expect("a flow"));
        let deadline = Instant::now() + GUARD;
        while !matches!(
            flows::get(&*self.started.engine, id),
            Ok(OpValue::Flow(f)) if f.flow.response.is_some()
        ) {
            assert!(Instant::now() < deadline, "flow {id:?} was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
        id
    }

    /// The dry run, then the scan of `authz.idor` alone at `flow` with
    /// `--sessions alice,bob` (`--wait`); and the requests the peer got.
    fn authz_scan(&self, flow: FlowId) -> (Value, Envelope, u64) {
        let args = json!({"target": flow.0.to_string(), "checks": "authz.idor",
                          "sessions": "alice,bob"});
        let mut dry = args.clone();
        dry["dry_run"] = json!(true);
        let before = self.requests();
        let plan = self.ok("scan.start", &dry);
        assert_eq!(self.requests(), before, "a dry run sends nothing");
        let mut run = args;
        run["wait"] = json!(true);
        let envelope = self.call("scan.start", &run).expect("the scan ran");
        (plan, envelope, self.requests() - before)
    }

    /// The cells the scan's job stored, `session class` in session order.
    fn cells(&self, job: u64) -> Vec<String> {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        let mut stmt = conn
            .prepare(
                "SELECT session || ' ' || class FROM authz_results WHERE job = ?1 ORDER BY session",
            )
            .expect("query");
        let job = i64::try_from(job).expect("a job id");
        stmt.query_map([job], |r| r.get::<_, String>(0))
            .expect("rows")
            .map(|r| r.expect("row"))
            .collect()
    }

    /// Every finding's text as stored: detail, point, title, evidence notes.
    fn finding_text(&self) -> String {
        self.text(
            "SELECT coalesce(group_concat(t, ' '), '') FROM (\
               SELECT detail || coalesce(point, '') || title || coalesce(session, '') AS t FROM findings \
               UNION ALL SELECT note FROM finding_evidence)",
        )
    }
}

/// The plan's exact count and its upper bound without the reproductions at
/// scan end (bn-zjj3's, an upper bound of their own).
fn bounds(plan: &Value) -> (u64, u64) {
    let r = &plan["plan"]["requests"];
    let repro = plan["plan"]["stages"]["reproductions"]["at_most"]
        .as_u64()
        .expect("reproductions");
    (
        r["exact_if_silent"].as_u64().expect("exact"),
        r["at_most"].as_u64().expect("at most") - repro,
    )
}

/// The plan's skip of `reason`, if listed.
fn plan_skip<'a>(report: &'a Value, reason: &str) -> Option<&'a Value> {
    report["plan"]["skipped"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["reason"] == reason))
}

#[test]
fn authz_the_planted_idor_is_one_finding_with_both_flows_and_no_secret() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    let sids = lab.authz_sessions();
    // alice's own order: bob reads it too (the planted flaw), anonymous is 401.
    let flow = lab.send_as("alice", "/app/api/orders/1001");
    let (plan, envelope, sent) = lab.authz_scan(flow);
    let report = envelope.value;
    assert_eq!(envelope.exit, Exit::Success, "{report}");
    assert_eq!(bounds(&plan), (3 + 5, 3 + 6), "{plan}");
    assert_eq!(
        sent,
        3 + 5,
        "the peer got the silent estimate exactly: {report}"
    );
    assert_eq!(
        report["sent"],
        json!(sent),
        "the job counted what the peer saw"
    );
    assert_eq!(report["progress"]["work_ran"], 1, "{report}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    assert_eq!(report["findings"]["by_severity"]["high"], 1, "{report}");
    let job = report["job"].as_u64().expect("job");
    assert_eq!(lab.cells(job), ["anon denied", "bob same"]);
    assert_eq!(lab.text("SELECT check_id FROM findings"), "authz.idor");
    assert_eq!(
        lab.text("SELECT point_id FROM findings"),
        "sessions:alice:bob"
    );
    assert_eq!(lab.text("SELECT confidence FROM findings"), "firm");
    assert_eq!(lab.text("SELECT source FROM findings"), "builtin");
    assert_eq!(lab.text("SELECT session FROM findings"), "bob");
    let roles = lab.text(
        "SELECT group_concat(role, ',') FROM (SELECT role FROM finding_evidence ORDER BY id)",
    );
    assert_eq!(
        roles, "evidence,baseline,baseline,baseline,control",
        "{roles}"
    );
    // The evidence is the flows this scan sent: bob's answer and alice's.
    assert_eq!(
        lab.query(
            "SELECT count(*) FROM finding_evidence e JOIN flows f ON f.id = e.flow \
             WHERE f.origin = 'scan'"
        ),
        5
    );
    assert_eq!(
        lab.query("SELECT json_type(detail, '$.verify') IS NULL FROM findings"),
        1,
        "no honest response rule: no detail.verify"
    );
    // Names, words and sizes only: no cookie, no header value, no content.
    let stored = lab.finding_text();
    let status = lab.ok("scan.status", &json!({"job": job})).to_string();
    for text in [&stored, &report.to_string(), &status] {
        for secret in sids.iter().map(String::as_str).chain([AUTHZ_MARK]) {
            assert!(!text.contains(secret), "a credential in {text}");
        }
        for content in ["2500", "total_cents", "\"teapot\""] {
            assert!(!text.contains(content), "page content in {text}");
        }
    }
    let rows =
        lab.text("SELECT group_concat(coalesce(reason, '') || session, ' ') FROM authz_results");
    assert!(!rows.contains(AUTHZ_MARK) && !sids.iter().any(|s| rows.contains(s.as_str())));
    // A second scan of the same pair merges into the same finding.
    let (_, again, _) = lab.authz_scan(flow);
    assert_eq!(again.value["findings"]["reported"], 1, "{}", again.value);
    assert_eq!(
        lab.query("SELECT count(*) FROM findings"),
        1,
        "one per shape and pair"
    );
    lab.stop();
}

#[test]
fn authz_the_invoice_control_is_denied_and_no_finding() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let flow = lab.send_as("alice", "/app/api/invoices/1001");
    let (plan, envelope, sent) = lab.authz_scan(flow);
    let report = envelope.value;
    assert_eq!(sent, bounds(&plan).0, "{report}");
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    let job = report["job"].as_u64().expect("job");
    assert_eq!(lab.cells(job), ["anon denied", "bob denied"]);
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0);
    lab.stop();
}

#[test]
fn authz_a_public_page_is_the_same_for_anonymous_and_no_finding() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let flow = lab.send_as("alice", "/app/api/catalog");
    let (plan, envelope, sent) = lab.authz_scan(flow);
    let report = envelope.value;
    assert_eq!(sent, bounds(&plan).0, "{report}");
    let job = report["job"].as_u64().expect("job");
    assert_eq!(lab.cells(job), ["anon same", "bob same"]);
    assert_eq!(
        report["findings"]["reported"], 0,
        "public by design: {report}"
    );
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0);
    lab.stop();
}

/// Review cr-uxh733 of bn-28z2: alice and bob declare who they are
/// (`sessions set NAME --identity`), so the scan masks their identities as
/// `authz compare` does.
fn authz_declare(lab: &Lab) {
    for user in ["alice", "bob"] {
        let values = format!(
            "{user},{}",
            teapot_testbed::endpoints::app::identity::email(user)
        );
        lab.ok("sessions.set", &json!({"name": user, "identity": values}));
    }
}

/// The scan's finding for `path` as alice, with declared identities: the
/// cells, the findings reported, and the stored finding text.
fn authz_identity_scan(path: &str) -> (Vec<String>, u64, String, Option<String>) {
    let s = authz_identity_scanned(path);
    (s.cells, s.reported, s.text, s.reason)
}

/// What [`authz_identity_scanned`] read back.
struct Scanned {
    cells: Vec<String>,
    reported: u64,
    text: String,
    /// The authz finding's `detail.reason`.
    reason: Option<String>,
    /// bn-2xgm: the authz finding's `detail.owner_gap`.
    owner_gap: Option<String>,
    /// Each stored row's reason and session (`owner-evidencebob`).
    rows: String,
}

/// [`authz_identity_scan`], with the owner gap and the stored rows.
fn authz_identity_scanned(path: &str) -> Scanned {
    authz_identity_scanned_with(path, true)
}

/// [`authz_identity_scanned`]; with `declare` false nothing is declared,
/// and each session's identity is derived from its own "who am I" answer
/// (`/app/api/me`, sent as it first): values the target vouches for.
fn authz_identity_scanned_with(path: &str, declare: bool) -> Scanned {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    let sids = lab.authz_sessions();
    if declare {
        authz_declare(&lab);
    } else {
        for user in ["alice", "bob"] {
            lab.send_as(user, "/app/api/me");
        }
    }
    let flow = lab.send_as("alice", path);
    let (_, envelope, _) = lab.authz_scan(flow);
    let report = envelope.value;
    assert_eq!(envelope.exit, Exit::Success, "{report}");
    let job = report["job"].as_u64().expect("job");
    let cells = lab.cells(job);
    let reported = report["findings"]["reported"].as_u64().expect("reported");
    let text = lab.finding_text();
    let reason = (reported > 0).then(|| {
        // The authz finding (the scan's header checks report too).
        lab.text(
            "SELECT coalesce(json_extract(detail, '$.reason'), 'none') FROM findings \
             WHERE json_extract(detail, '$.as') IS NOT NULL",
        )
    });
    let owner_gap = (reported > 0).then(|| {
        lab.text(
            "SELECT coalesce(json_extract(detail, '$.owner_gap'), 'none') FROM findings \
             WHERE json_extract(detail, '$.as') IS NOT NULL",
        )
    });
    // No identity value, credential or page content anywhere.
    let rows =
        lab.text("SELECT group_concat(coalesce(reason, '') || session, ' ') FROM authz_results");
    let status = lab.ok("scan.status", &json!({"job": job})).to_string();
    for shown in [&text, &report.to_string(), &rows, &status] {
        for user in ["alice", "bob"] {
            let mail = teapot_testbed::endpoints::app::identity::email(user);
            assert!(!shown.contains(&mail), "{mail} in {shown}");
        }
        for secret in sids
            .iter()
            .map(String::as_str)
            .chain([AUTHZ_MARK, "Biscuit", "4111-0001"])
        {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
    lab.stop();
    Scanned {
        cells,
        reported,
        text,
        reason,
        owner_gap,
        rows,
    }
}

/// Review cr-uxh733 of bn-28z2, through the scan: a viewer envelope around
/// one account's data (the same for every user) is `own-data` once the
/// declared identities are masked, and a finding. bn-2xgm: no owner
/// evidence clears it (the only fields that follow the identity are in
/// the envelope), and the finding says so.
#[test]
fn authz_a_viewer_envelope_around_one_accounts_data_is_an_own_data_finding() {
    let s = authz_identity_scanned("/app/me/wallet");
    assert_eq!(s.cells, ["anon denied", "bob own-data"]);
    assert_eq!(s.reported, 1);
    assert_eq!(s.reason.as_deref(), Some("own-data"), "{}", s.text);
    assert_eq!(s.owner_gap.as_deref(), Some("envelope-only"), "{}", s.text);
    assert!(!s.rows.contains("owner-evidence"), "{}", s.rows);
}

/// The same for a "Signed in as" banner around one account's statement
/// (bn-2xgm: not JSON, so no owner evidence).
#[test]
fn authz_a_signed_in_as_banner_around_one_statement_is_a_finding() {
    let s = authz_identity_scanned("/app/me/statement");
    assert_eq!(s.cells, ["anon denied", "bob own-data"]);
    assert_eq!(s.reported, 1);
    assert_eq!(s.reason.as_deref(), Some("own-data"), "{}", s.text);
    assert_eq!(s.owner_gap.as_deref(), Some("not-json"), "{}", s.text);
}

/// bn-2xgm, through the scan: each caller's own account, whose owner
/// object follows the declared identity and whose own orders differ
/// beside a large shared catalog, is `own-data` cleared by owner evidence:
/// no finding, and the stored row says why. Before bn-2xgm the same
/// answers were `same` and a finding.
#[test]
fn authz_own_data_with_owner_evidence_is_cleared_and_no_finding() {
    let s = authz_identity_scanned("/app/me/account");
    assert_eq!(s.cells, ["anon denied", "bob own-data"], "{}", s.rows);
    assert_eq!(s.reported, 0, "{}", s.text);
    assert!(s.rows.contains("owner-evidencebob"), "{}", s.rows);
}

/// Review cr-2jh1ud of bn-2xgm: the same account page with identities only
/// derived (each session's own "who am I" answer, the target's word) is
/// never cleared: the cell stays `same` and a finding, and the finding says
/// why there is no owner evidence.
#[test]
fn authz_derived_identities_never_clear_own_data_and_the_finding_stays() {
    let s = authz_identity_scanned_with("/app/me/account", false);
    assert_eq!(s.cells, ["anon denied", "bob same"], "{}", s.rows);
    assert_eq!(s.reported, 1, "{}", s.text);
    assert!(!s.rows.contains("owner-evidence"), "{}", s.rows);
    assert_eq!(
        s.owner_gap.as_deref(),
        Some("identity-derived"),
        "{}",
        s.text
    );
}

/// Review th-2zgsq7 of bn-2xgm: logged out, the vault answers alice's
/// (a finding), and the finding's detail carries bob's owner evidence,
/// whose path runs through keys that are the target's text: shown as
/// `[key]`, never the key.
#[test]
fn authz_owner_evidence_in_a_finding_never_shows_the_targets_keys() {
    use teapot_testbed::endpoints::app::identity::{ALPHA_MARK, KEY_MARK};
    let s = authz_identity_scanned("/app/me/vault");
    assert_eq!(s.cells, ["anon same", "bob own-data"], "{}", s.rows);
    assert_eq!(s.reported, 1, "{}", s.text);
    assert!(s.text.contains("$[key][key][key][key][key]"), "{}", s.text);
    assert!(!s.text.contains(KEY_MARK), "{}", s.text);
    // Not a bare `7f3a`: a hex hash in the text can contain that by chance.
    assert!(!s.text.contains("tenant-7f3a"), "{}", s.text);
    assert!(!s.text.contains(ALPHA_MARK), "{}", s.text);
}

/// Review th-1hmzma of bn-2xgm, through the scan: one account's ledger
/// for every user, whose two unchanged epoch fields read as times under
/// alice's `Date` and as numbers under bob's. No owner evidence (the raw
/// values never changed): the cell stays `own-data` with the reason
/// `declared-identity`, not cleared, and the IDOR is reported.
#[test]
fn authz_a_date_header_never_hides_an_idor_behind_owner_evidence() {
    let s = authz_identity_scanned("/app/me/ledger");
    assert_eq!(s.cells, ["anon denied", "bob own-data"], "{}", s.rows);
    assert_eq!(s.reported, 1, "{}", s.text);
    assert!(!s.rows.contains("owner-evidence"), "{}", s.rows);
    assert!(s.rows.contains("declared-identitybob"), "{}", s.rows);
    assert_eq!(
        s.owner_gap.as_deref(),
        Some("protected-unchanged"),
        "{}",
        s.text
    );
}

/// A correct page with per-user data (each caller's own order feed) is
/// `different`: no finding.
#[test]
fn authz_a_page_of_per_user_data_is_no_finding() {
    let (cells, reported, _, _) = authz_identity_scan("/app/me/orders");
    assert_eq!(cells, ["anon denied", "bob different"]);
    assert_eq!(reported, 0);
}

/// alice's profile card read by bob (under bob's own banner) holds alice's
/// declared identity: `other-identity`, a finding.
#[test]
fn authz_another_users_identity_in_the_answer_is_an_other_identity_finding() {
    let (cells, reported, text, reason) = authz_identity_scan("/app/people/alice");
    assert_eq!(cells, ["anon denied", "bob same"]);
    assert_eq!(reported, 1);
    assert_eq!(reason.as_deref(), Some("other-identity"), "{text}");
}

/// Review cr-2htawl of bn-28z2 (decision 2), through the real engine:
/// every read of alice's own pass board issues her a new pass in a token
/// cookie, so her identity changes during the scan. bob's answer shows her
/// newest pass, which only the identity re-derived after her sends knows:
/// `other-identity`, a finding. No pass value is shown.
#[test]
fn authz_a_reference_whose_sends_rotate_its_token_is_still_an_other_identity_finding() {
    let (cells, reported, text, reason) = authz_identity_scan("/app/passes/alice");
    assert_eq!(cells, ["anon denied", "bob same"]);
    assert_eq!(reported, 1);
    assert_eq!(reason.as_deref(), Some("other-identity"), "{text}");
    assert!(!text.contains("tkt-"), "a pass value in a finding");
}

/// Review cr-2htawl of bn-28z2 (round 20, decision 2), through the real
/// engine: two endpoints of alice's pass board (each read of her own board
/// issues her a new pass in the same token cookie) are compared by
/// pipelines that run at once, so one pipeline's new pass can replace the
/// other's in her jar before either reads her identity again. Every pass
/// version is read from the session's token history: bob's answer on each
/// endpoint shows a pass she held, `other-identity`, a finding each.
#[test]
fn authz_concurrent_pipelines_that_rotate_the_owners_token_still_find_each_leak() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    let sids = lab.authz_sessions();
    authz_declare(&lab);
    lab.send_as("alice", "/app/passes/alice?a=1");
    lab.send_as("alice", "/app/passes/alice?b=1");
    let report = lab.ok(
        "scan.start",
        &json!({"target": "host:127.0.0.1", "checks": "authz.idor",
                "sessions": "alice,bob", "wait": true}),
    );
    assert_eq!(report["plan"]["endpoints"], 2, "{report}");
    let job = report["job"].as_u64().expect("job");
    assert_eq!(
        lab.cells(job),
        ["anon denied", "anon denied", "bob same", "bob same"],
        "{report}"
    );
    assert_eq!(report["findings"]["reported"], 2, "{report}");
    assert_eq!(
        lab.query(
            "SELECT count(*) FROM findings WHERE json_extract(detail, '$.reason') = 'other-identity'"
        ),
        2,
        "{report}"
    );
    let text = lab.finding_text();
    let rows =
        lab.text("SELECT group_concat(coalesce(reason, '') || session, ' ') FROM authz_results");
    for shown in [&text, &report.to_string(), &rows] {
        assert!(!shown.contains("tkt-"), "a pass value is shown");
        for secret in &sids {
            assert!(!shown.contains(secret.as_str()), "a credential is shown");
        }
    }
    lab.stop();
}

fn assert_mixed_authz_skip(lab: &Lab, reason: &str) {
    let report = lab.ok(
        "scan.start",
        &json!({"target": "host:127.0.0.1", "checks": "authz.idor",
                "sessions": "alice,bob", "wait": true}),
    );
    assert_eq!(report["plan"]["endpoints"], 2, "{report}");
    assert_eq!(report["progress"]["work_ran"], 1, "{report}");
    let skipped = report["progress"]["work_skipped"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["reason"] == reason))
        .unwrap_or_else(|| panic!("missing {reason} skip: {report}"));
    assert_eq!(skipped["count"], 1, "{report}");
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0, "{report}");

    let job = report["job"].as_u64().expect("job");
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM endpoint_tests WHERE job = {job} AND kind = 'scanned'"
        )),
        1,
        "only the endpoint that ran has a scanned row: {report}"
    );
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM endpoint_tests WHERE job = {job} AND kind = 'scanned' \
             AND json_extract(detail, '$.cut') = 1"
        )),
        0,
        "an expected skip is not a cut run: {report}"
    );
    let rows = report["endpoints"].as_array().expect("endpoint rows");
    assert_eq!(
        rows.iter().filter(|row| row["ran"] == 1).count(),
        1,
        "one endpoint ran: {rows:?}"
    );
    assert_eq!(
        rows.iter().filter(|row| row["ran"] == 0).count(),
        1,
        "the skipped endpoint did not run: {rows:?}"
    );
}

#[test]
fn authz_a_mixed_endpoint_without_an_owner_is_only_a_skip() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    lab.send_as("alice", "/app/api/catalog");
    // Captured without a session annotation: authz has no recorded owner.
    lab.base("/app/api/me");
    assert_mixed_authz_skip(&lab, "authz-no-owner");
    lab.stop();
}

#[test]
fn authz_a_mixed_endpoint_whose_owner_is_not_named_is_only_a_skip() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    let sids = lab.authz_sessions();
    lab.ok(
        "sessions.create",
        &json!({"name": "outside", "domain": ["127.0.0.1"],
                "cookie": [format!("sid={}", sids[0])]}),
    );
    lab.send_as("alice", "/app/api/catalog");
    // The endpoint has an owner, but it is deliberately outside
    // `--sessions alice,bob`.
    lab.send_as("outside", "/app/api/me");
    assert_mixed_authz_skip(&lab, "authz-owner-not-named");
    lab.stop();
}

#[test]
fn authz_per_user_content_differs_and_no_finding() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let flow = lab.send_as("alice", "/app/api/me");
    let (plan, envelope, sent) = lab.authz_scan(flow);
    let report = envelope.value;
    let (exact, at_most) = bounds(&plan);
    assert!(
        (exact..=at_most).contains(&sent),
        "{sent} not in {exact}..={at_most}: {report}"
    );
    let job = report["job"].as_u64().expect("job");
    assert_eq!(lab.cells(job), ["anon denied", "bob different"]);
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    lab.stop();
}

/// Lead, bn-22hg: the record whose `ref` agreed by luck in the three
/// references and changed in the candidates reads `same` once the
/// confirming reference saw it vary (the KNOWN WEAKNESS rows of
/// `race::BASELINE`), end to end. The record endpoint checks no session at
/// all, so anonymous gets it too: public, no finding.
#[test]
fn authz_a_value_that_agreed_by_luck_is_confirmed_with_one_more_reference() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let at = lab.testbed.http_addr();
    // The turn reset the record's steps. Steps 0 and 1 here; the capture is
    // step 2, the scan's baselines 3 to 5, alice 6 to 8 (`ref-0002`), bob 9
    // and anonymous 10 (`ref-0003`), the confirming reference 11.
    for _ in 0..2 {
        let got = exchange(
            at,
            &format!(
                "GET /app/race/record-idor/admin HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    }
    let flow = lab.send_as("alice", "/app/race/record-idor/admin");
    let (plan, envelope, sent) = lab.authz_scan(flow);
    let report = envelope.value;
    assert_eq!(
        sent,
        bounds(&plan).1,
        "the confirming reference was sent: {report}"
    );
    let job = report["job"].as_u64().expect("job");
    assert_eq!(lab.cells(job), ["anon same", "bob same"]);
    assert_eq!(report["findings"]["reported"], 0, "public: {report}");
    lab.stop();
}

#[test]
fn authz_without_two_sessions_is_listed_skipped_and_sends_nothing() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let flow = lab.send_as("alice", "/app/api/orders/1001");
    let target = flow.0.to_string();
    let before = lab.requests();
    // authz.idor alone: nothing to scan, and the refusal says why.
    let refused = lab
        .call(
            "scan.start",
            &json!({"target": target, "checks": "authz.idor"}),
        )
        .expect_err("nothing to scan");
    assert_eq!(refused.reason(), "nothing-to-scan", "{refused:?}");
    assert!(
        refused.message().contains("authz-no-sessions"),
        "{refused:?}"
    );
    let dry = lab
        .call(
            "scan.start",
            &json!({"target": target, "checks": "authz.idor", "sessions": "alice", "dry_run": true}),
        )
        .expect("a dry run");
    assert_eq!(
        plan_skip(&dry.value, "authz-one-session").map(|r| &r["count"]),
        Some(&json!(1)),
        "{}",
        dry.value
    );
    assert!(
        dry.advice.iter().any(|a| a.kind == "authz-not-run"),
        "{:?}",
        dry.advice
    );
    assert_eq!(lab.requests(), before, "nothing sent");
    // Beside another check: that check's requests only, and the skip listed.
    let page = lab.base("/app/vuln/xss/html?q=hi&page=1");
    let before = lab.requests();
    let envelope = lab
        .call(
            "scan.start",
            &json!({"target": page.0.to_string(), "checks": "authz.idor,lab.once", "wait": true}),
        )
        .expect("the scan ran");
    let report = envelope.value;
    assert_eq!(
        lab.requests() - before,
        3 + 6 + 2,
        "lab.once's alone: {report}"
    );
    assert!(
        plan_skip(&report, "authz-no-sessions").is_some(),
        "{report}"
    );
    assert!(
        envelope.advice.iter().any(|a| a.kind == "authz-not-run"),
        "{:?}",
        envelope.advice
    );
    lab.stop();
}

#[test]
fn authz_a_state_changing_endpoint_is_compared_only_with_methods_all() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let flow = lab.send_as_with("alice", "POST", "/app/vuln/xss/html?page=1", Some("a=1"));
    let args =
        json!({"target": flow.0.to_string(), "checks": "authz.idor", "sessions": "alice,bob"});
    let before = lab.requests();
    let refused = lab.call("scan.start", &args).expect_err("nothing to scan");
    assert_eq!(refused.reason(), "nothing-to-scan", "{refused:?}");
    assert_eq!(
        lab.requests(),
        before,
        "a POST is not repeated without --methods all"
    );
    let mut all = args;
    all["methods"] = json!("all");
    let mut dry = all.clone();
    dry["dry_run"] = json!(true);
    let plan = lab.ok("scan.start", &dry);
    assert_eq!(
        plan["plan"]["state_changing"]["exact_if_silent"],
        json!(3 + 5),
        "{plan}"
    );
    all["wait"] = json!(true);
    let report = lab.ok("scan.start", &all);
    let (exact, at_most) = bounds(&plan);
    let sent = lab.requests() - before;
    assert!((exact..=at_most).contains(&sent), "{sent}: {report}");
    assert_eq!(report["progress"]["work_ran"], 1, "{report}");
    lab.stop();
}

#[test]
fn authz_a_budget_stops_the_comparison_at_the_peer() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let flow = lab.send_as("alice", "/app/api/orders/1001");
    let before = lab.requests();
    let envelope = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": "authz.idor",
                    "sessions": "alice,bob", "max_requests": 5, "wait": true}),
        )
        .expect("the scan ran");
    let report = envelope.value;
    // The scan's 3 baselines and 2 of alice's references: then the budget.
    assert_eq!(lab.requests() - before, 5, "{report}");
    assert_eq!(report["state"], "budget", "{report}");
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    assert_eq!(envelope.exit, Exit::GateFailed, "{report}");
    lab.stop();
}

#[test]
fn authz_a_session_paused_by_its_logged_out_answer_is_skipped_with_the_reason() {
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    let at = lab.testbed.http_addr();
    let sid = testbed_login(at, "alice");
    lab.ok(
        "sessions.create",
        &json!({"name": "alice", "domain": ["127.0.0.1"], "cookie": [format!("sid={sid}")]}),
    );
    // bob's cookie is not a session of the testbed: his answer is 401, his
    // rule says logged out, and with no login to run he is paused.
    lab.ok(
        "sessions.create",
        &json!({"name": "bob", "domain": ["127.0.0.1"], "cookie": ["sid=not-a-session"],
                "logged_out": "status:401"}),
    );
    let flow = lab.send_as("alice", "/app/api/orders/1001");
    let (plan, envelope, sent) = lab.authz_scan(flow);
    let report = envelope.value;
    assert!(sent <= bounds(&plan).1, "{sent}: {report}");
    let job = report["job"].as_u64().expect("job");
    let cells = lab.cells(job);
    assert_eq!(cells[1], "bob skipped", "{cells:?}");
    assert_eq!(
        lab.text(&format!(
            "SELECT reason FROM authz_results WHERE job = {job} AND session = 'bob'"
        )),
        "session-paused"
    );
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    // The next scan: one usable session, so the check does not run.
    let dry = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": "authz.idor",
                    "sessions": "alice,bob", "dry_run": true}),
        )
        .expect("a dry run");
    assert!(
        plan_skip(&dry.value, "authz-one-session").is_some(),
        "{}",
        dry.value
    );
    let warned = dry
        .advice
        .iter()
        .find(|a| a.kind == "authz-not-run")
        .expect("the advice");
    assert!(warned.message.contains("bob paused"), "{}", warned.message);
    lab.stop();
}

// ---- The helper, as a check author uses it ----------------------------------------------

#[test]
fn one_check_at_one_endpoint() {
    let lab = Lab::start(&[("lab", CHECKS)]);
    let flow = lab.base("/app/vuln/xss/html?q=hi&page=1");
    let (report, sent) = scan_one(&lab, "lab.once", flow);
    assert_eq!(report["state"], "completed", "{report}");
    // Two query points: a baseline (3), 3 probes each, one payload each.
    assert_eq!(report["plan"]["points"], 2, "{report}");
    assert_eq!(report["progress"]["work_ran"], 2, "{report}");
    assert_eq!(sent, 3 + 6 + 2, "{report}");
    assert_eq!(
        report["sent"],
        json!(sent),
        "the job counted what the peer saw"
    );
    let tested = lab.query("SELECT count(*) FROM endpoint_tests WHERE kind = 'scanned'");
    assert_eq!(tested, 2, "one endpoint test per work item run");
    lab.stop();
}

// ---- Reproductions at scan end (bn-zjj3) -------------------------------------------------

/// Checks that report a finding with its retest condition (`detail.verify`),
/// one without, and a passive check that finds on every POST.
const REPRO_CHECKS: &str = r#"local t = require("teapot")
local function verifying(id, severity)
  t.check.active{
    id = id, title = "Reproducible " .. id, severity = severity, payloads = 1,
    points = { "query" },
    run = function(ctx)
      local r = ctx:send(ctx.point:with("v1"))
      ctx:report{ confidence = "firm", evidence = { r },
                  detail = { verify = "status:" .. r.status } }
      return {}
    end,
  }
end
verifying("lab.sev-a", "low")
verifying("lab.sev-b", "high")
verifying("lab.sev-c", "medium")
t.check.active{
  id = "lab.nocond", title = "No condition", severity = "medium", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("n1"))
    ctx:report{ confidence = "firm", evidence = { r }, detail = { seen = true } }
    return {}
  end,
}
t.check.passive{
  id = "lab.post-find", title = "A POST", severity = "medium", methods = { "POST" },
  run = function(flow)
    return { detail = { verify = "status:200" } }
  end,
}
"#;

/// `n` request headers no check reads.
fn noise(n: usize) -> Vec<(String, String)> {
    (1..=n)
        .map(|i| (format!("x-noise-{i}"), format!("irrelevant-{i}")))
        .collect()
}

/// A stored flow's request header names (lower case) and its status.
fn request_names(lab: &Lab, flow: i64) -> Vec<String> {
    let Ok(OpValue::Flow(f)) = flows::get(&*lab.started.engine, FlowId(flow.unsigned_abs())) else {
        panic!("flow {flow} is not readable");
    };
    f.flow
        .request
        .headers
        .iter()
        .map(|h| String::from_utf8_lossy(h.name()).to_ascii_lowercase())
        .collect()
}

fn repro_flow(lab: &Lab, check: &str) -> i64 {
    lab.query(&format!(
        "SELECT coalesce(repro_flow, 0) FROM findings WHERE check_id = '{check}'"
    ))
}

fn repro_state(lab: &Lab, check: &str) -> String {
    lab.text(&format!(
        "SELECT repro_state FROM findings WHERE check_id = '{check}'"
    ))
}

fn repro_note(lab: &Lab, check: &str, key: &str) -> String {
    lab.text(&format!(
        "SELECT coalesce(CAST(json_extract(repro_note, '$.{key}') AS TEXT), '') FROM findings WHERE check_id = '{check}'"
    ))
}

/// The dry run's upper bound: the requests a scan may send at most,
/// reproductions included.
fn at_most(lab: &Lab, args: &Value) -> u64 {
    let mut dry = args.clone();
    dry["dry_run"] = json!(true);
    let plan = lab.ok("scan.start", &dry);
    plan["plan"]["requests"]["at_most"]
        .as_u64()
        .expect("at_most")
}

fn exact(lab: &Lab, args: &Value) -> u64 {
    let mut dry = args.clone();
    dry["dry_run"] = json!(true);
    let plan = lab.ok("scan.start", &dry);
    plan["plan"]["requests"]["exact_if_silent"]
        .as_u64()
        .expect("exact")
}

#[test]
fn a_finding_on_a_request_with_12_irrelevant_headers_gets_a_reproduction_without_them() {
    let lab = Lab::start(&[("repro", REPRO_CHECKS)]);
    let flow = lab.capture_with("GET", "/app/vuln/xss/html?page=1", "", &noise(12));
    let args = json!({"target": flow.0.to_string(), "checks": "lab.sev-a", "profile": "thorough"});
    let bound = at_most(&lab, &args);
    let before = lab.requests();
    let mut run = args;
    run["wait"] = json!(true);
    let report = lab.ok("scan.start", &run);
    let peer = lab.requests() - before;
    let repros = &report["reproductions"];
    assert_eq!(repros["minimised"], 1, "{report}");
    assert_eq!(repros["full"], 0, "{report}");
    assert_eq!(repro_state(&lab, "lab.sev-a"), "minimised");
    assert_eq!(repro_note(&lab, "lab.sev-a", "complete"), "1");
    // The evidence request carries the noise; the reproduction none of it.
    let evidence = lab.query(
        "SELECT flow FROM finding_evidence WHERE finding = (SELECT id FROM findings) LIMIT 1",
    );
    let sent = request_names(&lab, evidence);
    for i in 1..=12 {
        assert!(sent.contains(&format!("x-noise-{i}")), "{sent:?}");
    }
    let repro = repro_flow(&lab, "lab.sev-a");
    assert!(repro > 0 && repro != evidence, "a reproduction flow");
    let kept = request_names(&lab, repro);
    assert!(
        kept.iter().all(|n| !n.starts_with("x-noise-")),
        "irrelevant headers are gone: {kept:?}"
    );
    assert!(kept.contains(&"host".to_owned()), "{kept:?}");
    // The condition is the check's, kept as reported.
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.verify') FROM findings"),
        "status:200"
    );
    // Inside the plan: the scan, then the stage, at the peer.
    let stage = repros["sent"].as_u64().expect("sent");
    assert!(
        stage >= 2 && stage <= repros["limit"].as_u64().expect("limit"),
        "{report}"
    );
    assert!(
        stage <= repros["budget"].as_u64().expect("budget"),
        "{report}"
    );
    assert_eq!(
        peer,
        3 + 3 + 1 + stage,
        "the peer saw the scan and the stage: {report}"
    );
    assert_eq!(report["sent"], json!(peer), "the job counted them all");
    assert!(peer <= bound, "{peer} <= the plan's upper bound {bound}");
    lab.stop();
}

#[test]
fn a_scan_whose_budget_is_used_up_leaves_not_minimised_and_stays_inside_max_requests() {
    let lab = Lab::start(&[("repro", REPRO_CHECKS)]);
    let flow = lab.capture_with("GET", "/app/vuln/xss/html?page=1", "", &noise(12));
    let args = json!({"target": flow.0.to_string(), "checks": "lab.sev-a", "profile": "thorough"});
    let used = exact(&lab, &args);
    assert!(used > 0);
    let before = lab.requests();
    let mut run = args;
    run["wait"] = json!(true);
    run["max_requests"] = json!(used);
    let report = lab.ok("scan.start", &run);
    assert_eq!(
        lab.requests() - before,
        used,
        "exactly --max-requests at the peer: {report}"
    );
    assert_eq!(report["reproductions"]["sent"], 0, "{report}");
    assert_eq!(report["reproductions"]["minimised"], 0, "{report}");
    assert_eq!(report["reproductions"]["full"], 1, "{report}");
    assert_eq!(
        report["reproductions"]["full_by_reason"][0]["reason"], "budget",
        "{report}"
    );
    assert_eq!(report["reproductions"]["ended"], "budget", "{report}");
    assert_eq!(repro_state(&lab, "lab.sev-a"), "not-minimised");
    assert_eq!(
        repro_flow(&lab, "lab.sev-a"),
        0,
        "the evidence request stands"
    );
    assert_eq!(repro_note(&lab, "lab.sev-a", "reason"), "budget");
    lab.stop();
}

#[test]
fn a_budget_that_ends_the_stage_midway_keeps_what_was_judged_and_sends_nothing_more() {
    let lab = Lab::start(&[("repro", REPRO_CHECKS)]);
    let flow = lab.capture_with("GET", "/app/vuln/xss/html?page=1", "", &noise(12));
    let args = json!({"target": flow.0.to_string(), "checks": "lab.sev-a", "profile": "thorough"});
    let used = exact(&lab, &args);
    let before = lab.requests();
    let mut run = args;
    run["wait"] = json!(true);
    // The original once, then one candidate: with every part irrelevant
    // the first candidate takes half of them out and is the same; the
    // budget ends the search there.
    run["max_requests"] = json!(used + 2);
    let report = lab.ok("scan.start", &run);
    assert_eq!(lab.requests() - before, used + 2, "{report}");
    assert_eq!(report["reproductions"]["sent"], 2, "{report}");
    assert_eq!(report["reproductions"]["minimised"], 1, "{report}");
    assert_eq!(report["reproductions"]["partial"], 1, "{report}");
    assert_eq!(report["reproductions"]["ended"], "budget", "{report}");
    assert_eq!(repro_state(&lab, "lab.sev-a"), "minimised");
    assert_eq!(repro_note(&lab, "lab.sev-a", "complete"), "0");
    let kept = request_names(&lab, repro_flow(&lab, "lab.sev-a"));
    assert!(
        kept.iter().filter(|n| n.starts_with("x-noise-")).count() < 12,
        "something was taken out: {kept:?}"
    );
    lab.stop();
}

#[test]
fn findings_are_taken_severity_first_and_repro_max_bounds_each_and_the_stage() {
    let lab = Lab::start_with(&[("repro", REPRO_CHECKS)], "[scan]\nrepro-max = 4\n");
    let flow = lab.capture_with("GET", "/app/vuln/xss/html?page=1", "", &noise(12));
    let args = json!({"target": flow.0.to_string(),
                      "checks": "lab.sev-a,lab.sev-b,lab.sev-c", "profile": "thorough"});
    let bound = at_most(&lab, &args);
    let before = lab.requests();
    let mut run = args;
    run["wait"] = json!(true);
    let report = lab.ok("scan.start", &run);
    let peer = lab.requests() - before;
    let repros = &report["reproductions"];
    // low, high and medium were found in id order (a, b, c): taken high,
    // medium, low.
    let id = |check: &str| {
        lab.query(&format!(
            "SELECT id FROM findings WHERE check_id = '{check}'"
        ))
    };
    let (low, high, medium) = (id("lab.sev-a"), id("lab.sev-b"), id("lab.sev-c"));
    assert_eq!(repros["order"], json!([high, medium, low]), "{report}");
    let made = [
        repro_flow(&lab, "lab.sev-b"),
        repro_flow(&lab, "lab.sev-c"),
        repro_flow(&lab, "lab.sev-a"),
    ];
    assert!(
        0 < made[0] && made[0] < made[1] && made[1] < made[2],
        "reproduction flows were made high, medium, low: {made:?}"
    );
    // At most repro-max (4) for each finding, and for the stage 4 for each
    // work item run (3).
    assert_eq!(repros["limit"], 4, "{report}");
    assert_eq!(repros["budget"], 12, "{report}");
    for check in ["lab.sev-a", "lab.sev-b", "lab.sev-c"] {
        let n: i64 = repro_note(&lab, check, "sent").parse().expect("sent");
        assert!((2..=4).contains(&n), "{check} sent {n}");
    }
    assert!(repros["sent"].as_u64().expect("sent") <= 12, "{report}");
    assert_eq!(
        peer,
        3 + 3 + 3 + repros["sent"].as_u64().expect("sent"),
        "{report}"
    );
    assert!(peer <= bound, "{peer} <= {bound}");
    lab.stop();
}

#[test]
fn a_finding_with_no_condition_keeps_its_full_request_and_sends_nothing() {
    let lab = Lab::start(&[("repro", REPRO_CHECKS)]);
    let flow = lab.capture_with("GET", "/app/vuln/xss/html?page=1", "", &noise(12));
    let (report, peer) = scan_one(&lab, "lab.nocond", flow);
    let repros = &report["reproductions"];
    assert_eq!(repros["findings"], 1, "{report}");
    assert_eq!(repros["full"], 1, "{report}");
    assert_eq!(
        repros["full_by_reason"][0]["reason"], "no-condition",
        "{report}"
    );
    assert_eq!(repros["sent"], 0, "{report}");
    assert_eq!(peer, 3 + 3 + 1, "nothing beyond the scan itself");
    assert_eq!(repro_state(&lab, "lab.nocond"), "not-minimised");
    assert_eq!(repro_flow(&lab, "lab.nocond"), 0);
    lab.stop();
}

#[test]
fn a_post_finding_without_methods_all_is_not_minimised_and_says_why() {
    let lab = Lab::start(&[("repro", REPRO_CHECKS)]);
    lab.base("/app/vuln/xss/html?page=1");
    lab.capture("POST", "/app/vuln/xss/html?page=2", "a=1");
    let report = lab.ok(
        "scan.start",
        &json!({"target": "host:127.0.0.1", "checks": "lab.nocond", "profile": "thorough",
                "passive": true, "active": true, "wait": true}),
    );
    let repros = &report["reproductions"];
    assert_eq!(
        repro_state(&lab, "lab.post-find"),
        "not-minimised",
        "{report}"
    );
    assert_eq!(repro_note(&lab, "lab.post-find", "reason"), "method");
    assert!(
        repro_note(&lab, "lab.post-find", "fix").contains("--methods all"),
        "the note says how"
    );
    let methods = repros["full_by_reason"]
        .as_array()
        .expect("reasons")
        .iter()
        .find(|r| r["reason"] == "method")
        .unwrap_or_else(|| panic!("a method reason: {report}"));
    assert_eq!(methods["count"], 1, "{report}");
    lab.stop();
}

#[test]
fn a_reproduction_under_a_session_keeps_its_credential_as_every_flow_of_it_does() {
    const TOKEN: &str = "tok-zjj3-0123456789";
    let lab = Lab::start(&[("repro", REPRO_CHECKS)]);
    lab.ok(
        "sessions.create",
        &json!({"name": "ops", "origin": [format!("http://{}", lab.testbed.http_addr())],
                "header": [format!("X-Auth: {TOKEN}")]}),
    );
    let flow = lab.capture_with("GET", "/app/vuln/xss/html?page=1", "", &noise(12));
    let report = lab.ok(
        "scan.start",
        &json!({"target": flow.0.to_string(), "checks": "lab.sev-a", "profile": "thorough",
                "session": "ops", "wait": true}),
    );
    assert_eq!(report["reproductions"]["minimised"], 1, "{report}");
    let evidence = lab.query(
        "SELECT flow FROM finding_evidence WHERE finding = (SELECT id FROM findings) LIMIT 1",
    );
    let repro = repro_flow(&lab, "lab.sev-a");
    let value = |flow: i64| {
        let Ok(OpValue::Flow(f)) = flows::get(&*lab.started.engine, FlowId(flow.unsigned_abs()))
        else {
            panic!("flow {flow}");
        };
        f.flow.request.headers.get(b"x-auth").map(<[u8]>::to_vec)
    };
    assert!(
        value(evidence).is_some(),
        "the session's header is on the evidence flow"
    );
    assert_eq!(
        value(repro),
        value(evidence),
        "the reproduction stores the credential as the scan's own flows do"
    );
    let kept = request_names(&lab, repro);
    assert!(kept.iter().all(|n| !n.starts_with("x-noise-")), "{kept:?}");
    // The finding itself holds no value.
    let leaks = lab.query(&format!(
        "SELECT count(*) FROM findings WHERE detail LIKE '%{TOKEN}%' \
         OR repro_note LIKE '%{TOKEN}%' OR title LIKE '%{TOKEN}%'"
    ));
    assert_eq!(leaks, 0);
    lab.stop();
}

// ---- Overlapped endpoints (bn-1b46) ---------------------------------------------------
//
// The peer is `scan_timing::Peer`: a loopback HTTP/1.1 peer that records, in
// accept order, every connection and which connections were still in flight
// when it accepted one. Overlap is read there, at the peer, never from a
// thread's stamp; and the scan's own rows are read from its report.

use crate::scan_timing::{Peer, Reply, overlapped};

/// The peer's address as a scan target: every flow under `/peer/`.
fn peer_target(peer: &Peer) -> String {
    format!("http://{}/peer/", peer.addr())
}

/// One GET flow per name on `peer`, one shape each, in the order given; the
/// peer's log position after them (the captures are not the scan's).
fn peer_flows(lab: &Lab, peer: &Peer, names: &[&str]) -> usize {
    for name in names {
        lab.base_at(peer.addr(), &format!("/peer/{name}?q=1"));
    }
    peer.visits().len()
}

/// The peer's visits from `mark` on: the scan's own requests.
fn since(peer: &Peer, mark: usize) -> Vec<crate::scan_timing::Visit> {
    peer.visits()[mark..].to_vec()
}

/// The scan of every peer flow with `checks` and `extra` (a `scan.start`
/// argument object with `target` and `checks` filled in), waited for.
fn scan_peer(lab: &Lab, peer: &Peer, checks: &str, extra: &Value) -> Value {
    let mut args = json!({"target": peer_target(peer), "checks": checks, "wait": true});
    if let (Some(args), Some(extra)) = (args.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            args.insert(key.clone(), value.clone());
        }
    }
    lab.ok("scan.start", &args)
}

#[test]
fn endpoints_overlap_up_to_the_job_concurrency_and_the_report_is_the_serial_run() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(150));
    let mark = peer_flows(&lab, &peer, &["a", "b", "c", "d"]);
    // `lab.once` is ungated: per endpoint 3 baseline samples, 3 probes and
    // its one payload, 7 requests; 4 endpoints, 28.
    let report = scan_peer(&lab, &peer, "lab.once", &json!({}));
    assert_eq!(report["plan"]["endpoints"], 4, "{report}");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["complete"], true, "{report}");
    assert_eq!(report["sent"], 28, "{report}");
    assert_eq!(report["probe"]["requests"], 24, "{report}");
    assert_eq!(report["probe"]["silent"], 4, "{report}");
    assert_eq!(report["progress"]["work_ran"], 4, "{report}");
    assert_eq!(
        report["progress"]["check_errors"], 0,
        "the Lua check queue never refused a run: {report}"
    );
    let visits = since(&peer, mark);
    assert_eq!(visits.len(), 28, "the peer got the serial run's requests");
    // The pipelines overlapped: a connection was accepted while another was
    // still in flight there.
    assert!(
        visits
            .iter()
            .any(|v| visits.iter().any(|o| overlapped(v, o))),
        "no two requests were in flight at once: {visits:?}"
    );
    // And never more than `[jobs] concurrency` (4) of them.
    for v in &visits {
        assert!(
            v.during.len() < 4,
            "{} requests at once on the peer: {v:?}",
            v.during.len() + 1
        );
    }
    // The rows are the plan's order and every endpoint finished its one item.
    let rows = report["endpoints"].as_array().expect("rows");
    assert_eq!(rows.len(), 4, "{report}");
    for row in rows {
        assert_eq!(row["ran"], 1, "{row}");
        assert_eq!(row["state"], "done", "{row}");
    }
    // The same scan again: the rows, the counters and the probe counts are
    // the same, in the same order (no timing in them).
    let again = scan_peer(&lab, &peer, "lab.once", &json!({}));
    assert_eq!(again["endpoints"], report["endpoints"], "{again}");
    assert_eq!(again["progress"], report["progress"], "{again}");
    assert_eq!(again["probe"], report["probe"], "{again}");
    assert_eq!(again["sent"], report["sent"], "{again}");
    lab.stop();
}

#[test]
fn with_concurrency_1_no_two_requests_overlap_and_the_scan_is_the_serial_run() {
    let lab = Lab::start_with(
        &[("lab", CHECKS)],
        "\n[jobs]\nrate = 1000\nconcurrency = 1\n",
    );
    let peer = Peer::start_with_delay(Duration::from_millis(5));
    let mark = peer_flows(&lab, &peer, &["a", "b", "c", "d"]);
    let report = scan_peer(&lab, &peer, "lab.once", &json!({}));
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["complete"], true, "{report}");
    assert_eq!(report["sent"], 28, "the serial run's requests: {report}");
    assert_eq!(report["progress"]["work_ran"], 4, "{report}");
    let visits = since(&peer, mark);
    assert_eq!(visits.len(), 28, "{visits:?}");
    for v in &visits {
        assert!(v.during.is_empty(), "one pipeline overlapped: {v:?}");
    }
    lab.stop();
}

#[test]
fn a_request_budget_below_the_in_flight_width_stops_exactly_at_the_budget() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(50));
    let mark = peer_flows(&lab, &peer, &["a", "b", "c", "d"]);
    // Four pipelines in flight and a budget of five requests: the units are
    // reserved in `admit` before the dial, so five is what the peer sees.
    // bn-9zzik: and a fifth still waiting for its turn is sent; the one
    // that finds the budget full of reservations waits for them to settle
    // and does not end the scan first (the lab test
    // `jobs::a_request_waiting_for_its_turn_inside_the_budget_is_sent_and_the_job_sends_exactly_n`
    // holds that order on virtual time; this one cannot force it).
    let envelope = lab
        .call(
            "scan.start",
            &json!({"target": peer_target(&peer), "checks": "lab.many",
                    "max_requests": 5, "wait": true}),
        )
        .expect("the scan ran");
    let report = envelope.value;
    assert_eq!(since(&peer, mark).len(), 5, "exactly the budget: {report}");
    assert_eq!(report["sent"], 5, "{report}");
    assert_eq!(report["state"], "budget", "{report}");
    assert_eq!(report["reason"], "budget-requests", "{report}");
    assert_eq!(report["complete"], false, "{report}");
    assert_eq!(report["incomplete"], "budget", "{report}");
    assert_eq!(envelope.exit, Exit::GateFailed, "{report}");
    lab.stop();
}

#[test]
fn a_host_that_challenges_every_answer_is_stopped_after_three_and_at_most_width_minus_one_more() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_challenging(Duration::from_millis(100));
    // Eight endpoints, twice the width: after the third blocked answer the
    // host is stopped, and the endpoints after the ones in flight send
    // nothing at all.
    let mark = peer_flows(&lab, &peer, &["a", "b", "c", "d", "e", "f", "g", "h"]);
    // bn-3qv6: no contained clearance solve. `[challenge] solve` is on by
    // default, so where Chromium is installed the scan opened a browser on
    // this peer, which never stops challenging, and waited out the solve's
    // 90 s budget (`clearance::jobs::MAX_TIME`) before it ended: 92 s alone,
    // past nextest's 60 s slow mark. Where no Chromium is installed (CI) the
    // solve was `Unavailable` at once, so the test ran a different scan per
    // machine. The bound under test is the host stop, not the solve.
    let report = scan_peer(&lab, &peer, "lab.once", &json!({"no_solve": true}));
    let visits = since(&peer, mark);
    assert!(
        visits.iter().all(|v| v.challenged),
        "every answer is the challenge: {visits:?}"
    );
    assert!(visits.len() >= 3, "the third blocked answer stops it");
    assert!(
        visits.len() <= 3 + 3,
        "at most `[jobs] concurrency - 1` requests complete after the third \
         blocked answer: {} at the peer: {visits:?}",
        visits.len()
    );
    // The bound itself, from the peer's own clocks: a request sent after the
    // third blocked answer was read is one already admitted.
    let mut answered: Vec<&crate::scan_timing::Visit> =
        visits.iter().filter(|v| v.answered.is_some()).collect();
    answered.sort_by_key(|v| v.answered);
    assert!(answered.len() >= 3, "{visits:?}");
    let third = answered[2].answered.expect("answered");
    let after = visits.iter().filter(|v| v.start > third).count();
    assert!(
        after <= 3,
        "{after} requests after the third blocked answer: {visits:?}"
    );
    // The host is stopped for the job and the endpoint rows say so.
    assert_eq!(
        report["blocked_hosts"].as_array().map(Vec::len),
        Some(1),
        "{report}"
    );
    assert!(
        report["probe"]["blocked"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );
    assert_eq!(report["sent"], visits.len() as u64, "{report}");
    let rows = report["endpoints"].as_array().expect("rows");
    for row in rows {
        assert_eq!(row["state"], "blocked", "{row}");
    }
    assert_eq!(report["complete"], false, "{report}");
    assert_eq!(report["incomplete"], "blocked-endpoints", "{report}");
    lab.stop();
}

/// The gate's message and the advice on the challenged host of a waited scan of
/// `peer`, with its report.
fn challenged_scan(lab: &Lab, peer: &Peer) -> (Value, String, Vec<Advice>) {
    gated_scan(lab, peer, "lab.once")
}

/// [`challenged_scan`] with `checks`.
fn gated_scan(lab: &Lab, peer: &Peer, checks: &str) -> (Value, String, Vec<Advice>) {
    let args = json!({"target": peer_target(peer), "checks": checks, "wait": true,
                      "no_solve": true});
    let envelope = lab.call("scan.start", &args).expect("the scan ran");
    let said = |kind: &str| -> Vec<Advice> {
        let of = envelope.advice.iter().filter(|a| a.kind == kind);
        of.cloned().collect()
    };
    let gate = said("gate-failed").into_iter().map(|a| a.message).collect();
    let host = said("challenge-backend");
    (envelope.value, gate, host)
}

/// bn-34b72: a challenge that met one payload of one check is not nothing: the
/// scan is incomplete, says so as the one run it is, and a baseline does not
/// take the run for an evaluation. Ordinary requests were answered, so the way
/// out is the site's owner, not another fingerprint.
#[test]
fn one_challenged_payload_leaves_the_scan_incomplete_and_reads_like_one() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a", "b"]);
    peer.answer_by(|target, _| match target {
        "/peer/a?q=o1" => Reply::Challenge,
        _ => Reply::Page,
    });
    let (report, gate, host) = challenged_scan(&lab, &peer);
    assert_eq!(report["incomplete"], "blocked-endpoints", "{report}");
    assert_eq!(report["complete"], false, "{report}");
    assert_eq!(
        report["progress"]["work_ran"], 2,
        "every check ran: {report}"
    );
    let states = |state: &str| {
        let rows = report["endpoints"].as_array().expect("rows");
        rows.iter().filter(|row| row["state"] == state).count()
    };
    assert_eq!((states("partial"), states("done")), (1, 1), "{report}");
    assert_eq!(
        report["progress"]["endpoints_partly_blocked"], 1,
        "{report}"
    );
    assert!(
        gate.contains("2 of 2 endpoint(s) tested, 14 request(s) sent; cloudflare challenged 1 of 14 requests, so 1 point(s) of 1 endpoint(s) were not fully tested (1 of 2 check runs lost or cut short: lab.once);"),
        "{gate}"
    );
    assert_eq!(host.len(), 1, "{host:?}");
    assert!(
        host[0]
            .message
            .contains("a test behind a WAF tests the WAF"),
        "{host:?}"
    );
    assert_eq!(host[0].command, None, "{host:?}");

    let conn = open_read(&ProjectDir::new(&lab.project)).expect("reader");
    let job = report["job"].as_u64().expect("a job");
    let limits = teapot_core::run_baseline::Limits::DEFAULT;
    let outcomes = teapot_store::run_baselines::outcomes(&conn, job, &limits).expect("outcomes");
    let whole = |o: &&teapot_store::run_baselines::WorkOutcome| {
        o.outcome == teapot_store::run_baselines::Outcome::Clean
    };
    assert_eq!(
        (outcomes.len(), outcomes.iter().filter(whole).count()),
        (2, 1)
    );
    lab.stop();
}

/// bn-34b72: one challenged page beside others that were scanned, and one that
/// gave no answer at all: each says its own reason, once.
#[test]
fn a_challenged_page_and_one_with_no_answer_have_reasons_of_their_own() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a", "b", "c", "d"]);
    peer.answer_by(|target, _| match target {
        t if t.starts_with("/peer/b") => Reply::Challenge,
        t if t.starts_with("/peer/c") => Reply::Cut,
        _ => Reply::Page,
    });
    let (report, gate, host) = challenged_scan(&lab, &peer);
    assert_eq!(report["incomplete"], "blocked-endpoints", "{report}");
    let progress = &report["progress"];
    assert_eq!(progress["endpoints_blocked"], 1, "{report}");
    assert_eq!(progress["endpoints_unanswered"], 1, "{report}");
    assert_eq!(progress["work_ran"], 2, "{report}");
    let state = |path: &str| {
        let rows = report["endpoints"].as_array().expect("rows");
        let row = rows.iter().find(|row| row["template"] == path);
        row.map(|row| row["state"].clone())
    };
    assert_eq!(state("/peer/b"), Some(json!("blocked")), "{report}");
    assert_eq!(state("/peer/c"), Some(json!("unanswered")), "{report}");
    for said in [
        "2 of 4 endpoint(s) tested",
        "cloudflare challenged 1 of 16 requests, so 1 endpoint(s) were not tested (1 of 4 check runs lost or cut short: lab.once);",
        "1 of 16 requests got no whole answer, so 1 endpoint(s) were not tested (1 of 4 check runs",
    ] {
        assert!(gate.contains(said), "{said:?} in {gate}");
    }
    // The page itself is challenged: that is not a matter of test payloads.
    assert_eq!(host.len(), 1, "{host:?}");
    assert!(!host[0].message.contains("tests the WAF"), "{host:?}");

    // No answer alone has a word of its own.
    peer.answer_by(|target, _| match target {
        t if t.starts_with("/peer/c") => Reply::Cut,
        _ => Reply::Page,
    });
    let (report, _, host) = challenged_scan(&lab, &peer);
    assert_eq!(report["incomplete"], "unanswered-endpoints", "{report}");
    assert!(host.is_empty(), "{host:?}");
    lab.stop();
}

const UNFINISHED: teapot_store::run_baselines::Outcome =
    teapot_store::run_baselines::Outcome::Unfinished;

/// What scan `report` stored of its check runs, for a baseline.
fn evaluated(lab: &Lab, report: &Value) -> Vec<teapot_store::run_baselines::Outcome> {
    let conn = open_read(&ProjectDir::new(&lab.project)).expect("reader");
    let job = report["job"].as_u64().expect("a job");
    let limits = teapot_core::run_baseline::Limits::DEFAULT;
    let rows = teapot_store::run_baselines::outcomes(&conn, job, &limits).expect("outcomes");
    rows.into_iter().map(|row| row.outcome).collect()
}

/// bn-3hyqs (th-3j05z9 of cr-39o2bp): the page is answered, and the probe of its
/// one point is not. The check that waits for a reaction there did not run, and
/// the scan says so; before, it was complete.
#[test]
fn a_point_whose_probe_got_no_answer_leaves_the_scan_incomplete() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a"]);
    peer.answer_by(|target, _| match target {
        "/peer/a?q=1" => Reply::Page,
        _ => Reply::Cut,
    });
    let (report, gate, host) = gated_scan(&lab, &peer, "lab.gated");
    assert_eq!(report["incomplete"], "unanswered-endpoints", "{report}");
    assert_eq!(report["endpoints"][0]["state"], "partial", "{report}");
    assert_eq!(report["progress"]["work_ran"], 0, "{report}");
    let skipped = json!([{"reason": "unanswered", "count": 1}]);
    assert_eq!(report["progress"]["work_skipped"], skipped, "{report}");
    assert!(
        gate.contains("1 of 4 requests got no whole answer, so 1 point(s) of 1 endpoint(s) were not fully tested (1 of 1 check runs lost or cut short: lab.gated);"),
        "{gate}"
    );
    assert!(host.is_empty(), "{host:?}");
    assert_eq!(evaluated(&lab, &report), [], "nothing was decided");
    lab.stop();
}

/// The scope names a part of the path: a probe of that part leaves it. That is
/// the operator's word and no loss: the scan is complete and says why the check
/// did not run at that point.
#[test]
fn a_point_that_the_scope_holds_fixed_is_said_and_is_no_loss() {
    let script = r#"local t = require("teapot")
t.check.active{
  id = "lab.path", title = "Needs a reaction in the path", severity = "info", payloads = 1,
  points = { "path" }, needs_reaction = true,
  run = function(ctx) ctx:send(ctx.point:with("p1")) return {} end,
}
"#;
    let lab = Lab::start_with(&[("lab", script)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a"]);
    lab.ok("scope.remove", &json!({"target": "127.0.0.1"}));
    lab.ok(
        "scope.add",
        &json!({"target": "127.0.0.1", "path": "/peer/*"}),
    );
    let report = scan_peer(&lab, &peer, "lab.path", &json!({}));
    assert_eq!(report["complete"], true, "{report}");
    let skipped = report["progress"]["work_skipped"].as_array();
    let skipped = skipped.expect("rows");
    assert!(
        skipped.contains(&json!({"reason": "out-of-scope", "count": 1})),
        "{report}"
    );
    lab.stop();
}

/// bn-3hyqs: a run whose request got no answer did not see what it asked for,
/// whatever became of the target. It did when it asked again and was answered,
/// and when to get no answer is what proves its finding; a finding of another
/// request does not speak for this one.
#[test]
fn a_run_without_an_answer_is_lost_unless_it_asks_again_or_that_is_its_proof() {
    let script = r#"local t = require("teapot")
local function check(id, run)
  t.check.active{ id = id, title = id, severity = "info", payloads = 4,
                  points = { "query" }, run = run }
end
check("lab.lost", function(ctx) ctx:send(ctx.point:with("cut")) return {} end)
check("lab.again", function(ctx)
  for _ = 1, 3 do
    if ctx:send(ctx.point:with("cut once")).class == "answered" then return {} end
  end
end)
check("lab.proof", function(ctx)
  local r = ctx:send(ctx.point:with("cut"))
  ctx:report{ confidence = "firm", evidence = { r }, detail = { died = r.class } }
end)
check("lab.beside", function(ctx)
  local r = ctx:send(ctx.point:with("fine"))
  ctx:send(ctx.point:with("cut"))
  ctx:report{ confidence = "firm", evidence = { r }, detail = { status = r.status } }
end)
for id, screen in pairs({ ["lab.timed"] = false, ["lab.screened"] = true }) do
  t.check.active{
    id = id, title = id, severity = "info", timing = true, payloads = 2, points = { "query" },
    run = function(ctx)
      for _, payload in ipairs({ "cut", "timing-a" }) do
        ctx:timing{ control = "timing-c", screen = screen,
                    delays = { { ctx.point:with(payload), 1 }, { "timing-b", 2 } } }
      end
    end,
  }
end
"#;
    let lab = Lab::start_with(&[("lab", script)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a"]);
    let first = std::sync::atomic::AtomicBool::new(true);
    peer.answer_by(move |target, _| match target.split_once("q=") {
        Some((_, "cut")) => Reply::Cut,
        Some((_, q)) if q.starts_with("cut") => {
            if first.swap(false, Ordering::SeqCst) {
                Reply::Cut
            } else {
                Reply::Page
            }
        }
        _ => Reply::Page,
    });
    for (check, findings, lost) in [
        ("lab.lost", 0, true),
        ("lab.again", 0, false),
        ("lab.proof", 1, false),
        ("lab.beside", 1, true),
        // The measurement that was cut decided nothing; the next one did.
        ("lab.timed", 0, true),
        ("lab.screened", 0, true),
    ] {
        let (report, gate, _) = gated_scan(&lab, &peer, check);
        assert_eq!(
            report["findings"]["reported"], findings,
            "{check}: {report}"
        );
        assert_eq!(report["complete"], !lost, "{check}: {report}");
        let runs = evaluated(&lab, &report);
        assert_eq!(runs.contains(&UNFINISHED), lost, "{check}: {runs:?}");
        if lost {
            assert_eq!(report["incomplete"], "unanswered-endpoints", "{report}");
            let sent = &report["sent"];
            let said = format!(
                "1 of {sent} requests got no whole answer, so 1 point(s) of 1 endpoint(s) were not fully tested (1 of 1 check runs lost or cut short: {check});"
            );
            assert!(gate.contains(&said), "{said:?} in {gate}");
        }
    }
    lab.stop();
}

/// th-1qts9r of cr-39o2bp: two protections in front of one host. Each has its own
/// row with its own requests, whichever check run met them.
#[test]
fn two_vendors_that_challenge_one_run_are_two_rows() {
    let script = r#"local t = require("teapot")
t.check.active{
  id = "lab.two", title = "Sends three", severity = "info", payloads = 3, points = { "query" },
  run = function(ctx)
    for _, q in ipairs({ "v1", "v2", "v3" }) do ctx:send(ctx.point:with(q)) end
    return {}
  end,
}
"#;
    let lab = Lab::start_with(&[("lab", script)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a"]);
    peer.answer_by(|target, _| match target {
        "/peer/a?q=v1" => Reply::Challenge,
        "/peer/a?q=v3" => Reply::Forbidden(DATADOME),
        _ => Reply::Page,
    });
    let (report, _, _) = gated_scan(&lab, &peer, "lab.two");
    let rows = report["not_tested"].as_array().expect("rows");
    let said: Vec<&str> = rows.iter().filter_map(|r| r["reason"].as_str()).collect();
    assert_eq!(
        said,
        [
            "cloudflare challenged 1 of 9 requests",
            "datadome challenged 1 of 9 requests"
        ],
        "{report}"
    );
    lab.stop();
}

/// A page of another vendor's challenge, which shows alice's identity
/// ([`authz_a_challenge_is_a_loss_whatever_the_cells_reason`]).
const DATADOME: &str = "<html><body><p>alice-4711, please enable JS</p>\
<script src=\"https://ct.captcha-delivery.com/c.js\"></script></body></html>";

/// th-qzbb9c and th-1qts9r of cr-39o2bp: `authz.idor` compares alice's page as bob
/// and as nobody. bob is challenged, on a page that shows alice's identity: his
/// cell says so (`other-identity`), and the challenge is a loss all the same. A
/// challenge of one of alice's own answers is one request, not one for each
/// session compared with it.
#[test]
fn authz_a_challenge_is_a_loss_whatever_the_cells_reason() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    for user in ["alice", "bob"] {
        let args =
            json!({"name": user, "domain": ["127.0.0.1"], "cookie": [format!("sid={user}")]});
        lab.ok("sessions.create", &args);
        let identity = format!("{user}-4711");
        lab.ok("sessions.set", &json!({"name": user, "identity": identity}));
    }
    let url = format!("http://{}/peer/a?q=1", peer.addr());
    let sent = lab.ok(
        "requests.send",
        &json!({"method": "GET", "url": url, "session": "alice"}),
    );
    let flow = sent["flow"].as_u64().expect("a flow").to_string();
    let scan = || {
        let args = json!({"target": flow, "checks": "authz.idor", "sessions": "alice,bob",
                          "wait": true, "no_solve": true});
        lab.call("scan.start", &args).expect("the scan ran").value
    };
    let reasons = |report: &Value| -> Vec<Value> {
        let rows = report["not_tested"].as_array().cloned().unwrap_or_default();
        rows.iter().map(|row| row["reason"].clone()).collect()
    };
    let as_user = |head: &str, user: &str| head.contains(&format!("sid={user}"));

    peer.answer_by(move |_, head| {
        if as_user(head, "bob") {
            Reply::Forbidden(DATADOME)
        } else {
            Reply::Page
        }
    });
    let report = scan();
    let job = report["job"].as_u64().expect("job");
    let cell = format!(
        "SELECT class || ' ' || reason FROM authz_results WHERE job = {job} AND session = 'bob'"
    );
    assert_eq!(lab.text(&cell), "blocked other-identity", "{report}");
    assert_eq!(report["incomplete"], "blocked-endpoints", "{report}");
    let one = [json!("datadome challenged 1 of 8 requests")];
    assert_eq!(reasons(&report), one, "{report}");
    assert!(evaluated(&lab, &report).contains(&UNFINISHED), "{report}");

    let asked = std::sync::atomic::AtomicU32::new(0);
    peer.answer_by(move |_, head| {
        if as_user(head, "alice") && asked.fetch_add(1, Ordering::SeqCst) == 2 {
            Reply::Challenge
        } else {
            Reply::Page
        }
    });
    let report = scan();
    let reasons = reasons(&report);
    let one = |r: &Value| {
        r.as_str()
            .is_some_and(|r| r.starts_with("cloudflare challenged 1 of "))
    };
    assert!(reasons.len() == 1 && one(&reasons[0]), "{report}");
    lab.stop();
}

/// bn-3m6r: a target whose listener goes away mid-scan (its process died):
/// the scan stops work on it after `[jobs] max-connect-failures` connect
/// failures in a row, says so, and goes on with the host that answers.
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, asserted end to end")]
fn a_target_that_stops_listening_mid_scan_is_reported_unreachable_and_the_other_host_is_tested() {
    let lab = Lab::start_with(
        &[("lab", CHECKS)],
        "\n[jobs]\nrate = 1000\nmax-connect-failures = 3\n",
    );
    // Eight captures through the proxy, then eight more connections, and the
    // port refuses for good.
    let dying = Peer::start_dying(16);
    let alive = Peer::start_with_delay(Duration::ZERO);
    let dying_names = ["a", "b", "c", "d", "e", "f", "g", "h"];
    peer_flows(&lab, &dying, &dying_names);
    let mark = peer_flows(&lab, &alive, &["x", "y"]);
    let envelope = lab
        .call("scan.start", &json!({"checks": "lab.report", "wait": true}))
        .expect("the scan ran");
    let report = envelope.value;
    let down = dying.addr().to_string();
    // The job ended: not a refusal limit, not a failure; the scan says it
    // did not test everything and why.
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["complete"], false, "{report}");
    assert_eq!(report["incomplete"], "target-unreachable", "{report}");
    assert_eq!(envelope.exit, Exit::GateFailed, "{report}");
    assert!(
        envelope
            .advice
            .iter()
            .any(|a| a.kind == "gate-failed" && a.message.contains(&down)),
        "the gate names the target: {:?}",
        envelope.advice
    );
    let lost = report["unreachable"].as_array().expect("unreachable list");
    assert_eq!(lost.len(), 1, "only the dead target: {report}");
    assert_eq!(lost[0]["host"], "127.0.0.1", "{report}");
    assert_eq!(lost[0]["port"], dying.addr().port(), "{report}");
    assert_eq!(lost[0]["failures"], 3, "{report}");
    let rows = report["endpoints"].as_array().expect("rows");
    let on = |addr: &str| {
        rows.iter()
            .filter(|r| r["origin"].as_str().is_some_and(|o| o.ends_with(addr)))
            .collect::<Vec<_>>()
    };
    let dead_rows = on(&down);
    let untested = dead_rows
        .iter()
        .filter(|r| r["state"] == "unreachable")
        .count() as u64;
    assert!(untested >= 1, "an endpoint was left untested: {report}");
    assert_eq!(lost[0]["untested_endpoints"], untested, "{report}");
    assert_eq!(
        report["progress"]["endpoints_unreachable"], untested,
        "{report}"
    );
    assert!(
        lost[0]["untested_checks"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );
    assert!(
        report["progress"]["work_skipped"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["reason"] == "unreachable")),
        "work skipped as unreachable: {report}"
    );
    // The other host was tested to the end.
    let alive_rows = on(&alive.addr().to_string());
    assert_eq!(alive_rows.len(), 2, "{report}");
    for row in alive_rows {
        assert_eq!(row["state"], "done", "{row}");
    }
    assert!(
        since(&alive, mark).len() >= 2 * 7,
        "the live host got its probes and checks"
    );
    // The scan did not go on sending refusals: the three that stopped it,
    // and at most the ones in flight with them.
    assert!(
        report["refused_total"].as_u64().unwrap_or(u64::MAX) <= 3 + 4,
        "refusals are bounded: {report}"
    );
    // The same words come back from `scan status` and in the findings
    // export.
    let job = report["job"].as_u64().expect("job");
    let status = lab.ok("scan.status", &json!({"job": job}));
    assert_eq!(status["incomplete"], "target-unreachable", "{status}");
    assert_eq!(
        status["unreachable"][0]["port"],
        dying.addr().port(),
        "{status}"
    );
    // The findings come from this scan (the live peer's), so the export
    // says the scan was incomplete, in every format, whatever else exists.
    let port = dying.addr().port().to_string();
    for format in ["json", "sarif", "markdown"] {
        let export = lab.ok("findings.export", &json!({"as": format}));
        assert!(export["findings"].as_u64().unwrap_or(0) >= 1, "{export}");
        let doc = export["content"].as_str().expect("content");
        assert!(
            doc.contains("target-unreachable") || doc.contains("Incomplete scans"),
            "{format} export carries it: {doc}"
        );
        assert!(
            doc.contains(&port),
            "{format} export names the target: {doc}"
        );
        if format == "sarif" {
            assert!(doc.contains("\"executionSuccessful\":false"), "{doc}");
        }
        // Filtered to the host (equality, the canonical form) it is still
        // there; filtered to another host it is not.
        let same = lab.ok(
            "findings.export",
            &json!({"as": format, "host": "127.0.0.1"}),
        );
        assert!(
            same["content"].as_str().is_some_and(|d| d.contains(&port)),
            "{same}"
        );
        let other = lab.ok("findings.export", &json!({"as": format, "host": "[::1]"}));
        assert!(
            other["content"]
                .as_str()
                .is_some_and(|d| !d.contains(&port)),
            "{other}"
        );
    }
    lab.stop();
}

/// bn-3m6r: a check whose own send is skipped as `host-unreachable`
/// mid-run leaves its endpoint untested, not "done with no finding". One
/// endpoint; the peer answers the capture and the six probe requests, then
/// stops listening, so the check's sends fail to connect and the third is
/// skipped.
#[test]
fn a_check_whose_send_is_skipped_as_unreachable_leaves_its_endpoint_untested() {
    let lab = Lab::start_with(
        &[("lab", CHECKS)],
        "\n[jobs]\nrate = 1000\nmax-connect-failures = 2\n",
    );
    let peer = Peer::start_dying(1 + 6);
    peer_flows(&lab, &peer, &["a"]);
    let envelope = lab
        .call(
            "scan.start",
            &json!({"target": peer_target(&peer), "checks": "lab.many", "wait": true}),
        )
        .expect("the scan ran");
    let report = envelope.value;
    assert_eq!(report["incomplete"], "target-unreachable", "{report}");
    assert_eq!(envelope.exit, Exit::GateFailed, "{report}");
    let rows = report["endpoints"].as_array().expect("rows");
    assert_eq!(rows[0]["state"], "unreachable", "{report}");
    assert_eq!(
        report["unreachable"][0]["untested_endpoints"], 1,
        "{report}"
    );
    assert!(
        report["progress"]["work_skipped"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["reason"] == "unreachable")),
        "{report}"
    );
    // The export of the scan says so in every format.
    let job = report["job"].as_u64().expect("job");
    for format in ["json", "sarif", "markdown"] {
        let export = lab.ok("findings.export", &json!({"as": format, "job": job}));
        let doc = export["content"].as_str().expect("content");
        assert!(
            doc.contains("target-unreachable") || doc.contains("Incomplete scans"),
            "{format}: {doc}"
        );
        if format == "sarif" {
            assert!(doc.contains("\"executionSuccessful\":false"), "{doc}");
        }
    }
    lab.stop();
}

/// bn-3m6r round 4: the baseline answers, and the failure that reaches the
/// limit is the very last send of the last check: no later admission is
/// skipped, so nothing but the job's own count knows the target died. The
/// scan still ends `target-unreachable`, exit 3, unsuccessful exports.
#[test]
fn the_failure_that_reaches_the_limit_on_the_last_send_still_makes_the_scan_incomplete() {
    let lab = Lab::start_with(
        &[("lab", CHECKS)],
        "\n[jobs]\nrate = 1000\nmax-connect-failures = 1\n",
    );
    // The capture and the six probe requests answer; the check's one send
    // does not connect.
    let peer = Peer::start_dying(1 + 6);
    peer_flows(&lab, &peer, &["a"]);
    let envelope = lab
        .call(
            "scan.start",
            &json!({"target": peer_target(&peer), "checks": "lab.verify", "wait": true}),
        )
        .expect("the scan ran");
    let report = envelope.value;
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["complete"], false, "{report}");
    assert_eq!(report["incomplete"], "target-unreachable", "{report}");
    assert_eq!(envelope.exit, Exit::GateFailed, "{report}");
    assert_eq!(report["unreachable"][0]["failures"], 1, "{report}");
    assert_eq!(
        report["unreachable_targets"][0]["port"],
        peer.addr().port(),
        "{report}"
    );
    assert_eq!(report["endpoints"][0]["state"], "unreachable", "{report}");
    assert_eq!(report["progress"]["endpoints_done"], 0, "{report}");
    let job = report["job"].as_u64().expect("job");
    for format in ["json", "sarif", "markdown"] {
        let export = lab.ok("findings.export", &json!({"as": format, "job": job}));
        let doc = export["content"].as_str().expect("content");
        assert!(
            doc.contains("target-unreachable") || doc.contains("Incomplete scans"),
            "{format}: {doc}"
        );
        if format == "sarif" {
            assert!(doc.contains("\"executionSuccessful\":false"), "{doc}");
        }
    }
    lab.stop();
}

/// bn-3m6r round 4: the real producer. A tracker that met one target more
/// than it can track sets the overflow, and a report built from it makes the
/// export warn for a host that is in neither list, in every format.
#[test]
fn a_tracker_that_lost_a_target_makes_every_export_warn_for_that_host() {
    use teapot_engine::jobs::unreachable::{HostDowns, MAX_TRACKED_HOSTS, target_key};
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a"]);
    let report = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.report", "wait": true}),
    );
    let job = report["job"].as_u64().expect("job");
    // MAX other targets reach the limit; the live peer's host is the one
    // more, so the tracker declines it.
    let mut downs = HostDowns::new(1);
    for n in 0..MAX_TRACKED_HOSTS {
        let _ = downs.failed(&format!("10.{}.{}.1:80", n / 250, n % 250), "refused");
    }
    let _ = downs.failed(&target_key("127.0.0.1", peer.addr().port()), "refused");
    let (ever, overflow) = downs.ever();
    assert!(overflow, "the tracker lost a target and says so");
    let rows = ever
        .iter()
        .map(|d| {
            let (host, port) = teapot_engine::jobs::unreachable::split_key(&d.host);
            let row = teapot_api::commands::scan::ScanUnreachable {
                host,
                port,
                failures: 1,
                last_error: "refused".to_owned(),
                ..Default::default()
            };
            (d.host.clone(), row)
        })
        .collect();
    let produced = teapot_engine::scan::run::unreachable_fields(rows, overflow);
    assert!(produced.unreachable_overflow);
    assert_eq!(
        produced.unreachable.len(),
        teapot_api::commands::scan::LISTED
    );
    assert!(produced.unreachable_targets.len() <= MAX_TRACKED_HOSTS);
    let fields = serde_json::to_value(&produced).expect("report json");
    rewrite_result(&lab, job, |r| {
        r.insert("incomplete".into(), json!("target-unreachable"));
        r.insert("complete".into(), json!(false));
        for key in [
            "unreachable",
            "unreachable_omitted",
            "unreachable_targets",
            "unreachable_overflow",
        ] {
            r.insert(key.into(), fields[key].clone());
        }
    });
    for format in ["json", "sarif", "markdown"] {
        let hit = lab.ok(
            "findings.export",
            &json!({"as": format, "host": "127.0.0.1"}),
        );
        assert!(hit["findings"].as_u64().unwrap_or(0) >= 1, "{hit}");
        let doc = hit["content"].as_str().expect("content");
        assert!(
            doc.contains("target-unreachable") || doc.contains("Incomplete scans"),
            "{format}: {doc}"
        );
        if format == "sarif" {
            assert!(doc.contains("\"executionSuccessful\":false"), "{doc}");
        }
    }
    lab.stop();
}

/// More rows than the job tracks (baseline failures that never reached the
/// tracker) cut the searchable set, and the cut sets the overflow itself.
#[test]
fn cutting_the_searchable_set_sets_the_overflow_in_the_same_step() {
    use teapot_engine::jobs::unreachable::MAX_TRACKED_HOSTS;
    let rows = |n: usize| {
        (0..n)
            .map(|i| {
                let row = teapot_api::commands::scan::ScanUnreachable {
                    host: format!("h{i:05}.test"),
                    port: 80,
                    ..Default::default()
                };
                (format!("h{i:05}.test:80"), row)
            })
            .collect()
    };
    let at = teapot_engine::scan::run::unreachable_fields(rows(MAX_TRACKED_HOSTS), false);
    assert!(!at.unreachable_overflow);
    let over = teapot_engine::scan::run::unreachable_fields(rows(MAX_TRACKED_HOSTS + 1), false);
    assert!(over.unreachable_overflow);
    assert_eq!(over.unreachable_targets.len(), MAX_TRACKED_HOSTS);
}

/// Overwrites a finished scan's stored result with `change` applied.
fn rewrite_result(lab: &Lab, job: u64, change: impl FnOnce(&mut serde_json::Map<String, Value>)) {
    let conn = teapot_store::annotate::Connection::open(ProjectDir::new(&lab.project).db_path())
        .expect("writer");
    let text: String = conn
        .query_row(
            "SELECT result FROM jobs WHERE id = ?1",
            [job.cast_signed()],
            |r| r.get(0),
        )
        .expect("result");
    let mut result: Value = serde_json::from_str(&text).expect("json");
    change(result.as_object_mut().expect("object"));
    conn.execute(
        "UPDATE jobs SET result = ?2 WHERE id = ?1",
        (job.cast_signed(), result.to_string()),
    )
    .expect("update");
}

/// bn-3m6r round 4: more unreachable targets than the export lists. A host
/// filter selecting an omitted target still carries the incomplete warning
/// in every format, and a scan that lost track of targets does for every
/// host.
#[test]
fn a_host_filter_that_selects_an_omitted_unreachable_target_still_warns_in_every_format() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    peer_flows(&lab, &peer, &["a"]);
    let report = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.report", "wait": true}),
    );
    assert_eq!(report["complete"], true, "{report}");
    let job = report["job"].as_u64().expect("job");
    let listed = teapot_api::commands::scan::LISTED;
    let row = |n: usize| {
        json!({"host": format!("10.0.0.{n}"), "port": 80, "failures": 3,
               "last_error": "connect-failed", "untested_endpoints": 1, "untested_checks": 1})
    };
    // `listed` rows of other hosts, and the live peer's host beyond them.
    rewrite_result(&lab, job, |r| {
        r.insert("incomplete".into(), json!("target-unreachable"));
        r.insert("complete".into(), json!(false));
        r.insert(
            "unreachable".into(),
            Value::Array((0..listed).map(row).collect()),
        );
        let mut all: Vec<Value> = (0..listed)
            .map(|n| json!({"host": format!("10.0.0.{n}"), "port": 80}))
            .collect();
        all.push(json!({"host": "127.0.0.1", "port": peer.addr().port()}));
        r.insert("unreachable_targets".into(), Value::Array(all));
        r.insert("unreachable_omitted".into(), json!(1));
    });
    for format in ["json", "sarif", "markdown"] {
        let hit = lab.ok(
            "findings.export",
            &json!({"as": format, "host": "127.0.0.1"}),
        );
        assert!(hit["findings"].as_u64().unwrap_or(0) >= 1, "{hit}");
        let doc = hit["content"].as_str().expect("content");
        assert!(
            doc.contains("target-unreachable") || doc.contains("Incomplete scans"),
            "{format}: {doc}"
        );
        if format == "sarif" {
            assert!(doc.contains("\"executionSuccessful\":false"), "{doc}");
        }
    }
    // Overflow: the scan does not know which targets it lost, so it is
    // incomplete for the host too, though no listed target is that host.
    rewrite_result(&lab, job, |r| {
        r.insert("unreachable".into(), json!([row(0)]));
        r.insert(
            "unreachable_targets".into(),
            json!([{"host": "10.0.0.0", "port": 80}]),
        );
        r.insert("unreachable_omitted".into(), json!(0));
    });
    let clear = lab.ok(
        "findings.export",
        &json!({"as": "sarif", "host": "127.0.0.1"}),
    );
    assert!(
        clear["content"]
            .as_str()
            .is_some_and(|d| d.contains("\"executionSuccessful\":true")),
        "a scan that lost no target of the host is fine: {clear}"
    );
    rewrite_result(&lab, job, |r| {
        r.insert("unreachable_overflow".into(), json!(true));
    });
    for format in ["json", "sarif", "markdown"] {
        let hit = lab.ok(
            "findings.export",
            &json!({"as": format, "host": "127.0.0.1"}),
        );
        let doc = hit["content"].as_str().expect("content");
        assert!(
            doc.contains("target-unreachable") || doc.contains("Incomplete scans"),
            "{format}: {doc}"
        );
        if format == "sarif" {
            assert!(doc.contains("\"executionSuccessful\":false"), "{doc}");
        }
    }
    lab.stop();
}

#[test]
fn a_stop_mid_scan_keeps_what_each_cancelled_pipeline_did() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(200));
    let mark = peer_flows(&lab, &peer, &["a", "b", "c", "d", "e", "f", "g", "h"]);
    let started = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.many"}),
    );
    let job = started["job"].as_u64().expect("a job id");
    // The baselines and probes are 6 requests an endpoint; past 8, the
    // first endpoint's check is sending and the others are under way.
    let deadline = Instant::now() + GUARD;
    while since(&peer, mark).len() < 8 {
        assert!(Instant::now() < deadline, "the scan never sent");
        std::thread::sleep(Duration::from_millis(20));
    }
    lab.ok("stop", &json!({}));
    let status = lab.ended(job);
    assert_eq!(status["state"], "stopped", "{status}");
    assert_eq!(status["incomplete"], "stopped", "{status}");
    let rows = status["endpoints"].as_array().expect("rows");
    assert_eq!(rows.len(), 8, "{status}");
    // A pipeline cut by the stop is `partial`: what it did before the cut is
    // in the report, and what it had not run is counted `ended`.
    assert!(
        rows.iter().any(|r| r["state"] == "partial"),
        "no partial endpoint: {rows:?}"
    );
    for row in rows {
        assert!(
            matches!(
                row["state"].as_str(),
                Some("partial" | "blocked" | "not-run" | "done")
            ),
            "{row}"
        );
    }
    let ended = status["progress"]["work_skipped"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["reason"] == "ended"))
        .and_then(|r| r["count"].as_u64())
        .unwrap_or(0);
    assert!(ended > 0, "the work after the cut is `ended`: {status}");
    // Nothing more reaches the peer after the stop.
    let at_stop = since(&peer, mark).len();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        since(&peer, mark).len(),
        at_stop,
        "a request after the stop"
    );
    lab.stop();
}

#[test]
fn a_check_that_errors_on_one_endpoint_does_not_stop_the_others() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(10));
    let mark = peer_flows(&lab, &peer, &["a", "b", "c", "d"]);
    let report = scan_peer(&lab, &peer, "lab.boom", &json!({}));
    assert_eq!(since(&peer, mark).len(), 28, "{report}");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["sent"], 28, "{report}");
    assert_eq!(report["progress"]["work_ran"], 4, "{report}");
    assert_eq!(report["progress"]["check_errors"], 4, "{report}");
    for row in report["endpoints"].as_array().expect("rows") {
        assert_eq!(row["state"], "done", "{row}");
    }
    // Each run's error is on its own `endpoint_tests` row.
    assert_eq!(
        lab.query(
            "SELECT count(*) FROM endpoint_tests WHERE kind = 'scanned' \
             AND json_extract(detail, '$.error') = 'error'"
        ),
        4
    );
    lab.stop();
}

#[test]
fn a_timing_check_beside_three_other_pipelines_is_alone_at_the_peer() {
    // bn-1b46: the timing lane is what keeps a measurement exact. Four
    // endpoints on one host run as four pipelines at once; each endpoint's
    // `lab.timing4` takes the host's exclusive lane, and no other request of
    // the scan may overlap its probes (read at the peer, in accept order).
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(30));
    let mark = peer_flows(&lab, &peer, &["a", "b", "c", "d"]);
    let report = scan_peer(&lab, &peer, "lab.timing4", &json!({}));
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["progress"]["work_ran"], 4, "{report}");
    assert_eq!(report["progress"]["check_errors"], 0, "{report}");
    let visits = since(&peer, mark);
    let timed = |v: &crate::scan_timing::Visit| v.q.starts_with("timing-");
    let probes: Vec<_> = visits.iter().filter(|v| timed(v)).collect();
    assert_eq!(
        probes.len(),
        12,
        "three probes a measurement, four endpoints: {visits:?}"
    );
    for probe in &probes {
        for other in &visits {
            assert!(
                !overlapped(probe, other),
                "visit {} ({}) overlapped a timing probe ({})",
                other.n,
                other.q,
                probe.q
            );
        }
    }
    // The pipelines were concurrent all the same: their probe stages
    // overlapped at the peer.
    let nothing_timed: Vec<_> = visits.iter().filter(|v| !timed(v)).collect();
    assert!(
        nothing_timed
            .iter()
            .any(|v| nothing_timed.iter().any(|o| overlapped(v, o))),
        "no two pipelines were in flight at once: {visits:?}"
    );
    lab.stop();
}

#[test]
fn a_stop_after_a_report_keeps_the_finding_its_run_and_its_test_row() {
    // bn-1b46's review: `ctx:report` persists a finding before the run
    // returns, so a stop that cuts the run must not lose the finding, its
    // run or its `endpoint_tests` row.
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(5));
    let mark = peer_flows(&lab, &peer, &["a"]);
    let started = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.report-cut"}),
    );
    let job = started["job"].as_u64().expect("a job id");
    // The finding is committed before the run's second send, which waits.
    let deadline = Instant::now() + GUARD;
    while lab.query("SELECT count(*) FROM findings") == 0 {
        assert!(Instant::now() < deadline, "no finding was reported");
        std::thread::sleep(Duration::from_millis(20));
    }
    let finding = lab.query("SELECT id FROM findings");
    lab.ok("stop", &json!({}));
    let status = lab.ended(job);
    assert_eq!(status["state"], "stopped", "{status}");
    assert_eq!(status["findings"]["reported"], 1, "{status}");
    assert!(
        status["findings"]["ids"]
            .as_array()
            .is_some_and(|ids| ids.contains(&json!(finding))),
        "the persisted finding is listed: {status}"
    );
    // The run that reported is counted, and its row is there: the finding,
    // its run and its row never come apart (the finding's own row is the
    // recorder's; the run's is the scan's).
    assert_eq!(status["progress"]["work_ran"], 1, "{status}");
    assert_eq!(
        lab.text(
            "SELECT coalesce(json_extract(detail, '$.findings'), -1) || ' ' || \
             coalesce(json_extract(detail, '$.error'), 'none') FROM endpoint_tests \
             WHERE kind = 'scanned' AND json_type(detail, '$.findings') IS NOT NULL"
        ),
        "1 none",
        "{status}"
    );
    // The first payload, then the one the stop cut; baselines and probes
    // before them.
    let served = since(&peer, mark).len();
    assert!((7..=8).contains(&served), "{served} requests");
    lab.stop();
}

/// Stops `job` while its next finding write is claimed by the store writer
/// but paused before commit, then proves the scan waits for and accounts for
/// the durable outcome before it publishes its final report.
fn stop_at_claimed_finding(
    lab: &Lab,
    job: u64,
    pause: &teapot_engine::findings::RecordPause,
) -> Value {
    assert!(
        pause.wait_entered(GUARD),
        "the finding call was not dequeued"
    );
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM findings WHERE first_job = {job}"
        )),
        0,
        "the pause is before commit"
    );
    lab.ok("stop", &json!({}));
    assert!(
        pause.wait_barrier(GUARD),
        "the scheduler never reached the claimed-write barrier"
    );

    // The pipeline is cancelled and Scheduler::apply is now trying to take
    // its slot, but cannot snapshot it while the claimed call can commit.
    let held = lab.ok("scan.status", &json!({"job": job}));
    assert!(
        matches!(held["state"].as_str(), Some("running" | "ending")),
        "the scan finalized while its finding could still commit: {held}"
    );
    pause.release();
    lab.ended(job)
}

fn assert_claimed_finding_accounted(lab: &Lab, job: u64, status: &Value, check: &str) {
    assert_eq!(status["state"], "stopped", "{status}");
    assert_eq!(status["findings"]["reported"], 1, "{status}");
    assert_eq!(status["progress"]["work_ran"], 1, "{status}");
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM findings WHERE first_job = {job} AND check_id = '{check}'"
        )),
        1,
        "the claimed write committed"
    );
    assert_eq!(
        lab.text(&format!(
            "SELECT coalesce(json_extract(detail, '$.findings'), -1) || ' ' || \
             coalesce(json_extract(detail, '$.check'), '') || ' ' || \
             coalesce(json_extract(detail, '$.cut'), 0) FROM endpoint_tests \
             WHERE job = {job} AND kind = 'scanned' \
             AND json_type(detail, '$.findings') IS NOT NULL"
        )),
        format!("1 {check} 1"),
        "the cut row agrees with the durable finding: {status}"
    );
}

#[test]
fn a_stopped_lua_run_refuses_a_report_paused_before_admission() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(5));
    peer_flows(&lab, &peer, &["a"]);
    let pause = lab.started.engine.findings.pause_next_report_admission();
    let started = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.report-cut"}),
    );
    let job = started["job"].as_u64().expect("a job id");
    assert!(
        pause.wait_entered(GUARD),
        "ctx:report did not reach the admission gate"
    );

    // ctx:report still holds its lookup result, but no writer lifecycle
    // has started. Let the scheduler take the slot before resuming it.
    lab.ok("stop", &json!({}));
    let status = lab.ended(job);
    assert_eq!(status["state"], "stopped", "{status}");
    pause.release();
    assert_eq!(
        pause.wait_report_admitted(GUARD),
        Some(false),
        "the stale run must refuse the report before recording, even if the operation's Cx has not been cancelled"
    );
    assert_eq!(status["findings"]["reported"], 0, "{status}");
    assert_eq!(status["progress"]["work_ran"], 1, "{status}");
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM findings WHERE first_job = {job}"
        )),
        0
    );
    assert_eq!(
        lab.text(&format!(
            "SELECT json_extract(detail, '$.findings') || ' ' || json_extract(detail, '$.cut') \
             FROM endpoint_tests WHERE job = {job} AND kind = 'scanned' \
             AND json_type(detail, '$.findings') IS NOT NULL"
        )),
        "0 1",
        "{status}"
    );
    lab.stop();
}

#[test]
fn a_cancelled_lua_run_waits_for_its_claimed_finding_before_applying_the_slot() {
    // th-1gnv14.3: pause inside the real writer closure after dequeue, stop
    // the scan before commit/callback, then release it. This is the precise
    // interleaving the SQL-visible-row test could not force.
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(5));
    peer_flows(&lab, &peer, &["a"]);
    let pause = lab.started.engine.findings.pause_next_record();
    let started = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.report-cut"}),
    );
    let job = started["job"].as_u64().expect("a job id");
    let status = stop_at_claimed_finding(&lab, job, &pause);
    assert_claimed_finding_accounted(&lab, job, &status, "lab.report-cut");
    lab.stop();
}

#[test]
fn a_cancelled_authz_run_waits_for_its_claimed_finding_before_applying_the_slot() {
    // The built-in recorder uses the same lifecycle barrier as ctx:report.
    let _turn = crate::testbed_spa::turn();
    let lab = Lab::start(&[("lab", CHECKS)]);
    lab.authz_sessions();
    let flow = lab.send_as("alice", "/app/api/orders/1001");
    let pause = lab.started.engine.findings.pause_next_record();
    let started = lab.ok(
        "scan.start",
        &json!({"target": flow.0.to_string(), "checks": "authz.idor",
                "sessions": "alice,bob"}),
    );
    let job = started["job"].as_u64().expect("a job id");
    let status = stop_at_claimed_finding(&lab, job, &pause);
    assert_claimed_finding_accounted(&lab, job, &status, "authz.idor");
    lab.stop();
}

#[test]
fn the_report_lists_finding_ids_in_plan_order_when_the_later_endpoint_finishes_first() {
    // bn-1b46's review: the store lists a scan's findings by row id (the
    // order the writer committed them), which with overlapped endpoints is
    // not the plan's order. The report lists them in plan order.
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::from_millis(5));
    // The plan orders shapes by key, so `/peer/aa` is first; it waits 400 ms
    // on every request of its baseline and probes, while `/peer/zz` answers
    // at once and commits its finding first.
    lab.base_at(peer.addr(), "/peer/aa?q=SLEEP(0.4)");
    lab.base_at(peer.addr(), "/peer/zz?q=1");
    let dry = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.report", "dry_run": true}),
    );
    let order: Vec<String> = dry["endpoints"]
        .as_array()
        .expect("endpoints")
        .iter()
        .map(|e| e["template"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(order.len(), 2, "{dry}");
    assert!(
        order[0].contains("aa") && order[1].contains("zz"),
        "the slow endpoint is planned first: {order:?}"
    );
    let report = scan_peer(&lab, &peer, "lab.report", &json!({}));
    assert_eq!(report["findings"]["reported"], 2, "{report}");
    let id_of = |path: &str| {
        lab.query(&format!(
            "SELECT f.id FROM findings f JOIN finding_evidence e ON e.finding = f.id \
             JOIN flows fl ON fl.id = e.flow WHERE fl.path = '{path}' LIMIT 1"
        ))
    };
    let (slow, fast) = (id_of("/peer/aa"), id_of("/peer/zz"));
    assert!(
        slow > 0 && fast > 0,
        "both findings have evidence: {report}"
    );
    assert_eq!(
        lab.query("SELECT id FROM findings ORDER BY id LIMIT 1"),
        fast,
        "the later endpoint's finding was committed first: {report}"
    );
    assert_eq!(
        report["findings"]["ids"],
        json!([slow, fast]),
        "the report's ids are the plan's, not the commit's: {report}"
    );
    lab.stop();
}

/// bn-36jp: a request that asks for a delay: a SQL `SLEEP(` (which `pg_sleep(`
/// carries), a SQL Server `WAITFOR DELAY`, or a shell `sleep ` (the bundled
/// timing checks' screens and probes). bn-a86r: sqli.time screens a ladder
/// of delay shapes, so all of these forms reach the lane.
fn asks_for_delay(v: &crate::scan_timing::Visit) -> bool {
    let q = v.q.to_ascii_lowercase();
    q.contains("sleep(") || q.contains("sleep ") || q.contains("waitfor")
}

/// bn-36jp: every bundled check over six endpoints of one host, `[jobs]
/// concurrency = 8`, thorough (every check's whole set): the scan's
/// requests overlap, but every request that asks for a delay (the timing
/// checks' screens) is alone at the peer. The screens go through the
/// host's exclusive timing lane, never as ordinary sends. The peer sleeps a
/// tenth of what a delay asks, so each screen is fast and nothing is
/// measured. bn-a86r: sqli.time screens each of its four delay shapes and
/// cmdi.time its one, so five screens per endpoint.
#[test]
fn with_concurrency_8_no_two_delay_requests_are_ever_in_flight_at_one_host() {
    let lab = Lab::start_with(&[], "\n[jobs]\nrate = 1000\nconcurrency = 8\n");
    // Every request takes at least 30 ms, so the scan's ordinary requests
    // overlap at once under `concurrency = 8` whatever the machine's load.
    let peer = Peer::start_scaled_holding(0.1, Duration::from_millis(30));
    let names = ["a", "b", "c", "d", "e", "f"];
    let mark = peer_flows(&lab, &peer, &names);
    let report = scan_peer(
        &lab,
        &peer,
        BUNDLED,
        &json!({"profile": "thorough", "points": "query"}),
    );
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["plan"]["endpoints"], names.len(), "{report}");
    let visits = since(&peer, mark);
    let delays: Vec<_> = visits.iter().filter(|v| asks_for_delay(v)).collect();
    assert_eq!(delays.len(), 5 * names.len(), "{delays:?}");
    // At most one request that asks for a delay in flight at the host, and
    // nothing else with it. Checked first: the property under test.
    crate::scan_timing::assert_alone(&visits, asks_for_delay);
    // The scan's other requests did run at once (the peer holds each one).
    assert!(
        visits
            .iter()
            .any(|a| visits.iter().any(|b| overlapped(a, b))),
        "the scan's requests never overlapped"
    );
    lab.stop();
}

/// bn-2thy: a plan with more endpoints than the list holds says so: the
/// report lists `LISTED`, `plan.endpoints` is the whole count, and
/// `endpoints_omitted` is the difference. A plan that fits has no field.
#[test]
fn a_plan_with_more_endpoints_than_the_list_holds_counts_the_rest() {
    let lab = Lab::start_with(&[("lab", CHECKS)], "\n[jobs]\nrate = 1000\n");
    let peer = Peer::start_with_delay(Duration::ZERO);
    let listed = teapot_api::commands::scan::LISTED;
    let total = listed + 11;
    let names: Vec<String> = (0..total).map(|n| format!("e{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    peer_flows(&lab, &peer, &names);
    let dry = lab.ok(
        "scan.start",
        &json!({"target": peer_target(&peer), "checks": "lab.report", "dry_run": true}),
    );
    assert_eq!(dry["plan"]["endpoints"], total, "{dry}");
    assert_eq!(
        dry["endpoints"].as_array().expect("list").len(),
        listed,
        "{dry}"
    );
    assert_eq!(dry["endpoints_omitted"], total - listed, "{dry}");

    let small = lab.ok(
        "scan.start",
        &json!({"target": format!("{}e0", peer_target(&peer)),
                "checks": "lab.report", "dry_run": true}),
    );
    assert!(small.get("endpoints_omitted").is_none(), "{small}");
    assert!(small["plan"].get("skipped_omitted").is_none(), "{small}");
}

/// bn-dmw5: a contained solve that never clears. If it is started it holds
/// for `hold` (real time, short) and fails as a solve that ran out its time
/// budget does. It counts its solves. bn-3a87: the scan lab peers are plain
/// HTTP and the lab has no HTTPS peer to trust, so no solve ever starts here.
/// The one-failed-solve behaviour is covered over HTTPS at the solver level
/// (`m6_clearance_jobs`).
struct NeverClears {
    hold: Duration,
    solves: Mutex<Vec<String>>,
}

impl teapot_engine::clearance::jobs::Solver for NeverClears {
    fn solve<'a>(
        &'a self,
        cx: &'a asupersync::Cx,
        request: teapot_engine::clearance::jobs::SolveRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        teapot_engine::clearance::jobs::Solved,
                        teapot_engine::clearance::jobs::SolveError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.solves
                .lock()
                .expect("solves")
                .push(request.destination.host);
            asupersync::time::sleep(cx.now(), self.hold).await;
            Err(teapot_engine::clearance::jobs::SolveError::Budget(
                "time budget of 90 seconds was exhausted".to_owned(),
            ))
        })
    }
}

/// bn-3a87: `[challenge] solve` is on by default, but a clearance is only
/// ever stored for an HTTPS host, so a solve for a plain-HTTP host is refused
/// before any browser starts (it used to launch Chromium and wait its whole
/// 90 s budget for nothing). A plain-HTTP host that challenges every answer
/// gets no solve in a scan; the ordinary blocked-answer count stops it, and
/// the report says the host was challenged and not cleared, and why. Another
/// host in the same scan is tested as usual. The fake browser counts its
/// solves and holds 300 ms if one starts, so a started solve would show.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the refused solve, the stopped host, the report and the other host are one scenario"
)]
fn a_plain_http_host_that_challenges_every_answer_gets_no_solve_and_the_report_says_why() {
    // No Chromium for the engine (`browser.path` names none), so the
    // engine attaches no solver of its own and the fake below is the one.
    let lab = Lab::start_with(
        &[("lab", CHECKS)],
        "\n[jobs]\nrate = 1000\n[browser]\npath = \"/nonexistent/teapot-lab-chromium\"\n",
    );
    let browser = Arc::new(NeverClears {
        hold: Duration::from_millis(300),
        solves: Mutex::new(Vec::new()),
    });
    lab.started
        .engine
        .sessions
        .attach_clearance_solver(browser.clone());
    lab.ok("scope.add", &json!({"target": "localhost"}));
    let challenging = Peer::start_challenging(Duration::from_millis(100));
    let mark = peer_flows(
        &lab,
        &challenging,
        &["a", "b", "c", "d", "e", "f", "g", "h"],
    );
    // A second host (by name: the job's host key has no port) that answers.
    let other = Peer::start_with_delay(Duration::ZERO);
    for name in ["x", "y"] {
        let mut stream = bounded_within(
            TcpStream::connect(lab.started.listener).expect("connect"),
            GUARD,
        );
        let port = other.addr().port();
        write!(
            stream,
            "GET http://localhost:{port}/peer/{name}?q=1 HTTP/1.1\r\nhost: localhost:{port}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 200"), "a response");
    }
    let deadline = Instant::now() + GUARD;
    while lab.query("SELECT count(*) FROM flows WHERE host = 'localhost'") < 2 {
        assert!(
            Instant::now() < deadline,
            "the localhost flows were never stored"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let other_mark = other.visits().len();

    let began = Instant::now();
    let envelope = lab
        .call("scan.start", &json!({"checks": "lab.once", "wait": true}))
        .expect("the scan ran");
    let took = began.elapsed();
    let report = envelope.value;

    // No browser started for either host.
    let solves = browser.solves.lock().expect("solves").clone();
    assert!(
        solves.is_empty(),
        "no solve for a plain-HTTP host: {solves:?}"
    );
    let visits = since(&challenging, mark);
    assert!(visits.iter().all(|v| v.challenged), "{visits:?}");
    // The scan did not wait on any solve.
    assert!(took < Duration::from_secs(20), "the scan took {took:?}");

    // The host was stopped: its later work was skipped, not sent.
    assert!(visits.len() <= 6, "{visits:?}");
    assert_eq!(report["blocked_hosts"], json!(["127.0.0.1"]), "{report}");
    let rows = report["endpoints"].as_array().expect("rows");
    let challenged_rows: Vec<&Value> = rows
        .iter()
        .filter(|r| {
            r["origin"]
                .as_str()
                .is_some_and(|o| o.contains("127.0.0.1"))
        })
        .collect();
    assert_eq!(challenged_rows.len(), 8, "{report}");
    for row in challenged_rows {
        assert_eq!(row["state"], "blocked", "{row}");
    }
    // The report says the host was challenged and not cleared, and why.
    assert_eq!(
        report["challenged_not_cleared"],
        json!([{
            "host": "127.0.0.1",
            "reason": "plain HTTP: a clearance cannot be stored",
        }]),
        "{report}"
    );
    assert!(
        report.get("challenged_not_cleared_omitted").is_none(),
        "{report}"
    );

    // The other host is unaffected: every endpoint done, nothing blocked.
    let other_rows: Vec<&Value> = rows
        .iter()
        .filter(|r| {
            r["origin"]
                .as_str()
                .is_some_and(|o| o.contains("localhost"))
        })
        .collect();
    assert_eq!(other_rows.len(), 2, "{report}");
    for row in other_rows {
        assert_eq!(row["state"], "done", "{row}");
    }
    assert!(
        other.visits().len() > other_mark,
        "the other host was scanned"
    );
    assert!(
        other.visits()[other_mark..].iter().all(|v| !v.challenged),
        "the other host answers"
    );

    // The stored result keeps the field: `scan status` shows it too.
    let job = report["job"].as_u64().expect("job id");
    let status = lab.ok("scan.status", &json!({"job": job}));
    assert_eq!(
        status["challenged_not_cleared"], report["challenged_not_cleared"],
        "{status}"
    );
    lab.stop();
}
