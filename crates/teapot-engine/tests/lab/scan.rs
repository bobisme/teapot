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

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope, Exit};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::OpValue;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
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
        let origin = self.testbed.http_addr();
        let before = self.query("SELECT count(*) FROM flows");
        let mut stream = TcpStream::connect(self.started.listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        let head = if body.is_empty() {
            String::new()
        } else {
            format!(
                "content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n",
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
    lab.stop();
}

// ---- The request budget ---------------------------------------------------------------

#[test]
fn a_budget_of_100_stops_at_100_at_the_peer_and_waits_to_exit_3() {
    let lab = Lab::start(&[("lab", CHECKS)]);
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
        dry.message.contains("306") && dry.message.contains("the pass has"),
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
