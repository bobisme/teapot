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
        let origin = self.testbed.http_addr();
        let mut extra = String::new();
        for (name, value) in headers {
            extra.push_str(name);
            extra.push_str(": ");
            extra.push_str(value);
            extra.push_str("\r\n");
        }
        let before = self.query("SELECT count(*) FROM flows");
        let mut stream = TcpStream::connect(self.started.listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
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
    let mut stream = TcpStream::connect(at).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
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
