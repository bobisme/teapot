//! Lab test of the bundled second-order checks `xss.stored` and
//! `ssti.stored` (`crates/teapot-lua/bundled/active-stored.lua`) through the
//! real scan job against the testbed's `/app/stored/` fixtures: one request
//! saves a value, another page shows it. Owner: bn-3bhm (gap G11).
//!
//! A real engine with NO user scripts (the checks are bundled), one captured
//! POST as the base flow, `scan start <flow> --checks ... --stored --methods
//! all --points body --wait --yes`. Only the local testbed is ever sent to.
//!
//! - `stored_xss_is_found_on_the_page_the_submission_redirects_to`
//! - `stored_ssti_is_found_on_a_page_history_knows`
//! - `the_escaped_control_board_gives_no_finding`
//! - `the_checks_run_only_when_the_scan_asks_for_them`
//! - `the_cap_leaves_pages_unread_and_the_run_unevaluated`
//!
//! Review cr-1338pw (each failed before its fix):
//!
//! - `a_read_back_carries_the_scans_identity_never_a_history_flows`
//! - `a_redirect_that_reflects_the_marker_in_its_query_is_not_stored`
//! - `a_redirect_that_reflects_the_marker_in_its_path_is_not_stored`
//! - `a_read_back_sends_no_condition_and_gets_the_whole_page`
//! - `a_304_is_not_a_read_page`
//! - `a_206_is_not_a_read_page`
//! - `a_large_page_is_searched_to_its_end`
//!
//! Review cr-1338pw, round 2 (each failed at 7164bc0d7):
//!
//! - `a_redirect_that_reflects_a_sevenfold_encoded_marker_in_its_query_is_not_stored`
//! - `a_redirect_that_reflects_a_sevenfold_encoded_marker_in_its_path_is_not_stored`
//! - `a_read_back_keeps_the_submissions_tenant`
//! - `a_read_back_keeps_the_submissions_api_key`
//!
//! Review cr-1338pw, round 4 (each failed at fbcd51d84): a URL or method
//! override is refused, not stripped; the page is unread with the reason.
//!
//! - `a_session_url_override_sends_no_read_back`
//! - `a_session_method_override_sends_no_request_to_the_board`
//! - `a_captured_forwarded_prefix_leaves_the_page_unread`
//! - `a_captured_url_override_leaves_the_page_unread`
//! - `a_captured_method_override_leaves_the_page_unread`
//!
//! Review cr-1338pw, round 5 (each failed at 6b2ddb059): a read-back sends
//! exactly one request and causes no other.
//!
//! - `a_read_back_that_would_need_a_csrf_refresh_sends_nothing`
//! - `a_read_back_answered_logged_out_runs_no_login`

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_core::scan::READBACK_PER_RUN;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::OpValue;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::stored::{Seen, arrivals, board_posts, override_board, seen};
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

const XSS_POST: &str = "/app/stored/xss/post";
const XSS_BOARD: &str = "/app/stored/xss/board";
const SSTI_PROFILE: &str = "/app/stored/ssti/profile";
const SSTI_VIEW: &str = "/app/stored/ssti/view";
const SAFE_POST: &str = "/app/stored/safe/post";
const SAFE_BOARD: &str = "/app/stored/safe/board";

struct Lab {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    testbed: Testbed,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Lab {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n\n[jobs]\nrate = 1000\n",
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

    /// One request through the proxy to the testbed (a form body for a
    /// POST); the stored flow's id once it can be read.
    fn through(&self, method: &str, path: &str, form: &str) -> FlowId {
        self.through_with(method, path, form, "")
    }

    /// [`Lab::through`] with `extra` header lines (each ending in CRLF).
    fn through_with(&self, method: &str, path: &str, form: &str, extra: &str) -> FlowId {
        let origin = self.testbed.http_addr();
        let before = self.query("SELECT count(*) FROM flows");
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            GUARD,
        );
        let body = if method == "POST" {
            format!(
                "content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n",
                form.len()
            )
        } else {
            String::new()
        };
        write!(
            stream,
            "{method} http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\n{extra}{body}connection: close\r\n\r\n{form}"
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

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    fn text(&self, sql: &str) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, String>(0))
            .expect(sql)
    }

    fn scan_args(flow: FlowId, checks: &str) -> Value {
        json!({"target": flow.0.to_string(), "checks": checks, "stored": true,
               "methods": "all", "points": "body", "wait": true})
    }

    /// A stored scan of `checks` against one captured submission; the
    /// report and the requests the peer saw while it ran.
    fn scan(&self, flow: FlowId, checks: &str) -> (Value, u64) {
        let before = self.testbed.recorder().request_count();
        let report = self
            .call("scan.start", &Self::scan_args(flow, checks))
            .unwrap_or_else(|e| panic!("scan of {checks}: {e:?}"))
            .value;
        (report, self.testbed.recorder().request_count() - before)
    }

    /// The `detail` of each run row of `check` (not the rows a finding's
    /// record adds).
    fn rows(&self, check: &str) -> Vec<Value> {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        let mut stmt = conn
            .prepare(
                "SELECT detail FROM endpoint_tests WHERE kind = 'scanned' \
                 AND json_extract(detail, '$.check') = ?1 \
                 AND json_extract(detail, '$.sent') IS NOT NULL ORDER BY id",
            )
            .expect("prepare");
        stmt.query_map([check], |r| r.get::<_, String>(0))
            .expect("rows")
            .map(|r| serde_json::from_str(&r.expect("row")).expect("json"))
            .collect()
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// Every scanned row of `check` read its pages whole: none left unread.
fn evaluated(rows: &[Value]) {
    assert_ne!(rows.len(), 0, "a run row");
    for row in rows {
        assert!(row["readback"].as_u64().is_some_and(|n| n > 0), "{row}");
        assert_eq!(row["unread"], 0, "{row}");
        assert!(row["error"].is_null(), "{row}");
    }
}

#[test]
fn stored_xss_is_found_on_the_page_the_submission_redirects_to() {
    let lab = Lab::start();
    // The board was never visited: only the submission's redirect leads
    // there.
    let flow = lab.through("POST", XSS_POST, "comment=hello");
    let (report, sent) = lab.scan(flow, "xss.stored");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["sent"], json!(sent), "{report}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    assert_eq!(report["findings"]["by_severity"]["high"], 1, "{report}");
    assert_eq!(
        lab.text("SELECT check_id FROM findings WHERE check_id LIKE '%.stored'"),
        "xss.stored"
    );
    assert_eq!(
        lab.text("SELECT confidence FROM findings WHERE check_id LIKE '%.stored'"),
        "firm"
    );
    // The evidence names both flows: the submission and the read-back.
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.submitted') FROM findings WHERE check_id LIKE '%.stored'"),
        format!("POST {XSS_POST}")
    );
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.read_back') FROM findings WHERE check_id LIKE '%.stored'"),
        format!("GET {XSS_BOARD}")
    );
    assert_eq!(
        lab.query(
            "SELECT count(*) FROM finding_evidence e JOIN findings f ON f.id = e.finding \
             WHERE f.check_id = 'xss.stored' AND e.role = 'evidence'"
        ),
        2
    );
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM finding_evidence e JOIN messages m ON m.flow_id = e.flow \
             JOIN findings f ON f.id = e.finding \
             WHERE f.check_id = 'xss.stored' AND m.kind = 'request' AND CAST(m.method AS TEXT) = 'GET' AND m.target LIKE '%{XSS_BOARD}'"
        )),
        1,
        "the read-back flow is evidence"
    );
    // The payload is an inert element with the marker; no page text in
    // the finding.
    let marker = lab.text(
        "SELECT json_extract(detail, '$.marker') FROM findings WHERE check_id LIKE '%.stored'",
    );
    assert!(marker.starts_with("tps") && marker.len() == 14, "{marker}");
    let payload = lab.text(
        "SELECT json_extract(detail, '$.payload') FROM findings WHERE check_id LIKE '%.stored'",
    );
    assert_eq!(payload, format!("'\"><tp-{marker}></tp-{marker}>"));
    let rows = lab.text("SELECT group_concat(detail || title || description, ' ') FROM findings WHERE check_id LIKE '%.stored'");
    assert!(!rows.contains("Comments"), "{rows}");
    evaluated(&lab.rows("xss.stored"));
    assert_eq!(report["readback"]["per_run"], READBACK_PER_RUN, "{report}");
    assert_eq!(report["readback"]["unread"], 0, "{report}");
    assert!(
        report["readback"]["pages"].as_u64().is_some_and(|n| n > 0),
        "{report}"
    );
    lab.stop();
}

#[test]
fn stored_ssti_is_found_on_a_page_history_knows() {
    let lab = Lab::start();
    // The submission answers 200 with no redirect: the view is found
    // because history knows it.
    let flow = lab.through("POST", SSTI_PROFILE, "name=tea");
    lab.through("GET", SSTI_VIEW, "");
    let (report, sent) = lab.scan(flow, "ssti.stored");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["sent"], json!(sent), "{report}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    assert_eq!(
        lab.text("SELECT check_id FROM findings WHERE check_id LIKE '%.stored'"),
        "ssti.stored"
    );
    assert_eq!(
        lab.text("SELECT confidence FROM findings WHERE check_id LIKE '%.stored'"),
        "firm"
    );
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.read_back') FROM findings WHERE check_id LIKE '%.stored'"),
        format!("GET {SSTI_VIEW}")
    );
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.submitted') FROM findings WHERE check_id LIKE '%.stored'"),
        format!("POST {SSTI_PROFILE}")
    );
    // The testbed's engine knows every syntax.
    assert_eq!(
        lab.text(
            "SELECT json_extract(detail, '$.syntaxes') FROM findings WHERE check_id LIKE '%.stored'"
        ),
        r##"["{{ }}","${ }","<%= %>","#{ }"]"##
    );
    let rows = lab.text("SELECT group_concat(detail || title || description, ' ') FROM findings WHERE check_id LIKE '%.stored'");
    assert!(!rows.contains("Hello"), "{rows}");
    evaluated(&lab.rows("ssti.stored"));
    lab.stop();
}

#[test]
fn the_escaped_control_board_gives_no_finding() {
    let lab = Lab::start();
    let flow = lab.through("POST", SAFE_POST, "comment=hello");
    let (report, sent) = lab.scan(flow, "xss.stored,ssti.stored");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["sent"], json!(sent), "{report}");
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    assert_eq!(
        lab.query("SELECT count(*) FROM findings WHERE check_id LIKE '%.stored'"),
        0
    );
    // Both checks read the board back whole: a clean negative.
    evaluated(&lab.rows("xss.stored"));
    evaluated(&lab.rows("ssti.stored"));
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM messages WHERE kind = 'request' AND CAST(method AS TEXT) = 'GET' AND target LIKE '%{SAFE_BOARD}'"
        )),
        2,
        "each check read the board once"
    );
    assert_eq!(report["readback"]["unread"], 0, "{report}");
    assert_eq!(report["readback"]["runs_unevaluated"], 0, "{report}");
    lab.stop();
}

#[test]
fn the_checks_run_only_when_the_scan_asks_for_them() {
    let lab = Lab::start();
    let flow = lab.through("POST", XSS_POST, "comment=hello");
    let sent = lab.testbed.recorder().request_count();
    // Named without --stored: refused, nothing sent.
    let mut args = Lab::scan_args(flow, "xss.stored");
    args["stored"] = json!(false);
    let refused = lab.call("scan.start", &args).expect_err("refused");
    assert_eq!(refused.reason(), "stored-not-asked", "{refused:?}");
    // A word that also names a default check: the stored one is left out.
    args["checks"] = json!("xss");
    args["dry_run"] = json!(true);
    args["wait"] = json!(false);
    let plain = lab.call("scan.start", &args).expect("dry run");
    assert_eq!(
        plain.value["settings"]["checks"],
        json!(["xss.reflected"]),
        "{}",
        plain.value
    );
    assert!(plain.value["settings"].get("stored").is_none());
    assert!(plain.value["readback"].is_null(), "{}", plain.value);
    assert!(!plain.advice.iter().any(|a| a.kind == "stored-leaves-data"));
    // With --stored: in the plan, the read-back in the estimate, and the
    // advice says the scan leaves data.
    args["stored"] = json!(true);
    let stored = lab.call("scan.start", &args).expect("dry run");
    assert_eq!(
        stored.value["settings"]["checks"],
        json!(["xss.reflected", "xss.stored"]),
        "{}",
        stored.value
    );
    assert_eq!(stored.value["settings"]["stored"], true);
    assert!(
        stored.value["plan"]["stages"]["readback"]["at_most"]
            .as_u64()
            .is_some_and(|n| n >= u64::from(READBACK_PER_RUN)),
        "{}",
        stored.value
    );
    let advice = stored
        .advice
        .iter()
        .find(|a| a.kind == "stored-leaves-data")
        .expect("the advice");
    assert!(advice.message.contains("xss.stored"), "{}", advice.message);
    // A dry run sends nothing.
    assert_eq!(lab.testbed.recorder().request_count(), sent);
    lab.stop();
}

#[test]
fn the_cap_leaves_pages_unread_and_the_run_unevaluated() {
    let lab = Lab::start();
    let flow = lab.through("POST", SSTI_PROFILE, "name=tea");
    lab.through("GET", SSTI_VIEW, "");
    // More newer pages than one run reads: the view, the oldest, is left
    // unread.
    let newer = READBACK_PER_RUN + 1;
    for n in 0..newer {
        lab.through("GET", &format!("{SAFE_BOARD}?n={n}"), "");
    }
    let (report, _) = lab.scan(flow, "ssti.stored");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(
        report["findings"]["reported"], 0,
        "never a finding: {report}"
    );
    let rows = lab.rows("ssti.stored");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["readback"], READBACK_PER_RUN, "{rows:?}");
    assert_eq!(rows[0]["unread"], 2, "the view and one board: {rows:?}");
    // The view was never fetched again.
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM messages WHERE kind = 'request' AND CAST(method AS TEXT) = 'GET' AND target LIKE '%{SSTI_VIEW}'"
        )),
        1
    );
    assert_eq!(report["readback"]["unread"], 2, "{report}");
    assert_eq!(report["readback"]["runs_unevaluated"], 1, "{report}");
    lab.stop();
}

// ---- Review cr-1338pw ----------------------------------------------------------------

/// The `GET`s of `path` the testbed received, oldest first.
fn gets_of(path: &str) -> Vec<Seen> {
    seen().into_iter().filter(|s| s.target == path).collect()
}

/// The scan's stored findings.
fn stored_findings(lab: &Lab) -> i64 {
    lab.query("SELECT count(*) FROM findings WHERE check_id LIKE '%.stored'")
}

/// Every run row of `check` left a page unread (never clean).
fn unevaluated(rows: &[Value]) {
    assert_ne!(rows.len(), 0, "a run row");
    for row in rows {
        assert!(row["unread"].as_u64().is_some_and(|n| n > 0), "{row}");
    }
}

#[test]
fn a_read_back_carries_the_scans_identity_never_a_history_flows() {
    let lab = Lab::start();
    lab.ok(
        "sessions.create",
        &json!({"name": "alice", "domain": ["127.0.0.1"], "cookie": ["sid=alice"]}),
    );
    let flow = lab.through("POST", SSTI_PROFILE, "name=tea");
    // Bob's page in history: his bearer and his cookie.
    lab.through_with(
        "GET",
        SSTI_VIEW,
        "",
        "authorization: Bearer B\r\ncookie: sid=bob\r\nx-tenant: bob\r\n",
    );
    let mut args = Lab::scan_args(flow, "ssti.stored");
    args["session"] = json!("alice");
    let report = lab
        .call("scan.start", &args)
        .unwrap_or_else(|e| panic!("scan: {e:?}"))
        .value;
    assert_eq!(report["state"], "completed", "{report}");
    // At the peer: the history GET carried Bob, the read-back Alice only.
    let gets = gets_of(SSTI_VIEW);
    assert_eq!(gets.len(), 2, "{gets:?}");
    assert_eq!(gets[0].authorization.as_deref(), Some("Bearer B"));
    let read = &gets[1];
    assert_eq!(read.authorization, None, "never Bob's bearer: {read:?}");
    assert_eq!(read.tenant, None, "never Bob's tenant: {read:?}");
    let cookie = read.cookie.as_deref().unwrap_or_default();
    assert!(cookie.contains("sid=alice"), "{read:?}");
    assert!(!cookie.contains("bob"), "{read:?}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    lab.stop();
}

/// A submission that saves nothing and redirects to a page that reflects
/// it: no stored finding, nothing read, the runs unevaluated.
fn reflected_redirect_is_not_stored(post: &str, view_prefix: &str) {
    let lab = Lab::start();
    let flow = lab.through("POST", post, "comment=hello");
    let (report, _) = lab.scan(flow, "xss.stored,ssti.stored");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(stored_findings(&lab), 0, "reflected, not stored: {report}");
    // The redirect target named the marker: it was never fetched.
    let fetched: Vec<Seen> = seen()
        .into_iter()
        .filter(|s| s.target.starts_with(view_prefix))
        .collect();
    assert!(fetched.is_empty(), "{fetched:?}");
    unevaluated(&lab.rows("xss.stored"));
    unevaluated(&lab.rows("ssti.stored"));
    lab.stop();
}

#[test]
fn a_redirect_that_reflects_the_marker_in_its_query_is_not_stored() {
    // Every byte of the payload percent-encoded, the letters too.
    reflected_redirect_is_not_stored("/app/stored/reflect/post", "/app/stored/reflect/view");
}

#[test]
fn a_redirect_that_reflects_the_marker_in_its_path_is_not_stored() {
    reflected_redirect_is_not_stored("/app/stored/reflect/postpath", "/app/stored/reflect/p/");
}

#[test]
fn a_read_back_sends_no_condition_and_gets_the_whole_page() {
    let lab = Lab::start();
    let flow = lab.through("POST", SSTI_PROFILE, "name=tea");
    lab.through_with(
        "GET",
        SSTI_VIEW,
        "",
        "if-none-match: \"v1\"\r\nif-modified-since: Tue, 01 Dec 2026 00:00:00 GMT\r\nrange: bytes=0-10\r\nif-range: \"v1\"\r\n",
    );
    let (report, _) = lab.scan(flow, "ssti.stored");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    let gets = gets_of(SSTI_VIEW);
    assert_eq!(gets.len(), 2, "{gets:?}");
    assert_eq!(gets[0].conditions.len(), 4, "{gets:?}");
    assert!(gets[1].conditions.is_empty(), "a full fetch: {:?}", gets[1]);
    evaluated(&lab.rows("ssti.stored"));
    lab.stop();
}

#[test]
fn a_304_is_not_a_read_page() {
    let lab = Lab::start();
    let flow = lab.through("POST", "/app/stored/cond/post", "comment=hello");
    let (report, _) = lab.scan(flow, "xss.stored");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(
        gets_of("/app/stored/cond/not-modified").len(),
        1,
        "read once"
    );
    assert_eq!(stored_findings(&lab), 0);
    unevaluated(&lab.rows("xss.stored"));
    assert!(
        report["readback"]["unread"].as_u64().is_some_and(|n| n > 0),
        "{report}"
    );
    lab.stop();
}

#[test]
fn a_206_is_not_a_read_page() {
    let lab = Lab::start();
    let flow = lab.through("POST", SSTI_PROFILE, "name=tea");
    lab.through("GET", "/app/stored/cond/partial", "");
    let (report, _) = lab.scan(flow, "ssti.stored");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(
        gets_of("/app/stored/cond/partial").len(),
        2,
        "history, then the read-back"
    );
    assert_eq!(stored_findings(&lab), 0);
    unevaluated(&lab.rows("ssti.stored"));
    lab.stop();
}

#[test]
fn a_large_page_is_searched_to_its_end() {
    let lab = Lab::start();
    let flow = lab.through("POST", "/app/stored/big/post", "comment=hello");
    let (report, _) = lab.scan(flow, "xss.stored,ssti.stored");
    assert_eq!(report["state"], "completed", "{report}");
    for check in ["xss.stored", "ssti.stored"] {
        assert_eq!(
            lab.query(&format!(
                "SELECT count(*) FROM findings WHERE check_id = '{check}'"
            )),
            1,
            "{check}: {report}"
        );
        evaluated(&lab.rows(check));
    }
    lab.stop();
}

#[test]
fn a_redirect_that_reflects_a_sevenfold_encoded_marker_in_its_query_is_not_stored() {
    // Encoded once, then each `%` as `%25` six more times; the view decodes
    // until it stops changing.
    reflected_redirect_is_not_stored("/app/stored/reflect/deep", "/app/stored/reflect/deepview");
}

#[test]
fn a_redirect_that_reflects_a_sevenfold_encoded_marker_in_its_path_is_not_stored() {
    reflected_redirect_is_not_stored("/app/stored/reflect/deeppath", "/app/stored/reflect/dp/");
}

/// A submission whose scope is the header `extra` names, and a known page
/// of the board with the same header: the read-back reads the board in that
/// scope and finds the element.
fn read_back_keeps_the_scope(post: &str, board: &str, extra: &str) -> Seen {
    let lab = Lab::start();
    let flow = lab.through_with("POST", post, "comment=hello", extra);
    lab.through_with("GET", board, "", extra);
    let (report, _) = lab.scan(flow, "xss.stored");
    assert_eq!(report["state"], "completed", "{report}");
    let gets = gets_of(board);
    assert_eq!(gets.len(), 2, "history, then the read-back: {gets:?}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    assert_eq!(
        lab.text(
            "SELECT json_extract(detail, '$.read_back') FROM findings WHERE check_id = 'xss.stored'"
        ),
        format!("GET {board}")
    );
    evaluated(&lab.rows("xss.stored"));
    lab.stop();
    gets[1].clone()
}

#[test]
fn a_read_back_keeps_the_submissions_tenant() {
    // Without X-Tenant the site answers the public board, 200: only a
    // read-back in Alice's tenant can see what she stored.
    let read = read_back_keeps_the_scope(
        "/app/stored/tenant/post",
        "/app/stored/tenant/board",
        "x-tenant: alice\r\n",
    );
    assert_eq!(read.tenant.as_deref(), Some("alice"), "{read:?}");
}

#[test]
fn a_read_back_keeps_the_submissions_api_key() {
    let read = read_back_keeps_the_scope(
        "/app/stored/key/post",
        "/app/stored/key/board",
        "x-api-key: k-alice\r\n",
    );
    assert_eq!(read.api_key.as_deref(), Some("k-alice"), "{read:?}");
}

const OVERRIDE_POST: &str = "/app/stored/override/comment";
const OVERRIDE_BOARD: &str = "/app/stored/override/board";

/// Every request the peer received for `path`, of any method.
fn requests_to(lab: &Lab, path: &str) -> usize {
    lab.testbed
        .recorder()
        .connections()
        .iter()
        .flat_map(|c| c.targets.iter())
        .filter(|t| t.split_once(' ').is_some_and(|(_, target)| target == path))
        .count()
}

/// The scan of `flow` (with `session`, if named) refused its read-back of
/// `board` for the override `header`: nothing but the history GET reached
/// the board, no stored finding, and the run is unevaluated with the
/// reason naming the header, never clean.
fn refused_for_override(lab: &Lab, flow: FlowId, session: Option<&str>, board: &str, header: &str) {
    let mut args = Lab::scan_args(flow, "xss.stored");
    if let Some(name) = session {
        args["session"] = json!(name);
    }
    let report = lab
        .call("scan.start", &args)
        .unwrap_or_else(|e| panic!("scan: {e:?}"))
        .value;
    assert_eq!(report["state"], "completed", "{report}");
    // At the peer: the history GET only; no read-back of any method.
    assert_eq!(gets_of(board).len(), 1, "{:?}", gets_of(board));
    assert_eq!(requests_to(lab, board), 1, "only the history GET");
    assert_eq!(board_posts(), 0, "nothing posted to the board");
    assert_eq!(stored_findings(lab), 0, "{report}");
    let rows = lab.rows("xss.stored");
    unevaluated(&rows);
    for row in &rows {
        let reasons = row["unread_reasons"].as_array().expect("reasons");
        assert!(
            reasons.iter().any(|r| {
                let r = r.as_str().unwrap_or_default().to_ascii_lowercase();
                r.starts_with("readback-override-header: ") && r.contains(header)
            }),
            "{row}"
        );
    }
    assert!(
        report["readback"]["runs_unevaluated"]
            .as_u64()
            .is_some_and(|n| n > 0),
        "{report}"
    );
}

/// A named session that adds `header` to every request it sends.
fn session_adding(header: &str) -> (Lab, FlowId) {
    let lab = Lab::start();
    let origin = format!("http://{}", lab.testbed.http_addr());
    lab.ok(
        "sessions.create",
        &json!({"name": "alice", "origin": [origin], "header": [header]}),
    );
    let flow = lab.through("POST", OVERRIDE_POST, "comment=hello");
    lab.through("GET", OVERRIDE_BOARD, "");
    (lab, flow)
}

#[test]
fn a_session_url_override_sends_no_read_back() {
    let (lab, flow) = session_adding(&format!("X-Original-URL: {OVERRIDE_POST}"));
    refused_for_override(&lab, flow, Some("alice"), OVERRIDE_BOARD, "x-original-url");
    // Nor a GET routed to the comment form under another name.
    assert_eq!(gets_of(OVERRIDE_POST).len(), 0);
    lab.stop();
}

#[test]
fn a_session_method_override_sends_no_request_to_the_board() {
    let (lab, flow) = session_adding("X-HTTP-Method-Override: POST");
    refused_for_override(
        &lab,
        flow,
        Some("alice"),
        OVERRIDE_BOARD,
        "x-http-method-override",
    );
    lab.stop();
}

#[test]
fn a_captured_forwarded_prefix_leaves_the_page_unread() {
    // The prefix names Alice's tenant; without it the board is the public
    // one, 200: stripping it would read the wrong tenant clean.
    let lab = Lab::start();
    let board = "/app/stored/tenant/board";
    let extra = "x-forwarded-prefix: /alice\r\n";
    let flow = lab.through_with("POST", "/app/stored/tenant/post", "comment=hello", extra);
    lab.through_with("GET", board, "", extra);
    refused_for_override(&lab, flow, None, board, "x-forwarded-prefix");
    lab.stop();
}

#[test]
fn a_captured_url_override_leaves_the_page_unread() {
    let lab = Lab::start();
    let extra = format!("x-original-url: {OVERRIDE_POST}\r\n");
    let flow = lab.through_with("POST", OVERRIDE_POST, "comment=hello", &extra);
    lab.through("GET", OVERRIDE_BOARD, "");
    refused_for_override(&lab, flow, None, OVERRIDE_BOARD, "x-original-url");
    lab.stop();
}

#[test]
fn a_captured_method_override_leaves_the_page_unread() {
    let lab = Lab::start();
    let extra = "x-http-method-override: POST\r\n";
    let flow = lab.through_with("POST", OVERRIDE_POST, "comment=hello", extra);
    lab.through("GET", OVERRIDE_BOARD, "");
    refused_for_override(&lab, flow, None, OVERRIDE_BOARD, "x-http-method-override");
    lab.stop();
}

/// The run rows of `check` are unevaluated and each names `reason`.
fn unread_for(lab: &Lab, check: &str, reason: &str) {
    let rows = lab.rows(check);
    unevaluated(&rows);
    for row in &rows {
        let reasons = row["unread_reasons"].as_array().expect("reasons");
        assert!(
            reasons.iter().any(|r| r
                .as_str()
                .is_some_and(|r| r.starts_with(&format!("{reason}: ")))),
            "{row}"
        );
    }
}

#[test]
fn a_read_back_that_would_need_a_csrf_refresh_sends_nothing() {
    // The reviewer's reproducer: alice adds a method override and holds no
    // token; the captured submission carries a stale token and a Referer to
    // the board, so a CSRF refresh would fetch the board, as a POST.
    let lab = Lab::start();
    let origin = format!("http://{}", lab.testbed.http_addr());
    lab.ok(
        "sessions.create",
        &json!({"name": "alice", "origin": [origin],
                "header": ["X-HTTP-Method-Override: POST"]}),
    );
    let extra = format!("x-csrf-token: stale\r\nreferer: {origin}{OVERRIDE_BOARD}\r\n");
    let flow = lab.through_with("POST", OVERRIDE_POST, "comment=hello", &extra);
    let mut args = Lab::scan_args(flow, "xss.stored");
    args["session"] = json!("alice");
    let report = lab
        .call("scan.start", &args)
        .unwrap_or_else(|e| panic!("scan: {e:?}"))
        .value;
    assert_eq!(report["state"], "completed", "{report}");
    // At the peer: nothing at all after the last submission.
    let arrived = arrivals();
    let last = arrived
        .iter()
        .rposition(|a| *a == format!("POST {OVERRIDE_POST}"))
        .expect("a submission");
    assert_eq!(
        arrived[last + 1..].to_vec(),
        Vec::<String>::new(),
        "{arrived:?}"
    );
    // The value submitted last is still on the board: never cleared after.
    let board = override_board();
    assert!(board.iter().any(|c| c.contains("<tp-tps")), "{board:?}");
    assert_eq!(stored_findings(&lab), 0, "{report}");
    unread_for(&lab, "xss.stored", "readback-needs-csrf-refresh");
    lab.stop();
}

#[test]
fn a_read_back_answered_logged_out_runs_no_login() {
    let lab = Lab::start();
    let at = lab.testbed.http_addr();
    // A login macro of one GET, counted at the peer; the rule calls every
    // 200 logged out, so the board's read-back is logged out (and the
    // submission's 303 is not).
    std::fs::create_dir_all(lab.project.join(".teapot/macros")).expect("macros dir");
    std::fs::write(
        lab.project.join(".teapot/macros/relogin.toml"),
        format!(
            "format = 1\n\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://{at}/app/login\"\n"
        ),
    )
    .expect("macro file");
    lab.ok(
        "sessions.create",
        &json!({"name": "alice", "domain": ["127.0.0.1"], "cookie": ["sid=alice"],
                "login": "relogin", "logged_out": "status:200"}),
    );
    let flow = lab.through("POST", XSS_POST, "comment=hello");
    let mut args = Lab::scan_args(flow, "xss.stored");
    args["session"] = json!("alice");
    let report = lab
        .call("scan.start", &args)
        .unwrap_or_else(|e| panic!("scan: {e:?}"))
        .value;
    assert_eq!(report["state"], "completed", "{report}");
    // At the peer: no login, and the read-back was not sent again.
    assert_eq!(requests_to(&lab, "/app/login"), 0, "no login ran");
    assert_eq!(gets_of(XSS_BOARD).len(), 1, "{:?}", gets_of(XSS_BOARD));
    assert_eq!(stored_findings(&lab), 0, "{report}");
    unread_for(&lab, "xss.stored", "readback-logged-out");
    lab.stop();
}
