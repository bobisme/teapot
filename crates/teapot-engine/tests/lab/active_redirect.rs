//! Lab tests of the bundled active checks `redirect.open` and `crlf.header`
//! (bn-j2ux; `bundled/active-redirect-crlf.lua`) through the real scan job
//! against the testbed's planted pages and their clean twins.
//!
//! Each test runs a real engine on its own threads, captures a base flow
//! through the proxy to the testbed on loopback, and runs ONE bundled check
//! at ONE endpoint with the helper bn-8gw9 gives check authors
//! (`scan start <flow> --checks <id> --profile thorough --wait --yes`: the
//! copy of `scan_one` below). Every count is the testbed's own recorder, the
//! peer side, never the scan's own number.
//!
//! - `the_planted_redirects_are_found_and_the_clean_twins_are_silent`:
//!   `redirect/go` (Location) and `redirect/meta` (meta refresh) give exactly
//!   one `firm` finding each; `redirect/local` and `redirect/allow` give
//!   none.
//! - `the_planted_header_injection_is_found_and_the_clean_twin_is_silent`:
//!   `crlf/lang` gives one `firm` finding, `crlf/safe` none, and neither
//!   check reports at the other's pages.
//! - `the_counts_at_the_peer_are_the_jobs_and_inside_the_declared_payloads`.
//! - `no_request_reaches_the_reserved_name_and_no_finding_holds_a_page_text`:
//!   the redirect is never followed (every stored flow is the testbed's), and
//!   no finding or evidence row holds text of an answer.

use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use std::io::{Read as _, Write as _};
use std::net::TcpStream;

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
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

const REDIRECT: &str = "redirect.open";
const CRLF: &str = "crlf.header";

/// The most one run sends at the thorough profile (the declared payloads).
const REDIRECT_PAYLOADS: u64 = 4;
const CRLF_PAYLOADS: u64 = 4;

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
            // bn-2358: the job rate is lifted from the default 10 requests a second;
            // nothing here is about pacing, and at 10 a second the scans waited.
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
        lab.call("scope.add", &json!({"target": "127.0.0.1"}))
            .expect("scope");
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

    /// Requests the testbed received (its own counter).
    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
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

    /// One request through the proxy to the testbed; the stored flow's id
    /// once it can be read.
    fn base(&self, path: &str) -> FlowId {
        let origin = self.testbed.http_addr();
        let before = self.query("SELECT count(*) FROM flows");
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

    /// For check authors: runs ONE check against ONE captured endpoint in a
    /// real scan and gives the scan's result and the requests the peer
    /// received while it ran. `thorough` sends a check's payloads even where
    /// the probe saw no reaction.
    fn scan_one(&self, check: &str, flow: FlowId) -> (Value, u64) {
        let before = self.requests();
        let report = self
            .call(
                "scan.start",
                &json!({"target": flow.0.to_string(), "checks": check,
                        "profile": "thorough", "wait": true}),
            )
            .unwrap_or_else(|e| panic!("scan of {check}: {e:?}"))
            .value;
        (report, self.requests() - before)
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// The findings of the store: `(check, confidence, point id)`.
fn found(lab: &Lab) -> Vec<(String, String, String)> {
    let conn = open_read(&ProjectDir::new(&lab.project)).expect("reader");
    let mut stmt = conn
        .prepare("SELECT check_id, confidence, point_id FROM findings ORDER BY id")
        .expect("prepare");
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

/// One scan of one check at one page: the findings it left (the store is
/// fresh per lab, so the findings are this scan's) and the peer's count.
fn scan_page(lab: &Lab, check: &str, path: &str) -> (Vec<(String, String, String)>, u64, Value) {
    let flow = lab.base(path);
    let before = found(lab).len();
    let (report, sent) = lab.scan_one(check, flow);
    assert_eq!(report["state"], "completed", "{report}");
    let all = found(lab);
    (all[before..].to_vec(), sent, report)
}

#[test]
fn the_planted_redirects_are_found_and_the_clean_twins_are_silent() {
    let lab = Lab::start();
    for (path, point) in [
        ("/app/vuln/redirect/go?url=%2Fapp%2Fvuln%2Findex", "url"),
        ("/app/vuln/redirect/meta?url=%2Fapp%2Fvuln%2Findex", "url"),
    ] {
        let (findings, sent, report) = scan_page(&lab, REDIRECT, path);
        assert_eq!(findings.len(), 1, "{path}: {findings:?} {report}");
        let (check, confidence, point_id) = &findings[0];
        assert_eq!(check, REDIRECT);
        assert_eq!(confidence, "firm", "{path}");
        assert!(point_id.ends_with(&format!(":{point}")), "{point_id}");
        assert_eq!(report["findings"]["reported"], 1, "{report}");
        assert_eq!(report["sent"], json!(sent), "the job counted the peer's");
    }
    for path in [
        "/app/vuln/redirect/local?next=%2Fapp%2Fvuln%2Findex",
        "/app/vuln/redirect/allow?to=%2Fapp%2Fvuln%2Findex",
    ] {
        let (findings, sent, report) = scan_page(&lab, REDIRECT, path);
        assert!(findings.is_empty(), "{path}: {findings:?}");
        assert_eq!(report["findings"]["reported"], 0, "{report}");
        assert_eq!(report["sent"], json!(sent));
    }
    // The tests of this file name no marker the testbed keeps: the verify
    // rule is the retest's condition and is recorded as given.
    let verify = lab.text(
        "SELECT json_extract(detail, '$.verify') FROM findings WHERE check_id = 'redirect.open' ORDER BY id LIMIT 1",
    );
    assert_eq!(verify, "status:3xx res.header:location=example.invalid");
    lab.stop();
}

#[test]
fn the_planted_header_injection_is_found_and_the_clean_twin_is_silent() {
    let lab = Lab::start();
    let (findings, _, report) = scan_page(&lab, CRLF, "/app/vuln/crlf/lang?lang=en");
    assert_eq!(findings.len(), 1, "{findings:?} {report}");
    assert_eq!(findings[0].0, CRLF);
    assert_eq!(findings[0].1, "firm");
    assert!(findings[0].2.ends_with(":lang"), "{}", findings[0].2);
    let (findings, _, report) = scan_page(&lab, CRLF, "/app/vuln/crlf/safe?lang=en");
    assert!(findings.is_empty(), "{findings:?} {report}");
    // Neither check reports at the other's pages, and the redirect page that
    // refuses control characters is no header injection.
    let (findings, _, _) = scan_page(&lab, REDIRECT, "/app/vuln/crlf/lang?lang=en");
    assert!(findings.is_empty(), "{findings:?}");
    let (findings, _, _) = scan_page(
        &lab,
        CRLF,
        "/app/vuln/redirect/go?url=%2Fapp%2Fvuln%2Findex",
    );
    assert!(findings.is_empty(), "{findings:?}");
    lab.stop();
}

#[test]
fn the_counts_at_the_peer_are_the_jobs_and_inside_the_declared_payloads() {
    let lab = Lab::start();
    // The scan sends the endpoint's baseline and each point's probes
    // (`report.probe.requests`) beside the check's payloads: what is left is
    // the check's own sends, which the declared payloads bound per run.
    let payloads = |report: &Value, sent: u64| -> (u64, u64) {
        assert_eq!(report["sent"], json!(sent), "the job counted the peer's");
        // bn-zjj3's reproduction stage sends are counted separately; the
        // check's own payload sends are what this test bounds.
        let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
        let own = sent - report["probe"]["requests"].as_u64().expect("probe") - repro;
        (own, report["progress"]["work_ran"].as_u64().expect("work"))
    };
    // Planted: the first shape finds it, the second host is the control.
    let (_, sent, report) = scan_page(
        &lab,
        REDIRECT,
        "/app/vuln/redirect/go?url=%2Fapp%2Fvuln%2Findex",
    );
    let (own, runs) = payloads(&report, sent);
    assert_eq!((own, runs), (2, 1), "{report}");
    // Clean twin: every shape once, nothing more.
    let (_, sent, report) = scan_page(
        &lab,
        REDIRECT,
        "/app/vuln/redirect/local?next=%2Fapp%2Fvuln%2Findex",
    );
    let (own, runs) = payloads(&report, sent);
    assert_eq!((own, runs), (3, 1), "{report}");
    assert!(own <= REDIRECT_PAYLOADS * runs);
    // The header page has query and path points the check runs at: the
    // planted `lang` point sends 2 (a line break, then the control), every
    // other point 3 (each break once, no finding, no retry).
    let (_, sent, report) = scan_page(&lab, CRLF, "/app/vuln/crlf/lang?lang=en");
    let (own, runs) = payloads(&report, sent);
    assert_eq!(own, 2 + 3 * (runs - 1), "{report}");
    assert!(own <= CRLF_PAYLOADS * runs);
    let (_, sent, report) = scan_page(&lab, CRLF, "/app/vuln/crlf/safe?lang=en");
    let (own, runs) = payloads(&report, sent);
    assert_eq!(own, 3 * runs, "{report}");
    assert!(own <= CRLF_PAYLOADS * runs);
    lab.stop();
}

#[test]
fn no_request_reaches_the_reserved_name_and_no_finding_holds_a_page_text() {
    let lab = Lab::start();
    scan_page(
        &lab,
        REDIRECT,
        "/app/vuln/redirect/go?url=%2Fapp%2Fvuln%2Findex",
    );
    scan_page(
        &lab,
        REDIRECT,
        "/app/vuln/redirect/meta?url=%2Fapp%2Fvuln%2Findex",
    );
    scan_page(&lab, CRLF, "/app/vuln/crlf/lang?lang=en");
    // The redirect is not followed: every stored flow went to the testbed.
    let elsewhere = lab.query(&format!(
        "SELECT count(*) FROM flows WHERE host IS NOT NULL AND port <> {}",
        lab.testbed.http_addr().port()
    ));
    assert_eq!(elsewhere, 0, "a flow went somewhere else than the testbed");
    assert_eq!(
        lab.query("SELECT count(*) FROM flows WHERE host LIKE '%invalid%'"),
        0
    );
    // What a finding keeps: the payload teapot wrote, names, kinds. Never the
    // text of a page ("Redirecting", the saved flag) or a header's value.
    let rows = lab.text(
        "SELECT group_concat(detail || coalesce(point, '') || description, ' ') FROM findings",
    );
    for text in ["Redirecting", "saved", "X-Preferred-Language"] {
        assert!(!rows.contains(text), "a finding holds `{text}`: {rows}");
    }
    let notes = lab.text("SELECT coalesce(group_concat(note, ' '), '') FROM finding_evidence");
    for text in ["Redirecting", "saved"] {
        assert!(!notes.contains(text), "evidence holds `{text}`: {notes}");
    }
    assert!(lab.query("SELECT count(*) FROM finding_evidence") >= 3);
    lab.stop();
}
