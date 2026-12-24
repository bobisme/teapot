//! Lab test of the CSRF check's `SameSite` memory across flows (bn-g3fx).
//!
//! `csrf.form-no-token` remembers, per host, the session cookies it saw set
//! and whether `SameSite` covers them. A later form page that only SENDS the
//! cookie is judged from that memory. Two pages of the testbed's
//! `cookie_scope` group set a cookie; the form page is then fetched with
//! `Cookie: sid=real`:
//!
//! - the cookie page set a Strict `sid` for a Domain the host is not under
//!   (a browser stores nothing): the memory must not hold it as a cover, so
//!   the form is never a pass. Nothing shows the sent `sid` uncovered either,
//!   so it is no finding: `cookie-unproven` coverage (bn-g3fx: absence of
//!   proof from a jar the check cannot see whole is never a finding);
//! - the cookie page set a valid Strict `sid` for the host: the memory is
//!   shared between the two flows and the form is covered (silent).
//!
//! The second case proves the first is not silent for want of a store.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::findings::{self, FindingQuery};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(root: &Path) -> (Self, PathBuf) {
        Self::start_with(root, "")
    }

    /// `checks`: more keys for `[checks]` in `config.toml`. These tests are
    /// about what a check says, so its time budget is the largest there is: on
    /// a loaded machine a large body takes longer than the default.
    fn start_with(root: &Path, checks: &str) -> (Self, PathBuf) {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            format!("[proxy]\nport = 0\nworkers = 2\n[checks]\npassive-time-ms = 60000\n{checks}"),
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
        (Self { started, thread }, project)
    }

    fn call(&self, command: &str, args: &Value) -> Value {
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

    /// Waits until `n` flows are stored and the runner has decided every one.
    fn settle(&self, n: u64) {
        let deadline = Instant::now() + GUARD;
        loop {
            let s = self.started.engine.passive.status();
            if s.newest >= n && s.decided >= s.newest && s.watermark >= s.newest {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the runner never caught up: {s:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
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

/// One GET through the proxy to `host` with `extra` header lines.
fn get(listener: SocketAddr, host: &str, path: &str, extra: &str) -> u16 {
    let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
    write!(
        stream,
        "GET http://{host}{path} HTTP/1.1\r\nhost: {host}\r\n{extra}connection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let text = String::from_utf8_lossy(&reply);
    text.get(9..12)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("not a response: {text}"))
}

/// The csrf findings' endpoints, after fetching `cookie_page`, then
/// `form_page` with the `Cookie` header `cookie`, asked `pause_ms` after the
/// cookie page was settled.
fn csrf_findings_with(
    cookie_page: &str,
    form_page: &str,
    cookie: &str,
    pause_ms: u64,
) -> Vec<String> {
    csrf_judged_with(cookie_page, form_page, cookie, pause_ms).0
}

/// The csrf findings' endpoints, and what the runner counted for the check, as
/// [`csrf_findings_with`].
fn csrf_judged_with(
    cookie_page: &str,
    form_page: &str,
    cookie: &str,
    pause_ms: u64,
) -> (Vec<String>, Value) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr().to_string();
    let (engine, project) = Running::start(tmp.path());
    engine.call("scope.add", &json!({"target": "127.0.0.1"}));
    let listener = engine.started.listener;
    assert_eq!(get(listener, &origin, cookie_page, ""), 200);
    // Settle flow 1 first: the memory is written when the check runs on it.
    engine.settle(1);
    std::thread::sleep(std::time::Duration::from_millis(pause_ms));
    assert_eq!(
        get(
            listener,
            &origin,
            form_page,
            &format!("cookie: {cookie}\r\n")
        ),
        200
    );
    engine.settle(2);
    let status = serde_json::to_value(engine.started.engine.passive.status()).expect("status");
    let counters = status["checks"]["csrf.form-no-token"].clone();
    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let found = findings::list(&conn, &FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| f.check_id == "csrf.form-no-token")
        .map(|f| f.endpoint.template)
        .collect();
    engine.stop();
    (found, counters)
}

/// No pass and no finding: the form is `cookie-unproven` coverage.
fn assert_unproven(judged: &(Vec<String>, Value), what: &str) {
    assert!(
        judged.0.is_empty(),
        "{what}: never a finding: {:?}",
        judged.0
    );
    assert!(
        judged.1["coverage"]["cookie-unproven"].as_u64() >= Some(1),
        "{what}: never a pass, so coverage: {}",
        judged.1
    );
}

#[test]
fn a_cookie_the_browser_rejects_is_never_remembered_as_a_cover() {
    let judged = csrf_judged_with(
        "/app/cookie-scope/rejected",
        "/app/cookie-scope/form",
        "sid=real",
        0,
    );
    assert_unproven(&judged, "rejected");
}

#[test]
fn a_cookie_that_cannot_be_shown_to_cover_the_form_never_does() {
    // Fail closed: a parent domain, a Secure cookie from a plain-http page and
    // a cookie that expired a day ago each leave the sent `sid=real` without
    // cover, so no pass; and unseen, so no finding either: coverage.
    for page in [
        "/app/cookie-scope/public-suffix",
        "/app/cookie-scope/secure",
        "/app/cookie-scope/expired",
    ] {
        assert_unproven(
            &csrf_judged_with(page, "/app/cookie-scope/form", "sid=real", 0),
            page,
        );
    }
}

#[test]
fn a_remembered_cookie_covers_only_the_exact_value_the_form_request_sends() {
    let valid = "/app/cookie-scope/valid";
    let form = "/app/cookie-scope/form";
    // The one pair, the value the cookie was set with, unexpired: silent.
    let found = csrf_findings_with(valid, form, "sid=valid", 0);
    assert!(found.is_empty(), "{found:?}");
    // Another value of the same name is another cookie (a name alone never
    // identifies one): no cover, and no finding (coverage).
    assert_unproven(&csrf_judged_with(valid, form, "sid=real", 0), "sid=real");
    // The same name twice (a cookie of another Domain or Path rides along in
    // one field), whichever comes first, covers nothing.
    for header in ["sid=valid; sid=decoy", "sid=decoy; sid=valid"] {
        assert_unproven(&csrf_judged_with(valid, form, header, 0), header);
    }
}

#[test]
fn a_remembered_cookie_stops_covering_once_the_browser_would_have_dropped_it() {
    let short = "/app/cookie-scope/short";
    let form = "/app/cookie-scope/form";
    // Max-Age=1, asked after two seconds: the identity expired, so it covers
    // nothing; the sent cookie is not shown uncovered either (coverage).
    assert_unproven(&csrf_judged_with(short, form, "sid=short", 2200), "expired");
}

#[test]
fn a_secure_cookie_from_an_http_response_never_covers_an_https_form() {
    // A browser ignores a Secure cookie received over plain http, so the real
    // ambient `sid` has no cover whatever the form's scheme (never a pass;
    // and unseen, so coverage).
    for form in [
        "/app/cookie-scope/form-https",
        "/app/cookie-scope/form-relative",
    ] {
        assert_unproven(
            &csrf_judged_with("/app/cookie-scope/secure", form, "sid=real", 0),
            form,
        );
    }
}

/// What the passive runner counted for `check` on `page` (its `coverage`, and
/// the rest to show why there is none), and the findings of the whole project
/// (a bound is never a finding).
fn counters_of(check: &str, page: &str, checks: &str) -> (Value, Vec<String>, Value) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr().to_string();
    let (engine, project) = Running::start_with(tmp.path(), checks);
    engine.call("scope.add", &json!({"target": "127.0.0.1"}));
    assert_eq!(get(engine.started.listener, &origin, page, ""), 200);
    engine.settle(1);
    let status = serde_json::to_value(engine.started.engine.passive.status()).expect("status");
    let listed = engine.call("checks.list", &json!({}));
    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let ids: Vec<String> = findings::list(&conn, &FindingQuery::default())
        .expect("findings")
        .into_iter()
        .map(|f| f.check_id)
        .collect();
    engine.stop();
    (status["checks"][check].clone(), ids, listed)
}

#[test]
fn a_body_the_engine_cut_is_coverage_never_a_finding_for_csrf() {
    // `checks.passive-body` at 512 KiB: the check is given exactly that many
    // bytes, which is not more than its own read limit, so only the engine's
    // `body_complete = false` says the form past the cut was never seen.
    let (counters, ids, listed) = counters_of(
        "csrf.form-no-token",
        "/app/cookie-scope/huge-form",
        "passive-body = 524288\n",
    );
    assert!(!ids.iter().any(|i| i == "csrf.form-no-token"), "{ids:?}");
    assert_eq!(counters["coverage"]["body-cut-by-engine"], 1, "{counters}");
    // The aggregate reaches the checks list (JSON) as health coverage.
    let row = listed
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["id"] == "csrf.form-no-token"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(row["health"]["coverage"]["body-cut-by-engine"], 1);
}

#[test]
fn a_body_the_engine_cut_is_coverage_never_a_finding_for_internal_addresses() {
    // The default 1 MiB: the address sits after the cut.
    let (counters, ids, _) = counters_of("disclosure.internal-ip", "/app/cookie-scope/huge-ip", "");
    assert!(
        !ids.iter().any(|i| i == "disclosure.internal-ip"),
        "{ids:?}"
    );
    assert!(
        counters["coverage"]["body-cut-by-engine"].as_u64() >= Some(1),
        "{counters}"
    );
}
