//! Lab test of the bundled passive pack of security headers, cookies and
//! CORS (`crates/teapot-lua/bundled/passive-{headers,cookies,cors}.lua`)
//! against the testbed's passive section (`/app/passive/`). Owner: bn-3j26
//! (M5, notes/m5-layout.md).
//!
//! A real engine with NO user scripts: the checks come from the binary's
//! bundled list, run by the passive follower on in-scope flows, and their
//! findings are read from the project's store. Two phases on one host (the
//! header and cookie findings are judged once per host, so a planted page
//! would otherwise hide behind an earlier one):
//!
//! 1. every correctly hardened page of the section is fetched first and the
//!    pack must report nothing;
//! 2. then every planted page, and the findings must be exactly the planted
//!    set, none of them holding a cookie value or a URL token.
//!
//! The testbed is plain http, so the https-only rules (HSTS) are proven by
//! `teapot-lua`'s `check::bundled_passive_tests` on built flows; here HSTS
//! must stay silent even on the bare page.

use std::collections::BTreeSet;
use std::fmt::Write as _;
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
use teapot_engine::checks::passive::PassiveStatus;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::findings::{self, FindingQuery, FindingRow};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The families this pack owns (other bones' passive checks may be bundled
/// too; their findings are not this test's business).
const FAMILIES: &[&str] = &["headers.", "cookies.", "cors."];

/// Values that must appear in no finding, evidence note or detail.
const SECRETS: &[&str] = &["PASSIVE-MARKER-SESSION-0001", "PASSIVE-MARKER-URL-0001"];

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(root: &Path) -> (Self, PathBuf) {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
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

    fn passive(&self) -> PassiveStatus {
        self.started.engine.passive.status()
    }

    /// Waits until `n` flows are stored and the runner has decided (and
    /// recorded the findings of) every one of them.
    fn settle(&self, n: u64) -> PassiveStatus {
        let deadline = Instant::now() + GUARD;
        loop {
            let s = self.passive();
            if s.newest >= n && s.decided >= s.newest && s.watermark >= s.newest {
                return s;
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

/// One GET through the proxy to `host` with extra request headers; the
/// status code.
fn get(listener: SocketAddr, host: &str, path: &str, headers: &[(&str, &str)]) -> u16 {
    let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
    let mut extra = String::new();
    for (n, v) in headers {
        let _ = write!(extra, "{n}: {v}\r\n");
    }
    write!(
        stream,
        "GET http://{host}{path} HTTP/1.1\r\nhost: {host}\r\n{extra}connection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let head = String::from_utf8_lossy(&reply);
    head.get(9..12)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("not a response: {head}"))
}

/// This pack's findings in the store, as `(check, point id)`, with their
/// rows.
fn pack_findings(project: &Path) -> Vec<FindingRow> {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    findings::list(&conn, &FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| FAMILIES.iter().any(|p| f.check_id.starts_with(p)))
        .collect()
}

fn found(rows: &[FindingRow]) -> BTreeSet<(String, String)> {
    rows.iter()
        .map(|f| {
            (
                f.check_id.clone(),
                f.point.as_ref().map_or_default(|p| p.id.clone()),
            )
        })
        .collect()
}

fn set(items: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    items
        .iter()
        .map(|(c, p)| ((*c).to_owned(), (*p).to_owned()))
        .collect()
}

/// Every pack finding, its evidence and its detail as one text.
fn everything(project: &Path, rows: &[FindingRow]) -> String {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    let mut text = String::new();
    for f in rows {
        text.push_str(&serde_json::to_string(f).expect("row"));
        for e in findings::evidence(&conn, f.id, 100).expect("evidence") {
            text.push_str(&serde_json::to_string(&e).expect("evidence"));
        }
    }
    text
}

const ALLOWED_ORIGIN: &str = "http://app.teapot.test";

#[test]
fn the_pack_is_silent_on_hardened_pages_and_finds_exactly_the_planted_ones() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr().to_string();
    let (engine, project) = Running::start(tmp.path());
    engine.call("scope.add", &json!({"target": "127.0.0.1"}));
    let listener = engine.started.listener;

    // The pack is bundled: listed as checks with no script of the user's.
    let listed = engine.call("checks.list", &json!({})).to_string();
    for id in [
        "headers.csp-missing",
        "headers.framing-missing",
        "cookies.no-httponly",
        "cookies.session-in-url",
        "cors.null-origin",
        "cors.origin-reflection",
    ] {
        assert!(
            listed.contains(&format!("\"{id}\"")),
            "{id} is not bundled: {listed}"
        );
    }

    // Phase 1: the controls. Header findings are per host, so these come
    // first: nothing may be reported for them.
    let count = std::cell::Cell::new(0u64);
    let fetch = |path: &str, headers: &[(&str, &str)]| -> u16 {
        count.set(count.get() + 1);
        get(listener, &origin, path, headers)
    };
    for path in [
        "/app/passive/",
        "/app/passive/clean/headers",
        "/app/passive/clean/framing-xfo",
        "/app/passive/clean/cookies",
        "/app/passive/clean/cors-public",
        "/app/passive/clean/cors-narrow",
        "/app/passive/clean/account",
        "/app/passive/clean/csrf-samesite",
    ] {
        assert_eq!(fetch(path, &[]), 200, "{path}");
    }
    // The allowlist control answers the allowed origin and echoes it.
    assert_eq!(
        fetch(
            "/app/passive/clean/cors-allowlist",
            &[("Origin", ALLOWED_ORIGIN)]
        ),
        200
    );
    let phase1 = count.get();
    let status = engine.settle(phase1);
    assert_eq!(status.flows_checked, phase1, "{status:?}");
    // The SameSite control sets its session cookie without Secure, since a
    // Secure cookie from a plain-http page is ignored by a browser and would
    // cover nothing (bn-g3fx): its no-secure finding is true, and the only
    // one the controls may produce.
    let clean = found(&pack_findings(&project));
    let allowed = set(&[("cookies.no-secure", "response-cookie:sid")]);
    assert!(
        clean.is_subset(&allowed),
        "the hardened pages were reported: {clean:?}"
    );

    // Phase 2: the planted pages.
    for path in [
        "/app/passive/headers/bare",
        "/app/passive/headers/weak",
        "/app/passive/cookies/insecure",
        "/app/passive/cookies/prefix",
        "/app/passive/cookies/url-token?sessionid=PASSIVE-MARKER-URL-0001",
        "/app/passive/csrf/transfer",
        "/app/passive/cors/wildcard-credentials",
        "/app/passive/cors/null-origin",
        "/app/passive/cors/broad",
    ] {
        assert_eq!(fetch(path, &[]), 200, "{path}");
    }
    // Reflection needs two different cross-site origins on one endpoint.
    for o in [
        "https://evil-one.teapot.test",
        "https://evil-two.teapot.test",
    ] {
        assert_eq!(fetch("/app/passive/cors/reflect", &[("Origin", o)]), 200);
    }
    let flows = count.get();
    engine.settle(flows);
    let rows = pack_findings(&project);
    // The SameSite control's own no-secure finding (see phase 1) stays.
    let mut want = planted();
    want.insert((
        "cookies.no-secure".to_owned(),
        "response-cookie:sid".to_owned(),
    ));
    assert_eq!(found(&rows), want);
    details(&project, &rows);
    // Passive: the checks sent nothing (the testbed saw only our requests).
    assert_eq!(testbed.recorder().request_count(), flows);
    engine.stop();
}

/// The `(check, point)` pairs the planted pages must produce, no more.
fn planted() -> BTreeSet<(String, String)> {
    let acao = "response-header:access-control-allow-origin";
    set(&[
        // headers/bare (HSTS is https only: not here).
        (
            "headers.csp-missing",
            "response-header:content-security-policy",
        ),
        (
            "headers.content-type-options-missing",
            "response-header:x-content-type-options",
        ),
        ("headers.framing-missing", "response-header:x-frame-options"),
        (
            "headers.referrer-policy-missing",
            "response-header:referrer-policy",
        ),
        (
            "headers.permissions-policy-missing",
            "response-header:permissions-policy",
        ),
        // headers/weak.
        (
            "headers.csp-weak",
            "response-header:content-security-policy",
        ),
        (
            "headers.content-type-options-invalid",
            "response-header:x-content-type-options",
        ),
        (
            "headers.referrer-policy-weak",
            "response-header:referrer-policy",
        ),
        // cookies/insecure, cookies/prefix, csrf/transfer.
        ("cookies.no-secure", "response-cookie:session"),
        ("cookies.no-httponly", "response-cookie:session"),
        ("cookies.no-samesite", "response-cookie:session"),
        ("cookies.host-prefix", "response-cookie:__host-sid"),
        ("cookies.secure-prefix", "response-cookie:__secure-tok"),
        ("cookies.no-secure", "response-cookie:__secure-tok"),
        ("cookies.no-samesite", "response-cookie:sid"),
        ("cookies.session-in-url", "request-query:sessionid"),
        // CORS.
        ("cors.wildcard-credentials", acao),
        ("cors.null-origin", acao),
        ("cors.origin-reflection", acao),
        ("cors.broad-policy", acao),
    ])
}

/// What the pack decides beyond the check id: confidence, scope, and that no
/// secret value is in any finding.
fn details(project: &Path, rows: &[FindingRow]) {
    // Honest confidence and severity where the pack decides them.
    let by = |check: &str, point: &str| {
        rows.iter()
            .find(|f| f.check_id == check && f.point.as_ref().is_some_and(|p| p.id == point))
            .unwrap_or_else(|| panic!("{check} {point}"))
    };
    assert_eq!(
        by("cookies.no-secure", "response-cookie:session")
            .confidence
            .as_str(),
        "tentative",
        "over plain http a Secure flag cannot even be set"
    );
    // Host scope: the header findings carry the host's root, not the page.
    assert_eq!(
        by(
            "headers.csp-missing",
            "response-header:content-security-policy"
        )
        .endpoint
        .template,
        "/"
    );
    assert_eq!(
        by("cookies.no-httponly", "response-cookie:session")
            .endpoint
            .template,
        "/"
    );

    // No cookie value and no URL token anywhere in a finding.
    let text = everything(project, rows);
    for secret in SECRETS {
        assert!(!text.contains(secret), "{secret} leaked into a finding");
    }
}
