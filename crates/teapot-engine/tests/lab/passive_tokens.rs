//! Lab test of the bundled passive checks for JWTs and anti-forgery tokens
//! (`crates/teapot-lua/bundled/passive-{jwt,csrf}.lua`) against the testbed's
//! passive section (`/app/passive/`). Owner: bn-zuh1 (M5,
//! notes/m5-layout.md).
//!
//! A real engine with NO user scripts: the checks come from the binary's
//! bundled list and run on in-scope flows; their findings are read from the
//! project's store. Two phases on one host (the findings are judged once per
//! host, and the CSRF check remembers the `SameSite` state of the host's
//! cookies in `t.store`):
//!
//! 1. every hardened page of this group is fetched first (a good token,
//!    a page that only talks about `alg: none`, a form with a token, a form
//!    whose cookie is SameSite=Lax): nothing may be reported;
//! 2. then every planted page: the findings must be exactly the planted set,
//!    and none may hold a token, its signature or a claim value.

use std::collections::BTreeSet;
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
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The families this pack owns.
const FAMILIES: &[&str] = &["jwt.", "csrf."];

/// Values that must appear in no finding, evidence note or detail.
const SECRETS: &[&str] = &[
    "PASSIVE-MARKER-PASSWORD-0001",
    "PASSIVE-MARKER-SESSION-0001",
    "000-00-0000",
];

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

/// One GET through the proxy to `host`; the status code and the body.
fn get(listener: SocketAddr, host: &str, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(listener).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    write!(
        stream,
        "GET http://{host}{path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let text = String::from_utf8_lossy(&reply).into_owned();
    let status = text
        .get(9..12)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("not a response: {text}"));
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned());
    (status, body)
}

/// This pack's findings in the store.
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

/// The token a planted page shows.
fn token_of(body: &str) -> String {
    let at = body.find("\"access_token\"").expect("a token field");
    let rest = &body[at..];
    let start = rest.find("eyJ").expect("a token");
    rest[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect()
}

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
        "jwt.alg-none",
        "jwt.long-expiry",
        "jwt.no-expiry",
        "jwt.sensitive-claims",
        "csrf.form-no-token",
    ] {
        assert!(
            listed.contains(&format!("\"{id}\"")),
            "{id} is not bundled: {listed}"
        );
    }

    // Phase 1: the controls. The SameSite=Lax page also teaches the host's
    // `sid` cookie as covered; phase 2's planted page sets it again without
    // SameSite, and the page's own cookie must win.
    let mut count = 0u64;
    let mut bodies = Vec::new();
    for path in [
        "/app/passive/clean/jwt",
        "/app/passive/clean/jwt-docs",
        "/app/passive/clean/csrf-token",
        "/app/passive/clean/csrf-samesite",
    ] {
        count += 1;
        let (status, body) = get(listener, &origin, path);
        assert_eq!(status, 200, "{path}");
        bodies.push(body);
    }
    // The good token is really on the page the check had to judge.
    assert!(bodies[0].contains("eyJ"), "{}", bodies[0]);
    let status = engine.settle(count);
    assert_eq!(status.flows_checked, count, "{status:?}");
    let clean = pack_findings(&project);
    assert!(
        clean.is_empty(),
        "the hardened pages were reported: {:?}",
        found(&clean)
    );

    // Phase 2: the planted pages.
    let mut tokens = Vec::new();
    for path in [
        "/app/passive/jwt/alg-none",
        "/app/passive/jwt/long-expiry",
        "/app/passive/jwt/no-expiry",
        "/app/passive/jwt/sensitive-claims",
        "/app/passive/csrf/transfer",
    ] {
        count += 1;
        let (status, body) = get(listener, &origin, path);
        assert_eq!(status, 200, "{path}");
        if path.contains("/jwt/") {
            tokens.push(token_of(&body));
        }
    }
    engine.settle(count);
    let rows = pack_findings(&project);
    let field = "response-body:access_token";
    let expected: BTreeSet<(String, String)> = [
        ("jwt.alg-none", field),
        ("jwt.long-expiry", field),
        ("jwt.no-expiry", field),
        ("jwt.sensitive-claims", field),
        ("csrf.form-no-token", "response-body:form"),
    ]
    .iter()
    .map(|(c, p)| ((*c).to_owned(), (*p).to_owned()))
    .collect();
    assert_eq!(found(&rows), expected);

    // Nothing the findings hold is a token, a segment of one, or a secret.
    let text = everything(&project, &rows);
    for secret in SECRETS {
        assert!(!text.contains(secret), "{secret} leaked into a finding");
    }
    for token in &tokens {
        for part in token.split('.').filter(|p| p.len() > 8) {
            assert!(!text.contains(part), "a token segment leaked: {part}");
        }
    }
    // Passive: the checks sent nothing (the testbed saw only our requests).
    assert_eq!(testbed.recorder().request_count(), count);
    engine.stop();
}
