//! Lab test of the bundled passive checks for JWTs and anti-forgery tokens
//! (`crates/teapot-lua/bundled/passive-{jwt,csrf}.lua`) against the testbed's
//! passive section (`/app/passive/`). Owner: bn-zuh1 (M5,
//! notes/m5-layout.md).
//!
//! A real engine with NO user scripts: the checks come from the binary's
//! bundled list and run on in-scope flows; their findings are read from the
//! project's store. Three phases on one host (the CSRF check remembers the
//! `SameSite` state of the host's cookies in `t.store`):
//!
//! 1. every hardened page of this group is fetched first (a good token,
//!    a page that only talks about `alg: none`, a form with a token, a form
//!    whose cookie is SameSite=Lax): nothing may be reported;
//! 2. then every planted page: the findings must be exactly the catalogue's
//!    rows of this pack, (check, point, endpoint), as often: a token ISSUED
//!    in a response body is the finding of the path that issued it
//!    (bn-3v5w), and the same page fetched again with a query adds nothing;
//!    none may hold a token, its signature or a claim value. (A token set
//!    by Set-Cookie is host-wide per cookie name; the testbed has no page
//!    that sets one, so `teapot-lua`'s unit tests pin that case);
//! 3. then the unsigned token only CARRIED, as a Bearer header, to two
//!    pages that issue nothing: one finding for the host, at `/`.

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
use teapot_testbed::catalogue::Scheme;
use teapot_testbed::endpoints::app::passive;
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
    get_with(listener, host, path, "")
}

/// [`get`] with `extra` request header lines (each ending `\r\n`).
fn get_with(listener: SocketAddr, host: &str, path: &str, extra: &str) -> (u16, String) {
    let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
    write!(
        stream,
        "GET http://{host}{path} HTTP/1.1\r\nhost: {host}\r\n{extra}connection: close\r\n\r\n"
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

/// `(check, point, endpoint template)` of every finding, sorted (a multiset).
fn found(rows: &[FindingRow]) -> Vec<(String, String, String)> {
    let mut out: Vec<_> = rows
        .iter()
        .map(|f| {
            (
                f.check_id.clone(),
                f.point.as_ref().map_or_default(|p| p.id.clone()),
                f.endpoint.template.clone(),
            )
        })
        .collect();
    out.sort();
    out
}

/// The catalogue's rows of this pack as [`found`] writes a finding: a
/// `host_wide` row at `/`, a path as its shape gives it (no query, no
/// trailing slash).
fn catalogued() -> Vec<(String, String, String)> {
    let mut out: Vec<_> = passive::EXPECTED
        .iter()
        .filter(|p| p.scheme == Scheme::Any)
        .filter(|p| FAMILIES.iter().any(|f| p.check.starts_with(f)))
        .map(|p| {
            let path = p.path.split('?').next().unwrap_or(p.path);
            let at = if p.host_wide {
                "/".to_owned()
            } else {
                path.trim_end_matches('/').to_owned()
            };
            (p.check.to_owned(), p.point.to_owned(), at)
        })
        .collect();
    out.sort();
    out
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

/// Fetches every planted GET page of the section once (per path and request
/// headers), in the catalogue's order, with the headers its row gives; adds
/// each request to `count`. The token each JWT page shows, by path.
fn fetch_planted(
    listener: SocketAddr,
    origin: &str,
    count: &mut u64,
) -> Vec<(&'static str, String)> {
    let mut tokens = Vec::new();
    let mut fetched = BTreeSet::new();
    for p in passive::EXPECTED
        .iter()
        .filter(|p| p.scheme == Scheme::Any && p.method == "GET")
    {
        if !fetched.insert((p.path, p.request)) {
            continue;
        }
        let mut extra = String::new();
        for (n, v) in p.request {
            let _ = write!(extra, "{n}: {v}\r\n");
        }
        *count += 1;
        let (status, body) = get_with(listener, origin, p.path, &extra);
        assert_eq!(status, p.status, "{}", p.key);
        if p.path.contains("/jwt/") {
            tokens.push((p.path, token_of(&body)));
        }
    }
    tokens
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

    // Phase 2: every planted page of the section, as the catalogue gives it
    // (its request headers too), in the catalogue's order: some rows of this
    // pack need an earlier page of another group (a cookie set before the
    // form, bn-nrr8).
    let tokens = fetch_planted(listener, &origin, &mut count);
    engine.settle(count);
    let rows = pack_findings(&project);
    let want = catalogued();
    // Four tokens, each at the page that issued it.
    let jwt_pages: BTreeSet<&str> = want
        .iter()
        .filter(|(c, _, _)| c.starts_with("jwt."))
        .map(|(_, _, at)| at.as_str())
        .collect();
    assert_eq!(jwt_pages.len(), 4, "{want:?}");
    assert_eq!(found(&rows), want);
    // The same body-token page with a query is the same issuer: a body token
    // is judged per path (method and path), so nothing new.
    count += 1;
    let (status, _) = get(listener, &origin, "/app/passive/jwt/alg-none?next=%2Fhome");
    assert_eq!(status, 200);
    engine.settle(count);
    let again = pack_findings(&project);
    assert_eq!(found(&again), want, "a query made a second issuer");
    let ids = |rows: &[FindingRow]| rows.iter().map(|f| f.id).collect::<BTreeSet<_>>();
    assert_eq!(ids(&again), ids(&rows));

    // Nothing the findings hold is a token, a segment of one, or a secret.
    let text = everything(&project, &rows);
    for secret in SECRETS {
        assert!(!text.contains(secret), "{secret} leaked into a finding");
    }
    for (_, token) in &tokens {
        for part in token.split('.').filter(|p| p.len() > 8) {
            assert!(!text.contains(part), "a token segment leaked: {part}");
        }
    }

    // Phase 3: the unsigned token only carried, to two pages that issue no
    // token. That is not evidence about either page: one finding for the
    // host, at `/`, at the Authorization header.
    let unsigned = &tokens
        .iter()
        .find(|(path, _)| path.ends_with("/alg-none"))
        .expect("the alg-none page's token")
        .1;
    let bearer = format!("authorization: Bearer {unsigned}\r\n");
    for path in ["/app/passive/clean/headers", "/app/passive/clean/banner"] {
        count += 1;
        let (status, _) = get_with(listener, &origin, path, &bearer);
        assert_eq!(status, 200, "{path}");
    }
    engine.settle(count);
    let rows = pack_findings(&project);
    let mut want = catalogued();
    want.push((
        "jwt.alg-none".to_owned(),
        "request-header:authorization".to_owned(),
        "/".to_owned(),
    ));
    want.sort();
    assert_eq!(found(&rows), want);
    let text = everything(&project, &rows);
    for part in unsigned.split('.').filter(|p| p.len() > 8) {
        assert!(
            !text.contains(part),
            "a carried token segment leaked: {part}"
        );
    }

    // Passive: the checks sent nothing (the testbed saw only our requests).
    assert_eq!(testbed.recorder().request_count(), count);
    engine.stop();
}
