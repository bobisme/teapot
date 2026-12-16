//! Lab test of the bundled passive pack of information disclosure, secrets
//! and transport (`crates/teapot-lua/bundled/passive-{disclosure,secrets,
//! transport}.lua`) against the testbed's passive section (`/app/passive/`).
//! Owner: bn-3cr6 (M5, notes/m5-layout.md).
//!
//! A real engine with NO user scripts: the checks come from the binary's
//! bundled list, run by the passive follower on in-scope flows, and their
//! findings are read from the project's store. Two phases:
//!
//! 1. every clean control of the section (every group's, with the request
//!    headers it needs) is fetched first and this pack must report nothing;
//! 2. then every planted page of the section, and this pack's findings must
//!    be exactly the planted set, none of them holding a fake key, a token
//!    or a cookie value; and the (check, endpoint) of every finding must be
//!    the catalogue's rows of this pack, as often (a host-wide row at `/`:
//!    the banners, bn-1w1t);
//! 3. then the directory listing's own sort links (`?C=N;O=D`, ...), as a
//!    crawl follows them: still one listing finding (bn-1hr5).
//!
//! The testbed is plain http, so mixed content (https only) is proven by
//! `teapot-lua`'s `check::bundled_disclosure_tests`; here it must stay silent
//! on the page that plants it. The lab client sends only what the catalogue
//! rows say, and the testbed counts requests: the checks sent nothing.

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

/// The families this pack owns (other bones' passive checks may be bundled
/// too; their findings are not this test's business).
const FAMILIES: &[&str] = &["disclosure.", "transport."];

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

/// This pack's findings in the store.
fn pack_findings(project: &Path) -> Vec<FindingRow> {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    findings::list(&conn, &FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| FAMILIES.iter().any(|p| f.check_id.starts_with(p)))
        .collect()
}

/// `(check, point, endpoint template)`; the point of a secret holds the
/// value's fingerprint, so it is read as `response-body:<fingerprint>`.
fn found(rows: &[FindingRow]) -> BTreeSet<(String, String, String)> {
    rows.iter()
        .map(|f| {
            let point = f.point.as_ref().map_or_default(|p| p.id.clone());
            let point = if f.check_id.starts_with("disclosure.secret-") {
                assert!(
                    point.strip_prefix("response-body:").is_some_and(|fp| {
                        fp.len() == 16 && fp.bytes().all(|b| b.is_ascii_hexdigit())
                    }),
                    "{point}"
                );
                "response-body:<fingerprint>".to_owned()
            } else {
                point
            };
            (f.check_id.clone(), point, f.endpoint.template.clone())
        })
        .collect()
}

fn set(items: &[(&str, &str, &str)]) -> BTreeSet<(String, String, String)> {
    items
        .iter()
        .map(|(c, p, t)| ((*c).to_owned(), (*p).to_owned(), (*t).to_owned()))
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

#[test]
fn the_pack_is_silent_on_every_control_and_finds_exactly_the_planted_pages() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr().to_string();
    let (engine, project) = Running::start(tmp.path());
    engine.call("scope.add", &json!({"target": "127.0.0.1"}));
    let listener = engine.started.listener;

    // The pack is bundled: listed as checks with no script of the user's.
    let listed = engine.call("checks.list", &json!({})).to_string();
    for id in [
        "disclosure.server-banner",
        "disclosure.stack-trace",
        "disclosure.secret-aws-access-key",
        "disclosure.secret-private-key",
        "transport.mixed-content",
        "transport.cacheable-auth",
    ] {
        assert!(
            listed.contains(&format!("\"{id}\"")),
            "{id} is not bundled: {listed}"
        );
    }

    let count = std::cell::Cell::new(0u64);
    let fetch = |path: &str, headers: &[(&str, &str)]| -> u16 {
        count.set(count.get() + 1);
        get(listener, &origin, path, headers)
    };

    // Phase 1: the controls of every group of the section.
    assert_eq!(fetch("/app/passive/", &[]), 200);
    for c in passive::CLEAN.iter().filter(|c| c.method == "GET") {
        assert_eq!(fetch(c.path, c.request), c.status, "{}", c.key);
    }
    let status = engine.settle(count.get());
    assert_eq!(status.flows_checked, count.get(), "{status:?}");
    let clean = pack_findings(&project);
    assert!(
        clean.is_empty(),
        "the controls were reported: {:?}",
        found(&clean)
    );

    // Phase 2: every planted page of every group (the other groups' pages
    // must not trip this pack either).
    let mut markers: Vec<&str> = Vec::new();
    let mut seen = BTreeSet::new();
    for p in passive::EXPECTED.iter().filter(|p| p.method == "GET") {
        if !p.marker.is_empty() {
            markers.push(p.marker);
        }
        if seen.insert((p.path, p.request)) {
            assert_eq!(fetch(p.path, p.request), p.status, "{}", p.key);
        }
    }
    // Reflection-style rows need nothing more here; settle and read.
    let flows = count.get();
    engine.settle(flows);
    let rows = pack_findings(&project);
    assert_eq!(found(&rows), planted());
    assert_eq!(
        endpoints_of(&rows),
        catalogued(),
        "findings vs the catalogue"
    );
    details(&project, &rows, &markers);

    // Phase 3: the listing's sort links, as a crawl follows them. A listing
    // is a property of the directory: the query is not its identity.
    let listing = |rows: &[FindingRow]| {
        rows.iter()
            .filter(|f| f.check_id == "disclosure.directory-listing")
            .map(|f| f.id)
            .collect::<Vec<_>>()
    };
    let before = listing(&rows);
    assert_eq!(before.len(), 1);
    for link in ["?C=N;O=D", "?C=M;O=A", "?C=S;O=A"] {
        assert_eq!(fetch(&format!("/app/passive/files/{link}"), &[]), 200);
    }
    let flows = count.get();
    engine.settle(flows);
    let rows = pack_findings(&project);
    assert_eq!(
        listing(&rows),
        before,
        "the sort links made a second listing"
    );
    assert_eq!(endpoints_of(&rows), catalogued());
    // The one finding now cites the page and its three sort links.
    let conn = open_read(&ProjectDir::new(&project)).expect("reader");
    let evidence = findings::evidence(&conn, before[0], 100).expect("evidence");
    assert_eq!(evidence.len(), 4, "{evidence:?}");

    // Passive: the checks sent nothing (the testbed saw only our requests).
    assert_eq!(testbed.recorder().request_count(), flows);
    engine.stop();
}

/// The path a shape gives a catalogue path: no query, no trailing slash.
fn shaped(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// `(check, endpoint template)` of every finding, sorted (a multiset).
fn endpoints_of(rows: &[FindingRow]) -> Vec<(String, String)> {
    let mut out: Vec<_> = rows
        .iter()
        .map(|f| (f.check_id.clone(), f.endpoint.template.clone()))
        .collect();
    out.sort();
    out
}

/// The catalogue's rows of this pack over plain http as `(check, endpoint)`,
/// sorted: a `host_wide` row is reported at the host's root.
fn catalogued() -> Vec<(String, String)> {
    let mut out: Vec<_> = passive::EXPECTED
        .iter()
        .filter(|p| p.scheme == Scheme::Any)
        .filter(|p| FAMILIES.iter().any(|f| p.check.starts_with(f)))
        .map(|p| {
            let at = if p.host_wide {
                "/".to_owned()
            } else {
                shaped(p.path)
            };
            (p.check.to_owned(), at)
        })
        .collect();
    out.sort();
    out
}

/// The `(check, point, template)` triples the planted pages must produce.
fn planted() -> BTreeSet<(String, String, String)> {
    let fp = "response-body:<fingerprint>";
    set(&[
        // Banners are judged once per host: the host's root.
        ("disclosure.server-banner", "response-header:server", "/"),
        (
            "disclosure.x-powered-by",
            "response-header:x-powered-by",
            "/",
        ),
        (
            "disclosure.aspnet-version",
            "response-header:x-aspnet-version",
            "/",
        ),
        (
            "disclosure.stack-trace",
            "response-body:java",
            "/app/passive/disclosure/stack-trace",
        ),
        (
            "disclosure.stack-trace",
            "response-body:python",
            "/app/passive/disclosure/stack-trace",
        ),
        (
            "disclosure.internal-ip",
            "response-body:internal-ip",
            "/app/passive/disclosure/internal-ip",
        ),
        (
            "disclosure.source-map",
            "response-body:source-map",
            "/app/passive/assets/app.js",
        ),
        (
            "disclosure.source-map",
            "response-body:source-map",
            "/app/passive/assets/app.js.map",
        ),
        (
            "disclosure.directory-listing",
            "response-body:directory-listing",
            // The shape drops the trailing slash.
            "/app/passive/files",
        ),
        (
            "disclosure.secret-aws-access-key",
            fp,
            "/app/passive/disclosure/secret",
        ),
        (
            "disclosure.secret-github-token",
            fp,
            "/app/passive/disclosure/secret",
        ),
        (
            "transport.form-http",
            "response-body:form-http",
            "/app/passive/transport/login-form",
        ),
        (
            "transport.cacheable-auth",
            "response-header:cache-control",
            "/app/passive/transport/account",
        ),
        // transport.mixed-content: https only, so nothing over plain http.
    ])
}

/// What the pack decides beyond the check id, and that no secret value is in
/// any finding.
fn details(project: &Path, rows: &[FindingRow], markers: &[&str]) {
    let by = |check: &str| {
        rows.iter()
            .find(|f| f.check_id == check)
            .unwrap_or_else(|| panic!("{check}"))
    };
    let aws = by("disclosure.secret-aws-access-key");
    assert_eq!(aws.detail["kind"], "aws-access-key");
    assert_eq!(aws.detail["masked"], "AKIA****************");
    assert_eq!(aws.detail["length"], 20);
    let github = by("disclosure.secret-github-token");
    assert_eq!(github.detail["kind"], "github-token");
    assert_eq!(
        by("transport.cacheable-auth").confidence.as_str(),
        "tentative",
        "a cookie alone cannot prove the page is personal"
    );
    // A trace on an error status is firm; the ip page is firm.
    assert_eq!(by("disclosure.stack-trace").confidence.as_str(), "firm");

    // No key, token or cookie value anywhere in a finding or its evidence.
    let text = everything(project, rows);
    assert!(markers.len() >= 3, "the rows name their markers");
    for marker in markers {
        assert!(!text.contains(marker), "{marker} leaked into a finding");
    }
    assert!(!text.contains(passive::FAKE_AWS_KEY), "the AWS key leaked");
    assert!(
        !text.contains(&passive::fake_github_token()),
        "the GitHub token leaked"
    );
    assert!(!text.contains("PASSIVE-MARKER"), "a marker leaked");
}
