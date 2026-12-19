//! Lab test of the bundled lead rules
//! (`crates/teapot-lua/bundled/lead-rules.lua`) against the testbed. Owner:
//! bn-1fcx (M5, notes/m5-layout.md).
//!
//! A real engine with NO user scripts: the rules come from the binary's
//! bundled list and run in the passive follower on in-scope flows, and the
//! leads they raise are read from the project's store. Two phases:
//!
//! 1. every clean page of the testbed's passive section is fetched (the
//!    pages that do everything right: no parameter worth a look, no token
//!    in the wrong place) and the rules must raise nothing;
//! 2. then one planted request per rule, and the leads must be exactly the
//!    planted set: no value from a request or a response in any of them
//!    (no cookie, no token, no parameter value), every rule ranked by its
//!    weight, every follow-up a command the CLI grammar parses, and the
//!    testbed must have seen only our requests (a lead rule sends nothing).
//!
//! The testbed's active controls (`/app/vuln/...safe...`) are not the clean
//! set here: they are correctly hardened against a vulnerability, and carry
//! the very parameter a lead is a hint about (a file name, a redirect
//! target), so a lead on them is right: a lead is not a verdict.
//!
//! The follow-up check is strict for every command the CLI has today. The
//! commands of two M5 bones that have not landed (`fuzz start`, bn-1hcj, and
//! `scan start`, bn-8gw9) are checked against their documented grammar
//! (`PENDING`) until they exist; once the registry has one, its lines go
//! through the real parser and the pending entry fails the test, so the
//! table cannot outlive them.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::argv::Catalog;
use teapot_api::registry::{ClientKind, CollectItems, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::checks::passive::{CheckCounters, PassiveStatus};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::leads::{self as sleads, LeadQuery, LeadRow};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::catalogue;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// Values that must appear in no lead.
const SECRETS: &[&str] = &[
    "LEAD-MARKER-COOKIE-0001",
    "teapotvalue",
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0",
];

/// A token with `alg` none (header `{"alg":"none","typ":"JWT"}`, payload
/// `{"sub":"1"}`, no signature).
const NONE_TOKEN: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.";

/// The commands the CLI does not have yet and the grammar their bones
/// document (the module doc): `(command words, flags that must be there)`.
/// bn-8gw9: `scan start` landed and its lines go through the parser.
const PENDING: &[(&str, &[&str])] = &[];

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    /// `config`: more keys for `config.toml` (after `[proxy]`); `scripts`:
    /// user scripts (name, text), which need no trust.
    fn start(root: &Path, config: &str, scripts: &[(&str, &str)]) -> (Self, PathBuf) {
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

    fn counters(&self, rule: &str) -> CheckCounters {
        self.passive().checks.get(rule).cloned().unwrap_or_default()
    }

    /// Waits until `n` flows are stored and the runner has decided (and
    /// raised the leads of) every one of them.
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

/// One request through the proxy to `host`; the status code.
fn send(
    listener: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> u16 {
    let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
    let mut extra = String::new();
    for (n, v) in headers {
        let _ = write!(extra, "{n}: {v}\r\n");
    }
    if !body.is_empty() {
        let _ = write!(extra, "content-length: {}\r\n", body.len());
    }
    write!(
        stream,
        "{method} http://{host}{path} HTTP/1.1\r\nhost: {host}\r\n{extra}connection: close\r\n\r\n"
    )
    .expect("write head");
    stream.write_all(body).expect("write body");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let head = String::from_utf8_lossy(&reply);
    head.get(9..12)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("not a response: {head}"))
}

/// Every lead in the store (every state), best rank first.
/// The leads of the Lua rules (the engine's cross-flow rules, OAuth among
/// them, run in a later step of the same pass and are not this file's).
fn leads(project: &Path) -> Vec<LeadRow> {
    all_leads(project)
        .into_iter()
        .filter(|l| l.source.as_str() == "lua")
        .collect()
}

fn all_leads(project: &Path) -> Vec<LeadRow> {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    sleads::list(&conn, &LeadQuery::default()).expect("leads")
}

/// `(rule, point id)` of each lead.
fn found(rows: &[LeadRow]) -> BTreeSet<(String, String)> {
    rows.iter()
        .map(|l| {
            (
                l.rule.clone(),
                l.point.as_ref().map_or_default(|p| p.id.clone()),
            )
        })
        .collect()
}

fn set(items: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    items
        .iter()
        .map(|(r, p)| ((*r).to_owned(), (*p).to_owned()))
        .collect()
}

/// One planted request: the rule it is for, what it sends.
struct Plant {
    rule: &'static str,
    point: &'static str,
    method: &'static str,
    path: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

const fn plant(rule: &'static str, point: &'static str, path: &'static str) -> Plant {
    Plant {
        rule,
        point,
        method: "GET",
        path,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

fn planted() -> Vec<Plant> {
    let mut csrf = plant("lead.csrf", "", "/app/passive/csrf/transfer");
    csrf.method = "POST";
    csrf.headers = vec![
        (
            "Content-Type",
            "application/x-www-form-urlencoded".to_owned(),
        ),
        ("Cookie", "sid=LEAD-MARKER-COOKIE-0001".to_owned()),
    ];
    csrf.body = b"to=1&amount=2".to_vec();

    let mut upload = plant("lead.upload", "body:avatar", "/app/passive/csrf/transfer");
    upload.method = "POST";
    upload.headers = vec![(
        "Content-Type",
        "multipart/form-data; boundary=lab".to_owned(),
    )];
    upload.body = b"--lab\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.php\"\r\nContent-Type: image/png\r\n\r\nPNG\r\n--lab--\r\n".to_vec();

    let mut bearer = plant("lead.jwt", "header:authorization", "/app/vuln/index");
    bearer.headers = vec![("Authorization", format!("Bearer {NONE_TOKEN}"))];

    vec![
        plant("lead.object-id", "query:id", "/app/vuln/sqli/safe?id=1"),
        plant(
            "lead.file-param",
            "query:name",
            "/app/vuln/files/read?name=readme.txt",
        ),
        plant(
            "lead.redirect-param",
            "query:url",
            "/app/vuln/redirect/go?url=https%3A%2F%2Fexample.invalid%2F",
        ),
        plant(
            "lead.url-param",
            "query:url",
            "/app/vuln/index?url=http%3A%2F%2Fexample.invalid%2Ffeed",
        ),
        plant(
            "lead.reflection",
            "query:q",
            "/app/vuln/xss/html?q=teapotvalue",
        ),
        plant("lead.admin-path", "", "/app/vuln/administrator"),
        csrf,
        upload,
        plant(
            "lead.verbose-error",
            "",
            "/app/passive/disclosure/stack-trace",
        ),
        bearer,
        plant("lead.jwt", "", "/app/passive/jwt/alg-none"),
    ]
}

/// Rules with no testbed page: the unit tests of
/// `teapot-lua/src/check/bundled_lead_tests.rs` cover them.
const NOT_ON_THE_TESTBED: &[&str] = &["lead.graphql-introspection"];

/// The grammar check of one follow-up line: through the CLI's parser when
/// the command exists, else against what its bone documents.
fn parses(catalog: &Catalog, line: &str) {
    let rest = line
        .strip_prefix("teapot ")
        .unwrap_or_else(|| panic!("not a teapot command: {line}"));
    let words: Vec<&str> = rest.split_whitespace().take(2).collect();
    let command = words.join(" ");
    let dotted = words.join(".");
    if catalog.get(&dotted).is_some() {
        assert!(
            !PENDING.iter().any(|(c, _)| *c == command),
            "{command} exists now: take it off PENDING"
        );
        catalog
            .parse_line(rest)
            .unwrap_or_else(|e| panic!("`{line}` does not parse: {e:?}"));
        return;
    }
    let (_, flags) = PENDING
        .iter()
        .find(|(c, _)| *c == command)
        .unwrap_or_else(|| panic!("`{line}`: no such command, and it is not a pending one"));
    for flag in *flags {
        assert!(rest.contains(flag), "`{line}` lacks {flag}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario: clean pages, planted leads, then the OAuth rules in the follower"
)]
fn the_rules_are_silent_on_clean_pages_and_raise_exactly_the_planted_leads() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr().to_string();
    let (engine, project) = Running::start(tmp.path(), "", &[]);
    engine.call("scope.add", &json!({"target": "127.0.0.1"}));
    let listener = engine.started.listener;
    let count = std::cell::Cell::new(0u64);
    let fetch = |method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]| -> u16 {
        count.set(count.get() + 1);
        send(listener, &origin, method, path, headers, body)
    };

    // Phase 1: the clean pages of the passive section, with the request each
    // needs. A rule that fires here is noise.
    let mut cleans = 0u64;
    for page in catalogue::clean()
        .into_iter()
        .filter(|c| c.path.starts_with("/app/passive/"))
    {
        let sent: Vec<(&str, &str)> = page.request.to_vec();
        fetch(page.method, page.path, &sent, page.body.as_bytes());
        cleans += 1;
    }
    assert!(cleans >= 15, "the clean set is {cleans} pages");
    let phase1 = count.get();
    let status = engine.settle(phase1);
    assert_eq!(status.flows_checked, phase1, "{status:?}");
    let rows = leads(&project);
    assert!(
        rows.is_empty(),
        "a clean page raised a lead: {:?}",
        found(&rows)
    );

    // Phase 2: one planted request per rule.
    let plants = planted();
    for p in &plants {
        let headers: Vec<(&str, &str)> = p.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let status = fetch(p.method, p.path, &headers, &p.body);
        assert!(status > 0, "{}", p.path);
    }
    let flows = count.get();
    engine.settle(flows);
    let rows = leads(&project);
    let want = set(&plants.iter().map(|p| (p.rule, p.point)).collect::<Vec<_>>());
    assert_eq!(found(&rows), want);

    // Every rule of the file is accounted for: planted here, or covered by
    // the unit tests because the testbed has no page for it.
    let bundled: BTreeSet<String> = engine
        .started
        .engine
        .lua
        .scripts()
        .scripts
        .iter()
        .flat_map(|s| s.registrations.leads.iter().map(|r| r.id.clone()))
        .collect();
    let covered: BTreeSet<String> = plants
        .iter()
        .map(|p| p.rule.to_owned())
        .chain(NOT_ON_THE_TESTBED.iter().map(|r| (*r).to_owned()))
        .collect();
    assert_eq!(bundled, covered);

    // Each lead: weight, source, no value, a follow-up that parses.
    let catalog = Catalog::new(teapot_api::commands::all().expect("valid"), Vec::new())
        .expect("the catalog builds");
    let everything = serde_json::to_string(&rows).expect("rows");
    for secret in SECRETS {
        assert!(!everything.contains(secret), "{secret} is in a lead");
    }
    for row in &rows {
        assert_eq!(row.source.as_str(), "lua", "{}", row.rule);
        assert_eq!(row.state.as_str(), "open", "{}", row.rule);
        assert!((1..=10).contains(&row.weight), "{}", row.rule);
        assert_eq!(row.seen, 1, "{}: raised once per flow", row.rule);
        let follow_up = row
            .follow_up
            .as_deref()
            .unwrap_or_else(|| panic!("{} has no follow-up", row.rule));
        parses(&catalog, follow_up);
        assert!(
            !follow_up.contains(&origin) || follow_up.contains("host:"),
            "{follow_up}"
        );
    }

    // Ranked by what they are worth: the rarer, more telling signal first.
    let rank = |rule: &str| {
        rows.iter()
            .find(|l| l.rule == rule)
            .unwrap_or_else(|| panic!("{rule}"))
            .rank
    };
    assert!(rank("lead.file-param") > rank("lead.reflection"));
    assert!(rank("lead.redirect-param") > rank("lead.csrf"));
    assert_eq!(
        rows.first().map(|l| l.weight),
        Some(7),
        "a weight 7 lead is first"
    );

    // Health: every rule ran, none failed, nothing was quarantined.
    for p in &plants {
        let c = engine.counters(p.rule);
        assert!(c.ok >= 1 && c.failures == 0, "{}: {c:?}", p.rule);
        assert_eq!(c.skipped, 0, "{}", p.rule);
    }

    // Passive: the rules sent nothing (the testbed saw only our requests).
    assert_eq!(testbed.recorder().request_count(), flows);

    oauth_runs_in_the_follower(
        &engine,
        &project,
        &catalog,
        |path| fetch("GET", path, &[], b""),
        &count,
    );
    engine.stop();
}

/// bn-33mr9: the passive follower runs the OAuth rules too. An authorization
/// request without state is one engine lead (the Lua rule that judged it
/// alone is retired).
fn oauth_runs_in_the_follower(
    engine: &Running,
    project: &Path,
    catalog: &Catalog,
    get: impl Fn(&str) -> u16,
    count: &std::cell::Cell<u64>,
) {
    assert!(
        !all_leads(project)
            .iter()
            .any(|l| l.rule.starts_with("oauth.")),
        "nothing planted was an OAuth flow"
    );
    get(
        "/app/vuln/index?response_type=code&client_id=lab&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcb",
    );
    engine.settle(count.get());
    let deadline = Instant::now() + GUARD;
    let oauth = loop {
        let rows: Vec<LeadRow> = all_leads(project)
            .into_iter()
            .filter(|l| l.rule.starts_with("oauth."))
            .collect();
        if !rows.is_empty() {
            break rows;
        }
        assert!(Instant::now() < deadline, "no OAuth lead was raised");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(found(&oauth), set(&[("oauth.no-state", "query:state")]));
    assert_eq!(oauth[0].source.as_str(), "cross");
    parses(catalog, oauth[0].follow_up.as_deref().expect("a follow-up"));
}

/// A user script of three lead rules: one that raises an error on every
/// flow, one that tries to send, one that raises a lead on every flow.
const USER_RULES: &str = r#"local t = require("teapot")
t.lead{
  id = "lab.broken", title = "Errors every flow", weight = 3,
  run = function(flow) error("always") end,
}
t.lead{
  id = "lab.sender", title = "Sends from a lead rule", weight = 3,
  run = function(flow)
    t.http.send{ method = "GET", url = "http://127.0.0.1:9/from-a-lead-rule" }
  end,
}
t.lead{
  id = "lab.fine", title = "Seen on every flow", weight = 3,
  follow_up = "teapot flows show {flow}",
  run = function(flow)
    return { detail = "seen", point = "query:n" }
  end,
}
"#;

#[test]
fn a_lead_rule_that_fails_is_quarantined_alone_and_sends_nothing() {
    const FLOWS: u64 = 12;
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr().to_string();
    let (engine, project) = Running::start(
        tmp.path(),
        "\n[lua]\ndisable-after-failures = 3\n",
        &[("user-rules", USER_RULES)],
    );
    engine.call("scope.add", &json!({"target": "127.0.0.1"}));
    for _ in 0..FLOWS {
        assert_eq!(
            send(
                engine.started.listener,
                &origin,
                "GET",
                "/app/passive/clean/headers?n=tea",
                &[],
                b""
            ),
            200
        );
    }
    engine.settle(FLOWS);

    // The rule that errors is called three times, then skipped; so is the
    // one that tries to send (its `not-in-passive` is a failure too).
    for rule in ["lab.broken", "lab.sender"] {
        let c = engine.counters(rule);
        assert_eq!((c.ok, c.failures), (0, 3), "{rule}: {c:?}");
        assert_eq!(c.skipped, FLOWS - 3, "{rule}: {c:?}");
    }
    assert_eq!(engine.counters("lab.sender").not_in_passive, 3);
    // The others go on, bundled and user, on every flow.
    let fine = engine.counters("lab.fine");
    assert_eq!((fine.ok, fine.failures, fine.skipped), (FLOWS, 0, 0));
    for rule in ["lead.object-id", "lead.csrf", "lead.reflection"] {
        let c = engine.counters(rule);
        assert_eq!((c.ok, c.failures, c.skipped), (FLOWS, 0, 0), "{rule}");
    }
    // One lead, raised again on each flow, not twelve rows.
    let rows = leads(&project);
    assert_eq!(found(&rows), set(&[("lab.fine", "query:n")]));
    assert_eq!(rows[0].seen, FLOWS);
    assert_eq!(rows[0].follow_up.as_deref(), Some("teapot flows show 1"));
    assert_eq!(rows[0].weight, 3);
    // No byte at any peer: the testbed saw only our requests, and port 9
    // (where the sender pointed) is not ours to look at, but the rule never
    // got past the refusal.
    assert_eq!(testbed.recorder().request_count(), FLOWS);
    engine.stop();
}
