//! The false-positive suite (plan 9.2, 9.4, 12, 14). Owner: bn-nrr8 (M5,
//! notes/m5-layout.md).
//!
//! A real engine (`engine::run`, as the `active_*.rs` lab files run it) with
//! every bundled check, traffic through its proxy to the testbed on
//! loopback, commands over the control socket, findings read from the
//! project's store. The cases:
//!
//! 1. Every clean control of the testbed's catalogue (`catalogue::clean()`,
//!    enumerated, never a hand list), fetched through the proxy in catalogue
//!    order (the passive checks judge them live) and scanned at `thorough`
//!    with every active check and `--methods all`: zero findings, zero check
//!    errors, every control planned and scanned, every active check sent
//!    requests and every passive check was called with no failure. Each
//!    control is its own testbed listener and its own scan (the `SameSite`
//!    pair shares one), all side by side over engines of
//!    [`UNITS_PER_ENGINE`], so the slowest control bounds the test: the
//!    constant 400 ms page, about 54 timing sends one after another on its
//!    host's exclusive lane (some 22 s) and the rest of its scan.
//! 2. The jittery endpoint (`/app/race/jitter`) over 100 lab seeds with the
//!    checks that use `ctx:timing`: zero timing findings. A seed is the
//!    jitter sequence (`POST /app/_race/jitter?seed=S`, the seeds of
//!    `scan_timing.rs`), asserted back from the testbed before each scan
//!    (the seed guard: a loop that silently tests one sequence fails), and
//!    every assertion names its seed. Scans run on real time, so all the
//!    seeds of a test run at once: each seed is its own testbed listener (the
//!    testbed keeps a jitter lane per `Host`, the engine a timing lane per
//!    host and port), over engines of [`SEEDS_PER_ENGINE`] (each engine runs
//!    its checks on one Lua thread); the seeds are split over
//!    [`JITTER_SHARDS`] tests. Replay one seed `s` by calling
//!    [`jitter_seeds`] with `s..s + 1`.
//! 3. The section's challenge switched on part-way through a scan of
//!    `/app/vuln/` (`POST /app/_waf?from=PATH`, at an endpoint chosen from
//!    a dry run's plan order; the section without its real-delay endpoints,
//!    the timing cases and the constant-delay control, which cases 5 and 1
//!    scan): no finding cites a challenged flow, the host
//!    is stopped after three challenges in a row (`challenge::HostBlocks`,
//!    `[challenge] host-limit`, 3 by default), and the findings are exactly
//!    the catalogue's rows of the endpoints planned before the switch, in
//!    plan order. The end state: the job is `completed`, not complete,
//!    `incomplete: "blocked-endpoints"`, `blocked_hosts: ["127.0.0.1"]`,
//!    each endpoint before the switch `done` and each from it on `blocked`.
//! 4. The controls whose answers change on every request (a token, a nonce,
//!    a stamp): no finding from any check, and the differential and
//!    reflection checks did run there.
//! 5. A thorough scan of the whole `/app/vuln/` section: exactly the
//!    catalogue's active rows, as a set of (check, method, path, point).
//!    Each sub-directory of the section is its own host and its own scan,
//!    side by side (one host is about 90 s of real waits). The bound is the
//!    constant-delay control's host: 76 sends at 400 ms, one after another.
//! 6. A session cookie set with `SameSite=Lax` on an earlier page covers a
//!    later form page whose request only sends it; one set with no
//!    `SameSite` gives the tentative `csrf.form-no-token` on the later page.
//!
//! Only hang guards wait (rule 11); nothing asserts on how fast this machine
//! is.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_engine::checks::passive::PassiveStatus;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::OpValue;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_testbed::catalogue;
use teapot_testbed::endpoints::app::active;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(120);

/// The scans' budgets: far above what any scan here sends, so a budget
/// never ends one.
const MAX_REQUESTS: u64 = 1_000_000;
const MAX_TIME_SECS: u64 = 3_600;

/// The built-in check that needs `--sessions` and session-owned flows; no
/// scan here names sessions, so it never runs (its own clean cases are in
/// `authz_compare.rs` and the check's unit tests).
const NEEDS_SESSIONS: &str = "authz.idor";

/// The checks that use `ctx:timing` (`timing = true`).
const TIMING_CHECKS: &[&str] = &["sqli.time", "cmdi.time"];

/// The controls whose answers change on every request, by catalogue key.
const ROTATING: &[&str] = &["control-rotating", "control-sqli-token", "record"];

/// The 100 lab seeds of case 2, in this many tests of equal size.
const JITTER_SEEDS: u64 = 100;
const JITTER_SHARDS: u64 = 2;
/// The seeds one engine of case 2 scans at once.
const SEEDS_PER_ENGINE: usize = 5;

// ---- The harness -----------------------------------------------------------------

/// One request as a catalogue row gives it.
#[derive(Clone, Debug)]
struct Ask {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Ask {
    fn clean(c: &catalogue::Clean) -> Self {
        Self {
            method: c.method.to_owned(),
            target: c.path.to_owned(),
            headers: c
                .request
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            body: c.body.to_owned(),
        }
    }

    fn req(method: &str, r: &active::Req) -> Self {
        let mut headers: Vec<(String, String)> = r
            .headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        if !r.content_type.is_empty() {
            headers.push(("Content-Type".to_owned(), r.content_type.to_owned()));
        }
        Self {
            method: method.to_owned(),
            target: r.target.to_owned(),
            headers,
            body: r.body.to_owned(),
        }
    }

    fn get(target: &str) -> Self {
        Self {
            method: "GET".to_owned(),
            target: target.to_owned(),
            headers: Vec::new(),
            body: String::new(),
        }
    }

    /// The path without its query.
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or(&self.target)
    }
}

struct Lab {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    testbed: Testbed,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Lab {
    fn start() -> Self {
        Self::start_with_config("")
    }

    fn start_with_config(extra: &str) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            // The scans here send thousands of requests, one after another:
            // the per-host job rate at its maximum (`[jobs] rate`, default 10
            // a second), and a commit at most 1 ms after a record (`[writer]
            // batch-ms`, default 50; every scan send waits for its flow).
            // bn-1b46: one endpoint pipeline at a time, so the suite reads
            // what the scan did in plan order: the challenge switched part
            // way through stops the host after exactly three blocked
            // answers, and no endpoint after it is touched. The overlapped
            // run's own bound (`[jobs] concurrency` pipelines at once, at
            // most `concurrency - 1` requests completing after the third
            // blocked answer) is `scan.rs`'s test.
            format!(
                "[proxy]\nport = 0\nworkers = 2\n\n[jobs]\nrate = 1000\nconcurrency = 1\n\n[writer]\nbatch-ms = 1\n{extra}"
            ),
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
        let started = match rx.recv_timeout(GUARD) {
            Ok(started) => started,
            Err(error) => {
                let result = thread.join().expect("engine thread");
                panic!("engine did not start ({error}): {result:?}");
            }
        };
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
            .unwrap_or_else(|e| panic!("{command} {args}: {e:?}"))
            .value
    }

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |row| row.get::<_, i64>(0))
            .expect(sql)
    }

    /// Every row of `sql`, each column as text (an integer as its digits,
    /// NULL as "").
    fn rows(&self, sql: &str) -> Vec<Vec<String>> {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        let mut stmt = conn.prepare(sql).expect(sql);
        let n = stmt.column_count();
        stmt.query_map([], |row| {
            (0..n)
                .map(|i| {
                    row.get::<_, Option<String>>(i)
                        .or_else(|_| {
                            row.get::<_, Option<i64>>(i)
                                .map(|v| v.map(|v| v.to_string()))
                        })
                        .map(Option::unwrap_or_default)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .expect(sql)
        .collect::<Result<Vec<_>, _>>()
        .expect(sql)
    }

    /// Sends `ask` through the proxy and waits until its flow is stored
    /// with a response: the flow.
    fn send(&self, ask: &Ask) -> FlowId {
        self.send_to(self.testbed.http_addr(), ask)
    }

    /// As [`Self::send`], to the testbed listening at `origin`.
    fn send_to(&self, origin: SocketAddr, ask: &Ask) -> FlowId {
        let before = self.query("SELECT coalesce(max(id), 0) FROM flows");
        let mut stream = TcpStream::connect(self.started.listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        let mut head = format!(
            "{} http://{origin}{} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n",
            ask.method, ask.target
        );
        for (n, v) in &ask.headers {
            write!(head, "{n}: {v}\r\n").expect("a string");
        }
        if ask.method != "GET" && ask.method != "HEAD" {
            write!(head, "content-length: {}\r\n", ask.body.len()).expect("a string");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).expect("write head");
        stream.write_all(ask.body.as_bytes()).expect("write body");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 "), "{ask:?}");
        let deadline = Instant::now() + GUARD;
        loop {
            let id = self.query(&format!(
                "SELECT coalesce(min(id), 0) FROM flows WHERE id > {before}"
            ));
            let flow = FlowId(u64::try_from(id).expect("flow id"));
            if id > 0
                && matches!(
                    flows::get(&*self.started.engine, flow),
                    Ok(OpValue::Flow(snapshot)) if snapshot.flow.response.is_some()
                )
            {
                return flow;
            }
            assert!(
                Instant::now() < deadline,
                "{ask:?}: the flow was never stored"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// `ask` straight to the testbed (not through the proxy): the answer's
    /// body.
    fn raw(&self, ask: &Ask) -> String {
        let mut stream = TcpStream::connect(self.testbed.http_addr()).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        let mut head = format!(
            "{} {} HTTP/1.1\r\nhost: testbed\r\nconnection: close\r\ncontent-length: {}\r\n",
            ask.method,
            ask.target,
            ask.body.len()
        );
        for (n, v) in &ask.headers {
            write!(head, "{n}: {v}\r\n").expect("a string");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).expect("write head");
        stream.write_all(ask.body.as_bytes()).expect("write body");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        let text = String::from_utf8_lossy(&reply).into_owned();
        text.split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned())
    }

    /// One request straight to the testbed (its test-only switches): the
    /// JSON answer.
    fn testbed(&self, method: &str, target: &str) -> Value {
        testbed_at(self.testbed.http_addr(), method, target)
    }

    fn passive(&self) -> PassiveStatus {
        self.started.engine.passive.status()
    }

    /// Waits until the passive runner has decided every stored flow.
    fn settle(&self) -> PassiveStatus {
        let newest =
            u64::try_from(self.query("SELECT coalesce(max(id), 0) FROM flows")).expect("an id");
        let deadline = Instant::now() + GUARD;
        loop {
            let s = self.passive();
            if s.newest >= newest && s.decided >= s.newest && s.watermark >= s.newest {
                return s;
            }
            assert!(
                Instant::now() < deadline,
                "the runner never caught up: {s:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `scan.start` with `args` over the defaults of this file (thorough,
    /// every method, a budget no scan here reaches, waited for).
    fn scan(&self, args: &Value) -> Value {
        scan_on(&self.started.control_socket, args)
    }

    /// The checks the scan `job` ran, from its `endpoint_tests` rows: per
    /// check id, (work items, requests sent, work items that ended on an
    /// error).
    fn work(&self, job: u64) -> BTreeMap<String, (u64, u64, u64)> {
        self.rows(&format!(
            "SELECT json_extract(detail, '$.check'), count(*), \
             coalesce(sum(json_extract(detail, '$.sent')), 0), \
             sum(json_extract(detail, '$.error') IS NOT NULL) \
             FROM endpoint_tests WHERE job = {job} AND kind = 'scanned' GROUP BY 1"
        ))
        .into_iter()
        .map(|r| {
            let n = |s: &str| s.parse::<u64>().unwrap_or(0);
            (r[0].clone(), (n(&r[1]), n(&r[2]), n(&r[3])))
        })
        .collect()
    }

    /// Every finding as (check, method, template, point id), with the row
    /// as a description for messages.
    fn findings(&self) -> Vec<(String, String, String, String, String)> {
        self.rows(
            "SELECT check_id, method, template, coalesce(point_id, ''), \
             id || ' ' || check_id || ' ' || method || ' ' || template || ' ' || \
             coalesce(point_id, '-') || ' ' || confidence || ' ' || source \
             FROM findings ORDER BY id",
        )
        .into_iter()
        .map(|r| {
            (
                r[0].clone(),
                r[1].clone(),
                r[2].clone(),
                r[3].clone(),
                r[4].clone(),
            )
        })
        .collect()
    }

    /// The ids of the bundled and built-in checks of `kind`.
    fn check_ids(&self, kind: &str) -> BTreeSet<String> {
        let listed = self.ok("checks.list", &json!({}));
        // The rows themselves (the CLI wraps them in `checks`).
        let rows = listed
            .as_array()
            .or_else(|| listed["checks"].as_array())
            .unwrap_or_else(|| panic!("checks.list: {listed}"));
        rows.iter()
            .filter(|c| c["kind"] == kind)
            .filter(|c| c["source"] != "user" && c["source"] != "project")
            // bn-3bhm: the second-order checks run only with `--stored`,
            // which this scan does not ask for.
            .filter(|c| c["stored"] != true)
            // bn-283t: the blind checks need an `[oob]` server, which this
            // lab does not name (`crates/teapot/tests/cli/oob_blind.rs`).
            .filter(|c| c["oob"] != true)
            .filter_map(|c| c["id"].as_str().map(str::to_owned))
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

/// One request straight to the testbed at `origin` (its test-only
/// switches), with that listener's own `Host` (the jitter's lane): the JSON
/// answer.
fn testbed_at(origin: SocketAddr, method: &str, target: &str) -> Value {
    let mut stream = TcpStream::connect(origin).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    write!(
    stream,
    "{method} {target} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    )

    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let text = String::from_utf8_lossy(&reply);
    let (head, body) = text.split_once("\r\n\r\n").expect("a head");
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "{method} {target}: {head}"
    );
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{target}: {e}: {body}"))
}

/// `scan.start` over the control socket at `socket` with `args` over the
/// defaults of this file (thorough, every method, a budget no scan here
/// reaches, waited for): the report. A free function, so scans of several
/// hosts can run side by side on threads.
fn scan_on(socket: &Path, args: &Value) -> Value {
    let mut all = json!({
        "profile": "thorough", "methods": "all", "wait": true,
        "max_requests": MAX_REQUESTS, "max_time": MAX_TIME_SECS,
    });
    for (k, v) in args.as_object().expect("an object") {
        all[k] = v.clone();
    }
    let mut conn = Connection::connect(
        socket,
        &Hello::new(ClientKind::Cli, None),
        &ClientConfig::default(),
    )
    .expect("control socket");
    conn.call(
        "scan.start",
        &all,
        Confirmation::Yes,
        &mut CollectItems::default(),
    )
    .unwrap_or_else(|e| panic!("scan.start {all}: {e:?}"))
    .value
}

/// A scan of each of `hosts` (every flow under it), all at once, one
/// thread each: the reports, in the order of `hosts`.
fn scan_side_by_side<'a>(lab: &Lab, hosts: impl Iterator<Item = &'a Testbed>) -> Vec<Value> {
    let args: Vec<Value> = hosts
        .map(|h| json!({ "target": prefix(h.http_addr()) }))
        .collect();
    scans_side_by_side(lab, &args)
}

/// A scan for each of `args` (over this file's defaults), all at once, one
/// thread each: the reports, in the order of `args`.
fn scans_side_by_side(lab: &Lab, args: &[Value]) -> Vec<Value> {
    let socket = &lab.started.control_socket;
    std::thread::scope(|s| {
        #[allow(clippy::needless_collect)] // every scan must start before the first join
        let running: Vec<_> = args
            .iter()
            .map(|a| s.spawn(move || scan_on(socket, a)))
            .collect();
        running
            .into_iter()
            .map(|t| t.join().expect("a scan thread"))
            .collect()
    })
}

/// The URL prefix of the testbed at `origin`: a scan target that selects
/// that host's flows only.
fn prefix(origin: SocketAddr) -> String {
    format!("http://{origin}/")
}

// ---- 1. Every clean control at thorough ------------------------------------------------

/// Clean controls that must share a host, by catalogue key: the later page
/// is clean because of what the earlier one set there (the `SameSite` pair).
const SAME_HOST: &[&[&str]] = &[&["clean-session-lax", "clean-csrf-later"]];

/// The cookie controls case 1 leaves out: over the plain-http fetch a cover
/// cookie carries no `Secure` (a browser ignores one that arrives over http),
/// so `cookies.no-secure` rightly reports it. The `SameSite` test below runs
/// them against exactly that finding.
const HTTP_COOKIE_CONTROLS: &[&str] = &[
    "clean-csrf-samesite",
    "clean-session-lax",
    "clean-csrf-later",
];

/// The hosts of case 1 each engine scans side by side (an engine runs
/// every active check on its one Lua check thread).
const UNITS_PER_ENGINE: usize = 7;

/// The catalogue's clean controls as case 1 scans them: one host each, in
/// catalogue order, but a [`SAME_HOST`] group is one host. Each is fetched
/// to and scanned on its own testbed listener, so the slowest control (the
/// constant 400 ms page) bounds the test, not the sum of them.
fn clean_units() -> Vec<Vec<&'static catalogue::Clean>> {
    let mut units: Vec<Vec<&'static catalogue::Clean>> = Vec::new();
    for c in catalogue::clean() {
        if HTTP_COOKIE_CONTROLS.contains(&c.key) {
            continue;
        }
        let group = SAME_HOST.iter().find(|g| g.contains(&c.key));
        let joined = group.and_then(|g| {
            units
                .iter_mut()
                .find(|u| u.iter().any(|d| g.contains(&d.key)))
        });
        match joined {
            Some(unit) => unit.push(c),
            None => units.push(vec![c]),
        }
    }
    units
}

#[test]
fn the_units_are_the_whole_catalogue_of_clean_controls_in_order() {
    let flat: Vec<&str> = clean_units().iter().flatten().map(|c| c.key).collect();
    let chain: Vec<&str> = catalogue::clean()
        .iter()
        .map(|c| c.key)
        .filter(|k| !HTTP_COOKIE_CONTROLS.contains(k))
        .collect();
    assert_eq!(flat, chain, "every clean control once, in catalogue order");
    for key in HTTP_COOKIE_CONTROLS {
        assert!(
            catalogue::clean().iter().any(|c| c.key == *key),
            "{key} is no longer a clean control"
        );
    }
}

/// What one engine of case 1 saw.
struct CleanRun {
    /// Each control with its flow, by unit.
    visited: Vec<Vec<(&'static catalogue::Clean, FlowId)>>,
    /// Each unit's scan report.
    reports: Vec<Value>,
    findings: Vec<(String, String, String, String, String)>,
    /// Active work by check: (items, sent, errors).
    work: BTreeMap<String, (u64, u64, u64)>,
    passive: PassiveStatus,
    active_ids: BTreeSet<String>,
    passive_ids: BTreeSet<String>,
}

/// `units` on one engine: each fetched through the proxy (the passive
/// checks judge it live, in catalogue order) to its own listener, then
/// every unit's scan side by side.
fn clean_on_one_engine(units: &[Vec<&'static catalogue::Clean>]) -> CleanRun {
    let lab = Lab::start();
    let hosts: Vec<Testbed> = units
        .iter()
        .map(|_| Testbed::start().expect("testbed"))
        .collect();
    let visited: Vec<Vec<(&'static catalogue::Clean, FlowId)>> = units
        .iter()
        .zip(&hosts)
        .map(|(unit, h)| {
            unit.iter()
                .map(|c| (*c, lab.send_to(h.http_addr(), &Ask::clean(c))))
                .collect()
        })
        .collect();
    let passive = lab.settle();
    let reports = scan_side_by_side(&lab, hosts.iter());
    let mut work: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    for report in &reports {
        for (check, (items, sent, errors)) in lab.work(report["job"].as_u64().expect("job")) {
            let w = work.entry(check).or_default();
            *w = (w.0 + items, w.1 + sent, w.2 + errors);
        }
    }
    let run = CleanRun {
        visited,
        reports,
        findings: lab.findings(),
        work,
        passive,
        active_ids: lab.check_ids("active"),
        passive_ids: lab.check_ids("passive"),
    };
    lab.stop();
    run
}

#[test]
fn every_clean_control_at_thorough_reports_nothing_and_every_check_did_work() {
    let units = clean_units();
    let runs: Vec<CleanRun> = std::thread::scope(|s| {
        #[allow(clippy::needless_collect)] // every engine must start before the first join
        let running: Vec<_> = units
            .chunks(UNITS_PER_ENGINE)
            .map(|chunk| s.spawn(move || clean_on_one_engine(chunk)))
            .collect();
        running
            .into_iter()
            .map(|t| t.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    });

    let mut visited = 0;
    let mut work: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut calls: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for run in &runs {
        for (unit, report) in run.visited.iter().zip(&run.reports) {
            let keys: Vec<&str> = unit.iter().map(|(c, _)| c.key).collect();
            assert_eq!(report["state"], "completed", "{keys:?}: {report:#}");
            assert_eq!(report["complete"], true, "{keys:?}: {report:#}");
            assert_eq!(report["findings"]["reported"], 0, "{keys:?}: {report:#}");
            assert_eq!(
                report["progress"]["check_errors"], 0,
                "{keys:?}: {report:#}"
            );
            assert_eq!(report["errors"], 0, "{keys:?}: {report:#}");
            // Every control is an endpoint of its own (no shape merges
            // two), and it was scanned.
            let endpoints = report["endpoints"].as_array().expect("endpoints");
            for (c, flow) in unit {
                let scanned = endpoints
                    .iter()
                    .find(|e| e["flow"].as_u64() == Some(flow.0))
                    .unwrap_or_else(|| panic!("{}: not planned: {report:#}", c.key));
                assert_eq!(scanned["state"], "done", "{}: {scanned:#}", c.key);
                assert!(scanned["ran"].as_u64() > Some(0), "{}: {scanned:#}", c.key);
            }
            assert_eq!(endpoints.len(), unit.len(), "{keys:?}: {report:#}");
            visited += unit.len();
        }
        // No finding at all, active or passive.
        assert_eq!(run.findings, Vec::new());
        let flows: usize = run.visited.iter().map(Vec::len).sum();
        assert_eq!(run.passive.flows_checked, flows as u64, "{:?}", run.passive);
        for (check, (items, sent, errors)) in &run.work {
            let w = work.entry(check.clone()).or_default();
            *w = (w.0 + items, w.1 + sent, w.2 + errors);
        }
        for (check, c) in &run.passive.checks {
            let n = calls.entry(check.clone()).or_default();
            *n = (n.0 + c.calls, n.1 + c.failures);
        }
    }
    assert_eq!(visited, clean_units().iter().map(Vec::len).sum::<usize>());

    // Every active check did work: requests sent at some point, none of
    // its runs ended on an error (authz.idor needs sessions: planned, not
    // run).
    let active_ids = &runs[0].active_ids;
    assert!(
        active_ids.len() >= active::ACTIVE_CHECK_IDS.len(),
        "{active_ids:?}"
    );
    for id in active_ids {
        if id == NEEDS_SESSIONS {
            assert!(
                !work.contains_key(id),
                "{id} ran without sessions: {work:?}"
            );
            continue;
        }
        let (items, sent, errors) = work.get(id).copied().unwrap_or_default();
        assert!(items > 0 && sent > 0, "{id} did no work: {work:#?}");
        assert_eq!(errors, 0, "{id}: {work:#?}");
    }
    // Every passive check was called on the controls, and none failed.
    let passive_ids = &runs[0].passive_ids;
    assert!(!passive_ids.is_empty());
    for id in passive_ids {
        let (n, failures) = calls.get(id).copied().unwrap_or_default();
        assert!(n > 0, "{id} was never called: {calls:#?}");
        assert_eq!(failures, 0, "{id}: {calls:#?}");
    }
    eprintln!(
        "clean suite: {visited} controls, {} hosts, {} engines; active work (items, sent): {:?}",
        units.len(),
        runs.len(),
        work.iter()
            .map(|(k, (i, s, _))| format!("{k} {i}/{s}"))
            .collect::<Vec<_>>()
    );
}

// ---- 2. The jittery endpoint over 100 seeds ----------------------------------------------

/// Scans the jittery endpoint once per lab seed in `seeds` with the timing
/// checks, all seeds at once: never a finding. The seeds are split over
/// engines of [`SEEDS_PER_ENGINE`] each, side by side (an engine runs every
/// active check on its one Lua check thread, so more scans in one engine
/// take turns there). Replays one seed: `jitter_seeds(s..s + 1)`.
fn jitter_seeds(seeds: Range<u64>) {
    let seeds: Vec<u64> = seeds.collect();
    std::thread::scope(|s| {
        #[allow(clippy::needless_collect)] // every engine must start before the first join
        let running: Vec<_> = seeds
            .chunks(SEEDS_PER_ENGINE)
            .map(|chunk| s.spawn(move || jitter_on_one_engine(chunk)))
            .collect();
        for t in running {
            if let Err(panic) = t.join() {
                std::panic::resume_unwind(panic);
            }
        }
    });
}

/// The seeds in `seeds` on one engine: each has its own testbed listener,
/// so its own jitter lane in the testbed (the lane is the request's `Host`)
/// and its own timing lane in the engine (a host is scheme, name and port).
fn jitter_on_one_engine(seeds: &[u64]) {
    let lab = Lab::start();
    let listeners: Vec<Testbed> = seeds
        .iter()
        .map(|_| Testbed::start().expect("testbed"))
        .collect();
    let hosts: Vec<SocketAddr> = listeners.iter().map(Testbed::http_addr).collect();
    let checks = TIMING_CHECKS.join(",");
    let mut args = Vec::new();
    for (&seed, &host) in seeds.iter().zip(&hosts) {
        let flow = lab.send_to(host, &Ask::get("/app/race/jitter?q=1"));
        // The seed guard: this listener's lane runs this seed's sequence
        // from its start.
        let seeded = testbed_at(host, "POST", &format!("/app/_race/jitter?seed={seed}"));
        assert_eq!(seeded["lab_seed"], seed, "seed {seed}: {seeded}");
        let status = testbed_at(host, "GET", "/app/_race/jitter");
        assert_eq!(
            (&status["lab_seed"], &status["next"]),
            (&json!(seed), &json!(0)),
            "seed {seed}: {status}"
        );
        args.push(json!({
            "target": flow.0.to_string(), "checks": checks, "points": "query",
        }));
    }
    let reports = scans_side_by_side(&lab, &args);
    for ((&seed, &host), report) in seeds.iter().zip(&hosts).zip(&reports) {
        assert_eq!(report["state"], "completed", "seed {seed}: {report:#}");
        assert_eq!(report["findings"]["reported"], 0, "seed {seed}: {report:#}");
        assert_eq!(
            report["progress"]["check_errors"], 0,
            "seed {seed}: {report:#}"
        );
        // The scan's requests drew this seed's delays, every one of them.
        let after = testbed_at(host, "GET", "/app/_race/jitter");
        assert_eq!(after["lab_seed"], seed, "seed {seed}: {after}");
        assert_eq!(
            after["next"], report["sent"],
            "seed {seed}: {after} {report:#}"
        );
        // Both timing checks ran there.
        let work = lab.work(report["job"].as_u64().expect("job"));
        for check in TIMING_CHECKS {
            let (_, sent, errors) = work.get(*check).copied().unwrap_or_default();
            assert!(sent > 0, "seed {seed}: {check} sent nothing: {work:?}");
            assert_eq!(errors, 0, "seed {seed}: {check}");
        }
    }
    assert_eq!(
        lab.query("SELECT count(*) FROM findings"),
        0,
        "seeds {seeds:?}"
    );
    lab.stop();
}

/// One test per shard of the 100 seeds (each shard's seeds run at once);
/// the shards' count is checked.
macro_rules! jitter_shards {
    ($($k:literal $name:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let per = JITTER_SEEDS / JITTER_SHARDS;
                jitter_seeds($k * per..($k + 1) * per);
            }
        )*
        const SHARDS_WRITTEN: &[u64] = &[$($k),*];
    };
}

jitter_shards!(
    0 the_jitter_gives_no_timing_finding_seeds_00_to_49,
    1 the_jitter_gives_no_timing_finding_seeds_50_to_99,
);

#[test]
fn the_jitter_shards_cover_the_hundred_seeds_once() {
    assert_eq!(JITTER_SEEDS % JITTER_SHARDS, 0);
    let shards: Vec<u64> = (0..JITTER_SHARDS).collect();
    assert_eq!(SHARDS_WRITTEN, shards.as_slice());
}

// ---- 4. Rotating tokens ------------------------------------------------------------

/// The checks that compare a payload's answer with the baseline's: each
/// must send there.
const COMPARING: &[&str] = &["sqli.boolean", "sqli.error"];
/// The checks that look for what a payload made in the answer: each must
/// run there (`xss.reflected` sends only the payloads whose characters the
/// probe saw come back raw, so on a page that escapes them it judges from
/// the probe and sends nothing, by design).
const REFLECTING: &[&str] = &["xss.reflected", "ssti.arith"];

#[test]
fn rotating_tokens_give_no_differential_or_reflected_finding() {
    let lab = Lab::start();
    let rows: Vec<&catalogue::Clean> = ROTATING
        .iter()
        .map(|k| {
            catalogue::clean()
                .into_iter()
                .find(|c| c.key == *k)
                .unwrap_or_else(|| panic!("{k} is no longer a clean control"))
        })
        .collect();
    let flows: Vec<FlowId> = rows.iter().map(|c| lab.send(&Ask::clean(c))).collect();
    // The answers do rotate: the same request twice, two bodies.
    for c in &rows {
        let ask = Ask::clean(c);
        assert_ne!(lab.raw(&ask), lab.raw(&ask), "{}", c.key);
    }
    lab.settle();
    for (c, flow) in rows.iter().zip(&flows) {
        let report = lab.scan(&json!({"target": flow.0.to_string()}));
        assert_eq!(report["state"], "completed", "{}: {report:#}", c.key);
        assert_eq!(report["findings"]["reported"], 0, "{}: {report:#}", c.key);
        assert_eq!(
            report["progress"]["check_errors"], 0,
            "{}: {report:#}",
            c.key
        );
        let work = lab.work(report["job"].as_u64().expect("job"));
        for check in COMPARING.iter().chain(REFLECTING) {
            let (items, sent, errors) = work.get(*check).copied().unwrap_or_default();
            assert!(items > 0, "{}: {check} did not run: {work:?}", c.key);
            assert_eq!(errors, 0, "{}: {check}: {work:?}", c.key);
            if COMPARING.contains(check) {
                assert!(sent > 0, "{}: {check} sent nothing: {work:?}", c.key);
            }
        }
    }
    assert_eq!(lab.findings(), Vec::new());
    lab.stop();
}

// ---- 6. SameSite remembered across pages ----------------------------------------------

fn clean_row(key: &str) -> &'static catalogue::Clean {
    catalogue::clean()
        .into_iter()
        .find(|c| c.key == key)
        .unwrap_or_else(|| panic!("no clean control {key}"))
}

fn planted_row(key: &str) -> &'static catalogue::Planted {
    catalogue::expected()
        .into_iter()
        .find(|p| p.key == key)
        .unwrap_or_else(|| panic!("no planted row {key}"))
}

fn planted_ask(p: &catalogue::Planted) -> Ask {
    Ask {
        method: p.method.to_owned(),
        target: p.path.to_owned(),
        headers: p
            .request
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body: p.body.to_owned(),
    }
}

#[test]
fn a_samesite_cookie_from_an_earlier_page_covers_a_later_form_and_a_bare_one_does_not() {
    // The form page first, before any page set its cookie: a session cookie
    // the check never saw set is not covered by anything it remembers, so
    // the form is never a clean pass; and nothing shows that cookie
    // uncovered either, so it is never a finding (bn-g3fx: absence of proof
    // is coverage, `cookie-unproven`).
    let later = clean_row("clean-csrf-later");
    let bare_form = planted_row("csrf-later-no-token");
    {
        let lab = Lab::start();
        lab.send(&Ask::clean(later));
        lab.settle();
        let rows =
            lab.rows("SELECT confidence FROM findings WHERE check_id = 'csrf.form-no-token'");
        assert!(rows.is_empty(), "an unseen cookie is no finding: {rows:?}");
        lab.stop();
    }
    let lab = Lab::start();

    // Lax first, then the form: covered.
    lab.send(&Ask::clean(clean_row("clean-session-lax")));
    lab.send(&Ask::clean(later));
    lab.settle();
    // The cookie is not Secure (it is fetched over plain http), which
    // `cookies.no-secure` reports; the later form is NOT a finding.
    let checks: Vec<String> = lab.findings().into_iter().map(|f| f.0).collect();
    assert_eq!(
        checks,
        ["cookies.no-secure"],
        "the Lax cookie covers the later form"
    );

    // No SameSite first, then the form: the tentative finding, and the
    // cookie's own.
    let bare = planted_row("csrf-session-bare");
    lab.send(&planted_ask(bare));
    lab.send(&planted_ask(bare_form));
    lab.settle();
    let found: BTreeSet<(String, String, String)> = lab
        .findings()
        .into_iter()
        .map(|(check, _, template, point, _)| (check, template, point))
        .collect();
    // A host-wide row sits on the host's root shape (catalogue docs).
    let want: BTreeSet<(String, String, String)> = [bare, bare_form]
        .iter()
        .map(|p| {
            let template = if p.host_wide { "/" } else { p.path };
            (p.check.to_owned(), template.to_owned(), p.point.to_owned())
        })
        .collect();
    // Plus the true http facts that neither cookie is Secure (over plain
    // http a Secure cookie never reaches the jar, so the planted one is not).
    let mut want = want;
    for cookie in ["lax_session", "bare_session"] {
        want.insert((
            "cookies.no-secure".to_owned(),
            "/".to_owned(),
            format!("response-cookie:{cookie}"),
        ));
    }
    assert_eq!(found, want);
    assert_eq!(
        lab.rows("SELECT confidence FROM findings WHERE check_id = 'csrf.form-no-token'"),
        vec![vec!["tentative".to_owned()]]
    );
    let stored = lab.rows("SELECT detail || title || description FROM findings");
    assert!(
        !format!("{stored:?}").contains("PASSIVE-MARKER-BARE"),
        "{stored:?}"
    );
    lab.stop();
}

// ---- 5. The whole vulnerable section, exactly ------------------------------------------

/// A finding, or a catalogue row, as the suite compares them: check,
/// method, path and point (`location:name`). An exposed file is its own
/// path (the finding sits on the directory's endpoint, `path:N#name`).
type Key = (String, String, String, String);

/// The key of a stored finding (check, method, template, point id).
fn finding_key(check: &str, method: &str, template: &str, point: &str) -> Key {
    let point = point.split_once(':').map_or(point, |(_, rest)| rest);
    if check == active::check::EXPOSED {
        let name = point.split_once('#').map_or("", |(_, n)| n);
        let dir = template.rsplit_once('/').map_or("", |(d, _)| d);
        return (
            check.to_owned(),
            method.to_owned(),
            format!("{dir}/{name}"),
            "file".to_owned(),
        );
    }
    let point = match point.split_once(':') {
        Some(("xml", _)) => "xml:document".to_owned(),
        _ => point.to_owned(),
    };
    (
        check.to_owned(),
        method.to_owned(),
        template.to_owned(),
        point,
    )
}

/// The key of a planted catalogue row (its `point` is `<where>:<name>`).
fn planted_key(p: &catalogue::Planted) -> Key {
    let path = p.path.split('?').next().unwrap_or(p.path).to_owned();
    let (place, name) = p.point.split_once(':').unwrap_or((p.point, ""));
    let form = p
        .request
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("content-type") && v.contains("form"));
    let point = match place {
        "request-query" => format!("query:{name}"),
        "request-header" => format!("header:{}", name.to_ascii_lowercase()),
        "request-body" if name.starts_with("$.") => format!("json:{name}"),
        "request-body" if name == "xml" => "xml:document".to_owned(),
        "request-body" if form => format!("form:{name}"),
        "response-body" if p.check == active::check::EXPOSED => "file".to_owned(),
        other => panic!("{}: a point this suite cannot key: {other}", p.key),
    };
    (p.check.to_owned(), p.method.to_owned(), path, point)
}

/// The section's history (the seed page and each case's and control's
/// benign request; the exposed files are not linked, the planner's
/// directory probe finds them), each request to `origin_of(path)`.
fn seed_section(lab: &Lab, origin_of: impl Fn(&str) -> SocketAddr) {
    for a in &section_asks() {
        lab.send_to(origin_of(a.path()), a);
    }
}

fn section_asks() -> Vec<Ask> {
    let mut asks = vec![Ask::get("/app/vuln/index")];
    asks.extend(
        active::CASES
            .iter()
            .filter(|c| c.check != active::check::EXPOSED)
            .map(|c| Ask::req(c.method, &c.request)),
    );
    asks.extend(
        active::CONTROLS
            .iter()
            .map(|c| Ask::req(c.method, &c.request)),
    );
    asks
}

/// The section's paths that wait for real on every request, or on the
/// timing checks' payloads: the timing cases and the constant-delay control.
fn slow_paths() -> Vec<&'static str> {
    let path = |p: &'static str| p.split('?').next().unwrap_or(p);
    active::CASES
        .iter()
        .filter(|c| TIMING_CHECKS.contains(&c.check))
        .map(|c| path(c.path))
        .chain([path(clean_row("control-time-constant").path)])
        .collect()
}

/// The section's sub-directory of `path` (`""` for the section's own
/// pages): the scan of case 5 gives each its own host.
fn subdir(path: &str) -> String {
    let rest = path.strip_prefix(active::SECTION).unwrap_or(path);
    rest.split_once('/').map_or("", |(d, _)| d).to_owned()
}

#[test]
fn the_vulnerable_section_reports_exactly_the_catalogue() {
    section_reports_exactly_the_catalogue("thorough");
}

/// bn-36jp: in `standard` the checks that wait for a probe reaction, and
/// the timing checks behind their screen, still find every planted issue:
/// each planted point reacts to the probe stage (or, for a timing case, is
/// slow on the screen).
#[test]
fn the_vulnerable_section_at_standard_reports_exactly_the_catalogue() {
    section_reports_exactly_the_catalogue("standard");
}

fn section_reports_exactly_the_catalogue(profile: &str) {
    let lab = Lab::start();
    // One listener per sub-directory, scanned side by side: one scan of the
    // section on one host is about 90 s of real waits here (the timing
    // cases sleep for real), side by side it is the slowest directory.
    let mut dirs: Vec<String> = section_asks().iter().map(|a| subdir(a.path())).collect();
    dirs.sort();
    dirs.dedup();
    let hosts: BTreeMap<String, Testbed> = dirs
        .iter()
        .map(|d| (d.clone(), Testbed::start().expect("testbed")))
        .collect();
    seed_section(&lab, |path| hosts[&subdir(path)].http_addr());
    let passive = lab.settle();

    let args: Vec<Value> = hosts
        .values()
        .map(|h| json!({ "target": prefix(h.http_addr()), "profile": profile }))
        .collect();
    let reports = scans_side_by_side(&lab, &args);
    for (dir, report) in hosts.keys().zip(&reports) {
        assert_eq!(report["state"], "completed", "{dir}: {report:#}");
        assert_eq!(report["complete"], true, "{dir}: {report:#}");
        assert_eq!(report["progress"]["check_errors"], 0, "{dir}: {report:#}");
    }

    let found: Vec<Key> = lab
        .findings()
        .iter()
        .map(|(c, m, t, p, _)| finding_key(c, m, t, p))
        .collect();
    let mut want: Vec<Key> = active::EXPECTED.iter().map(planted_key).collect();
    want.sort();
    let mut got = found;
    got.sort();
    let extra: Vec<&Key> = got.iter().filter(|k| !want.contains(k)).collect();
    let missing: Vec<&Key> = want.iter().filter(|k| !got.contains(k)).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "{profile}: not the catalogue:\nextra {extra:#?}\nmissing {missing:#?}\nall {:#?}",
        lab.findings()
    );
    assert_eq!(got, want, "each row exactly once");
    // Passive-quiet: every finding is the scan's.
    assert_eq!(
        lab.query("SELECT count(*) FROM findings WHERE source <> 'active'"),
        0,
        "{passive:?}"
    );
    lab.stop();
}

// ---- 3. A challenge switched on mid-scan -------------------------------------------

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
fn a_challenge_switched_on_mid_scan_is_never_evidence_and_stops_the_host_after_three() {
    // Keep every baseline on the native backend so each blocked flow is a
    // separate endpoint's first response.
    let lab = Lab::start_with_config("\n[challenge]\nauto-impersonate = false\n");
    let origin = lab.testbed.http_addr();
    // The section without the endpoints that really wait on every request
    // (one host takes them one after another: about 24 of 32 s): the
    // timing cases and the constant-delay control. Cases 5 and 1 scan them.
    let slow = slow_paths();
    for a in section_asks().iter().filter(|a| !slow.contains(&a.path())) {
        lab.send_to(origin, a);
    }
    lab.settle();

    // The plan's order, from a dry run (nothing is sent).
    let dry = lab.scan(&json!({"dry_run": true, "wait": false}));
    let plan: Vec<(String, String)> = dry["endpoints"]
        .as_array()
        .expect("endpoints")
        .iter()
        .map(|e| {
            (
                e["method"].as_str().expect("method").to_owned(),
                e["template"].as_str().expect("template").to_owned(),
            )
        })
        .collect();
    // The switch: the first endpoint a third of the way in whose path no
    // earlier endpoint has (its baseline is then the first request there).
    // Leave three baselines to challenge and at least one endpoint to skip.
    let k = (plan.len() / 3..plan.len().saturating_sub(3))
        .find(|&i| plan[..i].iter().all(|(_, t)| *t != plan[i].1))
        .expect("an endpoint to switch at");
    let at = plan[k].1.clone();
    let armed = lab.testbed("POST", &format!("/app/_waf?from={at}"));
    assert_eq!(armed["armed"], true, "{armed}");

    let first_scan_flow = lab.query("SELECT coalesce(max(id), 0) FROM flows");
    // A failed browser clearance solve can stop the host on the first
    // challenged baseline. Exercise the ordinary host-limit here.
    let report = lab.scan(&json!({"no_solve": true}));

    let ctx = format!("switched at endpoint {k} ({at}): {report:#}");

    // The rule (challenge::HostBlocks, `[challenge] host-limit`, 3 by
    // default): three blocked answers in a row from one host stop the job's
    // work on that host. The testbed answered exactly three challenges, so
    // nothing reached it after the third.
    let waf = lab.testbed("GET", "/app/_waf");
    assert_eq!(
        (&waf["on"], &waf["challenged"]),
        (&json!(true), &json!(3)),
        "{waf}\n{ctx}"
    );
    // The documented end state: the job completes, incomplete for
    // `blocked-endpoints`, the host is listed as blocked, every endpoint
    // before the switch is done and every one from it on is blocked.
    assert_eq!(report["state"], "completed", "{ctx}");
    assert_eq!(report["complete"], false, "{ctx}");
    assert_eq!(report["incomplete"], "blocked-endpoints", "{ctx}");
    assert_eq!(report["blocked"], 3, "{ctx}");
    assert_eq!(report["blocked_hosts"], json!(["127.0.0.1"]), "{ctx}");
    assert_eq!(report["progress"]["check_errors"], 0, "{ctx}");
    let states: Vec<&str> = report["endpoints"]
        .as_array()
        .expect("endpoints")
        .iter()
        .map(|e| e["state"].as_str().unwrap_or("?"))
        .collect();
    let mut want_states = vec!["done"; k];
    want_states.extend(vec!["blocked"; plan.len() - k]);
    assert_eq!(states, want_states, "{ctx}");
    let skipped = &report["progress"]["work_skipped"];
    assert!(
        skipped.as_array().is_some_and(|r| r
            .iter()
            .any(|r| r["reason"] == "blocked" && r["count"].as_u64() > Some(0))),
        "{ctx}"
    );

    // No finding uses a challenged answer: every evidence flow of the scan
    // is a 2xx/3xx/4xx answer that is not the challenge page (403 with
    // cf-mitigated), and the challenged flows are exactly three.
    let challenged = lab.rows(&format!(
        "SELECT method, path FROM flows WHERE id > {first_scan_flow} AND status = 403 \
         AND path LIKE '{}%' ORDER BY id",
        active::SECTION
    ));
    let blocked_baselines: Vec<_> = plan[k..k + 3]
        .iter()
        .map(|(method, template)| vec![method.clone(), template.clone()])
        .collect();
    assert_eq!(challenged, blocked_baselines, "{ctx}");
    let used = lab.rows(
        "SELECT finding_evidence.flow FROM finding_evidence \
         JOIN flows ON flows.id = finding_evidence.flow WHERE flows.status = 403",
    );
    assert_eq!(used, Vec::<Vec<String>>::new(), "{ctx}");

    // The findings before the switch are exactly the catalogue's rows of
    // the endpoints before it, in the order of the scan's progress.
    let index_of = |method: &str, template: &str| {
        plan.iter()
            .position(|(m, t)| m == method && t == template)
            .unwrap_or_else(|| panic!("{method} {template} is not planned"))
    };
    let found = lab.findings();
    let positions: Vec<usize> = found.iter().map(|(_, m, t, ..)| index_of(m, t)).collect();
    assert!(
        positions.windows(2).all(|w| w[0] <= w[1]),
        "not in plan order: {found:#?}"
    );
    assert!(
        positions.iter().all(|&i| i < k),
        "a finding from k on: {found:#?}"
    );
    let mut got: Vec<Key> = found
        .iter()
        .map(|(c, m, t, p, _)| finding_key(c, m, t, p))
        .collect();
    let mut want: Vec<Key> = active::EXPECTED
        .iter()
        .filter(|p| {
            let path = p.path.split('?').next().unwrap_or(p.path);
            let carrier = if p.check == active::check::EXPOSED {
                "/app/vuln/index"
            } else {
                path
            };
            !slow.contains(&path) && index_of(p.method, carrier) < k
        })
        .map(planted_key)
        .collect();
    got.sort();
    want.sort();
    assert!(!want.is_empty(), "no real finding before the switch: {ctx}");
    assert_eq!(got, want, "{found:#?}");
    assert_eq!(report["findings"]["reported"], want.len() as u64, "{ctx}");
    lab.stop();
}
