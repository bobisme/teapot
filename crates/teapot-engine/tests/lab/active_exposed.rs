//! Lab test of the bundled active check `exposed.files`
//! (`crates/teapot-lua/bundled/active-exposed.lua`) against the testbed's
//! active section (`/app/vuln/`), through the real scan job. Owner: bn-1455
//! (M5, notes/m5-layout.md).
//!
//! A real engine with NO user scripts (the check is bundled), one captured
//! base flow, `scan start <flow> --checks exposed.files --profile thorough
//! --wait --yes`, and every count read from the testbed's own recorder.
//!
//! - `the_planted_files_are_found_each_once_and_no_value_is_kept`: the
//!   directory `/app/vuln/` (flow `/app/vuln/index`) holds `.git/HEAD`,
//!   `.env`, `backup.zip` and `administrator`: four findings, each firm but
//!   the admin page (tentative); the fake `.env` value never reaches a
//!   finding, its evidence or its detail; the peer saw exactly the requests
//!   the job counted, and the check's own share is within the declared
//!   ceiling (120).
//! - `a_soft_404_directory_and_a_clean_one_report_nothing`: `/app/vuln/soft/`
//!   answers 200 to every name (`.env` and `.git/HEAD` included) and
//!   `/app/vuln/clean/` has nothing: no finding.
//!   (The same test then retests each finding with `findings repro --verify`:
//!   `reproduces`, then `fixed` once the testbed's fix switches are on, and
//!   a new scan of the fixed site reports nothing.)
//! - `the_quick_profile_asks_for_eight_names_and_two_random_ones`.
//!
//! - `several_endpoints_in_one_directory_send_the_file_list_once` (bn-8ejx):
//!   the planner plans the check once per directory of an origin: three
//!   pages of `/app/vuln/` and one of `/app/vuln/clean/` ask for the first
//!   random name (the start of each run) twice at the peer, the planted
//!   files are found once each, and the plan lists the covered points.
//!
//! The testbed's fix switches are process-wide, so the tests of this file
//! take [`SERIAL`] (nextest runs one process per test and needs no lock).

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::OpValue;
use teapot_store::findings::{self, FindingQuery, FindingRow};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_testbed::endpoints::app::active::pages;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The check's id.
const CHECK: &str = "exposed.files";

/// What the check sends in each profile at most: its declared ceiling.
const CEILING_THOROUGH: u64 = 120;

/// One test of this file at a time (the fix switches are shared).
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// Requests the testbed received (its own counter).
    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    /// One GET through the proxy to the testbed; the stored flow's id once
    /// it can be read.
    fn base(&self, path: &str) -> FlowId {
        let origin = self.testbed.http_addr();
        let before = self.query("SELECT count(*) FROM flows");
        let mut stream = TcpStream::connect(self.started.listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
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

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    /// A scan of ONE check at ONE captured endpoint (`scan_one` of
    /// `scan.rs`, with the profile): the report and the peer's requests.
    fn scan(&self, profile: &str, flow: FlowId) -> (Value, u64) {
        let before = self.requests();
        let report = self
            .call(
                "scan.start",
                &json!({"target": flow.0.to_string(), "checks": CHECK,
                        "profile": profile, "wait": true}),
            )
            .unwrap_or_else(|e| panic!("scan of {CHECK}: {e:?}"))
            .value;
        (report, self.requests() - before)
    }

    /// The check's findings in the store, by id order.
    fn findings(&self) -> Vec<FindingRow> {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        let mut rows: Vec<FindingRow> = findings::list(&conn, &FindingQuery::default())
            .expect("findings")
            .into_iter()
            .filter(|f| f.check_id == CHECK)
            .collect();
        rows.sort_by_key(|f| f.id);
        rows
    }

    /// Every finding of the check, its detail and its evidence rows as one
    /// text.
    fn everything(&self, rows: &[FindingRow]) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        let mut text = String::new();
        for f in rows {
            text.push_str(&serde_json::to_string(f).expect("row"));
            for e in findings::evidence(&conn, f.id, 100).expect("evidence") {
                text.push_str(&serde_json::to_string(&e).expect("evidence"));
            }
        }
        text
    }

    /// The testbed's fix switches, as a person's `curl` would.
    fn fix(&self, issue: &str) {
        let origin = self.testbed.http_addr();
        let mut stream = TcpStream::connect(origin).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        write!(
            stream,
            "POST /app/_fix/{issue} HTTP/1.1\r\nhost: {origin}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 200"), "{issue} fixed");
    }

    /// Every fix switch back off.
    fn reset(&self) {
        let origin = self.testbed.http_addr();
        let mut stream = TcpStream::connect(origin).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        write!(
            stream,
            "POST /app/_reset HTTP/1.1\r\nhost: {origin}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 200"), "reset");
    }

    /// `findings repro <id> --verify`: the verdict word.
    fn verdict(&self, id: i64) -> String {
        let out = self.ok(
            "findings.repro",
            &json!({"target": id.to_string(), "verify": true}),
        );
        out["verify"]["verdict"]
            .as_str()
            .unwrap_or_else(|| panic!("a verdict: {out}"))
            .to_owned()
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// `(name, confidence)` of each finding, in the order found.
fn named(rows: &[FindingRow]) -> Vec<(String, String)> {
    rows.iter()
        .map(|f| {
            (
                f.detail["name"].as_str().unwrap_or_default().to_owned(),
                f.confidence.as_str().to_owned(),
            )
        })
        .collect()
}

#[test]
fn the_planted_files_are_found_each_once_and_no_value_is_kept() {
    let _g = serial();
    let lab = Lab::start();
    let flow = lab.base("/app/vuln/index");
    let (report, sent) = lab.scan("thorough", flow);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(
        report["sent"],
        json!(sent),
        "the job counted what the peer saw: {report}"
    );
    let rows = lab.findings();
    let mut found = named(&rows);
    found.sort();
    assert_eq!(
        found,
        [
            (".env".to_owned(), "firm".to_owned()),
            (".git/HEAD".to_owned(), "firm".to_owned()),
            ("administrator".to_owned(), "tentative".to_owned()),
            ("backup.zip".to_owned(), "firm".to_owned()),
        ],
        "{report}"
    );
    assert_eq!(report["findings"]["reported"], 4, "{report}");
    for f in &rows {
        assert_eq!(f.detail["directory"], "/app/vuln/");
        assert_eq!(f.detail["confirmed"], true);
        assert!(
            f.detail["verify"]
                .as_str()
                .is_some_and(|v| v.starts_with("status:200"))
        );
    }
    // The .env says its keys and how many, never a value.
    let env = rows
        .iter()
        .find(|f| f.detail["name"] == ".env")
        .expect("the .env finding");
    let names: Vec<&str> = env.detail["names"]
        .as_array()
        .expect("names")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(names.contains(&"DB_PASSWORD"), "{names:?}");
    // The check writes `KEY=****`; a recorded finding goes through the
    // redactor, which masks the value under `KEY` (bn-oex6: a run of `*`
    // is no longer taken for withheld).
    assert_eq!(env.detail["masked"], "KEY=[REDACTED]");
    let text = lab.everything(&rows);
    for secret in [pages::ENV_SECRET_MARKER, "db.internal.test", "testbed-salt"] {
        assert!(!text.contains(secret), "{secret} leaked into a finding");
    }
    // Requests: the baseline and the probe stage of the three path points
    // are the scan's; the check's own share is its declared ceiling or less.
    // The peer's count is what the job counted (above); the check sent at
    // one of the three points only.
    // bn-zjj3: the reproduction stage's sends are counted separately.
    let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
    let own = sent
        .checked_sub(3 + 3 * 3 + repro)
        .expect("the baseline and the probes were sent");
    assert!(
        own <= CEILING_THOROUGH,
        "the check sent {own}, ceiling {CEILING_THOROUGH}: {report}"
    );
    assert!(own >= 100, "the list was walked: {own}");

    // The retest: each finding reproduces while the file is served and is
    // `fixed` once the site no longer serves it (its recorded condition).
    for f in &rows {
        assert_eq!(lab.verdict(f.id), "reproduces", "{}", f.detail["name"]);
    }
    for issue in [
        "exposed-git",
        "exposed-env",
        "exposed-backup",
        "exposed-admin",
    ] {
        lab.fix(issue);
    }
    for f in &rows {
        assert_eq!(lab.verdict(f.id), "fixed", "{}", f.detail["name"]);
    }
    // And a new scan of the fixed site reports nothing new.
    let again = lab.base("/app/vuln/index");
    let (report, _) = lab.scan("thorough", again);
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    lab.reset();
    lab.stop();
}

#[test]
fn a_soft_404_directory_and_a_clean_one_report_nothing() {
    let _g = serial();
    let lab = Lab::start();
    // The soft directory answers 200 and one page to every name; its page
    // is the base flow here, a file path one level in.
    let soft = lab.base("/app/vuln/soft/home");
    let (report, _) = lab.scan("thorough", soft);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(lab.findings().len(), 0, "{report}");
    let clean = lab.base("/app/vuln/clean/index");
    let (report, sent) = lab.scan("thorough", clean);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(lab.findings().len(), 0, "{report}");
    assert_eq!(report["sent"], json!(sent), "{report}");
    lab.stop();
}

#[test]
fn the_quick_profile_asks_for_eight_names_and_two_random_ones() {
    let _g = serial();
    let lab = Lab::start();
    let flow = lab.base("/app/vuln/index");
    let (report, sent) = lab.scan("quick", flow);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["sent"], json!(sent), "{report}");
    // quick's list reaches .git/HEAD, .env and backup.zip, not the admin
    // page. Its share: the baseline, the probes, then at most 10.
    let found = named(&lab.findings());
    assert!(found.iter().any(|(n, _)| n == ".git/HEAD"), "{found:?}");
    assert!(found.iter().any(|(n, _)| n == ".env"), "{found:?}");
    assert!(
        !found.iter().any(|(n, _)| n == "administrator"),
        "{found:?}"
    );
    // bn-zjj3: the reproduction stage's sends are counted separately.
    let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
    let own = sent
        .checked_sub(3 + 3 * 3 + repro)
        .expect("the baseline and the probes were sent");
    assert!(own <= 10, "the check sent {own}: {report}");
    lab.stop();
}

/// Requests of the first random name `exposed.files` asks for: the start of
/// each of its runs, as the testbed recorded them (the first 64 requests of
/// a connection are kept).
fn runs_at_peer(lab: &Lab) -> usize {
    lab.testbed
        .recorder()
        .connections()
        .iter()
        .flat_map(|c| c.targets.iter())
        .filter(|t| t.starts_with("GET ") && t.contains("tpt-nf-4f9a2c7e"))
        .count()
}

#[test]
fn several_endpoints_in_one_directory_send_the_file_list_once() {
    let _g = serial();
    let lab = Lab::start();
    // Three pages in /app/vuln/ (two do not exist: a 404 is an answer) and
    // one in /app/vuln/clean/.
    lab.base("/app/vuln/index");
    lab.base("/app/vuln/page-a");
    lab.base("/app/vuln/page-b");
    lab.base("/app/vuln/clean/index");
    let before = runs_at_peer(&lab);
    let report = lab
        .call(
            "scan.start",
            &json!({"target": "host:127.0.0.1", "checks": CHECK,
                    "profile": "quick", "wait": true}),
        )
        .unwrap_or_else(|e| panic!("scan: {e:?}"))
        .value;
    assert_eq!(report["state"], "completed", "{report}");
    // One run per directory: two, not four.
    assert_eq!(runs_at_peer(&lab) - before, 2, "{report}");
    // The planted files are found once each, not once per page.
    let found = named(&lab.findings());
    assert_eq!(
        found.iter().filter(|(n, _)| n == ".git/HEAD").count(),
        1,
        "{found:?}"
    );
    assert_eq!(
        found.iter().filter(|(n, _)| n == ".env").count(),
        1,
        "{found:?}"
    );
    let covered = report["plan"]["skipped"].as_array().map_or(0, |rows| {
        rows.iter()
            .filter(|r| r["reason"] == "directory-covered")
            .filter_map(|r| r["count"].as_u64())
            .sum::<u64>()
    });
    assert_eq!(covered, 2, "{report}");
    lab.stop();
}
