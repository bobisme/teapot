//! Lab test of the bundled active check `ssti.arith`
//! (`crates/teapot-lua/bundled/active-ssti.lua`) through the real scan job
//! against the testbed's planted template injection and its clean twin.
//! Owner: bn-4xv0 (M5, notes/m5-layout.md).
//!
//! A real engine with NO user scripts (the check is bundled), one captured
//! base flow, `scan start <flow> --checks ssti.arith --profile thorough
//! --wait --yes`. Every count is the testbed's own recorder, the peer side.
//!
//! - `the_planted_engine_gives_one_firm_finding_naming_the_syntax`
//! - `the_page_that_echoes_the_text_gives_none`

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
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::OpValue;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The check's id.
const CHECK: &str = "ssti.arith";

/// What the planted page makes of the first probe.
const PLANTED: &str = "/app/vuln/ssti/greet?name=tea";
/// The clean twin: echoes the text and holds the number 49 by itself.
const ECHO: &str = "/app/vuln/ssti/echo?name=tea";

/// The most the check declares for the thorough profile.
const DECLARED_THOROUGH: u64 = 8;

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

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    fn text(&self, sql: &str) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, String>(0))
            .expect(sql)
    }

    /// Runs the check against one captured endpoint in a real scan; the
    /// scan's result and the requests the peer saw while it ran.
    fn scan_one(&self, flow: FlowId) -> (Value, u64) {
        let before = self.requests();
        let report = self
            .call(
                "scan.start",
                &json!({"target": flow.0.to_string(), "checks": CHECK,
                        "profile": "thorough", "points": "query", "wait": true}),
            )
            .unwrap_or_else(|e| panic!("scan of {CHECK}: {e:?}"))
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

#[test]
fn the_planted_engine_gives_one_firm_finding_naming_the_syntax() {
    let lab = Lab::start();
    let flow = lab.base(PLANTED);
    let (report, sent) = lab.scan_one(flow);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    assert_eq!(report["findings"]["by_severity"]["high"], 1, "{report}");
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM findings WHERE check_id = '{CHECK}'"
        )),
        1
    );
    assert_eq!(
        lab.text("SELECT confidence FROM findings"),
        "firm",
        "confirmed with a second expression"
    );
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.syntax') FROM findings"),
        "{{ }}"
    );
    assert!(
        lab.text("SELECT json_extract(detail, '$.verify') FROM findings")
            .contains("res.body:"),
        "the retest condition is recorded"
    );
    // The peer's count is the job's count, and the check sent only what it
    // declared: 3 baseline, 3 probes, then two payloads (the probe and its
    // confirmation).
    assert_eq!(
        report["sent"],
        json!(sent),
        "the job counted what the peer saw: {report}"
    );
    // bn-zjj3's reproduction stage sends are counted separately; the check's
    // own sends are 3 baselines, 3 probes and 2 payloads.
    let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
    assert_eq!(sent - repro, 3 + 3 + 2, "{report}");
    assert!(sent - repro - 6 <= DECLARED_THOROUGH);
    // No page text in the finding, its detail or its evidence rows.
    let rows = lab.text("SELECT group_concat(detail || title || description, ' ') FROM findings");
    assert!(!rows.contains("Hello"), "{rows}");
    let notes = lab.text("SELECT group_concat(note, ' ') FROM finding_evidence");
    assert!(!notes.contains("Hello"), "{notes}");
    assert!(
        lab.query("SELECT count(*) FROM finding_evidence WHERE role = 'baseline'") > 0,
        "the baseline is evidence"
    );
    lab.stop();
}

#[test]
fn the_page_that_echoes_the_text_gives_none() {
    let lab = Lab::start();
    let flow = lab.base(ECHO);
    let (report, sent) = lab.scan_one(flow);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0);
    assert_eq!(
        report["sent"],
        json!(sent),
        "the job counted what the peer saw: {report}"
    );
    // One try per syntax: nothing was confirmed, nothing more was sent.
    assert_eq!(sent, 3 + 3 + 4, "{report}");
    assert!(sent - 6 <= DECLARED_THOROUGH);
    lab.stop();
}
