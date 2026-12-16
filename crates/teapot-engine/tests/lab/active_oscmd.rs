//! Real-scan lab tests for the timing-only `cmdi.time` check (bn-1stm).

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
use teapot_lua::api::check_ctx::TIMING_PROBES;
use teapot_lua::ops::OpValue;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

const GUARD: Duration = Duration::from_secs(120);
const CHECK: &str = "cmdi.time";

fn timing_sends(report: &Value) -> u64 {
    let sent = report["sent"].as_u64().expect("sent");
    let probe = report["probe"]["requests"].as_u64().expect("probe");
    let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
    sent - probe - repro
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
        lab.call("scope.add", &json!({"target": "127.0.0.1"}))
            .expect("scope");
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

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |row| row.get::<_, i64>(0))
            .expect(sql)
    }

    fn text(&self, sql: &str) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |row| row.get::<_, String>(0))
            .expect(sql)
    }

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
        assert!(reply.starts_with(b"HTTP/1.1 "));
        let deadline = Instant::now() + GUARD;
        let sql = format!(
            "SELECT coalesce(max(flow_id), 0) FROM messages WHERE target LIKE '%{}'",
            path.replace('\'', "''")
        );
        loop {
            let id = self.query(&sql);
            let flow = FlowId(u64::try_from(id).expect("flow id"));
            if id > 0
                && self.query("SELECT count(*) FROM flows") > before
                && matches!(
                    flows::get(&*self.started.engine, flow),
                    Ok(OpValue::Flow(snapshot)) if snapshot.flow.response.is_some()
                )
            {
                return flow;
            }
            assert!(Instant::now() < deadline, "flow was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn scan(&self, path: &str) -> Value {
        let flow = self.base(path);
        self.call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": CHECK,
                    "profile": "thorough", "points": "query", "wait": true}),
        )
        .unwrap_or_else(|error| panic!("scan of {path}: {error:?}"))
        .value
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
fn planted_sleep_is_found_and_clean_and_jitter_controls_are_silent() {
    let lab = Lab::start();
    let planted = lab.scan("/app/vuln/cmd/ping?host=127.0.0.1");
    assert_eq!(planted["state"], "completed", "{planted}");
    assert_eq!(planted["findings"]["reported"], 1, "{planted}");
    assert_eq!(lab.text("SELECT confidence FROM findings"), "firm");
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.technique') FROM findings"),
        "time"
    );
    let stored = lab.text("SELECT detail || title || description FROM findings");
    assert!(!stored.contains(";sleep"), "{stored}");
    assert!(!stored.contains("127.0.0.1"), "{stored}");
    assert_eq!(
        timing_sends(&planted),
        10,
        "the screen (bn-36jp), three latency controls and two rounds"
    );

    for path in [
        "/app/vuln/cmd/lookup?host=127.0.0.1",
        "/app/race/jitter?q=127.0.0.1",
    ] {
        let before = lab.query("SELECT count(*) FROM findings");
        let report = lab.scan(path);
        assert_eq!(report["state"], "completed", "{path}: {report}");
        assert_eq!(report["findings"]["reported"], 0, "{path}: {report}");
        assert_eq!(lab.query("SELECT count(*) FROM findings"), before, "{path}");
        // bn-36jp: the clean lookup answers the screen fast, so it sends
        // the screen alone and never takes the timing lane.
        assert!(
            timing_sends(&report) <= 1 + u64::from(TIMING_PROBES),
            "{path}: {report}"
        );
        if path.contains("lookup") {
            assert_eq!(timing_sends(&report), 1, "{path}: {report}");
        }
    }
    lab.stop();
}
