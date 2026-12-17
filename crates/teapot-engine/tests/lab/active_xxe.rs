//! Real-scan lab tests for `xxe.inband` (bn-3bdi).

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

const GUARD: Duration = Duration::from_secs(90);
const CHECK: &str = "xxe.inband";
const BODY: &str = "<r>tea</r>";
const DECLARED_THOROUGH: u64 = 4;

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

    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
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
            "POST http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\ncontent-type: application/xml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{BODY}",
            BODY.len()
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

    fn scan(&self, path: &str) -> (Value, u64) {
        let flow = self.base(path);
        let before = self.requests();
        let report = self
            .call(
                "scan.start",
                &json!({"target": flow.0.to_string(), "checks": CHECK,
                        "profile": "thorough", "points": "body", "methods": "all",
                        "wait": true}),
            )
            .unwrap_or_else(|error| panic!("scan of {path}: {error:?}"))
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

fn own_sends(report: &Value, sent: u64) -> u64 {
    assert_eq!(report["sent"], json!(sent), "job count is the peer count");
    let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
    sent - report["probe"]["requests"].as_u64().expect("probe") - repro
}

#[test]
fn the_planted_parser_confirms_local_file_expansion_without_storing_file_bytes() {
    let lab = Lab::start();
    let (report, sent) = lab.scan("/app/vuln/xml/parse");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    assert_eq!(
        lab.query(&format!(
            "SELECT count(*) FROM findings WHERE check_id = '{CHECK}'"
        )),
        1
    );
    assert_eq!(lab.text("SELECT confidence FROM findings"), "firm");
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.technique') FROM findings"),
        "file entity"
    );
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.kind') FROM findings"),
        "local-account-file-shape"
    );
    assert!(
        lab.text("SELECT json_extract(detail, '$.verify') FROM findings")
            .contains("root:")
    );
    let stored = lab.text("SELECT detail || title || description FROM findings");
    // skip-guard: test data: a path given to the code under test, never looked up here
    for leaked in ["root:x:0:0:", "/bin/bash", "file:///etc/passwd"] {
        assert!(
            !stored.contains(leaked),
            "finding leaked {leaked}: {stored}"
        );
    }
    assert_eq!(own_sends(&report, sent), DECLARED_THOROUGH);
    // bn-2gvy: the reproduction starts from the evidence flow whose answer
    // meets `detail.verify` (the file-entity probe), not from the first one
    // (the internal-entity probe): the scan-end stage minimises it, and a
    // retest reproduces instead of answering `fixed`.
    let repro = &report["reproductions"];
    assert_eq!(repro["minimised"], 1, "{report}");
    assert_eq!(repro["full"], 0, "{report}");
    assert_eq!(lab.text("SELECT repro_state FROM findings"), "minimised");
    let verified = lab
        .call(
            "findings.repro",
            &json!({"target": lab.query("SELECT id FROM findings").to_string(), "verify": true}),
        )
        .expect("findings repro --verify")
        .value;
    assert_eq!(verified["verify"]["verdict"], "reproduces", "{verified:#}");
    lab.stop();
}

#[test]
fn the_dtd_rejecting_twin_is_silent() {
    let lab = Lab::start();
    let (report, sent) = lab.scan("/app/vuln/xml/safe");
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["findings"]["reported"], 0, "{report}");
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0);
    assert_eq!(own_sends(&report, sent), DECLARED_THOROUGH);
    lab.stop();
}
