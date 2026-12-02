//! Real-scan lab tests for the bundled SQL-injection checks (bn-3v0p).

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
use teapot_testbed::server::Testbed;

const GUARD: Duration = Duration::from_secs(120);

fn check_sends(report: &Value) -> u64 {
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
        let mut stream = TcpStream::connect(self.started.listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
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

    fn scan(&self, path: &str, check: &str) -> Value {
        let flow = self.base(path);
        self.call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": check,
                    "profile": "thorough", "points": "query", "wait": true}),
        )
        .unwrap_or_else(|error| panic!("scan of {path} with {check}: {error:?}"))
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
fn all_three_planted_sql_injections_are_found_and_name_their_technique() {
    let lab = Lab::start();
    let cases = [
        ("/app/vuln/sqli/error?id=1", "sqli.error", "error", 4),
        (
            "/app/vuln/sqli/boolean?category=tea",
            "sqli.boolean",
            "boolean-differential",
            4,
        ),
        // bn-36jp: the screen, three latency controls and two rounds.
        ("/app/vuln/sqli/time?id=1", "sqli.time", "time", 10),
    ];
    for (path, check, technique, sends) in cases {
        let report = lab.scan(path, check);
        assert_eq!(report["state"], "completed", "{path}: {report}");
        assert_eq!(report["findings"]["reported"], 1, "{path}: {report}");
        assert_eq!(check_sends(&report), sends, "{path}: {report}");
        assert_eq!(
            lab.text(&format!(
                "SELECT json_extract(detail, '$.technique') FROM findings \
                 WHERE check_id = '{check}'"
            )),
            technique
        );
        assert_eq!(
            lab.text(&format!(
                "SELECT confidence FROM findings WHERE check_id = '{check}'"
            )),
            "firm"
        );
    }

    assert_eq!(lab.query("SELECT count(*) FROM findings"), 3);
    assert_eq!(
        lab.text(
            "SELECT group_concat(role, ',') FROM (\
             SELECT e.role FROM finding_evidence e JOIN findings f ON f.id = e.finding \
             WHERE f.check_id = 'sqli.boolean' ORDER BY e.id)"
        ),
        "baseline,baseline,baseline,control,evidence,control,evidence",
        "true conditions are controls and false conditions are evidence"
    );
    assert_eq!(
        lab.query(
            "SELECT count(*) FROM findings WHERE check_id = 'sqli.error' \
             AND json_extract(detail, '$.verify') IS NOT NULL"
        ),
        1,
        "the response-shape error finding reproduces"
    );
    assert_eq!(
        lab.query(
            "SELECT count(*) FROM findings WHERE check_id IN ('sqli.boolean', 'sqli.time') \
             AND json_extract(detail, '$.verify') IS NOT NULL"
        ),
        0,
        "no dishonest response-only proxy for differential or timing"
    );
    assert_eq!(
        lab.query("SELECT coalesce(sum(json_extract(detail, '$.confirmed')), 0) FROM findings"),
        1
    );
    let stored = lab.text("SELECT group_concat(detail || title || description, ' ') FROM findings");
    for secret in ["AND SLEEP", "AND '1'", "You have an error", "teapot"] {
        assert!(!stored.contains(secret), "{secret}: {stored}");
    }
    lab.stop();
}

#[test]
fn generic_parameterised_rotating_token_and_jitter_controls_are_silent() {
    let lab = Lab::start();
    let cases = [
        ("/app/vuln/sqli/safe?id=1", "sqli.error"),
        ("/app/vuln/sqli/preexisting?id=1", "sqli.error"),
        ("/app/vuln/sqli/safe?id=1", "sqli.time"),
        ("/app/vuln/sqli/param?category=tea", "sqli.boolean"),
        ("/app/vuln/sqli/token?category=tea", "sqli.boolean"),
        ("/app/race/jitter?q=1", "sqli.time"),
    ];
    for (path, check) in cases {
        let before = lab.query("SELECT count(*) FROM findings");
        let report = lab.scan(path, check);
        assert_eq!(report["state"], "completed", "{path}: {report}");
        assert_eq!(report["findings"]["reported"], 0, "{path}: {report}");
        assert_eq!(lab.query("SELECT count(*) FROM findings"), before, "{path}");
        assert!(
            check_sends(&report) <= u64::from(TIMING_PROBES).max(4),
            "{path}: {report}"
        );
    }
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0);
    lab.stop();
}
