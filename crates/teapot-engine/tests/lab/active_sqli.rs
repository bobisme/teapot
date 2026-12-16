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
use teapot_test_support::sock::{bounded, bounded_within};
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

/// A tiny origin that answers like a production Sequelize SQLite app with
/// the message hidden: an odd number of quotes in `q` answers 500 with only
/// the driver's stack frame, anything else 200. Returns its `host:port`.
fn driver_only_origin() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut stream = bounded(stream);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let target = head.split_whitespace().nth(1).unwrap_or("");
            let q = target.split("q=").nth(1).unwrap_or("");
            let odd = (q.matches("%27").count() + q.matches('\'').count()) % 2 == 1;
            let (status, body) = if odd {
                (
                    "500 Internal Server Error",
                    "<h2>500 Error</h2><ul><li>at Database.&lt;anonymous&gt; \
                     (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:185:27)</li></ul>",
                )
            } else {
                ("200 OK", "<p>ok</p>")
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

/// bn-20f3 (review cr-2f9jas): a scan of a page that shows only the driver's
/// frame stores one tentative lead with its own title, description and
/// remediation, and never `sqli.error`'s syntax-error claim.
#[test]
fn a_driver_only_error_page_is_stored_as_its_own_tentative_lead() {
    let lab = Lab::start();
    let origin = driver_only_origin();
    // The capture the scan plans from: a proxied request to the origin.
    let flow = {
        let mut stream = bounded_within(
            TcpStream::connect(lab.started.listener).expect("connect"),
            GUARD,
        );
        write!(
            stream,
            "GET http://{origin}/find?q=1 HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        let deadline = Instant::now() + GUARD;
        loop {
            let id = lab.query("SELECT coalesce(max(flow_id), 0) FROM messages");
            let flow = FlowId(u64::try_from(id).expect("flow id"));
            if id > 0
                && matches!(
                    flows::get(&*lab.started.engine, flow),
                    Ok(OpValue::Flow(snapshot)) if snapshot.flow.response.is_some()
                )
            {
                break flow;
            }
            assert!(Instant::now() < deadline, "flow was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let report = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(),
                    "checks": "sqli.error,sqli.driver-error",
                    "profile": "thorough", "points": "query", "wait": true}),
        )
        .expect("scan")
        .value;
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["findings"]["reported"], 1, "{report}");
    // Passive checks may add findings about the capture; only the scan's own count.
    let active = "FROM findings WHERE source = 'active'";
    assert_eq!(lab.query(&format!("SELECT count(*) {active}")), 1);
    let row = |column: &str| lab.text(&format!("SELECT {column} {active}"));
    assert_eq!(row("check_id"), "sqli.driver-error");
    assert_eq!(row("confidence"), "tentative");
    assert_eq!(row("severity"), "medium");
    assert_eq!(
        row("title"),
        "Possible SQL injection (SQLite driver error, class unknown)"
    );
    let description = row("description");
    assert!(
        description.contains("may not be SQL injection")
            && !description.contains("syntax-error signature"),
        "{description}"
    );
    let remediation = row("remediation");
    assert!(
        remediation.contains("Review the error by hand"),
        "{remediation}"
    );
    assert_eq!(row("coalesce(point_id, '')"), "p1:query:q");
    assert_eq!(
        lab.query(&format!(
            "SELECT json_extract(detail, '$.confirmed') {active}"
        )),
        0
    );
    assert_eq!(
        lab.query(
            "SELECT json_extract(detail, '$.verify') IS NULL FROM findings WHERE source = 'active'"
        ),
        1,
        "no response rule can say `reproduces` for an unrelated failure"
    );
    lab.stop();
}

/// `%XX` decoded; with `plus`, a `+` is a space (a query or form decoder).
fn decode(raw: &str, plus: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let hex = |i: usize| {
            bytes
                .get(i)
                .and_then(|&b| char::from(b).to_digit(16))
                .and_then(|d| u8::try_from(d).ok())
        };
        match bytes[at] {
            b'%' if hex(at + 1).is_some() && hex(at + 2).is_some() => {
                out.push(hex(at + 1).unwrap_or(0) * 16 + hex(at + 2).unwrap_or(0));
                at += 3;
                continue;
            }
            b'+' if plus => out.push(b' '),
            b => out.push(b),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// bn-10kc: the captured route's URL-valued segment and query value.
const SEGMENT: &str = "https://h/p+q%r";
const QUERY: &str = "https://h/a+b%c";

/// A tiny origin with an error-based SQL injection behind a URL-valued
/// path segment and a URL-valued query value, which answers the database
/// error only when the request reaches the captured route
/// (`/items/<segment>/find`, three segments) and the value read there
/// starts with the captured value: a probe that split the route (a raw `/`)
/// or changed the value (a raw `+` read as a space, a raw `%`) gets a 404
/// or a plain 200. Every target it saw goes to `seen`.
fn url_valued_origin(seen: mpsc::Sender<String>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let mut stream = bounded(stream);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let target = head.split_whitespace().nth(1).unwrap_or("").to_owned();
            let _ = seen.send(target.clone());
            let (path, query) = target.split_once('?').unwrap_or((&target, ""));
            let segments: Vec<&str> = path.split('/').collect();
            let q = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("q="))
                .map_or_else(String::new, |v| decode(v, true));
            let odd = |value: &str, base: &str| {
                value
                    .strip_prefix(base)
                    .is_some_and(|rest| rest.matches('\'').count() % 2 == 1)
            };
            let (status, body) = match segments.as_slice() {
                ["", "items", segment, "find"] => {
                    if odd(&decode(segment, false), SEGMENT) || odd(&q, QUERY) {
                        (
                            "500 Internal Server Error",
                            "You have an error in your SQL syntax; check the manual near line 1",
                        )
                    } else {
                        ("200 OK", "{\"items\":[]}")
                    }
                }
                _ => ("404 Not Found", "no route"),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

/// bn-10kc: a URL-valued path segment (`%2F`, `%2B`, `%25`) and a
/// URL-valued query value are probed, and every probe reaches the captured
/// route with the captured value: the origin answers its SQL error only
/// there, and sees no other route.
#[test]
fn url_valued_path_and_query_bases_are_probed_on_the_captured_route() {
    let lab = Lab::start();
    let (tx, seen) = mpsc::channel();
    let origin = url_valued_origin(tx);
    let path = "/items/https%3A%2F%2Fh%2Fp%2Bq%25r/find?q=https%3A%2F%2Fh%2Fa%2Bb%25c";
    let flow = {
        let mut stream = bounded_within(
            TcpStream::connect(lab.started.listener).expect("connect"),
            GUARD,
        );
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(
            reply.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
        let deadline = Instant::now() + GUARD;
        loop {
            let id = lab.query("SELECT coalesce(max(flow_id), 0) FROM messages");
            let flow = FlowId(u64::try_from(id).expect("flow id"));
            if id > 0
                && matches!(
                    flows::get(&*lab.started.engine, flow),
                    Ok(OpValue::Flow(snapshot)) if snapshot.flow.response.is_some()
                )
            {
                break flow;
            }
            assert!(Instant::now() < deadline, "flow was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let report = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": "sqli.error",
                    "profile": "thorough", "points": "query,path", "wait": true}),
        )
        .expect("scan")
        .value;
    assert_eq!(report["state"], "completed", "{report}");
    let active = "FROM findings WHERE source = 'active' AND check_id = 'sqli.error'";
    assert_eq!(
        lab.text(&format!(
            "SELECT group_concat(point_id, ',') FROM (SELECT point_id {active} ORDER BY point_id)"
        )),
        "p1:path:2,p1:query:q",
        "{report}"
    );
    // The SQL probes at the two URL-valued points are the requests with a
    // quote there and no `<>` (the probe stage's marker; it and the `items`
    // segment's probes are not under test): each stays on the
    // three-segment route with the captured value first.
    let targets: Vec<String> = seen.try_iter().collect();
    let mut probes = (0, 0);
    for target in targets
        .iter()
        .filter(|t| !t.contains('<') && !t.contains("%3C"))
    {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let segments: Vec<&str> = path.split('/').collect();
        let q = query
            .strip_prefix("q=")
            .map_or_else(String::new, |v| decode(v, true));
        let segment = segments
            .get(2)
            .map_or_else(String::new, |s| decode(s, false));
        let quoted = path.contains('\'') || path.contains("%27");
        if quoted && segments.get(1) == Some(&"items") {
            probes.0 += 1;
            assert!(
                // A reproduction of the finding may leave the query out.
                segments.len() == 4
                    && segment.starts_with(SEGMENT)
                    && (q == QUERY || query.is_empty()),
                "a path probe left the captured route or value: {target}"
            );
        }
        if q.contains('\'') {
            probes.1 += 1;
            assert!(
                segments.len() == 4 && segment == SEGMENT && q.starts_with(QUERY),
                "a query probe left the captured route or value: {target}"
            );
        }
    }
    assert!(probes.0 >= 3 && probes.1 >= 3, "{probes:?}: {targets:?}");
    lab.stop();
}
