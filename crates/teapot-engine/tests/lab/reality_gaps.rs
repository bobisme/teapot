//! Lab test of the fixtures for the third-party validation gaps G5 to G8
//! (bn-35jk; `teapot-testbed/src/endpoints/app/gaps.rs`) through a real engine:
//!
//! - G5: `redirect.open` finds an allow-list that only checks that the value
//!   CONTAINS the allowed URL, and stays silent on an exact-match allow-list.
//! - G6: `traversal.file` finds the file five levels down (plain form) and
//!   the three filter-evasion forms, each on the route that needs it, and
//!   stays silent on the clean twin.
//! - G7 and G8: the passive `disclosure.stack-trace` finds the Express HTML
//!   error page, and `disclosure.directory-listing` the `serve-index` and IIS
//!   listings; their lookalike pages give nothing.
//!
//! Every count is the testbed's own recorder, the peer side. The request
//! counts per insertion point are asserted: they are the cost bound of the
//! bone (traversal: at most 13, redirect: at most 8).

use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use std::io::{Read as _, Write as _};
use std::net::TcpStream;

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

const REDIRECT: &str = "redirect.open";
const TRAVERSAL: &str = "traversal.file";
const TRACE: &str = "disclosure.stack-trace";
const LISTING: &str = "disclosure.directory-listing";

/// The declared ceilings (thorough): per run, the check's own sends.
const REDIRECT_CEILING: u64 = 8;
const TRAVERSAL_CEILING: u64 = 13;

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
        lab.call("scope.add", &json!({"target": "127.0.0.1"}))
            .expect("scope");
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

    /// Requests the testbed received (its own counter).
    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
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

    /// One request through the proxy to the testbed; the stored flow's id
    /// once it can be read.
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

    /// For check authors: runs ONE check against ONE captured endpoint in a
    /// real scan and gives the scan's result and the requests the peer
    /// received while it ran. `thorough` sends a check's payloads even where
    /// the probe saw no reaction.
    fn scan_one(&self, check: &str, flow: FlowId) -> (Value, u64) {
        let before = self.requests();
        let report = self
            .call(
                "scan.start",
                &json!({"target": flow.0.to_string(), "checks": check,
                        "profile": "thorough", "wait": true}),
            )
            .unwrap_or_else(|e| panic!("scan of {check}: {e:?}"))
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

/// One scan of `check` at `path`: the report, the peer's count and how many
/// findings of `check` the scan added.
fn scan_page(lab: &Lab, check: &str, path: &str) -> (Value, u64, i64) {
    let flow = lab.base(path);
    let sql = format!("SELECT count(*) FROM findings WHERE check_id = '{check}'");
    let before = lab.query(&sql);
    let (report, sent) = lab.scan_one(check, flow);
    assert_eq!(report["state"], "completed", "{path}: {report}");
    (report, sent, lab.query(&sql) - before)
}

/// The latest finding of `check`: `(confidence, detail field)`.
fn last_finding(lab: &Lab, check: &str, field: &str) -> (String, String) {
    (
        lab.text(&format!(
            "SELECT confidence FROM findings WHERE check_id = '{check}' ORDER BY id DESC LIMIT 1"
        )),
        lab.text(&format!(
            "SELECT json_extract(detail, '$.{field}') FROM findings WHERE check_id = '{check}' ORDER BY id DESC LIMIT 1"
        )),
    )
}

const ALLOWED: &str = "https%3A%2F%2Fallowed.test%2Fapp";

#[test]
fn a_contains_allow_list_is_found_and_an_exact_one_is_silent() {
    let lab = Lab::start();
    let (report, sent, added) = scan_page(
        &lab,
        REDIRECT,
        &format!("/app/gaps/redirect/contains?to={ALLOWED}"),
    );
    assert_eq!(added, 1, "{report}");
    assert_eq!(
        last_finding(&lab, REDIRECT, "shape"),
        ("firm".to_owned(), "allowlist-query".to_owned())
    );
    // Three plain shapes (406), the first allow-list shape, its control.
    let own = own_sends(&report, sent);
    assert_eq!(own, 5, "{report}");
    assert!(own <= REDIRECT_CEILING);

    let (report, sent, added) = scan_page(
        &lab,
        REDIRECT,
        &format!("/app/gaps/redirect/strict?to={ALLOWED}"),
    );
    assert_eq!(added, 0, "{report}");
    // Every shape once, no control: the worst case of a URL-valued point.
    let own = own_sends(&report, sent);
    assert_eq!(own, 7, "{report}");
    assert!(own <= REDIRECT_CEILING);
    lab.stop();
}

#[test]
fn each_traversal_fixture_is_found_by_its_own_form_within_the_ceiling() {
    let lab = Lab::start();
    // (route, variant, the check's own sends: control, probes up to the hit,
    // confirmation)
    for (route, variant, sends) in [
        ("deep", "plain", 3),
        ("strip", "nested-dots", 7),
        ("semi", "semicolon", 8),
        ("ext", "null-byte", 9),
    ] {
        let (report, sent, added) = scan_page(
            &lab,
            TRAVERSAL,
            &format!("/app/gaps/files/{route}?file=readme.md"),
        );
        assert_eq!(added, 1, "{route}: {report}");
        assert_eq!(
            last_finding(&lab, TRAVERSAL, "variant"),
            ("firm".to_owned(), variant.to_owned()),
            "{route}"
        );
        // The scan runs the check at every point of the page (the query
        // value and the path segments); each other point is a silent twin
        // and costs the worst case, 12. The planted point costs `sends`.
        let own = own_sends(&report, sent);
        let runs = report["progress"]["work_ran"].as_u64().expect("work");
        assert_eq!(own, sends + 12 * (runs - 1), "{route}: {report}");
        assert!(own <= TRAVERSAL_CEILING * runs);
    }
    // The finding keeps no file text and no payload.
    let stored = lab.text("SELECT group_concat(detail || title || description, ' ') FROM findings");
    // skip-guard: test data: a path given to the code under test, never looked up here
    for leaked in ["root:x:0:0:", "/bin/bash", "etc/passwd", "..;/"] {
        assert!(!stored.contains(leaked), "{leaked}: {stored}");
    }
    lab.stop();
}

#[test]
fn the_traversal_twin_is_silent_and_costs_the_worst_case() {
    let lab = Lab::start();
    let (report, sent, added) = scan_page(&lab, TRAVERSAL, "/app/gaps/files/safe?file=readme.md");
    assert_eq!(added, 0, "{report}");
    // One control and eleven probes, at every point of the page.
    let own = own_sends(&report, sent);
    let runs = report["progress"]["work_ran"].as_u64().expect("work");
    assert_eq!(own, 12 * runs, "{report}");
    assert!(own <= TRAVERSAL_CEILING * runs);
    lab.stop();
}

/// Waits until every stored flow is decided by the passive runner.
fn settle(lab: &Lab) {
    let n = u64::try_from(lab.query("SELECT count(*) FROM flows")).expect("count");
    let deadline = Instant::now() + GUARD;
    loop {
        let s = lab.started.engine.passive.status();
        if s.newest >= n && s.decided >= s.newest && s.watermark >= s.newest {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the runner never caught up: {s:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_express_page_and_the_two_listings_are_found_and_their_twins_are_silent() {
    let lab = Lab::start();
    let count = |check: &str| {
        lab.query(&format!(
            "SELECT count(*) FROM findings WHERE check_id = '{check}'"
        ))
    };
    // (path, check, findings it adds)
    let pages = [
        ("/app/gaps/error/plain", TRACE, 0),
        ("/app/gaps/error/docs", TRACE, 0),
        ("/app/gaps/listing/ordinary", LISTING, 0),
        ("/app/gaps/listing/prose", LISTING, 0),
        ("/app/gaps/error/express", TRACE, 1),
        ("/app/gaps/listing/serve-index", LISTING, 1),
        ("/app/gaps/listing/iis", LISTING, 1),
    ];
    for (path, check, adds) in pages {
        let before = (count(TRACE), count(LISTING));
        lab.base(path);
        settle(&lab);
        let after = (count(TRACE), count(LISTING));
        let (want_trace, want_listing) = if check == TRACE { (adds, 0) } else { (0, adds) };
        assert_eq!(after.0 - before.0, want_trace, "{path}: trace findings");
        assert_eq!(after.1 - before.1, want_listing, "{path}: listing findings");
    }
    assert_eq!(
        lab.text(&format!(
            "SELECT json_extract(detail, '$.language') FROM findings WHERE check_id = '{TRACE}'"
        )),
        "node"
    );
    // Passive checks send nothing: the testbed saw only the seven fetches.
    assert_eq!(lab.requests(), 7);
    lab.stop();
}

#[test]
fn the_original_url_of_the_redirect_parameter_is_never_stored_shown_or_exported() {
    let lab = Lab::start();
    // A credential-like marker in the path and in an unrecognised query name
    // of the captured value.
    let original = "https%3A%2F%2Fallowed.test%2Fapp%2FPATHMARK-9f2c1%3Fzq%3DQRYMARK-7c1d4";
    let (report, _, added) = scan_page(
        &lab,
        REDIRECT,
        &format!("/app/gaps/redirect/contains?to={original}"),
    );
    assert_eq!(added, 1, "{report}");
    assert_eq!(
        last_finding(&lab, REDIRECT, "shape"),
        ("firm".to_owned(), "allowlist-query".to_owned())
    );
    assert_eq!(
        last_finding(&lab, REDIRECT, "payload").1,
        "https://<reserved-host>/?x=<original>"
    );
    assert_eq!(
        last_finding(&lab, REDIRECT, "reserved_host").1,
        "example.invalid"
    );
    let id = lab.query(&format!(
        "SELECT id FROM findings WHERE check_id = '{REDIRECT}' ORDER BY id DESC LIMIT 1"
    ));
    let stored = lab.text("SELECT group_concat(detail || title || description || coalesce(point, ''), ' ') FROM findings");
    // The evidence flows (the captured request and the answers) stay
    // referenced and show their own URLs, as for every finding; what the
    // check writes into the finding is its `detail`.
    let detail_of = |v: &Value| -> String {
        fn find(v: &Value) -> Option<&Value> {
            match v {
                Value::Object(m) => m
                    .get("detail")
                    .filter(|d| d.get("shape").is_some())
                    .or_else(|| m.values().find_map(find)),
                Value::Array(a) => a.iter().find_map(find),
                _ => None,
            }
        }
        find(v).expect("a finding detail").to_string()
    };
    let shown_value = lab
        .call("findings.show", &json!({"target": id.to_string()}))
        .expect("show")
        .value;
    let shown_raw_value = lab
        .call(
            "findings.show",
            &json!({"target": id.to_string(), "values": true}),
        )
        .expect("show --values")
        .value;
    let exported = lab
        .call("findings.export", &json!({"as": "json"}))
        .expect("export")
        .value;
    let content: Value =
        serde_json::from_str(exported["content"].as_str().expect("content")).expect("json");
    let shown = detail_of(&shown_value);
    let shown_raw = detail_of(&shown_raw_value);
    let exports = detail_of(&content);
    for (what, text) in [
        ("stored", &stored),
        ("show", &shown),
        ("show --values", &shown_raw),
        ("export", &exports),
    ] {
        for marker in ["PATHMARK", "QRYMARK", "9f2c1", "7c1d4", "allowed.test"] {
            assert!(!text.contains(marker), "{what} holds {marker}: {text}");
        }
    }
    lab.stop();
}
