//! Lab test of the bundled reflected-XSS check (`xss.reflected`,
//! `crates/teapot-lua/bundled/active-xss.lua`) through the real scan job
//! against the testbed's planted pages (`/app/vuln/xss/*`). Owner: bn-1yet
//! (M5, notes/m5-layout.md).
//!
//! A real engine with NO user scripts: the check comes from the binary's
//! bundled list. Each scan is `scan start <flow> --checks xss.reflected
//! --wait --yes` of one captured endpoint; every count is the testbed's own
//! recorder (the peer), never the scan's number, and is then compared with
//! the number the job kept.
//!
//! - `each_context_is_found_with_its_context_and_its_clean_twin_is_silent`:
//!   the four planted contexts (HTML text, double-quoted attribute,
//!   single-quoted script string, URL attribute) give one `firm` finding
//!   each with the context in it and exactly the probe's 6 requests (3
//!   baselines, 3 probes) plus 2 payloads (the proof and its confirmation);
//!   the escaped twins and the JSON page give none; no probe marker appears
//!   in any finding row; and `findings repro --verify` says `reproduces`
//!   before the testbed fixes the issue and `fixed` after.
//! - `the_payloads_stay_inside_each_profile_and_the_estimate`: the same
//!   planted page in quick, standard and thorough: the peer's count equals
//!   the job's, lies between the dry run's exact-if-silent and its upper
//!   bound, and the payload part is within the profile's 2, 6, 15.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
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

/// The check under test.
const CHECK: &str = "xss.reflected";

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

    /// One request through the proxy to the testbed; the stored flow's id
    /// once it can be read.
    fn base(&self, path: &str) -> FlowId {
        self.base_at(self.testbed.http_addr(), path)
    }

    /// The same to another origin.
    fn base_at(&self, origin: SocketAddr, path: &str) -> FlowId {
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

    /// `POST /app/_fix/<issue>` straight to the testbed (not through the
    /// proxy, and not counted by the caller).
    fn fix(&self, issue: &str) {
        let origin = self.testbed.http_addr();
        let mut stream =
            bounded_within(TcpStream::connect(origin).expect("connect testbed"), GUARD);
        write!(
            stream,
            "POST /app/_fix/{issue} HTTP/1.1\r\nhost: {origin}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 2"), "fixed {issue}");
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

    /// One scan of `flow` by this check in `profile`: the report and the
    /// requests the peer received while it ran.
    fn scan(&self, flow: FlowId, profile: &str) -> (Value, u64) {
        let before = self.requests();
        let report = self
            .call(
                "scan.start",
                &json!({"target": flow.0.to_string(), "checks": CHECK,
                        "profile": profile, "wait": true}),
            )
            .unwrap_or_else(|e| panic!("scan: {e:?}"))
            .value;
        (report, self.requests() - before)
    }

    /// The dry run's `plan.stages`; nothing is sent.
    fn estimate(&self, flow: FlowId, profile: &str) -> Value {
        let before = self.requests();
        let plan = self.ok(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": CHECK,
                    "profile": profile, "dry_run": true}),
        );
        assert_eq!(self.requests(), before, "a dry run sends nothing");
        plan["plan"].clone()
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// The planted pages: the path to capture, the issue to fix, the context
/// the finding names.
const PLANTED: &[(&str, &str, &str)] = &[
    ("/app/vuln/xss/html?q=tea", "xss-html", "html-text"),
    ("/app/vuln/xss/attr?q=tea", "xss-attr", "html-attr-double"),
    (
        "/app/vuln/xss/script?q=tea",
        "xss-script",
        "script-string-single",
    ),
    (
        "/app/vuln/xss/url?next=%2Fapp%2Fvuln%2Findex",
        "xss-url",
        "html-attr-url",
    ),
];

/// The clean twins and the JSON control.
const TWINS: &[&str] = &[
    "/app/vuln/xss/safe-html?q=tea",
    "/app/vuln/xss/safe-attr?q=tea",
    "/app/vuln/xss/safe-script?q=tea",
    "/app/vuln/xss/safe-url?next=%2Fapp%2Fvuln%2Findex",
    "/app/vuln/xss/json?q=tea",
];

/// The probe's marker is `tp` and eight hex digits; none may appear in a
/// finding's rows.
fn has_marker(text: &str) -> bool {
    let b = text.as_bytes();
    b.windows(10)
        .any(|w| w.starts_with(b"tp") && w[2..].iter().all(u8::is_ascii_hexdigit))
}

#[test]
fn each_context_is_found_with_its_context_and_its_clean_twin_is_silent() {
    let lab = Lab::start();

    // The planted pages: one firm finding each, naming its context.
    let mut findings = 0;
    for (path, _, context) in PLANTED {
        let flow = lab.base(path);
        let (report, sent) = lab.scan(flow, "thorough");
        assert_eq!(report["state"], "completed", "{path}: {report}");
        assert_eq!(report["findings"]["reported"], 1, "{path}: {report}");
        findings += 1;
        assert_eq!(
            lab.query("SELECT count(*) FROM findings"),
            findings,
            "{path}: exactly one new finding"
        );
        let row = format!(
            "SELECT confidence || '/' || severity || '/' || json_extract(detail, '$.context') \
             FROM findings WHERE check_id = '{CHECK}' ORDER BY id DESC LIMIT 1"
        );
        assert_eq!(lab.text(&row), format!("firm/medium/{context}"), "{path}");
        let title = lab.text("SELECT title FROM findings ORDER BY id DESC LIMIT 1");
        assert!(
            title.starts_with("Reflected cross-site scripting in "),
            "{title}"
        );
        // The peer saw what the job counted: 3 baselines, 3 probes, and 2
        // payloads (the proof and its confirmation; the probe's own marker
        // is not sent again).
        assert_eq!(report["sent"], json!(sent), "{path}: {report}");
        // bn-zjj3: a finding now triggers the reproduction stage, whose sends
        // are counted separately; the payload stage is still 3 baselines, 3
        // probes and 2 payloads.
        let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
        assert_eq!(sent - repro, 3 + 3 + 2, "{path}: {report}");
    }

    // The clean twins and the JSON page: nothing, and no payload where the
    // probe saw the characters it needs encoded.
    for path in TWINS {
        let flow = lab.base(path);
        let (report, sent) = lab.scan(flow, "thorough");
        assert_eq!(report["state"], "completed", "{path}: {report}");
        assert_eq!(report["findings"]["reported"], 0, "{path}: {report}");
        assert_eq!(report["sent"], json!(sent), "{path}: {report}");
        assert!(sent <= 3 + 3 + 2, "{path}: {sent}: {report}");
    }
    assert_eq!(
        lab.query("SELECT count(*) FROM findings"),
        findings,
        "the twins reported nothing"
    );

    // No probe marker, and nothing of a page, in a finding.
    let rows = lab.text(
        "SELECT group_concat(title || description || remediation || detail || coalesce(point, ''), ' ') \
         FROM findings",
    );
    assert!(!has_marker(&rows), "a probe marker in a finding: {rows}");
    let notes = lab.text("SELECT coalesce(group_concat(note, ' '), '') FROM finding_evidence");
    assert!(
        !has_marker(&notes),
        "a probe marker in the evidence: {notes}"
    );

    // The retest rule reproduces now, and says fixed once the page is.
    for (n, (_, issue, _)) in PLANTED.iter().enumerate() {
        let id = lab.query(&format!(
            "SELECT id FROM findings ORDER BY id LIMIT 1 OFFSET {n}"
        ));
        let args = json!({"target": id.to_string(), "verify": true});
        let verdict = |lab: &Lab| {
            let value = lab.ok("findings.repro", &args);
            let v = &value["verify"];
            assert_eq!(v["judged_by"], "condition", "{issue}: {value}");
            v["verdict"].as_str().expect("verdict").to_owned()
        };
        assert_eq!(verdict(&lab), "reproduces", "{issue}");
        lab.fix(issue);
        assert_eq!(verdict(&lab), "fixed", "{issue}");
    }
    lab.stop();
}

/// An origin that writes `q` into its page as it came, with `types` as the
/// page's `Content-Type` fields.
fn reflecting(types: &'static [&'static str]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = bounded_within(stream.expect("a client"), GUARD);
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let target = head.split(' ').nth(1).unwrap_or_default();
            let q = target.split_once("?q=").map_or("", |(_, q)| q);
            let q = teapot_core::sniff::pretty::percent_decode(q);
            let page = format!("<html><body><p>{q}</p></body></html>");
            let fields: String = types
                .iter()
                .flat_map(|t| ["Content-Type: ", t, "\r\n"])
                .collect();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\n{fields}Content-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
        }
    });
    addr
}

/// th-3j441l: a browser goes by the last type it can read, so a page is judged
/// when any of its types is HTML, from the probe to the check.
#[test]
fn a_page_whose_second_type_is_html_is_found() {
    let lab = Lab::start();
    // A path each: `base_at` finds a flow by it.
    for (path, types, found) in [
        ("/list?q=tea", &["text/plain, text/html"][..], 1),
        ("/fields?q=tea", &["text/plain", "text/html"], 1),
        ("/quoted?q=tea", &["text/plain; note=\"a, text/html\""], 0),
    ] {
        let flow = lab.base_at(reflecting(types), path);
        let (report, _) = lab.scan(flow, "quick");
        assert_eq!(report["state"], "completed", "{types:?}: {report}");
        assert_eq!(report["findings"]["reported"], found, "{types:?}: {report}");
    }
    lab.stop();
}

#[test]
fn the_payloads_stay_inside_each_profile_and_the_estimate() {
    let lab = Lab::start();
    let flow = lab.base("/app/vuln/xss/html?q=tea");
    for (profile, declared) in [("quick", 2u64), ("standard", 6), ("thorough", 15)] {
        let plan = lab.estimate(flow, profile);
        let stage = |name: &str, bound: &str| plan["stages"][name][bound].as_u64().expect(name);
        // The planner counts the declared payloads of the profile, the
        // endpoint's 3 baselines (and the check's own 2, as a bound only:
        // the scan gives the baseline) and the 3 probes.
        assert_eq!(stage("payloads", "at_most"), declared, "{profile}: {plan}");
        // Quick and standard run the check only where the probe saw a
        // reaction; thorough runs it everywhere, and the planner then counts
        // every declared payload as sent (an upper bound for this check,
        // which sends only what a context needs).
        let thorough = profile == "thorough";
        assert_eq!(
            stage("payloads", "exact_if_silent"),
            if thorough { declared } else { 0 },
            "{profile}: {plan}"
        );
        assert_eq!(stage("probes", "exact_if_silent"), 3, "{profile}: {plan}");
        assert_eq!(
            stage("baselines", "exact_if_silent"),
            3,
            "{profile}: {plan}"
        );
        assert_eq!(stage("baselines", "at_most"), 3 + 2, "{profile}: {plan}");
        let exact = plan["requests"]["exact_if_silent"].as_u64().expect("exact");
        let at_most = plan["requests"]["at_most"].as_u64().expect("at most");

        let (report, sent) = lab.scan(flow, profile);
        assert_eq!(report["state"], "completed", "{profile}: {report}");
        assert_eq!(report["sent"], json!(sent), "{profile}: {report}");
        // bn-zjj3: subtract the reproduction stage's sends (counted separately
        // in the report); the payload stage is what this test measures.
        let repro = report["reproductions"]["sent"].as_u64().unwrap_or(0);
        let payloads = sent.checked_sub(3 + 3 + repro).expect("the stages ran");
        assert!(
            payloads <= declared,
            "{profile}: {payloads} payloads of {declared}: {report}"
        );
        assert_eq!(payloads, 2, "{profile}: the proof and its confirmation");
        assert!(
            sent <= at_most && (thorough || exact <= sent),
            "{profile}: {exact} <= {sent} <= {at_most}: {report}"
        );
    }
    lab.stop();
}
