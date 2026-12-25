//! Lab tests of the passive runner on flows that have not ended (bn-3k31k):
//! a body that ends after the runner looked is judged, a part of a body never
//! is, a stream that never ends holds nothing up, other traffic takes no place
//! among the flows that wait, a kill loses none of them, and what still waits
//! is shown.
//!
//! The order is forced, never timed: [`Origin`] keeps back the rest of an
//! answer until the test opens its gate, which it does only after the runner
//! has looked at the flow (or passed over it). The only waits are hang
//! guards (rule 11).

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_engine::engine;
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::{Line, LineReader};
use teapot_test_support::sock::bounded_within;

use crate::passive_checks::{GUARD, JAVA_TRACE, Running, get, layout, ok, options, run_replay};

/// Long enough that nothing in a test is passed over for having waited.
const NEVER: Duration = Duration::from_hours(24);

// ---- The origin ------------------------------------------------------------------------

#[derive(Default)]
struct Gates {
    open: Mutex<BTreeSet<String>>,
    changed: Condvar,
}

impl Gates {
    fn open(&self, path: &str) {
        self.open.lock().expect("gates").insert(path.to_owned());
        self.changed.notify_all();
    }

    /// Waits until `path` is opened, at most [`GUARD`].
    fn wait(&self, path: &str) {
        let open = self.open.lock().expect("gates");
        let _ = self
            .changed
            .wait_timeout_while(open, GUARD, |open| !open.contains(path))
            .expect("gates");
    }
}

/// An origin on loopback that answers with a page holding a stack trace, in
/// two parts for some paths: the second comes when the test opens the path's
/// gate. By the first segment of the path:
///
/// - `slow`: the head and a first tag, then the page;
/// - `stream`: the whole page with no length, then the end;
/// - `cut`: the page as the start of a longer body, then the connection drops;
/// - `bare`: the head of a body, then the connection drops;
/// - `mute`: nothing, then the whole answer;
/// - `script`: a script's head and a first line, then a line that names an
///   endpoint;
/// - `key`: text that ends in an AWS key ID, then a letter more, which makes
///   it none;
/// - `keys`: the same key ID, whole and at once;
/// - `go`: a redirect with a token in its `Location` and the head of a body,
///   then the end;
/// - `plain`: a page with no trace, at once;
/// - any other: the page at once.
struct Origin {
    addr: SocketAddr,
    gates: Arc<Gates>,
}

impl Origin {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let gates = Arc::new(Gates::default());
        let shared = Arc::clone(&gates);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let gates = Arc::clone(&shared);
                std::thread::spawn(move || answer(stream, &gates));
            }
        });
        Self { addr, gates }
    }

    fn host(&self) -> String {
        self.addr.to_string()
    }

    fn release(&self, path: &str) {
        self.gates.open(path);
    }
}

const TEXT: &str = "content-type: text/plain\r\nconnection: close\r\n";

/// What the bundled check of AWS key IDs matches at the end of a text.
const KEY_ID: &str = "key AKIAAAAAAAAAAAAAAAAA";

fn page() -> String {
    format!("<html><pre>{JAVA_TRACE}</pre></html>")
}

fn answer(stream: TcpStream, gates: &Gates) {
    let mut stream = bounded_within(stream, GUARD);
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut length = 0;
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header) {
            Ok(0) | Err(_) => break,
            Ok(_) if header == "\r\n" => break,
            Ok(_) => {}
        }
        if let Some(n) = header.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().expect("a length");
        }
    }
    // Unread bytes would reset the connection at its end.
    if reader.read_exact(&mut vec![0; length]).is_err() {
        return;
    }
    let path = line.split(' ').nth(1).unwrap_or("/").to_owned();
    let page = page();
    let head = |length: Option<usize>| {
        let length = length.map_or_else(String::new, |n| format!("content-length: {n}\r\n"));
        format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n{length}connection: close\r\n\r\n")
    };
    let (now, later) = match path.split('/').nth(1).unwrap_or_default() {
        "slow" => (
            format!("{}{}", head(Some(page.len())), &page[..6]),
            page[6..].to_owned(),
        ),
        "stream" => (format!("{}{page}", head(None)), String::new()),
        "cut" => (format!("{}{page}", head(Some(100_000))), String::new()),
        "bare" => (head(Some(1_000)), String::new()),
        "mute" => (String::new(), format!("{}{page}", head(Some(page.len())))),
        "script" => (
            "HTTP/1.1 200 OK\r\ncontent-type: application/javascript\r\n\
             connection: close\r\n\r\n\"use strict\";\n"
                .to_owned(),
            "fetch(\"/api/orders/archive\");\n".to_owned(),
        ),
        "go" => (
            "HTTP/1.1 302 Found\r\nlocation: /plain?access_token=abcdefgh12345678\r\n\
             content-type: text/html\r\nconnection: close\r\n\r\n<p>"
                .to_owned(),
            String::new(),
        ),
        "key" => (
            format!("HTTP/1.1 200 OK\r\n{TEXT}\r\n{KEY_ID}"),
            "B\n".to_owned(),
        ),
        "keys" => (
            format!("HTTP/1.1 200 OK\r\n{TEXT}\r\n{KEY_ID}\n"),
            String::new(),
        ),
        "plain" => (format!("{}<p>hello</p>", head(Some(12))), String::new()),
        _ => (format!("{}{page}", head(Some(page.len()))), String::new()),
    };
    let waits = matches!(
        path.split('/').nth(1),
        Some("slow" | "stream" | "cut" | "bare" | "mute" | "script" | "key" | "go")
    );
    if stream.write_all(now.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }
    if waits {
        gates.wait(&path);
        stream.restart();
        let _ = stream.write_all(later.as_bytes());
    }
}

// ---- The engine ------------------------------------------------------------------------

/// `lab.head` reads what is there with the head, so its calls say how many
/// flows the runner has looked at. `lab.body` says what it was told of the
/// body.
const SCRIPT: &str = r#"local t = require("teapot")
t.check.passive{
  id = "lab.head", title = "Reads the request", severity = "info",
  run = function(flow) assert(flow.request.host) end,
}
t.check.passive{
  id = "lab.body", title = "Reads the body", severity = "info",
  run = function(flow)
    local r = flow.response
    if r == nil then return nil end
    return { detail = {
      state = r.body_state,
      whole = tostring(r.body_complete),
      trace = (r.body or ""):find("OrderService", 1, true) ~= nil,
    } }
  end,
}
"#;

/// The checks' time limit is far off: these tests are about what is judged.
const CHECKS: &str = "passive-time-ms = 60000\n";

fn start(root: &Path) -> (Running, PathBuf) {
    let project = layout(root, CHECKS, &[("lab", SCRIPT)]);
    let engine = Running::start(root, &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    (engine, project)
}

/// Waits for `done`; `what` names it when it never comes.
///
/// The runner publishes its counts at the end of a look, after the findings
/// and leads are in the store, and the OAuth rules read a flow before it does
/// (bn-39blc). So a count is waited for too, never read right after a row.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + GUARD;
    while !done() {
        assert!(Instant::now() < deadline, "never: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Waits until the runner has looked at `n` flows.
fn looked(engine: &Running, n: u64) {
    until(&format!("{n} flows looked at"), || {
        engine.counters("lab.head").calls >= n
    });
}

/// A GET of `path` on a thread, read to its end.
fn fetch(engine: &Running, origin: &Origin, path: &str) -> JoinHandle<()> {
    fetch_from(engine.started.listener, origin.host(), path)
}

fn fetch_from(listener: SocketAddr, host: String, path: &str) -> JoinHandle<()> {
    let path = path.to_owned();
    std::thread::spawn(move || {
        let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD * 2);
        write!(
            stream,
            "GET http://{host}{path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        // An answer that breaks off may end in an error.
        let _ = stream.read_to_end(&mut Vec::new());
    })
}

fn one(project: &Path, sql: &str) -> i64 {
    open_read(&ProjectDir::new(project))
        .expect("reader")
        .query_row(sql, [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// The paths `table` names with `rule` in `column`.
fn paths(project: &Path, table: &str, column: &str, rule: &str) -> Vec<String> {
    let conn = open_read(&ProjectDir::new(project)).expect("reader");
    let mut rows = conn
        .prepare(&format!(
            "SELECT template FROM {table} WHERE {column} = ?1 ORDER BY template"
        ))
        .expect("prepare");
    rows.query_map([rule], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows")
}

/// Where the bundled check reported a stack trace.
fn traces(project: &Path) -> Vec<String> {
    paths(project, "findings", "check_id", "disclosure.stack-trace")
}

/// Where the bundled rule raised a lead for one.
fn leads(project: &Path) -> Vec<String> {
    paths(project, "leads", "rule", "lead.verbose-error")
}

/// A flow judged twice is one sighting: every trace here is on a path of its
/// own.
fn seen_once(project: &Path) {
    for sql in [
        "SELECT max(seen_count) FROM findings WHERE check_id = 'disclosure.stack-trace'",
        "SELECT max(seen) FROM leads WHERE rule = 'lead.verbose-error'",
    ] {
        assert_eq!(one(project, sql), 1, "{sql}");
    }
}

/// What `lab.body` was told of `path`'s body, at its first report.
fn told(project: &Path, path: &str) -> Value {
    let detail: String = open_read(&ProjectDir::new(project))
        .expect("reader")
        .query_row(
            "SELECT detail FROM findings WHERE check_id = 'lab.body' AND template = ?1",
            [path],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&detail).expect("json")
}

/// Waits until the bytes so far of the bodies still arriving of `flows` flows
/// are in the store. The writer keeps them when it writes something else, so
/// other flows go by.
fn stored_bytes(listener: SocketAddr, host: &str, project: &Path, flows: i64) {
    until("the bytes so far are stored", || {
        get(listener, host, "/plain");
        // A message is stored as received and as sent on.
        one(
            project,
            "SELECT count(DISTINCT m.flow_id) FROM body_pieces AS p \
             JOIN messages AS m ON m.id = p.message_id",
        ) == flows
    });
}

/// The ids in the store's waiting table.
fn stored_waiting(project: &Path) -> i64 {
    one(project, "SELECT count(*) FROM passive_waiting")
}

fn advice(engine: &Running, command: &str) -> Vec<String> {
    engine.advice(command, &json!({}))
}

/// `leads list --wait` ends though a flow is still open, before its bound,
/// and says so.
fn waits_and_says_that_more_may_come(engine: &Running) {
    let codes = engine.advice("leads.list", &json!({"wait": true, "wait_timeout": 60}));
    let has = |code: &str| codes.iter().any(|c| c == code);
    assert!(has("passive-waiting"), "{codes:?}");
    assert!(!has("lead-rules-behind"), "{codes:?}");
}

// ---- The tests -------------------------------------------------------------------------

#[test]
fn a_body_that_ends_after_the_runner_looked_is_judged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    let slow = fetch(&engine, &origin, "/slow/a");
    looked(&engine, 1);
    assert_eq!(traces(&project), Vec::<String>::new());
    // Only now does the rest of the page leave the origin.
    origin.release("/slow/a");
    slow.join().expect("client");
    // A flow after it: when that one is decided, so is the first.
    get(engine.started.listener, &origin.host(), "/plain");
    engine.settle(2);
    assert_eq!(traces(&project), ["/slow/a"]);
    assert_eq!(leads(&project), ["/slow/a"]);
    assert_eq!(
        told(&project, "/slow/a"),
        json!({"state": "buffered", "whole": "true", "trace": true})
    );
    // Every check counts each flow once, and no call as incomplete.
    for check in ["lab.head", "lab.body", "disclosure.stack-trace"] {
        let c = engine.counters(check);
        assert_eq!((c.calls, c.ok), (2, 2), "{check}: {c:?}");
        assert!(c.coverage.is_empty(), "{check}: {c:?}");
    }
    engine.stop();
}

#[test]
fn a_stream_holds_up_no_later_flow_and_gives_what_its_body_holds_when_it_ends() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    let stream = fetch(&engine, &origin, "/stream/a");
    looked(&engine, 1);
    get(engine.started.listener, &origin.host(), "/now");
    // The later flow is judged, though who waits for the checks still waits
    // for the stream: most flows end soon.
    until("the later flow's finding", || traces(&project) == ["/now"]);
    until("only the stream waits", || {
        let s = engine.passive();
        (s.waiting, s.backlog) == (1, 0)
    });
    assert_eq!(engine.passive().decided, 0);
    // Not for ever.
    engine
        .started
        .engine
        .passive
        .set_patience(Duration::ZERO, 100);
    let s = engine.settle(2);
    assert_eq!((s.waiting, s.backlog, s.flows_checked), (1, 0, 1), "{s:?}");
    // The whole page has arrived, but nobody can tell that it is whole.
    assert_eq!(traces(&project), ["/now"]);
    assert_eq!(leads(&project), ["/now"]);
    assert_eq!(engine.counters("lab.body").calls, 1);
    assert_eq!(engine.counters("lab.head").calls, 2);
    // It is shown as not final wherever findings and leads are asked for.
    let status = engine.ok("proxy.status", &json!({}));
    assert_eq!(
        status["health"]["pending"]["passive_waiting"], 1,
        "{status}"
    );
    for command in ["proxy.status", "checks.list", "leads.list"] {
        let codes = advice(&engine, command);
        assert!(
            codes.iter().any(|c| c == "passive-waiting"),
            "{command}: {codes:?}"
        );
    }
    waits_and_says_that_more_may_come(&engine);
    origin.release("/stream/a");
    stream.join().expect("client");
    until("the verdict", || engine.passive().waiting == 0);
    assert_eq!(traces(&project), ["/now", "/stream/a"]);
    assert_eq!(leads(&project), ["/now", "/stream/a"]);
    let c = engine.counters("lab.body");
    assert_eq!((c.calls, c.ok, c.coverage.len()), (2, 2, 0), "{c:?}");
    assert_eq!(engine.counters("lab.head").calls, 2);
    assert_eq!(engine.passive().flows_checked, 2);
    seen_once(&project);
    until("the row is gone", || stored_waiting(&project) == 0);
    assert!(!advice(&engine, "checks.list").contains(&"passive-waiting".to_owned()));
    engine.stop();
}

/// The start of a body can match where the whole does not (th-244ais). It is
/// in the store, and is judged neither for having waited, nor by a passive
/// scan, nor when the flow is given up.
#[test]
fn a_part_of_a_body_is_never_judged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    let passive = &engine.started.engine.passive;
    passive.set_patience(NEVER, 100);
    let keys = || {
        paths(
            &project,
            "findings",
            "check_id",
            "disclosure.secret-aws-access-key",
        )
    };
    let first = fetch(&engine, &origin, "/key/a");
    looked(&engine, 1);
    stored_bytes(engine.started.listener, &origin.host(), &project, 1);
    passive.set_patience(Duration::ZERO, 100);
    // The whole key at once, after it: the check works, and the first flow
    // had all the time it gets.
    get(engine.started.listener, &origin.host(), "/keys/a");
    until("the whole key", || keys().contains(&"/keys/a".to_owned()));
    assert_eq!(keys(), ["/keys/a"], "judged from a part for having waited");
    let report = run_replay(&engine.started, "path:/key/a", 100, false);
    assert_eq!((report.checked, report.open_flows), (1, 1), "{report:?}");
    assert!(report.incomplete_calls > 0, "{report:?}");
    assert_eq!(keys(), ["/keys/a"], "judged from a part by a passive scan");
    // Another flow in progress takes its place.
    passive.set_patience(Duration::ZERO, 1);
    let second = fetch(&engine, &origin, "/key/b");
    until("the first is given up", || {
        engine.passive().judged_open == 1
    });
    assert_eq!(
        keys(),
        ["/keys/a"],
        "judged from a part when it was given up"
    );
    for path in ["/key/a", "/key/b"] {
        origin.release(path);
    }
    first.join().expect("client");
    second.join().expect("client");
    until("the verdict", || engine.passive().waiting == 0);
    assert_eq!(keys(), ["/keys/a"]);
    engine.stop();
}

#[test]
fn a_flow_that_breaks_off_after_its_head_is_judged_from_what_came() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    let cut = fetch(&engine, &origin, "/cut/a");
    let bare = fetch(&engine, &origin, "/bare/a");
    looked(&engine, 2);
    origin.release("/cut/a");
    origin.release("/bare/a");
    cut.join().expect("client");
    bare.join().expect("client");
    get(engine.started.listener, &origin.host(), "/plain");
    engine.settle(3);
    assert_eq!(traces(&project), ["/cut/a"]);
    let cut = told(&project, "/cut/a");
    assert_eq!(
        (&cut["trace"], &cut["whole"]),
        (&json!(true), &json!("false")),
        "{cut}"
    );
    // No byte came of it: that is a body cut short, never "no body".
    let bare = told(&project, "/bare/a");
    assert_ne!(bare["state"], "none", "{bare}");
    assert_eq!(bare["whole"], "false", "{bare}");
    engine.stop();
}

#[test]
fn a_response_that_takes_long_to_start_holds_up_no_later_flow() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine
        .started
        .engine
        .passive
        .set_patience(Duration::ZERO, 100);
    let mute = fetch(&engine, &origin, "/mute/a");
    until("the request is stored", || {
        one(&project, "SELECT count(*) FROM flows") == 1
    });
    get(engine.started.listener, &origin.host(), "/now");
    until("the later flow's finding", || traces(&project) == ["/now"]);
    until("only the first waits", || engine.passive().waiting == 1);
    origin.release("/mute/a");
    mute.join().expect("client");
    until("the verdict", || engine.passive().waiting == 0);
    assert_eq!(traces(&project), ["/mute/a", "/now"]);
    assert_eq!(engine.counters("lab.body").calls, 2);
    engine.stop();
}

#[test]
fn a_held_request_holds_nobody_up_and_is_judged_when_it_is_resumed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    engine.ok(
        "intercept.rules.add",
        &json!({"filter": "path:/held", "direction": "request"}),
    );
    let held = fetch(&engine, &origin, "/held");
    until("the request is held", || held_now(&engine) == 1);
    let s = engine.settle(1);
    assert_eq!((s.decided, s.waiting, s.backlog), (1, 1, 0), "{s:?}");
    waits_and_says_that_more_may_come(&engine);
    // Nor is anything filed of it: it may still be sent elsewhere.
    assert_eq!(engine.counters("lab.head").calls, 0);
    engine.ok("intercept.queue.resume", &json!({"id": 1}));
    held.join().expect("client");
    until("the verdict", || engine.passive().waiting == 0);
    assert_eq!(traces(&project), ["/held"]);
    assert_eq!(leads(&project), ["/held"]);
    assert_eq!(engine.counters("lab.body").calls, 1);
    engine.stop();
}

#[test]
fn past_the_bound_the_oldest_flow_is_given_up_and_counted() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 2);
    let streams: Vec<_> = (1..=3)
        .map(|n| {
            let stream = fetch(&engine, &origin, &format!("/stream/s{n}x"));
            looked(&engine, n);
            stream
        })
        .collect();
    until("one made room", || engine.passive().judged_open == 1);
    let s = engine.passive();
    assert_eq!(s.waiting, 2, "{s:?}");
    // It is counted as judged with a body still open, for every check and rule
    // that wanted it and no other, and none of them found anything.
    let body = engine.counters("lab.body");
    assert_eq!((body.calls, body.reports), (1, 0), "{body:?}");
    for wants_it in ["lab.body", "lead.verbose-error"] {
        let c = engine.counters(wants_it);
        assert_eq!(c.coverage.get("body-open"), Some(&1), "{wants_it}: {c:?}");
        assert_eq!((c.ok, c.failures), (1, 0), "{wants_it}: {c:?}");
    }
    assert!(engine.counters("lab.head").coverage.is_empty());
    let codes = advice(&engine, "proxy.status");
    assert!(
        codes.iter().any(|c| c == "passive-judged-open"),
        "{codes:?}"
    );
    for n in 1..=3 {
        origin.release(&format!("/stream/s{n}x"));
    }
    for stream in streams {
        stream.join().expect("client");
    }
    until("the verdicts", || engine.passive().waiting == 0);
    assert_eq!(traces(&project), ["/stream/s2x", "/stream/s3x"]);
    assert_eq!(leads(&project), ["/stream/s2x", "/stream/s3x"]);
    assert_eq!(engine.counters("lab.body").calls, 3);
    // As the note says, a passive scan has it now.
    run_replay(&engine.started, "path:/stream", 100, false);
    assert_eq!(
        traces(&project),
        ["/stream/s1x", "/stream/s2x", "/stream/s3x"]
    );
    engine.stop();
}

/// th-223nbq: what is out of scope may wait too, but never displaces a flow in
/// scope.
#[test]
fn other_traffic_takes_no_place_among_the_flows_that_wait() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, other) = (Origin::start(), Origin::start());
    let project = layout(tmp.path(), CHECKS, &[("lab", SCRIPT)]);
    let engine = Running::start(tmp.path(), &project);
    let target = format!("http://{}", origin.host());
    engine.ok("scope.add", &json!({"target": target}));
    let passive = &engine.started.engine.passive;
    passive.set_patience(Duration::ZERO, 1);
    let slow = fetch(&engine, &origin, "/slow/a");
    looked(&engine, 1);
    // One place, and it is taken. These have no response head, and one body
    // that does not end.
    let others: Vec<_> = ["/mute/x", "/mute/y", "/stream/z"]
        .into_iter()
        .map(|path| fetch(&engine, &other, path))
        .collect();
    let s = engine.settle(4);
    assert_eq!((s.waiting, s.judged_open), (1, 3), "{s:?}");
    origin.release("/slow/a");
    slow.join().expect("client");
    until("the verdict", || engine.passive().waiting == 0);
    assert_eq!(traces(&project), ["/slow/a"]);
    for path in ["/mute/x", "/mute/y", "/stream/z"] {
        other.release(path);
    }
    for client in others {
        client.join().expect("client");
    }
    engine.stop();
}

/// How many requests are held at intercept.
fn held_now(engine: &Running) -> usize {
    engine
        .ok("intercept.queue.list", &json!({}))
        .as_array()
        .map_or(0, Vec::len)
}

/// A flow out of scope is not lost while it can still be sent into scope: a
/// person edits it, or adds its host, while it is held. It is not shown as
/// waiting before, and one that stays out is dropped.
#[test]
fn a_flow_held_out_of_scope_is_judged_when_it_goes_into_scope() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, added, out) = (Origin::start(), Origin::start(), Origin::start());
    let project = layout(tmp.path(), CHECKS, &[("lab", SCRIPT)]);
    let engine = Running::start(tmp.path(), &project);
    let scope_add = |origin: &Origin| {
        let target = format!("http://{}", origin.host());
        engine.ok("scope.add", &json!({"target": target}));
    };
    scope_add(&origin);
    engine.started.engine.passive.set_patience(NEVER, 100);
    engine.ok(
        "intercept.rules.add",
        &json!({"filter": "path:/held", "direction": "request"}),
    );
    // The first goes to port 80, until it is edited.
    let mut clients = Vec::new();
    for (host, path) in [
        ("127.0.0.1".to_owned(), "/held/edited"),
        (added.host(), "/held/added"),
        (out.host(), "/held/out"),
    ] {
        clients.push(fetch_from(engine.started.listener, host, path));
        until("it is held", || held_now(&engine) == clients.len());
    }
    let s = engine.settle(3);
    assert_eq!((s.decided, s.waiting, s.backlog), (3, 0, 0), "{s:?}");
    until("all three are kept", || stored_waiting(&project) == 3);
    assert!(!advice(&engine, "leads.list").contains(&"passive-waiting".to_owned()));
    let edited = format!(
        "GET http://{}/held/edited HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        origin.host()
    );
    engine.ok(
        "intercept.queue.resume",
        &json!({"id": 1, "request": edited}),
    );
    scope_add(&added);
    for id in [2, 3] {
        engine.ok("intercept.queue.resume", &json!({"id": id}));
    }
    for client in clients {
        client.join().expect("client");
    }
    until("nothing is kept", || stored_waiting(&project) == 0);
    assert_eq!(traces(&project), ["/held/added", "/held/edited"]);
    assert_eq!(leads(&project), ["/held/added", "/held/edited"]);
    seen_once(&project);
    let s = engine.passive();
    assert_eq!(
        (s.flows_checked, s.skipped_out_of_scope, s.judged_open),
        (2, 1, 0),
        "{s:?}"
    );
    // As the docs say, a passive scan judges it once its host is in scope.
    scope_add(&out);
    run_replay(&engine.started, "path:/held/out", 100, false);
    assert_eq!(
        traces(&project),
        ["/held/added", "/held/edited", "/held/out"]
    );
    engine.stop();
}

/// th-223nbq, round 2: the scope at a flow's end decides, not the one it had
/// while it was in progress. Here the host is out of scope when the runner
/// passes the flow, whose response head takes long.
#[test]
fn a_flow_whose_host_leaves_the_scope_and_comes_back_before_its_head_is_judged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    let passive = &engine.started.engine.passive;
    passive.set_patience(NEVER, 100);
    let slow = fetch(&engine, &origin, "/mute/a");
    until("the request is sent on", || {
        one(
            &project,
            "SELECT count(*) FROM messages WHERE kind = 'request_sent'",
        ) == 1
    });
    engine.ok("scope.remove", &json!({"target": "127.0.0.1"}));
    passive.set_patience(Duration::ZERO, 100);
    let s = engine.settle(1);
    assert_eq!((s.waiting, s.flows_checked), (0, 0), "{s:?}");
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    origin.release("/mute/a");
    slow.join().expect("client");
    until("nothing is kept", || stored_waiting(&project) == 0);
    get(engine.started.listener, &origin.host(), "/now");
    until("the later flow's lead", || {
        leads(&project).contains(&"/now".to_owned())
    });
    assert_eq!(traces(&project), ["/mute/a", "/now"]);
    assert_eq!(leads(&project), ["/mute/a", "/now"]);
    seen_once(&project);
    engine.stop();
}

/// The same with the host out of scope at the first look, when the response
/// head is in. Nothing is made of the flow meanwhile.
#[test]
fn a_flow_whose_host_leaves_the_scope_and_comes_back_before_its_end_is_judged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    engine.ok(
        "intercept.rules.add",
        &json!({"filter": "path:/slow", "direction": "request"}),
    );
    let slow = fetch(&engine, &origin, "/slow/a");
    until("it is held", || held_now(&engine) == 1);
    until("it waits", || engine.passive().waiting == 1);
    engine.ok("scope.remove", &json!({"target": "127.0.0.1"}));
    engine.ok("intercept.queue.resume", &json!({"id": 1}));
    until("it was looked at", || engine.passive().waiting == 0);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    get(engine.started.listener, &origin.host(), "/now");
    until("the later flow's lead", || leads(&project) == ["/now"]);
    // Only of the later flow: the first is not loaded again before its end.
    assert_eq!(engine.counters("lab.head").calls, 1);
    origin.release("/slow/a");
    slow.join().expect("client");
    until("nothing is kept", || stored_waiting(&project) == 0);
    assert_eq!(traces(&project), ["/now", "/slow/a"]);
    assert_eq!(leads(&project), ["/now", "/slow/a"]);
    assert_eq!(engine.counters("lab.head").calls, 2);
    seen_once(&project);
    engine.stop();
}

/// One that was sent into scope has its first look with its response head, so
/// a stream gives what its head shows before it ends.
#[test]
fn a_flow_that_went_into_scope_is_looked_at_when_its_head_comes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let project = layout(tmp.path(), CHECKS, &[("lab", SCRIPT)]);
    let engine = Running::start(tmp.path(), &project);
    engine.started.engine.passive.set_patience(NEVER, 100);
    engine.ok(
        "intercept.rules.add",
        &json!({"filter": "path:/stream", "direction": "request"}),
    );
    let stream = fetch(&engine, &origin, "/stream/a");
    until("it is held", || held_now(&engine) == 1);
    let s = engine.settle(1);
    assert_eq!((s.waiting, s.skipped_out_of_scope), (0, 0), "{s:?}");
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.ok("intercept.queue.resume", &json!({"id": 1}));
    looked(&engine, 1);
    until("it waits for its end", || engine.passive().waiting == 1);
    assert_eq!(traces(&project), Vec::<String>::new());
    origin.release("/stream/a");
    stream.join().expect("client");
    until("the verdict", || traces(&project) == ["/stream/a"]);
    assert_eq!(engine.counters("lab.head").calls, 1);
    engine.stop();
}

/// The same for one the runner passed before it was held: its body took long.
#[test]
fn a_slow_upload_out_of_scope_is_judged_when_it_goes_into_scope() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let project = layout(tmp.path(), CHECKS, &[("lab", SCRIPT)]);
    let engine = Running::start(tmp.path(), &project);
    engine
        .started
        .engine
        .passive
        .set_patience(Duration::ZERO, 100);
    engine.ok(
        "intercept.rules.add",
        &json!({"filter": "path:/held", "direction": "request"}),
    );
    let host = origin.host();
    let mut client = bounded_within(
        TcpStream::connect(engine.started.listener).expect("connect"),
        GUARD * 2,
    );
    write!(
        client,
        "POST http://{host}/held/slow HTTP/1.1\r\nhost: {host}\r\ncontent-length: 4\r\n\
         connection: close\r\n\r\nab"
    )
    .expect("write");
    let s = engine.settle(1);
    assert_eq!((s.waiting, s.skipped_out_of_scope), (0, 0), "{s:?}");
    client.write_all(b"cd").expect("write");
    until("it is held", || held_now(&engine) == 1);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.ok("intercept.queue.resume", &json!({"id": 1}));
    let _ = client.read_to_end(&mut Vec::new());
    until("the finding", || traces(&project) == ["/held/slow"]);
    until("nothing is kept", || stored_waiting(&project) == 0);
    engine.stop();
}

/// The connection of the engine's store, for what no traffic can make.
fn store(project: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(ProjectDir::new(project).db_path()).expect("store");
    conn.busy_timeout(GUARD).expect("timeout");
    conn.execute_batch("PRAGMA foreign_keys = ON;").expect("fk");
    conn
}

/// Plants flow `id`, live, a request for `/planted` over HTTP/2 that nothing
/// says has ended; with a whole response when `answered`. In a transaction: a flow
/// with a status and no request is one the engine never writes, and the runner takes
/// it for one out of scope until its end (bn-3crot).
fn plant(conn: &rusqlite::Transaction<'_>, id: i64, method: &str, answered: bool) {
    let headers = teapot_core::flow::Headers::default().to_blob();
    let status = answered.then_some(200);
    conn.execute(
        "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev, \
         port, method, path, status, noise, http_version) VALUES (?1, 'live', 'proxy', 'relayed', \
         ?1, 'http', '127.0.0.1', '1.0.0.721', 80, ?2, '/planted', ?3, 'none', 'HTTP/2')",
        (id, method, status),
    )
    .expect("flow");
    conn.execute(
        "INSERT INTO messages (flow_id, kind, method, target, version, headers, raw_head, \
         started_at, headers_done_at) VALUES (?1, 'request', ?2, X'2f706c616e746564', \
         X'485454502f322e30', ?3, X'', ?1, ?1)",
        (id, method.as_bytes(), &headers),
    )
    .expect("request");
    if answered {
        conn.execute(
            "INSERT INTO messages (flow_id, kind, version, status, reason, headers, raw_head, \
             started_at, headers_done_at, body_done_at) VALUES (?1, 'response', \
             X'485454502f322e30', 200, X'', ?2, X'', ?1, ?1, ?1)",
            (id, &headers),
        )
        .expect("response");
    }
}

/// th-26p88r: over HTTP/2 a request may bring a body whatever its method and
/// its head say, so only its recorded end shows that there is none. A check
/// that does not read it is done, and later flows are not held up.
#[test]
fn an_http2_request_that_has_not_ended_is_not_judged_as_one_without_a_body() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let script = r#"local t = require("teapot")
t.check.passive{
  id = "lab.request", title = "Reads the request body", severity = "info",
  run = function(flow) assert(flow.request.body_state == "none") end,
}
t.check.passive{
  id = "lab.status", title = "Reads the response head", severity = "info",
  run = function(flow) assert(flow.response.status == 200) end,
}
"#;
    let project = layout(tmp.path(), CHECKS, &[("lab", script)]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.started.engine.passive.set_patience(NEVER, 100);
    let mut conn = store(&project);
    for (id, method) in (1_i64..).zip(["GET", "HEAD", "OPTIONS", "DELETE", "TRACE", "POST"]) {
        let tx = conn.transaction().expect("begin");
        plant(&tx, id, method, true);
        tx.commit().expect("commit");
        let n = u64::try_from(id).expect("id");
        until("it waits", || engine.passive().waiting == 1);
        assert_eq!(engine.counters("lab.status").calls, n, "{method}");
        assert_eq!(engine.counters("lab.request").calls, n - 1, "{method}");
        conn.execute_batch(&format!(
            "BEGIN; \
             UPDATE messages SET body_done_at = 1 WHERE flow_id = {id} AND kind = 'request'; \
             UPDATE flows SET state = 'complete' WHERE id = {id}; \
             COMMIT;"
        ))
        .expect("its end");
        until("it is judged", || {
            engine.counters("lab.request").calls == n && engine.passive().waiting == 0
        });
    }
    for check in ["lab.request", "lab.status"] {
        let c = engine.counters(check);
        assert_eq!((c.calls, c.failures), (6, 0), "{check}: {c:?}");
    }
    drop(conn);
    engine.stop();
}

/// th-223nbq: a flow no check runs on is passed at once, response or not.
#[test]
fn a_flow_that_is_never_checked_is_not_waited_for() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    let mut conn = store(&project);
    let tx = conn.transaction().expect("begin");
    plant(&tx, 1, "GET", false);
    tx.execute(
        "INSERT INTO flow_tags (flow_id, tag) VALUES (1, 'browser-own')",
        [],
    )
    .expect("tag");
    plant(&tx, 2, "GET", false);
    tx.execute("UPDATE flows SET origin = 'fuzz' WHERE id = 2", [])
        .expect("origin");
    tx.commit().expect("commit");
    drop(conn);
    let s = engine.settle(2);
    assert_eq!(
        (s.waiting, s.skipped_other, s.skipped_origin),
        (0, 1, 1),
        "{s:?}"
    );
    engine.stop();
}

/// th-1qwp6g: a check that reads what a hook adds after the body, or the times
/// of a response still to come, is judged on the flow as it ended.
#[test]
fn what_a_check_reads_of_a_flow_in_progress_is_not_its_last_word() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let script = r#"local t = require("teapot")
t.on("response", function(flow)
  flow:tag("safe")
  flow.note = "safe"
end)
local function lab(id, run)
  t.check.passive{ id = id, title = id, severity = "info", run = function(flow)
    if run(flow) then return { detail = { seen = true } } end
  end }
end
lab("lab.untagged", function(flow)
  for _, tag in ipairs(flow.tags) do if tag == "safe" then return false end end
  return true
end)
lab("lab.unnoted", function(flow) return flow.note == nil end)
lab("lab.timed", function(flow) return flow.timing.response ~= nil end)
"#;
    let project = layout(tmp.path(), CHECKS, &[("lab", script)]);
    let engine = Running::start(tmp.path(), &project);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.started.engine.passive.set_patience(NEVER, 100);
    engine.ok(
        "intercept.rules.add",
        &json!({"filter": "path:/held", "direction": "request"}),
    );
    let slow = fetch(&engine, &origin, "/slow/a");
    until("it waits", || engine.passive().waiting == 1);
    let held = fetch(&engine, &origin, "/held");
    until("both wait", || engine.passive().waiting == 2);
    origin.release("/slow/a");
    slow.join().expect("client");
    engine.ok("intercept.queue.resume", &json!({"id": 1}));
    held.join().expect("client");
    until("the verdicts", || engine.passive().waiting == 0);
    let found = |check| paths(&project, "findings", "check_id", check);
    assert_eq!(found("lab.untagged"), Vec::<String>::new());
    assert_eq!(found("lab.unnoted"), Vec::<String>::new());
    assert_eq!(found("lab.timed"), ["/held", "/slow/a"]);
    engine.stop();
}

#[test]
fn a_waiting_flow_that_is_deleted_is_dropped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    let stream = fetch(&engine, &origin, "/stream/a");
    looked(&engine, 1);
    until("it waits", || stored_waiting(&project) == 1);
    // `flows delete` refuses a live flow, so what it does to one that ended
    // is done here to the row.
    store(&project)
        .execute_batch("DELETE FROM flows;")
        .expect("delete");
    assert_eq!(stored_waiting(&project), 0, "its row went with it");
    until("it is dropped", || engine.passive().waiting == 0);
    get(engine.started.listener, &origin.host(), "/now");
    until("the later flow's finding", || traces(&project) == ["/now"]);
    origin.release("/stream/a");
    stream.join().expect("client");
    engine.stop();
}

#[test]
fn a_replay_says_which_flows_had_not_ended_and_finds_nothing_in_what_is_open() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    let stream = fetch(&engine, &origin, "/stream/a");
    looked(&engine, 1);
    get(engine.started.listener, &origin.host(), "/plain");
    until("only the stream waits", || {
        let s = engine.passive();
        (s.newest, s.waiting, s.backlog) == (2, 1, 0)
    });
    let report = run_replay(&engine.started, "", 100, false);
    assert_eq!((report.checked, report.open_flows), (2, 1), "{report:?}");
    assert!(report.incomplete_calls > 0, "{report:?}");
    // The flow still waits for its end, and only that gives the finding.
    assert_eq!(traces(&project), Vec::<String>::new());
    assert_eq!(engine.passive().waiting, 1);
    origin.release("/stream/a");
    stream.join().expect("client");
    until("the verdict", || traces(&project) == ["/stream/a"]);
    engine.stop();
}

// ---- The rules that compare flows ------------------------------------------------------

/// Waits until every lead rule is past every flow there is.
fn rules_passed(engine: &Running) {
    engine.ok("leads.list", &json!({"wait": true, "wait_timeout": 60}));
}

#[test]
fn the_oauth_rules_read_a_held_request_once_it_is_resumed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.ok(
        "intercept.rules.add",
        &json!({"filter": "path:/authorize", "direction": "request"}),
    );
    let held = fetch(
        &engine,
        &origin,
        "/authorize?response_type=code&client_id=app",
    );
    until("the request is held", || held_now(&engine) == 1);
    get(engine.started.listener, &origin.host(), "/plain");
    engine.settle(2);
    rules_passed(&engine);
    let no_state = || paths(&project, "leads", "rule", "oauth.no-state");
    assert_eq!(no_state(), Vec::<String>::new());
    engine.ok("intercept.queue.resume", &json!({"id": 1}));
    held.join().expect("client");
    until("the lead", || no_state() == ["/authorize"]);
    engine.stop();
}

#[test]
fn the_oauth_rules_do_not_wait_for_a_body_they_never_read() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine.started.engine.passive.set_patience(NEVER, 100);
    let go = fetch(&engine, &origin, "/go/a");
    until("the lead", || {
        paths(&project, "leads", "rule", "oauth.token-in-url") == ["/go/a"]
    });
    // Its body is still open.
    until("the flow waits", || engine.passive().waiting == 1);
    origin.release("/go/a");
    go.join().expect("client");
    engine.stop();
}

#[test]
fn a_script_whose_body_ends_late_is_read_for_the_endpoints_it_names() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let (engine, project) = start(tmp.path());
    engine
        .started
        .engine
        .passive
        .set_patience(Duration::ZERO, 100);
    let script = fetch(&engine, &origin, "/script/app.js");
    until("the script is stored", || {
        one(&project, "SELECT count(*) FROM flows WHERE status = 200") == 1
    });
    get(engine.started.listener, &origin.host(), "/plain");
    engine.settle(2);
    rules_passed(&engine);
    let bundles = || paths(&project, "leads", "rule", "cross.bundle-endpoints");
    assert_eq!(bundles(), Vec::<String>::new());
    origin.release("/script/app.js");
    script.join().expect("client");
    until("the lead", || bundles() == ["/script/app.js"]);
    engine.stop();
}

// ---- A kill while flows wait -----------------------------------------------------------

const KILL_CHILD_VAR: &str = "TEAPOT_PASSIVE_WAITING_CHILD";
const KILL_ORIGIN_VAR: &str = "TEAPOT_PASSIVE_WAITING_ORIGIN";

/// The child: an engine that has passed two open flows among others, and is
/// killed by the parent.
#[test]
#[ignore = "run by the kill -9 test in a child process"]
fn passive_waiting_child() {
    let Some(dir) = std::env::var_os(KILL_CHILD_VAR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let root = PathBuf::from(dir);
    let project = root.join("p");
    let host = std::env::var(KILL_ORIGIN_VAR).expect("origin");
    let _ = engine::run(options(&root, &project), move |started| {
        let started = started.clone();
        std::thread::spawn(move || {
            started.engine.passive.set_patience(NEVER, 100);
            ok(&started, "scope.add", &json!({"target": "127.0.0.1"}));
            let flows = |n: i64| {
                until("a flow is stored", || {
                    one(&project, "SELECT count(*) FROM flows") == n
                });
            };
            let _a = fetch_from(started.listener, host.clone(), "/stream/a");
            flows(1);
            get(started.listener, &host, "/now");
            flows(2);
            let _b = fetch_from(started.listener, host.clone(), "/stream/b");
            flows(3);
            stored_bytes(started.listener, &host, &project, 2);
            until("both wait and the rest is decided", || {
                stored_waiting(&project) == 2
                    && one(
                        &project,
                        "SELECT watermark = (SELECT max(id) FROM flows) FROM passive_state",
                    ) == 1
            });
            println!("READY");
            std::io::stdout().flush().expect("flush");
        });
    });
}

#[test]
fn after_a_kill_the_flows_that_waited_are_judged_and_no_other() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin = Origin::start();
    let project = layout(tmp.path(), CHECKS, &[("lab", SCRIPT)]);
    let mut child = teapot_test_support::role_command("passive_waiting::passive_waiting_child")
        .args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(KILL_CHILD_VAR, tmp.path())
        .env(KILL_ORIGIN_VAR, origin.host())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child");
    let lines = LineReader::spawn(child.stdout.take().expect("stdout"));
    let ready_by = Instant::now() + GUARD;
    loop {
        let Line::Text(line) = lines.recv_until(ready_by) else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child never had two flows waiting");
        };
        if line.contains("READY") {
            break;
        }
    }
    child.kill().expect("kill");
    let _ = child.wait();
    assert_eq!(traces(&project), ["/now"], "what the kill left");
    assert_eq!(stored_waiting(&project), 2);
    let engine = Running::start(tmp.path(), &project);
    until("the flows that waited are judged", || {
        engine.passive().flows_checked == 2
    });
    engine.settle(3);
    assert_eq!(traces(&project), ["/now", "/stream/a", "/stream/b"]);
    // Two flows, once each: the others were decided before the kill.
    for check in ["lab.head", "lab.body"] {
        assert_eq!(engine.counters(check).calls, 2, "{check}");
    }
    until("no row is left", || stored_waiting(&project) == 0);
    engine.stop();
    seen_once(&project);
}
