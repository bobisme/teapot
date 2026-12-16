//! `flows list|show|tail|export` against a running engine (bn-30v): real
//! traffic through the proxy to the testbed on loopback, the commands over
//! the control socket as a CLI in another terminal sends them, and the same
//! commands in-process (offline) while the engine writes.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{
    ClientKind, CollectItems, CommandError, Confirmation, Envelope, ItemSink, StreamClosed,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::commands::{Offline, offline_registry};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded;
use teapot_testbed::server::Testbed;

// No wait in this file has a deadline of its own (bn-26q2): each waits for the
// event it needs, and ends when that can no longer happen (a channel whose
// sender has gone, a closed connection). A wall-clock deadline fails a test
// whose event is only late, on a machine under load. The hang guard is
// nextest's `slow-timeout` (`.config/nextest.toml`).

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(root: &Path) -> Self {
        Self::start_with(root, "")
    }

    /// As `start`, with more `config.toml` text (bn-2dne: a `[noise]` section).
    fn start_with(root: &Path, extra: &str) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            format!("[proxy]\nport = 0\nworkers = 2\n{extra}"),
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv().expect("the engine started");
        Self { started, thread }
    }

    fn connect(&self) -> Connection {
        Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, Some(self.started.project_id.to_string())),
            &ClientConfig::default(),
        )
        .expect("control socket")
    }

    fn socket(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        self.connect().call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
    }

    fn root(&self) -> &Path {
        &self.started.project_root
    }

    /// One GET through the proxy; the reply's status.
    fn get(&self, origin: SocketAddr, path: &str) -> String {
        let mut stream = bounded(TcpStream::connect(self.started.listener).expect("connect"));
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        String::from_utf8_lossy(&reply)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned()
    }

    /// `flows list --count` until `n` flows are stored (commits are
    /// batched).
    fn wait_for(&self, n: u64) {
        loop {
            let env = self
                .socket("flows.list", &json!({"count": true}))
                .expect("count");
            if env.value["matched"].as_u64() >= Some(n) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// One call in this process with no engine context, as the CLI runs it.
fn offline(root: &Path, command: &str, args: Value) -> Result<Envelope, CommandError> {
    let registry = offline_registry(Some(root.to_owned())).expect("registry");
    let request = teapot_api::registry::Request::new(
        command,
        args,
        teapot_api::registry::Client::new(ClientKind::Cli),
        time::macros::datetime!(2026-11-19 12:00 UTC),
    );
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut items = CollectItems::default();
    let ctx = Offline::new(Some(root.to_owned()));
    let mut future = std::pin::pin!(registry.invoke(&ctx, &request, &mut items));
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => panic!("an offline handler waited"),
    }
}

fn ids(env: &Envelope) -> Vec<u64> {
    env.value
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["id"].as_u64().expect("id"))
        .collect()
}

fn advice<'a>(env: &'a Envelope, kind: &str) -> Option<&'a teapot_api::registry::Advice> {
    env.advice.iter().find(|a| a.kind == kind)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine run: list, page, show and export over the same captured flows"
)]
fn list_show_and_export_over_the_socket_and_offline_while_the_engine_writes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path());
    for path in [
        "/hello",
        "/status?code=500",
        "/echo",
        "/status?code=404",
        "/hello",
    ] {
        assert!(engine.get(origin, path).starts_with("HTTP/1.1 "));
    }
    engine.wait_for(5);

    let env = engine.socket("flows.list", &json!({})).expect("list");
    assert_eq!(ids(&env), [5, 4, 3, 2, 1]);
    let row = &env.value[3];
    assert_eq!(row["method"], "GET");
    assert_eq!(row["path"], "/status");
    assert_eq!(row["query"], "code=500");
    assert_eq!(row["status"], 500);
    assert_eq!(row["host"], origin.ip().to_string());
    // The schema of a row: every column, null when unknown.
    let keys: Vec<&str> = row
        .as_object()
        .expect("row")
        .keys()
        .map(String::as_str)
        .collect();
    for key in [
        "id",
        "method",
        "host",
        "path",
        "status",
        "size",
        "type",
        "time",
        "length",
        "time_ms",
        "state",
        "scheme",
        "port",
        "query",
        "content_type",
        "started_at",
        "error",
    ] {
        assert!(keys.contains(&key), "{key} in {keys:?}");
    }
    assert_eq!(
        env.advice.last().map(|a| a.message.as_str()),
        Some("teapot flows show 5")
    );

    // Filters, and the same answer offline while the engine runs.
    let env = engine
        .socket(
            "flows.list",
            &json!({"filter": ["status:>=400"], "order": "oldest"}),
        )
        .expect("list");
    assert_eq!(ids(&env), [2, 4]);
    let off = offline(
        engine.root(),
        "flows.list",
        json!({"filter": ["status:>=400"], "order": "oldest"}),
    )
    .expect("offline list");
    assert_eq!(ids(&off), [2, 4]);

    // Cursors page every row once.
    let mut seen = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..10 {
        let mut args = json!({"limit": 2, "sort": "status"});
        if let Some(a) = &after {
            args["after"] = json!(a);
        }
        let env = engine.socket("flows.list", &args).expect("page");
        seen.extend(ids(&env));
        match advice(&env, "next-page") {
            Some(a) => after = Some(a.message.trim_start_matches("after ").to_owned()),
            None => break,
        }
    }
    let mut sorted = seen.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, [1, 2, 3, 4, 5], "{seen:?}");

    // show: summary, heads, a decoded body, and whole when whole.
    let env = engine
        .socket("flows.show", &json!({"flow": "1"}))
        .expect("show");
    assert_eq!(env.value["url"], format!("http://{origin}/hello"));
    assert!(
        env.value["response_head"]
            .as_str()
            .is_some_and(|h| h.starts_with("HTTP/1.1 200"))
    );
    assert_eq!(env.value["response_body_info"]["whole"], true);
    assert!(env.value["response_body"].is_string());
    let off = offline(engine.root(), "flows.show", json!({"flow": "@last"})).expect("offline show");
    assert_eq!(off.value["id"], 5);
    let err = engine
        .socket("flows.show", &json!({"flow": "99"}))
        .expect_err("no such flow");
    assert_eq!(err.reason(), "no-such-flow");
    assert_eq!(err.exit().code(), 1);

    // export: through the engine a file path must be absolute; mode 0600.
    let err = engine
        .socket(
            "flows.export",
            &json!({"flows": ["1"], "output": "rel.har"}),
        )
        .expect_err("relative");
    assert_eq!(err.exit().code(), 1, "{err:?}");
    let out: PathBuf = tmp.path().join("all.har");
    let env = engine
        .socket(
            "flows.export",
            &json!({"flows": ["status:>=400"], "output": out.display().to_string()}),
        )
        .expect("export");
    assert_eq!(env.value["flows"], json!([4, 2]));
    assert_eq!(env.value["mode"], "0600");
    let mode = std::fs::metadata(&out).expect("har").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let har: Value = serde_json::from_slice(&std::fs::read(&out).expect("har")).expect("json");
    assert_eq!(har["log"]["entries"].as_array().map(Vec::len), Some(2));

    // A filter syntax error is a usage error over the socket too.
    let err = engine
        .socket("flows.list", &json!({"filter": ["stauts:500"]}))
        .expect_err("bad filter");
    assert_eq!(err.reason(), "invalid-filter");
    assert_eq!(err.exit().code(), 1);

    engine.stop();
    testbed.shutdown();
}

/// Items of a tail, passed to the test thread as they arrive. With a gate,
/// the first item waits for it: a reader that does not read.
struct Live {
    tx: Sender<Value>,
    gate: Option<Receiver<()>>,
}

impl ItemSink for Live {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        if let Some(gate) = self.gate.take() {
            gate.recv().map_err(|_| StreamClosed)?;
        }
        self.tx.send(item).map_err(|_| StreamClosed)
    }
}

fn tail(
    engine: &Running,
    args: Value,
    gate: Option<Receiver<()>>,
) -> (Receiver<Value>, JoinHandle<Result<Envelope, CommandError>>) {
    let mut conn = engine.connect();
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut sink = Live { tx, gate };
        conn.call("flows.tail", &args, Confirmation::Yes, &mut sink)
    });
    (rx, handle)
}

/// bn-2dne: `flows tail` with `noise:` terms (what the TUI follows with noise
/// hidden: `noise:none (<filter>)`). `/status*` is classed telemetry by
/// `[noise] extra`.
#[test]
fn tail_with_a_noise_filter_sends_only_the_flows_of_that_class() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start_with(
        tmp.path(),
        "[noise]\nextra = [{ path = \"/status*\", class = \"telemetry\" }]\n",
    );
    let (hidden, h1) = tail(
        &engine,
        json!({"since": "0", "filter": ["noise:none"]}),
        None,
    );
    let (only, h2) = tail(&engine, json!({"since": "0", "filter": ["is:noise"]}), None);
    let (both, h3) = tail(
        &engine,
        json!({"since": "0", "filter": ["noise:none (path:/hello or path:/status*)"]}),
        None,
    );
    engine.get(origin, "/hello");
    engine.get(origin, "/status?code=204");
    engine.get(origin, "/hello");
    let next = |rx: &Receiver<Value>| rx.recv().expect("a live item");
    for want in [1, 3] {
        let item = next(&hidden);
        assert_eq!(
            (item["id"].as_u64(), item["path"].as_str()),
            (Some(want), Some("/hello"))
        );
        assert_eq!(item["noise"], "none", "{item}");
        let item = next(&both);
        assert_eq!(item["id"], want, "{item}");
    }
    let item = next(&only);
    assert_eq!(
        (item["id"].as_u64(), item["noise"].as_str()),
        (Some(2), Some("telemetry"))
    );
    engine.stop();
    for h in [h1, h2, h3] {
        h.join().expect("tail thread").expect("ended cleanly");
    }
    assert!(
        hidden.try_recv().is_err(),
        "the noise flow never reached noise:none"
    );
    assert!(
        only.try_recv().is_err(),
        "the real flows never reached is:noise"
    );
    assert!(both.try_recv().is_err());
    testbed.shutdown();
}

#[test]
fn tail_receives_flows_as_they_happen_and_ends_when_the_engine_stops() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path());
    // From flow 1 on: anything finished before the subscription is replayed,
    // and nothing is sent twice.
    let (items, handle) = tail(
        &engine,
        json!({"since": "0", "filter": ["path:/hello"]}),
        None,
    );
    for n in 1..=3_u64 {
        engine.get(origin, "/hello");
        engine.get(origin, "/status?code=204");
        // The tail sends each matching flow when it finishes, before the
        // next request is made.
        // Wait for the item, never join the tail: it ends only when the
        // engine stops, so a join while the engine runs never returns
        // (bn-3g23). The wait ends with the tail's thread, which drops the
        // sender.
        let Ok(item) = items.recv() else {
            panic!("the tail ended before a live item for flow {}", n * 2 - 1);
        };
        assert_eq!(item["item"], "flow", "{item}");
        assert_eq!(item["id"], n * 2 - 1, "{item}");
        assert_eq!(item["path"], "/hello");
    }
    engine.stop();
    let end = handle
        .join()
        .expect("tail thread")
        .expect("tail ended cleanly");
    assert_eq!(end.value["ended"], "engine-stopped", "{:?}", end.value);
    assert!(end.value.get("sent").is_none());
    assert_eq!(end.value["last"].as_u64().map(|l| l >= 5), Some(true));
    assert!(items.try_recv().is_err(), "nothing after the end");
    testbed.shutdown();
}

#[test]
fn tail_survives_a_reader_that_stops_reading() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path());
    let (open, gate) = mpsc::channel();
    let (items, handle) = tail(&engine, json!({"since": "0"}), Some(gate));
    for _ in 0..20 {
        engine.get(origin, "/hello");
    }
    engine.wait_for(20);
    // The reader comes back: every flow, once, in order, or a gap that says
    // where to read the rest.
    open.send(()).expect("open the gate");
    let mut got = Vec::new();
    let mut gaps = Vec::new();
    while got.len() < 20 && gaps.is_empty() {
        let item = items.recv().expect("an item");
        match item["item"].as_str() {
            Some("flow") => got.push(item["id"].as_u64().expect("id")),
            _ => gaps.push(item),
        }
    }
    engine.stop();
    let end = handle
        .join()
        .expect("tail thread")
        .expect("tail ended cleanly");
    if gaps.is_empty() {
        assert_eq!(got, (1..=20).collect::<Vec<u64>>());
    } else {
        assert!(gaps[0]["command"].is_string(), "{gaps:?}");
        assert!(advice(&end, "tail-gap").is_some(), "{:?}", end.advice);
    }
    assert_eq!(end.value["ended"], "engine-stopped");
    testbed.shutdown();
}
