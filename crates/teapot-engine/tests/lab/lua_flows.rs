//! Lab tests of bn-2ps4 (M3, notes/m3-layout.md).
//!
//! `t.flows.list` and `t.flows.get` from a command, against a real engine
//! with real captured flows (traffic through the proxy to the testbed on
//! loopback): the plan 8.1 command, the limit and `cut`, paging with
//! `next`, bodies only from `get`, a bad filter. The hook-state error and
//! the argument rules are tested in `teapot-lua` (`api/flows/tests.rs`).
//!
//! The engine runs on its own threads and the check state on a real OS
//! thread, so this is a real-runtime test, not a lab-runtime one; the only
//! waits are hang guards (rule 11).

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_lua::ops::{Caller, Job, JobId, JobKind, JobResult};
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(60);

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
    next_job: u64,
}

impl Running {
    fn start(root: &Path) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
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
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        Self {
            started,
            thread,
            next_job: 1,
        }
    }

    /// One GET through the proxy.
    fn get(&self, origin: SocketAddr, path: &str) {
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
        assert!(reply.starts_with(b"HTTP/1.1 "), "{reply:?}");
    }

    /// Runs `chunk` in the check state as a job and waits for its result.
    fn eval(&mut self, chunk: &str) -> JobResult {
        let id = JobId(self.next_job);
        self.next_job += 1;
        let (tx, rx) = mpsc::channel();
        self.started
            .engine
            .lua
            .submit(Job {
                id,
                kind: JobKind::Eval {
                    chunk: format!("local t = require('teapot') {chunk}"),
                },
                caller: Caller {
                    script: None,
                    depth: 0,
                },
                done: Box::new(move |r| {
                    let _ = tx.send(r);
                }),
            })
            .expect("queued");
        rx.recv_timeout(GUARD).expect("the job finished")
    }

    /// Waits (a hang guard of about 60 s) until `n` flows are stored.
    fn wait_for(&mut self, n: u64) {
        for _ in 0..600 {
            if self.eval("return #t.flows.list()") == Ok(json!(n)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("{n} flows were never stored");
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

fn ok(result: JobResult) -> Value {
    result.unwrap_or_else(|e| panic!("the job failed: {e}"))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine run, one set of captured flows"
)]
fn the_plan_8_1_command_returns_the_paths_of_captured_flows() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let mut engine = Running::start(tmp.path());
    for path in [
        "/hello",
        "/status?code=500",
        "/echo",
        "/status?code=404",
        "/hello",
    ] {
        engine.get(origin, path);
    }
    engine.wait_for(5);

    // The 8.1 shape: a filter, then map.
    let paths = ok(engine
        .eval(r#"return t.flows.list("path:/status"):map(function(f) return f.request.path end)"#));
    assert_eq!(paths, json!(["/status", "/status"]));

    // Newest first, the same order and filter language as `flows list`.
    let ids =
        ok(engine.eval(r#"return t.flows.list("status:>=400"):map(function(f) return f.id end)"#));
    assert_eq!(ids, json!([4, 2]));

    // A list is a table of flow objects: heads and state, no bodies.
    let first = ok(engine.eval(
        r#"
        local l = t.flows.list("")
        local f = l[#l]
        return { n = #l, cut = l.cut, id = f.id, method = f.request.method,
                 host = f.request.host, status = f.response.status, state = f.state,
                 origin = f.origin, body = f.response.body == nil,
                 body_state = f.response.body_state }
        "#,
    ));
    assert_eq!(first["n"], 5);
    assert_eq!(first["cut"], false);
    assert_eq!(first["id"], 1);
    assert_eq!(first["method"], "GET");
    assert_eq!(first["host"], origin.ip().to_string());
    assert_eq!(first["status"], 200);
    assert_eq!(first["origin"], "proxy");
    assert_eq!(first["body"], true);
    assert_eq!(first["body_state"], "not_read");

    // The limit: the result says it was cut, and `next` continues it.
    let paged = ok(engine.eval(
        r#"
        local ids, pages = {}, 0
        local after = nil
        repeat
          local l = t.flows.list("", { limit = 2, after = after })
          pages = pages + 1
          l:each(function(f) ids[#ids + 1] = f.id end)
          assert(#l <= 2)
          if l.cut then assert(l.next ~= nil) else assert(l.next == nil) end
          after = l.next
        until not after
        return { ids = ids, pages = pages }
        "#,
    ));
    assert_eq!(paged, json!({"ids": [5, 4, 3, 2, 1], "pages": 3}));
    let cut = ok(engine.eval(r#"local l = t.flows.list("", { limit = 5 }); return { #l, l.cut }"#));
    assert_eq!(cut, json!([5, false]), "exactly the limit is not cut");
    let cut = ok(engine.eval(r#"local l = t.flows.list("", { limit = 4 }); return { #l, l.cut }"#));
    assert_eq!(cut, json!([4, true]));

    // `get` returns the flow with its bodies.
    let got = ok(engine.eval(
        r"
        local f = t.flows.get(1)
        return { id = f.id, url = f.request.url, status = f.response.status,
                 state = f.response.body_state, body = f.response.body ~= nil and #f.response.body > 0 }
        ",
    ));
    assert_eq!(got["id"], 1);
    assert_eq!(got["url"], format!("http://{origin}/hello"));
    assert_eq!(got["status"], 200);
    assert_eq!(got["state"], "buffered");
    assert_eq!(got["body"], true);

    // Errors are tables pcall catches, with the CLI's reasons.
    let errors = ok(engine.eval(
        r#"
        local ok1, e1 = pcall(t.flows.get, 999)
        local ok2, e2 = pcall(t.flows.list, "nosuchfield:1")
        local ok3, e3 = pcall(t.flows.list, "", { after = "zzz" })
        return { ok1, e1.reason, ok2, e2.reason, ok3, e3.reason }
        "#,
    ));
    assert_eq!(
        errors,
        json!([
            false,
            "no-such-flow",
            false,
            "invalid-filter",
            false,
            "invalid-cursor"
        ])
    );
    engine.stop();
}
