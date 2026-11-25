//! Attached mode and `@sel` with two TUIs (bn-1nb).
//!
//! Against a real engine run in this test process (its control socket, its
//! registry, its `@sel` resolution), with flows made by real requests
//! through its proxy to an origin on loopback; and, for the socket's gap
//! frame, against a fake engine end on a socket pair.
//!
//! Every wait has a hang guard; nothing asserts a duration.
//!
//! Owner: bn-1nb.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::clients::bind_selection;
use teapot_api::registry::{
    ClientKind, CollectItems, CommandError, Confirmation, Envelope, Exit, ItemSink, StreamClosed,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::protocol::{
    ClientFrame, FrameDecoder, Hello, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, ServerFrame, Welcome,
    decode, encode,
};
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::attach::{Attachment, Endpoint};
use teapot_tui::app::client::{Call, CommandClient as _, SharedClient};
use teapot_tui::bridge::Bridge;
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

/// Hang guard for every wait: never a performance bound.
const HANG: Duration = Duration::from_secs(60);

/// An origin on loopback that answers `count` requests with `200 ok`.
fn origin(count: usize) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let thread = thread::spawn(move || {
        for stream in listener.incoming().take(count) {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(HANG));
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                head.push(byte[0]);
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nok",
            );
        }
    });
    (addr, thread)
}

struct Running {
    started: Started,
    thread: Option<JoinHandle<Result<Stopped, EngineError>>>,
}

impl Running {
    fn start(root: &Path) -> Self {
        Self::start_with_runtime(root, &root.join("run"))
    }

    fn start_with_runtime(root: &Path, runtime: &Path) -> Self {
        Self::start_with_config(root, runtime, "")
    }

    fn start_with_config(root: &Path, runtime: &Path, extra: &str) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(runtime).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            format!("[proxy]\nport = 0\nworkers = 2\n{extra}"),
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", runtime)
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = mpsc::channel();
        let thread = thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = match rx.recv_timeout(HANG) {
            Ok(started) => started,
            Err(error) => panic!(
                "the engine did not start: {error}; thread: {:?}",
                thread.join()
            ),
        };
        Self {
            started,
            thread: Some(thread),
        }
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            socket: self.started.control_socket.clone(),
            project: ProjectKey::parse(&self.started.project_id.to_string()).expect("key"),
            instance: self.started.instance.clone(),
        }
    }

    /// One call as a CLI in another terminal sends it.
    fn cli(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, Some(self.started.project_id.to_string())),
            &ClientConfig::default(),
        )
        .expect("control socket")
        .call(
            command,
            args,
            Confirmation::None,
            &mut CollectItems::default(),
        )
    }

    fn get(&self, origin: SocketAddr, path: &str) {
        self.get_as(origin, path, &origin.to_string());
    }

    /// A GET to `origin` whose Host header says `host`.
    fn get_as(&self, origin: SocketAddr, path: &str, host: &str) {
        let mut stream = TcpStream::connect(self.started.listener).expect("connect");
        stream.set_read_timeout(Some(HANG)).expect("hang guard");
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
    }

    /// Waits until the store has `n` flows; their IDs, oldest first.
    fn stored(&self, n: usize) -> Vec<u64> {
        let began = Instant::now();
        loop {
            let listed = self
                .cli("flows.list", &json!({"order": "oldest"}))
                .expect("flows list");
            let ids: Vec<u64> = listed.value.as_array().map_or_else(Vec::new, |rows| {
                rows.iter().filter_map(|r| r["id"].as_u64()).collect()
            });
            if ids.len() >= n {
                return ids;
            }
            assert!(began.elapsed() < HANG, "{listed:?}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn clients(&self) -> Vec<(String, Option<u64>)> {
        let listed = self.cli("clients.list", &json!({})).expect("clients list");
        listed
            .value
            .as_array()
            .expect("rows")
            .iter()
            .map(|c| {
                (
                    c["client"].as_str().expect("id").to_owned(),
                    c["selection"].as_u64(),
                )
            })
            .collect()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.started.shutdown.request();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Waits until `f` holds.
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let began = Instant::now();
    while !f() {
        assert!(began.elapsed() < HANG, "{what}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn shown_id(envelope: &Envelope) -> u64 {
    envelope.value["id"]
        .as_u64()
        .unwrap_or_else(|| panic!("a flow: {envelope:?}"))
}

#[test]
fn two_tuis_at_sel_is_refused_with_the_list_and_resolves_with_a_client() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(2);
    let engine = Running::start(tmp.path());
    engine.get(origin, "/one");
    engine.get(origin, "/two");
    let ids = engine.stored(2);
    let (first, second) = (ids[0], ids[1]);

    let (_bridge_a, feed_a) = Bridge::new(100);
    let a = Attachment::start(engine.endpoint(), feed_a).expect("attach a");
    let (_bridge_b, feed_b) = Bridge::new(100);
    let b = Attachment::start(engine.endpoint(), feed_b).expect("attach b");
    assert_ne!(a.client(), b.client());

    // One TUI's selection, set through the app as the flow table does.
    let app = App::new(LogBuffer::new(10)).with_selection(a.selection());
    app.publish_selection(Some(first));
    b.selection().set(Some(second));
    assert!(a.selection().wait_published(HANG) && b.selection().wait_published(HANG));
    assert_eq!(
        engine.clients(),
        [
            (a.client().to_owned(), Some(first)),
            (b.client().to_owned(), Some(second)),
        ]
    );

    // A CLI with two TUIs attached: refused, with the list.
    let refused = engine
        .cli("flows.show", &json!({"flow": "@sel"}))
        .expect_err("ambiguous");
    assert_eq!(refused.reason(), "sel-ambiguous");
    assert_eq!(refused.exit(), Exit::Usage);
    let list = format!(
        "{}: flow {first}, {}: flow {second}",
        a.client(),
        b.client()
    );
    assert!(refused.message().contains(&list), "{}", refused.message());
    assert!(
        refused.message().contains("--client"),
        "{}",
        refused.message()
    );

    // `--client` (what the CLI's flag does to the arguments): resolved once,
    // and the reply states the ID.
    let mut args = json!({"flow": "@sel"});
    bind_selection(&mut args, b.client());
    let shown = engine.cli("flows.show", &args).expect("resolves");
    assert_eq!(shown_id(&shown), second);
    let stated = shown
        .advice
        .iter()
        .find(|a| a.kind == "selector-resolved")
        .expect("the reply states what @sel was");
    assert!(
        stated
            .message
            .contains(&format!("flow {second}, the selection of {}", b.client())),
        "{}",
        stated.message
    );

    // A TUI's own key acting on `@sel` acts on its own selection.
    let own = a
        .command_client()
        .call(&Call::new("flows.show", json!({"flow": "@sel"})))
        .expect("own selection");
    assert_eq!(shown_id(&own), first);

    // A TUI that goes is gone from the list at once; then `@sel` is the
    // one left.
    drop(app);
    a.detach();
    until("tui-1 detached", || engine.clients().len() == 1);
    let only = engine
        .cli("flows.show", &json!({"flow": "@sel"}))
        .expect("one TUI");
    assert_eq!(shown_id(&only), second);
    drop(b);
    until("both detached", || engine.clients().is_empty());
    let none = engine
        .cli("flows.show", &json!({"flow": "@sel"}))
        .expect_err("no TUI");
    assert_eq!(none.reason(), "sel-no-client");
    served.join().expect("origin");
}

#[test]
fn an_attached_view_holds_what_is_stored_and_what_arrives() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(3);
    let engine = Running::start(tmp.path());
    engine.get(origin, "/before");
    engine.stored(1);
    let (mut bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    engine.get(origin, "/after-1");
    engine.get(origin, "/after-2");
    let want = engine.stored(3);
    until("the view has every stored flow", || {
        bridge.on_dirty();
        bridge.rows().iter().map(|r| r.id).collect::<Vec<_>>() == want
    });
    drop(attached);
    served.join().expect("origin");
}

#[test]
fn committed_tags_notes_and_deletes_refresh_the_attached_filter() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(1);
    let engine = Running::start(tmp.path());
    engine.get(origin, "/tagged");
    let id = engine.stored(1)[0];
    let (mut bridge, feed) = Bridge::new(100);
    let attached = Attachment::start_with(engine.endpoint(), feed, Some("tag:keep".to_owned()))
        .expect("attach");
    until("initial snapshot and fence", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages > 0 && bridge.loading().is_none()
    });
    assert_eq!(bridge.rows(), []);
    engine
        .cli(
            "flows.tag",
            &json!({"target": id.to_string(), "tags": ["keep"]}),
        )
        .expect("tag");
    until("added tag matches", || {
        bridge.on_dirty();
        bridge.rows().iter().any(|r| r.id == id)
    });
    engine
        .cli(
            "flows.tag",
            &json!({"target": id.to_string(), "tags": ["keep"], "remove": true}),
        )
        .expect("remove tag");
    until("removed tag leaves view", || {
        bridge.on_dirty();
        bridge.rows().is_empty()
    });
    let before = bridge.stats().change_batches;
    engine
        .cli(
            "flows.note",
            &json!({"flow": id.to_string(), "text": "reviewed"}),
        )
        .expect("note");
    until("note change re-read", || {
        bridge.stats().change_batches > before
    });
    engine
        .cli(
            "flows.tag",
            &json!({"target": id.to_string(), "tags": ["keep"]}),
        )
        .expect("tag again");
    until("tag matches again", || {
        bridge.on_dirty();
        bridge.rows().iter().any(|r| r.id == id)
    });
    let mut conn = Connection::connect(
        &engine.started.control_socket,
        &Hello::new(ClientKind::Cli, Some(engine.started.project_id.to_string())),
        &ClientConfig::default(),
    )
    .expect("socket");
    conn.call(
        "flows.delete",
        &json!({"target": id.to_string()}),
        Confirmation::Yes,
        &mut CollectItems::default(),
    )
    .expect("delete");
    until("deleted flow leaves view", || {
        bridge.on_dirty();
        bridge.rows().is_empty()
    });
    drop(attached);
    served.join().expect("origin");
}

#[test]
fn a_readable_capture_failed_engine_can_finish_attaching() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Running::start_with_config(
        tmp.path(),
        &tmp.path().join("run"),
        "\n[budget]\nmax-store-mib = 16\ncheck-ms = 100\n",
    );
    let (origin, served) = origin(1);
    engine.get(origin, "/before-failure");
    let id = engine.stored(1)[0];
    let blobs = engine.started.engine.project.blobs_dir();
    std::fs::create_dir_all(&blobs).expect("blob directory");
    let padding = std::fs::File::create(blobs.join("budget-test-padding")).expect("padding");
    padding.set_len(20 * 1024 * 1024).expect("sparse padding");
    until("capture failed", || {
        matches!(
            engine.started.engine.capture.state(),
            teapot_store::budget::CaptureState::CaptureFailed(_)
        )
    });
    let (mut bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach to failed capture");
    until("failed capture snapshot completes", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages > 0
            && bridge.loading().is_none()
            && bridge.rows().iter().any(|r| r.id == id)
    });
    drop(attached);
    drop(padding);
    served.join().expect("origin");
}

#[test]
fn deleting_a_parent_refreshes_its_surviving_child() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let project = ProjectDir::new(tmp.path().join("p"));
    let acquired = project.acquire("seed-parent").expect("seed project");
    let conn = teapot_store::open::open_write(&project, &acquired.lock).expect("write project");
    conn.execute_batch("INSERT INTO flows (id,state,origin,provenance,started_at,method,path,noise) VALUES (1,'complete','proxy','relayed',0,'GET','/parent','none'), (2,'complete','proxy','relayed',0,'GET','/child','none'); UPDATE flows SET parent=1 WHERE id=2;").expect("seed parent and child");
    drop(conn);
    drop(acquired);
    let engine = Running::start(tmp.path());
    let (mut bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    until("parent and child loaded", || {
        bridge.on_dirty();
        bridge.loading().is_none()
            && bridge
                .rows()
                .iter()
                .any(|r| r.id == 2 && r.parent == Some(1))
    });
    let mut conn = Connection::connect(
        &engine.started.control_socket,
        &Hello::new(ClientKind::Cli, Some(engine.started.project_id.to_string())),
        &ClientConfig::default(),
    )
    .expect("socket");
    conn.call(
        "flows.delete",
        &json!({"target": "1"}),
        Confirmation::Yes,
        &mut CollectItems::default(),
    )
    .expect("delete parent");
    until("child parent cleared", || {
        bridge.on_dirty();
        !bridge.rows().iter().any(|r| r.id == 1)
            && bridge
                .rows()
                .iter()
                .any(|r| r.id == 2 && r.parent.is_none())
    });
    drop(attached);
}

#[test]
fn imported_flows_reach_an_already_attached_view() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Running::start(tmp.path());
    let (mut bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    until("initial snapshot and fence", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages > 0 && bridge.loading().is_none()
    });
    let file = tmp.path().join("one.har");
    let har = json!({"log": {"version":"1.2", "creator":{"name":"test","version":"1"}, "entries":[{
        "startedDateTime":"2026-11-19T10:00:00Z", "time":10,
        "request":{"method":"GET","url":"http://example.test/imported","httpVersion":"HTTP/1.1","headers":[],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":0},
        "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"cookies":[],"content":{"size":2,"mimeType":"text/plain","text":"ok"},"redirectURL":"","headersSize":-1,"bodySize":2},
        "cache":{},"timings":{"send":1,"wait":8,"receive":1}
    }]}});
    std::fs::write(&file, serde_json::to_vec(&har).expect("HAR")).expect("write HAR");
    let result = engine
        .cli("flows.import", &json!({"file": file.to_string_lossy()}))
        .expect("import");
    let id = result.value["first_flow"].as_u64().expect("imported flow");
    until("imported flow appears", || {
        bridge.on_dirty();
        bridge.rows().iter().any(|row| row.id == id)
    });
    assert_eq!(bridge.rows().iter().filter(|row| row.id == id).count(), 1);
    drop(attached);
}

#[test]
fn a_refused_connect_reaches_an_already_attached_view() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Running::start(tmp.path());
    let (mut bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    until("initial snapshot and fence", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages > 0 && bridge.loading().is_none()
    });
    let target = engine.started.listener;
    let mut stream = TcpStream::connect(target).expect("proxy");
    stream.set_read_timeout(Some(HANG)).expect("hang guard");
    write!(
        stream,
        "CONNECT {target} HTTP/1.1\r\nhost: {target}\r\nconnection: close\r\n\r\n"
    )
    .expect("CONNECT");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("response");
    assert!(response.starts_with(b"HTTP/1.1 403"));
    let id = engine.stored(1)[0];
    until("refusal arrives", || {
        bridge.on_dirty();
        bridge
            .rows()
            .iter()
            .any(|row| row.id == id && row.state == "error")
    });
    drop(attached);
}

/// Release measurement: this writes and loads 100k rows, so it is deliberately
/// ignored in routine tests. Run explicitly with `--release --ignored`.
#[test]
#[ignore = "100k persisted-flow release measurement"]
fn release_attach_one_hundred_thousand_persisted_flows() {
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let tmp = tempfile::Builder::new()
        .prefix("attach-100k-")
        .tempdir_in(target)
        .expect("project on ext4");
    let runtime = tempfile::Builder::new()
        .prefix("tp-")
        .tempdir_in("/tmp")
        .expect("short socket directory");
    let project = ProjectDir::new(tmp.path().join("p"));
    let acquired = project.acquire("seed-100k").expect("seed project");
    let conn = teapot_store::open::open_write(&project, &acquired.lock).expect("write project");
    conn.execute_batch("BEGIN; WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100000) INSERT INTO flows (id,state,origin,provenance,started_at,scheme,host,host_rev,port,method,path,status,noise) SELECT i,'complete','proxy','relayed',0,'http','example.test','tset.elpmaxe',80,'GET','/seed',200,'none' FROM n; COMMIT;").expect("seed 100k flows");
    drop(conn);
    drop(acquired);
    let engine = Running::start_with_runtime(tmp.path(), runtime.path());
    let (mut bridge, feed) = Bridge::new(100_000);
    let began = Instant::now();
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    until("100k snapshot and fence", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages >= 100
            && bridge.loading().is_none()
            && bridge.rows().len() == 100_000
    });
    let elapsed = began.elapsed();
    let ids: std::collections::HashSet<_> = bridge.rows().iter().map(|row| row.id).collect();
    assert_eq!(ids.len(), 100_000);
    assert!((1..=100_000).all(|id| ids.contains(&id)));
    let stats = bridge.stats();
    assert!(stats.max_snapshot_frame <= MAX_SERVER_FRAME as u64);
    let memory = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rss = memory
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .unwrap_or("VmRSS unavailable");
    let hwm = memory
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap_or("VmHWM unavailable");
    eprintln!(
        "100k attach: {:?}; pages {}; max server-frame payload {} bytes; {}; {}; project {}; socket {}",
        elapsed,
        stats.snapshot_pages,
        stats.max_snapshot_frame,
        rss,
        hwm,
        project.root().display(),
        engine.started.control_socket.display()
    );
    attached.tail_filter().set(Some("tag:bulk".to_owned()));
    until("empty bulk filter is ready", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages > stats.snapshot_pages
            && bridge.loading().is_none()
            && bridge.rows().is_empty()
    });
    let tagged = engine
        .cli(
            "flows.tag",
            &json!({"target": "host:example.test", "tags": ["bulk"]}),
        )
        .expect("bulk tag");
    assert_eq!(tagged.value["count"], json!(100_000));
    until("100k bulk change reconciled after idle", || {
        bridge.on_dirty();
        bridge.loading().is_none() && bridge.rows().len() == 100_000
    });
    assert_eq!(
        bridge
            .rows()
            .iter()
            .map(|row| row.id)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        100_000
    );
    drop(attached);
    drop(engine);
    let _retained_project = tmp.keep();
}

/// The view's flow IDs after a Dirty.
fn shown(sim: &mut Simulator<App>) -> Vec<u64> {
    sim.event(&Event::Dirty);
    sim.model().bridge().rows().iter().map(|r| r.id).collect()
}

/// Waits for the follower to have restarted `flows tail` with a changed
/// filter and reconnected, so that what arrives next comes from the new tail
/// alone. A wait, not a bound.
fn past_the_late_reload() {
    thread::sleep(Duration::from_millis(1500));
}

/// The lead's addition (bn-13v): the flow stream follows the filter bar.
/// A filter applied in the bar restarts `flows tail` with its text, so flows
/// that arrive later match it too; clearing it follows every flow again.
#[test]
fn the_flow_stream_follows_the_applied_filter() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(5);
    let engine = Running::start(tmp.path());
    engine.get(origin, "/keep");
    engine.get(origin, "/drop");
    let before = engine.stored(2);
    let (bridge, feed) = Bridge::new(100);
    let attached = Attachment::start_with(
        engine.endpoint(),
        feed,
        teapot_tui::views::flows::noise::effective("", true),
    )
    .expect("attach");
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(attached.command_client()))
        .with_tail_filter(attached.tail_filter());
    let mut sim = Simulator::new(app);
    until("every stored flow is shown", || shown(&mut sim) == before);

    // Applied in the bar: the stream follows it.
    sim.key(Key::char('f'));
    sim.type_text("path:/keep");
    sim.key(Key::new(KeyCode::Enter));
    let applied = sim.model().filter().applied().expect("applied");
    assert_eq!(applied.text, "path:/keep");
    // Noise is hidden beneath the user's filter by default (bn-2dne).
    assert_eq!(
        attached.tail_filter().get().as_deref(),
        Some("noise:none (path:/keep)")
    );
    until("the view holds only the match", || {
        shown(&mut sim) == [before[0]]
    });
    // Once the restarted tail is up, rows come only from it; every view
    // from here on must lack the later /drop.
    past_the_late_reload();
    engine.get(origin, "/drop");
    let mut views = vec![shown(&mut sim)];
    engine.get(origin, "/keep");
    let all = engine.stored(4);
    until("a later match arrives", || {
        views.push(shown(&mut sim));
        views.last().is_some_and(|v| v.contains(&all[3]))
    });
    assert_eq!(views.last().map(Vec::as_slice), Some(&[all[0], all[3]][..]));
    assert!(
        views.iter().all(|v| !v.contains(&all[2])),
        "the later /drop was shown: {views:?}"
    );

    // Cleared: every flow again, later ones too.
    sim.key(Key::char('f'));
    for _ in 0.."path:/keep".len() {
        sim.key(Key::new(KeyCode::Backspace));
    }
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(attached.tail_filter().get().as_deref(), Some("noise:none"));
    past_the_late_reload();
    engine.get(origin, "/drop");
    let all = engine.stored(5);
    until("every flow, the later /drop too", || shown(&mut sim) == all);

    drop(attached);
    served.join().expect("origin");
}

// ---------------------------------------------------------------------------
// The socket's gap frame, mid-stream (the seam bn-3tu left): a fake engine
// end sends an item, a gap of 5, another item, and only then waits.

fn fake_engine(mut stream: UnixStream, release: &mpsc::Receiver<()>) {
    let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
    let mut buf = [0_u8; 4096];
    let mut next = |stream: &mut UnixStream| -> ClientFrame {
        loop {
            if let Some(frame) = decoder.next_frame().expect("a frame") {
                return decode(&frame, MAX_CLIENT_FRAME).expect("a client frame");
            }
            let n = stream.read(&mut buf).expect("read");
            assert!(n > 0, "client closed early");
            decoder.push(&buf[..n]).expect("push");
        }
    };
    let ClientFrame::Hello(_) = next(&mut stream) else {
        panic!("expected hello")
    };
    let welcome = ServerFrame::Welcome(Welcome {
        protocol: 1,
        build: "test".into(),
        project: "p".into(),
        instance: "i".into(),
        pid: 1,
    });
    let send = |stream: &mut UnixStream, frame: &ServerFrame| {
        stream
            .write_all(&encode(frame, MAX_SERVER_FRAME).expect("encode"))
            .expect("write");
    };
    send(&mut stream, &welcome);
    let ClientFrame::Request(req) = next(&mut stream) else {
        panic!("expected a request")
    };
    let item = |id: u64| ServerFrame::Item {
        id: req.id,
        item: json!({"item": "flow", "id": id}),
    };
    send(&mut stream, &item(1));
    send(
        &mut stream,
        &ServerFrame::Gap {
            id: req.id,
            dropped: 5,
        },
    );
    send(&mut stream, &item(7));
    let _ = release.recv_timeout(HANG);
    send(
        &mut stream,
        &ServerFrame::Done {
            id: req.id,
            exit: Exit::Success,
            body: json!({"tail": {}, "advice": []}),
        },
    );
}

#[derive(Default)]
struct Log(Vec<String>);

struct Items<'a>(&'a std::sync::Mutex<Log>, Option<mpsc::Sender<()>>);

impl ItemSink for Items<'_> {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        let mut log = self.0.lock().expect("log");
        log.0.push(format!("item {}", item["id"]));
        // After the second item the gap has been seen: let the engine end.
        if log.0.len() == 3
            && let Some(tx) = self.1.take()
        {
            let _ = tx.send(());
        }
        drop(log);
        Ok(())
    }
}

#[test]
fn a_gap_frame_is_seen_when_it_arrives_not_only_at_done() {
    let (client, server) = UnixStream::pair().expect("socket pair");
    let (release, released) = mpsc::channel();
    let engine = thread::spawn(move || fake_engine(server, &released));
    let mut conn = Connection::handshake(
        client,
        Path::new("test.sock"),
        &Hello::new(ClientKind::Tui, None),
        &ClientConfig::default(),
    )
    .expect("handshake");
    let log = std::sync::Mutex::new(Log::default());
    let mut on_gap = |n: u64| log.lock().expect("log").0.push(format!("gap {n}"));
    let result = conn
        .invoke_observing(
            "flows.tail",
            &json!({}),
            Confirmation::None,
            &mut Items(&log, Some(release)),
            &mut on_gap,
        )
        .expect("connection")
        .expect("done");
    assert_eq!(log.lock().expect("log").0, ["item 1", "gap 5", "item 7"]);
    // The final result still carries the warning.
    assert!(result.advice.iter().any(|a| a.kind == "stream-gap"));
    engine.join().expect("fake engine");
}

/// bn-2lre: a scope change from the CLI re-marks the rows already in the
/// view store; a flow whose Host header is out of scope is not marked even
/// when its connection's host is in scope.
#[test]
fn a_scope_add_marks_the_rows_already_in_the_view() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // The second request is refused by the engine (its Host header disagrees
    // with its target), so the origin sees one.
    let (origin, served) = origin(1);
    let engine = Running::start(tmp.path());
    engine.get(origin, "/plain");
    engine.get_as(origin, "/odd-host", "evil.test");
    let ids = engine.stored(2);
    let (bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    let app = App::new(LogBuffer::default()).with_bridge(bridge);
    let mut sim = Simulator::new(app);
    until("every stored flow is shown", || shown(&mut sim) == ids);
    let marks = |sim: &mut Simulator<App>| -> Vec<Option<bool>> {
        sim.event(&Event::Dirty);
        sim.model()
            .bridge()
            .rows()
            .iter()
            .map(|r| r.in_scope)
            .collect()
    };
    assert_eq!(marks(&mut sim), [None, None], "no scope, no marker");

    engine
        .cli("scope.add", &json!({"target": origin.ip().to_string()}))
        .expect("scope add");
    let began = Instant::now();
    while marks(&mut sim) != [Some(true), Some(false)] {
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "{:?} {:?} {:?}",
            marks(&mut sim),
            engine.cli("scope.list", &json!({})),
            engine.cli("flows.list", &json!({})).map(|e| e.value)
        );
        thread::sleep(Duration::from_millis(500));
    }
    let screen = sim.screen(160, 24);
    assert!(screen.contains("●"), "{}", screen.text());
    drop(attached);
    served.join().expect("origin");
}

/// bn-2lre: the flow table publishes its cursor, so `@sel` resolves to the
/// flow it is on.
#[test]
fn moving_the_cursor_makes_sel_resolve_to_that_flow() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(2);
    let engine = Running::start(tmp.path());
    engine.get(origin, "/one");
    engine.get(origin, "/two");
    let ids = engine.stored(2);
    let (bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_selection(attached.selection());
    let mut sim = Simulator::new(app);
    until("every stored flow is shown", || shown(&mut sim) == ids);
    // Following: the newest is selected. Move up one.
    sim.key(Key::new(KeyCode::Up));
    assert_eq!(sim.model().selected_flow(), Some(ids[0]));
    until("the selection is published", || {
        engine
            .clients()
            .iter()
            .any(|(c, sel)| c == attached.client() && *sel == Some(ids[0]))
    });
    let mut args = json!({"flow": "@sel"});
    bind_selection(&mut args, attached.client());
    let shown = engine.cli("flows.show", &args).expect("resolves");
    assert_eq!(shown_id(&shown), ids[0]);
    drop(attached);
    served.join().expect("origin");
}
