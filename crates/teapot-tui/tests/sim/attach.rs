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
    ClientFrame, FrameDecoder, Hello, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, PROTOCOL_VERSION,
    ServerFrame, Welcome, decode, encode,
};
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::{bounded, bounded_within};
use teapot_tui::app::App;
use teapot_tui::app::attach::{Attachment, CertifiedSource, Endpoint};
use teapot_tui::app::client::{Call, CommandClient as _, SharedClient};
use teapot_tui::bridge::Bridge;
use teapot_tui::bridge::store::ViewStore;
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

/// Hang guard for every wait: never a performance bound.
const HANG: Duration = Duration::from_secs(60);

/// An origin on loopback that answers `count` requests with `200 ok`.
fn origin(count: usize) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let thread = thread::spawn(move || {
        for stream in listener.incoming().take(count) {
            let Ok(stream) = stream else { continue };
            let mut stream = bounded_within(stream, HANG);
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
            via: None,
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
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            HANG,
        );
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
    bind_selection(&mut args, "flows.show", b.client());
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
    let mut stream = bounded_within(TcpStream::connect(target).expect("proxy"), HANG);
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

#[test]
fn certified_source_tracks_a_real_fenced_stream_and_filter_changes() {
    let tmp = tempfile::tempdir().expect("project");
    let engine = Running::start(tmp.path());
    let (mut bridge, feed) = Bridge::new(100_000);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    let filter = attached.tail_filter();
    filter.enable_certified_rows();
    let cache = filter.certified_rows();
    until("fenced empty certificate", || {
        bridge.on_dirty();
        cache.lock().expect("cache").ticket().is_some()
    });
    let before = cache.lock().expect("cache").ticket().expect("ticket");
    assert_eq!(before.rows.len(), 0);
    let (addr, origin_thread) = origin(1);
    engine.get(addr, "/certificate");
    origin_thread.join().expect("origin");
    until("change reconciled in certificate", || {
        bridge.on_dirty();
        cache
            .lock()
            .expect("cache")
            .ticket()
            .is_some_and(|t| t.rows.len() == 1)
    });
    assert!(!cache.lock().expect("cache").valid(&before));
    let current = cache.lock().expect("cache").ticket().expect("ticket");
    filter.set(Some("method:GET".into()));
    assert!(!cache.lock().expect("cache").valid(&current));
    drop(attached);
}

#[test]
fn independent_source_survives_display_filter_transitions_and_guards_publication() {
    use std::sync::Mutex;
    let tmp = tempfile::tempdir().expect("project");
    let engine = Running::start(tmp.path());
    let source = CertifiedSource::start(engine.endpoint()).expect("source");
    assert!(source.fenced_ticket(Duration::ZERO).is_none());
    let (mut bridge, feed) = Bridge::new(100_000);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    until("source ready", || source.fenced_ticket(HANG).is_some());
    let before = source.fenced_ticket(HANG).expect("empty source");
    let generation = Mutex::new(0);
    *generation.lock().expect("generation") = 1;
    attached.tail_filter().set(Some("method:GET".into()));
    assert!(!source.publish_if_current(&before, &generation, 0, || panic!("stale filter")));
    let (addr, origin_thread) = origin(1);
    engine.get(addr, "/source");
    origin_thread.join().expect("origin");
    until("unfiltered source tracks change", || {
        bridge.on_dirty();
        source
            .fenced_ticket(HANG)
            .is_some_and(|ticket| ticket.rows.len() == 1)
    });
    assert!(!source.publish_if_current(&before, &generation, 1, || panic!("stale source")));
    let current = source.fenced_ticket(HANG).expect("current source");
    assert!(source.publish_if_current(&current, &generation, 1, || {}));
    attached.tail_filter().set(None);
    assert!(source.fenced_ticket(HANG).is_some());
    engine
        .cli("scope.add", &json!({"target": "example.test"}))
        .expect("scope change");
    until("scope reset invalidates old ticket", || {
        !source.publish_if_current(&current, &generation, 1, || {})
    });
    until("source recertifies after scope reset", || {
        source.fenced_ticket(HANG).is_some()
    });
    drop(attached);
}

#[test]
fn stalled_refilter_worker_does_not_block_keys_or_publish_old_generation() {
    use std::sync::{Arc, Mutex};
    let tmp = tempfile::tempdir().expect("project");
    let engine = Running::start(tmp.path());
    let source = Arc::new(CertifiedSource::start(engine.endpoint()).expect("source"));
    until("source ready", || source.fenced_ticket(HANG).is_some());
    let ticket = source.fenced_ticket(HANG).expect("ticket");
    let generation = Arc::new(Mutex::new(0_u64));
    let (entered, wait_entered) = mpsc::channel();
    let (resume, wait_resume) = mpsc::channel();
    let (worker_source, worker_generation) = (Arc::clone(&source), Arc::clone(&generation));
    let worker = thread::spawn(move || {
        entered.send(()).expect("entered");
        wait_resume.recv_timeout(HANG).expect("resume");
        worker_source.publish_if_current(&ticket, &worker_generation, 0, || {
            panic!("stale publication")
        })
    });
    wait_entered.recv_timeout(HANG).expect("worker entered");
    let (bridge, _feed) = Bridge::new(10);
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_bridge(bridge));
    sim.key(Key::char('f'));
    sim.type_text("host:example.test");
    assert_eq!(sim.model().filter().text(), "host:example.test");
    *generation.lock().expect("generation") = 1;
    resume.send(()).expect("resume");
    assert!(!worker.join().expect("worker"));
}

#[test]
fn certified_method_and_host_filters_agree_with_real_store_queries() {
    use teapot_api::commands::flows::FlowsListed;
    use teapot_tui::bridge::certified_filter::narrow;
    for corpus in 0_u32..3 {
        let tmp = tempfile::tempdir().expect("project");
        let project = ProjectDir::new(tmp.path().join("p"));
        let acquired = project.acquire("seed-filter-parity").expect("seed project");
        let conn = teapot_store::open::open_write(&project, &acquired.lock).expect("write project");
        conn.execute_batch(&format!("BEGIN; WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<256), r AS (SELECT i, ((i * 1103515245 + {corpus} * 9876543) >> 16) AS v FROM n) INSERT INTO flows (id,state,origin,provenance,started_at,scheme,host,host_rev,port,method,path,status,noise) SELECT i,'complete','proxy','relayed',0,'http',CASE WHEN v%3=0 THEN 'api.example.test' WHEN v%3=1 THEN 'example.test' ELSE 'else.test' END,CASE WHEN v%3=0 THEN 'tset.elpmaxe.ipa' WHEN v%3=1 THEN 'tset.elpmaxe' ELSE 'tset.esle' END,80,CASE WHEN (v >> 2)%2=0 THEN 'GET' ELSE 'POST' END,'/seed',200,CASE WHEN (v >> 4)%5=0 THEN 'static' ELSE 'none' END FROM r; COMMIT;")).expect("seed corpus");
        drop(conn);
        drop(acquired);
        let engine = Running::start(tmp.path());
        let (mut bridge, feed) = Bridge::new(100_000);
        let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
        let filter = attached.tail_filter();
        filter.enable_certified_rows();
        let cache = filter.certified_rows();
        until("complete corpus certificate", || {
            bridge.on_dirty();
            cache
                .lock()
                .expect("cache")
                .ticket()
                .is_some_and(|t| t.rows.len() == 256)
        });
        let ticket = cache.lock().expect("cache").ticket().expect("ticket");
        let atoms = [
            "method:GET",
            "method:POST",
            "host:example.test",
            "host:api.example.test",
            "host:else.test",
            "host:absent.test",
        ];
        let mut seed = 0x9e37_u64 ^ u64::from(corpus);
        for _ in 0..100 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let a = atoms[usize::try_from(seed % 6).expect("index")];
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let b = atoms[usize::try_from(seed % 6).expect("index")];
            let query = match seed % 3 {
                0 => format!("{a} {b}"),
                1 => format!("({a} or {b})"),
                _ => format!("{a} -{b}"),
            };
            let query = if seed & 1 == 0 {
                format!("noise:none ({query})")
            } else {
                query
            };
            let mut local: Vec<_> = narrow(&query, &ticket.rows)
                .expect("supported")
                .iter()
                .map(|r| r.id)
                .collect();
            let response = engine
                .cli("flows.list", &json!({"limit": 1000, "filter": [query]}))
                .expect("query");
            let FlowsListed::Rows(rows) = serde_json::from_value(response.value).expect("rows")
            else {
                panic!("rows expected")
            };
            let mut remote: Vec<_> = rows.iter().map(|r| r.id).collect();
            local.sort_unstable();
            remote.sort_unstable();
            assert_eq!(local, remote);
        }
        assert!(narrow("body:secret", &ticket.rows).is_none());
        assert!(narrow("path:/seed", &ticket.rows).is_none());
        assert!(narrow("noise:none or host:example.test", &ticket.rows).is_none());
        let mut unknown_host = (*ticket.rows[0]).clone();
        unknown_host.host = None;
        assert!(narrow("host:example.test", &[std::sync::Arc::new(unknown_host)]).is_none());
        let mut lossy_method = (*ticket.rows[0]).clone();
        lossy_method.method = Some("G\u{fffd}T".into());
        assert!(narrow("method:GET", &[std::sync::Arc::new(lossy_method)]).is_none());
        drop(attached);
    }
}

/// Release measurement: this writes and loads 100k rows, so it is deliberately
/// ignored in routine tests. Run explicitly with `--release --ignored`.
#[test]
#[ignore = "100k persisted-flow release measurement"]
#[expect(
    clippy::too_many_lines,
    reason = "the measurement follows one engine lifecycle"
)]
fn release_attach_one_hundred_thousand_persisted_flows() {
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let tmp = tempfile::Builder::new()
        .prefix("attach-100k-")
        .tempdir_in(target)
        .expect("project on ext4");
    let runtime = tempfile::Builder::new()
        .prefix("tp-")
        .tempdir_in(std::env::temp_dir())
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
    // skip-guard: a measurement printed beside the result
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
    let refilter_started = Instant::now();
    let pages_before = bridge.stats().snapshot_pages;
    attached
        .tail_filter()
        .set(Some("host:example.test".to_owned()));
    until("100k matching head refilter and fence", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages >= pages_before + 100
            && bridge.loading().is_none()
            && bridge.rows().len() == 100_000
    });
    eprintln!(
        "100k matching head refilter: {:?}; pages {}",
        refilter_started.elapsed(),
        bridge.stats().snapshot_pages - pages_before
    );
    let restore_pages = bridge.stats().snapshot_pages;
    attached.tail_filter().set(None);
    until("restore unfiltered source", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages >= restore_pages + 100
            && bridge.loading().is_none()
            && bridge.rows().len() == 100_000
    });
    attached.enable_local_refilter().expect("local source");
    let source = attached.tail_filter().source().expect("source");
    until("independent 100k source ready", || {
        source
            .fenced_ticket(Duration::from_millis(200))
            .is_some_and(|ticket| ticket.rows.len() == 100_000)
    });
    let previous_epoch = bridge.with_store(ViewStore::epoch);
    let pages_before_local = bridge.stats().snapshot_pages;
    let local_started = Instant::now();
    attached
        .tail_filter()
        .set(Some("host:example.test".to_owned()));
    until("100k local refilter and fence", || {
        bridge.on_dirty();
        bridge.with_store(ViewStore::epoch) != previous_epoch
            && bridge.loading().is_none()
            && bridge.rows().len() == 100_000
    });
    eprintln!(
        "100k local tail refilter: {:?}; pages {}",
        local_started.elapsed(),
        bridge.stats().snapshot_pages - pages_before_local
    );
    let previous_epoch = bridge.with_store(ViewStore::epoch);
    attached.tail_filter().set(None);
    until("restore locally unfiltered view", || {
        bridge.on_dirty();
        bridge.with_store(ViewStore::epoch) != previous_epoch && bridge.loading().is_none()
    });
    let filter = attached.tail_filter();
    filter.enable_certified_rows();
    let cache = filter.certified_rows();
    until("100k certified source", || {
        bridge.on_dirty();
        cache
            .lock()
            .expect("cache")
            .ticket()
            .is_some_and(|ticket| ticket.rows.len() == 100_000)
    });
    let ticket = cache.lock().expect("cache").ticket().expect("ticket");
    let began_narrow = Instant::now();
    let matches = teapot_tui::bridge::certified_filter::narrow("host:example.test", &ticket.rows)
        .expect("supported");
    let narrow_elapsed = began_narrow.elapsed();
    assert_eq!(matches.len(), 100_000);
    assert!(cache.lock().expect("cache").valid(&ticket));
    eprintln!(
        "100k local head evaluator only: {narrow_elapsed:?} (excludes obtaining ticket and publication)"
    );
    let independent = CertifiedSource::start(engine.endpoint()).expect("certified source");
    until("independent source ready", || {
        independent
            .fenced_ticket(Duration::from_millis(200))
            .is_some()
    });
    let generation = std::sync::Mutex::new(0);
    let began_fenced = Instant::now();
    let fenced = independent
        .fenced_ticket(Duration::from_secs(5))
        .expect("fenced ticket");
    let selected = teapot_tui::bridge::certified_filter::narrow(
        "noise:none (host:example.test)",
        &fenced.rows,
    )
    .expect("supported");
    let mut published = 0;
    assert!(independent.publish_if_current(&fenced, &generation, 0, || {
        published = selected.len();
    }));
    eprintln!(
        "100k fenced source plus evaluation and guarded no-op publication: {:?}",
        began_fenced.elapsed()
    );
    assert_eq!(published, 100_000);
    // Exercise the actual filter bar, its worker and the attached tail. The
    // final character changes a zero-match predicate into a 100k match.
    let (ui_bridge, ui_feed) = Bridge::new(100_000);
    let ui_attachment = Attachment::start(engine.endpoint(), ui_feed).expect("UI attach");
    ui_attachment.enable_local_refilter().expect("UI source");
    let ui_source = ui_attachment.tail_filter().source().expect("UI source");
    let app = App::new(LogBuffer::default())
        .with_bridge(ui_bridge)
        .with_client(SharedClient::new(ui_attachment.command_client()))
        .with_tail_filter(ui_attachment.tail_filter());
    let mut sim = Simulator::new(app);
    until("UI and source ready", || {
        sim.event(&Event::Dirty);
        sim.model().bridge().rows().len() == 100_000
            && sim.model().bridge().loading().is_none()
            && ui_source
                .fenced_ticket(Duration::from_millis(200))
                .is_some()
    });
    sim.key(Key::char('f'));
    sim.type_text("host:example.tes");
    until("prior UI query settled", || {
        sim.event(&Event::Dirty);
        sim.model()
            .filter()
            .applied()
            .is_some_and(|a| a.text == "host:example.tes")
            && sim.model().bridge().loading().is_none()
            && sim.model().bridge().rows().is_empty()
    });
    let ui_pages = sim.model().bridge().stats().snapshot_pages;
    let ui_started = Instant::now();
    sim.key(Key::char('t'));
    until("100k UI refilter published and fenced", || {
        sim.event(&Event::Dirty);
        sim.model()
            .filter()
            .applied()
            .is_some_and(|a| a.text == "host:example.test")
            && sim.model().bridge().loading().is_none()
            && sim.model().bridge().rows().len() == 100_000
    });
    eprintln!(
        "100k filter bar to fenced view: {:?}; pages {}",
        ui_started.elapsed(),
        sim.model().bridge().stats().snapshot_pages - ui_pages
    );
    drop(sim);
    drop(ui_attachment);
    let (addr, origin_thread) = origin(1);
    engine.get(addr, "/overflow");
    origin_thread.join().expect("origin");
    until("100001st row invalidates certificate", || {
        bridge.on_dirty();
        bridge.rows().iter().any(|row| row.id > 100_000)
            && cache.lock().expect("cache").ticket().is_none()
    });
    assert!(!cache.lock().expect("cache").valid(&ticket));
    until("independent overflow invalidates old source", || {
        !independent.publish_if_current(&fenced, &generation, 0, || {})
    });
    assert!(
        independent
            .fenced_ticket(Duration::from_millis(200))
            .is_none()
    );
    let pages_before_overflow_reload = bridge.stats().snapshot_pages;
    filter.enable_certified_rows();
    until("100001 rows cannot certify a full snapshot", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages >= pages_before_overflow_reload + 100
            && bridge.loading().is_none()
    });
    assert!(cache.lock().expect("cache").ticket().is_none());
    drop(independent);
    let stats = bridge.stats();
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

#[test]
fn local_refilter_follows_changes_and_falls_back_for_path() {
    let tmp = tempfile::tempdir().expect("project");
    let (origin, served) = origin(3);
    let engine = Running::start(tmp.path());
    engine.get(origin, "/keep");
    engine.get(origin, "/drop");
    let ids = engine.stored(2);
    let (mut bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    attached.enable_local_refilter().expect("source");
    let filter = attached.tail_filter();
    let source = filter.source().expect("source");
    until("local source ready", || {
        bridge.on_dirty();
        bridge.rows().len() == 2
            && bridge.loading().is_none()
            && source
                .fenced_ticket(Duration::from_millis(200))
                .is_some_and(|ticket| ticket.rows.len() == 2)
    });
    let epoch = bridge.with_store(ViewStore::epoch);
    let pages = bridge.stats().snapshot_pages;
    filter.set(Some("host:other.test".to_owned()));
    filter.set(Some("host:127.0.0.1".to_owned()));
    until("latest local filter published", || {
        bridge.on_dirty();
        bridge.with_store(ViewStore::epoch) != epoch
            && bridge.loading().is_none()
            && bridge.rows().iter().map(|row| row.id).collect::<Vec<_>>() == ids
    });
    assert_eq!(bridge.stats().snapshot_pages, pages);
    engine.get(origin, "/later");
    let all = engine.stored(3);
    until("later matching change reconciled", || {
        bridge.on_dirty();
        bridge.rows().iter().map(|row| row.id).collect::<Vec<_>>() == all
    });
    let pages = bridge.stats().snapshot_pages;
    filter.set(Some("path:/drop".to_owned()));
    until("unsupported path uses server", || {
        bridge.on_dirty();
        bridge.stats().snapshot_pages > pages
            && bridge.loading().is_none()
            && bridge.rows().iter().map(|row| row.id).collect::<Vec<_>>() == [ids[1]]
    });
    served.join().expect("origin");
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
        // One frame, one bound; writes through `stream` are not bounded.
        let mut reader = bounded(stream.try_clone().expect("clone"));
        loop {
            if let Some(frame) = decoder.next_frame().expect("a frame") {
                return decode(&frame, MAX_CLIENT_FRAME).expect("a client frame");
            }
            let n = reader.read(&mut buf).expect("read");
            assert!(n > 0, "client closed early");
            decoder.push(&buf[..n]).expect("push");
        }
    };
    let ClientFrame::Hello(_) = next(&mut stream) else {
        panic!("expected hello")
    };
    let welcome = ServerFrame::Welcome(Welcome {
        protocol: PROTOCOL_VERSION,
        build: "test".into(),
        project: "p".into(),
        instance: "i".into(),
        pid: 1,
        directory: None,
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
    bind_selection(&mut args, "flows.show", attached.client());
    let shown = engine.cli("flows.show", &args).expect("resolves");
    assert_eq!(shown_id(&shown), ids[0]);
    drop(attached);
    served.join().expect("origin");
}

/// bn-13yf round 11: `findings list` and `findings export` typed on the
/// command line against a real engine, with a `--severity`,
/// `--min-severity` or `--state` value whose `@` is past the name parser's
/// old 32-character cut: the screen shows the refusal and no prefix of the
/// user information or the password (TESTMARKER-13yf-tui-severity-cut).
#[test]
fn a_severity_or_state_error_never_shows_a_cut_user_information() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Running::start(tmp.path());
    let (bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(attached.command_client()));
    let mut sim = Simulator::new(app);
    let user = format!("S13user{}", "x".repeat(40));
    let value = format!("http://{user}:S13pass@h.test/a");
    assert!(value.find('@').is_some_and(|at| at > 32), "{value}");
    for command in ["list", "export"] {
        for flag in ["--severity", "--min-severity", "--state"] {
            sim.key(Key::char(':'));
            sim.type_text(&format!("findings {command} {flag} {value}"));
            sim.key(Key::new(KeyCode::Enter));
            let mut text = String::new();
            until("the refusal is shown", || {
                sim.event(&Event::Dirty);
                text = sim.screen(200, 30).text();
                text.contains("is not a")
            });
            for marker in ["S13user", "S13pass", "xxxxxxxxxx"] {
                assert!(
                    !text.contains(marker),
                    "{command} {flag}: {marker} in {text}"
                );
            }
            sim.key(Key::new(KeyCode::Esc));
        }
    }
    drop(attached);
}
