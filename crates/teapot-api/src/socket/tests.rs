//! End-to-end tests of the control socket (bn-2rt): a real engine-side server
//! on asupersync, real Unix sockets in a temporary runtime directory, the std
//! client, discovery against the real engine lock (teapot-store).

#![allow(
    clippy::unused_async_trait_impl,
    reason = "sample handlers stand in for the engine's async handlers"
)]

use std::future::poll_fn;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, PoisonError};
use std::task::{Poll, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use teapot_store::lock::EngineLock;
use teapot_test_support::sock::{Bounded, bounded_within};
use time::OffsetDateTime;

use super::client::{ClientConfig, ClientError, Connection};
use super::dir::{ProjectKey, SocketPaths};
use super::discovery::{
    Discovered, DiscoveryConfig, DiscoveryError, LockHolder, answering, discover,
};
use super::handshake::{EngineIdentity, HandshakeError};
use super::protocol::{
    ClientFrame, DirectoryId, Hello, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, PROTOCOL_VERSION,
    RequestFrame, ServerFrame, decode, encode, reason,
};
use super::server::{ControlServer, ServeReport, ServerConfig, ServerError};
use crate::registry::{
    ClientKind, CollectItems, Command, CommandError, CommandSpec, Confirmation, Destructive,
    Example, Exit, Handler, ItemSink, Items, NoArgs, Registry, Reply, StreamClosed, StreamHandler,
    Streaming,
};

// ---- Sample commands ----------------------------------------------------

/// What the handlers share: whether a hanging command was cancelled.
#[derive(Default)]
struct Ctx {
    /// Bytes of the answer of `proxy.status`.
    status_bytes: AtomicUsize,
    /// `stop` waits for `release`.
    hold_stop: AtomicBool,
    /// Stops that had their effect.
    stops: AtomicUsize,
    cancelled: AtomicBool,
    started: AtomicBool,
    /// Ends a `test.tail --wait`, as the closed event bus ends `flows tail`.
    release: Stop,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
struct EchoArgs {
    /// Text to echo.
    text: String,
}

struct Echo;

impl Command for Echo {
    type Args = EchoArgs;
    type Output = String;
    const SPEC: CommandSpec = CommandSpec::new("test.echo", "Echo text", "echo")
        .examples(&[Example::new("Echo", "teapot test echo --text hi")])
        .workflow(&[Example::new("Echo", "teapot test echo --text hi --json")]);
}

impl Handler<Ctx> for Echo {
    async fn run(_ctx: &Ctx, args: EchoArgs) -> Result<Reply<String>, CommandError> {
        Ok(Reply::new(args.text).next("teapot test tail"))
    }
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
struct TailArgs {
    /// Items to send.
    #[serde(default)]
    count: u32,
    /// Bytes of padding per item.
    #[serde(default)]
    pad: u32,
    /// Wait forever after the items.
    #[serde(default)]
    hang: bool,
    /// Wait for the test's release after the items, then reply.
    #[serde(default)]
    wait: bool,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
struct TailItem {
    n: u32,
    pad: String,
}

struct Tail;

impl Command for Tail {
    type Args = TailArgs;
    type Output = u32;
    const SPEC: CommandSpec = CommandSpec::new("test.tail", "Stream items", "sent")
        .examples(&[Example::new("Three", "teapot test tail --count 3")])
        .workflow(&[Example::new("Follow", "teapot test tail --json")]);
}

impl Streaming for Tail {
    type Item = TailItem;
}

/// Sets the flag when the hanging command's future is dropped.
struct OnDrop<'a>(&'a AtomicBool);

impl Drop for OnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl StreamHandler<Ctx> for Tail {
    async fn run(
        ctx: &Ctx,
        args: TailArgs,
        mut items: Items<'_, TailItem>,
    ) -> Result<Reply<u32>, CommandError> {
        let mut sent = 0;
        for n in 0..args.count {
            let pad = "x".repeat(args.pad as usize);
            if items.send(&TailItem { n, pad }).is_err() {
                break;
            }
            sent += 1;
        }
        if args.hang {
            let _guard = OnDrop(&ctx.cancelled);
            ctx.started.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        if args.wait {
            ctx.started.store(true, Ordering::SeqCst);
            ctx.release.wait().await;
        }
        Ok(Reply::new(sent))
    }
}

struct Wipe;

impl Command for Wipe {
    type Args = NoArgs;
    type Output = bool;
    const SPEC: CommandSpec = CommandSpec::new("test.wipe", "Wipe everything", "wiped")
        .destructive(Destructive::HumanOnly)
        .examples(&[Example::new("Wipe", "teapot test wipe")])
        .workflow(&[Example::new("Wipe", "teapot test wipe --json")]);
}

impl Handler<Ctx> for Wipe {
    async fn run(_ctx: &Ctx, _args: NoArgs) -> Result<Reply<bool>, CommandError> {
        Ok(Reply::new(true))
    }
}

/// A command of [`super::server::RESERVED_COMMANDS`], with an answer of
/// `Ctx::status_bytes`.
struct Status;

impl Command for Status {
    type Args = NoArgs;
    type Output = String;
    const SPEC: CommandSpec = CommandSpec::new("proxy.status", "Say it runs", "status")
        .examples(&[Example::new("Status", "teapot proxy status")])
        .workflow(&[Example::new("Status", "teapot proxy status --json")]);
}

impl Handler<Ctx> for Status {
    async fn run(ctx: &Ctx, _args: NoArgs) -> Result<Reply<String>, CommandError> {
        Ok(Reply::new(
            "x".repeat(ctx.status_bytes.load(Ordering::SeqCst)),
        ))
    }
}

/// Another: it counts itself, after the test's release if `Ctx::hold_stop`.
struct Halt;

impl Command for Halt {
    type Args = NoArgs;
    type Output = bool;
    const SPEC: CommandSpec = CommandSpec::new("stop", "Halt", "stop")
        .examples(&[Example::new("Stop", "teapot stop")])
        .workflow(&[Example::new("Stop", "teapot stop --json")]);
}

impl Handler<Ctx> for Halt {
    async fn run(ctx: &Ctx, _args: NoArgs) -> Result<Reply<bool>, CommandError> {
        if ctx.hold_stop.load(Ordering::SeqCst) {
            ctx.started.store(true, Ordering::SeqCst);
            ctx.release.wait().await;
        }
        ctx.stops.fetch_add(1, Ordering::SeqCst);
        Ok(Reply::new(true))
    }
}

fn registry() -> Registry<Ctx> {
    let mut r = Registry::new();
    r.register::<Echo>().expect("echo");
    r.register_streaming::<Tail>().expect("tail");
    r.register::<Wipe>().expect("wipe");
    r.register::<Status>().expect("status");
    r.register::<Halt>().expect("stop");
    r
}

// ---- Harness ------------------------------------------------------------

const PROJECT: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "fedcba9876543210fedcba9876543210";

fn key(id: &str) -> ProjectKey {
    ProjectKey::parse(id).expect("key")
}

/// A one-shot stop signal for `ControlServer::serve`.
#[derive(Default)]
struct Stop {
    set: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Stop {
    fn fire(&self) {
        self.set.store(true, Ordering::SeqCst);
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(w) = waker {
            w.wake();
        }
    }

    async fn wait(&self) {
        poll_fn(|tcx| {
            *self.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(tcx.waker().clone());
            if self.set.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// A server running on its own runtime thread.
struct Engine {
    ctx: Arc<Ctx>,
    stop: Arc<Stop>,
    thread: Option<JoinHandle<Result<ServeReport, ServerError>>>,
    instance: String,
}

impl Engine {
    fn start(paths: &SocketPaths, project: &str, instance: &str, config: ServerConfig) -> Self {
        let server =
            ControlServer::bind(paths, EngineIdentity::this_process(key(project), instance))
                .expect("bind");
        Self::serve(server, instance, config)
    }

    fn serve(server: ControlServer, instance: &str, config: ServerConfig) -> Self {
        let ctx = Arc::new(Ctx::default());
        let stop = Arc::new(Stop::default());
        let thread = {
            let ctx = Arc::clone(&ctx);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let rt = RuntimeBuilder::new()
                    .worker_threads(2)
                    .build()
                    .expect("runtime");
                rt.block_on(async move {
                    let cx = Cx::current().expect("cx");
                    let now: super::server::UtcNow = Arc::new(|| OffsetDateTime::UNIX_EPOCH);
                    server
                        .serve(&cx, Arc::new(registry()), ctx, now, config, stop.wait())
                        .await
                })
            })
        };
        Self {
            ctx,
            stop,
            thread: Some(thread),
            instance: instance.to_owned(),
        }
    }

    fn holder(&self) -> LockHolder {
        LockHolder {
            pid: std::process::id(),
            instance: self.instance.clone(),
        }
    }

    fn shut_down(mut self) -> Result<ServeReport, ServerError> {
        self.stop.fire();
        self.thread
            .take()
            .expect("thread")
            .join()
            .expect("server thread")
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop.fire();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    paths: SocketPaths,
}

fn fixture(project: &str) -> Fixture {
    let tmp = tempfile::tempdir().expect("tmp");
    let paths = SocketPaths::new(&tmp.path().join("teapot"), &key(project)).expect("paths");
    Fixture { _tmp: tmp, paths }
}

fn fast() -> DiscoveryConfig {
    DiscoveryConfig {
        start_grace: Duration::from_millis(300),
        retry: Duration::from_millis(10),
        client: ClientConfig {
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Some(Duration::from_secs(10)),
            write_timeout: Duration::from_secs(5),
        },
    }
}

fn no_error() -> Result<Option<LockHolder>, std::io::Error> {
    Ok(None)
}

fn connect(paths: &SocketPaths, holder: &LockHolder, project: &str) -> Connection {
    let probe = || Ok::<_, std::io::Error>(Some(holder.clone()));
    match discover(paths, &key(project), ClientKind::Cli, probe, &fast()).expect("discover") {
        Discovered::Running(conn) => *conn,
        other @ Discovered::NotRunning { .. } => panic!("{other:?}"),
    }
}

/// A raw line-oriented connection for hostile and low-level tests.
///
/// Every frame sent or received has the whole of the bound (a deadline for the
/// operation, not for the connection).
struct Raw {
    stream: Bounded<UnixStream>,
    reader: BufReader<Bounded<UnixStream>>,
}

impl Raw {
    fn open(path: &Path) -> Self {
        let stream = bounded_within(
            UnixStream::connect(path).expect("connect"),
            Duration::from_secs(10),
        );
        let reader = BufReader::new(stream.try_clone().expect("clone"));
        Self { stream, reader }
    }

    fn send(&mut self, frame: &ClientFrame) {
        let bytes = encode(frame, MAX_CLIENT_FRAME).expect("encode");
        self.stream.restart();
        self.stream.write_all(&bytes).expect("write");
    }

    fn hello(&mut self) -> ServerFrame {
        self.send(&ClientFrame::Hello(Hello::new(
            ClientKind::Socket,
            Some(PROJECT.into()),
        )));
        self.recv().expect("welcome")
    }

    /// The next frame, or `None` at end of stream.
    fn recv(&mut self) -> Option<ServerFrame> {
        let mut line = String::new();
        self.stream.restart();
        match self.reader.read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => Some(decode(line.trim_end().as_bytes(), MAX_SERVER_FRAME).expect("frame")),
            Err(e) => panic!("read: {e}"),
        }
    }

    fn request(&mut self, id: u64, command: &str, args: Value, confirmation: Confirmation) {
        self.send(&ClientFrame::Request(RequestFrame {
            id,
            command: command.into(),
            args,
            confirmation,
        }));
    }
}

fn error_reason(frame: Option<ServerFrame>) -> String {
    match frame {
        Some(ServerFrame::Error { body, .. }) => {
            body["error"]["reason"].as_str().expect("reason").to_owned()
        }
        other => panic!("expected an error frame, got {other:?}"),
    }
}

fn wait_for(flag: &AtomicBool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !flag.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---- Tests --------------------------------------------------------------

#[test]
fn end_to_end_request_streaming_and_modes() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());

    // Directory 0700, socket 0600, checked on disk while the engine runs.
    let dir_mode = std::fs::metadata(f.paths.dir())
        .expect("dir")
        .permissions()
        .mode()
        & 0o7777;
    let sock_mode = std::fs::symlink_metadata(f.paths.socket())
        .expect("socket")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!((dir_mode, sock_mode), (0o700, 0o600));

    let mut conn = connect(&f.paths, &engine.holder(), PROJECT);
    assert_eq!(conn.welcome().instance, "inst-1");
    assert_eq!(conn.welcome().project, PROJECT);
    assert_eq!(conn.welcome().pid, std::process::id());

    let env = conn
        .call(
            "test.echo",
            &json!({"text": "hi"}),
            Confirmation::None,
            &mut CollectItems::default(),
        )
        .expect("echo");
    assert_eq!(env.key, "echo");
    assert_eq!(env.value, json!("hi"));
    assert_eq!(env.advice[0].message, "teapot test tail");

    // Streaming on the same connection: items, then the envelope.
    let mut items = CollectItems::default();
    let env = conn
        .call(
            "test.tail",
            &json!({"count": 5}),
            Confirmation::None,
            &mut items,
        )
        .expect("tail");
    assert_eq!(env.value, json!(5));
    let ns: Vec<u64> = items
        .0
        .iter()
        .map(|i| i["n"].as_u64().expect("n"))
        .collect();
    assert_eq!(ns, [0, 1, 2, 3, 4]);

    // A command error comes back as the command's error, with its exit code.
    let err = conn
        .call(
            "test.nope",
            &json!({}),
            Confirmation::None,
            &mut CollectItems::default(),
        )
        .expect_err("unknown");
    assert_eq!((err.exit(), err.reason()), (Exit::Usage, "unknown-command"));
    // ... and the connection is still usable.
    conn.call(
        "test.echo",
        &json!({"text": "again"}),
        Confirmation::None,
        &mut CollectItems::default(),
    )
    .expect("still usable");

    drop(conn);
    engine.shut_down().expect("clean shutdown");
    // The engine removes its socket on the way out; the directory stays.
    assert!(!f.paths.socket().exists());
    assert!(f.paths.dir().is_dir());
}

#[test]
fn client_disconnect_cancels_the_running_command() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());

    let mut raw = Raw::open(f.paths.socket());
    assert!(matches!(raw.hello(), ServerFrame::Welcome(_)));
    raw.request(
        1,
        "test.tail",
        json!({"count": 1, "hang": true}),
        Confirmation::None,
    );
    assert!(matches!(raw.recv(), Some(ServerFrame::Item { id: 1, .. })));
    wait_for(&engine.ctx.started, "the command to start");
    assert!(!engine.ctx.cancelled.load(Ordering::SeqCst));
    drop(raw);
    wait_for(&engine.ctx.cancelled, "the command to be cancelled");
    engine.shut_down().expect("shutdown");
}

/// A sink that takes one item and then reports the receiver gone.
struct OneThenClosed(usize);

impl ItemSink for OneThenClosed {
    fn send(&mut self, _item: Value) -> Result<(), StreamClosed> {
        self.0 += 1;
        if self.0 > 1 {
            Err(StreamClosed)
        } else {
            Ok(())
        }
    }
}

#[test]
fn a_closed_client_sink_cancels_the_command_too() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());
    let mut conn = connect(&f.paths, &engine.holder(), PROJECT);
    // Two items arrive before the hang; the sink refuses the second.
    let err = conn
        .invoke(
            "test.tail",
            &json!({"count": 2, "hang": true}),
            Confirmation::None,
            &mut OneThenClosed(0),
        )
        .expect_err("closed");
    assert!(matches!(err, ClientError::StreamClosed), "{err}");
    wait_for(&engine.ctx.cancelled, "the command to be cancelled");
    assert!(matches!(
        conn.invoke(
            "test.echo",
            &json!({"text": "x"}),
            Confirmation::None,
            &mut CollectItems::default()
        ),
        Err(ClientError::Closed)
    ));
    engine.shut_down().expect("shutdown");
}

#[test]
fn a_slow_client_is_told_about_the_gap() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_queued_items: 8,
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    // The handler sends every item without waiting, so the queue overflows
    // whatever the client does.
    raw.request(
        1,
        "test.tail",
        json!({"count": 500, "pad": 1000}),
        Confirmation::None,
    );
    let (mut items, mut dropped) = (0u64, 0u64);
    loop {
        match raw.recv().expect("frame") {
            ServerFrame::Item { .. } => items += 1,
            ServerFrame::Gap { dropped: n, .. } => dropped += n,
            ServerFrame::Done { exit, body, .. } => {
                assert_eq!(exit, Exit::Success);
                assert_eq!(body["sent"], json!(500));
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(dropped > 0, "items were dropped");
    assert!(items <= 8, "no more than the queue held: {items}");
    assert_eq!(items + dropped, 500);

    // Through the client, the gap becomes advice on the result.
    let mut conn = connect(&f.paths, &engine.holder(), PROJECT);
    let env = conn
        .call(
            "test.tail",
            &json!({"count": 50}),
            Confirmation::None,
            &mut CollectItems::default(),
        )
        .expect("tail");
    assert!(
        env.advice.iter().any(|a| a.kind == "stream-gap"),
        "{:?}",
        env.advice
    );
    drop(engine);
}

#[test]
fn a_final_burst_reports_its_gap_while_the_stream_remains_open() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_queued_items: 1024,
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    raw.request(
        1,
        "test.tail",
        json!({"count": 100_000, "hang": true}),
        Confirmation::None,
    );
    let mut items = 0u64;
    loop {
        match raw.recv().expect("frame") {
            ServerFrame::Item { .. } => items += 1,
            ServerFrame::Gap { dropped, .. } => {
                assert!(dropped > 0);
                assert_eq!(items + dropped, 100_000);
                break; // skip-guard: the stream ends at its checked gap
            }
            other => panic!("unexpected frame before gap: {other:?}"),
        }
    }
    drop(raw);
    drop(engine);
}

#[test]
fn a_single_oversized_item_wakes_the_idle_stream_with_a_gap() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    raw.request(
        1,
        "test.tail",
        json!({"count": 1, "pad": MAX_SERVER_FRAME + 1, "hang": true}),
        Confirmation::None,
    );
    assert!(matches!(
        raw.recv(),
        Some(ServerFrame::Gap { dropped: 1, .. })
    ));
    drop(raw);
    drop(engine);
}

#[test]
fn hostile_frames_close_only_that_connection() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());
    let mut good = connect(&f.paths, &engine.holder(), PROJECT);

    // Garbage after the hello.
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    raw.stream
        .write_all(b"{\"type\":\"request\",\"id\":1\n")
        .expect("write");
    assert_eq!(error_reason(raw.recv()), reason::MALFORMED_FRAME);
    assert!(raw.recv().is_none(), "closed");

    // A frame over the bound, with no newline in sight.
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    let big = vec![b'x'; MAX_CLIENT_FRAME + 10];
    // The engine may close while we are still writing; that is the point.
    let _ = raw.stream.write_all(&big);
    assert_eq!(error_reason(raw.recv()), reason::FRAME_TOO_LARGE);

    // Not UTF-8 instead of a hello.
    let mut raw = Raw::open(f.paths.socket());
    raw.stream.write_all(b"\xff\xfe\n").expect("write");
    assert_eq!(error_reason(raw.recv()), reason::MALFORMED_FRAME);

    // A request before the hello.
    let mut raw = Raw::open(f.paths.socket());
    raw.request(9, "test.echo", json!({"text": "x"}), Confirmation::None);
    assert_eq!(error_reason(raw.recv()), reason::HANDSHAKE_EXPECTED);

    // A second hello.
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    raw.hello_again();
    assert_eq!(error_reason(raw.recv()), reason::HANDSHAKE_EXPECTED);

    // The well-behaved client never noticed.
    good.call(
        "test.echo",
        &json!({"text": "fine"}),
        Confirmation::None,
        &mut CollectItems::default(),
    )
    .expect("unaffected");
    drop(engine);
}

impl Raw {
    fn hello_again(&mut self) {
        self.send(&ClientFrame::Hello(Hello::new(ClientKind::Socket, None)));
    }
}

#[test]
fn handshake_refusals_carry_the_reason() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());

    // A stale version-one client: the welcome first (so the client can
    // explain), then an actionable refusal.
    let mut raw = Raw::open(f.paths.socket());
    let mut hello = Hello::new(ClientKind::Cli, None);
    hello.protocol = 1;
    raw.send(&ClientFrame::Hello(hello));
    assert!(matches!(raw.recv(), Some(ServerFrame::Welcome(w)) if w.protocol == PROTOCOL_VERSION));
    let Some(ServerFrame::Error { body, exit, .. }) = raw.recv() else {
        panic!("refusal");
    };
    assert_eq!(exit, Exit::System);
    assert_eq!(body["error"]["reason"], reason::PROTOCOL_MISMATCH);
    assert!(
        body["error"]["message"]
            .as_str()
            .expect("message")
            .contains("protocol 1"),
        "{body}"
    );
    assert_eq!(
        body["error"]["fix"],
        "teapot proxy stop && teapot proxy start"
    );

    // Wrong project in the hello.
    let mut raw = Raw::open(f.paths.socket());
    raw.send(&ClientFrame::Hello(Hello::new(
        ClientKind::Cli,
        Some(OTHER.into()),
    )));
    assert!(matches!(raw.recv(), Some(ServerFrame::Welcome(_))));
    assert_eq!(error_reason(raw.recv()), reason::WRONG_PROJECT);

    // A client that claims to be the engine.
    let mut raw = Raw::open(f.paths.socket());
    raw.send(&ClientFrame::Hello(Hello::new(ClientKind::Engine, None)));
    assert!(matches!(raw.recv(), Some(ServerFrame::Welcome(_))));
    assert_eq!(error_reason(raw.recv()), reason::CLIENT_KIND_REFUSED);

    // Client side: the lock names another instance than the one answering.
    let probe = || {
        Ok::<_, std::io::Error>(Some(LockHolder {
            pid: 1,
            instance: "inst-other".into(),
        }))
    };
    let err = discover(&f.paths, &key(PROJECT), ClientKind::Cli, probe, &fast())
        .expect_err("wrong engine");
    assert!(
        matches!(
            &err,
            DiscoveryError::Client { error: ClientError::Handshake(HandshakeError::WrongEngine { got, .. }), .. }
                if got == "inst-1"
        ),
        "{err}"
    );
    assert_eq!(CommandError::from(err).reason(), reason::WRONG_ENGINE);
    drop(engine);
}

#[test]
fn typed_confirmation_counts_only_from_a_terminal_client() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());
    // The CLI collected the typed phrase: allowed.
    let mut conn = connect(&f.paths, &engine.holder(), PROJECT);
    conn.call(
        "test.wipe",
        &json!({}),
        Confirmation::Typed,
        &mut CollectItems::default(),
    )
    .expect("typed at a terminal");
    // Without it: refused, exit 4.
    let err = conn
        .call(
            "test.wipe",
            &json!({}),
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
        .expect_err("needs a person");
    assert_eq!(err.exit(), Exit::Refused);
    // A plain socket client claiming a typed confirmation gets only --yes.
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    raw.request(1, "test.wipe", json!({}), Confirmation::Typed);
    let Some(ServerFrame::Done { exit, body, .. }) = raw.recv() else {
        panic!("done");
    };
    assert_eq!(exit, Exit::Refused);
    assert_eq!(body["error"]["reason"], "human-confirmation-required");
    drop(engine);
}

#[test]
fn idle_and_connection_limits() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_connections: 1,
        idle_timeout: Duration::from_secs(1),
        handshake_timeout: Duration::from_secs(1),
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);

    // An idle connection is closed with the reason.
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    assert_eq!(error_reason(raw.recv()), reason::IDLE_TIMEOUT);
    assert!(raw.recv().is_none());
    drop(raw);

    // bn-1upi: a client that reconnects as soon as it sees the close is
    // served at once: the server gives the place back before it closes the
    // socket (`serve_connection`). With one place, both connections below
    // would be refused `too-many-connections` otherwise; no wait, no retry.
    // A connection that never says hello is closed too.
    let mut silent = Raw::open(f.paths.socket());
    assert_eq!(error_reason(silent.recv()), reason::IDLE_TIMEOUT);
    assert!(silent.recv().is_none());
    drop(silent);

    // One connection at a time: the second is refused while the first lives.
    let mut first = Raw::open(f.paths.socket());
    assert!(
        matches!(first.hello(), ServerFrame::Welcome(_)),
        "the closed connections' places were given back before they closed"
    );
    let mut second = Raw::open(f.paths.socket());
    second.hello();
    second.request(1, "test.echo", json!({"text": "x"}), Confirmation::None);
    assert_eq!(error_reason(second.recv()), reason::TOO_MANY_CONNECTIONS);
    first.request(1, "test.echo", json!({"text": "x"}), Confirmation::None);
    assert!(matches!(first.recv(), Some(ServerFrame::Done { .. })));
    drop(engine);
}

/// bn-qf6gq: with every connection taken, a reserved command is served, once
/// a connection; anything else is refused; and connections that take the
/// reserved places and say nothing are pushed out by the ones that follow.
#[test]
fn a_reserved_command_is_served_past_the_limit_whoever_holds_the_places() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_connections: 2,
        reserved_connections: 2,
        // Long: only being pushed out frees a silent connection's place here.
        reserved_timeout: Duration::from_secs(600),
        handshake_timeout: Duration::from_secs(600),
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    let mut held = [Raw::open(f.paths.socket()), Raw::open(f.paths.socket())];
    for raw in &mut held {
        assert!(matches!(raw.hello(), ServerFrame::Welcome(_)));
    }
    let status = || {
        let mut raw = Raw::open(f.paths.socket());
        assert!(matches!(raw.hello(), ServerFrame::Welcome(_)));
        // Two in one write: a reserved place is for one request, so the
        // second is not read.
        let request = |id| {
            let frame = ClientFrame::Request(RequestFrame {
                id,
                command: "proxy.status".into(),
                args: json!({}),
                confirmation: Confirmation::None,
            });
            encode(&frame, MAX_CLIENT_FRAME).expect("encode")
        };
        raw.stream.restart();
        raw.stream
            .write_all(&[request(7), request(8)].concat())
            .expect("write");
        assert!(
            matches!(raw.recv(), Some(ServerFrame::Done { id: 7, .. })),
            "a reserved command is served"
        );
        assert!(raw.recv().is_none(), "once a connection");
    };
    status();
    let mut other = Raw::open(f.paths.socket());
    other.hello();
    other.request(1, "test.echo", json!({"text": "x"}), Confirmation::None);
    assert_eq!(error_reason(other.recv()), reason::TOO_MANY_CONNECTIONS);

    // Many more than the places, half of them past their hello. None is
    // closed by its client.
    let mut silent: Vec<Raw> = (0..12)
        .map(|n| {
            let mut raw = Raw::open(f.paths.socket());
            if n % 2 == 0 {
                raw.hello();
            }
            raw
        })
        .collect();
    status();
    assert_eq!(
        error_reason(silent[0].recv()),
        reason::TOO_MANY_CONNECTIONS,
        "the first silent one was pushed out"
    );
    // The connections within the limit never noticed.
    held[0].request(1, "test.echo", json!({"text": "x"}), Confirmation::None);
    assert!(matches!(held[0].recv(), Some(ServerFrame::Done { .. })));
    // A reserved connection is waited for at the engine's end as any other.
    let report = engine.shut_down().expect("serves");
    assert_eq!(report.cut_off, 0);
}

/// More than a socket holds unread.
const MUCH: usize = 8 << 20;

/// `n` clients in a reserved place that ask for much and never read it.
fn unread(f: &Fixture, engine: &Engine, n: usize) -> Vec<Raw> {
    engine.ctx.status_bytes.store(MUCH, Ordering::SeqCst);
    (0..n)
        .map(|_| {
            let mut raw = Raw::open(f.paths.socket());
            raw.hello();
            raw.request(1, "proxy.status", json!({}), Confirmation::None);
            // The reply has begun: the engine is in its write.
            assert_ne!(raw.reader.fill_buf().expect("a reply").len(), 0);
            raw
        })
        .collect()
}

/// Review cr-22ae79, th-2vixil: a reply that nobody reads holds no place, and
/// a stop gets through however many there are.
#[test]
fn a_reply_that_is_not_read_does_not_keep_a_stop_out() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_connections: 0,
        reserved_connections: 2,
        // Long: only being pushed out frees a place here.
        reserved_timeout: Duration::from_secs(600),
        write_timeout: Duration::from_secs(600),
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    let _unread = unread(&f, &engine, 9);
    for n in 1..=5 {
        let mut raw = Raw::open(f.paths.socket());
        raw.hello();
        raw.request(1, "stop", json!({}), Confirmation::None);
        assert!(matches!(raw.recv(), Some(ServerFrame::Done { .. })));
        assert_eq!(engine.ctx.stops.load(Ordering::SeqCst), n);
    }
    let report = engine.shut_down().expect("serves");
    assert!(report.cut_off <= 2, "{report:?}");
}

/// The time of a reserved place is for the reply too.
#[test]
fn a_reply_that_is_not_read_ends_with_the_time_of_its_place() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_connections: 0,
        reserved_timeout: Duration::from_secs(1),
        write_timeout: Duration::from_secs(600),
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    let mut raw = unread(&f, &engine, 1).remove(0);
    // It is closed by the engine, with most of the reply never written. A
    // poll for the hangup reads nothing, which would let the write go on.
    let mut hangup = [PollFd::new(&*raw.stream, PollFlags::empty())];
    let within = Timespec {
        tv_sec: 30,
        tv_nsec: 0,
    };
    assert_eq!(poll(&mut hangup, Some(&within)), Ok(1), "it was not closed");
    let mut got = Vec::new();
    raw.stream.restart();
    raw.reader.read_to_end(&mut got).expect("the rest");
    assert!(got.len() < MUCH, "{}", got.len());
    drop(engine);
}

/// A stop that runs has its effect, though its place is needed meanwhile.
#[test]
fn a_stop_that_runs_is_not_cut_before_its_effect() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_connections: 0,
        reserved_connections: 1,
        reserved_timeout: Duration::from_millis(500),
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    engine.ctx.hold_stop.store(true, Ordering::SeqCst);
    let mut stop = Raw::open(f.paths.socket());
    stop.hello();
    stop.request(1, "stop", json!({}), Confirmation::None);
    wait_for(&engine.ctx.started, "the stop runs");
    // Another connection wants the place and is served beside it, until its
    // own time, the same as the stop's, is over.
    let mut other = Raw::open(f.paths.socket());
    other.hello();
    assert_eq!(error_reason(other.recv()), reason::TOO_MANY_CONNECTIONS);
    assert_eq!(engine.ctx.stops.load(Ordering::SeqCst), 0);
    engine.ctx.release.fire();
    let deadline = Instant::now() + Duration::from_secs(10);
    while engine.ctx.stops.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the stop was cut");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(engine);
}

/// A silent connection in a reserved place is closed in time by itself.
#[test]
fn a_reserved_place_is_given_back_after_its_time() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        max_connections: 0,
        reserved_timeout: Duration::from_millis(50),
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    assert_eq!(error_reason(raw.recv()), reason::TOO_MANY_CONNECTIONS);
    assert!(raw.recv().is_none());
    drop(engine);
}

#[test]
fn discovery_tells_not_running_from_busy_and_unreachable() {
    let f = fixture(PROJECT);
    // Nobody holds the lock: not running, no stale socket.
    assert!(matches!(
        discover(&f.paths, &key(PROJECT), ClientKind::Cli, no_error, &fast()),
        Ok(Discovered::NotRunning {
            stale_socket: false
        })
    ));

    // The lock is held but no socket appears within the grace: unreachable.
    let holder = LockHolder {
        pid: 7,
        instance: "starting".into(),
    };
    let probe = || Ok::<_, std::io::Error>(Some(holder.clone()));
    let started = Instant::now();
    let err = discover(&f.paths, &key(PROJECT), ClientKind::Cli, probe, &fast())
        .expect_err("unreachable");
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(
        matches!(err, DiscoveryError::Unreachable { source: None, .. }),
        "{err}"
    );
    let err = CommandError::from(err);
    assert_eq!(
        (err.exit(), err.reason()),
        (Exit::System, reason::ENGINE_UNREACHABLE)
    );

    // A live engine that accepts but never answers: busy, never "absent".
    f.paths.prepare().expect("dir");
    let listener = std::os::unix::net::UnixListener::bind(f.paths.socket()).expect("bind");
    // bn-qky8: the hello timeout is the whole wait here; 1 s says "busy" as
    // surely as `fast()`'s 10 s (the listener never answers).
    let mut quick = fast();
    quick.client.handshake_timeout = Duration::from_secs(1);
    let err = discover(&f.paths, &key(PROJECT), ClientKind::Cli, probe, &quick).expect_err("busy");
    assert!(
        matches!(
            err,
            DiscoveryError::Client {
                error: ClientError::Busy { .. },
                ..
            }
        ),
        "{err}"
    );
    let err = CommandError::from(err);
    assert_eq!(
        (err.exit(), err.reason()),
        (Exit::System, reason::ENGINE_BUSY)
    );
    drop(listener);

    // The listener is gone but its socket file stays: with the lock held,
    // that is unreachable (the engine will replace it); without, stale.
    let err =
        discover(&f.paths, &key(PROJECT), ClientKind::Cli, probe, &fast()).expect_err("refused");
    assert!(
        matches!(
            err,
            DiscoveryError::Unreachable {
                source: Some(_),
                ..
            }
        ),
        "{err}"
    );
    assert!(matches!(
        discover(&f.paths, &key(PROJECT), ClientKind::Cli, no_error, &fast()),
        Ok(Discovered::NotRunning { stale_socket: true })
    ));
    // Discovery removed nothing.
    assert!(f.paths.socket().exists());
}

#[test]
fn an_engine_starting_inside_the_grace_is_found() {
    let f = fixture(PROJECT);
    let paths = f.paths.clone();
    let starter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        Engine::start(&paths, PROJECT, "late", ServerConfig::default())
    });
    let holder = LockHolder {
        pid: std::process::id(),
        instance: "late".into(),
    };
    let probe = || Ok::<_, std::io::Error>(Some(holder.clone()));
    let config = DiscoveryConfig {
        start_grace: teapot_test_support::HANG_GUARD,
        ..fast()
    };
    let found = discover(&f.paths, &key(PROJECT), ClientKind::Cli, probe, &config).expect("found");
    assert!(matches!(found, Discovered::Running(c) if c.welcome().instance == "late"));
    drop(starter.join().expect("engine"));
}

/// The real lock: `teapot_store::lock::EngineLock`.
fn lock_probe(
    path: &Path,
) -> impl FnMut() -> Result<Option<LockHolder>, teapot_store::lock::LockError> + '_ {
    move || {
        EngineLock::holder(path).map(|h| {
            h.map(|h| LockHolder {
                pid: h.pid,
                instance: h.instance,
            })
        })
    }
}

/// The Unix sockets bound to `path` (`/proc/net/unix`: flags `00010000`
/// is a listening socket) and, for each, whether a descriptor of this
/// process refers to it. For a failure message only.
fn listeners_on(path: &Path) -> String {
    let want = path.to_string_lossy();
    let table = std::fs::read_to_string("/proc/net/unix").unwrap_or_default();
    let ours: Vec<String> = std::fs::read_dir("/proc/self/fd").map_or_else(
        |_| Vec::new(),
        |dir| {
            dir.flatten()
                .filter_map(|e| std::fs::read_link(e.path()).ok())
                .map(|l| l.to_string_lossy().into_owned())
                .collect()
        },
    );
    let found: Vec<String> = table
        .lines()
        .filter(|l| l.ends_with(want.as_ref()))
        .map(|l| {
            let fields: Vec<&str> = l.split_whitespace().collect();
            let (flags, inode) = (fields.get(3), fields.get(6));
            let held = inode.is_some_and(|i| ours.iter().any(|o| *o == format!("socket:[{i}]")));
            format!("flags {flags:?} inode {inode:?} held by this process: {held}")
        })
        .collect();
    format!("sockets bound to the path: {found:?}")
}

#[test]
fn stale_socket_is_replaced_only_under_the_lock() {
    let f = fixture(PROJECT);
    let lock_dir = tempfile::tempdir().expect("tmp");
    let lock_path = lock_dir.path().join("lock");

    // An engine died and left its socket behind.
    f.paths.prepare().expect("dir");
    drop(std::os::unix::net::UnixListener::bind(f.paths.socket()).expect("bind"));
    assert!(f.paths.socket().exists());

    // A client sees "not running, stale socket" and leaves it alone.
    let found = discover(
        &f.paths,
        &key(PROJECT),
        ClientKind::Cli,
        lock_probe(&lock_path),
        &fast(),
    )
    .expect("discover");
    assert!(matches!(
        found,
        Discovered::NotRunning { stale_socket: true }
    ));
    assert!(f.paths.socket().exists());

    // The next engine takes the lock, then replaces the socket.
    //
    // bn-1upi: this bind failed once with `AlreadyServed` (a whole-suite run
    // on a machine at load 40 to 100) and never in 160 runs of this test
    // alone at 8 copies on one CPU. `AlreadyServed` means a `connect` to the
    // path succeeded, which the kernel allows only while a listening socket
    // is bound to that inode: the listener dropped above was still open
    // somewhere. Nothing in this crate's tests forks or duplicates a
    // descriptor, so the cause is not known; if it fails again, the message
    // says which socket listened on the path and whether this process held it.
    let lock = EngineLock::acquire(&lock_path, "fresh").expect("lock");
    let server = ControlServer::bind(
        &f.paths,
        EngineIdentity::this_process(key(PROJECT), "fresh"),
    )
    .unwrap_or_else(|e| panic!("bind: {e}; {}", listeners_on(f.paths.socket())));
    assert!(server.replaced_stale());
    let engine = Engine::serve(server, "fresh", ServerConfig::default());
    let found = discover(
        &f.paths,
        &key(PROJECT),
        ClientKind::Cli,
        lock_probe(&lock_path),
        &fast(),
    )
    .expect("discover");
    assert!(matches!(found, Discovered::Running(c) if c.welcome().instance == "fresh"));

    // A live socket is never removed, even by a caller that skipped the lock.
    let err = ControlServer::bind(
        &f.paths,
        EngineIdentity::this_process(key(PROJECT), "intruder"),
    )
    .expect_err("served");
    assert!(matches!(err, ServerError::AlreadyServed { .. }), "{err}");
    let mut conn = connect(&f.paths, &engine.holder(), PROJECT);
    conn.call(
        "test.echo",
        &json!({"text": "still me"}),
        Confirmation::None,
        &mut CollectItems::default(),
    )
    .expect("the first engine still answers");
    drop(engine);
    drop(lock);
}

#[test]
fn two_simultaneous_starts_end_as_one_engine() {
    let f = fixture(PROJECT);
    let lock_dir = tempfile::tempdir().expect("tmp");
    let lock_path = lock_dir.path().join("lock");
    let barrier = Arc::new(Barrier::new(2));
    let start = |instance: &'static str| {
        let barrier = Arc::clone(&barrier);
        let lock_path = lock_path.clone();
        let paths = f.paths.clone();
        std::thread::spawn(move || {
            barrier.wait();
            // The engine's start-up order: the lock first, then the socket.
            let lock = EngineLock::acquire(&lock_path, instance).ok()?;
            let server =
                ControlServer::bind(&paths, EngineIdentity::this_process(key(PROJECT), instance))
                    .expect("bind under the lock");
            Some((
                lock,
                Engine::serve(server, instance, ServerConfig::default()),
            ))
        })
    };
    // Both threads are started before either is joined.
    let mut running: Vec<_> = [start("a"), start("b")]
        .into_iter()
        .filter_map(|t| t.join().expect("start"))
        .collect();
    assert_eq!(running.len(), 1, "exactly one engine");
    let (lock, engine) = running.remove(0);
    let found = discover(
        &f.paths,
        &key(PROJECT),
        ClientKind::Cli,
        lock_probe(&lock_path),
        &fast(),
    )
    .expect("discover");
    assert!(matches!(found, Discovered::Running(c) if c.welcome().instance == engine.instance));
    drop(engine);
    drop(lock);
}

#[test]
fn two_projects_get_separate_engines() {
    // Same runtime directory, two project IDs (say, two checkouts both
    // called `app`): each client reaches its own engine.
    let tmp = tempfile::tempdir().expect("tmp");
    let runtime = tmp.path().join("teapot");
    let a = SocketPaths::new(&runtime, &key(PROJECT)).expect("a");
    let b = SocketPaths::new(&runtime, &key(OTHER)).expect("b");
    assert_ne!(a.dir(), b.dir());
    let ea = Engine::start(&a, PROJECT, "engine-a", ServerConfig::default());
    let eb = Engine::start(&b, OTHER, "engine-b", ServerConfig::default());
    assert_eq!(
        connect(&a, &ea.holder(), PROJECT).welcome().instance,
        "engine-a"
    );
    assert_eq!(
        connect(&b, &eb.holder(), OTHER).welcome().instance,
        "engine-b"
    );
    // A client that reaches project A's engine while expecting project B
    // (a mixed-up caller) is stopped by the handshake, not sent on.
    let probe = || Ok::<_, std::io::Error>(Some(ea.holder()));
    let err = discover(&a, &key(OTHER), ClientKind::Cli, probe, &fast()).expect_err("wrong");
    assert!(
        matches!(
            err,
            DiscoveryError::Client {
                error: ClientError::Handshake(HandshakeError::WrongProject { .. }),
                ..
            }
        ),
        "{err}"
    );
    drop((ea, eb));
}

#[test]
fn unsafe_directories_are_refused_by_engine_and_client() {
    let f = fixture(PROJECT);
    f.paths.prepare().expect("dir");
    std::fs::set_permissions(f.paths.dir(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let err = ControlServer::bind(&f.paths, EngineIdentity::this_process(key(PROJECT), "x"))
        .expect_err("wide");
    assert_eq!(CommandError::from(err).reason(), reason::SOCKET_UNSAFE);
    let holder = LockHolder {
        pid: 1,
        instance: "x".into(),
    };
    let probe = || Ok::<_, std::io::Error>(Some(holder.clone()));
    assert!(matches!(
        discover(&f.paths, &key(PROJECT), ClientKind::Cli, probe, &fast()),
        Err(DiscoveryError::Unsafe(_))
    ));
}

#[test]
fn raw_wire_bytes_are_ndjson() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());
    let mut s = bounded_within(
        UnixStream::connect(f.paths.socket()).expect("connect"),
        Duration::from_secs(10),
    );
    s.write_all(
        concat!(
            r#"{"type":"hello","protocol":2,"build":"x","client":"socket"}"#,
            "\n",
            r#"{"type":"request","id":3,"command":"test.echo","args":{"text":"a\nb"}}"#,
            "\n",
        )
        .as_bytes(),
    )
    .expect("write");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while got.split(|&b| b == b'\n').count() < 3 {
        let n = s.read(&mut buf).expect("read");
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8(got).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].starts_with("{\"type\":\"welcome\",\"protocol\":2,"),
        "{}",
        lines[0]
    );
    assert_eq!(
        lines[1],
        "{\"type\":\"done\",\"id\":3,\"exit\":0,\"body\":{\"advice\":[{\"command\":\"teapot test tail\",\"level\":\"info\",\"message\":\"teapot test tail\",\"type\":\"next\"}],\"echo\":\"a\\nb\"}}"
    );
    drop(engine);
}

// ---- Under playpen ------------------------------------------------------

/// Set by `real_playpen_a_host_client_completes_the_handshake` for its child.
const PLAYPEN_CHILD_ENV: &str = "TEAPOT_TEST_SOCKET_RUNTIME";

/// The engine side of the playpen test, run inside the sandbox: binds in the
/// exposed directory and serves for at most 30 s.
#[test]
#[ignore = "a role of real_playpen_a_host_client_completes_the_handshake, run by it"]
fn playpen_child_engine() {
    let Some(runtime) = std::env::var_os(PLAYPEN_CHILD_ENV) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    let paths = SocketPaths::new(Path::new(&runtime), &key(PROJECT)).expect("paths");
    let engine = Engine::start(&paths, PROJECT, "sandboxed", ServerConfig::default());
    println!("serving");
    std::thread::sleep(Duration::from_secs(30));
    drop(engine);
}

/// Plan 13 and spike 5: the engine runs inside `playpen run --expose DIR`,
/// binds its socket in DIR, and a host client completes the handshake.
///
/// Needs playpen (`TEAPOT_PLAYPEN`) and an `XDG_RUNTIME_DIR`, and fails
/// without them; `just enforce-tests` runs it (bn-2g72). bn-wzw owns the
/// launcher and its own integration test.
#[test]
#[ignore = "needs a real playpen and an XDG_RUNTIME_DIR; run by just enforce-tests"]
fn real_playpen_a_host_client_completes_the_handshake() {
    let playpen = std::env::var_os("TEAPOT_PLAYPEN").expect("TEAPOT_PLAYPEN");
    // skip-guard: required: the test fails without it (an enforce lab test)
    let xdg = std::env::var_os("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
    let runtime = Path::new(&xdg).join(format!("teapot-bn2rt-test-{}", std::process::id()));
    let paths = SocketPaths::new(&runtime, &key(PROJECT)).expect("paths");
    // What the launcher does on the host: make the 0700 directory first.
    paths.prepare().expect("prepare");
    // Not bound (bn-2sce, `teapot_test_support`): playpen runs the role in a
    // pid namespace of its own, where this test's pid means nothing; it
    // ends with playpen.
    let mut child = std::process::Command::new(playpen)
        .env_remove(teapot_test_support::PARENT_ENV)
        .args(["run", "--no-network", "--expose"])
        .arg(paths.dir())
        .arg("--")
        .arg(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "socket::tests::playpen_child_engine",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(PLAYPEN_CHILD_ENV, &runtime)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("playpen");
    let holder = LockHolder {
        pid: 0,
        instance: "sandboxed".into(),
    };
    let probe = || Ok::<_, std::io::Error>(Some(holder.clone()));
    let config = DiscoveryConfig {
        start_grace: Duration::from_secs(20),
        ..fast()
    };
    let found = discover(&paths, &key(PROJECT), ClientKind::Cli, probe, &config);
    let result = match found {
        Ok(Discovered::Running(mut conn)) => {
            let welcome = conn.welcome().clone();
            let echo = conn.call(
                "test.echo",
                &json!({"text": "through the sandbox"}),
                Confirmation::None,
                &mut CollectItems::default(),
            );
            Ok((welcome, echo))
        }
        Ok(other @ Discovered::NotRunning { .. }) => Err(format!("{other:?}")),
        Err(e) => Err(e.to_string()),
    };
    // bn-2g72: the process that answers on the socket, as the kernel names it
    // to the host (SO_PEERCRED), is in another network namespace. A playpen
    // that ran the child with no sandbox passed every other check here.
    let peer_netns = UnixStream::connect(paths.socket())
        .and_then(asupersync::net::unix::UnixStream::from_std)
        .and_then(|s| s.peer_cred())
        .map_err(|e| e.to_string())
        .and_then(|cred| cred.pid.ok_or_else(|| "no peer pid".to_owned()))
        .and_then(|pid| {
            std::fs::read_link(format!("/proc/{pid}/ns/net")).map_err(|e| e.to_string())
        });
    let mode = std::fs::symlink_metadata(paths.socket())
        .map(|m| m.permissions().mode() & 0o7777)
        .ok();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&runtime);
    let (welcome, echo) = result.expect("handshake through the exposed directory");
    assert_eq!(welcome.instance, "sandboxed");
    assert_ne!(
        welcome.pid,
        std::process::id(),
        "the engine is the sandboxed process"
    );
    assert_eq!(echo.expect("echo").value, json!("through the sandbox"));
    assert_eq!(mode, Some(0o600));
    // skip-guard: this process's own state
    let host_netns = std::fs::read_link("/proc/self/ns/net").expect("own network namespace");
    assert_ne!(
        peer_netns.expect("the serving process's network namespace"),
        host_netns,
        "the engine answering on the socket shares the host's network: it is not sandboxed"
    );
}

#[test]
fn peer_credentials_name_this_user() {
    let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
    let a = asupersync::net::unix::UnixStream::from_std(a).expect("wrap");
    let cred = a.peer_cred().expect("cred");
    assert_eq!(cred.uid, super::dir::own_uid());
    assert_eq!(cred.pid, i32::try_from(std::process::id()).ok());
    super::dir::check_peer(cred.uid, super::dir::own_uid()).expect("same user");
}

// ---- Shutdown drain (bn-e4pn) -------------------------------------------

/// A hang guard, not a performance bound.
const GUARD: Duration = Duration::from_secs(60);

impl Engine {
    /// Asks the server to stop and returns at once; the server's report
    /// arrives on the receiver.
    fn stop_in_background(mut self) -> std::sync::mpsc::Receiver<Result<ServeReport, ServerError>> {
        self.stop.fire();
        let thread = self.thread.take().expect("thread");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(thread.join().expect("server thread"));
        });
        rx
    }
}

/// Connects until the engine answers the hello with `engine-stopping`: the
/// server is draining. A hang guard of [`GUARD`].
fn wait_until_draining(path: &Path) {
    let deadline = Instant::now() + GUARD;
    loop {
        let mut raw = Raw::open(path);
        // A draining server may refuse and close before the hello is
        // written: the write may fail, the refusal is still there to read.
        let hello = ClientFrame::Hello(Hello::new(ClientKind::Socket, Some(PROJECT.into())));
        let bytes = encode(&hello, MAX_CLIENT_FRAME).expect("encode");
        let _ = raw.stream.write_all(&bytes);
        match raw.recv() {
            Some(ServerFrame::Welcome(_)) | None => {}
            other => {
                assert_eq!(error_reason(other), reason::ENGINE_STOPPING);
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the server never started to drain"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_stream_in_flight_at_stop_gets_its_final_reply() {
    let f = fixture(PROJECT);
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", ServerConfig::default());
    let ctx = Arc::clone(&engine.ctx);
    let mut idle = connect(&f.paths, &engine.holder(), PROJECT);
    let mut streaming = connect(&f.paths, &engine.holder(), PROJECT);
    let client = std::thread::spawn(move || {
        let mut items = CollectItems::default();
        let result = streaming.call(
            "test.tail",
            &json!({"count": 2, "wait": true}),
            Confirmation::None,
            &mut items,
        );
        (result, items.0.len())
    });
    wait_for(&ctx.started, "the stream to start");

    // Stop first; the handler ends only once the server is draining, so the
    // order the engine had (connections closed before the reply) cannot
    // pass this test by luck.
    let report = engine.stop_in_background();
    wait_until_draining(f.paths.socket());
    ctx.release.fire();

    let (result, items) = client.join().expect("client thread");
    let envelope = result.expect("the final reply, not a lost connection");
    assert_eq!((envelope.value, items), (json!(2), 2));
    // A connection that was waiting for a request is told why it closed.
    let err = idle
        .call(
            "test.echo",
            &json!({"text": "late"}),
            Confirmation::None,
            &mut CollectItems::default(),
        )
        .expect_err("the engine is stopping");
    assert_eq!(err.reason(), reason::ENGINE_STOPPING);

    let report = report.recv_timeout(GUARD).expect("the server stopped");
    assert_eq!(report.expect("clean stop").cut_off, 0);
    assert!(!f.paths.socket().exists(), "the socket is removed");
}

#[test]
fn an_unresponsive_client_does_not_hold_the_stop_past_the_drain_deadline() {
    let f = fixture(PROJECT);
    let config = ServerConfig {
        // Only the drain deadline can end the stuck write.
        write_timeout: Duration::from_hours(24),
        drain_timeout: Duration::from_millis(200),
        shutdown_grace: Duration::from_millis(200),
        ..ServerConfig::default()
    };
    let engine = Engine::start(&f.paths, PROJECT, "inst-1", config);
    let ctx = Arc::clone(&engine.ctx);
    let mut raw = Raw::open(f.paths.socket());
    raw.hello();
    // About 4 MB of items, far more than the socket buffer holds, and a
    // client that never reads them.
    raw.request(
        1,
        "test.tail",
        json!({"count": 64, "pad": 65536, "wait": true}),
        Confirmation::None,
    );
    wait_for(&ctx.started, "the stream to start");
    let report = engine.stop_in_background();
    ctx.release.fire();
    let report = report
        .recv_timeout(GUARD)
        .expect("the drain deadline ended the stop");
    assert_eq!(report.expect("stop").cut_off, 1);
    assert!(!f.paths.socket().exists(), "the socket is removed");
    drop(raw);
}

/// bn-3n727 (review cr-12iult): with no lock record to name the instance,
/// only an engine that says it holds this very directory is accepted.
#[test]
fn an_engine_must_say_which_directory_it_holds() {
    let tmp = tempfile::tempdir().expect("tmp");
    let ours = DirectoryId::from(&tmp.path().metadata().expect("metadata"));
    let other = DirectoryId {
        ino: ours.ino ^ 1,
        ..ours
    };
    for (says, why) in [
        (Some(ours), None),
        (Some(other), Some("another directory")),
        (None, Some("does not say")),
    ] {
        let f = fixture(PROJECT);
        let identity = EngineIdentity::this_process(key(PROJECT), "one").holding(says);
        let server = ControlServer::bind(&f.paths, identity).expect("bind");
        let engine = Engine::serve(server, "one", ServerConfig::default());
        let answer = answering(
            &f.paths,
            &key(PROJECT),
            ours,
            &ClientConfig::default(),
            Instant::now() + Duration::from_secs(10),
        );
        match (answer, why) {
            (Ok(holder), None) => assert_eq!(holder.instance, "one"),
            (Err(e), Some(why)) => {
                assert_eq!(e.reason(), "wrong-engine", "{e}");
                assert!(e.message().contains(why), "{e}");
            }
            (answer, _) => panic!("{says:?}: {answer:?}"),
        }
        drop(engine);
    }
}
