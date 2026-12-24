//! The engine-side parts of bn-6vy, in a real engine in this process:
//! `CaptureChanged` on the event bus when capture fails, the indexer
//! started at engine start (the health snapshot's index backlog), and
//! `proxy capture resume` through the engine's registry.
//!
//! Every wait has a hang guard of 30 s; nothing asserts a duration.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::process::{Signal, getpid, kill_process};
use serde_json::{Value, json};
use teapot_api::registry::{
    Client, ClientKind, CollectItems, Command, CommandError, CommandSpec, Confirmation, Example,
    Handler, NoArgs, NoItems, Reply, Request,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::capture::bus::{EngineEvent, EventKind, Item};
use teapot_engine::commands::proxy as proxy_command;
use teapot_engine::engine::{
    self, EngineCtx, EngineError, EngineOptions, Started, Stopped, TestProbes,
};
use teapot_store::budget::Probes;
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::LineReader;
use teapot_test_support::sock::bounded;
use time::OffsetDateTime;

const GUARD: Duration = Duration::from_secs(30);

fn scratch(config: &str) -> (tempfile::TempDir, EngineOptions) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir: PathBuf = tmp.path().to_owned();
    std::fs::create_dir_all(dir.join("p/.teapot")).expect("project dir");
    std::fs::create_dir_all(dir.join("run")).expect("runtime dir");
    std::fs::write(dir.join("p/.teapot/config.toml"), config).expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", dir.join("run"))
        .with("XDG_DATA_HOME", dir.join("data"))
        .with("XDG_STATE_HOME", dir.join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(dir.join("p")), env);
    options.handle_signals = false;
    options.log = None;
    (tmp, options)
}

#[test]
fn a_capture_failure_is_published_and_resume_is_refused_while_the_disk_is_short() {
    // No filesystem has an exbibyte free: capture fails at the first look.
    let (_tmp, options) =
        scratch("[proxy]\nport = 0\n[budget]\nmin-free-mib = 1099511627776\ncheck-ms = 100\n");
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            let events = started.engine.bus.subscribe_thread(None);
            tx.send((started.clone(), events)).expect("send");
        })
    });
    let (started, events) = rx.recv_timeout(GUARD).expect("the engine started");

    // The indexer runs from start: the backlog is a number, not null.
    assert!(started.engine.health().pending.index_backlog.is_some());

    let began = Instant::now();
    let reason = loop {
        assert!(began.elapsed() < GUARD, "no CaptureChanged event");
        let mut got = Vec::new();
        events.drain_into(&mut got, 64);
        let found = got.into_iter().find_map(|item| match item {
            Item::Event(e) => match e.kind {
                EventKind::Engine(EngineEvent::CaptureChanged {
                    capturing: false,
                    reason,
                }) => Some(reason),
                _ => None,
            },
            Item::Gap(_) => None,
        });
        if let Some(reason) = found {
            break reason;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(reason.as_deref(), Some("budget-free"));

    // `proxy capture resume` through the engine's own registry.
    let registry = teapot_engine::commands::engine_registry(&started.engine).expect("registry");
    let request = Request::new(
        "proxy.capture.resume",
        json!({}),
        Client::new(ClientKind::Cli),
        OffsetDateTime::UNIX_EPOCH,
    );
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("command runtime");
    let err = runtime
        .block_on(registry.invoke(&started.engine, &request, &mut CollectItems::default()))
        .expect_err("still short of disk");
    assert_eq!(err.reason(), "capture-still-exhausted");
    assert_eq!(started.engine.health().capture.state, "capture-failed");

    started.shutdown.request();
    let stopped = thread.join().expect("engine thread").expect("stopped");
    assert!(stopped.proxy.quiescent);
    assert!(
        started.engine.control.upgrade().is_none(),
        "control outlived the engine"
    );
}

/// Probes that stop answering when told, as on a dead mount.
#[derive(Default)]
struct DeadMount {
    dead: Mutex<bool>,
    changed: Condvar,
    stuck: AtomicBool,
}

impl DeadMount {
    fn set(&self, dead: bool) {
        *self.dead.lock().expect("dead") = dead;
        self.changed.notify_all();
    }

    /// Stops the answers and waits until a probe is stuck: an engine told to
    /// end before that has nothing to wait for.
    fn die(&self) {
        self.set(true);
        let began = Instant::now();
        while !self.stuck.load(Ordering::SeqCst) {
            assert!(began.elapsed() < GUARD, "no probe came");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Probes for DeadMount {
    fn store_bytes(&self, _: &ProjectDir) -> std::io::Result<u64> {
        let stuck = |dead: &mut bool| {
            self.stuck.store(*dead, Ordering::SeqCst);
            *dead
        };
        drop(
            self.changed
                .wait_while(self.dead.lock().expect("dead"), stuck)
                .expect("dead"),
        );
        Ok(0)
    }

    fn free_bytes(&self, _: &ProjectDir) -> std::io::Result<u64> {
        Ok(1 << 50)
    }
}

/// One at a time: `cargo test` runs the tests of this file in one process,
/// which has one log and one set of signals. A test that failed with it does
/// not fail the next.
static ALONE: Mutex<()> = Mutex::new(());

/// An engine whose disk probes a test can stop.
struct OnMount {
    tmp: tempfile::TempDir,
    mount: Arc<DeadMount>,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
    _alone: MutexGuard<'static, ()>,
}

impl OnMount {
    fn start(edit: impl FnOnce(&mut EngineOptions)) -> Self {
        let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        install_log();
        let (tmp, mut options) = scratch(
            "[proxy]\nport = 0\nshutdown-grace-secs = 1\n[budget]\ncheck-ms = 100\n\
             [[scope]]\nhost = \"127.0.0.1\"\n",
        );
        let mount = Arc::new(DeadMount::default());
        options.probes = Some(TestProbes {
            probes: mount.clone(),
            // Never reached, unless a test sets another.
            monitor_stop: Duration::from_secs(600),
            end_stall: Duration::from_secs(600),
        });
        edit(&mut options);
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| tx.send(started.clone()).expect("send"))
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        Self {
            tmp,
            mount,
            started,
            thread,
            _alone: alone,
        }
    }

    /// Runs a command on a thread of its own, as a CLI does it, and gives what
    /// it was answered.
    fn invoke(&self, command: &'static str, args: Value) -> JoinHandle<String> {
        let socket = self.started.engine.control_socket.clone();
        std::thread::spawn(move || {
            let config = ClientConfig {
                request_timeout: Some(GUARD),
                ..ClientConfig::default()
            };
            let hello = Hello::new(ClientKind::Cli, None);
            let mut client = Connection::connect(&socket, &hello, &config).expect("connect");
            let answer = client.invoke(command, &args, Confirmation::None, &mut NoItems);
            format!("{answer:?}")
        })
    }
}

/// Whether the process's log is stuck, and a change of that.
static LOG: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

/// Makes the process's log one that can get stuck.
fn install_log() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let log = tracing_subscriber::fmt().with_writer(|| {
            let (stuck, moves) = &LOG;
            drop(moves.wait_while(
                stuck.lock().unwrap_or_else(PoisonError::into_inner),
                |stuck| *stuck,
            ));
            std::io::sink()
        });
        tracing::subscriber::set_global_default(log.finish()).expect("the only log");
    });
}

/// The process's log, which stops answering when told, as on a dead mount. It
/// answers again when this is dropped, before the engine whose test made it:
/// the next test has a log that works.
struct StuckLog(&'static (Mutex<bool>, Condvar));

impl StuckLog {
    fn set(&self, stuck: bool) {
        let (is_stuck, moves) = self.0;
        *is_stuck.lock().unwrap_or_else(PoisonError::into_inner) = stuck;
        moves.notify_all();
    }
}

impl Drop for StuckLog {
    fn drop(&mut self) {
        self.set(false);
    }
}

/// How an engine is told to end.
#[derive(Clone, Copy, Debug)]
enum End {
    Request,
    /// The command itself, over the control socket.
    ProxyStop,
    Sigterm,
    StoreGone,
}

/// bn-1bpsq: a request `requests send` has in flight is cut at the start of
/// every end of the engine, though the end itself then waits on a file system
/// that does not answer. With `stuck_log`, neither does the log.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the engine holds the lock for the length of the test"
)]
fn an_end_cuts_a_send_in_flight(end: End, stuck_log: bool) {
    let engine = OnMount::start(|options| {
        options.handle_signals = matches!(end, End::Sigterm);
        // The loss is seen by the monitor itself, so its probe can only get
        // stuck afterwards: time for that before the monitor is stopped.
        options.linger_before_teardown =
            matches!(end, End::StoreGone).then_some(Duration::from_secs(1));
    });
    let log = stuck_log.then_some(&LOG).map(StuckLog);
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/", upstream.local_addr().expect("address"));
    let (tx, rx) = mpsc::channel();
    let accept = std::thread::spawn(move || tx.send(upstream.accept().expect("accept").0));
    let sender = engine.invoke("requests.send", json!({"method": "GET", "url": url}));
    // It takes the request and never answers.
    let mut flow = bounded(rx.recv_timeout(GUARD).expect("the request came"));
    accept.join().expect("accept thread").expect("sent");
    let mut request = [0; 4];
    flow.read_exact(&mut request).expect("request");

    let shutdown = &engine.started.shutdown;
    let mut stop = None;
    let die = || {
        engine.mount.die();
        if let Some(log) = &log {
            log.set(true);
        }
    };
    match end {
        End::Request => {
            die();
            shutdown.request();
        }
        End::ProxyStop => {
            die();
            stop = Some(engine.invoke("proxy.stop", json!({})));
        }
        End::Sigterm => {
            die();
            kill_process(getpid(), Signal::TERM).expect("signal");
        }
        End::StoreGone => {
            // Its first line then stops the monitor, before another probe.
            if let Some(log) = &log {
                log.set(true);
            }
            let store = engine.tmp.path().join("p/.teapot");
            std::fs::rename(store, engine.tmp.path().join("gone")).expect("move the store");
            let began = Instant::now();
            while shutdown.store_gone().is_none() {
                assert!(began.elapsed() < GUARD, "the loss was not seen");
                std::thread::sleep(Duration::from_millis(1));
            }
            if log.is_none() {
                engine.mount.die();
            }
        }
    }
    // End of stream, or a reset: either way the request is not open any more.
    let mut rest = Vec::new();
    if let Err(error) = flow.read_to_end(&mut rest) {
        assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{end:?}: {error}");
    }
    assert!(!engine.thread.is_finished(), "{end:?}: nothing was waiting");
    if let Some(log) = &log {
        log.set(false);
    }
    engine.mount.set(false);
    engine.thread.join().expect("engine").expect("stopped");
    sender.join().expect("sender");
    if let Some(stop) = stop {
        let answer = stop.join().expect("stop");
        assert!(answer.starts_with("Ok(Ok"), "{answer}");
    }
}

/// bn-1bpsq: every end is asked for, and cuts, before it logs.
#[test]
fn proxy_stop_cuts_a_send_in_flight_though_the_log_is_stuck() {
    an_end_cuts_a_send_in_flight(End::ProxyStop, true);
}

#[test]
fn sigterm_cuts_a_send_in_flight_though_the_log_is_stuck() {
    an_end_cuts_a_send_in_flight(End::Sigterm, true);
}

#[test]
fn a_lost_store_cuts_a_send_in_flight_though_the_log_is_stuck() {
    an_end_cuts_a_send_in_flight(End::StoreGone, true);
}

#[test]
fn proxy_stop_cuts_a_send_in_flight_before_it_waits_for_the_disk() {
    an_end_cuts_a_send_in_flight(End::Request, false);
}

#[test]
fn sigterm_cuts_a_send_in_flight_before_it_waits_for_the_disk() {
    an_end_cuts_a_send_in_flight(End::Sigterm, false);
}

#[test]
fn a_lost_store_cuts_a_send_in_flight_before_it_waits_for_the_disk() {
    an_end_cuts_a_send_in_flight(End::StoreGone, false);
}

/// bn-1bpsq: a call to the out-of-band server holds no ticket of the stop, and
/// is cut too.
#[test]
fn proxy_stop_cuts_a_call_to_the_out_of_band_server() {
    let engine = OnMount::start(|_| {});
    // It takes the connection and never shakes hands.
    let server = TcpListener::bind("127.0.0.1:0").expect("bind");
    let origin = format!("https://{}", server.local_addr().expect("address"));
    let config = engine.tmp.path().join("p/.teapot/config.toml");
    let oob = format!(
        "\n[oob]\nserver = \"{origin}\"\npin = \"sha256:{}\"\nclient = \"oob.client\"\n",
        "ab".repeat(32)
    );
    let text = std::fs::read_to_string(&config).expect("config") + &oob;
    std::fs::write(&config, text).expect("config");
    let session =
        json!({"name": "oob", "origin": [origin], "secret": ["client=0123456789abcdef0123"]});
    let created = engine.invoke("sessions.create", session).join();
    let created = created.expect("session");
    assert!(created.starts_with("Ok"), "{created}");

    let (tx, rx) = mpsc::channel();
    let accept = std::thread::spawn(move || tx.send(server.accept().expect("accept").0));
    let status = engine.invoke("oob.status", json!({}));
    let began = Instant::now();
    let _open = loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(open) => break open,
            Err(RecvTimeoutError::Disconnected) => panic!("the server thread ended"),
            Err(RecvTimeoutError::Timeout) if status.is_finished() => {
                panic!("no call: {}", status.join().expect("status"))
            }
            Err(RecvTimeoutError::Timeout) => {
                assert!(began.elapsed() < GUARD, "no call came");
            }
        }
    };
    accept.join().expect("accept thread").expect("sent");
    engine.mount.die();
    engine.started.shutdown.request();
    // Not the handshake's own timeout, which has another message.
    let answer = status.join().expect("status");
    assert!(answer.contains("the engine is stopping"), "{answer}");
    engine.mount.set(false);
    engine.thread.join().expect("engine").expect("stopped");
}

/// bn-1bpsq: a `teapot browser` session's listener and its connections are
/// closed before the wait for the disk, and none opens afterwards.
#[test]
fn proxy_stop_closes_a_browser_session_before_it_waits_for_the_disk() {
    let engine = OnMount::start(|_| {});
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = upstream.local_addr().expect("address");
    // The engine takes sessions once it serves, a little after it says that it
    // started: an answer shows that it does.
    let status = engine.invoke("proxy.status", json!({})).join();
    let status = status.expect("status");
    assert!(status.starts_with("Ok(Ok"), "{status}");
    let sessions = Arc::clone(&engine.started.engine.browser);
    let mut listener = sessions.open(false).expect("session listener");
    listener.sandbox_gate().open();
    let proxy = listener.addr();
    // As the `browser` command serves it.
    let session = std::thread::spawn(move || {
        let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .build()
            .expect("session runtime");
        runtime.block_on(async move {
            let cx = asupersync::Cx::current().expect("context");
            while !listener.stopping() {
                let poll = asupersync::time::sleep(cx.now(), Duration::from_millis(50));
                listener.serve_while(poll).await;
            }
            listener.close().await;
        });
    });
    let (tx, rx) = mpsc::channel();
    let accept = std::thread::spawn(move || tx.send(upstream.accept().expect("accept").0));
    let mut browser = bounded(TcpStream::connect(proxy).expect("connect"));
    let request = format!("GET http://{at}/ HTTP/1.1\r\nHost: {at}\r\n\r\n");
    browser.write_all(request.as_bytes()).expect("request");
    let mut flow = bounded(rx.recv_timeout(GUARD).expect("the request came"));
    accept.join().expect("accept thread").expect("sent");

    engine.mount.die();
    engine.started.shutdown.request();
    for side in [&mut flow, &mut browser] {
        let mut rest = Vec::new();
        if let Err(error) = side.read_to_end(&mut rest) {
            assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{error}");
        }
    }
    session.join().expect("session");
    assert!(sessions.open(false).is_err(), "a session opened");
    assert!(!engine.thread.is_finished(), "nothing was waiting");
    engine.mount.set(false);
    engine.thread.join().expect("engine").expect("stopped");
}

/// bn-1bpsq: past its bound the engine leaves the stuck monitor behind, keeps
/// what it captured and frees the project; the thread does nothing more.
#[test]
fn an_end_leaves_a_stuck_monitor_behind_and_keeps_the_capture() {
    let engine = OnMount::start(|options| {
        let measured = options.probes.as_mut().expect("probes");
        measured.monitor_stop = Duration::from_millis(200);
    });
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = upstream.local_addr().expect("address");
    let answer = std::thread::spawn(move || {
        let mut flow = bounded(upstream.accept().expect("accept").0);
        let mut request = [0; 1024];
        assert!(flow.read(&mut request).expect("request") > 0);
        flow.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .expect("answer");
    });
    engine.mount.die();
    let sent = engine.invoke(
        "requests.send",
        json!({"method": "GET", "url": format!("http://{at}/kept")}),
    );
    answer.join().expect("upstream");
    let sent = sent.join().expect("send");
    assert!(sent.starts_with("Ok(Ok"), "{sent}");
    engine.started.shutdown.request();
    let stopped = engine.thread.join().expect("engine").expect("stopped");
    assert_eq!(stopped.capture_error, None);
    assert!(
        *engine.mount.dead.lock().expect("dead"),
        "it is still stuck"
    );

    let project = ProjectDir::new(engine.tmp.path().join("p"));
    let kept: i64 = teapot_store::open::open_read(&project)
        .expect("store")
        .query_row(
            "SELECT count(*) FROM flows WHERE path = '/kept' AND state = 'complete'",
            [],
            |row| row.get(0),
        )
        .expect("flows");
    assert_eq!(kept, 1);
    let next = project.acquire("another engine");
    assert!(next.is_ok(), "the project is still held: {:?}", next.err());
    engine.mount.set(false);
}

/// The engine as `proxy stop` finds it.
fn found(engine: &OnMount) -> proxy_command::FoundEngine {
    let info = &engine.started.engine;
    let hello = Hello::new(ClientKind::Cli, None);
    let connection = Connection::connect(&info.control_socket, &hello, &ClientConfig::default())
        .expect("connect");
    let welcome = connection.welcome();
    proxy_command::FoundEngine {
        holder: teapot_api::socket::discovery::LockHolder {
            pid: welcome.pid,
            instance: welcome.instance.clone(),
        },
        socket: info.control_socket.clone(),
        connection,
    }
}

/// What a stop with `within` left says of an engine that still runs.
fn give_up(engine: &OnMount, found: &proxy_command::FoundEngine, within: Duration) -> String {
    let project = ProjectDir::new(engine.tmp.path().join("p"));
    let envelope = teapot_api::registry::Envelope {
        key: "proxy".into(),
        value: json!({}),
        advice: Vec::new(),
        exit: teapot_api::registry::Exit::Success,
    };
    proxy_command::finish_stop_until(&project, found, Instant::now() + within, 1, envelope)
        .expect_err("it still runs")
        .message()
        .to_owned()
}

/// bn-1bpsq: a stop that gives up says what the engine says of itself.
#[test]
fn a_stop_that_gives_up_says_the_engine_sends_nothing_more() {
    let engine = OnMount::start(|_| {});
    let found = found(&engine);
    let give_up = || give_up(&engine, &found, Duration::from_millis(600));
    let ending = "starts no more";
    let before = give_up();
    assert!(!before.contains(ending), "{before}");
    engine.mount.die();
    engine.started.shutdown.request();
    let began = Instant::now();
    while !give_up().contains(ending) {
        assert!(began.elapsed() < GUARD, "{}", give_up());
    }
    engine.mount.set(false);
    engine.thread.join().expect("engine").expect("stopped");
}

/// bn-1bpsq: an engine that takes the question and never answers it does not
/// make the stop longer than it was told.
#[test]
fn a_stop_that_gives_up_asks_within_its_own_time() {
    let engine = OnMount::start(|_| {});
    let mut found = found(&engine);
    found.socket = engine.tmp.path().join("silent.sock");
    let silent = std::os::unix::net::UnixListener::bind(&found.socket).expect("bind");
    let told = Duration::from_secs(1);
    let began = Instant::now();
    let said = give_up(&engine, &found, told);
    // Asked afterwards, it took two seconds more.
    let took = began.elapsed();
    assert!(took < told + Duration::from_millis(1900), "{took:?}");
    assert!(!said.contains("starts no more"), "{said}");
    silent.set_nonblocking(true).expect("nonblocking");
    assert!(silent.accept().is_ok(), "it was asked");
    engine.started.shutdown.request();
    engine.thread.join().expect("engine").expect("stopped");
}

const STUCK_VAR: &str = "TEAPOT_TEST_STUCK_END";

/// The child: its engine's end is stuck, so only the bound ends the process.
#[test]
#[ignore = "run by the test below in a child process"]
#[allow(
    clippy::significant_drop_tightening,
    reason = "the engine holds the lock for the length of the test"
)]
fn stuck_end_child() {
    if std::env::var_os(STUCK_VAR).is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    let engine = OnMount::start(|options| {
        options.probes.as_mut().expect("probes").end_stall = Duration::from_millis(500);
    });
    engine.mount.die();
    engine.started.shutdown.request();
    let ended = engine.thread.join().map(|stopped| stopped.is_ok());
    panic!("the stuck end came to an end: {ended:?}");
}

/// bn-1bpsq: an end without progress exits with status 2 and says why.
#[test]
fn an_end_that_makes_no_progress_exits_the_process() {
    let mut child = teapot_test_support::role_command("stuck_end_child")
        .args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(STUCK_VAR, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("child");
    let lines = LineReader::spawn(child.stderr.take().expect("stderr"));
    let why = lines.expect_line_with("could not end", "the reason");
    assert!(why.contains("does not answer"), "{why}");
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(began.elapsed() < GUARD, "it did not exit");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(engine::FORCED_EXIT_STATUS));
}

/// Whether the handler of [`AuditHold`] runs, and whether it may return.
static HOLDS: AtomicBool = AtomicBool::new(false);
static MAY_RETURN: AtomicBool = AtomicBool::new(false);

/// An audited command that returns when the test lets it.
struct AuditHold;

const HOLD: &[Example] = &[Example::new("Hold", "teapot test hold")];

impl Command for AuditHold {
    type Args = NoArgs;
    type Output = bool;
    const SPEC: CommandSpec = CommandSpec::new("test.hold", "Hold", "held")
        .mutating()
        .examples(HOLD)
        .workflow(HOLD);
}

impl Handler<EngineCtx> for AuditHold {
    async fn run(_: &EngineCtx, _: NoArgs) -> Result<Reply<bool>, CommandError> {
        HOLDS.store(true, Ordering::SeqCst);
        let cx = asupersync::Cx::current().expect("context");
        while !MAY_RETURN.load(Ordering::SeqCst) {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
        Ok(Reply::new(true))
    }
}

/// An audited command that returns at once.
struct AuditProbe;

const PROBE: &[Example] = &[Example::new("Probe", "teapot test probe")];

impl Command for AuditProbe {
    type Args = NoArgs;
    type Output = bool;
    const SPEC: CommandSpec = CommandSpec::new("test.probe", "Probe", "probed")
        .mutating()
        .examples(PROBE)
        .workflow(PROBE);
}

impl Handler<EngineCtx> for AuditProbe {
    fn run(
        _: &EngineCtx,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<bool>, CommandError>> + Send {
        std::future::ready(Ok(Reply::new(true)))
    }
}

/// bn-2b6i8: a command whose handler returns only once the end of the engine
/// has reached the store's writer has its audit row all the same. One that
/// comes after that point is refused and does not run without a row.
#[test]
fn a_command_in_flight_when_the_engine_ends_has_its_audit_row() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let (tmp, options) = scratch("[proxy]\nport = 0\n");
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| tx.send(started.clone()).expect("send"))
    });
    let started = rx.recv_timeout(GUARD).expect("the engine started");
    let ctx = Arc::clone(&started.engine);
    let mut registry = teapot_engine::commands::engine_registry(&ctx).expect("registry");
    registry.register::<AuditHold>().expect("test.hold");
    registry.register::<AuditProbe>().expect("test.probe");
    let registry = Arc::new(registry);
    let invoke = move |command: &str| {
        let request = Request::new(
            command,
            json!({}),
            Client::new(ClientKind::Cli),
            OffsetDateTime::UNIX_EPOCH,
        );
        asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(1)
            .build()
            .expect("command runtime")
            .block_on(registry.invoke(&ctx, &request, &mut NoItems))
    };
    let held = std::thread::spawn({
        let invoke = invoke.clone();
        move || invoke("test.hold")
    });
    let began = Instant::now();
    while !HOLDS.load(Ordering::SeqCst) {
        assert!(began.elapsed() < GUARD, "the command did not start");
        std::thread::sleep(Duration::from_millis(1));
    }

    started.shutdown.request();
    // The writer is about to close, or closed.
    let mut probed = 0;
    let refused = loop {
        assert!(began.elapsed() < GUARD, "the end did not reach the writer");
        if started.engine.capture.audit_sender().is_none() {
            break None;
        }
        match invoke("test.probe") {
            Ok(_) => probed += 1,
            Err(error) => break Some(error),
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    MAY_RETURN.store(true, Ordering::SeqCst);
    held.join().expect("command thread").expect("held");
    thread.join().expect("engine thread").expect("stopped");

    let dir = ProjectDir::new(tmp.path().join("p"));
    let conn = teapot_store::open::open_read(&dir).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100_000).expect("rows");
    let of = |command: &str| rows.iter().filter(|r| r.command == command).count();
    assert_eq!(of("test.hold"), 1, "{rows:?}");
    assert_eq!(of("test.probe"), probed);
    let refused = refused.expect("a late command is refused");
    assert_eq!(refused.reason(), "engine-stopping", "{refused}");
}
