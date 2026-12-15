//! Quit with paused flows; attached quit; the lost terminal's recogniser.
//!
//! Against a real engine run in this test process, with a flow paused by a
//! real request through its proxy (an origin on loopback). The binary's side
//! of quitting (releasing, the audit row, SIGHUP on a PTY) is tested in
//! `crates/teapot/src/tui.rs` and `crates/teapot/tests/cli/tui_quit.rs`.
//!
//! Every wait has a hang guard; nothing asserts a duration.
//!
//! Owner: bn-1cq.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope, Exit};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::attach::{Attachment, Endpoint};
use teapot_tui::app::client::SharedClient;
use teapot_tui::app::quit::{Choice, QuitHandle};
use teapot_tui::bridge::Bridge;
use teapot_tui::render_backend::{Key, LogBuffer, Simulator};

use crate::support::{self, FakeClient};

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
        let thread = thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(HANG).expect("the engine started");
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

    /// Turns intercepting on for every GET and sends one through the proxy
    /// from a thread (it waits paused); returns when the engine holds it.
    fn pause_one(&self, origin: SocketAddr) -> JoinHandle<Vec<u8>> {
        self.cli("intercept.rules.add", &json!({"filter": "method:GET"}))
            .expect("rule");
        self.cli("intercept.on", &json!({})).expect("on");
        let proxy = self.started.listener;
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(proxy).expect("connect");
            stream.set_read_timeout(Some(HANG)).expect("hang guard");
            write!(
                stream,
                "GET http://{origin}/held HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
            )
            .expect("write");
            let mut reply = Vec::new();
            let _ = stream.read_to_end(&mut reply);
            reply
        });
        until("one flow is paused", || self.paused() == 1);
        sender
    }

    /// Another client stops the engine (`proxy stop`), and the engine is
    /// gone when this returns.
    fn stop_elsewhere(&mut self) {
        self.cli("proxy.stop", &json!({})).expect("proxy stop");
        if let Some(thread) = self.thread.take() {
            thread.join().expect("engine thread").expect("engine ran");
        }
    }

    fn paused(&self) -> u64 {
        self.cli("intercept.status", &json!({}))
            .expect("status")
            .value["paused"]
            .as_u64()
            .unwrap_or(0)
    }

    fn attach(&self) -> (Attachment, SharedClient) {
        let (_bridge, feed) = Bridge::new(100);
        let attachment = Attachment::start(self.endpoint(), feed).expect("attach");
        let client = SharedClient::new(attachment.command_client());
        (attachment, client)
    }

    fn clients(&self) -> usize {
        self.cli("clients.list", &json!({}))
            .expect("clients list")
            .value
            .as_array()
            .map_or(0, Vec::len)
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

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let began = Instant::now();
    while !f() {
        assert!(began.elapsed() < HANG, "{what}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// An app that owns its engine, in a simulator.
fn owner(client: SharedClient) -> (Simulator<App>, QuitHandle) {
    let handle = QuitHandle::new();
    let app = App::new(LogBuffer::default())
        .with_client(client)
        .with_owned_engine(handle.clone());
    (Simulator::new(app), handle)
}

/// Acceptance: quit with a paused flow asks; "leave running" keeps the flow
/// paused and visible to `intercept queue list`.
#[test]
fn quit_with_a_paused_flow_asks_and_leave_running_keeps_it_paused() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(1);
    let engine = Running::start(tmp.path());
    let sender = engine.pause_one(origin);
    let (_attachment, client) = engine.attach();
    let (mut sim, handle) = owner(client);

    sim.key(Key::char('q'));
    assert!(sim.is_running(), "it asks first");
    let screen = support::small(&mut sim);
    assert!(screen.contains("Quit teapot"), "{}", screen.text());
    assert!(screen.contains("1 paused flow"), "{}", screen.text());
    assert!(screen.contains("Stop everything"), "{}", screen.text());
    assert!(screen.contains("Leave running"), "{}", screen.text());
    support::assert_snapshot("quit_dialog_small", &screen);
    assert_eq!(handle.choice(), None);

    // "Leave running": the app quits, the flow is still paused and listed.
    sim.key(Key::char('n'));
    assert!(!sim.is_running());
    assert_eq!(handle.choice(), Some(Choice::Leave));
    assert_eq!(engine.paused(), 1);
    let listed = engine
        .cli("intercept.queue.list", &json!({}))
        .expect("queue list");
    assert_eq!(listed.value.as_array().map(Vec::len), Some(1), "{listed:?}");

    // Let it go so the sender and the origin finish.
    let released = engine.started.engine.intercept.queue().release_all(true);
    assert_eq!(released, 1);
    let reply = sender.join().expect("sender");
    assert!(String::from_utf8_lossy(&reply).contains("200 OK"));
    served.join().expect("origin");
}

#[test]
fn stop_everything_is_the_yes_answer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(1);
    let engine = Running::start(tmp.path());
    let sender = engine.pause_one(origin);
    let (_attachment, client) = engine.attach();
    let (mut sim, handle) = owner(client);
    sim.key(Key::char('q'));
    sim.key(Key::char('y'));
    assert!(!sim.is_running());
    assert_eq!(handle.choice(), Some(Choice::Stop));
    // Nothing is released by the app itself: the binary does that.
    assert_eq!(engine.paused(), 1);
    let _ = engine.started.engine.intercept.queue().release_all(true);
    sender.join().expect("sender");
    served.join().expect("origin");
}

#[test]
fn an_owner_with_nothing_active_still_asks_and_a_second_q_confirms() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Running::start(tmp.path());
    let (_attachment, client) = engine.attach();
    let (mut sim, handle) = owner(client);
    sim.key(Key::char('q'));
    assert!(sim.is_running(), "it asks first");
    let screen = support::small(&mut sim);
    assert!(
        screen.contains("stops the proxy this session started"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("Quit and stop"), "{}", screen.text());
    assert_eq!(handle.choice(), None);
    // Escape stays; a second q confirms.
    sim.key(Key::new(teapot_tui::render_backend::KeyCode::Esc));
    assert!(sim.is_running());
    assert_eq!(handle.choice(), None);
    sim.key(Key::char('q'));
    sim.key(Key::char('q'));
    assert!(!sim.is_running());
    assert_eq!(handle.choice(), Some(Choice::Stop));
}

#[test]
fn an_owner_that_cannot_ask_the_engine_asks_the_person() {
    let fake = FakeClient::new();
    fake.reply(Err(CommandError::system(
        "engine-gone",
        "the engine is gone",
    )));
    let (mut sim, handle) = owner(fake.handle());
    sim.key(Key::char('q'));
    assert!(sim.is_running());
    let screen = support::small(&mut sim);
    assert!(screen.contains("could not be read"), "{}", screen.text());
    // Escape is the answer that loses nothing: leave running.
    sim.key(Key::new(teapot_tui::render_backend::KeyCode::Esc));
    assert!(!sim.is_running());
    assert_eq!(handle.choice(), Some(Choice::Leave));
}

/// Acceptance: an attached TUI's quit leaves the engine and other clients
/// unaffected (and the paused flow paused).
#[test]
fn an_attached_quit_leaves_the_engine_and_other_clients_alone() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(1);
    let engine = Running::start(tmp.path());
    let sender = engine.pause_one(origin);
    let (mine, my_client) = engine.attach();
    let (theirs, _their_client) = engine.attach();
    until("both attached", || engine.clients() == 2);

    // No owned engine: quitting asks nothing, even with a flow paused.
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_client(my_client));
    sim.key(Key::char('q'));
    assert!(!sim.is_running());
    drop(sim);
    drop(mine);
    until("this TUI is gone from the list", || engine.clients() == 1);

    assert_eq!(engine.paused(), 1, "the flow stays paused");
    let status = engine.cli("proxy.status", &json!({})).expect("status");
    assert_eq!(status.exit, Exit::Success);
    assert_eq!(engine.clients(), 1, "the other client is still attached");
    let _ = engine.started.engine.intercept.queue().release_all(true);
    drop(theirs);
    sender.join().expect("sender");
    served.join().expect("origin");
}

/// A lost terminal (the binary's SIGHUP flag) quits on the next tick with
/// nothing asked, even with work active; so does a termination signal.
#[test]
fn a_lost_terminal_quits_without_asking() {
    use std::sync::atomic::Ordering;
    for hangup in [true, false] {
        let fake = FakeClient::new();
        let (mut sim, handle) = owner(fake.handle());
        sim.advance(Duration::from_millis(300));
        assert!(sim.is_running());
        let flag = if hangup {
            handle.hangup_flag()
        } else {
            handle.terminate_flag()
        };
        flag.store(true, Ordering::Relaxed);
        sim.advance(Duration::from_millis(600));
        assert!(!sim.is_running(), "hangup={hangup}");
        assert_eq!(handle.choice(), None, "nothing was asked");
        assert_eq!(handle.lost(), hangup);
    }
}

// bn-dqg3: an engine stopped from another client.

/// What the socket client says when nothing listens (a path and an OS error).
fn raw_unreachable() -> CommandError {
    CommandError::system(
        "engine-unreachable",
        "cannot connect to the engine's control socket /tmp/x/control.sock: \
         No such file or directory (os error 2)",
    )
}

/// Nothing raw reaches the screen, and nothing asks.
fn assert_plain(screen: &teapot_tui::render_backend::Screen) {
    for raw in ["os error", "No such file", "control.sock", "Leave running"] {
        assert!(!screen.contains(raw), "{raw}: {}", screen.text());
    }
}

/// Acceptance: an owner whose engine is gone quits at once, with no dialog
/// and no raw error; the status line has said so since the poll.
#[test]
fn an_owner_whose_engine_is_gone_quits_at_once() {
    let fake = FakeClient::new();
    fake.reply(Err(raw_unreachable())); // the status poll
    let (mut sim, handle) = owner(fake.handle());
    sim.advance(Duration::from_millis(300));
    let screen = support::small(&mut sim);
    assert!(
        screen.contains("the engine has stopped; q quits"),
        "{}",
        screen.text()
    );
    assert_plain(&screen);
    let asked = fake.calls().len();

    sim.key(Key::char('q'));
    assert!(!sim.is_running(), "no question");
    assert_eq!(handle.choice(), Some(Choice::Gone));
    assert_eq!(
        fake.calls().len(),
        asked,
        "nothing is asked of a dead engine"
    );
}

/// `q` before the status poll noticed: the quit check finds it.
#[test]
fn an_owner_that_finds_the_engine_gone_while_quitting_quits_at_once() {
    let fake = FakeClient::new();
    fake.reply(Err(raw_unreachable())); // intercept.status in the quit check
    let (mut sim, handle) = owner(fake.handle());
    sim.key(Key::char('q'));
    assert!(!sim.is_running(), "no question");
    assert_eq!(handle.choice(), Some(Choice::Gone));
    assert_plain(&support::small(&mut sim));
}

/// A command pressed with the engine gone says the sentence, not the error.
#[test]
fn a_command_with_the_engine_gone_says_a_sentence() {
    let fake = FakeClient::new();
    let (mut sim, _handle) = owner(fake.handle());
    sim.advance(Duration::from_millis(300));
    fake.reply(Err(raw_unreachable()));
    sim.key(Key::ctrl('x'));
    let screen = support::small(&mut sim);
    assert!(
        screen.contains("the engine has stopped"),
        "{}",
        screen.text()
    );
    assert_plain(&screen);
}

/// An attached (non-owner) TUI gets the same: the sentence, then quit at once
/// with the binary told.
#[test]
fn an_attached_tui_whose_engine_is_gone_quits_at_once_and_says_so() {
    let fake = FakeClient::new();
    fake.reply(Err(raw_unreachable()));
    let handle = QuitHandle::new();
    let app = App::new(LogBuffer::default())
        .with_client(fake.handle())
        .with_quit_handle(handle.clone());
    let mut sim = Simulator::new(app);
    sim.advance(Duration::from_millis(300));
    let screen = support::small(&mut sim);
    assert!(screen.contains("the engine has stopped; q quits"));
    assert_plain(&screen);
    sim.key(Key::char('q'));
    assert!(!sim.is_running());
    assert_eq!(handle.choice(), Some(Choice::Gone));
}

/// With the real engine stopped by another client (`proxy stop` on the
/// control socket) and gone: the real socket client's error becomes the
/// sentence, `q` quits at once.
#[test]
fn a_real_engine_stopped_by_another_client_ends_the_tui_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut engine = Running::start(tmp.path());
    let (_attachment, client) = engine.attach();
    let (mut sim, handle) = owner(client);
    sim.advance(Duration::from_millis(300));
    assert!(sim.is_running());

    engine.stop_elsewhere();
    // The next status poll finds nothing listening (its answer arrives from
    // a worker thread, so keep the clock moving until it shows).
    let began = Instant::now();
    let mut screen = support::small(&mut sim);
    while !screen.contains("the engine has stopped; q quits") {
        assert!(began.elapsed() < HANG, "{}", screen.text());
        sim.advance(Duration::from_secs(3));
        thread::sleep(Duration::from_millis(20));
        screen = support::small(&mut sim);
    }
    assert!(
        screen.contains("the engine has stopped; q quits"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("proxy offline"), "{}", screen.text());
    assert_plain(&screen);

    sim.key(Key::char('q'));
    assert!(!sim.is_running(), "no question");
    assert_eq!(handle.choice(), Some(Choice::Gone));
}
