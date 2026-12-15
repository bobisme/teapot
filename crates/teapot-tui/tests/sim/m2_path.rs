//! The scripted M2 path: one TUI session against a real engine and the
//! testbed, wired as `teapot tui` wires itself (the attachment's flow stream
//! feeds the bridge, its command client sends every key's command).
//!
//! The session, with an empty scope from the start: a request is captured
//! and the flow table fills; a POST is paused by an intercept rule; it is
//! edited (`qty` `-1`) and forwarded, which the scope refuses: the dialog
//! offers `scope add`, Escape sends nothing and leaves it paused, yes adds
//! the host and the edit reaches the testbed. The scope is emptied again
//! from the scope list; the request editor's edited send on the same flow
//! is refused the same way, Escape sends nothing, yes adds and sends, and
//! the response and the diff follow; `D` compares the replay with its
//! parent from the flow table. At the end the audit log holds each step as
//! the TUI's.
//!
//! A second test runs `:flows replay @sel --set json:items[0].qty=-1` on the `:`
//! line and the same line from a CLI connection, and compares the results
//! and the audit rows (the parity bn-fh0 could prove only for `config set`).
//!
//! Every peer assertion is at the peer: the testbed's connection count and
//! the client's reply. Every wait is on state with a hang guard; nothing
//! waits on the intercept poll's 2 s period: the session drives the TUI
//! with Dirty events as the bridge would and waits for what they bring.
//!
//! The pieces each have their own tests (`request_editor.rs`,
//! `intercept.rs`, `scope.rs`, `diff.rs`, `command.rs`); this one proves
//! they work together in one session.
//!
//! Owner: bn-191.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{ClientKind, CollectItems, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;
use teapot_tui::app::App;
use teapot_tui::app::attach::{Attachment, Endpoint};
use teapot_tui::app::client::SharedClient;
use teapot_tui::app::keymap::Keymap;
use teapot_tui::bridge::Bridge;
use teapot_tui::overlays::{command_line, intercept, request_editor};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::LARGE;

/// Hang guard for every wait: never a performance bound.
const HANG: Duration = Duration::from_secs(60);

/// The order the client sends.
const ORDER: &str = r#"{"items":[{"sku":"tea","qty":1}]}"#;

/// The edit: the testbed's orders API answers it `500` with a stack trace.
const MINUS_ONE: &str = r#"{"items":[{"sku":"tea","qty":-1}]}"#;

/// What the testbed's stack trace says about `MINUS_ONE`.
const TRACE: &str = "quantity -1 below zero for items[0]";

/// An empty scope and a rule that pauses every POST request.
const CONFIG: &str = "\n[[intercept.rules]]\nname = \"posts\"\nfilter = \"method:POST\"\n";

const fn key(code: KeyCode) -> Key {
    Key::new(code)
}

struct Running {
    started: Started,
    project: PathBuf,
    thread: Option<JoinHandle<Result<Stopped, EngineError>>>,
}

impl Running {
    fn start(root: &Path, config: &str) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            format!("[proxy]\nport = 0\nworkers = 2\n{config}"),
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
            project,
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
    fn call(&self, command: &str, args: &Value) -> Envelope {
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
        .unwrap_or_else(|e| panic!("{command}: {}", e.message()))
    }

    fn rows(&self) -> Vec<FlowRow> {
        serde_json::from_value(self.call("flows.list", &json!({})).value).expect("rows")
    }

    fn queue(&self) -> Value {
        self.call("intercept.queue.list", &json!({})).value
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.project.join(".teapot/config.toml")).expect("config")
    }

    fn audit(&self) -> Vec<audit::Event> {
        let conn = open::open_read(&ProjectDir::new(&self.project)).expect("open");
        audit::recent(&conn, 500).expect("audit rows")
    }

    /// Sends `request` through the proxy on a thread; the reply arrives on
    /// the receiver once the origin has answered (or the flow is let go).
    fn send(&self, request: String) -> mpsc::Receiver<String> {
        let listener = self.started.listener;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut stream = TcpStream::connect(listener).expect("connect");
            stream.set_read_timeout(Some(HANG)).expect("hang guard");
            stream.write_all(request.as_bytes()).expect("write");
            let mut reply = Vec::new();
            let _ = stream.read_to_end(&mut reply);
            let _ = tx.send(String::from_utf8_lossy(&reply).into_owned());
        });
        rx
    }

    fn get(&self, origin: SocketAddr, path: &str) -> mpsc::Receiver<String> {
        self.send(format!(
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        ))
    }

    fn post(&self, origin: SocketAddr, body: &str) -> mpsc::Receiver<String> {
        self.send(format!(
            "POST http://{origin}/v1/orders HTTP/1.1\r\nhost: {origin}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ))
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

/// The TUI as `teapot tui` builds it on an engine it attaches to: the real
/// key table, the attachment's flow stream into the bridge, its command
/// client, `@sel` and the filter followed.
fn tui(engine: &Running) -> (Simulator<App>, Attachment) {
    let (bridge, feed) = Bridge::new(1_000);
    let attachment = Attachment::start_with(
        engine.endpoint(),
        feed,
        teapot_tui::views::flows::noise::effective("", true),
    )
    .expect("attach");
    let client = SharedClient::new(attachment.command_client());
    let app = App::new(LogBuffer::default())
        .with_keymap(Keymap::defaults(teapot_tui::app::actions::ACTIONS))
        .with_bridge(bridge)
        .with_client(client)
        .with_selection(attachment.selection())
        .with_tail_filter(attachment.tail_filter());
    (Simulator::new(app), attachment)
}

/// Delivers Dirty events, as the bridge does when the engine commits, until
/// `what` holds; panics with the screen past the hang guard. The store can
/// be ahead of what the view last synced, so one more Dirty follows.
fn until(sim: &mut Simulator<App>, what: &str, mut done: impl FnMut(&mut Simulator<App>) -> bool) {
    let began = Instant::now();
    loop {
        sim.event(&Event::Dirty);
        if done(sim) {
            sim.event(&Event::Dirty);
            return;
        }
        assert!(
            began.elapsed() < HANG,
            "{what}; the screen:\n{}",
            sim.screen(LARGE.0, LARGE.1).text()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn shown(sim: &mut Simulator<App>) -> String {
    sim.screen(LARGE.0, LARGE.1).text()
}

/// The model's rows as `id path state noise`, for failure messages.
fn rows_summary(sim: &Simulator<App>) -> String {
    sim.model()
        .bridge()
        .rows()
        .iter()
        .map(|r| format!("[{} {:?} {} noise={:?}]", r.id, r.path, r.state, r.noise))
        .collect::<Vec<_>>()
        .join(" ")
}

fn top(sim: &Simulator<App>) -> Option<&'static str> {
    sim.model().overlays().top()
}

/// The IDs in the TUI's flow table.
fn table(sim: &Simulator<App>) -> Vec<u64> {
    sim.model().bridge().rows().iter().map(|r| r.id).collect()
}

/// Moves the flow table's cursor onto `id`, once the table holds it.
fn select(sim: &mut Simulator<App>, id: u64) {
    until(sim, &format!("flow {id} is in the table"), |sim| {
        table(sim).contains(&id)
    });
    sim.key(key(KeyCode::Home));
    for _ in 0..table(sim).len() {
        if sim.model().selected_flow() == Some(id) {
            return;
        }
        sim.key(key(KeyCode::Down));
    }
    assert_eq!(sim.model().selected_flow(), Some(id), "{}", shown(sim));
}

/// Replaces the editor's last line (the body) with `body`.
fn set_body(sim: &mut Simulator<App>, body: &str) {
    for _ in 0..40 {
        sim.key(key(KeyCode::Down));
    }
    sim.key(key(KeyCode::Home));
    sim.key(Key::ctrl('k'));
    sim.type_text(body);
}

/// Requests the testbed has received (a pooled upstream connection carries
/// more than one, so connections are not counted).
fn requests(testbed: &Testbed) -> u64 {
    testbed.recorder().request_count()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one continuous session, step by step, is the point of the test"
)]
fn capture_intercept_edit_forward_replay_and_diff_in_one_session_with_an_empty_scope() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), CONFIG);
    let (mut sim, attachment) = tui(&engine);

    // ---- capture: a relayed GET fills the flow table (relayed traffic is
    // not judged by the scope).
    let hello = engine.get(origin, "/hello");
    let reply = hello.recv_timeout(HANG).expect("the GET's reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    until(&mut sim, "the GET is in the flow table", |sim| {
        sim.model()
            .bridge()
            .rows()
            .iter()
            .any(|r| r.path.as_deref() == Some("/hello") && r.state == "complete")
    });
    // A rare failure here (bridge row present, text absent) must say what
    // was drawn and what the model held.
    let screen = shown(&mut sim);
    assert!(
        screen.contains("/hello"),
        "the GET is held but not drawn.\nrows: {}\nscreen:\n{screen}",
        rows_summary(&sim)
    );

    // ---- intercept: the POST is paused; the TUI shows it without waiting
    // for its poll period.
    let order = engine.post(origin, ORDER);
    until(&mut sim, "the paused POST reaches the TUI", |sim| {
        intercept::handle(sim.model()).queue().len() == 1
    });
    assert!(
        shown(&mut sim).contains("intercept on, 1 held"),
        "{}",
        shown(&mut sim)
    );
    let paused = engine.queue();
    let flow = paused[0]["flow"].as_u64().expect("the paused flow");
    let before = requests(&testbed);

    // ---- edit and forward: refused by the empty scope, the dialog offers
    // the add; Escape sends nothing and the flow stays paused.
    sim.key(Key::char('i'));
    assert_eq!(top(&sim), Some("intercept"));
    sim.key(key(KeyCode::Enter));
    assert_eq!(top(&sim), Some(intercept::EDIT));
    let held = intercept::handle(sim.model())
        .editor_text()
        .expect("the editor holds the paused request");
    assert!(held.ends_with(ORDER), "{held}");
    set_body(&mut sim, MINUS_ONE);
    assert!(shown(&mut sim).contains("Ctrl+s forward edited"));
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("scope"), "{}", shown(&mut sim));
    let text = shown(&mut sim);
    assert!(text.contains("Add 127.0.0.1 to scope and send?"), "{text}");
    assert!(
        text.contains("Not forwarded (out-of-scope, exit 4)"),
        "{text}"
    );
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some(intercept::EDIT));
    assert_eq!(engine.queue()[0]["id"], paused[0]["id"], "still paused");
    assert_eq!(requests(&testbed), before, "nothing reached the peer");
    assert!(order.try_recv().is_err(), "the client is still waiting");
    assert!(!engine.config().contains("127.0.0.1"), "nothing added");

    // Yes: the host is added and the edit goes, to the peer and back to the
    // client.
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("scope"), "{}", shown(&mut sim));
    sim.key(key(KeyCode::Enter));
    let reply = order.recv_timeout(HANG).expect("the client's reply");
    assert!(reply.starts_with("HTTP/1.1 500"), "{reply}");
    assert!(reply.contains(TRACE), "{reply}");
    assert_eq!(requests(&testbed), before + 1, "the edit reached the peer");
    assert!(
        engine.config().contains("127.0.0.1"),
        "scope add saved it: {}",
        engine.config()
    );
    assert_eq!(engine.queue(), json!([]));
    assert_eq!(top(&sim), Some("intercept"), "back on the queue");
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), None);
    // Stored complete, with the testbed's 500. (The table follows: see
    // `a_paused_flow_shows_complete_in_the_table_once_it_is_forwarded`.)
    let began = Instant::now();
    while !engine
        .rows()
        .iter()
        .any(|r| r.id == flow && r.state == "complete" && r.status == Some(500))
    {
        assert!(began.elapsed() < HANG, "the forwarded flow was not stored");
        thread::sleep(Duration::from_millis(20));
    }

    // ---- empty the scope again from the scope list.
    sim.key(Key::char('s'));
    assert_eq!(top(&sim), Some("scope"));
    assert!(shown(&mut sim).contains("127.0.0.1"), "{}", shown(&mut sim));
    sim.key(Key::char('d'));
    assert!(
        shown(&mut sim).contains("Scope is empty"),
        "{}",
        shown(&mut sim)
    );
    sim.key(key(KeyCode::Esc));
    assert!(
        !engine.config().contains("127.0.0.1"),
        "{}",
        engine.config()
    );

    // ---- replay from the request editor: refused, Escape, then yes.
    // Intercept off first, so the editor's send is not paused in turn.
    sim.key(Key::char('i'));
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Esc));
    assert_eq!(
        engine.call("intercept.status", &json!({})).value["enabled"],
        false
    );
    select(&mut sim, flow);
    sim.key(Key::char('e'));
    assert_eq!(top(&sim), Some("editor"), "{}", shown(&mut sim));
    let text = request_editor::open_text().expect("the editor is open");
    assert!(text.ends_with(ORDER) || text.ends_with(MINUS_ONE), "{text}");
    set_body(&mut sim, MINUS_ONE);
    let rows_before = engine.rows().len();
    let before = requests(&testbed);
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("scope"), "{}", shown(&mut sim));
    let text = shown(&mut sim);
    assert!(text.contains("Add 127.0.0.1 to scope and send?"), "{text}");
    assert!(text.contains("Not sent (out-of-scope, exit 4)"), "{text}");
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some("editor"));
    assert_eq!(requests(&testbed), before, "nothing reached the peer");
    assert_eq!(engine.rows().len(), rows_before, "no new flow");
    assert!(!engine.config().contains("127.0.0.1"), "nothing added");

    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    sim.key(key(KeyCode::Enter));
    assert_eq!(top(&sim), Some("editor"), "{}", shown(&mut sim));
    let text = shown(&mut sim);
    let replayed = engine
        .rows()
        .into_iter()
        .find(|r| r.parent == Some(flow))
        .expect("the replay is stored with its parent");
    assert!(
        text.contains(&format!("Sent as #{} · 500", replayed.id)),
        "{text}"
    );
    assert!(text.contains(TRACE), "the response: {text}");
    assert_eq!(requests(&testbed), before + 1, "the send reached the peer");
    assert_eq!(replayed.status, Some(500));

    // ---- diff from the editor, then compare from the flow table.
    sim.key(Key::ctrl('d'));
    assert_eq!(top(&sim), Some("diff"));
    let text = shown(&mut sim);
    assert!(
        text.contains(&format!("Diff #{flow} and #{}", replayed.id)),
        "{text}"
    );
    assert!(!text.contains("Not compared"), "{text}");
    sim.key(key(KeyCode::Esc));
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), None);
    until(&mut sim, "the replay is in the flow table", |sim| {
        table(sim).contains(&replayed.id)
    });
    select(&mut sim, replayed.id);
    sim.key(Key::char('D'));
    assert_eq!(top(&sim), Some("diff"));
    let text = shown(&mut sim);
    assert!(
        text.contains(&format!("Diff #{flow} and #{}", replayed.id)),
        "{text}"
    );
    sim.key(key(KeyCode::Esc));

    // ---- what the engine recorded: each step the TUI's, refusals included.
    // A row is committed with the writer's next batch: wait for the last.
    let began = Instant::now();
    let rows = loop {
        let rows = engine.audit();
        if rows
            .iter()
            .any(|e| e.command == "flows.replay" && e.client == "tui" && e.exit_code == 0)
        {
            break rows;
        }
        assert!(
            began.elapsed() < HANG,
            "no audit row for the send: {rows:#?}"
        );
        thread::sleep(Duration::from_millis(20));
    };
    let tui_rows = |command: &str| -> Vec<&audit::Event> {
        rows.iter()
            .filter(|e| e.command == command && e.client == "tui")
            .collect()
    };
    assert_eq!(tui_rows("scope.add").len(), 2, "{rows:#?}");
    assert_eq!(tui_rows("scope.remove").len(), 1, "{rows:#?}");
    let resumes = tui_rows("intercept.queue.resume");
    assert!(
        resumes.iter().any(|e| e.exit_code == 4),
        "the refused forward is audited: {resumes:#?}"
    );
    assert!(resumes.iter().any(|e| e.exit_code == 0), "{resumes:#?}");
    let replays = tui_rows("flows.replay");
    assert!(
        replays
            .iter()
            .any(|e| e.exit_code == 4 && e.reason.as_deref() == Some("out-of-scope")),
        "{replays:#?}"
    );
    assert!(replays.iter().any(|e| e.exit_code == 0), "{replays:#?}");

    drop(sim);
    drop(attachment);
    drop(engine);
    testbed.shutdown();
}

#[test]
fn a_flows_replay_line_with_set_gives_the_result_and_audit_row_the_cli_gets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), "\n[[scope]]\nhost = \"127.0.0.1\"\n");
    let (mut sim, attachment) = tui(&engine);
    let reply = engine
        .post(origin, ORDER)
        .recv_timeout(HANG)
        .expect("reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let began = Instant::now();
    let flow = loop {
        if let Some(row) = engine.rows().into_iter().find(|r| r.state == "complete") {
            break row.id;
        }
        assert!(began.elapsed() < HANG, "no stored flow");
        thread::sleep(Duration::from_millis(20));
    };
    until(&mut sim, "the flow is selected", |sim| {
        sim.model().selected_flow() == Some(flow)
    });
    assert!(attachment.selection().wait_published(HANG), "@sel is set");

    let line = "flows replay @sel --set json:items[0].qty=-1";
    sim.key(Key::char(':'));
    sim.type_text(line);
    sim.key(key(KeyCode::Enter));
    let done = sim.model_mut().take_command().expect("a reply");
    let tui = done.result.expect("the TUI's replay");
    assert_eq!(top(&sim), Some("result"));

    // The CLI in another terminal: the same words through the same grammar,
    // `@sel` resolved to this TUI's selection (one TUI attached).
    let mut parsed = command_line::catalog()
        .parse_line(line)
        .expect("the CLI grammar");
    parsed.apply_globals().expect("globals");
    assert_eq!(parsed.info.name(), "flows.replay");
    assert_eq!(done.call.args, parsed.args, "the same arguments");
    let cli = engine.call("flows.replay", &parsed.args);

    // The same result, but for the new flow's ID and timings.
    let (a, b) = (tui.value["id"].as_u64(), cli.value["id"].as_u64());
    assert!(a.is_some() && b.is_some() && a != b, "{tui:?} {cli:?}");
    for field in ["parent", "status", "dry_run", "destination", "ended_by"] {
        assert_eq!(tui.value[field], cli.value[field], "{field}");
    }
    assert_eq!(tui.value["status"], 500, "the edit was applied: {tui:?}");
    assert_eq!(tui.value["parent"], flow);
    assert_eq!(tui.value["diff"]["status"], cli.value["diff"]["status"]);
    assert_eq!((tui.key, tui.exit), (cli.key, cli.exit));

    // The same audit row, but for who asked and when (each is committed
    // with the writer's next batch).
    let began = Instant::now();
    let rows = loop {
        let rows = engine.audit();
        if rows.iter().filter(|e| e.command == "flows.replay").count() == 2 {
            break rows;
        }
        assert!(began.elapsed() < HANG, "{rows:#?}");
        thread::sleep(Duration::from_millis(20));
    };
    let replays: Vec<&audit::Event> = rows
        .iter()
        .filter(|e| e.command == "flows.replay")
        .collect();
    let of = |client: &str| {
        (*replays
            .iter()
            .find(|e| e.client == client)
            .unwrap_or_else(|| panic!("no {client} row: {replays:#?}")))
        .clone()
    };
    let (tui_row, cli_row) = (of("tui"), of("cli"));
    assert_eq!(
        audit::Event {
            client: "cli".to_owned(),
            client_id: cli_row.client_id.clone(),
            at_ns: cli_row.at_ns,
            ..tui_row
        },
        cli_row,
        "everything but who asked and when is the same"
    );
    drop(sim);
    drop(attachment);
    drop(engine);
    testbed.shutdown();
}

/// A pass for `127.0.0.1:<port>` with a `requests` ceiling of `ceiling`,
/// valid from an hour ago for a day.
fn write_pass(path: &Path, port: u16, ceiling: u64) {
    use std::os::unix::fs::PermissionsExt as _;
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    let stamp = |at: OffsetDateTime| {
        at.replace_nanosecond(0)
            .expect("ns")
            .format(&Rfc3339)
            .expect("format")
    };
    let now = OffsetDateTime::now_utc();
    let text = format!(
        "format = 1\nid = \"teapot-bn-191\"\nname = \"teapot tui sim tests\"\n\n\
         [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-191\"\n\
         operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
         [[destination]]\nlabel = \"origin\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{port}]\n\n\
         [ceilings]\nrequests = {ceiling}\n",
        stamp(now - time::Duration::hours(1)),
        stamp(now + time::Duration::days(1)),
    );
    std::fs::write(path, text).expect("pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// The pass line's "N of M requests left", as numbers.
fn requests_left(sim: &mut Simulator<App>) -> Option<(u64, u64)> {
    let text = shown(sim);
    let line = text.lines().find(|l| l.contains("requests left"))?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let at = words.iter().position(|w| *w == "requests")?;
    let left = words.get(at.checked_sub(3)?)?.parse().ok()?;
    let total = words.get(at.checked_sub(1)?)?.parse().ok()?;
    Some((left, total))
}

/// One status poll of the shell: its interval passes, then a tick.
fn one_poll(sim: &mut Simulator<App>) {
    sim.model_mut()
        .age_shell(teapot_tui::shell::STATUS_EVERY + Duration::from_millis(1));
    sim.event(&Event::Tick);
}

/// From bn-1i1: the pass line follows `health.requests` in the shell's
/// `proxy status` poll; after a real replay, the units left drop by the one
/// the replay spent, within one poll. The engine is a child process bound
/// to a real pass (hallpass spends into the test's directory).
#[test]
fn after_a_replay_the_pass_line_shows_one_unit_fewer_within_one_poll() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let pass = tmp.path().join("engagement.pass.toml");
    write_pass(&pass, origin.port(), 50);
    let engine = super::stall::Engine::with_pass(tmp.path(), &pass);
    // Capture one request through the child's proxy.
    let mut stream = TcpStream::connect(engine.listener()).expect("connect");
    stream.set_read_timeout(Some(HANG)).expect("hang guard");
    write!(
        stream,
        "GET http://{origin}/hello HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    assert!(reply.starts_with(b"HTTP/1.1 200"), "{reply:?}");

    let (bridge, feed) = Bridge::new(1_000);
    let attachment = Attachment::start(engine.endpoint(), feed).expect("attach");
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(Keymap::defaults(teapot_tui::app::actions::ACTIONS))
            .with_bridge(bridge)
            .with_client(SharedClient::new(attachment.command_client()))
            .with_selection(attachment.selection()),
    );
    until(&mut sim, "the capture is selected", |sim| {
        sim.model().selected_flow().is_some()
    });
    one_poll(&mut sim);
    let (left, total) = requests_left(&mut sim).unwrap_or_else(|| panic!("{}", shown(&mut sim)));
    assert_eq!(total, 50);
    let status = engine.call("proxy.status", &json!({})).expect("status");
    assert_eq!(
        status.value["health"]["requests"]["left"].as_u64(),
        Some(left),
        "the line is what the engine reports: {:#}",
        status.value["health"]["requests"]
    );

    let before = requests(&testbed);
    sim.key(Key::char('r'));
    let done = sim.model_mut().take_command().expect("the replay's reply");
    assert!(done.result.is_ok(), "{:?}", done.result);
    assert_eq!(
        requests(&testbed),
        before + 1,
        "the replay reached the peer"
    );
    one_poll(&mut sim);
    assert_eq!(
        requests_left(&mut sim),
        Some((left - 1, total)),
        "one unit fewer after one poll: {}",
        shown(&mut sim)
    );
    drop(sim);
    drop(attachment);
    drop(engine);
    testbed.shutdown();
}

/// From bn-2kd: the stop key cancels a real replay in flight (its origin
/// holds it), and the TUI says so in a toast and the header; the replay
/// ends `operator`. (The stall tests do the same during a writer stall.)
#[test]
fn the_stop_key_cuts_a_real_replay_in_flight_and_the_toast_and_header_say_so() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (heard_tx, heard) = mpsc::channel();
    let origin = super::stall::holding_origin(heard_tx);
    let engine = Running::start(tmp.path(), "\n[[scope]]\nhost = \"127.0.0.1\"\n");
    let reply = engine
        .get(origin, "/capture")
        .recv_timeout(HANG)
        .expect("reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let began = Instant::now();
    let flow = loop {
        if let Some(row) = engine.rows().into_iter().find(|r| r.state == "complete") {
            break row.id;
        }
        assert!(began.elapsed() < HANG, "no stored flow");
        thread::sleep(Duration::from_millis(20));
    };
    let (mut sim, attachment) = tui(&engine);

    let socket = engine.started.control_socket.clone();
    let project = engine.started.project_id.to_string();
    let in_flight = thread::spawn(move || {
        Connection::connect(
            &socket,
            &Hello::new(ClientKind::Cli, Some(project)),
            &ClientConfig::default(),
        )
        .expect("control socket")
        .call(
            "flows.replay",
            &json!({"flow": flow.to_string()}),
            Confirmation::None,
            &mut CollectItems::default(),
        )
    });
    heard
        .recv_timeout(HANG)
        .expect("the replay reached its origin");
    sim.key(Key::ctrl('x'));
    let text = shown(&mut sim);
    assert!(
        text.contains(&format!("stopped 1: replay of flow {flow}")),
        "the toast: {text}"
    );
    assert!(text.contains("stopped: 1 cancelled"), "the header: {text}");
    let toasts: Vec<String> = sim
        .model()
        .shell()
        .toasts()
        .items()
        .iter()
        .map(|t| t.text.clone())
        .collect();
    assert!(
        toasts.iter().any(|t| t.contains("replay of flow")),
        "{toasts:?}"
    );
    let ended = in_flight.join().expect("the replay thread");
    let error = ended.expect_err("the stop cut the replay");
    assert_eq!(error.reason(), "operator", "{error:?}");
    drop(sim);
    drop(attachment);
    drop(engine);
}

/// A paused flow, once forwarded, shows complete in the flow table, also
/// after the store reload the follower makes a second after attaching (which
/// puts the paused row in the TUI's store before its finished row comes).
#[test]
fn a_paused_flow_shows_complete_in_the_table_once_it_is_forwarded() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(
        tmp.path(),
        "\n[[scope]]\nhost = \"127.0.0.1\"\n\n[[intercept.rules]]\nname = \"posts\"\nfilter = \"method:POST\"\n",
    );
    let (mut sim, attachment) = tui(&engine);
    let order = engine.post(origin, ORDER);
    let began = Instant::now();
    let paused = loop {
        if let Some(first) = engine.queue().as_array().and_then(|q| q.first()).cloned() {
            break first;
        }
        assert!(began.elapsed() < HANG, "nothing paused");
        thread::sleep(Duration::from_millis(20));
    };
    let flow = paused["flow"].as_u64().expect("the paused flow");
    // Past the reload the follower makes a second after attaching (a wait,
    // not a bound): the paused row is in the TUI's store from it.
    thread::sleep(Duration::from_millis(1_500));
    until(&mut sim, "the paused row is in the table", |sim| {
        table(sim).contains(&flow)
    });
    engine.call("intercept.queue.resume", &json!({"id": paused["id"]}));
    let reply = order.recv_timeout(HANG).expect("the client's reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    until(
        &mut sim,
        "the forwarded flow is complete in the table",
        |sim| {
            sim.model()
                .bridge()
                .rows()
                .iter()
                .rev()
                .find(|r| r.id == flow)
                .is_some_and(|r| r.state == "complete")
        },
    );
    drop(sim);
    drop(attachment);
    drop(engine);
    testbed.shutdown();
}
