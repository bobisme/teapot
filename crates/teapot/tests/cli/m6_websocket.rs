//! bn-2je8: Rules, queue and WebSocket commands against the loopback testbed.

use crate::m5_surface::{Case, Surface};
use teapot_test_support::sock::{Bounded, bounded, bounded_within};

const COMMANDS: &[&str] = &[
    "flows.ws.list",
    "flows.ws.show",
    "flows.ws.send",
    "intercept.ws.rules.add",
    "intercept.ws.rules.list",
    "intercept.ws.rules.remove",
    "intercept.ws.queue.list",
    "intercept.ws.queue.show",
    "intercept.ws.forward",
    "intercept.ws.drop",
    "intercept.ws.edit",
];

fn real_output(case: &mut Case<'_>) {
    case(&["flows", "ws", "list", "@last"], &[1]);
    case(&["flows", "ws", "show", "@last", "0"], &[1]);
    case(
        &[
            "flows",
            "ws",
            "send",
            "@last",
            "--text",
            "ping",
            "--to",
            "server",
            "--dry-run",
        ],
        &[2],
    );
    case(&["intercept", "ws", "rules", "list"], &[0]);
    case(
        &[
            "intercept",
            "ws",
            "rules",
            "add",
            "-",
            "--name",
            "m6-surface",
        ],
        &[0],
    );
    case(&["intercept", "ws", "rules", "remove", "m6-surface"], &[0]);
    case(&["intercept", "ws", "queue", "list"], &[0]);
    case(&["intercept", "ws", "queue", "show", "1"], &[2]);
    case(&["intercept", "ws", "forward", "1"], &[2]);
    case(&["intercept", "ws", "drop", "1"], &[2]);
    case(
        &["intercept", "ws", "edit", "1", "--text", "replacement"],
        &[2],
    );
}

pub const SURFACE: Surface = Surface {
    bone: "bn-2je8",
    commands: COMMANDS,
    not_run: &[
        (
            "flows.ws.list",
            "m6_websocket.rs exercises stored WebSocket history",
        ),
        (
            "flows.ws.show",
            "m6_websocket.rs exercises stored hostile payloads",
        ),
        (
            "flows.ws.send",
            "m6_websocket.rs exercises a live echo connection",
        ),
        (
            "intercept.ws.rules.add",
            "m6_websocket.rs uses one coherent live rule workflow",
        ),
        (
            "intercept.ws.rules.list",
            "m6_websocket.rs uses one coherent live rule workflow",
        ),
        (
            "intercept.ws.rules.remove",
            "m6_websocket.rs uses one coherent live rule workflow",
        ),
        (
            "intercept.ws.queue.list",
            "m6_websocket.rs exercises a live paused message",
        ),
        (
            "intercept.ws.queue.show",
            "m6_websocket.rs exercises a live paused message",
        ),
        (
            "intercept.ws.forward",
            "m6_websocket.rs exercises a live paused message",
        ),
        (
            "intercept.ws.drop",
            "m6_websocket.rs exercises a live paused message",
        ),
        (
            "intercept.ws.edit",
            "m6_websocket.rs exercises scope refusal and release",
        ),
    ],
    structural_only: &[
        (
            "flows.ws.list",
            "needs stored WebSocket history; hostile_payloads_are_escaped_unless_raw exercises its real live success output",
        ),
        (
            "flows.ws.show",
            "needs stored WebSocket history; hostile_payloads_are_escaped_unless_raw exercises its real live success output",
        ),
        (
            "flows.ws.send",
            "needs a live WebSocket lane; hostile_payloads_are_escaped_unless_raw exercises dry-run and both directions",
        ),
        (
            "intercept.ws.queue.show",
            "needs a paused live message; hostile_payloads_are_escaped_unless_raw exercises its real live success output",
        ),
        (
            "intercept.ws.forward",
            "needs a paused live message; hostile_payloads_are_escaped_unless_raw exercises its real live success output",
        ),
        (
            "intercept.ws.drop",
            "needs a paused live message; hostile_payloads_are_escaped_unless_raw exercises its real live success output",
        ),
        (
            "intercept.ws.edit",
            "needs a paused live message; hostile_payloads_are_escaped_unless_raw exercises refusal and success output",
        ),
    ],
    shows_captured: &["flows.ws.show", "intercept.ws.queue.show"],
    no_captured: &[
        (
            "flows.ws.list",
            "default output is only sequence, direction, opcode, lengths and provenance; --preview opts into a capped payload prefix",
        ),
        (
            "flows.ws.send",
            "only caller input metadata and the relay receipt",
        ),
        (
            "intercept.ws.rules.add",
            "only operator-supplied configuration",
        ),
        (
            "intercept.ws.rules.list",
            "only operator-supplied configuration",
        ),
        (
            "intercept.ws.rules.remove",
            "only operator-supplied configuration",
        ),
        (
            "intercept.ws.queue.list",
            "payloads and upgrade credentials are deliberately absent",
        ),
        ("intercept.ws.forward", "only queue and flow identifiers"),
        ("intercept.ws.drop", "only queue and flow identifiers"),
        ("intercept.ws.edit", "only queue and flow identifiers"),
    ],
    escape_tested_in: &[
        (
            "flows.ws.show",
            "m6_websocket.rs: hostile_payloads_are_escaped_unless_raw",
        ),
        (
            "intercept.ws.queue.show",
            "m6_websocket.rs: hostile_payloads_are_escaped_unless_raw",
        ),
    ],
    real_output,
    printed_as_is: &[
        ("teapot flows list is:websocket", 0),
        ("teapot intercept ws rules list", 0),
        ("teapot intercept ws queue list", 0),
    ],
    ..Surface::EMPTY
};

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

const GUARD: Duration = Duration::from_secs(45);
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

struct World {
    tmp: tempfile::TempDir,
}
impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self { tmp };
        assert_eq!(code(&world.run(&["projects", "init"])), 0);
        world
    }
    fn root(&self) -> &Path {
        self.tmp.path()
    }
    fn project(&self) -> PathBuf {
        self.root().join("p")
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null());
        command
    }
    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot")
    }
    fn json(&self, args: &[&str], want: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        let text = if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        serde_json::from_str(
            text.lines()
                .rev()
                .find(|line| line.starts_with('{'))
                .unwrap_or("null"),
        )
        .unwrap_or_else(|e| panic!("{e}: {text}"))
    }
    fn text(&self, args: &[&str], want: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        }
    }
    fn start(&self) -> String {
        self.json(
            &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
            0,
        )["proxy"]["engine"]["listener"]
            .as_str()
            .expect("listener")
            .to_owned()
    }
}
impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

fn read_head(stream: &mut Bounded<TcpStream>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut byte = [0_u8; 1];
    while !out.ends_with(b"\r\n\r\n") && out.len() < 64 * 1024 {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => out.push(byte[0]),
        }
    }
    out
}
fn frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    assert!(payload.len() < 126);
    let len = u8::try_from(payload.len()).expect("short test frame");
    let mut out = vec![0x80 | opcode];
    if let Some(key) = mask {
        out.push(0x80 | len);
        out.extend_from_slice(&key);
        out.extend(payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
    } else {
        out.push(len);
        out.extend_from_slice(payload);
    }
    out
}
fn read_frame(stream: &mut Bounded<TcpStream>) -> (u8, Vec<u8>) {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head).expect("frame head");
    let masked = head[1] & 0x80 != 0;
    let len = usize::from(head[1] & 0x7f);
    assert!(len < 126);
    let mut key = [0_u8; 4];
    if masked {
        stream.read_exact(&mut key).expect("mask");
    }
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload).expect("payload");
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[i % 4];
        }
    }
    (head[0] & 0x0f, payload)
}

fn echo_origin() -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut stream = bounded_within(listener.accept().expect("accept").0, GUARD);
        let head = read_head(&mut stream);
        assert!(
            head.starts_with(b"GET /ws "),
            "{}",
            String::from_utf8_lossy(&head)
        );
        write!(stream, "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\n\r\n").expect("handshake");
        loop {
            stream.restart();
            let (opcode, payload) = read_frame(&mut stream);
            if opcode == 8 {
                let _ = stream.write_all(&frame(8, &[], None));
                return;
            }
            tx.send(payload.clone()).expect("observe");
            stream
                .write_all(&frame(opcode, &payload, None))
                .expect("echo");
        }
    });
    (addr, rx)
}
fn connect(proxy: &str, origin: SocketAddr) -> Bounded<TcpStream> {
    let mut stream = bounded_within(TcpStream::connect(proxy).expect("proxy"), GUARD);
    write!(stream, "GET http://{origin}/ws HTTP/1.1\r\nhost: {origin}\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\n\r\n").expect("upgrade");
    let head = read_head(&mut stream);
    if !head.starts_with(b"HTTP/1.1 101") {
        let mut body = String::new();
        let _ = stream.read_to_string(&mut body);
        panic!("{}{}", String::from_utf8_lossy(&head), body);
    }
    stream
}
fn send_text(stream: &mut Bounded<TcpStream>, text: &str) {
    stream
        .write_all(&frame(1, text.as_bytes(), Some([1, 2, 3, 4])))
        .expect("send");
}

fn wait_queue(world: &World) -> Value {
    let began = Instant::now();
    loop {
        let value = world.json(&["intercept", "ws", "queue", "list"], 0);
        if value["messages"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
        {
            return value["messages"][0].clone();
        }
        assert!(began.elapsed() < GUARD, "nothing paused: {value:#}");
        std::thread::sleep(Duration::from_millis(25));
    }
}
/// The messages of `flow`, once there are `minimum`.
fn wait_history(world: &World, flow: &str, minimum: usize) -> Value {
    let args = ["flows", "ws", "list", flow, "--json"];
    let began = Instant::now();
    loop {
        let out = world.run(&args);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let value: Value = text
            .lines()
            .rev()
            .find(|line| line.starts_with('{'))
            .and_then(|line| serde_json::from_str(line).ok())
            .unwrap_or_else(|| panic!("no JSON: {text}"));
        if code(&out) != 0 {
            // Right after the 101 the flow may not be stored yet, or not marked.
            let reason = &value["error"]["reason"];
            assert!(
                reason == "not-websocket" || reason == "no-such-flow",
                "{text}"
            );
        } else if value["messages"]
            .as_array()
            .is_some_and(|rows| rows.len() >= minimum)
        {
            return value;
        }
        assert!(began.elapsed() < GUARD, "history short: {value:#}");
        std::thread::sleep(Duration::from_millis(25));
    }
}
fn inert(text: &str) {
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "unsafe terminal text: {text:?}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live connection proves every command shares its queue, registry and store identity"
)]
fn hostile_payloads_are_escaped_unless_raw() {
    let world = World::new();
    let added = world.json(
        &[
            "intercept",
            "ws",
            "rules",
            "add",
            "host:127.0.0.1",
            "--direction",
            "client-to-server",
            "--opcode",
            "text",
            "--name",
            "hostile",
        ],
        0,
    );
    assert_eq!(added["added"][0]["change"], "added");
    assert_eq!(
        world.json(&["intercept", "ws", "rules", "list"], 0)["rules"][0]["name"],
        "hostile"
    );
    let proxy = world.start();
    let (origin, received) = echo_origin();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let mut client = connect(&proxy, origin);

    let hostile = "before\u{1b}[31m\r\nafter";
    send_text(&mut client, hostile);
    let paused = wait_queue(&world);
    let id = paused["id"].as_u64().expect("id").to_string();
    let flow = paused["flow"].as_u64().expect("flow").to_string();
    let safe = world.text(&["intercept", "ws", "queue", "show", &id], 0);
    inert(&safe);
    assert!(!safe.contains('\u{1b}'));
    let raw = world.text(&["intercept", "ws", "queue", "show", &id, "--raw"], 0);
    assert!(raw.contains('\u{1b}'), "{raw:?}");

    world.json(&["scope", "clear"], 0);
    let refused = world.json(&["intercept", "ws", "edit", &id, "--text", "edited"], 4);
    assert_eq!(refused["error"]["reason"], "out-of-scope", "{refused:#}");
    assert_eq!(
        wait_queue(&world)["id"],
        paused["id"],
        "refusal released the message"
    );
    world.json(&["scope", "add", "127.0.0.1"], 0);
    assert_eq!(
        world.json(&["intercept", "ws", "edit", &id, "--text", "edited"], 0)["edited"]["decision"],
        "edited"
    );
    assert_eq!(
        received.recv_timeout(GUARD).expect("edited reached origin"),
        b"edited"
    );
    assert_eq!(read_frame(&mut client).1, b"edited");

    send_text(&mut client, "drop-me");
    let drop_id = wait_queue(&world)["id"].as_u64().expect("id").to_string();
    assert_eq!(
        world.json(&["intercept", "ws", "drop", &drop_id], 0)["dropped"]["decision"],
        "dropped"
    );
    send_text(&mut client, "forward-me");
    let forward_id = wait_queue(&world)["id"].as_u64().expect("id").to_string();
    assert_eq!(
        world.json(&["intercept", "ws", "forward", &forward_id], 0)["forwarded"]["decision"],
        "forwarded"
    );
    assert_eq!(
        received.recv_timeout(GUARD).expect("forwarded"),
        b"forward-me",
        "the dropped payload reached the origin"
    );
    assert_eq!(read_frame(&mut client).1, b"forward-me");

    let dry = world.json(
        &[
            "flows",
            "ws",
            "send",
            &flow,
            "--text",
            "server-inject",
            "--to",
            "server",
            "--dry-run",
        ],
        0,
    );
    assert_eq!(dry["sent"]["status"], "would-send");
    assert_eq!(
        world.json(
            &[
                "flows",
                "ws",
                "send",
                &flow,
                "--text",
                "server-inject",
                "--to",
                "server"
            ],
            1
        )["error"]["reason"],
        "confirmation-required"
    );
    let sent = world.json(
        &[
            "flows",
            "ws",
            "send",
            &flow,
            "--text",
            "server-inject",
            "--to",
            "server",
            "--yes",
        ],
        0,
    );
    assert_eq!(sent["sent"]["status"], "sent");
    let seq = sent["sent"]["seq"]
        .as_u64()
        .expect("committed sequence")
        .to_string();
    let shown = world.json(&["flows", "ws", "show", &flow, &seq], 0);
    assert_eq!(
        shown["message"]["payload"], "server-inject",
        "receipt must name an already readable row"
    );
    let conn =
        teapot_store::open::open_read(&teapot_store::project::ProjectDir::new(world.project()))
            .expect("open store");
    let audit = teapot_store::audit::recent(&conn, 1000).expect("audit");
    let intent = audit
        .iter()
        .find(|row| row.command == "flows.ws.send.intent")
        .expect("durable intent");
    assert_eq!(intent.client, "cli");
    assert_eq!(intent.confirmation, "yes");
    assert!(
        !intent.args.contains("server-inject"),
        "payload must not enter the ledger"
    );
    assert!(
        intent
            .reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("sent:")),
        "durable outcome: {intent:?}"
    );
    assert_eq!(
        received.recv_timeout(GUARD).expect("injected"),
        b"server-inject"
    );
    assert_eq!(read_frame(&mut client).1, b"server-inject");

    fs::write(world.root().join("client.bin"), b"client-inject").expect("file");
    let to_client = world.json(
        &[
            "flows",
            "ws",
            "send",
            &flow,
            "--file",
            "client.bin",
            "--to",
            "client",
        ],
        0,
    );
    assert_eq!(to_client["sent"]["opcode"], "binary");
    let (opcode, payload) = read_frame(&mut client);
    assert_eq!((opcode, payload), (2, b"client-inject".to_vec()));

    let history = wait_history(&world, &flow, 5);
    let first_page = world.json(&["flows", "ws", "list", &flow, "--limit", "2"], 0);
    let first_rows = first_page["messages"].as_array().expect("first page rows");
    assert_eq!(first_rows.len(), 2);
    assert!(first_rows.iter().all(|row| row.get("preview").is_none()));
    let preview = world.json(
        &["flows", "ws", "list", &flow, "--limit", "2", "--preview"],
        0,
    );
    assert_eq!(preview["messages"][0]["preview"], "edited");
    assert!(
        preview["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|advice| {
                advice["type"] == "next-page"
                    && advice["command"].as_str().is_some_and(|command| {
                        command.split_whitespace().any(|word| word == "--preview")
                    })
            })
    );
    let after = first_rows
        .last()
        .and_then(|row| row["seq"].as_u64())
        .expect("cursor");
    let next_advice = first_page["advice"]
        .as_array()
        .and_then(|advice| advice.iter().find(|entry| entry["type"] == "next-page"))
        .expect("next-page advice");
    assert_eq!(next_advice["message"], format!("after {after}"));
    assert!(
        next_advice["command"]
            .as_str()
            .is_some_and(|command| command.contains(&format!("--after {after}"))),
        "{next_advice:#}"
    );
    let next_page = world.json(
        &[
            "flows",
            "ws",
            "list",
            &flow,
            "--limit",
            "2",
            "--after",
            &after.to_string(),
        ],
        0,
    );
    assert!(
        next_page["messages"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["seq"].as_u64() > Some(after))),
        "{next_page:#}"
    );
    assert_eq!(
        world.json(&["flows", "ws", "list", &flow, "--limit", "0"], 1)["error"]["reason"],
        "bad-limit"
    );
    let hostile_seq = history["messages"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["provenance"] == "edited")
        .and_then(|row| row["seq"].as_u64())
        .expect("hostile row")
        .to_string();
    let safe = world.text(&["flows", "ws", "show", &flow, &hostile_seq], 0);
    inert(&safe);
    assert!(!safe.contains('\u{1b}'));
    let raw = world.text(&["flows", "ws", "show", &flow, &hostile_seq, "--raw"], 0);
    assert!(raw.contains('\u{1b}'), "{raw:?}");

    assert_eq!(
        world.json(&["intercept", "ws", "rules", "remove", "hostile"], 0)["removed"][0]["change"],
        "removed"
    );
    client
        .write_all(&frame(8, &[], Some([9, 9, 9, 9])))
        .expect("close");
    let _ = read_frame(&mut client);
    world.json(&["proxy", "stop"], 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one isolated process scenario witnesses wire delivery before writer loss"
)]
fn killed_after_wire_write_retains_intent_when_capture_cannot_commit() {
    let world = World::new();
    let started = world.json(
        &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        0,
    );
    let proxy = started["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener");
    let pid = started["proxy"]["engine"]["pid"]
        .as_u64()
        .expect("owned engine pid");
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin");
    let origin = listener.local_addr().expect("origin address");
    let (tx, rx) = mpsc::channel();
    let peer = std::thread::spawn(move || {
        let mut stream = bounded(listener.accept().expect("accept").0);
        let _ = read_head(&mut stream);
        write!(stream, "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\n\r\n").expect("handshake");
        loop {
            stream.restart();
            let (opcode, payload) = read_frame(&mut stream);
            if tx.send((opcode, payload)).is_err() {
                break;
            }
        }
    });
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let mut client = connect(proxy, origin);
    let begin = Instant::now();
    let flow = loop {
        let listed = world.json(&["flows", "list", "is:websocket"], 0);
        if let Some(id) = listed["flows"][0]["id"].as_u64() {
            break id.to_string();
        }
        assert!(begin.elapsed() < GUARD, "WebSocket flow did not commit");
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut fragment = frame(1, b"fragment", Some([1, 2, 3, 4]));
    fragment[0] &= 0x7f;
    client.write_all(&fragment).expect("fragment");
    assert_eq!(
        rx.recv_timeout(GUARD).expect("fragment at peer").1,
        b"fragment"
    );
    let mut send = world
        .command(&[
            "flows",
            "ws",
            "send",
            &flow,
            "--text",
            "after-intent",
            "--to",
            "server",
            "--yes",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("send command");
    let project = teapot_store::project::ProjectDir::new(world.project());
    let start = Instant::now();
    loop {
        let conn = teapot_store::open::open_read(&project).expect("read project");
        let rows = teapot_store::audit::recent(&conn, 1000).expect("audit");
        if rows.iter().any(|row| {
            row.command == "flows.ws.send.intent" && row.reason.as_deref() == Some("pending")
        }) {
            break;
        }
        assert!(start.elapsed() < GUARD, "intent did not commit");
        std::thread::sleep(Duration::from_millis(10));
    }
    let lock = teapot_store::annotate::Connection::open(project.db_path()).expect("test writer");
    lock.busy_timeout(GUARD).expect("busy timeout");
    lock.execute_batch("BEGIN IMMEDIATE")
        .expect("block capture commits");
    client
        .write_all(&frame(0, b"end", Some([1, 2, 3, 4])))
        .expect("finish fragment");
    assert_eq!(
        rx.recv_timeout(GUARD).expect("continuation at peer").1,
        b"end"
    );
    assert_eq!(
        rx.recv_timeout(GUARD).expect("injection at peer").1,
        b"after-intent"
    );
    assert!(
        send.try_wait().expect("child status").is_none(),
        "success cannot precede capture commit"
    );
    assert!(
        Command::new("/usr/bin/kill") // skip-guard: a fixture program, run with expect: the test fails without it
            .args(["-KILL", &pid.to_string()])
            .status()
            .expect("kill owned test engine")
            .success()
    );
    let output = send.wait_with_output().expect("send exited");
    assert!(
        !output.status.success(),
        "the uncommitted message must not be acknowledged"
    );
    lock.execute_batch("ROLLBACK").expect("release test lock");
    let conn = teapot_store::open::open_read(&project).expect("read after kill");
    let rows = teapot_store::audit::recent(&conn, 1000).expect("audit after kill");
    assert!(
        rows.iter()
            .any(|row| row.command == "flows.ws.send.intent"
                && row.reason.as_deref() == Some("pending")),
        "committed intent survives uncertain delivery"
    );
    drop(client);
    let _ = peer.join();
}

fn off_pass_file(world: &World) -> PathBuf {
    let pass = world.root().join("engagement.pass.toml");
    fs::write(
        &pass,
        r#"format = 1
id = "m6-websocket-containment"
name = "WebSocket containment"

[approval]
owner = "teapot lab"
reference = "bn-1n10"
operator = "teapot lab"
valid_from = 2020-01-01T00:00:00Z
valid_until = 2100-01-01T00:00:00Z
revoked = false

[[destination]]
label = "other-loopback"
address = "127.0.0.2"
protocol = "tcp"
ports = 80
"#,
    )
    .expect("write pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("pass mode");
    pass
}

#[test]
fn an_off_pass_websocket_peer_receives_only_the_original_on_proxy_stop() {
    let world = World::new();
    let pass = off_pass_file(&world);
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin");
    let origin = listener.local_addr().expect("origin address");
    let peer = std::thread::spawn(move || {
        let mut stream = bounded_within(listener.accept().expect("accept").0, GUARD);
        assert!(read_head(&mut stream).starts_with(b"GET /ws "));
        write!(stream, "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\n\r\n").expect("handshake");
        let mut received = Vec::new();
        stream.read_to_end(&mut received).expect("peer reached EOF");
        received
    });
    let start = world.json(
        &[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            pass.to_str().expect("pass path"),
            "--no-enforce",
        ],
        0,
    );
    let proxy = start["proxy"]["engine"]["listener"]
        .as_str()
        .expect("proxy");
    world.json(&["scope", "add", "127.0.0.1"], 0);
    world.json(
        &[
            "intercept",
            "ws",
            "rules",
            "add",
            "host:127.0.0.1",
            "--direction",
            "client-to-server",
            "--opcode",
            "text",
            "--name",
            "containment",
        ],
        0,
    );
    let mut client = connect(proxy, origin);
    send_text(&mut client, "paused original");
    let paused = wait_queue(&world);
    let id = paused["id"].as_u64().expect("hold ID").to_string();
    let flow = paused["flow"].as_u64().expect("flow ID").to_string();
    let edit = world.json(
        &["intercept", "ws", "edit", &id, "--text", "replacement"],
        4,
    );
    assert_eq!(edit["error"]["reason"], "address-not-listed", "{edit:#}");
    let inject = world.json(
        &[
            "flows",
            "ws",
            "send",
            &flow,
            "--text",
            "injection",
            "--to",
            "server",
            "--yes",
        ],
        4,
    );
    assert_eq!(
        inject["error"]["reason"], "address-not-listed",
        "{inject:#}"
    );
    assert_eq!(wait_queue(&world)["id"], paused["id"]);
    world.json(&["proxy", "stop"], 0);
    assert_eq!(
        peer.join().expect("origin peer"),
        frame(1, b"paused original", Some([1, 2, 3, 4])),
    );
}

#[test]
fn websocket_guide_read_only_steps_run_in_order() {
    use crate::m6_surface::{guide_commands, run_line};

    let world = World::new();
    let proxy = world.start();
    let (origin, received) = echo_origin();
    world.json(&["scope", "add", "127.0.0.1"], 0);
    let mut client = connect(&proxy, origin);
    send_text(&mut client, "guide-echo");
    assert_eq!(
        received.recv_timeout(GUARD).expect("echo request"),
        b"guide-echo"
    );
    assert_eq!(read_frame(&mut client).1, b"guide-echo");
    client
        .write_all(&frame(8, &[], Some([1, 2, 3, 4])))
        .expect("close");
    let _ = read_frame(&mut client);
    let began = Instant::now();
    loop {
        let captured = world.json(&["flows", "list", "is:websocket"], 0);
        if captured["flows"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
        {
            break;
        }
        assert!(began.elapsed() < GUARD, "upgrade not recorded");
        std::thread::sleep(Duration::from_millis(25));
    }
    wait_history(&world, "@last", 2);

    let run = |args: &[&str]| world.run(args);
    let lines = guide_commands("websocket");
    let mut next_index = 0;
    for expected in [
        "teapot flows list is:websocket",
        "teapot flows ws list @last",
        "teapot flows ws show @last 0 --json",
        "teapot intercept ws rules list",
        "teapot intercept ws queue list",
    ] {
        let offset = lines[next_index..]
            .iter()
            .position(|line| line == expected)
            .unwrap_or_else(|| {
                panic!("websocket guide is missing {expected} after step {next_index}")
            });
        let index = next_index + offset;
        next_index = index + 1;
        let output = run_line(run, &lines[index], 0);
        if expected == "teapot flows ws show @last 0 --json" {
            let shown: Value = serde_json::from_slice(&output.stdout).expect("message");
            assert_eq!(shown["message"]["payload"], "guide-echo");
        }
    }
}

/// bn-3s5la: a message stored before its compression was recorded shows that
/// as not known, never as `none`, in the JSON and the text of both commands.
#[test]
fn a_message_from_before_compression_was_recorded_is_not_shown_as_uncompressed() {
    let world = World::new();
    let proxy = world.start();
    let (origin, _received) = echo_origin();
    let mut client = connect(&proxy, origin);
    send_text(&mut client, "hello");
    wait_history(&world, "@last", 2);
    client
        .write_all(&frame(8, &[], Some([1, 2, 3, 4])))
        .expect("close");
    wait_history(&world, "@last", 4);
    drop(client);
    world.json(&["proxy", "stop", "--timeout", "10"], 0);
    let project = teapot_store::project::ProjectDir::new(world.project());
    let db = teapot_store::annotate::Connection::open(project.db_path()).expect("open");
    // What the migration leaves in an older row.
    db.execute_batch("UPDATE ws_messages SET compression = NULL, wire_len = NULL WHERE seq = 0")
        .expect("an older row");
    drop(db);

    let rows = world.json(&["flows", "ws", "list", "@last"], 0);
    let old = world.json(&["flows", "ws", "show", "@last", "0"], 0);
    let new = world.json(&["flows", "ws", "show", "@last", "1"], 0);
    for (what, known, value) in [
        ("list 0", false, &rows["messages"][0]),
        ("list 1", true, &rows["messages"][1]),
        ("show 0", false, &old["message"]),
        ("show 1", true, &new["message"]),
    ] {
        assert_eq!(value["bytes"], 5, "{what}: {value}");
        let expected = if known { "none".into() } else { Value::Null };
        assert_eq!(value["compression"], expected, "{what}: {value}");
        let expected = if known { 5.into() } else { Value::Null };
        assert_eq!(value["wire_bytes"], expected, "{what}: {value}");
    }
    // The text leaves the line out for a value that is not known.
    for (seq, shown) in [("0", None), ("1", Some("none"))] {
        let text = world.text(&["flows", "ws", "show", "@last", seq], 0);
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix("compression"))
            .map(str::trim);
        assert_eq!(line, shown, "{text}");
    }
}
