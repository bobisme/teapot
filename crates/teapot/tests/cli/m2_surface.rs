//! The M2 commands that need a running engine and an origin, held to the same
//! rules as the rest of the agent-facing surface (bn-1c0).
//!
//! `snapshots.rs` cannot run these in its scratch lab: a send needs an engine,
//! a pass that lists the destination and an origin. This module has all three
//! (an engine from `proxy start --detach` under a pass that lists only a
//! loopback origin of this process) and does four things:
//!
//! - real output of `requests send`, `flows replay` and `intercept queue
//!   show|resume|drop` is checked against the schema `teapot schema` prints
//!   (these are the entries of `STRUCTURAL_ONLY` in `snapshots.rs`);
//! - bytes a peer sent (an origin's answer, a client's paused request) come
//!   out escaped in text and pretty output, and intact in JSON;
//! - the examples in the help of those commands run, with the exit code the
//!   table says;
//! - the commands of the guide topics `intercept`, `replay` and `refused` run
//!   against this testbed, each with the exit code the recipe means.
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a wall-clock
//! duration. Loopback only. The engine stops through `Drop`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::{command_of, split_command_line, topic};
use teapot_api::registry::error_schema;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use teapot_test_support::sock::bounded_within;

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// What an origin or a client sends that must never reach a terminal as
/// control bytes: a title change, a screen clear, a clipboard write, a bell and a
/// bare carriage return (a NUL would make the body binary, which `flows show`
/// does not print).
const EVIL: &[u8] = b"\x1b]0;pwned\x07\x1b[2J\x1b]52;c;aGk=\x07\r";

/// The JSON body of the flow the tests start from.
const ITEMS: &str = r#"{"items":[{"qty":1}]}"#;

/// The JSON body the `intercept` recipe edits (`json:qty=-1`).
const QTY: &str = r#"{"qty":1}"#;

struct World {
    tmp: tempfile::TempDir,
    addr: SocketAddr,
}

impl World {
    /// A project, an origin that answers `answer` to every request, and an
    /// engine under a pass that lists only that origin. The scope is empty.
    fn new(answer: &[u8]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let addr = origin(answer.to_vec());
        let world = Self { tmp, addr };
        world.write_pass();
        let (exit, value) = world.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &world.root().join("engagement.pass.toml").to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn write_pass(&self) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-m2-surface\"\nname = \"teapot m2 surface tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-1c0\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"origin\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.addr.port(),
        );
        let path = self.root().join("engagement.pass.toml");
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.root().join("p"))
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
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// `args --json`: the exit code and the envelope (stdout on success,
    /// stderr otherwise).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        (code(&out), envelope(&all, &out))
    }

    /// The engine's address, which a client uses as its proxy.
    fn proxy(&self) -> String {
        let (exit, status) = self.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        status["proxy"]["engine"]["listener"]
            .as_str()
            .expect("listener")
            .to_owned()
    }

    fn scope_origin(&self) {
        let (exit, value) = self.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// A request through the proxy, as a client sends it, that the engine
    /// records as a flow. Returns the new flow's ID.
    fn capture(&self, body: &str) -> String {
        let before = self.newest_flow();
        let reply = send_via(
            &self.proxy(),
            post(self.addr, "/api/items", body.as_bytes()),
        );
        let reply = reply.recv_timeout(GUARD).expect("the reply");
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        // The flow is committed a moment after the client has its answer.
        let began = std::time::Instant::now();
        loop {
            let now = self.newest_flow();
            if now != before {
                return now.expect("a flow").to_string();
            }
            assert!(began.elapsed() < GUARD, "the flow was never recorded");
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// The ID of the newest flow, if there is one.
    fn newest_flow(&self) -> Option<u64> {
        let (exit, listed) = self.json(&["flows", "list", "--limit", "1"]);
        assert_eq!(exit, 0, "{listed:#}");
        listed["flows"][0]["id"].as_u64()
    }

    /// `queue list --wait`: the ID of the first paused flow.
    fn wait_paused(&self) -> String {
        let (exit, listed) =
            self.json(&["intercept", "queue", "list", "--wait", "--timeout", "45"]);
        assert_eq!(exit, 0, "{listed:#}");
        listed["queue"][0]["id"]
            .as_u64()
            .unwrap_or_else(|| panic!("nothing paused: {listed:#}"))
            .to_string()
    }

    /// Pauses one POST at the engine (the client waits on the channel) and
    /// returns the queue ID.
    fn pause(&self, body: &[u8]) -> (String, mpsc::Receiver<String>) {
        let reply = send_via(&self.proxy(), post(self.addr, "/api/items", body));
        (self.wait_paused(), reply)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// A step of a recipe or an example, as it runs here: the names of the
    /// docs become this world's origin and `id` the flow the docs call 412.
    fn rewrite(&self, line: &str, id: &str) -> String {
        // The flow number first: afterwards the line holds this world's
        // port, which may itself contain "412".
        line.replace("412", id)
            .replace("https://app.example.test", &format!("http://{}", self.addr))
            .replace("app.example.test:443", &self.addr.to_string())
            .replace("app.example.test", "127.0.0.1")
            .replace("app.example.com", "127.0.0.1")
    }

    /// The argument vector of a documented command line, rewritten.
    fn args_of(&self, line: &str, id: &str) -> Vec<String> {
        split_command_line(&self.rewrite(line, id))
            .into_iter()
            .skip(1)
            .collect()
    }

    fn run_owned(&self, args: &[String]) -> Output {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run(&refs)
    }
}

/// bn-qf6gq: with all 64 control connections of the engine taken, and more
/// that keep trying, `stop`, `proxy status` and `proxy stop` still work.
#[test]
fn stop_gets_through_with_every_control_connection_taken() {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use teapot_api::registry::ClientKind;
    use teapot_api::socket::protocol::{ClientFrame, Hello, MAX_CLIENT_FRAME, encode};

    let world = World::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let (_, status) = world.json(&["proxy", "status"]);
    let socket = status["proxy"]["engine"]["control_socket"]
        .as_str()
        .expect("socket")
        .to_owned();
    let hello = encode(
        &ClientFrame::Hello(Hello::new(ClientKind::Socket, None)),
        MAX_CLIENT_FRAME,
    )
    .expect("hello");
    let hold = || {
        let mut stream = UnixStream::connect(&socket).expect("connect");
        stream.write_all(&hello).expect("hello");
        stream
    };
    let _taken: Vec<UnixStream> = (0..64 + 40).map(|_| hold()).collect();
    let (exit, value) = world.json(&["jobs", "list"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "too-many-connections");
    // One process that opens connections as fast as it can takes the places
    // only from itself.
    let flooding = AtomicBool::new(true);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut kept = std::collections::VecDeque::new();
            while flooding.load(Ordering::Relaxed) {
                kept.extend(UnixStream::connect(&socket));
                if kept.len() > 200 {
                    kept.pop_front();
                }
            }
        });
        let stops: Vec<(i32, Value)> = (0..5).map(|_| world.json(&["stop"])).collect();
        flooding.store(false, Ordering::Relaxed);
        assert!(stops.iter().all(|s| s.0 == 0), "{stops:#?}");
    });
    let (exit, value) = world.json(&["stop"]);
    assert_eq!(
        (exit, &value["stop"]["running"]),
        (0, &Value::Bool(true)),
        "{value:#}"
    );
    let (exit, value) = world.json(&["proxy", "status"]);
    assert_eq!(
        (exit, &value["proxy"]["running"]),
        (0, &Value::Bool(true)),
        "{value:#}"
    );
    let (exit, value) = world.json(&["proxy", "stop", "--timeout", "20"]);
    assert_eq!(
        (exit, &value["proxy"]["stopped"]),
        (0, &Value::Bool(true)),
        "{value:#}"
    );
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

fn envelope(args: &[&str], out: &Output) -> Value {
    let text = if code(out) == 0 {
        stdout(out)
    } else {
        stderr(out)
    };
    let last = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or("null");
    serde_json::from_str(last).unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"))
}

/// An HTTP origin on loopback that answers `answer` (a `200` with that body)
/// to every request it reads whole.
fn origin(answer: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { continue };
            let answer = answer.clone();
            std::thread::spawn(move || {
                let mut s = bounded_within(s, GUARD);
                let mut seen = Vec::new();
                let mut buf = [0_u8; 4096];
                loop {
                    if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&seen[..end]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if seen.len() >= end + 4 + length {
                            break;
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                // A header whose value holds control bytes, ahead of the body.
                let mut reply = b"HTTP/1.1 200 OK\r\nx-evil: \x1b]0;pwned\x07\x1b[2J\r\ncontent-type: text/plain\r\n".to_vec();
                reply.extend_from_slice(
                    format!(
                        "content-length: {}\r\nconnection: close\r\n\r\n",
                        answer.len()
                    )
                    .as_bytes(),
                );
                reply.extend_from_slice(&answer);
                let _ = s.write_all(&reply);
            });
        }
    });
    addr
}

/// Sends `request` through the proxy on a thread; the reply arrives on the
/// channel once the request is decided.
fn send_via(proxy: &str, request: Vec<u8>) -> mpsc::Receiver<String> {
    let proxy = proxy.to_owned();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut s = bounded_within(TcpStream::connect(&proxy).expect("proxy"), GUARD);
        s.write_all(&request).expect("write");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let _ = tx.send(String::from_utf8_lossy(&out).into_owned());
    });
    rx
}

fn post(origin: SocketAddr, path: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

/// No control byte but the newline.
fn assert_inert(what: &str, text: &str) {
    for (i, c) in text.char_indices() {
        assert!(
            !(c.is_control() && c != '\n'),
            "{what}: control {c:?} at {i} in {text:?}"
        );
    }
}

/// Checks the output of a run against the schema of the command it ran, as
/// `teapot schema` publishes it: the result on exit 0, the error otherwise.
/// Returns the name of the command.
fn validate(args: &[&str], out: &Output, exits: &[i32]) -> (&'static str, Value) {
    let infos = all().expect("the declarations are valid");
    let line = format!("teapot {}", args.join(" "));
    let info = command_of(&infos, &line).unwrap_or_else(|| panic!("{line} is no command"));
    let exit = code(out);
    assert!(
        exits.contains(&exit),
        "{line}: exit {exit}, wanted {exits:?}\n{}{}",
        stdout(out),
        stderr(out)
    );
    let name: &'static str = Box::leak(info.name().to_owned().into_boxed_str());
    let value = envelope(args, out);
    let schema = if exit == 0 {
        info.schema().result.clone()
    } else {
        error_schema()
    };
    let errors = check(&schema, &value);
    assert!(errors.is_empty(), "{line}: {errors:#?}\n{value}");
    (name, value)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one session: every command of the file, in the order an agent runs them"
)]
fn real_output_of_the_engine_commands_matches_the_schema_and_is_inert() {
    let w = World::new(&[b"answer ", EVIL].concat());
    w.scope_origin();
    let mut seen = BTreeSet::new();
    // Runs `args` as JSON (checked against the schema) and, when the command
    // can be repeated, as text and as pretty output (no control byte).
    let mut run = |args: &[&str], exits: &[i32], repeat: bool| -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = w.run(&all);
        let (name, value) = validate(args, &out, exits);
        if code(&out) == 0 {
            seen.insert(name);
        }
        if repeat {
            for format in ["text", "pretty"] {
                let mut again = args.to_vec();
                again.extend(["--format", format]);
                let out = w.run(&again);
                assert_eq!(code(&out), code(&w.run(&all)), "{args:?} {format}");
                assert_inert(&format!("{args:?} {format}"), &stdout(&out));
                assert_inert(&format!("{args:?} {format} stderr"), &stderr(&out));
            }
        }
        value
    };

    // requests send: a success, and its preview.
    let url = w.url("/api/items");
    let sent = run(
        &["requests", "send", "POST", &url, "--body", ITEMS],
        &[0],
        true,
    );
    assert_eq!(sent["sent"]["status"], 200, "{sent:#}");
    run(&["requests", "send", "GET", &url, "--dry-run"], &[0], true);

    // flows replay: a send, a preview and an edit.
    let original = w.capture(ITEMS);
    run(&["flows", "replay", &original], &[0], true);
    run(&["flows", "replay", &original, "--dry-run"], &[0], true);
    run(
        &[
            "flows",
            "replay",
            &original,
            "--set",
            "json:items[0].qty=-1",
        ],
        &[0],
        true,
    );

    // intercept queue show | resume | drop on paused flows. The client's
    // request body carries hostile bytes.
    run(
        &["intercept", "rules", "add", "host:127.0.0.1 method:POST"],
        &[0],
        false,
    );
    let hostile = [&b"{\"note\":\""[..], EVIL, b"\"}"].concat();
    let (id, reply) = w.pause(&hostile);
    let shown = run(&["intercept", "queue", "show", &id], &[0], true);
    assert!(
        shown["held"]["request_body"]
            .as_str()
            .is_some_and(|b| b.contains('\u{1b}')),
        "JSON keeps the bytes: {shown:#}"
    );
    run(
        &["intercept", "queue", "resume", &id, "--dry-run"],
        &[0],
        true,
    );
    // Nothing was decided by the dry runs: the client still waits.
    assert!(reply.try_recv().is_err(), "a dry run decided the flow");
    // Resume and drop decide a flow once: one paused flow per output format.
    let mut replies = vec![reply];
    for (n, format) in ["json", "text", "pretty"].into_iter().enumerate() {
        let id = if n == 0 {
            id.clone()
        } else {
            let (id, reply) = w.pause(&hostile);
            replies.push(reply);
            id
        };
        let args = ["intercept", "queue", "resume", &id, "--format", format];
        let out = w.run(&args);
        if format == "json" {
            let (name, _) = validate(&args[..4], &out, &[0]);
            seen.insert(name);
        } else {
            assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
            assert_inert(&format!("resume {format}"), &stdout(&out));
        }
    }
    for reply in replies {
        let answer = reply.recv_timeout(GUARD).expect("the client's answer");
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
    let mut replies = Vec::new();
    for format in ["json", "text", "pretty"] {
        let (id, reply) = w.pause(&hostile);
        replies.push(reply);
        let args = ["intercept", "queue", "drop", &id, "--format", format];
        let out = w.run(&args);
        if format == "json" {
            let (name, _) = validate(&args[..4], &out, &[0]);
            seen.insert(name);
        } else {
            assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
            assert_inert(&format!("drop {format}"), &stdout(&out));
        }
        // It is gone: a second drop is a usage error that matches the schema.
        let again = w.run(&["intercept", "queue", "drop", &id, "--json"]);
        validate(&["intercept", "queue", "drop", &id], &again, &[1]);
    }
    drop(replies);

    for name in [
        "requests.send",
        "flows.replay",
        "intercept.queue.show",
        "intercept.queue.resume",
        "intercept.queue.drop",
    ] {
        assert!(
            seen.contains(name),
            "{name} output was not checked: {seen:?}"
        );
    }
}

#[test]
fn an_empty_scope_refuses_a_replay_with_the_fix_in_stderr_and_in_advice() {
    let w = World::new(b"ok");
    let original = w.capture(ITEMS);
    let out = w.run(&["flows", "replay", &original]);
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stderr(&out).contains("teapot scope add 127.0.0.1"),
        "{}",
        stderr(&out)
    );
    let (exit, value) = w.json(&["flows", "replay", &original]);
    assert_eq!(exit, 4, "{value:#}");
    assert!(
        value.to_string().contains("teapot scope add 127.0.0.1"),
        "no scope command in the JSON advice: {value:#}"
    );
    // The preview says the same without sending.
    let (exit, dry) = w.json(&["flows", "replay", &original, "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    assert!(dry.to_string().contains("would_refuse"), "{dry:#}");
}

/// The examples in the help of the commands that need an engine run, each
/// with the exit code listed here (0 when it is not).
#[test]
fn help_examples_of_the_engine_commands_run() {
    // (example, exit it documents here): the files the examples name are
    // written below; an edit of a paused request cannot be a response.
    const EXITS: &[(&str, i32)] = &[
        // The flow paused here is a request; a response edit is for a paused response.
        (
            "teapot intercept queue resume 1 --response edited-response.http",
            1,
        ),
        // bn-2ife: this testbed has no session `alice` (session_flag.rs runs them).
        ("teapot flows replay 412 --session alice", 1),
        (
            "teapot requests send GET https://app.example.test/account --session alice",
            1,
        ),
        // Another host: refused by scope with the fix, and still paused.
        (
            "teapot intercept queue resume 1 --header 'Host: other.example.com' --dry-run",
            4,
        ),
        // bn-wyh7: this lab has no macro `checkout` (bn-2u5h: the M4
        // examples test of m4_surface.rs runs them against the testbed
        // checkout).
        (
            "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --yes",
            1,
        ),
        (
            "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --dry-run",
            1,
        ),
    ];
    let names = [
        "flows.replay",
        "requests.send",
        "intercept.queue.show",
        "intercept.queue.resume",
        "intercept.queue.drop",
    ];
    let w = World::new(b"ok");
    w.scope_origin();
    fs::write(w.root().join("item.json"), r#"{"qty":1}"#).expect("item");
    fs::write(
        w.root().join("smuggle.http"),
        format!("GET /raw HTTP/1.1\r\nHost: {}\r\n\r\n", w.addr),
    )
    .expect("raw");
    let request = format!(
        "POST /api/items HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\r\n{ITEMS}",
        w.addr
    );
    for file in ["edited.http", "edited-response.http"] {
        fs::write(w.root().join(file), &request).expect("edit file");
    }
    let original = w.capture(ITEMS);
    w.json(&["intercept", "rules", "add", "host:127.0.0.1 method:POST"]);
    let infos = all().expect("declarations");
    let mut ran = 0;
    let mut failures = Vec::new();
    let mut waiting = Vec::new();
    for name in names {
        let info = infos.iter().find(|i| i.name() == name).expect("command");
        for example in info.spec().examples {
            let paused = name.starts_with("intercept.queue.");
            let id = if paused {
                let (id, reply) = w.pause(ITEMS.as_bytes());
                waiting.push(reply);
                id
            } else {
                original.clone()
            };
            // The docs call the queue entry 1; here it is `id`.
            let line = if paused {
                example.command.replace(" 1", &format!(" {id}"))
            } else {
                example.command.to_owned()
            };
            let args = w.args_of(&line, &original);
            let want = EXITS
                .iter()
                .find(|(c, _)| *c == example.command)
                .map_or(0, |(_, c)| *c);
            let out = w.run_owned(&args);
            ran += 1;
            if code(&out) != want {
                failures.push(format!(
                    "{}: exit {}, wanted {want}: {}{}",
                    example.command,
                    code(&out),
                    stdout(&out),
                    stderr(&out)
                ));
            }
            if paused && want != 0 || name.ends_with("show") || name.ends_with("drop") {
                // Leave nothing paused for the next example: a held flow is
                // decided by the example or dropped here.
                let _ = w.run(&["intercept", "queue", "drop", &id]);
            }
        }
    }
    // Whatever is still paused is let go, so every client thread ends.
    let _ = w.run(&["intercept", "off"]);
    for reply in waiting {
        let _ = reply.recv_timeout(GUARD);
    }
    assert!(ran >= 14, "{ran} examples ran");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Runs the steps of the guide topic `name` in order against this testbed.
/// `exits` lists the steps that do not exit 0 here (by their text). `before`
/// runs ahead of a step that needs something to exist, and may rewrite the
/// step's argument vector.
fn run_topic(
    w: &World,
    name: &str,
    original: &str,
    exits: &[(&str, i32)],
    mut before: impl FnMut(&World, &str) -> Option<String>,
) -> usize {
    let topic = topic(name).unwrap_or_else(|| panic!("no topic {name}"));
    let infos = all().expect("declarations");
    let mut ran = 0;
    for step in topic.steps {
        let line = before(w, step.command).unwrap_or_else(|| step.command.to_owned());
        let args = w.args_of(&line, original);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let want = exits
            .iter()
            .find(|(c, _)| *c == step.command)
            .map_or(0, |(_, c)| *c);
        let out = w.run(&refs);
        assert_eq!(
            code(&out),
            want,
            "{name}: `{}` ran as {refs:?}\n{}{}",
            step.command,
            stdout(&out),
            stderr(&out)
        );
        assert!(
            command_of(&infos, step.command).is_some(),
            "{}",
            step.command
        );
        ran += 1;
    }
    ran
}

#[test]
fn the_guide_topic_replay_runs_against_the_testbed() {
    let w = World::new(b"ok");
    let original = w.capture(ITEMS);
    let ran = run_topic(&w, "replay", &original, &[], |_, _| None);
    assert_eq!(ran, topic("replay").expect("topic").steps.len());
    // The replay is a child of the flow it replayed, and the diff compares them.
    let (exit, shown) = w.json(&["flows", "list", "--limit", "1"]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["flows"][0]["origin"], "replay", "{shown:#}");
}

#[test]
fn the_guide_topic_intercept_runs_against_the_testbed() {
    let w = World::new(b"ok");
    let original = w.capture(ITEMS);
    let mut replies = Vec::new();
    let ran = run_topic(&w, "intercept", &original, &[], |w, line| {
        // Steps that name queue entry 1 need a paused flow, which the topic's
        // own rule makes: a client sends one just before the step.
        if line.contains("queue show 1")
            || line.contains("queue resume 1 --set json:qty=-1 --dry-run")
            || line.contains("queue drop 1")
        {
            let queue = w.json(&["intercept", "queue", "list"]).1;
            let id = queue["queue"][0]["id"].as_u64().map_or_else(
                || {
                    let (id, reply) = w.pause(QTY.as_bytes());
                    replies.push(reply);
                    id
                },
                |id| id.to_string(),
            );
            return Some(line.replace(" 1", &format!(" {id}")));
        }
        if line.contains("queue list --wait") {
            // The recipe waits for a client's request: one is sent first.
            let (_, reply) = w.pause(QTY.as_bytes());
            replies.push(reply);
        }
        if line.contains("queue resume 1 --set json:qty=-1") && !line.contains("--dry-run") {
            let queue = w.json(&["intercept", "queue", "list"]).1;
            let id = queue["queue"][0]["id"]
                .as_u64()
                .expect("paused")
                .to_string();
            return Some(line.replace(" 1", &format!(" {id}")));
        }
        None
    });
    assert_eq!(ran, topic("intercept").expect("topic").steps.len());
    let _ = w.run(&["intercept", "off"]);
    for reply in replies {
        let _ = reply.recv_timeout(GUARD);
    }
}

#[test]
fn the_guide_topic_refused_runs_against_the_testbed() {
    let w = World::new(b"ok");
    let original = w.capture(ITEMS);
    // The first step is the refusal the topic starts from: an empty scope.
    let ran = run_topic(
        &w,
        "refused",
        &original,
        &[(
            "teapot requests send GET https://app.example.test/health",
            4,
        )],
        |_, _| None,
    );
    assert_eq!(ran, topic("refused").expect("topic").steps.len());
    // The refusal named the fix the next steps ran.
    let (exit, error) = w.json(&["requests", "send", "GET", &w.url("/health")]);
    assert_eq!(exit, 4, "{error:#}");
    assert!(
        error.to_string().contains("teapot scope add 127.0.0.1"),
        "{error:#}"
    );
}

/// The files of a World that a failing test may want to read.
#[allow(dead_code, reason = "kept for debugging a failing run")]
fn root_of(w: &World) -> PathBuf {
    w.root().to_path_buf()
}

/// bn-2u5o: `flows diff` of an intercept-edited flow compares the physical
/// upstream request (qty -1), labelled; `--original` compares what the
/// client sent (qty 1).
#[test]
fn flows_diff_of_an_edited_flow_compares_the_request_as_sent_upstream() {
    let w = World::new(b"ok");
    w.scope_origin();
    // A flow that was not edited: qty 2.
    let plain = w.capture(r#"{"items":[{"qty":2}]}"#);
    let (exit, value) = w.json(&["intercept", "rules", "add", "host:127.0.0.1 method:POST"]);
    assert_eq!(exit, 0, "{value:#}");
    let (id, reply) = w.pause(ITEMS.as_bytes());
    let (exit, resumed) = w.json(&[
        "intercept",
        "queue",
        "resume",
        &id,
        "--set",
        "json:items[0].qty=-1",
    ]);
    assert_eq!(exit, 0, "{resumed:#}");
    reply.recv_timeout(GUARD).expect("the client's reply");
    let (exit, _) = w.json(&["intercept", "off"]);
    assert_eq!(exit, 0);
    let edited = w.newest_flow().expect("the edited flow").to_string();

    // Default: the physical upstream form, labelled.
    let (exit, sent) = w.json(&["flows", "diff", &plain, &edited]);
    assert_eq!(exit, 0, "{sent:#}");
    assert_eq!(sent["diff"]["request_form"], "sent", "{sent:#}");
    assert_eq!(sent["diff"]["b_edited"], true, "{sent:#}");
    assert_eq!(sent["diff"]["a_edited"], false, "{sent:#}");
    assert_eq!(
        sent["diff"]["b_request_representation"], "physical_upstream",
        "{sent:#}"
    );
    assert_eq!(
        sent["diff"]["a_request_representation"], "client_received",
        "{sent:#}"
    );
    let text = sent["diff"]["text"].as_str().expect("text");
    assert!(
        text.contains(&format!("flow {edited} uses the physical upstream request"))
            && text.contains("the other uses the client-received request")
            && text.contains("--original"),
        "{text}"
    );
    assert!(text.contains("-1"), "the sent qty is shown: {text}");
    let flat = sent["diff"]["request"].to_string();
    assert!(flat.contains("-1"), "{flat}");

    // --original: what the client sent (qty 1), labelled the other way.
    let (exit, orig) = w.json(&["flows", "diff", &plain, &edited, "--original"]);
    assert_eq!(exit, 0, "{orig:#}");
    assert_eq!(orig["diff"]["request_form"], "original", "{orig:#}");
    assert_eq!(
        orig["diff"]["a_request_representation"], "client_received",
        "{orig:#}"
    );
    assert_eq!(
        orig["diff"]["b_request_representation"], "client_received",
        "{orig:#}"
    );
    let text = orig["diff"]["text"].as_str().expect("text");
    assert!(
        text.contains("client-received requests") && text.contains("captured sent form"),
        "{text}"
    );
    assert!(
        !orig["diff"]["request"].to_string().contains("-1"),
        "{orig:#}"
    );

    // Two flows nobody edited carry no label.
    let (exit, none) = w.json(&["flows", "diff", &plain, &plain]);
    assert_eq!(exit, 0, "{none:#}");
    assert!(none["diff"]["request_note"].is_null(), "{none:#}");
}

/// bn-3o32: the `--set` line `queue show` offers repeats a scalar of the
/// paused body, and a `--set` value is a reference in the audit log. A body
/// whose scalar is an opaque credential (no format detector knows it, no name
/// marks it) never reaches the line: it is text with the note, not a command.
#[test]
fn queue_show_never_repeats_a_paused_bodys_value_as_a_command() {
    let w = World::new(b"ok");
    w.scope_origin();
    let (exit, value) = w.json(&[
        "intercept",
        "rules",
        "add",
        &format!("host:127.0.0.1 port:{} method:POST", w.addr.port()),
        "--name",
        "orders",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json(&["intercept", "on"]);
    assert_eq!(exit, 0, "{value:#}");
    let body = format!(r#"{{"token":"{}"}}"#, crate::markers::OPAQUE);
    let (queued, client) = w.pause(body.as_bytes());
    let (exit, shown) = w.json(&["intercept", "queue", "show", &queued]);
    assert_eq!(exit, 0, "{shown:#}");
    let advice = shown["advice"].as_array().expect("advice");
    for a in advice {
        let text = a.to_string();
        assert!(!text.contains(crate::markers::OPAQUE), "{text}");
    }
    let next = advice
        .iter()
        .find(|a| a["type"] == "next")
        .unwrap_or_else(|| panic!("{shown:#}"));
    assert!(next["command"].is_null(), "{next:#}");
    assert!(
        next["message"]
            .as_str()
            .is_some_and(|m| m.contains("--set") && m.contains("redacted in that command")),
        "{next:#}"
    );
    // The text view's `Next:` line is the same.
    let out = w.run(&["intercept", "queue", "show", &queued]);
    for line in stdout(&out)
        .lines()
        .chain(stderr(&out).lines())
        .filter(|l| l.contains("teapot intercept"))
    {
        assert!(!line.contains(crate::markers::OPAQUE), "{line}");
    }
    // Nothing the engine recorded about the commands holds it.
    let conn =
        teapot_store::open::open_read(&teapot_store::project::ProjectDir::new(w.root().join("p")))
            .expect("open");
    let recorded = format!(
        "{:?}",
        teapot_store::audit::recent(&conn, 1000).expect("audit rows")
    );
    assert!(!recorded.contains(crate::markers::OPAQUE), "{recorded}");
    let _ = w.run(&["intercept", "queue", "drop", &queued]);
    let _ = w.run(&["intercept", "off"]);
    let _ = client.recv_timeout(GUARD);
}
