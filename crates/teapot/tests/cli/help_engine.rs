//! CLI tests of bn-61zf (M3): help and built-in commands never depend on
//! the engine.
//!
//! The CLI asks a running engine for its script commands (bn-6keo) only
//! when the first word is not a built-in command, or for the root help. This
//! file puts four fakes where the engine would be, in a temp project whose
//! lock a live process holds: (a) a stale socket file with no listener, (b) a
//! listener that accepts and never answers, (c) an older engine that answers
//! `commands.list` with unknown-command, (d) a garbage reply (a well-formed
//! frame with a result of the wrong shape, and bytes that are no frame).
//! Built-in help (root, noun, leaf) exits 0 and prints the built-in catalog;
//! the root listing and an unknown word say with one stderr note line that
//! script commands could not be listed, and why. The wait for the engine is
//! 300 ms per step (`route::LISTING_WAIT`); nothing here asserts a duration.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::json;
use teapot_api::socket::dir::{ProjectKey, SocketPaths};
use teapot_api::socket::protocol::{
    ClientFrame, FrameDecoder, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, ServerFrame, Welcome, decode,
    encode,
};
use teapot_store::project::{Acquired, ProjectDir};
use teapot_test_support::sock::bounded;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fake {
    /// A socket file nobody listens on.
    Stale,
    /// Accepts, never answers.
    Silent,
    /// Welcomes, then answers every request with unknown-command.
    UnknownCommand,
    /// Welcomes, then answers with a result that is not a command list.
    WrongShape,
    /// Answers the hello with bytes that are no frame.
    NotAFrame,
    /// A loaded engine: answers `commands.list` after 1 s, with a script
    /// command `orders.dump`, and runs that command.
    Slow,
}

struct World {
    tmp: tempfile::TempDir,
    root: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    // Held so that the project looks like it has an engine.
    _acquired: Acquired,
}

impl World {
    fn new(fake: Fake) -> Self {
        let (tmp, root) = project(vec![spec("/a")]);
        for dir in ["home", "run"] {
            std::fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        std::fs::set_permissions(
            tmp.path().join("run"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("chmod");
        let acquired = ProjectDir::new(&root).acquire("fake-engine").expect("lock");
        let key = ProjectKey::parse(&acquired.id.to_string()).expect("key");
        let env: teapot_core::dirs::Env = std::iter::once((
            std::ffi::OsString::from("XDG_RUNTIME_DIR"),
            tmp.path().join("run").into_os_string(),
        ))
        .collect();
        let runtime = teapot_core::dirs::runtime_dir(&env).expect("runtime dir");
        let paths = SocketPaths::new(&runtime, &key).expect("paths");
        paths.prepare().expect("socket dir");
        let listener = UnixListener::bind(paths.socket()).expect("bind");
        let stop = Arc::new(AtomicBool::new(false));
        let welcome = Welcome {
            protocol: teapot_api::socket::protocol::PROTOCOL_VERSION,
            build: "fake".into(),
            project: key.as_str().to_owned(),
            instance: acquired.lock.holder_info().instance.clone(),
            pid: acquired.lock.holder_info().pid,
            directory: None,
        };
        let thread = if fake == Fake::Stale {
            drop(listener);
            None
        } else {
            listener.set_nonblocking(true).expect("nonblocking");
            let flag = Arc::clone(&stop);
            Some(std::thread::spawn(move || {
                serve(&listener, fake, &welcome, &flag);
            }))
        };
        Self {
            tmp,
            root,
            stop,
            thread,
            _acquired: acquired,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// bn-2358: `args` started now, its output read by [`Started::output`].
    /// A run against a stale or silent fake waits the client's real bounds
    /// (2 and 3 s); the runs are independent, so a test starts them all,
    /// then checks each in its order.
    fn start(&self, args: &[&str]) -> Started {
        Started(
            self.command(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("teapot starts"),
        )
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .arg("--project")
            .arg(&self.root)
            .args(args)
            .env("HOME", self.tmp.path().join("home"))
            .env("XDG_RUNTIME_DIR", self.tmp.path().join("run"))
            .env("XDG_DATA_HOME", self.tmp.path().join("data"))
            .env("XDG_STATE_HOME", self.tmp.path().join("state"))
            .env("XDG_CONFIG_HOME", self.tmp.path().join("config"))
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env("TERM", "xterm")
            .current_dir(self.tmp.path())
            .stdin(Stdio::null());
        command
    }
}

/// A run of `teapot` under way ([`World::start`]).
struct Started(std::process::Child);

impl Started {
    fn output(self) -> Output {
        self.0.wait_with_output().expect("teapot runs")
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(listener: &UnixListener, fake: Fake, welcome: &Welcome, stop: &AtomicBool) {
    // Silent connections are kept open, so the client waits for an answer.
    let mut held = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).expect("blocking");
                if fake == Fake::Silent {
                    held.push(stream);
                } else {
                    let welcome = welcome.clone();
                    std::thread::spawn(move || talk(stream, fake, &welcome));
                }
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    drop(held);
}

fn talk(mut stream: std::os::unix::net::UnixStream, fake: Fake, welcome: &Welcome) {
    let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
    let mut buf = [0u8; 4096];
    let mut welcomed = false;
    // Each frame has one bound for all of its bytes: the deadline starts again
    // only once a whole frame is in, so a peer that drips the bytes of one
    // frame cannot keep the read alive. Writes are not bounded.
    let mut reader = bounded(stream.try_clone().expect("clone"));
    loop {
        let Ok(n) = reader.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        if decoder.push(&buf[..n]).is_err() {
            return;
        }
        while let Ok(Some(frame)) = decoder.next_frame() {
            reader.restart();
            let Ok(frame) = decode::<ClientFrame>(&frame, MAX_CLIENT_FRAME) else {
                return;
            };
            match frame {
                ClientFrame::Hello(_) if fake == Fake::NotAFrame => {
                    let _ = stream.write_all(b"\x00\xffthis is not a frame\n");
                    return;
                }
                ClientFrame::Hello(_) => {
                    let bytes = encode(&ServerFrame::Welcome(welcome.clone()), MAX_SERVER_FRAME)
                        .expect("encode");
                    let _ = stream.write_all(&bytes);
                    welcomed = true;
                }
                ClientFrame::Request(request) if welcomed => {
                    let (exit, body) = if fake == Fake::Slow {
                        // bn-mn8z: a busy engine answers the listing late.
                        let list = request.command == "commands.list";
                        if list {
                            std::thread::sleep(std::time::Duration::from_secs(1));
                        }
                        let body = if list {
                            json!({"commands": [{"name": "orders.dump", "summary": "List orders",
                                "script": "orders", "line": 1, "mutates": false, "level": 1,
                                "args": []}], "advice": []})
                        } else {
                            json!({"result": ["/v1/orders/1"], "advice": []})
                        };
                        (teapot_api::registry::Exit::Success, body)
                    } else if fake == Fake::UnknownCommand {
                        (
                            teapot_api::registry::Exit::Usage,
                            json!({"error": {"code": 1, "reason": "unknown-command",
                                "message": format!("no command named {}", request.command)}, "advice": []}),
                        )
                    } else {
                        (
                            teapot_api::registry::Exit::Success,
                            json!({"commands": "not a list", "advice": []}),
                        )
                    };
                    let bytes = encode(
                        &ServerFrame::Done {
                            id: request.id,
                            exit,
                            body,
                        },
                        MAX_SERVER_FRAME,
                    )
                    .expect("encode");
                    let _ = stream.write_all(&bytes);
                }
                ClientFrame::Request(_) => return,
            }
        }
    }
}

const FAKES: [Fake; 5] = [
    Fake::Stale,
    Fake::Silent,
    Fake::UnknownCommand,
    Fake::WrongShape,
    Fake::NotAFrame,
];

fn notes(out: &Output) -> Vec<String> {
    stderr(out)
        .lines()
        .filter(|l| l.starts_with("Note: script commands could not be listed"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn built_in_help_never_depends_on_the_engine() {
    const HELP: [(&[&str], &str); 3] = [
        (&["flows", "list", "--help"], "List captured flows"),
        (&["scripts", "--help"], "approvals, check, list"),
        (&["lua", "eval", "-h"], "Run a Lua chunk once"),
    ];
    const ROOT: [&[&str]; 2] = [&["--help"], &["help"]];
    // bn-2358: every run of every world is started first ([`World::start`]),
    // then each is checked in this order.
    let worlds: Vec<World> = FAKES.iter().map(|&fake| World::new(fake)).collect();
    let started: Vec<_> = worlds
        .iter()
        .map(|world| {
            (
                HELP.map(|(args, _)| world.start(args)),
                ROOT.map(|args| world.start(args)),
                world.start(&["flows", "list"]),
            )
        })
        .collect();
    for (fake, (help, root, list)) in FAKES.into_iter().zip(started) {
        // A leaf and a noun: the engine is not asked, so no note either.
        for ((args, text), run) in HELP.into_iter().zip(help) {
            let out = run.output();
            assert_eq!(code(&out), 0, "{fake:?} {args:?}: {}", stderr(&out));
            assert!(stdout(&out).contains(text), "{fake:?} {args:?}");
            assert_eq!(stderr(&out), "", "{fake:?} {args:?}");
        }
        // The root help lists the built-in commands; script commands are an
        // extra section, so a failure is one note and exit 0.
        for (args, run) in ROOT.into_iter().zip(root) {
            let out = run.output();
            assert_eq!(code(&out), 0, "{fake:?} {args:?}: {}", stderr(&out));
            assert!(
                stdout(&out).lines().any(|line| {
                    line.trim_start().starts_with("scripts") && line.contains("approvals")
                }),
                "{fake:?} {args:?}"
            );
            let found = notes(&out);
            assert_eq!(found.len(), 1, "{fake:?} {args:?}: {}", stderr(&out));
            assert_eq!(
                stderr(&out).lines().count(),
                1,
                "{fake:?}: {}",
                stderr(&out)
            );
        }
        // A built-in command is dispatched without asking for script
        // commands: whatever the fake engine then does with the command
        // itself (a real engine answers it; these fakes refuse or fail), there
        // is no listing note, and `--dry-run`-free help text is not involved.
        let out = list.output();
        assert!(notes(&out).is_empty(), "{fake:?}: {}", stderr(&out));
    }
}

#[test]
fn a_word_that_is_no_built_in_is_never_called_unknown_because_the_engine_was_slow() {
    // bn-mn8z: the engine could not be asked: the error says so (exit 2,
    // engine-unreachable), in text and in JSON, and is never unknown-command.
    // bn-2358: every run is started first ([`World::start`]), then each is
    // checked in this order.
    let fakes = [Fake::Stale, Fake::Silent, Fake::WrongShape, Fake::NotAFrame];
    let worlds: Vec<World> = fakes.iter().map(|&fake| World::new(fake)).collect();
    let started: Vec<_> = worlds
        .iter()
        .map(|world| {
            (
                world.start(&["orders", "dump"]),
                world.start(&["orders", "dump", "--json"]),
            )
        })
        .collect();
    for (fake, (text, json)) in fakes.into_iter().zip(started) {
        let out = text.output();
        assert_eq!(code(&out), 2, "{fake:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("engine-unreachable"), "{fake:?}");
        assert!(notes(&out).is_empty(), "{fake:?}");
        let out = json.output();
        assert_eq!(code(&out), 2, "{fake:?}");
        let error: serde_json::Value =
            serde_json::from_str(stderr(&out).trim()).unwrap_or_else(|e| panic!("{fake:?}: {e}"));
        assert_eq!(error["error"]["reason"], "engine-unreachable", "{error}");
        assert!(
            error["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("is not a built-in command")),
            "{error}"
        );
        assert_eq!(error["error"]["fix"], "teapot proxy status", "{error}");
    }
    drop(worlds);
    // An engine that answers "no such command" has answered: unknown.
    let world = World::new(Fake::UnknownCommand);
    let out = world.run(&["orders", "dump", "--json"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let error: serde_json::Value = serde_json::from_str(stderr(&out).trim()).expect("JSON");
    assert_ne!(error["error"]["reason"], "engine-unreachable", "{error}");
}

#[test]
fn a_slow_engine_still_runs_the_script_command() {
    let world = World::new(Fake::Slow);
    let out = world.run(&["orders", "dump", "--json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let value: serde_json::Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    assert_eq!(value["result"][0], "/v1/orders/1", "{value}");
}
