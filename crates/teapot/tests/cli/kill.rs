//! SIGTERM then SIGKILL 3 s later mid-capture; the project passes verify
//! (bn-3g8). Also the engine on a full disk: capture stops, the proxy relays.
//!
//! Every engine here runs in a child process (this test binary run again
//! with `--exact <role> --ignored`; the role entry points do nothing unless
//! [`ROLE_DIR`] is set), with a scratch `HOME`, `TMPDIR` and XDG directories,
//! a project in the scratch directory, and only loopback sockets. Until
//! `teapot proxy start` lands (bn-6vy) the role calls
//! `teapot_engine::engine::run` exactly as it will, signals handled.
//!
//! - **The playpen sequence** (spike 5: SIGTERM, then SIGKILL exactly 3 s
//!   later), sent while traffic flows and a streamed response is being
//!   captured. Twice: once as it comes (the graceful shutdown normally ends
//!   before the SIGKILL), and once with the database's write lock held by
//!   another process, so the final drain cannot commit and the SIGKILL lands
//!   mid-drain, with records queued and a batch open. Asserted at the
//!   boundary: the lock is free, `teapot projects verify --json` exits 0
//!   (after the recovery the next start runs, when the engine was killed),
//!   every flow seen committed before the signal is there with the bytes the
//!   upstream sent.
//! - **A SIGKILL at a random moment of traffic**, three times.
//! - **A SIGKILL mid-stream** (bn-2xer): the streamed response is readable
//!   with `flows show` while it arrives, and after the kill and recovery its
//!   committed prefix is kept, `interrupted`, with an error text.
//! - **A full disk** under a running engine (`RLIMIT_FSIZE`, see
//!   `crates/teapot-store/tests/durability/disk_full.rs`): capture fails and
//!   shows `capture-failed`, requests are still answered, each new flow is
//!   counted uncaptured, and the project verifies afterwards.
//!
//! No assertion on a duration: the 3 s is the sequence under test, waits are
//! hang guards of 30 s or more.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineOptions};
use teapot_store::blob::{BlobConfig, BlobStore, Verify};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stdout};

/// The scratch directory of a role.
pub const ROLE_DIR: &str = "TEAPOT_KILL_TEST_DIR";

/// The variable by which a launcher binds a role to its parent:
/// `<launcher pid>:<role name>`, set at spawn time by the launcher that starts
/// that one role, and by nothing else. A role only trusts a value that names
/// itself. A value for another role (inherited by the roles it starts), a
/// malformed one, or none at all never makes a role guess: it skips the watch.
pub const ROLE_PARENT: &str = "TEAPOT_ROLE_PARENT";

/// How often a role looks at its parent.
const PARENT_POLL: Duration = Duration::from_millis(50);

/// The value of [`ROLE_PARENT`] a launcher with pid `parent` gives role `role`.
pub fn role_parent_value(parent: u32, role: &str) -> String {
    format!("{parent}:{role}")
}

/// Makes role `role` end when the launcher that started it does, even if the
/// launcher was killed with `SIGKILL`: a role child must never outlive the
/// test that started it (a nextest timeout, ctrl-c or a panic that skips
/// `Drop` leaves nothing to reap it).
///
/// The launcher bound its pid in [`ROLE_PARENT`] before the role existed.
/// - Unset, malformed or naming another role: the watch is skipped, with a
///   note on stderr. A role run by hand has no launcher, and a role started
///   by another role (inside `playpen`, which may be a pid namespace whose
///   pids differ, and which `unshare --kill-child` and the namespace's init
///   already reap) inherited a value that is not its own. The current
///   `getppid()` is never adopted: after a launcher died it names the reaper.
/// - Naming this role, but not equal to `getppid()` at start: the launcher is
///   already gone, so the role exits.
/// - Otherwise a thread polls `getppid()` (when a parent dies the kernel
///   reparents the child, so the id changes). That is process-wide and works
///   on every Unix (`PR_SET_PDEATHSIG` fires when the spawning *thread* ends,
///   and needs `unsafe` in `pre_exec`, which this workspace forbids).
pub fn exit_with_parent(role: &str) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let bound = std::env::var(ROLE_PARENT).ok().and_then(|v| {
            let (pid, name) = v.split_once(':')?;
            (name == role).then(|| pid.parse::<u32>().ok()).flatten()
        });
        let Some(expected) = bound else {
            eprintln!("{role}: no parent bound for it in {ROLE_PARENT}; not watching a parent");
            return;
        };
        if std::os::unix::process::parent_id() != expected {
            std::process::exit(1);
        }
        std::thread::Builder::new()
            .name("exit-with-parent".into())
            .spawn(move || {
                loop {
                    if std::os::unix::process::parent_id() != expected {
                        std::process::exit(1);
                    }
                    std::thread::sleep(PARENT_POLL);
                }
            })
            .expect("parent watch");
    });
}

/// Hang guard for a step that takes a moment.
pub const GUARD: Duration = Duration::from_secs(45);

/// A scratch world: `p/` (the project), `home/`, `tmp/`, `data/`, `state/`,
/// `run/` (the runtime directory).
pub struct Scratch {
    /// Its root.
    pub root: PathBuf,
}

impl Scratch {
    /// Creates the directories and `p/.teapot/config.toml`.
    pub fn new(root: &Path, config: &str) -> Self {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        // Owner-only, like everything teapot creates, so a test can hold the
        // whole tree to that rule.
        for dir in ["p", "p/.teapot", "home", "tmp", "data", "state", "run"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(root.join(dir))
                .expect("mkdir");
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("p/.teapot/config.toml"))
            .and_then(|mut f| f.write_all(config.as_bytes()))
            .expect("config");
        Self {
            root: root.to_owned(),
        }
    }

    /// The scratch directory a role was given.
    pub fn of_role(role: &str) -> Option<Self> {
        let root = std::env::var_os(ROLE_DIR)?;
        exit_with_parent(role);
        Some(Self {
            root: PathBuf::from(root),
        })
    }

    /// The project.
    pub fn project(&self) -> ProjectDir {
        ProjectDir::new(self.root.join("p"))
    }

    /// The engine's environment.
    pub fn env(&self) -> Env {
        Env::new()
            .with("HOME", self.root.join("home"))
            .with("XDG_RUNTIME_DIR", self.root.join("run"))
            .with("XDG_DATA_HOME", self.root.join("data"))
            .with("XDG_STATE_HOME", self.root.join("state"))
            .with("USER", "tester")
    }

    /// Sets the scratch environment on `command`, and nothing of the
    /// caller's that names a directory.
    pub fn apply(&self, command: &mut Command) {
        command
            .env("HOME", self.root.join("home"))
            .env("TMPDIR", self.root.join("tmp"))
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_CONFIG_HOME", self.root.join("home/.config"))
            .env("XDG_CACHE_HOME", self.root.join("home/.cache"))
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env(ROLE_DIR, &self.root)
            .env_remove(ROLE_PARENT);
    }

    /// Starts role `name` of this binary; with `fsize_blocks`, through `sh`
    /// with `SIGXFSZ` ignored and the file size limit `fsize_blocks` (in
    /// the shell's `ulimit -f` blocks).
    pub fn spawn_role(&self, name: &str, fsize_blocks: Option<u64>) -> Child {
        let binding = role_parent_value(std::process::id(), name);
        self.spawn_role_bound(name, fsize_blocks, Some(&binding))
    }

    /// [`Self::spawn_role`] with [`ROLE_PARENT`] set to `binding`, or not
    /// set. Only the tests of the watch itself pass anything but this
    /// process's own binding.
    pub fn spawn_role_bound(
        &self,
        name: &str,
        fsize_blocks: Option<u64>,
        binding: Option<&str>,
    ) -> Child {
        let exe = std::env::current_exe().expect("test binary");
        let mut command = if let Some(blocks) = fsize_blocks {
            let mut c = Command::new("sh");
            c.args([
                "-c",
                &format!("trap '' XFSZ; ulimit -f {blocks}; exec \"$0\" \"$@\""),
            ])
            .arg(exe);
            c
        } else {
            Command::new(exe)
        };
        command
            .args([
                name,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.apply(&mut command);
        if let Some(binding) = binding {
            command.env(ROLE_PARENT, binding);
        }
        command.spawn().expect("spawn role")
    }

    /// Waits for `name` to appear under the root (written by a role) and
    /// returns its contents.
    pub fn wait_file(&self, name: &str, child: &mut Child) -> String {
        let path = self.root.join(name);
        let deadline = Instant::now() + GUARD;
        loop {
            if let Ok(text) = std::fs::read_to_string(&path)
                && text.ends_with('\n')
            {
                return text;
            }
            if let Some(status) = child.try_wait().expect("wait") {
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() {
                    let _ = e.read_to_string(&mut err);
                }
                panic!("the role ended ({status}) before writing {name}: {err}");
            }
            assert!(Instant::now() < deadline, "no {name} within {GUARD:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Runs the built `teapot` binary against the project, with `--json`.
    pub fn teapot(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(self.root.join("p"))
            .arg("--json")
            .env("TERM", "xterm")
            .stdin(Stdio::null());
        self.apply(&mut command);
        command.env_remove(ROLE_DIR).env_remove(ROLE_PARENT);
        command.output().expect("teapot runs")
    }

    /// `teapot projects verify --json`: its exit code and report.
    pub fn verify(&self) -> (i32, Value) {
        let out = self.teapot(&["projects", "verify"]);
        let text = stdout(&out);
        let value = serde_json::from_str(text.trim()).unwrap_or(Value::Null);
        (code(&out), value)
    }

    /// True when no engine holds the project.
    pub fn lock_is_free(&self) -> bool {
        EngineLock::holder(&self.project().lock_path())
            .expect("holder")
            .is_none()
    }
}

/// Writes `text` to `dir/name` through a temporary file, so a reader never
/// sees half of it.
pub fn publish(dir: &Path, name: &str, text: &str) {
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, text).expect("write");
    std::fs::rename(&tmp, dir.join(name)).expect("rename");
}

/// The response body the upstream sends for `path`: 6 KiB, unique.
pub fn body_for(path: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(6144);
    while body.len() < 6144 {
        body.extend_from_slice(path.as_bytes());
        body.push(b' ');
    }
    body.truncate(6144);
    body
}

/// A loopback upstream: `/drip` streams a chunked body, a chunk every 20 ms,
/// until the client goes; any other path gets [`body_for`] and a close.
pub fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            std::thread::spawn(move || serve(stream));
        }
    });
    addr
}

fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

fn serve(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(GUARD));
    let Some(head) = read_head(&mut stream) else {
        return;
    };
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    if path == "/drip" {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
        let deadline = Instant::now() + GUARD;
        while Instant::now() < deadline {
            if stream.write_all(b"400\r\n").is_err()
                || stream.write_all(&[b'd'; 0x400]).is_err()
                || stream.write_all(b"\r\n").is_err()
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        return;
    }
    let body = body_for(&path);
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(&body);
}

/// Sends `request` on a new connection to the proxy and reads until it
/// closes (or 10 s of silence).
pub fn exchange(proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    try_exchange(proxy, request).unwrap_or_default()
}

/// [`exchange`], or `None` when nothing listens on the proxy's port.
pub fn try_exchange(proxy: SocketAddr, request: &[u8]) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect(proxy).ok()?;
    Some(exchange_on(&mut stream, request))
}

fn exchange_on(stream: &mut TcpStream, request: &[u8]) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    if stream.write_all(request).is_err() {
        return Vec::new();
    }
    let mut got = Vec::new();
    let mut buf = [0_u8; 8192];
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    got
}

/// A `GET` of `path` on `up` through the proxy, closing after it.
pub fn get(up: SocketAddr, path: &str) -> Vec<u8> {
    format!("GET http://{up}{path} HTTP/1.1\r\nhost: {up}\r\nconnection: close\r\n\r\n")
        .into_bytes()
}

/// Background traffic: `GET /f/<n>` in a loop until stopped or until the
/// proxy's port refuses a connection, and one `/drip` connection kept open. Returns the stop flag and the count of
/// answered requests.
pub struct Traffic {
    stop: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    answered: Arc<AtomicU64>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Traffic {
    /// Starts it.
    pub fn start(proxy: SocketAddr, up: SocketAddr) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(false));
        let answered = Arc::new(AtomicU64::new(0));
        let mut threads = Vec::new();
        for worker in 0..2_u64 {
            let stop = Arc::clone(&stop);
            let pause = Arc::clone(&pause);
            let answered = Arc::clone(&answered);
            threads.push(std::thread::spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::SeqCst) {
                    if pause.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    // The first refused connection ends the loop for good:
                    // the engine was killed, and its port is free for another
                    // test's engine, which must never get this traffic.
                    let Some(reply) = try_exchange(proxy, &get(up, &format!("/f/{worker}-{n}")))
                    else {
                        break;
                    };
                    if reply.starts_with(b"HTTP/1.1 200") {
                        answered.fetch_add(1, Ordering::SeqCst);
                    }
                    n += 1;
                }
            }));
        }
        let drip_stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || {
            let Ok(mut stream) = TcpStream::connect(proxy) else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = stream.write_all(&get(up, "/drip"));
            let mut buf = [0_u8; 8192];
            while !drip_stop.load(Ordering::SeqCst) {
                if matches!(stream.read(&mut buf), Ok(0)) {
                    return;
                }
            }
        }));
        Self {
            stop,
            pause,
            answered,
            threads,
        }
    }

    /// Pauses or resumes the request loops (the streamed response goes on).
    pub fn pause(&self, paused: bool) {
        self.pause.store(paused, Ordering::SeqCst);
    }

    /// Requests answered `200` so far.
    pub fn answered(&self) -> u64 {
        self.answered.load(Ordering::SeqCst)
    }

    /// Stops and joins it.
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

/// Complete flows in the project as a reader sees them: id to (path,
/// response body hash). Only committed rows are visible to a reader.
pub fn committed(dir: &ProjectDir) -> BTreeMap<i64, (String, Vec<u8>)> {
    let Ok(conn) = teapot_store::open::open_read(dir) else {
        return BTreeMap::new();
    };
    let mut stmt = conn
        .prepare(
            "SELECT f.id, f.path, m.body_hash FROM flows f \
             JOIN messages m ON m.flow_id = f.id AND m.kind = 'response' \
             WHERE f.state = 'complete' AND m.body_hash IS NOT NULL AND f.path LIKE '/f/%'",
        )
        .expect("prepare");
    stmt.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows")
}

/// Every flow of `before` is still there, with the bytes the upstream sent.
pub fn assert_still_whole(dir: &ProjectDir, before: &BTreeMap<i64, (String, Vec<u8>)>) {
    let after = committed(dir);
    let conn = teapot_store::open::open_read(dir).expect("reader");
    let store = BlobStore::open(dir, BlobConfig::default()).expect("blobs");
    for (id, (path, hash)) in before {
        assert_eq!(
            after.get(id),
            Some(&(path.clone(), hash.clone())),
            "flow {id} {path}"
        );
        let hash = teapot_core::flow::BodyHash(hash.clone().try_into().expect("32 bytes"));
        let mut bytes = Vec::new();
        store
            .open_blob(&conn, &hash, Verify::Rehash)
            .expect("blob")
            .read_to_end(&mut bytes)
            .expect("read");
        assert!(
            bytes == body_for(path),
            "flow {id} {path}: not the bytes sent"
        );
    }
}

// ---------------------------------------------------------------- the roles

/// The engine, as `teapot proxy start` runs it: signals handled, logging on.
/// Writes `ready` (`<listener> <pid>`) once it accepts.
#[test]
#[ignore = "a role of the kill tests, run by them"]
fn role_engine() {
    let Some(scratch) = Scratch::of_role("kill::role_engine") else {
        return;
    };
    let options = EngineOptions::new(scratch.project(), scratch.env());
    let result = engine::run(options, |started| {
        publish(
            &scratch.root,
            "ready",
            &format!("{} {}\n", started.listener, std::process::id()),
        );
    });
    println!("\nENGINE ENDED {result:?}");
    result.expect("the engine stopped cleanly");
}

/// Starts [`role_engine`] and waits until it accepts.
pub fn start_engine(scratch: &Scratch) -> (Child, SocketAddr) {
    let mut child = scratch.spawn_role("kill::role_engine", None);
    let ready = scratch.wait_file("ready", &mut child);
    let listener = ready
        .split_whitespace()
        .next()
        .expect("listener")
        .parse()
        .expect("address");
    (child, listener)
}

/// An intermediate parent: starts [`role_engine`] as its child, writes
/// `inner` (the engine's pid) and then waits forever. Only the test below
/// starts it, and kills it with `SIGKILL`.
#[test]
#[ignore = "a role of a_role_ends_when_its_parent_is_killed"]
fn role_parent() {
    let Some(scratch) = Scratch::of_role("kill::role_parent") else {
        return;
    };
    let mut engine = scratch.spawn_role("kill::role_engine", None);
    let ready = scratch.wait_file("ready", &mut engine);
    let pid = ready.split_whitespace().nth(1).expect("engine pid");
    publish(&scratch.root, "inner", &format!("{pid}\n"));
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// True while process `pid` exists and is not a zombie.
fn is_running(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit(')')
            .next()
            .is_some_and(|rest| !rest.trim_start().starts_with('Z'))
    })
}

/// A role child must not outlive a parent that was killed with `SIGKILL`, so a test
/// that dies without running `Drop` (a nextest timeout, ctrl-c) leaks
/// nothing. The chain: this test, the parent role, the engine role; the
/// parent role is killed and the engine must go.
#[test]
fn a_role_ends_when_its_parent_is_killed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), "[proxy]\nport = 0\n[log]\nlevel = \"warn\"\n");
    let mut parent = scratch.spawn_role("kill::role_parent", None);
    let inner = scratch.wait_file("inner", &mut parent);
    let engine: u32 = inner.trim().parse().expect("engine pid");
    assert!(is_running(engine), "the engine role is not running");
    let killed = Command::new("kill")
        .args(["-KILL", &parent.id().to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    let _ = parent.wait();
    // A hang guard, not a duration under test: the watch polls every 50 ms.
    let deadline = Instant::now() + GUARD;
    while is_running(engine) {
        assert!(
            Instant::now() < deadline,
            "the engine role {engine} outlived its killed parent"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A role is not misled by a [`ROLE_PARENT`] it did not get from its own
/// launcher: an ambient value (unparseable, or naming another role) and no
/// value at all start the role as usual, without a parent watch.
#[test]
fn a_role_ignores_a_parent_binding_that_is_not_its_own() {
    for binding in [
        None,
        Some("1"),
        Some("x:kill::role_engine"),
        Some("1:kill::role_parent"),
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let scratch = Scratch::new(tmp.path(), "[proxy]\nport = 0\n[log]\nlevel = \"warn\"\n");
        let mut child = scratch.spawn_role_bound("kill::role_engine", None, binding);
        scratch.wait_file("ready", &mut child);
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        wait_exit(&mut child);
    }
}

/// A role whose launcher died before the role got going exits at once, and
/// does not adopt whatever process now is its parent.
#[test]
fn a_role_exits_when_its_launcher_died_before_it_started() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), "[proxy]\nport = 0\n[log]\nlevel = \"warn\"\n");
    let mut gone = Command::new("true").spawn().expect("true");
    let dead = gone.id();
    gone.wait().expect("true ends");
    let binding = role_parent_value(dead, "kill::role_engine");
    let mut child = scratch.spawn_role_bound("kill::role_engine", None, Some(&binding));
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(1), "{status}");
    assert!(!scratch.root.join("ready").exists());
}

/// Waits (hang guard) for at least `n` complete flows visible to a reader.
fn wait_committed(dir: &ProjectDir, n: usize) -> BTreeMap<i64, (String, Vec<u8>)> {
    let deadline = Instant::now() + GUARD;
    loop {
        let seen = committed(dir);
        if seen.len() >= n {
            return seen;
        }
        assert!(
            Instant::now() < deadline,
            "only {} flows committed",
            seen.len()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn wait_exit(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + GUARD;
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return status;
        }
        assert!(Instant::now() < deadline, "the engine did not end");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// playpen's sequence: SIGTERM, then SIGKILL exactly 3 s later if the
/// process is still there. True when the SIGKILL was sent.
fn sigterm_then_sigkill(child: &mut Child) -> bool {
    let pid = child.id().to_string();
    let status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("kill");
    assert!(status.success(), "kill -TERM {pid}");
    // The sequence under test, not a bound on anything.
    std::thread::sleep(Duration::from_secs(3));
    if child.try_wait().expect("wait").is_none() {
        child.kill().expect("SIGKILL");
        true
    } else {
        false
    }
}

/// `projects verify --json` must exit 0 with `clean: true`.
fn assert_verifies(scratch: &Scratch, when: &str) {
    let (exit, report) = scratch.verify();
    assert_eq!(exit, 0, "{when}: {report:#}");
    assert_eq!(report["verify"]["clean"], true, "{when}: {report:#}");
}

/// What a killed engine may leave before the next start's recovery: blob
/// files no row names (recovery removes them). Nothing else.
fn assert_only_orphans(scratch: &Scratch) {
    let (_, report) = scratch.verify();
    let counts = report["verify"]["counts"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for (kind, n) in &counts {
        assert!(
            kind == "extra_file",
            "a killed engine left {n} {kind} findings: {report:#}"
        );
    }
}

/// The next start's recovery: what `engine::run` does first.
pub fn recover(scratch: &Scratch) {
    let dir = scratch.project();
    let acquired = dir.acquire("next-start").expect("acquire");
    teapot_store::recovery::recover(&dir, &acquired.lock).expect("recover");
}

fn playpen_sequence(stall_the_drain: bool) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), "[proxy]\nport = 0\n[writer]\nbatch-ms = 5\n");
    let (mut child, proxy) = start_engine(&scratch);
    let up = upstream();
    let traffic = Traffic::start(proxy, up);
    let dir = scratch.project();
    let before = wait_committed(&dir, 20);
    // Another process holds the write lock: the writer's next BEGIN waits.
    let stall = stall_the_drain.then(|| {
        // The writer commits every few milliseconds under load and an
        // outside writer starves; take the lock in a lull.
        traffic.pause(true);
        let held = WriteLockHolder::hold(&dir);
        traffic.pause(false);
        // Records keep coming while the writer waits.
        let seen = traffic.answered();
        let deadline = Instant::now() + GUARD;
        while traffic.answered() < seen + 10 {
            assert!(Instant::now() < deadline, "traffic stopped");
            std::thread::sleep(Duration::from_millis(5));
        }
        held
    });

    let killed = sigterm_then_sigkill(&mut child);
    let status = wait_exit(&mut child);
    drop(stall);
    traffic.stop();
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    assert!(
        err.contains("SIGTERM received, shutting down"),
        "the engine saw the SIGTERM: {err}"
    );
    assert!(scratch.lock_is_free(), "the lock is released");
    if stall_the_drain {
        assert!(
            killed,
            "the drain cannot finish while the database is locked: {status}: {err}"
        );
        assert_eq!(status.signal(), Some(9), "{status}");
        assert_only_orphans(&scratch);
        recover(&scratch);
    } else if killed {
        // A slow machine: the graceful shutdown did not finish in 3 s.
        assert_eq!(status.signal(), Some(9), "{status}");
        recover(&scratch);
    } else {
        assert!(status.success(), "a graceful stop: {status}: {err}");
        // The per-user directory may stay; no socket or file does.
        let left: Vec<_> = walk(&scratch.root.join("run"))
            .into_iter()
            .filter(|p| !p.is_dir())
            .collect();
        assert!(
            left.is_empty(),
            "a graceful stop removes its socket: {left:?}"
        );
    }
    assert_verifies(&scratch, "after the sequence");
    assert_still_whole(&dir, &before);
    // The next engine starts on it.
    let (mut child, _) = {
        std::fs::remove_file(scratch.root.join("ready")).expect("ready");
        start_engine(&scratch)
    };
    assert!(
        !sigterm_then_sigkill(&mut child),
        "an idle engine stops in time"
    );
    assert!(wait_exit(&mut child).success());
    assert_verifies(&scratch, "after a restart");
}

/// Holds the database's write lock from another process: the `sqlite3`
/// shell (this crate has no SQLite binding of its own), inside
/// `BEGIN IMMEDIATE` until it is dropped.
struct WriteLockHolder(Child);

impl WriteLockHolder {
    fn hold(dir: &ProjectDir) -> Self {
        let mut child = Command::new("sqlite3")
            .arg(dir.db_path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the sqlite3 shell runs");
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin
            .write_all(b".bail on\n.timeout 30000\nBEGIN IMMEDIATE;\nSELECT 'held';\n")
            .expect("write");
        stdin.flush().expect("flush");
        let mut line = [0_u8; 5];
        if child
            .stdout
            .as_mut()
            .expect("stdout")
            .read_exact(&mut line)
            .is_err()
        {
            let mut err = String::new();
            let _ = child
                .stderr
                .as_mut()
                .expect("stderr")
                .read_to_string(&mut err);
            panic!("sqlite3 could not take the write lock: {err}");
        }
        assert_eq!(&line, b"held\n", "the write lock is held");
        Self(child)
    }
}

impl Drop for WriteLockHolder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Acceptance: SIGTERM then SIGKILL 3 s later, mid-capture, leaves a project
/// that passes verify.
#[test]
fn sigterm_then_sigkill_3s_later_mid_capture_leaves_a_project_that_verifies() {
    playpen_sequence(false);
}

/// The same sequence when the final drain cannot commit: the SIGKILL lands
/// mid-drain.
#[test]
fn sigterm_then_sigkill_mid_drain_leaves_a_project_that_verifies() {
    playpen_sequence(true);
}

/// SIGKILL at three moments of traffic (after 5, 25 and 60 committed
/// flows): a few runs, because the store-level loop
/// (`crates/teapot-store/tests/durability/crash.rs`) covers the writer's
/// phases; these prove the engine's own start-up path recovers.
#[test]
fn a_sigkill_during_traffic_loses_nothing_committed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), "[proxy]\nport = 0\n[writer]\nbatch-ms = 5\n");
    let dir = scratch.project();
    let up = upstream();
    let mut all = BTreeMap::new();
    for after in [5, 25, 60] {
        let _ = std::fs::remove_file(scratch.root.join("ready"));
        let (mut child, proxy) = start_engine(&scratch);
        let traffic = Traffic::start(proxy, up);
        let seen = wait_committed(&dir, all.len() + after);
        child.kill().expect("SIGKILL");
        assert_eq!(wait_exit(&mut child).signal(), Some(9));
        traffic.stop();
        assert!(scratch.lock_is_free());
        assert_only_orphans(&scratch);
        all.extend(seen);
        // The next start recovers (engine::run step 6).
    }
    recover(&scratch);
    assert_verifies(&scratch, "after three kills");
    assert_still_whole(&dir, &all);
}

// ------------------------------------------------- a stream at the kill

/// The id of the `/drip` flow, once a reader sees it.
fn drip_flow(dir: &ProjectDir) -> i64 {
    let deadline = Instant::now() + GUARD;
    loop {
        if let Ok(conn) = teapot_store::open::open_read(dir)
            && let Ok(id) = conn.query_row("SELECT id FROM flows WHERE path = '/drip'", [], |r| {
                r.get::<_, i64>(0)
            })
        {
            return id;
        }
        assert!(Instant::now() < deadline, "no /drip flow");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `teapot flows show <id> --part response --json`, the `flow` object.
fn show_response(scratch: &Scratch, id: i64) -> Value {
    let out = scratch.teapot(&[
        "flows",
        "show",
        &id.to_string(),
        "--part",
        "response",
        "--max-body",
        "1048576",
    ]);
    assert_eq!(code(&out), 0, "flows show {id}: {}", stdout(&out));
    let value: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    value["flow"].clone()
}

/// Acceptance (bn-2xer), at the CLI: a streamed response (`/drip`, a 1 KiB
/// chunk every 20 ms) can be read with `flows show` while it arrives, marked
/// `partial`; after a SIGKILL mid-stream, the next start keeps what was
/// committed, marked `interrupted`, with the length seen so far, and the
/// flow says why it ended.
#[test]
fn a_streamed_body_is_readable_live_and_survives_a_sigkill() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), "[proxy]\nport = 0\n[writer]\nbatch-ms = 5\n");
    let dir = scratch.project();
    let (mut child, proxy) = start_engine(&scratch);
    let up = upstream();
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let Ok(mut stream) = TcpStream::connect(proxy) else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = stream.write_all(&get(up, "/drip"));
            let mut buf = [0_u8; 8192];
            while !stop.load(Ordering::SeqCst) {
                if matches!(stream.read(&mut buf), Ok(0)) {
                    return;
                }
            }
        })
    };
    let id = drip_flow(&dir);

    // Live: readable up to the last commit, and marked partial.
    let deadline = Instant::now() + GUARD;
    let live = loop {
        let flow = show_response(&scratch, id);
        let info = &flow["response_body_info"];
        if info["capture"] == "partial" && info["captured"].as_u64().is_some_and(|n| n >= 8192) {
            break flow;
        }
        assert!(Instant::now() < deadline, "never readable live: {flow:#}");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(live["state"], "live", "{live:#}");
    let seen = live["response_body_info"]["captured"]
        .as_u64()
        .expect("captured");
    let text = live["response_body"].as_str().expect("the body as text");
    assert!(
        text.len() as u64 == seen && text.bytes().all(|b| b == b'd'),
        "the live body is what the upstream sent: {} bytes",
        text.len()
    );
    // Its form as sent to the client is the same stream, pieces committed
    // on their own: never shown as a change teapot made.
    assert!(
        live["response_sent_body_info"].is_null(),
        "a live body read as changed: {live:#}"
    );
    // A window of it (`--offset`, bn-1ti's paging) reads live too.
    let out = scratch.teapot(&[
        "flows",
        "show",
        &id.to_string(),
        "--part",
        "response",
        "--offset",
        "4096",
        "--max-body",
        "1024",
    ]);
    assert_eq!(code(&out), 0, "flows show --offset: {}", stdout(&out));
    let window: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    let info = &window["flow"]["response_body_info"];
    assert_eq!(
        (info["capture"].as_str(), info["shown"].as_u64()),
        (Some("partial"), Some(1024)),
        "{window:#}"
    );
    assert!(
        info["rest"]
            .as_str()
            .is_some_and(|r| r.contains("--offset 5120")),
        "{window:#}"
    );

    child.kill().expect("SIGKILL");
    assert_eq!(wait_exit(&mut child).signal(), Some(9));
    stop.store(true, Ordering::SeqCst);
    let _ = reader.join();
    assert!(scratch.lock_is_free());
    // The next start's recovery.
    recover(&scratch);
    assert_verifies(&scratch, "after the kill mid-stream");

    let after = show_response(&scratch, id);
    assert_eq!(after["state"], "interrupted", "{after:#}");
    assert_eq!(
        after["error"], "the engine stopped before the flow ended",
        "{after:#}"
    );
    let info = &after["response_body_info"];
    assert_eq!(info["capture"], "interrupted", "{after:#}");
    let kept = info["captured"].as_u64().expect("captured");
    assert!(kept >= seen, "{kept} bytes kept, {seen} were readable live");
    assert!(
        info["observed"].as_u64().is_some_and(|n| n >= kept),
        "{after:#}"
    );
    let text = after["response_body"].as_str().expect("the body as text");
    assert!(
        text.len() as u64 == kept && text.bytes().all(|b| b == b'd'),
        "the kept body is what the upstream sent"
    );
}

// ------------------------------------------------------------ a full disk

/// The engine on a disk that fills: everything in this process (engine,
/// upstream, client), so it can read the engine's health directly.
#[test]
#[ignore = "a role of a_full_disk_stops_capture_and_the_proxy_keeps_relaying"]
fn role_full_disk() {
    let Some(scratch) = Scratch::of_role("kill::role_full_disk") else {
        return;
    };
    let mut options = EngineOptions::new(scratch.project(), scratch.env());
    options.handle_signals = false;
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("started");
        })
    });
    let started = rx.recv_timeout(GUARD).expect("the engine started");
    let up = upstream();
    let health = || serde_json::to_value(started.engine.health()).expect("json");
    let mut n = 0;
    loop {
        assert!(n < 5_000, "the disk never filled: {:#}", health());
        let reply = exchange(started.listener, &get(up, &format!("/f/{n}")));
        assert!(reply.starts_with(b"HTTP/1.1 200"), "{n}: {reply:?}");
        n += 1;
        if health()["capture"]["state"] == "capture-failed" {
            break;
        }
    }
    let failed = health();
    println!("\ncapture failed after {n} flows: {:#}", failed["capture"]);
    let before = failed["capture"]["flows_not_captured"]
        .as_u64()
        .expect("count");
    // The proxy keeps relaying; each flow is counted uncaptured.
    for i in 0..10 {
        let reply = exchange(started.listener, &get(up, &format!("/after/{i}")));
        assert!(reply.starts_with(b"HTTP/1.1 200"), "relayed: {reply:?}");
        assert!(
            reply.ends_with(&body_for(&format!("/after/{i}"))),
            "the whole body"
        );
    }
    let after = health();
    assert_eq!(after["capture"]["state"], "capture-failed", "{after:#}");
    let uncaptured = after["capture"]["flows_not_captured"]
        .as_u64()
        .expect("count");
    assert!(uncaptured >= before + 10, "{before} -> {uncaptured}");
    started.shutdown.request();
    let stopped = thread.join().expect("engine thread").expect("stopped");
    assert!(
        stopped.capture_error.is_some(),
        "the failure is reported at stop"
    );
    println!("CHILD DONE");
}

#[test]
fn a_full_disk_stops_capture_and_the_proxy_keeps_relaying() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(
        tmp.path(),
        "[proxy]\nport = 0\n[budget]\nmin-free-mib = 16\n[log]\nlevel = \"warn\"\n",
    );
    // 2,048 blocks: 1 MiB (POSIX sh) or 2 MiB (1 KiB blocks); the fresh
    // project is about 200 KiB, the CA and log a few KiB.
    let child = scratch.spawn_role("kill::role_full_disk", Some(2048));
    let out = child.wait_with_output().expect("role");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("CHILD DONE"), "{text}");
    assert!(scratch.lock_is_free());
    recover(&scratch);
    assert_verifies(&scratch, "after the full disk");
}

/// Every path under `dir`, depth first.
pub fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        }
        out.push(path);
    }
    out
}
