//! CLI tests of upstream proxy mode. Owner: bn-24i0 (M4, notes/m4-layout.md).
//!
//! The built binary, a real engine on loopback, a private HOME and XDG
//! directories, a pass that lists the loopback origin (and, where the test
//! says, the proxy), and a CONNECT proxy thread in this process that records
//! each `CONNECT` head and then plays the origin itself inside the tunnel.
//!
//! Every wait has a hang guard of 30 s; nothing asserts a wall-clock
//! duration. Each test stops its engine through `Drop`, and talks only to
//! `127.0.0.1`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::{Bounded, bounded_within};

/// Hang guard for one read.
const GUARD: Duration = Duration::from_secs(30);

/// The credential marker: it must reach the proxy, and nothing else.
const MARKER: &str = "upstream-pw-marker-24i0";

/// `tester:<MARKER>` in base64, as it goes in `Proxy-Authorization`.
fn marker_basic() -> String {
    base64(format!("tester:{MARKER}").as_bytes())
}

/// Standard base64 with padding (this crate has no base64 dependency).
fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn the_test_base64_is_standard() {
    assert_eq!(base64(b"tester:pw"), "dGVzdGVyOnB3");
    assert_eq!(base64(b"ab"), "YWI=");
    assert_eq!(base64(b"a"), "YQ==");
}

struct World {
    tmp: tempfile::TempDir,
    /// The port the origin is said to be on. Nobody accepts on it: the
    /// proxy plays the origin inside the tunnel. The socket stays bound for
    /// the whole test so no other process can get this port, above all the
    /// engine's own ephemeral listener, which would make the origin teapot's
    /// own address (`loop-detected`).
    origin: u16,
    _origin_holder: TcpListener,
    proxy: TcpListener,
    proxy_port: u16,
}

impl World {
    /// A project directory and a pass listing the origin port and, when
    /// `list_proxy`, the proxy's port.
    fn new(list_proxy: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let origin = TcpListener::bind("127.0.0.1:0").expect("bind");
        let origin_port = origin.local_addr().expect("addr").port();
        let proxy = TcpListener::bind("127.0.0.1:0").expect("bind");
        let proxy_port = proxy.local_addr().expect("addr").port();
        let world = Self {
            tmp,
            origin: origin_port,
            _origin_holder: origin,
            proxy,
            proxy_port,
        };
        let mut ports = vec![world.origin];
        if list_proxy {
            ports.push(world.proxy_port);
        }
        world.write_pass(&ports);
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    fn mode(&self) -> String {
        format!("upstream:http://127.0.0.1:{}", self.proxy_port)
    }

    fn write_pass(&self, ports: &[u16]) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let ports = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let text = format!(
            "format = 1\nid = \"teapot-upstream-cli\"\nname = \"teapot upstream cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-24i0\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"loopback\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{ports}]\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
        );
        let path = self.pass_path();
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
            .env("TEAPOT_UPSTREAM_PROXY_AUTH", format!("tester:{MARKER}"))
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

    /// Runs with `--json`: the exit code, the envelope (stdout on success,
    /// stderr otherwise) and all the text the command printed.
    fn json(&self, args: &[&str]) -> (i32, Value, String) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let printed = format!("{}{}", stdout(&out), stderr(&out));
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value =
            serde_json::from_str(last).unwrap_or_else(|e| panic!("not JSON ({e}): {printed}"));
        (code(&out), value, printed)
    }

    fn start(&self, extra: &[&str]) -> (i32, Value, String) {
        let pass = self.pass_path().to_string_lossy().into_owned();
        let mut args = vec![
            "proxy",
            "start",
            "--detach",
            "--no-enforce",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
        ];
        args.extend_from_slice(extra);
        self.json(&args)
    }

    /// The proxy: one connection; records the `CONNECT` head, answers 200,
    /// then reads the tunnelled request head and answers it as the origin.
    fn serve(&self) -> JoinHandle<(String, String)> {
        let listener = self.proxy.try_clone().expect("clone");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut stream = bounded_within(stream, GUARD);
            let connect = read_head(&mut stream);
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .expect("answer");
            let request = read_head(&mut stream);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("answer");
            (connect, request)
        })
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

fn read_head(stream: &mut Bounded<std::net::TcpStream>) -> String {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// Every file under `dir`, recursively, with its bytes.
fn files(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            files(&path, out);
        } else if kind.is_file()
            && let Ok(bytes) = fs::read(&path)
        {
            out.push((path, bytes));
        }
    }
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Through the proxy: `requests send` asks the proxy for the checked
/// address by `CONNECT`, with teapot's credentials, which reach the proxy
/// only; `pass show` and `pass check` say a proxy is in use and what playpen
/// can see; the credential is in no file teapot wrote (logs, the project
/// database with its audit events, `config.toml`) and in no output.
#[test]
fn a_send_goes_through_the_proxy_and_the_credential_is_never_written() {
    let w = World::new(true);
    let mode = w.mode();
    let (exit, value, printed) = w.start(&["--mode", &mode]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(!printed.contains(MARKER), "{printed}");
    let (exit, value, _) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let proxy = w.serve();
    let url = format!("http://127.0.0.1:{}/hello", w.origin);
    let (exit, value, printed) = w.json(&[
        "requests",
        "send",
        "GET",
        &url,
        "--header",
        "Proxy-Authorization: Basic Y2xpZW50OnNlY3JldA==",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(!printed.contains(MARKER), "{printed}");
    assert!(!printed.contains(&marker_basic()), "{printed}");
    let (connect, request) = proxy.join().expect("proxy");
    assert!(
        connect.starts_with(&format!(
            "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n",
            w.origin
        )),
        "{connect}"
    );
    assert!(
        connect.contains(&format!("Proxy-Authorization: Basic {}", marker_basic())),
        "{connect}"
    );
    assert!(!connect.contains("Y2xpZW50OnNlY3JldA=="), "{connect}");
    // Inside the tunnel, the origin sees neither credential.
    assert!(request.starts_with("GET /hello HTTP/1.1\r\n"), "{request}");
    let lower = request.to_ascii_lowercase();
    assert!(!lower.contains("proxy-authorization"), "{request}");

    // `pass show` and `pass check` name the proxy and what playpen sees.
    let (exit, value, printed) = w.json(&["pass", "show"]);
    assert_eq!(exit, 0, "{value:#}");
    let info = &value["pass"]["upstream_proxy"];
    assert_eq!(
        info["proxy"],
        format!("http://127.0.0.1:{}", w.proxy_port),
        "{value:#}"
    );
    assert_eq!(info["usable"], true, "{value:#}");
    assert_eq!(info["credentials"], true, "{value:#}");
    assert!(
        info["not_checked"]
            .as_str()
            .is_some_and(|t| t.contains("playpen sees only connections to the proxy")),
        "{value:#}"
    );
    assert!(printed.contains("upstream-proxy"), "{printed}");
    assert!(!printed.contains(MARKER), "{printed}");
    let target = format!("127.0.0.1:{}", w.origin);
    let (exit, value, printed) = w.json(&["pass", "check", &target]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["check"]["via_proxy"]["usable"], true, "{value:#}");
    assert!(!printed.contains(MARKER), "{printed}");

    let (exit, value, printed) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(printed.contains(&mode), "{printed}");
    assert!(!printed.contains(MARKER), "{printed}");

    // Stop, so every log and the database are flushed, then look at every
    // file teapot wrote.
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let mut all = Vec::new();
    files(w.root(), &mut all);
    assert!(
        all.iter().any(|(p, _)| p.ends_with("project.db")),
        "the project database is among the files checked"
    );
    for (path, bytes) in &all {
        assert!(
            !contains(bytes, MARKER),
            "{} holds the credential",
            path.display()
        );
        assert!(
            !contains(bytes, &marker_basic()),
            "{} holds the credential in base64",
            path.display()
        );
    }
}

/// A proxy whose address the pass does not list stops the start (exit 4)
/// with the fix, before anything is listened on; `pass check` agrees, and
/// so does the same mode from `config.toml`.
#[test]
fn a_proxy_off_the_pass_stops_the_start_and_pass_check_agrees() {
    let w = World::new(false);
    let mode = w.mode();
    let (exit, value, printed) = w.start(&["--mode", &mode]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "upstream-proxy-not-permitted",
        "{value:#}"
    );
    let fix = value["error"]["fix"].as_str().expect("fix");
    assert!(
        fix.contains("add the proxy's address and port to the pass"),
        "{fix}"
    );
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains(&format!(
            "127.0.0.1:{} refused (port-not-listed)",
            w.proxy_port
        )),
        "{message}"
    );
    assert!(!printed.contains(MARKER), "{printed}");

    let (exit, value, _) = w.json(&["config", "set", "proxy.mode", &mode]);
    assert_eq!(exit, 0, "{value:#}");
    let pass = w.pass_path().to_string_lossy().into_owned();
    let (exit, value, _) = w.json(&["pass", "attach", &pass]);
    assert_eq!(exit, 0, "{value:#}");
    let target = format!("127.0.0.1:{}", w.origin);
    let (exit, value, _) = w.json(&["pass", "check", &target]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "upstream-proxy-not-permitted",
        "{value:#}"
    );
    let (exit, value, _) = w.json(&["pass", "show"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["pass"]["upstream_proxy"]["usable"], false,
        "{value:#}"
    );
    let (exit, value, _) = w.start(&[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "upstream-proxy-not-permitted",
        "{value:#}"
    );
}

/// A proxy that is teapot's own listener would send every connection back
/// into teapot: refused.
///
/// teapot must bind the port itself, so the test cannot hold it: between the
/// moment the test frees it and the moment the engine binds it, another
/// process (a parallel check) can take it, and the engine then stops with
/// "address is in use" before the loop is looked at (bn-hz30). That start
/// attempt says nothing about the loop, so the test tries again on a new
/// port, and only that failure is retried: any other answer is the answer.
#[test]
fn a_proxy_that_is_teapots_own_listener_is_refused() {
    const ATTEMPTS: usize = 16;
    let w = World::new(true);
    let pass = w.pass_path().to_string_lossy().into_owned();
    let mut lost = Vec::new();
    for _ in 0..ATTEMPTS {
        // The port must be free for teapot to listen on it.
        let free = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = free.local_addr().expect("addr").port();
        drop(free);
        w.write_pass(&[w.origin, port]);
        let listen_free = format!("127.0.0.1:{port}");
        let mode = format!("upstream:http://{listen_free}");
        let (exit, value, _) = w.json(&[
            "proxy",
            "start",
            "--detach",
            "--no-enforce",
            "--listen",
            &listen_free,
            "--pass",
            &pass,
            "--mode",
            &mode,
        ]);
        if lost_the_port(&value) {
            lost.push(port);
            continue;
        }
        assert_ne!(exit, 0, "{value:#}");
        assert_eq!(value["error"]["reason"], "upstream-proxy-loop", "{value:#}");
        return; // skip-guard: the test's own end, after its checks
    }
    panic!("another process took the port on each of {ATTEMPTS} tries: {lost:?}");
}

/// True when a `proxy start --detach` envelope says the engine could not
/// bind the port it was given because it is in use.
fn lost_the_port(value: &Value) -> bool {
    value["error"]["reason"] == "engine-start-failed"
        && value["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("\"reason\":\"listen-failed\""))
}

/// A user name or password in the proxy URL is refused, with the fix
/// (the environment variable), and never echoed back.
#[test]
fn a_credential_in_the_proxy_url_is_refused_and_never_echoed() {
    let w = World::new(true);
    let secret = "url-secret-24i0";
    let mode = format!("upstream:http://tester:{secret}@127.0.0.1:{}", w.proxy_port);
    let (exit, value, printed) = w.start(&["--mode", &mode]);
    assert_ne!(exit, 0, "{value:#}");
    assert!(!printed.contains(secret), "{printed}");
    assert!(printed.contains("TEAPOT_UPSTREAM_PROXY_AUTH"), "{printed}");

    let (exit, value, printed) = w.json(&["config", "set", "proxy.mode", &mode]);
    assert_ne!(exit, 0, "{value:#}");
    assert!(!printed.contains(secret), "{printed}");
    let mut all = Vec::new();
    files(w.root(), &mut all);
    for (path, bytes) in &all {
        assert!(
            !contains(bytes, secret),
            "{} holds the secret",
            path.display()
        );
    }
}

#[test]
fn proxy_credentials_that_are_not_user_colon_password_are_refused_without_their_value() {
    let w = World::new(true);
    let mode = w.mode();
    let pass = w.pass_path().to_string_lossy().into_owned();
    let out = w
        .command(&[
            "proxy",
            "start",
            "--detach",
            "--no-enforce",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
            "--mode",
            &mode,
            "--json",
        ])
        .env("TEAPOT_UPSTREAM_PROXY_AUTH", "no-colon-secret-24i0")
        .output()
        .expect("teapot runs");
    let printed = format!("{}{}", stdout(&out), stderr(&out));
    assert_ne!(code(&out), 0, "{printed}");
    assert!(printed.contains("upstream-proxy-auth-invalid"), "{printed}");
    assert!(!printed.contains("no-colon-secret-24i0"), "{printed}");
}
