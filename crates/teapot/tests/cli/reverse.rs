//! CLI tests of reverse mode. Owner: bn-arg6 (M4, notes/m4-layout.md).
//!
//! The built binary, private HOME and XDG directories in a temporary
//! directory, the testbed as the target, loopback only. Nothing here asserts
//! a wall-clock duration; every wait has a hang guard of at least 30 s.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_store::project::ProjectDir;
use teapot_testbed::endpoints::plain::HELLO;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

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
        Self { tmp }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env("XDG_CONFIG_HOME", self.root().join("config"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .current_dir(self.root())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// Runs `args`, killing it after [`GUARD`] (a foreground engine that
    /// should have refused to start must not hang the test).
    fn run(&self, args: &[&str]) -> Output {
        let mut child = self.command(args).spawn().expect("teapot runs");
        let began = Instant::now();
        while child.try_wait().expect("wait").is_none() {
            if began.elapsed() > GUARD {
                let _ = child.kill();
                let out = child.wait_with_output().expect("output");
                panic!(
                    "teapot {args:?} did not end: {}{}",
                    stdout(&out),
                    stderr(&out)
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        child.wait_with_output().expect("output")
    }

    /// `--json`: the exit code and the last JSON line of stdout (exit 0) or
    /// stderr.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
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
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    /// A pass valid now for `127.0.0.1` on `port` only.
    fn write_pass(&self, port: u16) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-reverse-cli\"\nname = \"teapot reverse mode cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-arg6\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"other\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {port}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn leftovers(&self) -> Vec<String> {
        let needle = self.root().to_string_lossy().into_owned();
        let me = std::process::id().to_string();
        let mut out = Vec::new();
        for entry in fs::read_dir("/proc").expect("proc").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.bytes().all(|b| b.is_ascii_digit()) || name == me {
                continue;
            }
            let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let line = String::from_utf8_lossy(&raw).replace('\0', " ");
            if line.contains(&needle) && !line.trim().is_empty() {
                out.push(format!("{name}: {line}"));
            }
        }
        out
    }

    /// Stops the engine and waits until nothing of this test is left.
    fn finish(&self) {
        let (exit, value) = self.json(&["proxy", "stop"]);
        assert_eq!(exit, 0, "{value:#}");
        let began = Instant::now();
        while !self.leftovers().is_empty() {
            assert!(began.elapsed() < GUARD, "{:?}", self.leftovers());
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort after a failed assertion: nothing outlives the test.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        for line in self.leftovers() {
            if let Some(pid) = line.split(':').next() {
                let _ = Command::new("kill").args(["-KILL", pid]).status();
            }
        }
    }
}

/// Sends `request` to `listener` and reads the whole reply.
fn send(listener: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(listener).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    stream.write_all(request.as_bytes()).expect("write");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

/// `(host, port, path, status, state)` of every stored flow.
type Row = (String, i64, String, i64, String);

fn flows(dir: &ProjectDir) -> Vec<Row> {
    let conn = teapot_store::open::open_read(dir).expect("open");
    let mut stmt = conn
        .prepare(
            "SELECT coalesce(host,''), coalesce(port,0), coalesce(path,''), coalesce(status,0), \
             state FROM flows ORDER BY id",
        )
        .expect("prepare");
    stmt.query_map((), |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    })
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

/// curl, when installed: `GET http://<listener>/hello` with a `Host` of
/// another name, straight to the listener (no proxy).
fn curl(listener: &str) -> Option<String> {
    let out = Command::new("curl")
        .args([
            "-sS",
            "--fail",
            "--max-time",
            "30",
            "--noproxy",
            "*",
            "-H",
            "Host: elsewhere.example.test",
        ])
        .arg(format!("http://{listener}/hello"))
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(out) => {
            assert!(
                out.status.success(),
                "curl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            Some(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        Err(e) => {
            eprintln!("curl is not installed ({e}); the request is sent by the test instead");
            None
        }
    }
}

#[test]
fn curl_through_a_reverse_listener_reaches_the_testbed_and_is_captured() {
    let testbed = Testbed::start().expect("testbed");
    let origin: SocketAddr = testbed.http_addr();
    let world = World::new();
    let mode = format!("reverse:http://{origin}");
    let (exit, value) = world.json(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--mode",
        &mode,
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let engine = &value["proxy"]["engine"];
    let shown = engine["mode"].as_str().expect("mode");
    assert!(shown.starts_with(&mode), "{shown}");
    let listener = engine["listener"].as_str().expect("listener").to_owned();
    let (exit, status) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["proxy"]["engine"]["mode"], shown);

    // curl (or the test itself) to the listener: the testbed answers.
    let body = curl(&listener).unwrap_or_else(|| {
        let reply = send(
            &listener,
            "GET /hello HTTP/1.1\r\nHost: elsewhere.example.test\r\nConnection: close\r\n\r\n",
        );
        reply
            .split("\r\n\r\n")
            .nth(1)
            .unwrap_or_default()
            .to_owned()
    });
    assert_eq!(body.as_bytes(), HELLO);
    // A forward-proxy request is refused, and nothing reaches the testbed.
    let refused = send(
        &listener,
        "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n",
    );
    assert!(refused.starts_with("HTTP/1.1 400 "), "{refused}");
    assert!(refused.contains("not a forward proxy"), "{refused}");
    world.finish();

    let rows = flows(&ProjectDir::new(world.project()));
    let hello: Vec<&Row> = rows.iter().filter(|r| r.2 == "/hello").collect();
    assert_eq!(hello.len(), 1, "{rows:?}");
    assert_eq!(
        hello[0],
        &(
            "127.0.0.1".to_owned(),
            i64::from(origin.port()),
            "/hello".to_owned(),
            200,
            "complete".to_owned()
        )
    );
    assert!(rows.iter().any(|r| r.4 == "error" && r.3 == 0), "{rows:?}");
    testbed.shutdown();
}

#[test]
fn keep_host_without_a_reverse_mode_is_a_usage_error() {
    let world = World::new();
    let (exit, value) = world.json(&["proxy", "start", "--keep-host"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "keep-host-without-reverse",
        "{value:#}"
    );
    let fix = value["error"]["fix"].as_str().expect("fix");
    assert!(fix.contains("--mode reverse:"), "{fix}");
    assert!(world.leftovers().is_empty(), "{:?}", world.leftovers());
}

#[test]
fn a_reverse_target_the_pass_does_not_list_stops_the_start_before_anything_binds() {
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let world = World::new();
    // The pass lists another port of the address.
    world.write_pass(origin.port().wrapping_add(1).max(1));
    let pass = world.pass_path().to_string_lossy().into_owned();
    let mode = format!("reverse:http://{origin}");
    // In the foreground: the refusal is the command's own, and no engine
    // runs to be stopped.
    let (exit, value) = world.json(&[
        "proxy",
        "start",
        "--listen",
        "127.0.0.1:0",
        "--pass",
        &pass,
        "--mode",
        &mode,
    ]);
    assert_ne!(exit, 0, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "reverse-target-not-permitted",
        "{value:#}"
    );
    let message = value["error"]["message"].as_str().expect("message");
    assert!(message.contains(&origin.to_string()), "{message}");
    assert!(
        value["error"]["fix"]
            .as_str()
            .expect("fix")
            .contains("teapot pass show"),
        "{value:#}"
    );
    assert!(world.leftovers().is_empty(), "{:?}", world.leftovers());
    testbed.shutdown();
}
