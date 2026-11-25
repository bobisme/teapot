//! CLI tests of `teapot stop` and `teapot resume` (bn-1ih): the built
//! binary, real engines on loopback, a private HOME and XDG directories in a
//! temporary directory, a real pass file the test edits as the owner would.
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Each test stops its engine and checks that no
//! process it started is left.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_store::project::ProjectDir;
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
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope (stdout on
    /// success, stderr otherwise).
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

    /// Writes the pass file as the owner would.
    fn write_pass(&self, revoked: bool, valid_until: OffsetDateTime) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let text = format!(
            "format = 1\nid = \"teapot-stop-cli\"\nname = \"teapot stop cli tests\"\n\n[approval]\n\
             owner = \"teapot tests\"\nreference = \"bn-1ih\"\noperator = \"teapot tests\"\n\
             valid_from = {}\nvalid_until = {}\nrevoked = {revoked}\n\n\
             [[destination]]\nlabel = \"doc\"\naddress = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 80\n",
            stamp(OffsetDateTime::now_utc() - time::Duration::hours(1)),
            stamp(valid_until),
        );
        let path = self.pass_path();
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, text).expect("pass");
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::rename(&tmp, &path).expect("rename");
    }

    /// `proxy start --detach` on a free loopback port with `extra` flags.
    fn start(&self, extra: &[&str]) -> Value {
        let mut args = vec!["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"]["engine"].clone()
    }

    /// `health.stop` of `proxy status --json`.
    fn stop_status(&self) -> Value {
        let (exit, value) = self.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"]["health"]["stop"].clone()
    }

    fn wait_latched(&self, reason: &str) -> Value {
        let began = Instant::now();
        loop {
            let stop = self.stop_status();
            if stop["latched"]["reason"] == reason {
                return stop;
            }
            assert!(
                began.elapsed() < GUARD,
                "timed out waiting for a {reason} stop: {stop:#}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_engine(&self) {
        let (exit, value) = self.json(&["proxy", "stop"]);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// The `events` rows, oldest first: `(command, client, exit, reason)`.
    fn audit(&self) -> Vec<(String, String, u8, Option<String>)> {
        let conn = teapot_store::open::open_read(&ProjectDir::new(self.project())).expect("open");
        let mut rows: Vec<_> = teapot_store::audit::recent(&conn, 1000)
            .expect("rows")
            .into_iter()
            .map(|e| (e.at_ns, e.command, e.client, e.exit_code, e.reason))
            .collect();
        rows.sort_by_key(|r| r.0);
        rows.into_iter()
            .map(|(_, a, b, c, d)| (a, b, c, d))
            .collect()
    }

    /// Processes whose command line names this test's directory.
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

    fn assert_no_leftovers(&self) {
        let began = Instant::now();
        while !self.leftovers().is_empty() {
            assert!(began.elapsed() < GUARD, "left: {:?}", self.leftovers());
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort after a failed assertion: stop the engine this test
        // started, then kill only processes that name this test's directory.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        for line in self.leftovers() {
            if let Some(pid) = line.split(':').next() {
                let _ = Command::new("kill").args(["-KILL", pid]).status();
            }
        }
    }
}

fn day() -> OffsetDateTime {
    OffsetDateTime::now_utc() + time::Duration::days(1)
}

#[test]
fn stop_with_nothing_to_stop_exits_0_with_and_without_an_engine() {
    let w = World::new();
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["stop"]["running"], false, "{value:#}");
    assert_eq!(value["stop"]["cancelled"], Value::Array(Vec::new()));
    let (exit, value) = w.json(&["resume"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["resume"]["running"], false);

    w.start(&[]);
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    let stop = &value["stop"];
    assert_eq!(stop["running"], true, "{value:#}");
    assert_eq!(stop["reason"], "operator");
    assert_eq!(stop["generation"], 1);
    assert_eq!(stop["cancelled"], Value::Array(Vec::new()));
    assert_eq!(stop["latched"], Value::Null);
    // `proxy status` shows it; nothing is latched.
    let status = w.stop_status();
    assert_eq!(status["latched"], Value::Null, "{status:#}");
    assert_eq!(status["generation"], 1);
    assert_eq!(status["history"][0]["reason"], "operator", "{status:#}");
    // Text output works too.
    let out = w.run(&["stop"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    w.stop_engine();
    let audit = w.audit();
    let stops: Vec<_> = audit.iter().filter(|r| r.0 == "stop").collect();
    assert!(
        stops
            .iter()
            .any(|r| r.1 == "engine" && r.3.as_deref() == Some("operator")),
        "{audit:#?}"
    );
    assert!(stops.iter().any(|r| r.1 == "cli" && r.2 == 0), "{audit:#?}");
    w.assert_no_leftovers();
}

/// One HTTP origin on loopback that answers every request `200 ok`.
fn origin() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(GUARD));
            let mut buf = [0_u8; 4096];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        }
    });
    (addr, handle)
}

fn get_via(proxy: &str, origin: std::net::SocketAddr) -> String {
    let mut s = TcpStream::connect(proxy).expect("proxy");
    s.set_read_timeout(Some(GUARD)).expect("timeout");
    write!(
        s,
        "GET http://{origin}/ HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
    )
    .expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn after_an_operator_stop_relayed_traffic_flows_and_commands_need_no_resume() {
    let w = World::new();
    let engine = w.start(&[]);
    let proxy = engine["listener"].as_str().expect("listener").to_owned();
    let (addr, origin) = origin();
    let before = get_via(&proxy, addr);
    assert!(before.starts_with("HTTP/1.1 200"), "{before}");
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    let after = get_via(&proxy, addr);
    assert!(
        after.starts_with("HTTP/1.1 200"),
        "relayed after the stop: {after}"
    );
    origin.join().expect("origin");
    // A new command is accepted at once, without `resume`.
    let (exit, value) = w.json(&["flows", "list"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json(&["resume"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["resume"]["lifted"],
        Value::Null,
        "nothing latched: {value:#}"
    );
    w.stop_engine();
    w.assert_no_leftovers();
}

#[test]
fn a_revoked_pass_latches_resume_refuses_until_lifted_even_while_locked() {
    let w = World::new();
    w.write_pass(false, day());
    let pass = w.pass_path().to_string_lossy().into_owned();
    w.start(&["--pass", &pass, "--lock-policy"]);
    // The owner revokes the approval.
    w.write_pass(true, day());
    let stop = w.wait_latched("pass-revoked");
    assert_eq!(stop["latched"]["resumable"], true, "{stop:#}");
    assert_eq!(stop["history"][0]["reason"], "pass-revoked", "{stop:#}");
    // Refused while still revoked, with the reason; the stop stays.
    let (exit, value) = w.json(&["resume"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "pass-revoked", "{value:#}");
    assert!(
        value["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.contains("teapot resume")),
        "{value:#}"
    );
    assert_eq!(w.stop_status()["latched"]["reason"], "pass-revoked");
    // An operator stop while latched says so and changes nothing latched.
    let (exit, value) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["stop"]["latched"]["reason"], "pass-revoked",
        "{value:#}"
    );
    // The owner lifts it: resume works with no restart, while locked.
    w.write_pass(false, day());
    let (exit, value) = w.json(&["resume"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["resume"]["lifted"]["reason"], "pass-revoked",
        "{value:#}"
    );
    assert_eq!(w.stop_status()["latched"], Value::Null);
    w.stop_engine();
    let audit = w.audit();
    let wanted = [
        ("stop", "engine", 4, Some("pass-revoked")),
        ("resume", "cli", 4, Some("pass-revoked")),
        ("stop", "engine", 0, Some("operator")),
        ("resume", "cli", 0, None),
    ];
    let mut at = 0;
    for want in wanted {
        let found = audit[at..]
            .iter()
            .position(|r| {
                r.0 == want.0 && r.1 == want.1 && r.2 == want.2 && r.3.as_deref() == want.3
            })
            .unwrap_or_else(|| panic!("no {want:?} after row {at} in {audit:#?}"));
        at += found + 1;
    }
    w.assert_no_leftovers();
}

#[test]
fn a_stop_at_the_end_of_the_window_cannot_be_resumed_with_a_later_valid_until() {
    let w = World::new();
    // Ends a few seconds from now (whole seconds: the file has no
    // fractions).
    w.write_pass(
        false,
        OffsetDateTime::now_utc() + time::Duration::seconds(4),
    );
    let pass = w.pass_path().to_string_lossy().into_owned();
    w.start(&["--pass", &pass]);
    let stop = w.wait_latched("pass-expired");
    assert_eq!(stop["latched"]["resumable"], false, "{stop:#}");
    // The owner moves the end later: ignored until the engine starts again.
    w.write_pass(false, day());
    let (exit, value) = w.json(&["resume"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "pass-expired", "{value:#}");
    assert_eq!(w.stop_status()["latched"]["reason"], "pass-expired");
    w.stop_engine();
    let audit = w.audit();
    assert!(
        audit
            .iter()
            .any(|r| r.0 == "stop" && r.1 == "engine" && r.3.as_deref() == Some("pass-expired")),
        "{audit:#?}"
    );
    w.assert_no_leftovers();
}

/// Replaces what changes between runs: the test's directory, timestamps
/// (`2026-11-20T10:00:00Z` and the rest of the stamp) and stop generations.
fn steady(root: &Path, text: &str) -> String {
    const KEYS: [&str; 2] = ["\"generation\":", "generation  "];
    let text = crate::test_support::normalize_temp_path(text, root, "<root>");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(c) = rest.chars().next() {
        let b = rest.as_bytes();
        let stamp = b.len() >= 19
            && b[..4].iter().all(u8::is_ascii_digit)
            && b[4] == b'-'
            && b[10] == b'T'
            && b[13] == b':';
        if stamp && let Some(tail) = rest.get(19..) {
            out.push_str("<time>");
            rest = &tail[tail.find([' ', '"', ',', '\n', ')']).unwrap_or(tail.len())..];
        } else if let Some(key) = KEYS.into_iter().find(|k| rest.starts_with(k)) {
            out.push_str(key);
            out.push_str("<n>");
            rest = rest[key.len()..].trim_start_matches(|d: char| d.is_ascii_digit());
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// bn-1mg (from bn-1c0): the text and JSON of `stop` and `resume` against a
/// live latched pass stop, then after the owner lifts it, as an agent or a
/// person reads them.
#[test]
fn stop_and_resume_output_against_a_latched_pass_stop() {
    let w = World::new();
    w.write_pass(false, day());
    let pass = w.pass_path().to_string_lossy().into_owned();
    w.start(&["--pass", &pass]);
    w.write_pass(true, day());
    w.wait_latched("pass-revoked");
    let (exit, stopped) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    let warning = &stopped["advice"][0];
    assert_eq!(warning["type"], "pass-stop-latched", "{stopped:#}");
    assert!(warning.get("command").is_none(), "{warning:#}");
    let recovery = format!(
        "once the owner restores approval, run `teapot resume --project {}`",
        crate::test_support::canonical_path(&w.project()).display(),
    );
    assert_eq!(stopped["stop"]["latched"]["fix"], recovery, "{stopped:#}");
    let (exit, refused) = w.json(&["resume"]);
    assert_eq!(exit, 4, "{refused:#}");
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(!message.contains("fix:"), "{refused:#}");
    assert_eq!(refused["error"]["reason"], "pass-revoked", "{refused:#}");
    assert_eq!(refused["error"]["fix"], recovery, "{refused:#}");
    let shown = |args: &[&str]| {
        let out = w.run(args);
        format!(
            "$ teapot {}\nexit {}\n--- stdout\n{}--- stderr\n{}",
            args.join(" "),
            code(&out),
            stdout(&out),
            stderr(&out)
        )
    };
    let latched = [
        shown(&["stop"]),
        shown(&["stop", "--json"]),
        shown(&["resume"]),
        shown(&["resume", "--json"]),
    ]
    .join("\n");
    insta::assert_snapshot!("stop-resume-latched", steady(w.root(), &latched));
    w.write_pass(false, day());
    let text = shown(&["resume"]);
    // Latched again, so the JSON form lifts a stop too; then nothing is left.
    w.write_pass(true, day());
    w.wait_latched("pass-revoked");
    w.write_pass(false, day());
    let lifted = [
        text,
        shown(&["resume", "--json"]),
        shown(&["resume", "--json"]),
    ]
    .join("\n");
    insta::assert_snapshot!("stop-resume-lifted", steady(w.root(), &lifted));
    w.stop_engine();
    w.assert_no_leftovers();
}
