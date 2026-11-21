//! CLI tests of `--mode` and `proxy.mode` (parsing, status, doctor). Owner:
//! bn-ouw4 (M4, notes/m4-layout.md).
//!
//! The built binary, private HOME and XDG directories in a temporary
//! directory, loopback only. Nothing here asserts a wall-clock duration;
//! every wait has a hang guard of at least 30 s.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// What the three words that name a mode in a message look like.
const FORMS: &[&str] = &["regular", "reverse:", "upstream:"];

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

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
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
            .output()
            .expect("teapot runs")
    }

    /// `--json`: the exit code and the parsed last JSON line of stdout (exit
    /// 0) or stderr.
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

    fn config(&self, text: &str) {
        let store = self.project().join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(store.join("config.toml"), text).expect("config");
    }

    fn start_detached(&self, extra: &[&str]) -> Value {
        let mut args = vec!["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"]["engine"].clone()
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
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
        for line in self.leftovers() {
            if let Some(pid) = line.split(':').next() {
                let _ = Command::new("kill").args(["-KILL", pid]).status();
            }
        }
    }
}

fn assert_lists_the_forms(text: &str) {
    for form in FORMS {
        assert!(text.contains(form), "no {form} in: {text}");
    }
}

#[test]
fn an_unknown_mode_word_is_exit_1_and_lists_the_valid_forms() {
    let world = World::new();
    let out = world.run(&["proxy", "start", "--mode", "sideways"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert_lists_the_forms(&stderr(&out));
    assert!(stderr(&out).contains("sideways"), "{}", stderr(&out));
    let (exit, value) = world.json(&["proxy", "start", "--mode", "sideways"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "invalid-mode", "{value:#}");
    assert_eq!(world.leftovers().len(), 0, "{:?}", world.leftovers());
}

#[test]
fn a_malformed_mode_url_names_the_form_expected() {
    let world = World::new();
    for (mode, says) in [
        ("reverse", "reverse needs a URL"),
        ("reverse:ftp://t", "http or https"),
        ("reverse:https://t/app", "has a path"),
        ("upstream:https://corp:3128", "takes a http URL"),
        ("regular:x", "regular takes no URL"),
    ] {
        let out = world.run(&["proxy", "start", "--mode", mode]);
        assert_eq!(code(&out), 1, "{mode}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{mode}: {}", stderr(&out));
    }
    assert_eq!(world.leftovers().len(), 0, "{:?}", world.leftovers());
}

#[test]
fn a_mode_nothing_serves_yet_is_refused_in_plain_words_before_anything_starts() {
    let world = World::new();
    for args in [
        &[
            "proxy",
            "start",
            "--mode",
            "reverse:https://target.example.test",
        ][..],
        &[
            "proxy",
            "start",
            "--detach",
            "--mode",
            "upstream:http://corp:3128",
        ][..],
    ] {
        let (exit, value) = world.json(args);
        assert_eq!(exit, 1, "{value:#}");
        assert_eq!(value["error"]["reason"], "mode-not-built", "{value:#}");
        let text = value["error"]["message"].as_str().expect("message");
        assert!(text.contains("not available yet"), "{text}");
        assert!(!text.contains("bn-"), "{text}");
        // The fix may carry the `--project` the command was given.
        let fix = value["error"]["fix"].as_str().expect("fix");
        assert!(
            fix.starts_with("teapot proxy start --mode regular"),
            "{fix}"
        );
    }
    // The same through `[proxy] mode`.
    world.config("[proxy]\nmode = \"reverse:https://target.example.test\"\n");
    let (exit, value) = world.json(&["proxy", "start", "--detach"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "mode-not-built", "{value:#}");
    // And `--mode regular` over the file's mode serves.
    let engine = world.start_detached(&["--mode", "regular"]);
    assert_eq!(engine["mode"], "regular");
    world.finish();
}

#[test]
fn config_keys_lists_the_mode_and_config_refuses_a_bad_one() {
    let world = World::new();
    let (exit, value) = world.json(&["config", "keys", "proxy"]);
    assert_eq!(exit, 0, "{value:#}");
    let text = value.to_string();
    assert!(text.contains("proxy.mode"), "{text}");
    assert!(text.contains("regular"), "{text}");

    world.start_detached(&[]);
    world.finish();
    world.config("[proxy]\nmode = \"sideways\"\n");
    let out = world.run(&["proxy", "start", "--detach"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("mode"), "{}", stderr(&out));
    assert_lists_the_forms(&stderr(&out));

    // A failed check still prints every result, on stdout.
    let out = world.run(&["doctor", "--json"]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let value: Value = serde_json::from_str(stdout(&out).trim()).expect("doctor JSON");
    let config = value["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["id"] == "config"))
        .expect("config check");
    assert_eq!(config["ok"], false, "{config}");
    assert!(config["detail"].as_str().expect("detail").contains("mode"));
}

#[test]
fn doctor_shows_the_listener_mode_the_next_start_will_use() {
    let world = World::new();
    // An engine start makes the project; doctor reads the config of one that
    // exists.
    world.start_detached(&[]);
    world.finish();
    world.config("[proxy]\nmode = \"regular\"\n");
    let (exit, value) = world.json(&["doctor"]);
    let config = value["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["id"] == "config"))
        .unwrap_or_else(|| panic!("no config check in {value:#} (exit {exit})"));
    assert!(
        config["detail"]
            .as_str()
            .expect("detail")
            .contains("listener mode: regular"),
        "{config}"
    );
}

/// One GET through the engine's listener, as the wire carries it.
fn get_through(listener: &str, origin: std::net::SocketAddr, path: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(listener).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    write!(
        stream,
        "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    reply
}

/// The default mode's wire behaviour is what it was before modes existed:
/// an engine started with no mode, with `--mode regular` and with
/// `proxy.mode = "regular"` forwards the same request to the same origin and
/// returns the same status line and body, and `proxy status` names the mode.
#[test]
fn regular_mode_is_the_default_and_its_wire_behaviour_is_unchanged() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let mut replies = Vec::new();
    for (how, config, extra) in [
        ("default", "", &[][..]),
        ("flag", "", &["--mode", "regular"][..]),
        ("config", "[proxy]\nmode = \"regular\"\n", &[][..]),
    ] {
        let world = World::new();
        world.config(config);
        let engine = world.start_detached(extra);
        assert_eq!(engine["mode"], "regular", "{how}");
        let (exit, status) = world.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        assert_eq!(status["proxy"]["engine"]["mode"], "regular", "{how}");

        let listener = engine["listener"].as_str().expect("listener");
        let reply = get_through(listener, origin, "/hello");
        let text = String::from_utf8_lossy(&reply).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "{how}: {text}");
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
        assert!(!body.is_empty(), "{how}: {text}");
        replies.push((text.lines().next().unwrap_or_default().to_owned(), body));
        world.finish();
    }
    assert!(replies.windows(2).all(|w| w[0] == w[1]), "{replies:?}");
    testbed.shutdown();
}

#[test]
fn a_second_start_with_another_mode_is_refused_while_an_engine_runs() {
    let world = World::new();
    let engine = world.start_detached(&[]);
    assert_eq!(engine["mode"], "regular");
    // The same mode, written out, is the engine that already runs.
    let (exit, value) = world.json(&["proxy", "start", "--mode", "regular"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["proxy"]["state"], "already-running", "{value:#}");
    // Another mode needs a restart.
    let (exit, value) = world.json(&["proxy", "start", "--mode", "reverse:https://t.example.test"]);
    assert_ne!(exit, 0, "{value:#}");
    let text = value.to_string();
    assert!(
        text.contains("--mode reverse:https://t.example.test"),
        "{text}"
    );
    assert!(text.contains("regular mode"), "{text}");
    world.finish();
}
