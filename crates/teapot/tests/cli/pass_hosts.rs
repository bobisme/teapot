//! Process tests of `pass` and `hosts` (bn-2sh): the built binary with no
//! engine, a project and a pass in a temporary directory. Text and JSON
//! output, exit codes, and what is written to `config.toml`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

const PASS: &str = r#"format = 1
id = "proc-1"
name = "process tests"

[approval]
owner = "Owner Ltd"
reference = "SOW-9"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]
names = ["app.example.test", "xn--bcher-kva.test"]

[[destination]]
label = "plain"
address = "192.0.2.20"
protocol = "tcp"
ports = [80]
"#;

struct Setup {
    tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        let setup = Self { tmp, dir };
        let out = setup.run(&["projects", "init"], &["--json"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        setup
    }

    /// Runs the binary against the project, with `extra` global flags.
    fn run(&self, args: &[&str], extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&self.dir)
            .args(extra)
            .env("HOME", self.tmp.path())
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env("TERM", "xterm")
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    fn json(&self, args: &[&str]) -> Output {
        self.run(args, &["--json"])
    }

    fn pass_file(&self) -> PathBuf {
        let path = self.tmp.path().join("engagement.pass.toml");
        std::fs::write(&path, PASS).expect("pass");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        path
    }

    fn attach(&self) -> PathBuf {
        let file = self.pass_file();
        let out = self.json(&["pass", "attach", &file.to_string_lossy()]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        file
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.dir.join(".teapot/config.toml")).expect("config")
    }
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn json(out: &Output) -> Value {
    parse(&stdout(out))
}

fn error(out: &Output) -> Value {
    parse(&stderr(out))["error"].clone()
}

#[test]
fn attach_show_check_detach() {
    let s = Setup::new();
    let file = s.attach();
    assert!(
        s.config().contains("engagement.pass.toml"),
        "{}",
        s.config()
    );

    let out = s.json(&["pass", "show"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let shown = json(&out);
    let pass = &shown["pass"];
    assert_eq!(pass["state"], "bound");
    assert_eq!(pass["owner"], "Owner Ltd");
    assert_eq!(pass["window"], "valid");
    assert_eq!(pass["enforcement"]["on"], false);
    assert!(
        pass["enforcement"]["why"]
            .as_str()
            .is_some_and(|w| !w.is_empty())
    );
    assert_eq!(pass["enforcement"]["playpen_enforces_names"], false);
    assert_eq!(pass["lock"]["locked"], false);
    assert_eq!(pass["destinations"][0]["name_rules"], "pass");
    assert_eq!(pass["destinations"][1]["name_rules"], "scope");

    let out = s.json(&["pass", "check", "192.0.2.20:80"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(json(&out)["check"]["verdict"], "allowed");

    // Level 2: not without --yes, off a terminal.
    let out = s.json(&["pass", "detach"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(s.config().contains("engagement.pass.toml"));
    let out = s.run(&["pass", "detach", "--yes"], &["--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        json(&out)["detached"]["previous"],
        file.to_string_lossy().as_ref()
    );
    assert!(!s.config().contains("engagement.pass.toml"));
}

#[test]
fn a_refused_check_is_exit_4_with_the_address_the_rule_and_the_fix() {
    let s = Setup::new();
    s.attach();
    let out = s.json(&["pass", "check", "192.0.2.99:443"]);
    assert_eq!(code(&out), 4, "{}", stdout(&out));
    let err = error(&out);
    assert_eq!(err["code"], 4);
    assert_eq!(err["reason"], "address-not-listed");
    assert!(
        err["message"]
            .as_str()
            .is_some_and(|m| m.contains("192.0.2.99:443 refused (address-not-listed)")),
        "{err}"
    );
    assert!(err["fix"].is_string());

    // The port, and the address alone on a destination that lists names.
    let out = s.json(&["pass", "check", "192.0.2.20:81"]);
    assert_eq!(
        (code(&out), error(&out)["reason"].clone()),
        (4, Value::from("port-not-listed"))
    );
    let out = s.json(&["pass", "check", "192.0.2.10:443"]);
    assert_eq!(
        (code(&out), error(&out)["reason"].clone()),
        (4, Value::from("name-required"))
    );

    // In text the refusal is on stderr with the fix, and nothing on stdout.
    let out = s.run(&["pass", "check", "192.0.2.99:443"], &["--format", "text"]);
    assert_eq!(code(&out), 4);
    assert_eq!(stdout(&out), "");
    let text = stderr(&out);
    assert!(text.contains("address-not-listed"), "{text}");
    assert!(text.contains("Fix:"), "{text}");
}

#[test]
fn an_unlisted_name_and_the_gates_spellings() {
    let s = Setup::new();
    s.attach();
    for pin in [
        "app.example.test=192.0.2.10",
        "other.example.test=192.0.2.10",
        "bücher.test=192.0.2.10",
    ] {
        let out = s.json(&["hosts", "add", pin]);
        assert_eq!(code(&out), 0, "{pin}: {}", stderr(&out));
    }
    let out = s.json(&["pass", "check", "other.example.test:443"]);
    assert_eq!(code(&out), 4);
    let err = error(&out);
    assert_eq!(err["reason"], "name-not-listed");
    assert!(
        err["message"]
            .as_str()
            .is_some_and(|m| m.contains("for other.example.test")),
        "{err}"
    );

    for spelling in [
        "app.example.test:443",
        "https://APP.Example.TEST./login",
        "HTTPS://app.example.test",
        "https://bücher.test",
        "https://BÜCHER.TEST.:443",
    ] {
        let out = s.json(&["pass", "check", spelling]);
        assert_eq!(code(&out), 0, "{spelling}: {}", stderr(&out));
        assert_eq!(json(&out)["check"]["resolved_by"], "pinned", "{spelling}");
    }
}

#[test]
fn text_output_is_one_key_per_line_with_the_names_statement() {
    let s = Setup::new();
    s.attach();
    let out = s.run(&["pass", "show"], &["--format", "text"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.lines()
            .any(|l| l.starts_with("state") && l.contains("bound")),
        "{text}"
    );
    assert!(text.contains("playpen does not enforce"), "{text}");
    assert!(text.contains("Next: teapot pass check"), "{text}");
    // No pass: the same command says so.
    let s = Setup::new();
    let out = s.run(&["pass", "show"], &["--format", "text"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("unbound"), "{}", stdout(&out));
}

#[test]
fn a_pass_that_does_not_load_is_not_attached() {
    let s = Setup::new();
    let before = s.config();
    let bad = s.tmp.path().join("bad.pass.toml");
    std::fs::write(&bad, "nonsense").expect("write");
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let out = s.json(&["pass", "attach", &bad.to_string_lossy()]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert_eq!(error(&out)["reason"], "pass-invalid");
    assert_eq!(s.config(), before);
    // A relative path is read from the working directory.
    let good = s.pass_file();
    let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args([
            "pass",
            "attach",
            "engagement.pass.toml",
            "--json",
            "--project",
        ])
        .arg(&s.dir)
        .current_dir(good.parent().expect("parent"))
        .env("HOME", s.tmp.path())
        .env_remove("TEAPOT_PASS")
        .output()
        .expect("runs");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        s.config().contains(
            &crate::test_support::canonical_path(&good)
                .to_string_lossy()
                .into_owned()
        ),
        "{}",
        s.config()
    );
}

#[test]
fn hosts_add_list_remove_suggest() {
    let s = Setup::new();
    s.attach();
    let before = s.config();
    let out = s.json(&["hosts", "add", "app.example.test=192.0.2.10"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(json(&out)["pin"]["saved"], true);
    assert!(
        s.config().contains("\"app.example.test\" = \"192.0.2.10\""),
        "{}",
        s.config()
    );
    for line in before.lines().filter(|l| !l.trim().is_empty()) {
        assert!(s.config().contains(line), "{line}: {}", s.config());
    }

    let out = s.run(&["hosts", "list"], &["--format", "text"]);
    assert_eq!(code(&out), 0);
    assert!(
        stdout(&out).contains("app.example.test"),
        "{}",
        stdout(&out)
    );
    let out = s.json(&["hosts", "add", "app.example.test=192.0.2.99"]);
    assert_eq!(code(&out), 1);
    assert_eq!(error(&out)["reason"], "already-pinned");

    let out = s.json(&["hosts", "remove", "app.example.test"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let out = s.json(&["hosts", "remove", "app.example.test"]);
    assert_eq!(code(&out), 1);
    assert_eq!(error(&out)["reason"], "not-pinned");
    assert!(!s.config().contains("app.example.test"));
}

#[test]
fn suggest_needs_a_pass() {
    let s = Setup::new();
    let out = s.json(&["hosts", "suggest"]);
    assert_eq!(code(&out), 1);
    assert_eq!(error(&out)["reason"], "no-pass");
}
