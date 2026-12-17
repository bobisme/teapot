//! CLI tests of `macros list|show|remove` (bn-2mm2, M4, notes/m4-layout.md).
//!
//! Each test makes a project with `projects init`, writes macro files into
//! its `.teapot/macros/` and runs the binary with private XDG directories.
//! Covered: the text and JSON of each command (snapshots); `unverified` in
//! list and show; a broken file is listed and does not fail the list, and
//! `show` of it is the error with the fix; a literal credential value is
//! never printed; hostile names are escaped; `remove` needs `--yes` off a
//! terminal, honours `--dry-run`, and refuses a path, a symbolic link and a
//! directory.

use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_store::export::redact::Redactor;
use teapot_store::macros::{parse, to_file_text, verified_now};
use time::macros::datetime;

use crate::exit_codes::{code, stderr, stdout};

/// A two-step macro: a login that extracts a token, and a purchase that
/// changes state and uses it.
const CHECKOUT: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "https://shop.test/cart"

[[steps.extract]]
name = "csrf"
from = "css_selector"
expr = "input[name=csrf]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "https://shop.test/cart"
headers = [
    ["Cookie", "sid={{session.cookie.sid}}"],
    ["X-Pass", "{{secret:alice.password}}"],
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = { text = "item=7&qty=1&csrf={{csrf}}" }

[[steps.substitute]]
at = "form:csrf"
value = "{{csrf}}"
"#;

const PING: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "https://shop.test/ping"
"#;

/// The marker: a credential value a hostile file holds literally.
const MARKER: &str = "Bearer MARKER-literal-credential-9f3a1c77d2";

struct Fixture {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let fixture = Self { tmp, root };
        let out = fixture.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        fixture
    }

    fn dir(&self) -> PathBuf {
        let dir = self.root.join(".teapot/macros");
        std::fs::create_dir_all(&dir).expect("macros dir");
        dir
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir().join(format!("{name}.toml"));
        std::fs::write(&path, text).expect("macro file");
        path
    }

    /// A macro file with `[verified]` for the macro as it is.
    fn verified(&self, name: &str, text: &str) {
        let mac = parse(name, &PathBuf::from("x.toml"), text, &Redactor::standard())
            .expect("valid")
            .mac;
        let mut mac = mac;
        mac.verified =
            Some(verified_now(&mac, datetime!(2026-11-20 10:00:00 UTC)).expect("digest"));
        self.file(name, &to_file_text(&mac).expect("text"));
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.tmp.path().join("home");
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&self.root)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_RUNTIME_DIR", home.join("run"))
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env_remove("TEAPOT_FORMAT")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    fn redact(&self, text: &str) -> String {
        crate::test_support::normalize_temp_path(text, &self.root, "<project>")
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
        self.redact(&stdout(&out))
    }

    fn json(&self, args: &[&str], want: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let text = self.text(&all, want);
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    /// Everything the command printed, stdout and stderr, redacted.
    fn all_output(&self, args: &[&str]) -> String {
        let out = self.run(args);
        self.redact(&format!("{}{}", stdout(&out), stderr(&out)))
    }
}

fn row<'a>(list: &'a Value, name: &str) -> &'a Value {
    list["macros"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["name"] == name))
        .unwrap_or_else(|| panic!("no row {name}: {list:#}"))
}

#[test]
fn list_says_unverified_and_verified_and_counts_the_steps() {
    let fx = Fixture::new();
    fx.file("checkout", CHECKOUT);
    fx.verified("ping", PING);
    let v = fx.json(&["macros", "list"], 0);
    let c = row(&v, "checkout");
    assert_eq!(c["status"], "unverified");
    assert_eq!(c["steps"], 2);
    assert_eq!(c["state_changing"], 1);
    assert_eq!(c["last_run"], Value::Null);
    assert_eq!(c["error"], Value::Null);
    let p = row(&v, "ping");
    assert_eq!(p["status"], "verified");
    assert_eq!(p["state_changing"], 0);
    let text = fx.text(&["macros", "list"], 0);
    assert!(text.contains("unverified"), "{text}");
    insta::assert_snapshot!("list-text", text);
    insta::assert_json_snapshot!("list-json", v);
}

#[test]
fn a_macro_changed_after_it_was_verified_is_unverified_and_says_why() {
    let fx = Fixture::new();
    fx.verified("ping", PING);
    let changed = std::fs::read_to_string(fx.dir().join("ping.toml"))
        .expect("read")
        .replace("/ping", "/ping2");
    fx.file("ping", &changed);
    let list = fx.json(&["macros", "list"], 0);
    assert_eq!(row(&list, "ping")["status"], "unverified");
    assert_eq!(row(&list, "ping")["verified_cleared"], true);
    let shown = fx.json(&["macros", "show", "ping"], 0);
    assert_eq!(shown["macro"]["status"], "unverified");
    assert_eq!(shown["macro"]["verified_cleared"], true);
    assert!(
        shown["macro"]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("changed since it was verified")),
        "{shown:#}"
    );
}

/// bn-15c9: the verification hint of `macros show` names the one session a
/// macro's secrets belong to, asks to select one when there are several, and
/// says nothing of a session when there is none; no secret value shows.
#[test]
fn show_names_the_session_a_macro_must_be_verified_as() {
    let fx = Fixture::new();
    fx.file("checkout", CHECKOUT);
    fx.file("ping", PING);
    let two = CHECKOUT.replace(
        "{{secret:alice.password}}",
        "{{secret:alice.password}}{{secret:bob.token}}",
    );
    fx.file("pair", &two);
    let reason = |name: &str| {
        let v = fx.json(&["macros", "show", name], 0);
        let reason = v["macro"]["reason"].as_str().expect("reason").to_owned();
        let all = v.to_string();
        assert!(!all.contains("MARKER"), "{all}");
        reason
    };
    let one = reason("checkout");
    assert!(
        one.contains("`teapot macros verify checkout --session alice`"),
        "{one}"
    );
    let many = reason("pair");
    assert!(many.contains("--session SESSION"), "{many}");
    assert!(
        many.contains("alice, bob") && many.contains("select the session"),
        "{many}"
    );
    let none = reason("ping");
    assert_eq!(
        none,
        "never verified; `teapot macros verify ping` runs it and marks it"
    );
    let text = fx.text(&["macros", "show", "checkout"], 0);
    assert!(text.contains("--session alice"), "{text}");
}

#[test]
fn an_empty_project_lists_nothing_and_exits_zero() {
    let fx = Fixture::new();
    let v = fx.json(&["macros", "list"], 0);
    assert_eq!(v["macros"], serde_json::json!([]));
}

#[test]
fn a_broken_file_is_listed_with_its_error_and_the_list_still_succeeds() {
    let fx = Fixture::new();
    fx.file("good", PING);
    fx.file("syntax", "format = 1\n\n[[steps]\n");
    fx.file("unknown", &format!("{PING}\nsurprise = 1\n"));
    fx.file("nosteps", "format = 1\nsteps = []\n");
    let v = fx.json(&["macros", "list"], 0);
    assert_eq!(row(&v, "good")["status"], "unverified");
    let syntax = row(&v, "syntax");
    assert_eq!(syntax["status"], "broken");
    assert_eq!(syntax["reason"], "syntax");
    assert!(syntax["line"].as_u64().is_some_and(|l| l >= 1), "{syntax}");
    assert!(
        syntax["column"].as_u64().is_some_and(|c| c >= 1),
        "{syntax}"
    );
    assert_eq!(syntax["steps"], Value::Null);
    assert_eq!(row(&v, "unknown")["reason"], "syntax");
    assert_eq!(row(&v, "nosteps")["reason"], "invalid");
    let warnings = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "macro-broken")
        .count();
    assert_eq!(warnings, 3, "{v:#}");
    let text = fx.text(&["macros", "list"], 0);
    assert!(text.contains("broken"), "{text}");
    insta::assert_snapshot!("list-broken-text", text);
}

#[test]
fn show_of_a_broken_file_is_the_error_with_the_fix() {
    let fx = Fixture::new();
    fx.file("syntax", "format = 1\n\n[[steps]\n");
    let out = fx.run(&["macros", "show", "syntax", "--json"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("error json");
    assert_eq!(err["error"]["reason"], "macro-broken");
    let message = err["error"]["message"].as_str().expect("message");
    assert!(message.contains("line 3"), "{message}");
    // The CLI adds `--project` to the printed command.
    assert!(
        err["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot macros list")),
        "{err}"
    );
}

#[test]
fn show_of_a_missing_macro_and_of_a_bad_name_name_the_fix() {
    let fx = Fixture::new();
    let out = fx.run(&["macros", "show", "nothing", "--json"]);
    assert_eq!(code(&out), 1);
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
    assert_eq!(err["error"]["reason"], "no-such-macro");
    let out = fx.run(&["macros", "show", "../config", "--json"]);
    assert_eq!(code(&out), 1);
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
    assert_eq!(err["error"]["reason"], "bad-macro-name");
}

#[test]
fn show_prints_steps_state_changes_extracts_substitutions_and_references() {
    let fx = Fixture::new();
    fx.file("checkout", CHECKOUT);
    let v = fx.json(&["macros", "show", "checkout"], 0);
    let m = &v["macro"];
    assert_eq!(m["status"], "unverified");
    assert_eq!(m["step_count"], 2);
    assert_eq!(m["state_changing"], serde_json::json!([2]));
    assert_eq!(m["secrets"], serde_json::json!(["alice.password"]));
    let references: Vec<&str> = m["references"]
        .as_array()
        .expect("references")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(references.contains(&"{{csrf}}"), "{references:?}");
    assert!(
        references.contains(&"{{session.cookie.sid}}"),
        "{references:?}"
    );
    assert!(
        references.contains(&"{{secret:alice.password}}"),
        "{references:?}"
    );
    let steps = m["steps"].as_array().expect("steps");
    assert_eq!(steps[0]["step"], 1);
    assert_eq!(
        steps[0]["extracts"],
        serde_json::json!(["csrf <- css_selector input[name=csrf]"])
    );
    assert_eq!(steps[1]["method"], "POST");
    assert_eq!(steps[1]["state_changing"], true);
    assert_eq!(
        steps[1]["substitutes"],
        serde_json::json!(["form:csrf = {{csrf}}"])
    );
    let text = fx.text(&["macros", "show", "checkout"], 0);
    assert!(text.contains("unverified"), "{text}");
    insta::assert_snapshot!("show-text", text);
    let mut steady = v.clone();
    let file = fx.redact(v["macro"]["file"].as_str().expect("file"));
    steady["macro"]["file"] = Value::String(file);
    insta::assert_json_snapshot!("show-json", steady);
}

#[test]
fn a_literal_credential_value_is_never_printed() {
    let fx = Fixture::new();
    let hostile = PING.replace(
        "url = \"https://shop.test/ping\"",
        &format!("url = \"https://shop.test/ping\"\nheaders = [[\"Authorization\", \"{MARKER}\"]]"),
    );
    fx.file("leaky", &hostile);
    fx.file("good", PING);
    // show: the refusal names step and field, never the value.
    let shown = fx.all_output(&["macros", "show", "leaky"]);
    assert!(!shown.contains("MARKER"), "{shown}");
    assert!(shown.contains("step 1"), "{shown}");
    assert!(shown.contains("Authorization"), "{shown}");
    assert!(shown.contains("literal credential"), "{shown}");
    // list: broken, never the value.
    for format in ["text", "json", "pretty"] {
        let listed = fx.all_output(&["macros", "list", "--format", format]);
        assert!(!listed.contains("MARKER"), "{format}: {listed}");
        assert!(
            listed.contains("literal-secret") || format == "text",
            "{listed}"
        );
    }
    let v = fx.json(&["macros", "list"], 0);
    assert_eq!(row(&v, "leaky")["status"], "broken");
    assert_eq!(row(&v, "leaky")["reason"], "literal-secret");
    assert_eq!(row(&v, "good")["status"], "unverified");
    // remove (dry run) prints no value either.
    let removed = fx.all_output(&["macros", "remove", "leaky", "--dry-run"]);
    assert!(!removed.contains("MARKER"), "{removed}");
}

#[test]
fn hostile_names_and_messages_are_escaped_in_text_and_intact_in_json() {
    let fx = Fixture::new();
    fx.file("good", PING);
    fx.file("evil\u{1b}[2J\u{7}x", PING);
    fx.file("tab\tname", "format = 1\n\u{1b}[31m = 1\n");
    for format in ["text", "pretty"] {
        let out = fx.run(&["macros", "list", "--format", format]);
        assert_eq!(code(&out), 0);
        for text in [stdout(&out), stderr(&out)] {
            for c in text.chars() {
                assert!(
                    !(c.is_control() && c != '\n'),
                    "{format}: control {c:?} in {text:?}"
                );
            }
        }
    }
    let v = fx.json(&["macros", "list"], 0);
    let names: Vec<&str> = v["macros"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert!(names.iter().any(|n| n.contains('\u{1b}')), "{names:?}");
    // A name that is not a macro name is broken, and is not shown or removed.
    let evil = names
        .iter()
        .find(|n| n.contains('\u{1b}'))
        .copied()
        .expect("evil");
    assert_eq!(row(&v, evil)["reason"], "bad-name");
    let shown = fx.run(&["macros", "show", evil]);
    assert_eq!(code(&shown), 1);
    for c in stderr(&shown).chars() {
        assert!(!(c.is_control() && c != '\n'), "control {c:?}");
    }
    let removed = fx.run(&["macros", "remove", evil, "--yes"]);
    assert_eq!(code(&removed), 1);
    for c in stderr(&removed).chars() {
        assert!(!(c.is_control() && c != '\n'), "control {c:?}");
    }
}

#[test]
fn remove_needs_yes_off_a_terminal_and_removes_nothing_without_it() {
    let fx = Fixture::new();
    let path = fx.file("checkout", CHECKOUT);
    let out = fx.run(&["macros", "remove", "checkout"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    assert!(stderr(&out).contains("--yes"), "{}", stderr(&out));
    assert!(path.exists());
}

#[test]
fn remove_dry_run_says_what_would_go_and_removes_nothing() {
    let fx = Fixture::new();
    let path = fx.file("checkout", CHECKOUT);
    let v = fx.json(&["macros", "remove", "checkout", "--dry-run"], 0);
    assert_eq!(v["removed"]["dry_run"], true);
    assert_eq!(v["removed"]["removed"], false);
    assert!(path.exists());
}

#[test]
fn remove_with_yes_deletes_the_file_and_only_that_file() {
    let fx = Fixture::new();
    let path = fx.file("checkout", CHECKOUT);
    let other = fx.file("ping", PING);
    let v = fx.json(&["macros", "remove", "checkout", "--yes"], 0);
    assert_eq!(v["removed"]["removed"], true);
    assert_eq!(v["removed"]["name"], "checkout");
    assert!(!path.exists());
    assert!(other.exists());
    let list = fx.json(&["macros", "list"], 0);
    assert_eq!(list["macros"].as_array().map(Vec::len), Some(1));
    // Again: it is not there.
    let out = fx.run(&["macros", "remove", "checkout", "--yes", "--json"]);
    assert_eq!(code(&out), 1);
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
    assert_eq!(err["error"]["reason"], "no-such-macro");
}

#[test]
fn a_broken_file_can_be_removed() {
    let fx = Fixture::new();
    let path = fx.file("syntax", "format = 1\n\n[[steps]\n");
    let _ = fx.json(&["macros", "remove", "syntax", "--yes"], 0);
    assert!(!path.exists());
}

#[test]
fn remove_refuses_a_path_a_link_and_a_directory() {
    let fx = Fixture::new();
    let dir = fx.dir();
    let config = fx.root.join(".teapot/config");
    std::fs::write(&config, "keep").expect("file outside");
    for bad in [
        "../config",
        "../../p/.teapot/config",
        "/etc/passwd", // skip-guard: test data: a path given to the code under test, never looked up here
        "a/b",
        "..",
    ] {
        let out = fx.run(&["macros", "remove", bad, "--yes", "--json"]);
        assert_eq!(code(&out), 1, "{bad}: {}{}", stdout(&out), stderr(&out));
        assert!(config.exists());
    }
    // A symbolic link of that name: refused, and its target is untouched.
    let target = fx.root.join("target.toml");
    std::fs::write(&target, PING).expect("target");
    symlink(&target, dir.join("linked.toml")).expect("link");
    let out = fx.run(&["macros", "remove", "linked", "--yes", "--json"]);
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
    assert_eq!(err["error"]["reason"], "macro-is-link");
    assert!(target.exists());
    assert!(dir.join("linked.toml").symlink_metadata().is_ok());
    // A directory of that name.
    std::fs::create_dir(dir.join("folder.toml")).expect("dir");
    let out = fx.run(&["macros", "remove", "folder", "--yes", "--json"]);
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    assert!(dir.join("folder.toml").is_dir());
}
