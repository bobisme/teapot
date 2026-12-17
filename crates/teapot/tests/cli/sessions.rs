//! CLI tests of `sessions create|list|show|set|use|remove`. Owner: bn-4rt6
//! (M4, notes/m4-layout.md).
//!
//! The binary runs over a project in a temporary directory, with no engine
//! (the handlers write the database under the engine lock and `config.toml`
//! themselves) and against a real engine in this process (the same
//! handlers run in the engine, write through its store writer, and the
//! audit rows carry the engine's pass).
//!
//! The marker test is the one that matters most: a marker value goes in
//! as a cookie, a header and a secret, and is found in no output of any
//! verb (text or JSON, success or error), in no audit row and not in
//! `config.toml`; `show --values` is the one place it appears, marked
//! sensitive.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::project;

const COOKIE_MARK: &str = "MARK-cookie-7c1e9a";
const HEADER_MARK: &str = "MARK-header-4d2b8f";
const SECRET_MARK: &str = "MARK-secret-91a3c5";
const CLEARANCE_MARK: &str = "MARK-clearance-a8e4d1";

fn add_clearance(root: &Path) {
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("sessions-clearance-test").expect("project");
    let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("write");
    teapot_store::clearances::replace(
        &conn,
        teapot_core::session::Clearance {
            record_id: teapot_core::session::ClearanceRecordId::from_bytes([1; 16]),
            host: "app.example.test".to_owned(),
            cookies: std::collections::BTreeMap::from([(
                "cf_clearance".to_owned(),
                teapot_core::session::Secret::new(CLEARANCE_MARK),
            )]),
            user_agent: teapot_core::session::Secret::new("Clearance-Agent/1"),
            client_hints: std::collections::BTreeMap::new(),
            earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("time"),
            expires_at: None,
            egress: teapot_core::session::EgressIdentity::direct(
                teapot_core::session::TransportGeneration::parse(
                    "00000000000000000000000000000001",
                )
                .expect("generation"),
                teapot_core::flow::connection::UpstreamBackend::Native,
            ),
        },
    )
    .expect("clearance");
}

/// Runs `args --project root` with `stdin` as standard input.
fn run_with(root: &Path, args: &[&str], stdin: Option<&str>, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
    command
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_PASS")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if json {
        command.arg("--json");
    }
    let mut child = command.spawn().expect("teapot runs");
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(text.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("teapot exits")
}

fn run(root: &Path, args: &[&str]) -> Output {
    run_with(root, args, None, false)
}

/// What a run printed where it speaks: stdout on success, stderr on failure.
fn spoken(out: &Output) -> String {
    if code(out) == 0 {
        stdout(out)
    } else {
        stderr(out)
    }
}

/// `args` as text, with `want` as the exit code; what it printed.
fn text(root: &Path, args: &[&str], want: i32) -> String {
    let out = run(root, args);
    assert_eq!(
        code(&out),
        want,
        "{args:?}: {}{}",
        stdout(&out),
        stderr(&out)
    );
    spoken(&out)
}

/// `args --json` with `want` as the exit code; the parsed envelope.
fn json(root: &Path, args: &[&str], want: i32) -> Value {
    let out = run_with(root, args, None, true);
    assert_eq!(
        code(&out),
        want,
        "{args:?}: {}{}",
        stdout(&out),
        stderr(&out)
    );
    let shown = spoken(&out);
    serde_json::from_str(shown.trim()).unwrap_or_else(|e| panic!("{e}: {shown}"))
}

fn config(root: &Path) -> String {
    std::fs::read_to_string(root.join(".teapot/config.toml")).unwrap_or_default()
}

fn write(root: &Path, name: &str, content: &str) {
    std::fs::write(root.join(name), content).expect("file");
}

/// The text with what changes between runs replaced: the project path and
/// every RFC 3339 time.
fn steady(root: &Path, text: &str) -> String {
    let text = crate::test_support::normalize_temp_path(text, root, "<root>");
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let stamp = i + 19 <= bytes.len()
            && bytes[i..i + 4].iter().all(u8::is_ascii_digit)
            && bytes[i + 4] == b'-'
            && bytes[i + 10] == b'T'
            && bytes[i + 13] == b':';
        if stamp {
            out.push_str("<time>");
            i += 19;
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'"' | b',' | b'\n' | b')') {
                i += 1;
            }
        } else {
            let c = text[i..].chars().next().expect("a char");
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// An envelope as pretty JSON, steadied.
fn pretty(root: &Path, value: &Value) -> String {
    steady(root, &serde_json::to_string_pretty(value).expect("json"))
}

/// A project with files that hold the three marker values.
fn lab() -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project(Vec::new());
    write(&root, "sid.txt", &format!("{COOKIE_MARK}\n"));
    write(&root, "secret.txt", &format!("{SECRET_MARK}\n"));
    (tmp, root)
}

/// Creates `alice` (cookie from a file, header from standard input, secret
/// from a file) and `bob` (cookies only).
fn make_alice_and_bob(root: &Path) {
    let out = run_with(
        root,
        &[
            "sessions",
            "create",
            "alice",
            "--origin",
            "https://app.example.test",
            "--origin",
            "https://*.api.example.test",
            "--domain",
            "app.example.test",
            "--cookie",
            "sid=@sid.txt",
            "--header",
            "Authorization: -",
            "--secret",
            "password=@secret.txt",
            "--login",
            "login-alice",
            "--logged-out",
            "status:401",
        ],
        Some(&format!("Bearer {HEADER_MARK}\n")),
        false,
    );
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    text(
        root,
        &[
            "sessions",
            "create",
            "bob",
            "--domain",
            "app.example.test",
            "--cookie",
            "theme=dark",
        ],
        0,
    );
}

// ------------------------------------------------------------ the verbs

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario that runs each verb in the order a person does"
)]
fn every_verb_in_text_and_json() {
    let (_tmp, root) = lab();
    let create_text = run_with(
        &root,
        &[
            "sessions",
            "create",
            "alice",
            "--origin",
            "https://app.example.test",
            "--domain",
            "app.example.test",
            "--cookie",
            "sid=@sid.txt",
            "--header",
            "Authorization: -",
            "--secret",
            "password=@secret.txt",
            "--login",
            "login-alice",
        ],
        Some(&format!("Bearer {HEADER_MARK}\n")),
        false,
    );
    assert_eq!(code(&create_text), 0, "{}", stderr(&create_text));
    insta::assert_snapshot!("create_text", steady(&root, &stdout(&create_text)));

    let create_json = json(
        &root,
        &[
            "sessions",
            "create",
            "bob",
            "--domain",
            "app.example.test",
            "--cookie",
            "theme=dark",
        ],
        0,
    );
    insta::assert_snapshot!("create_json", pretty(&root, &create_json));

    insta::assert_snapshot!(
        "list_text",
        steady(&root, &text(&root, &["sessions", "list"], 0))
    );
    insta::assert_snapshot!(
        "list_text_no_header",
        steady(&root, &text(&root, &["sessions", "list", "--no-header"], 0))
    );
    let list = json(&root, &["sessions", "list"], 0);
    assert_eq!(
        list["sessions"].as_array().expect("rows").len(),
        2,
        "{list}"
    );
    add_clearance(&root);
    let show_text = steady(&root, &text(&root, &["sessions", "show", "alice"], 0));
    assert!(!show_text.contains(CLEARANCE_MARK), "{show_text}");
    insta::assert_snapshot!("show_text", show_text);
    let show = json(&root, &["sessions", "show", "alice"], 0);
    let show_json = steady(&root, &serde_json::to_string_pretty(&show).expect("json"));
    assert!(!show_json.contains(CLEARANCE_MARK), "{show_json}");
    insta::assert_snapshot!("show_json", show_json);

    // The edit path: origins and the login macro.
    let set = json(
        &root,
        &[
            "sessions",
            "set",
            "alice",
            "--add-origin",
            "https://api.example.test",
            "--login",
            "none",
        ],
        0,
    );
    assert_eq!(
        set["session"]["origins"],
        serde_json::json!(["https://app.example.test", "https://api.example.test"]),
        "{set}"
    );
    assert_eq!(set["session"]["login"], Value::Null, "{set}");

    // `use` writes the project default.
    insta::assert_snapshot!(
        "use_text",
        steady(&root, &text(&root, &["sessions", "use", "alice"], 0))
    );
    assert!(
        config(&root).contains("default = \"alice\""),
        "{}",
        config(&root)
    );
    let listed = json(&root, &["sessions", "list"], 0);
    assert_eq!(listed["sessions"][0]["default"], true, "{listed}");
    insta::assert_snapshot!(
        "list_default_text",
        steady(&root, &text(&root, &["sessions", "list"], 0))
    );
    let keys = text(&root, &["config", "keys", "sessions"], 0);
    assert!(keys.contains("sessions.default"), "{keys}");
    assert_eq!(
        json(&root, &["config", "get", "sessions.default"], 0)["setting"]["value"],
        "alice"
    );

    // `remove` is level 2: dry run, then the real one.
    insta::assert_snapshot!(
        "remove_dry_run_text",
        steady(
            &root,
            &text(&root, &["sessions", "remove", "alice", "--dry-run"], 0)
        )
    );
    let removed = json(&root, &["sessions", "remove", "alice", "--yes"], 0);
    insta::assert_snapshot!("remove_json", pretty(&root, &removed));
    assert!(!config(&root).contains("alice"), "{}", config(&root));
    assert!(!config(&root).contains("default"), "{}", config(&root));
    insta::assert_snapshot!(
        "list_after_remove_text",
        steady(&root, &text(&root, &["sessions", "list"], 0))
    );
    let again = text(&root, &["sessions", "remove", "alice", "--yes"], 1);
    assert!(again.contains("no-such-session"), "{again}");
}

#[test]
fn a_header_or_secret_with_no_origin_is_refused_and_a_cookie_only_session_says_so() {
    let (_tmp, root) = lab();
    let refused = text(
        &root,
        &["sessions", "create", "carol", "--header", "X-Api-Key: abc"],
        1,
    );
    insta::assert_snapshot!("no_origin_header_text", steady(&root, &refused));
    assert!(refused.contains("session-no-origin"), "{refused}");
    assert!(refused.contains("--origin"), "{refused}");
    assert!(!refused.contains("abc"), "{refused}");
    let refused = json(
        &root,
        &["sessions", "create", "carol", "--secret", "pw=@secret.txt"],
        1,
    );
    assert_eq!(refused["error"]["reason"], "session-no-origin", "{refused}");
    insta::assert_snapshot!("no_origin_secret_json", pretty(&root, &refused));
    // Nothing was created.
    assert_eq!(
        json(&root, &["sessions", "list"], 0)["sessions"],
        serde_json::json!([])
    );

    // Cookies only is fine and is said in text and JSON.
    let made = json(
        &root,
        &[
            "sessions",
            "create",
            "dave",
            "--domain",
            "app.example.test",
            "--cookie",
            "k=v",
        ],
        0,
    );
    assert_eq!(made["session"]["sends"], "cookies-only", "{made}");
    assert_eq!(made["session"]["origins"], serde_json::json!([]), "{made}");
    let shown = text(&root, &["sessions", "show", "dave"], 0);
    assert!(shown.contains("cookies-only"), "{shown}");
    let row = text(&root, &["sessions", "list"], 0);
    assert!(row.contains("cookies-only"), "{row}");

    // A bad origin names the rule; a cookie with no domain names the flag.
    let bad = text(
        &root,
        &["sessions", "create", "e", "--origin", "app.example.test"],
        1,
    );
    assert!(bad.contains("bad-origin"), "{bad}");
    let bad = text(&root, &["sessions", "create", "e", "--cookie", "k=v"], 1);
    assert!(bad.contains("cookie-needs-domain"), "{bad}");
    // A reserved or bad name, and a name that exists.
    for name in ["anon", "default", "a.b"] {
        let bad = text(&root, &["sessions", "create", name], 1);
        assert!(bad.contains("bad-session-name"), "{bad}");
    }
    let bad = text(&root, &["sessions", "create", "dave"], 1);
    assert!(bad.contains("session-exists"), "{bad}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario of edits, each checked where it lands"
)]
fn set_changes_origins_and_declared_fields_and_keeps_the_origin_rule() {
    let (_tmp, root) = lab();
    make_alice_and_bob(&root);
    let set = json(
        &root,
        &[
            "sessions",
            "set",
            "alice",
            "--origin",
            "https://other.example.test",
        ],
        0,
    );
    assert_eq!(
        set["session"]["origins"],
        serde_json::json!(["https://other.example.test"]),
        "{set}"
    );
    json(
        &root,
        &[
            "sessions",
            "set",
            "alice",
            "--remove-origin",
            "https://other.example.test",
        ],
        1,
    );
    let removed_all = json(
        &root,
        &[
            "sessions",
            "set",
            "alice",
            "--origin",
            "https://other.example.test",
            "--remove-origin",
            "https://other.example.test",
        ],
        1,
    );
    assert_eq!(
        removed_all["error"]["reason"], "session-no-origin",
        "{removed_all}"
    );
    // Cookies-only sessions may have none.
    json(
        &root,
        &[
            "sessions",
            "set",
            "bob",
            "--origin",
            "https://x.example.test",
        ],
        0,
    );
    json(
        &root,
        &[
            "sessions",
            "set",
            "bob",
            "--remove-origin",
            "https://x.example.test",
        ],
        0,
    );
    // The declared fields.
    let set = json(
        &root,
        &[
            "sessions",
            "set",
            "bob",
            "--login",
            "login-bob",
            "--logged-out",
            "status:401",
        ],
        0,
    );
    assert_eq!(set["session"]["login"], "login-bob", "{set}");
    assert!(config(&root).contains("login-bob"), "{}", config(&root));
    json(
        &root,
        &[
            "sessions",
            "set",
            "bob",
            "--login",
            "none",
            "--logged-out",
            "none",
        ],
        0,
    );
    assert!(
        !config(&root).contains("[sessions.bob]"),
        "{}",
        config(&root)
    );
    // Nothing to change, a missing session, a dry run.
    let none = text(&root, &["sessions", "set", "bob"], 1);
    assert!(none.contains("nothing-to-change"), "{none}");
    let missing = text(&root, &["sessions", "set", "nobody", "--login", "x"], 1);
    assert!(missing.contains("no-such-session"), "{missing}");
    let before = config(&root);
    json(
        &root,
        &["sessions", "set", "bob", "--login", "x", "--dry-run"],
        0,
    );
    assert_eq!(config(&root), before);
}

#[test]
fn use_sets_clears_and_checks_the_default() {
    let (_tmp, root) = lab();
    make_alice_and_bob(&root);
    let missing = text(&root, &["sessions", "use", "nobody"], 1);
    assert!(missing.contains("no-such-session"), "{missing}");
    assert!(!config(&root).contains("default"), "{}", config(&root));
    let dry = json(&root, &["sessions", "use", "bob", "--dry-run"], 0);
    assert_eq!(dry["default"]["saved"], false, "{dry}");
    assert!(!config(&root).contains("default"));
    let used = json(&root, &["sessions", "use", "bob"], 0);
    assert_eq!(used["default"]["default"], "bob", "{used}");
    assert_eq!(used["default"]["saved"], true, "{used}");
    let swapped = json(&root, &["sessions", "use", "alice"], 0);
    assert_eq!(swapped["default"]["previous"], "bob", "{swapped}");
    // bn-2ife: `anon` cannot be the default; `none` and `--none` clear it.
    let refused = json(&root, &["sessions", "use", "anon"], 1);
    assert_eq!(refused["error"]["reason"], "default-anon", "{refused}");
    let cleared = json(&root, &["sessions", "use", "none"], 0);
    assert_eq!(cleared["default"]["default"], Value::Null, "{cleared}");
    assert!(!config(&root).contains("default"), "{}", config(&root));
    json(&root, &["sessions", "use", "bob"], 0);
    json(&root, &["sessions", "use", "--none"], 0);
    assert!(!config(&root).contains("default"), "{}", config(&root));
    // Neither, or both.
    assert!(text(&root, &["sessions", "use"], 1).contains("session-needed"));
    assert!(
        text(&root, &["sessions", "use", "bob", "--none"], 1).contains("conflicting-arguments")
    );
    // `config set` cannot write it: only `sessions use` does.
    let refused = text(&root, &["config", "set", "sessions.default", "bob"], 1);
    assert!(
        refused.contains("secret-in-config") || refused.contains("sessions use"),
        "{refused}"
    );
}

#[test]
fn remove_is_level_two_and_says_what_went() {
    let (_tmp, root) = lab();
    make_alice_and_bob(&root);
    json(&root, &["sessions", "use", "alice"], 0);
    // No --yes and no terminal: exit 1, with the flag in the message, and
    // nothing is removed.
    let refused = text(&root, &["sessions", "remove", "alice"], 1);
    assert!(refused.contains("--yes"), "{refused}");
    assert_eq!(
        json(&root, &["sessions", "list"], 0)["sessions"]
            .as_array()
            .expect("rows")
            .len(),
        2
    );
    // The dry run changes nothing and says what would go.
    let dry = json(&root, &["sessions", "remove", "alice", "--dry-run"], 0);
    assert_eq!(dry["removed"]["dry_run"], true, "{dry}");
    assert_eq!(dry["removed"]["secrets"], 1, "{dry}");
    assert_eq!(dry["removed"]["declaration_removed"], true, "{dry}");
    assert_eq!(dry["removed"]["default_cleared"], true, "{dry}");
    assert!(config(&root).contains("alice"));
    // The real one: the row, its secret, its table and the default go.
    let removed = json(&root, &["sessions", "remove", "alice", "--yes"], 0);
    assert_eq!(removed["removed"]["dry_run"], false, "{removed}");
    assert_eq!(removed["removed"]["cookies"], 1, "{removed}");
    assert_eq!(removed["removed"]["headers"], 1, "{removed}");
    assert_eq!(removed["removed"]["secrets"], 1, "{removed}");
    assert!(!config(&root).contains("alice"), "{}", config(&root));
    assert!(!config(&root).contains("default"), "{}", config(&root));
    let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
    let secrets: i64 = conn
        .query_row("SELECT count(*) FROM session_secrets", [], |r| r.get(0))
        .expect("count");
    assert_eq!(secrets, 0, "the secret rows went with the session");
    // `bob` is untouched.
    assert!(text(&root, &["sessions", "show", "bob"], 0).contains("theme"));
}

// ------------------------------------------------------------ no value anywhere

/// Every output a marker could leak through, for one project.
fn outputs(root: &Path) -> Vec<(String, String)> {
    let mut seen = Vec::new();
    let mut note = |what: &str, out: &Output| {
        seen.push((what.to_owned(), format!("{}{}", stdout(out), stderr(out))));
    };
    for args in [
        vec!["sessions", "list"],
        vec!["sessions", "show", "alice"],
        vec!["sessions", "show", "nobody"],
        vec![
            "sessions",
            "set",
            "alice",
            "--add-origin",
            "https://more.example.test",
        ],
        vec!["sessions", "use", "alice"],
        vec!["sessions", "remove", "alice"],
        vec!["sessions", "remove", "alice", "--dry-run"],
        vec!["config", "list"],
        vec!["config", "get", "sessions.default"],
    ] {
        for json in [false, true] {
            let out = run_with(root, &args, None, json);
            note(&format!("{args:?} json={json}"), &out);
        }
    }
    // Errors of create that sit next to a value.
    for (args, stdin) in [
        (
            vec![
                "sessions",
                "create",
                "alice",
                "--header",
                "Authorization: -",
            ],
            Some(HEADER_MARK),
        ),
        (
            vec![
                "sessions",
                "create",
                "zed",
                "--cookie",
                "sid-without-separator",
            ],
            None,
        ),
        (
            vec![
                "sessions",
                "create",
                "zed",
                "--domain",
                "app.example.test",
                "--cookie",
                "sid-without-separator",
            ],
            None,
        ),
        (
            vec![
                "sessions",
                "create",
                "zed",
                "--origin",
                "https://a.example.test",
                "--header",
                "no colon here",
            ],
            None,
        ),
        (
            vec![
                "sessions",
                "create",
                "zed",
                "--origin",
                "https://a.example.test",
                "--secret",
                "bad name=@secret.txt",
            ],
            None,
        ),
    ] {
        for json in [false, true] {
            let out = run_with(root, &args, stdin, json);
            note(&format!("{args:?} json={json}"), &out);
        }
    }
    seen
}

#[test]
fn a_marker_in_a_cookie_a_header_and_a_secret_is_in_no_output_audit_row_or_config() {
    let (_tmp, root) = lab();
    // The creating run is itself checked.
    let create = run_with(
        &root,
        &[
            "sessions",
            "create",
            "alice",
            "--origin",
            "https://app.example.test",
            "--domain",
            "app.example.test",
            "--cookie",
            "sid=@sid.txt",
            "--header",
            "Authorization: -",
            "--secret",
            "password=@secret.txt",
            "--login",
            "login-alice",
        ],
        Some(&format!("Bearer {HEADER_MARK}\n")),
        false,
    );
    assert_eq!(code(&create), 0, "{}", stderr(&create));
    let mut every = vec![(
        "create".to_owned(),
        format!("{}{}", stdout(&create), stderr(&create)),
    )];
    // The same again as JSON, in a second project, and with values on the
    // command line (the discouraged way): the output still has no value.
    every.extend(outputs(&root));
    let (_tmp2, root2) = lab();
    let create = run_with(
        &root2,
        &[
            "sessions",
            "create",
            "alice",
            "--origin",
            "https://app.example.test",
            "--domain",
            "app.example.test",
            "--cookie",
            &format!("sid={COOKIE_MARK}"),
            "--header",
            &format!("Authorization: Bearer {HEADER_MARK}"),
            "--secret",
            &format!("password={SECRET_MARK}"),
        ],
        None,
        true,
    );
    assert_eq!(code(&create), 0, "{}", stderr(&create));
    every.push((
        "create (argv values)".to_owned(),
        format!("{}{}", stdout(&create), stderr(&create)),
    ));
    every.extend(outputs(&root2));

    for (what, shown) in &every {
        for marker in [COOKIE_MARK, HEADER_MARK, SECRET_MARK] {
            assert!(!shown.contains(marker), "{what} printed {marker}: {shown}");
        }
    }
    for dir in [&root, &root2] {
        // Neither the file nor the audit log.
        let file = config(dir);
        let conn = teapot_store::open::open_read(&ProjectDir::new(dir)).expect("open");
        let rows = teapot_store::audit::recent(&conn, 1000).expect("rows");
        assert!(
            rows.iter().any(|r| r.command == "sessions.create"),
            "the create is audited"
        );
        for marker in [COOKIE_MARK, HEADER_MARK, SECRET_MARK] {
            assert!(!file.contains(marker), "config.toml holds {marker}");
            for row in &rows {
                let line = format!("{row:?}");
                assert!(
                    !line.contains(marker),
                    "an audit row holds {marker}: {line}"
                );
            }
        }
    }
    // The audit row of `create --cookie sid=@file` holds no value and not even
    // the file name: it records that a secret argument was given.
    let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
    let row = teapot_store::audit::recent(&conn, 1000)
        .expect("rows")
        .into_iter()
        .find(|r| r.command == "sessions.create" && r.exit_code == 0)
        .expect("create row");
    assert!(row.args.contains("secret"), "{}", row.args);
    assert!(!row.args.contains("sid.txt"), "{}", row.args);
}

#[test]
fn show_values_is_the_one_place_a_value_appears_and_it_is_marked() {
    let (_tmp, root) = lab();
    make_alice_and_bob(&root);
    // Level 2: off a terminal it needs --yes, and without it prints no value.
    let refused = run(&root, &["sessions", "show", "alice", "--values"]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert!(!format!("{}{}", stdout(&refused), stderr(&refused)).contains(COOKIE_MARK));
    let shown = json(
        &root,
        &["sessions", "show", "alice", "--values", "--yes"],
        0,
    );
    let values = &shown["session"]["values"];
    assert_eq!(values["sensitive"], true, "{shown}");
    assert_eq!(values["cookies"][0]["value"], COOKIE_MARK, "{shown}");
    assert_eq!(
        values["headers"][0]["value"],
        format!("Bearer {HEADER_MARK}"),
        "{shown}"
    );
    assert_eq!(values["secrets"][0]["value"], SECRET_MARK, "{shown}");
    assert!(
        shown["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "sensitive-output"),
        "{shown}"
    );
    let plain = text(&root, &["sessions", "show", "alice"], 0);
    assert!(!plain.contains(COOKIE_MARK) && !plain.contains(HEADER_MARK));
    assert!(plain.contains("sid") && plain.contains("Authorization") && plain.contains("password"));

    // The audit log has one row for the `--values` show (command and
    // session name), none for the plain ones, and no value in any row.
    let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("rows");
    let show_rows: Vec<_> = rows
        .iter()
        .filter(|r| r.command == "sessions.show")
        .collect();
    assert_eq!(
        show_rows.len(),
        2,
        "{show_rows:?}: the refused attempt and the shown one"
    );
    for row in &show_rows {
        assert!(
            // bn-13yf round 10: the name has no class: its size.
            row.args.contains("[REDACTED 5 bytes]") && row.args.contains("values"),
            "{}",
            row.args
        );
    }
    for row in &rows {
        let line = format!("{row:?}");
        for marker in [COOKIE_MARK, HEADER_MARK, SECRET_MARK] {
            assert!(!line.contains(marker), "{line}");
        }
    }
}

#[test]
fn a_missing_value_file_is_refused_naming_neither_the_value_nor_the_path() {
    let (_tmp, root) = lab();
    let shown = text(
        &root,
        &[
            "sessions",
            "create",
            "zed",
            "--domain",
            "a.example.test",
            "--cookie",
            "k=@no-such-file-77",
        ],
        1,
    );
    assert!(shown.contains("value-file-unreadable"), "{shown}");
    assert!(shown.contains("--cookie"), "{shown}");
    assert!(!shown.contains("no-such-file-77"), "{shown}");
}

#[test]
fn macros_remove_is_refused_while_a_session_logs_in_with_it() {
    let (_tmp, root) = lab();
    std::fs::create_dir_all(root.join(".teapot/macros")).expect("macros dir");
    let file = root.join(".teapot/macros/login-alice.toml");
    std::fs::write(&file, "format = 1\n").expect("macro file");
    text(
        &root,
        &["sessions", "create", "alice", "--login", "login-alice"],
        0,
    );
    for args in [
        vec!["macros", "remove", "login-alice", "--yes"],
        vec!["macros", "remove", "login-alice", "--dry-run"],
    ] {
        let refused = json(&root, &args, 1);
        assert_eq!(refused["error"]["reason"], "macro-in-use", "{refused}");
        assert!(
            refused["error"]["message"]
                .as_str()
                .expect("message")
                .contains("alice")
        );
        assert_eq!(
            refused["error"]["fix"], "teapot sessions set alice --login none",
            "{refused}"
        );
        assert!(file.exists());
    }
    json(&root, &["sessions", "set", "alice", "--login", "none"], 0);
    let removed = json(&root, &["macros", "remove", "login-alice", "--yes"], 0);
    assert_eq!(removed["removed"]["removed"], true, "{removed}");
    assert!(!file.exists());
}

#[test]
fn the_help_says_where_values_come_from() {
    let out = crate::exit_codes::teapot(&["sessions", "create", "--help"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let help = stdout(&out);
    assert!(help.contains("@FILE"), "{help}");
    assert!(help.contains("standard input"), "{help}");
    assert!(help.contains("--origin"), "{help}");
}

// ------------------------------------------------------------ a running engine

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "starts an engine, runs the verbs against it and reads the audit rows"
)]
fn a_running_engine_runs_the_same_commands_and_audits_them_without_values() {
    let (tmp, root) = lab();
    std::fs::write(root.join(".teapot/config.toml"), "[proxy]\nport = 0\n").expect("config");
    let run_dir = tmp.path().join("run");
    std::fs::create_dir_all(&run_dir).expect("run dir");
    let vars = [
        ("XDG_RUNTIME_DIR", run_dir),
        ("XDG_DATA_HOME", tmp.path().join("data")),
        ("XDG_STATE_HOME", tmp.path().join("state")),
    ];
    let mut env = teapot_core::dirs::Env::new();
    for (k, v) in &vars {
        env = env.with(k, v.clone());
    }
    let mut options = teapot_engine::engine::EngineOptions::new(ProjectDir::new(&root), env);
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        teapot_engine::engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    // A hang guard, not a performance bound.
    let started = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("the engine started");
    let cli = |args: &[&str], stdin: Option<&str>, want: i32| -> Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--json")
            .arg("--project")
            .arg(&root)
            .env("HOME", &root)
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in &vars {
            command.env(k, v);
        }
        let mut child = command.spawn().expect("teapot runs");
        if let Some(text) = stdin {
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(text.as_bytes())
                .expect("stdin");
        }
        let out = child.wait_with_output().expect("exits");
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        serde_json::from_str(spoken(&out).trim()).unwrap_or(Value::Null)
    };

    // The cookie is read from a file in the caller's directory and the header
    // from the caller's standard input: the engine has neither.
    let made = cli(
        &[
            "sessions",
            "create",
            "alice",
            "--origin",
            "https://app.example.test",
            "--domain",
            "app.example.test",
            "--cookie",
            "sid=@sid.txt",
            "--header",
            "Authorization: -",
            "--secret",
            "password=@secret.txt",
        ],
        Some(&format!("Bearer {HEADER_MARK}\n")),
        0,
    );
    assert_eq!(made["session"]["saved"], true, "{made}");
    // Visible to the engine's own readers at once.
    let listed = cli(&["sessions", "list"], None, 0);
    assert_eq!(listed["sessions"][0]["name"], "alice", "{listed}");
    let shown = cli(&["sessions", "show", "alice", "--values", "--yes"], None, 0);
    assert_eq!(
        shown["session"]["values"]["cookies"][0]["value"], COOKIE_MARK,
        "{shown}"
    );
    cli(&["sessions", "use", "alice"], None, 0);
    assert!(config(&root).contains("default = \"alice\""));
    let removed = cli(&["sessions", "remove", "alice", "--yes"], None, 0);
    assert_eq!(removed["removed"]["secrets"], 1, "{removed}");
    assert_eq!(
        cli(&["sessions", "list"], None, 0)["sessions"],
        serde_json::json!([])
    );
    assert!(!config(&root).contains("default"));

    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");

    let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("rows");
    let names: Vec<&str> = rows
        .iter()
        .map(|e| e.command.as_str())
        .filter(|c| c.starts_with("sessions."))
        .collect();
    assert_eq!(
        names,
        [
            "sessions.create",
            "sessions.show",
            "sessions.use",
            "sessions.remove"
        ],
        "the `show --values` is audited, the plain reads are not"
    );
    for row in &rows {
        let line = format!("{row:?}");
        for marker in [COOKIE_MARK, HEADER_MARK, SECRET_MARK] {
            assert!(!line.contains(marker), "{line}");
        }
    }
}

// ---------------------------------------------- create keeps what it does not set

/// The hand-written table every create test starts from: a probe, a
/// principal rule, an identity and a rule, each with a comment, and a comment
/// above the table and above the next one.
const HAND_TABLE: &str = "# who is who in this engagement\n\
[sessions.alice]\n\
# the page I trust for alice\n\
probe = \"https://app.example.test/account\" # not /me: it is cached\n\
principal = { from = \"json_pointer\", expr = \"/user\" } # the user name\n\
identity = [\"alice\", \"alice@example.test\"]\n\
logged-out = \"status:401\" # the old rule\n\
\n\
# bob has only a login\n\
[sessions.bob]\n\
login = \"login-bob\"\n";

/// bn-34z43: `sessions create` over a name that has a `[sessions.<name>]`
/// table and no row sets only the keys it was given. `probe`, `principal`,
/// `identity` and the rule it was not given stay, and so do every comment,
/// the order and the other table. Without `--login` the login stays absent;
/// with it, `login` is added to the table in place.
#[test]
fn create_over_a_table_keeps_the_probe_the_principal_and_the_comments() {
    let (_tmp, root) = lab();
    write(&root, ".teapot/config.toml", HAND_TABLE);
    let created = json(
        &root,
        &[
            "sessions",
            "create",
            "alice",
            "--login",
            "login-alice",
            "--domain",
            "app.example.test",
            "--cookie",
            "theme=dark",
        ],
        0,
    );
    assert_eq!(created["session"]["name"], "alice", "{created}");
    // The same text, and one added line at the end of alice's table.
    let want = HAND_TABLE.replacen("\n\n# bob has", "\nlogin = \"login-alice\"\n\n# bob has", 1);
    assert_eq!(config(&root), want);
    // A rule the command was given replaces the old one, keeping its comment.
    json(&root, &["sessions", "remove", "alice", "--yes"], 0);
    write(&root, ".teapot/config.toml", HAND_TABLE);
    json(
        &root,
        &["sessions", "create", "alice", "--logged-out", "status:403"],
        0,
    );
    assert_eq!(
        config(&root),
        HAND_TABLE.replacen(
            "\"status:401\" # the old rule",
            "\"status:403\" # the old rule",
            1
        )
    );
}

/// bn-2t84m: a create with no declaration key (no login, logged-out rule
/// or header) still loads and checks `config.toml`: an invalid declaration
/// of another session refuses it, and no row is made.
#[test]
fn create_without_declaration_keys_refuses_an_invalid_config() {
    let (_tmp, root) = lab();
    write(
        &root,
        ".teapot/config.toml",
        "[sessions.alice]\nprobe = \"ftp://bad.example\"\n",
    );
    let out = run(
        &root,
        &[
            "sessions",
            "create",
            "bob",
            "--domain",
            "app.example.test",
            "--cookie",
            "theme=dark",
            "--json",
        ],
    );
    assert!(!out.status.success(), "{out:?}");
    // With the config made valid, bob was never created.
    write(&root, ".teapot/config.toml", "");
    let shown = run(&root, &["sessions", "show", "bob", "--json"]);
    assert!(!shown.status.success(), "{shown:?}");
    assert!(spoken(&shown).contains("no-such-session"), "{shown:?}");
}

/// bn-2t84m: the reply of a create, dry run or not, is the effective
/// declaration: a login or logged-out rule the table keeps and the command
/// did not give is in it, as `sessions show` then says.
#[test]
fn create_replies_with_the_keys_the_table_keeps() {
    let (_tmp, root) = lab();
    write(
        &root,
        ".teapot/config.toml",
        "[sessions.alice]\nlogin = \"login-alice\"\n\n[sessions.bob]\nlogged-out = \"status:403\"\n",
    );
    for dry in [true, false] {
        let mut args = vec!["sessions", "create", "alice", "--logged-out", "status:401"];
        if dry {
            args.push("--dry-run");
        }
        let created = json(&root, &args, 0);
        assert_eq!(created["session"]["login"], "login-alice", "{created}");
        assert_eq!(created["session"]["logged_out"], "status:401", "{created}");
    }
    let created = json(
        &root,
        &["sessions", "create", "bob", "--login", "login-bob"],
        0,
    );
    assert_eq!(created["session"]["login"], "login-bob", "{created}");
    assert_eq!(created["session"]["logged_out"], "status:403", "{created}");
}

/// The `[sessions]` section of the project's `config.toml`, as the loader
/// reads it.
fn declared_sessions(root: &Path) -> teapot_store::config::sessions::Sessions {
    teapot_store::config::Config::load(&root.join(".teapot/config.toml"))
        .expect("config loads")
        .section()
        .expect("sessions")
}

/// bn-34z43: a fresh name gets the table it always got: the same keys and
/// values, with the rest of the file (comments, other sections) as it was.
/// (The key order inside a new table was alphabetical and is now the order
/// of the key list; the text is not pinned.)
#[test]
fn create_on_a_fresh_name_writes_the_same_table_as_before() {
    let (_tmp, root) = lab();
    write(
        &root,
        ".teapot/config.toml",
        "# mine\n[pass]\nrequired = false\n",
    );
    json(
        &root,
        &[
            "sessions",
            "create",
            "alice",
            "--origin",
            "https://app.example.test",
            "--header",
            "Authorization: Bearer x",
            "--login",
            "login-alice",
            "--logged-out",
            "status:401",
        ],
        0,
    );
    let text = config(&root);
    assert!(
        text.starts_with("# mine\n[pass]\nrequired = false\n"),
        "{text}"
    );
    let sessions = declared_sessions(&root);
    assert_eq!(sessions.named.len(), 1, "{text}");
    let want = teapot_store::config::sessions::Declared {
        login: Some("login-alice".to_owned()),
        logged_out: Some("status:401".to_owned()),
        headers: vec!["Authorization".to_owned()],
        ..Default::default()
    };
    assert_eq!(sessions.named["alice"], want, "{text}");
    // On an empty config too, and with a cookie-only session no table at all.
    write(&root, ".teapot/config.toml", "");
    json(
        &root,
        &["sessions", "create", "bob", "--login", "login-bob"],
        0,
    );
    json(
        &root,
        &[
            "sessions",
            "create",
            "carol",
            "--domain",
            "app.example.test",
            "--cookie",
            "theme=dark",
        ],
        0,
    );
    let sessions = declared_sessions(&root);
    assert_eq!(
        sessions
            .named
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["bob"],
        "{}",
        config(&root)
    );
    assert_eq!(sessions.named["bob"].login.as_deref(), Some("login-bob"));
}

/// bn-34z43: header names the table lists are not dropped by a create that
/// names others: it is refused, naming `headers` and the names, and nothing
/// is written (a dry run says the same). Naming them all is accepted.
#[test]
fn create_refuses_to_drop_header_names_the_table_lists() {
    let (_tmp, root) = lab();
    let table = "[sessions.alice]\n# names anon strips\nheaders = [\"X-Api-Key\", \"Authorization\"] # two\nprobe = \"https://app.example.test/account\"\n";
    write(&root, ".teapot/config.toml", table);
    let args = [
        "sessions",
        "create",
        "alice",
        "--origin",
        "https://app.example.test",
        "--header",
        "Authorization: Bearer x",
    ];
    for dry in [true, false] {
        let mut args = args.to_vec();
        if dry {
            args.push("--dry-run");
        }
        let out = run(&root, &args);
        assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
        let said = stderr(&out);
        assert!(
            said.contains("headers") && said.contains("X-Api-Key"),
            "{said}"
        );
        assert!(!said.contains("Authorization,"), "{said}");
        assert_eq!(config(&root), table);
        json(&root, &["sessions", "show", "alice"], 1);
    }
    // Naming both keeps the table as it is.
    let mut both = args.to_vec();
    both.extend(["--header", "X-Api-Key: k"]);
    json(&root, &both, 0);
    assert_eq!(
        config(&root),
        table.replacen(
            "[\"X-Api-Key\", \"Authorization\"]",
            "[\"Authorization\", \"X-Api-Key\"]",
            1
        )
    );
}

/// bn-34z43: `sessions set` keeps every key it does not change, probe and
/// principal included (it writes the table from the declared fields it
/// read, which hold every key).
#[test]
fn set_keeps_the_probe_and_the_principal_of_the_table() {
    let (_tmp, root) = lab();
    write(&root, ".teapot/config.toml", HAND_TABLE);
    json(
        &root,
        &[
            "sessions",
            "create",
            "alice",
            "--domain",
            "app.example.test",
            "--cookie",
            "theme=dark",
        ],
        0,
    );
    // No declaration was asked for: the table is as it was.
    assert_eq!(config(&root), HAND_TABLE);
    json(
        &root,
        &["sessions", "set", "alice", "--login", "login-alice"],
        0,
    );
    // The keys, not the layout: `set` writes the section from what it read.
    let loaded =
        teapot_store::config::Config::load(&root.join(".teapot/config.toml")).expect("load");
    let sessions: teapot_store::config::sessions::Sessions = loaded.section().expect("sessions");
    let alice = &sessions.named["alice"];
    assert_eq!(alice.login.as_deref(), Some("login-alice"));
    assert_eq!(
        alice.probe.as_deref(),
        Some("https://app.example.test/account")
    );
    assert_eq!(alice.logged_out.as_deref(), Some("status:401"));
    assert_eq!(alice.identity, ["alice", "alice@example.test"]);
    let principal = alice.principal.as_ref().expect("the principal rule");
    assert_eq!(
        format!("{principal:?}").matches("/user").count(),
        1,
        "{principal:?}"
    );
}
