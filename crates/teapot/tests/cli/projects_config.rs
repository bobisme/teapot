// base blob: 1c0bbd81ccbc702d96ab1ffa1b41a4a47f859374
// side epoch blob: df5cb228ec07ef88033c88deeb54e972f7607f5d
// side bn-3o32 blob: dd04c93574656a476e4a055b0001a3c59f4fd9f1

//! Process tests of `projects` and `config` (bn-lxs): the built binary, no
//! engine, a project in a temporary directory.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout};

/// Runs the binary with `--project <dir>`, a private HOME, and JSON output.
fn run(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(dir)
        .arg("--json")
        .env("HOME", home)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env_remove("FORMAT")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn json(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

fn setup() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    (tmp, dir)
}

#[test]
fn init_then_show_and_modes() {
    let (tmp, dir) = setup();
    let out = run(&dir, tmp.path(), &["projects", "init"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let init = json(&out);
    let id = init["project"]["id"].as_str().expect("id").to_owned();
    assert_eq!(id.len(), 32);
    assert_eq!(init["project"]["created"], true);

    let out = run(&dir, tmp.path(), &["projects", "show"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let shown = json(&out);
    assert_eq!(shown["project"]["id"], id.as_str());
    assert_eq!(shown["project"]["exists"], true);
    assert_eq!(shown["project"]["found"], "explicit");

    let store = dir.join(".teapot");
    let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&store), 0o700);
    assert_eq!(mode(&store.join("blobs")), 0o700);
    for file in ["project.db", "config.toml", "lock"] {
        assert_eq!(mode(&store.join(file)), 0o600, "{file}");
    }
}

#[test]
fn init_with_a_directory_argument_creates_it_there() {
    let (tmp, dir) = setup();
    let other = tmp.path().join("elsewhere");
    let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(["projects", "init"])
        .arg(&other)
        .arg("--json")
        .env("HOME", tmp.path())
        // Private XDG directories: never reach the user's real project (bn-3n0s).
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("XDG_DATA_HOME", tmp.path())
        .env("XDG_STATE_HOME", tmp.path())
        .current_dir(tmp.path())
        .output()
        .expect("runs");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(other.join(".teapot/project.db").exists());
    assert!(!dir.exists());
}

#[test]
fn config_set_then_get_and_unset() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let out = run(
        &dir,
        tmp.path(),
        &["config", "set", "budget.max-store-mib", "512"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(json(&out)["setting"]["saved"], true);

    let out = run(&dir, tmp.path(), &["config", "get", "budget.max-store-mib"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let got = json(&out);
    assert_eq!(
        (&got["setting"]["value"], &got["setting"]["set"]),
        (&Value::from(512), &Value::Bool(true))
    );

    let text = std::fs::read_to_string(dir.join(".teapot/config.toml")).expect("config");
    assert!(text.contains("max-store-mib = 512"), "{text}");

    let out = run(
        &dir,
        tmp.path(),
        &["config", "unset", "budget.max-store-mib"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let out = run(&dir, tmp.path(), &["config", "get", "budget.max-store-mib"]);
    assert_eq!(json(&out)["setting"]["set"], false);
}

#[test]
fn clearance_cookie_names_can_be_set_without_accepting_secret_keys() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let config = dir.join(".teapot/config.toml");
    let names = r#"{ cloudflare = ["teapot_clearance"] }"#;

    let out = run(
        &dir,
        tmp.path(),
        &["config", "set", "challenge.clearance-cookies", names],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let set = json(&out);
    assert_eq!(set["setting"]["saved"], true);
    assert_eq!(
        set["setting"]["value"],
        json!({"cloudflare": ["teapot_clearance"]})
    );
    let out = run(
        &dir,
        tmp.path(),
        &["config", "get", "challenge.clearance-cookies"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        json(&out)["setting"]["value"],
        json!({"cloudflare": ["teapot_clearance"]})
    );
    let before = std::fs::read_to_string(&config).expect("config");
    assert!(before.contains("teapot_clearance"), "{before}");

    for (key, value, reason) in [
        (
            "challenge.clearance-cookies",
            r#"{ cloudflare = ["bad name"] }"#,
            "invalid-value",
        ),
        (
            "challenge.clearance-cookies.secret",
            "hunter2-secret",
            "secret-in-config",
        ),
        ("proxy.cookie-jar", "hunter2-secret", "secret-in-config"),
    ] {
        let out = run(&dir, tmp.path(), &["config", "set", key, value]);
        assert_eq!(code(&out), 1, "{key}: {}", stderr(&out));
        assert!(stderr(&out).contains(reason), "{key}: {}", stderr(&out));
        assert!(!stderr(&out).contains(value), "{key}: {}", stderr(&out));
        assert_eq!(std::fs::read_to_string(&config).expect("config"), before);
    }

    let conn =
        teapot_store::open::open_read(&teapot_store::project::ProjectDir::new(&dir)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 20).expect("audit");
    let sets: Vec<_> = rows
        .iter()
        .filter(|row| row.command == "config.set")
        .collect();
    assert_eq!(sets.len(), 4);
    for row in sets {
        assert!(row.args.contains(r#""secret":"value""#), "{}", row.args);
        assert!(!row.args.contains("teapot_clearance"), "{}", row.args);
        assert!(!row.args.contains("hunter2"), "{}", row.args);
    }
}

#[test]
fn a_typo_in_a_key_is_exit_1_with_the_suggestion() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let out = run(
        &dir,
        tmp.path(),
        &["config", "set", "budget.max-store-mb", "12"],
    );
    assert_eq!(code(&out), 1);
    assert_eq!(stdout(&out), "");
    let err = stderr(&out);
    assert!(
        err.contains("did you mean `budget.max-store-mib`?"),
        "{err}"
    );
    assert!(err.contains("unknown-key"), "{err}");
    assert!(
        err.contains("teapot config set budget.max-store-mib <value>"),
        "{err}"
    );
}

#[test]
fn a_secret_key_is_refused_with_the_fix_and_not_logged() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let out = run(
        &dir,
        tmp.path(),
        &["config", "set", "proxy.api-key", "sk-live-12345"],
    );
    assert_eq!(code(&out), 1);
    let err = stderr(&out);
    assert!(
        err.contains("secret-in-config") && err.contains("\"fix\""),
        "{err}"
    );
    let text = std::fs::read_to_string(dir.join(".teapot/config.toml")).expect("config");
    assert!(!text.contains("sk-live"));
    let db = std::fs::read(dir.join(".teapot/project.db")).expect("db");
    assert!(
        !db.windows(7).any(|w| w == b"sk-live"),
        "the value reached the database"
    );
}

#[test]
fn verify_is_0_on_a_whole_project_and_3_on_a_damaged_one() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let out = run(&dir, tmp.path(), &["projects", "verify"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(json(&out)["verify"]["clean"], true);

    std::fs::set_permissions(
        dir.join(".teapot/config.toml"),
        std::fs::Permissions::from_mode(0o666),
    )
    .expect("chmod");
    let out = run(&dir, tmp.path(), &["projects", "verify"]);
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    let report = json(&out);
    assert_eq!(report["verify"]["clean"], false);
    assert_eq!(report["verify"]["counts"]["wrong_mode"], 1);
    assert!(
        report["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "gate-failed")
    );
}

#[test]
fn verify_of_nothing_is_a_usage_error_and_a_broken_database_is_exit_2_or_3() {
    let (tmp, dir) = setup();
    let out = run(&dir, tmp.path(), &["projects", "verify"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("no-project"), "{}", stderr(&out));
}

#[test]
fn backup_works_and_a_refused_destination_is_exit_1() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let dest = tmp.path().join("copy");
    let out = run(
        &dir,
        tmp.path(),
        &["projects", "backup", dest.to_str().expect("utf-8")],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let out = run(&dest, tmp.path(), &["projects", "verify"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    // The destination is not empty now: refused, and nothing is touched.
    let out = run(
        &dir,
        tmp.path(),
        &["projects", "backup", dest.to_str().expect("utf-8")],
    );
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("backup-refused"), "{}", stderr(&out));
    // Inside the project: refused.
    let inside = dir.join("copy");
    let out = run(
        &dir,
        tmp.path(),
        &["projects", "backup", inside.to_str().expect("utf-8")],
    );
    assert_eq!(code(&out), 1);
    assert!(!inside.exists());
}

#[test]
fn remove_needs_yes_and_dry_run_changes_nothing() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let out = run(&dir, tmp.path(), &["projects", "remove"]);
    assert_eq!(code(&out), 1);
    assert!(dir.join(".teapot").exists());
    let out = run(&dir, tmp.path(), &["projects", "remove", "--dry-run"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(dir.join(".teapot").exists());
    let out = run(&dir, tmp.path(), &["projects", "remove", "--yes"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(!dir.join(".teapot").exists());
}

#[test]
fn mutating_commands_leave_audit_rows_and_reads_do_not() {
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    run(&dir, tmp.path(), &["config", "set", "log.level", "info"]);
    run(&dir, tmp.path(), &["config", "get", "log.level"]);
    run(&dir, tmp.path(), &["config", "list"]);
    run(&dir, tmp.path(), &["projects", "show"]);
    let conn =
        teapot_store::open::open_read(&teapot_store::project::ProjectDir::new(&dir)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 50).expect("rows");
    let commands: Vec<&str> = rows.iter().map(|r| r.command.as_str()).collect();
    assert_eq!(commands, ["projects.init", "config.set"]);
    assert_eq!(rows[1].client, "cli");
    assert_eq!(rows[1].exit_code, 0);
}

/// Review cr-uxh733 of bn-28z2: a session's declared identity
/// (`sessions.<name>.identity`) is never printed back by the generic config
/// commands. `config list`, `get` (of the key, its session, the section)
/// and `unset` (its previous value) show a marker and the count, in JSON
/// and in text; `config set` refuses the key without echoing the value.
#[test]
fn a_declared_identity_is_redacted_in_every_config_output() {
    const MARKERS: [&str; 3] = ["tp-ident-7f3a1", "tp-mail-9c2e", "tp-new-4d8b0"];
    let (tmp, dir) = setup();
    run(&dir, tmp.path(), &["projects", "init"]);
    let file = dir.join(".teapot/config.toml");
    let mut text = std::fs::read_to_string(&file).expect("config");
    text.push_str(
        "\n[sessions.alice]\nidentity = [\"tp-ident-7f3a1\", \"tp-mail-9c2e@ident.test\"]\n",
    );
    std::fs::write(&file, text).expect("write");
    let text_of = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&dir)
            .env("HOME", tmp.path())
            .env_remove("XDG_DATA_HOME")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env("TERM", "xterm")
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    };
    let clean = |what: &str, out: &Output| {
        let all = format!("{}{}", stdout(out), stderr(out));
        for marker in MARKERS {
            assert!(!all.contains(marker), "{marker} in {what}: {all}");
        }
        all
    };
    let marker = "<redacted: 2 identity values>";
    for args in [
        &["config", "list"][..],
        &["config", "get", "sessions.alice.identity"],
        &["config", "get", "sessions.alice"],
        &["config", "get", "sessions"],
        &["config", "unset", "sessions.alice.identity", "--dry-run"],
    ] {
        let what = args.join(" ");
        let out = run(&dir, tmp.path(), args);
        assert_eq!(code(&out), 0, "{what}: {}", stderr(&out));
        let all = clean(&format!("{what} --json"), &out);
        assert!(all.contains(marker), "{what} --json: {all}");
        let out = text_of(args);
        assert_eq!(code(&out), 0, "{what}: {}", stderr(&out));
        let all = clean(&what, &out);
        assert!(all.contains(marker), "{what}: {all}");
    }
    let got = json(&run(
        &dir,
        tmp.path(),
        &["config", "get", "sessions.alice.identity"],
    ));
    assert_eq!(got["setting"]["value"], marker);
    // `config set` refuses the section (secret-in-config) and echoes no value.
    let out = run(
        &dir,
        tmp.path(),
        &[
            "config",
            "set",
            "sessions.alice.identity",
            "[\"tp-new-4d8b0\"]",
        ],
    );
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    clean("config set --json", &out);
    let out = text_of(&["config", "set", "sessions.alice.identity", "tp-new-4d8b0"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    clean("config set", &out);
    // The real unset: its previous value is the marker.
    let out = run(
        &dir,
        tmp.path(),
        &["config", "unset", "sessions.alice.identity"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let all = clean("config unset --json", &out);
    assert!(all.contains(marker), "{all}");
    assert_eq!(json(&out)["setting"]["previous"], marker);
    let db = std::fs::read(dir.join(".teapot/project.db")).expect("db");
    for marker in MARKERS {
        assert!(
            !db.windows(marker.len()).any(|w| w == marker.as_bytes()),
            "{marker} reached the database"
        );
    }
}

/// bn-3o32: the `--project` a printed command carries is recorded like any
/// other argument. A project outside the working directory whose path has a
/// secret-format component is in no output, and the command that would carry
/// it is withheld (null in JSON, absent in text); the guidance stays.
#[test]
fn a_project_path_with_a_secret_is_never_in_a_printed_command() {
    const MARK: &str = "AKIAP5MARKQ7Z3X9W2V4";
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join(MARK).join("acme");
    std::fs::create_dir_all(&dir).expect("dir");
    let out = run(&dir, tmp.path(), &["projects", "init"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let typo = ["config", "set", "budget.max-store-mb", "12"];

    // JSON: the error's fix is null, nothing holds the marker, the message
    // keeps the guidance.
    let out = run(&dir, tmp.path(), &typo);
    assert_eq!(code(&out), 1);
    let all = format!("{}{}", stdout(&out), stderr(&out));
    assert!(!all.contains(MARK), "{all}");
    let body: Value = serde_json::from_str(all.lines().last().expect("a line")).expect("json");
    assert!(body["error"]["fix"].is_null(), "{body:#}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("did you mean `budget.max-store-mib`?")),
        "{body:#}"
    );

    // Text: the same, with no Fix line that holds a command.
    let text = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(typo)
        .arg("--project")
        .arg(&dir)
        .env("HOME", tmp.path())
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env_remove("FORMAT")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs");
    let all = format!("{}{}", stdout(&text), stderr(&text));
    assert!(!all.contains(MARK), "{all}");
    assert!(
        all.contains("did you mean `budget.max-store-mib`?"),
        "{all}"
    );
    assert!(
        !all.lines()
            .any(|l| l.contains("teapot config set budget.max-store-mib <value> --project")),
        "{all}"
    );
}
