//! CLI tests of `teapot flows tag|note|delete`.
//!
//! Owner: bn-pfv.
//!
//! The binary runs over a project whose flows went in through the real store
//! writer (`flows::project`): offline, so the handlers write under the engine
//! lock, and then against a real engine on a control socket, so the writes go
//! through the engine's one store writer.

use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};

/// A body longer than the inline limit (256 KiB), so it is a file on disk.
fn big(tag: u8) -> Vec<u8> {
    vec![tag; 300 * 1024]
}

fn with_body(path: &str, host: &'static str, body: Vec<u8>) -> Spec {
    Spec {
        host,
        body,
        ..spec(path)
    }
}

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

/// Runs `args --json` and returns the parsed envelope, asserting `want` as
/// the exit code.
fn json(root: &Path, args: &[&str], want: i32) -> Value {
    let mut all = args.to_vec();
    all.push("--json");
    let out = run(root, &all);
    assert_eq!(
        code(&out),
        want,
        "{args:?}: {}{}",
        stdout(&out),
        stderr(&out)
    );
    // A success is on standard output, an error on standard error.
    let text = if want == 0 {
        stdout(&out)
    } else {
        stderr(&out)
    };
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn ids(value: &Value) -> Vec<u64> {
    value["flows"].as_array().map_or_else(Vec::new, |rows| {
        rows.iter().filter_map(|r| r["id"].as_u64()).collect()
    })
}

fn blob_files(root: &Path) -> usize {
    fn walk(dir: &Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |entries| {
            entries
                .flatten()
                .map(|e| {
                    let p = e.path();
                    if p.is_dir() { walk(&p) } else { 1 }
                })
                .sum()
        })
    }
    walk(&root.join(".teapot/blobs"))
}

fn rows(root: &Path, table: &str) -> i64 {
    let conn = teapot_store::open::open_read(&ProjectDir::new(root)).expect("open");
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .expect("count")
}

fn verified(root: &Path) {
    let out = run(root, &["projects", "verify"]);
    assert_eq!(code(&out), 0, "verify: {}{}", stdout(&out), stderr(&out));
}

/// Three flows: 1 and 2 share a big body, 3 has its own.
fn three() -> (tempfile::TempDir, PathBuf) {
    project(vec![
        with_body("/a", "a.example.com", big(1)),
        with_body("/b", "b.example.com", big(1)),
        with_body("/c", "c.example.com", big(3)),
    ])
}

#[test]
fn tagged_flows_are_found_by_the_tag_filter() {
    let (_tmp, root) = three();
    let tagged = json(&root, &["flows", "tag", "1,@last", "todo", "sqli:maybe"], 0);
    assert_eq!(tagged["tagged"]["count"], 2, "{tagged}");
    assert_eq!(tagged["tagged"]["added"], 4, "{tagged}");

    let found = json(&root, &["flows", "list", "tag:todo", "--fields", "id"], 0);
    let mut found = ids(&found);
    found.sort_unstable();
    assert_eq!(found, [1, 3]);

    // A filter names flows too; tagging again adds nothing.
    let again = json(&root, &["flows", "tag", "host:a.example.com", "todo"], 0);
    assert_eq!(again["tagged"]["flows"], serde_json::json!([1]), "{again}");
    assert_eq!(again["tagged"]["added"], 0, "{again}");

    let removed = json(&root, &["flows", "tag", "tag:todo", "todo", "--remove"], 0);
    assert_eq!(removed["tagged"]["removed"], 2, "{removed}");
    assert_eq!(
        ids(&json(&root, &["flows", "list", "tag:todo"], 0)),
        Vec::<u64>::new()
    );
    assert_eq!(
        ids(&json(&root, &["flows", "list", "tag:sqli:maybe"], 0)).len(),
        2
    );
    verified(&root);
}

/// The advice of an envelope: its `Next:` command and the types present.
fn next_and_types(v: &Value) -> (Option<String>, Vec<String>) {
    let advice = v["advice"].as_array().cloned().unwrap_or_default();
    let next = advice
        .iter()
        .find(|a| a["type"] == "next")
        .and_then(|a| a["command"].as_str().map(str::to_owned));
    let types = advice
        .iter()
        .filter_map(|a| a["type"].as_str().map(str::to_owned))
        .collect();
    (next, types)
}

/// bn-3kbm: after a tag is removed the next step is not a list by it; an
/// add still offers the tag filter; a change that changed nothing says so.
#[test]
fn tag_advice_follows_the_resulting_state() {
    let (_tmp, root) = three();
    let added = json(&root, &["flows", "tag", "1,3", "todo"], 0);
    let (next, types) = next_and_types(&added);
    assert_eq!(
        next.as_deref(),
        Some("teapot flows list tag:todo"),
        "{added}"
    );
    assert!(!types.contains(&"tag-unchanged".to_owned()), "{added}");

    // Add again: nothing changed, said so, the filter is still relevant.
    let again = json(&root, &["flows", "tag", "1", "todo"], 0);
    let (next, types) = next_and_types(&again);
    assert!(types.contains(&"tag-unchanged".to_owned()), "{again}");
    assert_eq!(
        next.as_deref(),
        Some("teapot flows list tag:todo"),
        "{again}"
    );

    // Remove from one flow: look at that flow, not at the removed tag.
    let one = json(&root, &["flows", "tag", "1", "todo", "--remove"], 0);
    assert_eq!(one["tagged"]["removed"], 1, "{one}");
    let (next, types) = next_and_types(&one);
    assert_eq!(next.as_deref(), Some("teapot flows show 1"), "{one}");
    assert!(!types.contains(&"tag-unchanged".to_owned()), "{one}");

    // Remove from several: the plain listing.
    let many = json(&root, &["flows", "tag", "1,3", "todo", "--remove"], 0);
    let (next, _) = next_and_types(&many);
    assert_eq!(next.as_deref(), Some("teapot flows list"), "{many}");

    // Remove a tag no flow has: nothing removed, said so, still no tag filter.
    let noop = json(&root, &["flows", "tag", "1", "todo", "--remove"], 0);
    assert_eq!(noop["tagged"]["removed"], 0, "{noop}");
    let (next, types) = next_and_types(&noop);
    assert!(types.contains(&"tag-unchanged".to_owned()), "{noop}");
    assert_eq!(next.as_deref(), Some("teapot flows show 1"), "{noop}");
}

#[test]
fn bad_tags_and_missing_flows_change_nothing() {
    let (_tmp, root) = three();
    let bad = json(&root, &["flows", "tag", "1", "has space"], 1);
    assert_eq!(bad["error"]["reason"], "invalid-tag", "{bad}");
    let missing = json(&root, &["flows", "tag", "1,99", "todo"], 1);
    assert_eq!(missing["error"]["reason"], "no-such-flow", "{missing}");
    assert_eq!(
        ids(&json(&root, &["flows", "list", "tag:todo"], 0)),
        Vec::<u64>::new()
    );
    let none = json(
        &root,
        &["flows", "tag", "host:nowhere.example.com", "todo"],
        1,
    );
    assert_eq!(none["error"]["reason"], "no-flow-matches", "{none}");
}

#[test]
fn a_note_is_set_replaced_and_cleared() {
    let (_tmp, root) = three();
    let set = json(&root, &["flows", "note", "2", "check the Origin header"], 0);
    assert_eq!(set["noted"]["flow"], 2, "{set}");
    assert_eq!(set["noted"]["previous"], Value::Null);
    let replaced = json(&root, &["flows", "note", "@-2", "second thoughts"], 0);
    assert_eq!(
        replaced["noted"]["previous"], "check the Origin header",
        "{replaced}"
    );
    assert_eq!(replaced["noted"]["selector"], "@-2");
    let note: Option<String> = {
        let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
        conn.query_row("SELECT note FROM flows WHERE id = 2", [], |r| r.get(0))
            .expect("note")
    };
    assert_eq!(note.as_deref(), Some("second thoughts"));
    // bn-1ti: `flows show` gives the note (the TUI's Notes tab shows it).
    let shown = json(&root, &["flows", "show", "2"], 0);
    assert_eq!(shown["flow"]["note"], "second thoughts", "{shown}");
    let cleared = json(&root, &["flows", "note", "2", "--clear"], 0);
    assert_eq!(cleared["noted"]["note"], Value::Null, "{cleared}");
    assert_eq!(cleared["noted"]["previous"], "second thoughts");
    // Neither or both is a usage error.
    assert_eq!(code(&run(&root, &["flows", "note", "2"])), 1);
    assert_eq!(
        code(&run(&root, &["flows", "note", "2", "x", "--clear"])),
        1
    );
    assert_eq!(code(&run(&root, &["flows", "note", "99", "x"])), 1);
}

#[test]
fn delete_off_a_terminal_without_yes_deletes_nothing() {
    let (_tmp, root) = three();
    let out = run(&root, &["flows", "delete", "1"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    assert_eq!((rows(&root, "flows"), blob_files(&root)), (3, 2));
    let out = run(&root, &["flows", "delete", "host:a.example.com"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(rows(&root, "flows"), 3);
}

#[test]
fn dry_run_lists_what_would_go_and_deletes_nothing() {
    let (_tmp, root) = three();
    let dry = json(&root, &["flows", "delete", "1,3", "--dry-run"], 0);
    assert_eq!(dry["deleted"]["dry_run"], true, "{dry}");
    assert_eq!(dry["deleted"]["flows"], serde_json::json!([1, 3]), "{dry}");
    assert_eq!(dry["deleted"]["deleted"], 0);
    assert_eq!((rows(&root, "flows"), blob_files(&root)), (3, 2));
}

#[test]
fn delete_collects_blobs_and_the_project_still_verifies() {
    let (_tmp, root) = three();
    // Flow 1 shares its body with flow 2: the body stays. Flow 3's goes.
    let first = json(&root, &["flows", "delete", "1", "--yes"], 0);
    assert_eq!(first["deleted"]["deleted"], 1, "{first}");
    assert_eq!(first["deleted"]["collection"], "done", "{first}");
    assert_eq!(first["deleted"]["files_removed"], 0, "{first}");
    assert_eq!((rows(&root, "flows"), blob_files(&root)), (2, 2));
    verified(&root);

    let second = json(
        &root,
        &["flows", "delete", "host:c.example.com", "--yes"],
        0,
    );
    assert_eq!(second["deleted"]["files_removed"], 1, "{second}");
    assert_eq!(blob_files(&root), 1);
    verified(&root);

    let last = json(&root, &["flows", "delete", "@last", "--yes"], 0);
    assert_eq!(last["deleted"]["flows"], serde_json::json!([2]), "{last}");
    assert_eq!(
        (
            rows(&root, "flows"),
            rows(&root, "blobs"),
            blob_files(&root)
        ),
        (0, 0, 0),
        "no orphaned blob remains"
    );
    verified(&root);
}

#[test]
fn a_flow_still_being_captured_is_not_deleted() {
    let (_tmp, root) = three();
    {
        // Stand in for a flow the proxy is still capturing.
        let dir = ProjectDir::new(&root);
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute("UPDATE flows SET state = 'live' WHERE id = 2", [])
            .expect("live");
    }
    let refused = json(&root, &["flows", "delete", "1,2", "--yes"], 1);
    assert_eq!(refused["error"]["reason"], "flows-held", "{refused}");
    let dry = json(&root, &["flows", "delete", "1,2", "--dry-run"], 1);
    assert_eq!(dry["error"]["reason"], "flows-held", "{dry}");
    assert_eq!(rows(&root, "flows"), 3, "nothing was deleted");
}

fn attached_selection_resolves_in_flow_lists<F, P>(
    root: &Path,
    vars: &[(&str, PathBuf)],
    cli: &F,
    parse: &P,
) where
    F: Fn(&[&str]) -> Output,
    P: Fn(&Output, i32) -> Value,
{
    // An attached TUI with no selection gives the structured selector error;
    // selecting a flow then works in a mixed comma-separated ID list.
    let mut attach = Command::new(env!("CARGO_BIN_EXE_teapot"));
    attach
        .args(["clients", "attach", "--json", "--project"])
        .arg(root)
        .env("HOME", root)
        .env_remove("TEAPOT_FORMAT")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in vars {
        attach.env(k, v);
    }
    let mut attach = attach.spawn().expect("attach client");
    let mut first = String::new();
    std::io::BufReader::new(attach.stdout.take().expect("attach stdout"))
        .read_line(&mut first)
        .expect("attached item");
    assert!(first.contains("tui-1"), "{first}");

    let missing = cli(&["flows", "tag", "1,@sel", "todo"]);
    assert_eq!(
        code(&missing),
        1,
        "{}{}",
        stdout(&missing),
        stderr(&missing)
    );
    let missing: Value = serde_json::from_str(stderr(&missing).trim()).expect("error JSON");
    assert_eq!(missing["error"]["reason"], "sel-empty", "{missing}");
    assert_eq!(missing["error"]["fix"], "teapot clients list", "{missing}");

    let selected = parse(&cli(&["clients", "select", "tui-1", "--flow", "2"]), 0);
    assert_eq!(selected["selected"]["flow"], 2, "{selected}");
    let mixed = parse(&cli(&["flows", "tag", "1,@sel,@sel", "selected"]), 0);
    assert_eq!(
        mixed["tagged"]["flows"],
        serde_json::json!([1, 2]),
        "{mixed}"
    );
    assert_eq!(mixed["tagged"]["count"], 2, "duplicates name one flow");
    assert!(
        mixed["advice"]
            .as_array()
            .is_some_and(|advice| advice.iter().any(|a| a["type"] == "selector-resolved")),
        "{mixed}"
    );
    // bn-e3up: a confirmation names the call it asks about, with every
    // selector resolved to the id it named then, so the yes of a prompt
    // cannot reach another flow when the selection moves or a flow arrives.
    let resolved_of = |args: &[&str]| -> Option<Value> {
        let out = cli(args);
        assert_eq!(code(&out), 1, "{args:?}: {}{}", stdout(&out), stderr(&out));
        let value: Value = serde_json::from_str(stderr(&out).trim()).expect("error JSON");
        assert_eq!(value["error"]["reason"], "confirmation-required", "{value}");
        value["advice"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["type"] == "resolved-call"))
            .map(|a| serde_json::from_str(a["message"].as_str().expect("text")).expect("JSON"))
    };
    let named = resolved_of(&["flows", "delete", "@sel:tui-1"]).expect("a resolved call");
    assert_eq!(
        named,
        serde_json::json!([{"arg": "target", "typed": "@sel:tui-1", "id": 2}])
    );
    let last = resolved_of(&["flows", "delete", "@last"]).expect("a resolved call");
    assert_eq!(
        last,
        serde_json::json!([{"arg": "target", "typed": "@last", "id": 3}])
    );
    let listed = resolved_of(&["flows", "delete", "1,@last,@sel:tui-1"]).expect("a resolved call");
    assert_eq!(
        listed,
        serde_json::json!([
            {"arg": "target", "part": 1, "typed": "@last", "id": 3},
            {"arg": "target", "part": 2, "typed": "@sel:tui-1", "id": 2},
        ])
    );
    assert_eq!(
        resolved_of(&["flows", "delete", "2"]),
        None,
        "nothing to resolve"
    );
    attach.kill().expect("detach client");
    attach.wait().expect("reap client");
}

#[test]
fn through_a_running_engine_the_one_writer_does_the_work() {
    let (tmp, root) = three();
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
    let cli = |args: &[&str]| {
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
            .stdin(Stdio::null());
        for (k, v) in &vars {
            command.env(k, v);
        }
        command.output().expect("teapot runs")
    };
    let parse = |out: &Output, want: i32| -> Value {
        assert_eq!(code(out), want, "{}{}", stdout(out), stderr(out));
        serde_json::from_str(stdout(out).trim()).unwrap_or(Value::Null)
    };

    let tagged = parse(&cli(&["flows", "tag", "host:a.example.com", "todo"]), 0);
    assert_eq!(tagged["tagged"]["added"], 1, "{tagged}");
    let found = parse(&cli(&["flows", "list", "tag:todo", "--fields", "id"]), 0);
    assert_eq!(ids(&found), [1]);

    attached_selection_resolves_in_flow_lists(&root, &vars, &cli, &parse);

    let noted = parse(&cli(&["flows", "note", "1", "via the engine"]), 0);
    assert_eq!(noted["noted"]["flow"], 1, "{noted}");

    // Without --yes: refused, nothing deleted.
    assert_eq!(code(&cli(&["flows", "delete", "1"])), 1);
    assert_eq!(rows(&root, "flows"), 3);
    let deleted = parse(&cli(&["flows", "delete", "1,3", "--yes"]), 0);
    assert_eq!(deleted["deleted"]["deleted"], 2, "{deleted}");
    assert_eq!(deleted["deleted"]["collection"], "done", "{deleted}");
    // Flow 2 still uses the shared body; flow 3's file is gone.
    assert_eq!((rows(&root, "flows"), blob_files(&root)), (1, 1));
    let verify = cli(&["projects", "verify"]);
    assert_eq!(code(&verify), 0, "{}{}", stdout(&verify), stderr(&verify));

    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
}
