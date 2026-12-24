//! bn-37b2: the audit log (and the job rows) never hold a credential a
//! person typed as a command argument: an inline header value, a body, a
//! `--set` value, user information or a secret query parameter of a URL.
//! The rows still say what was sent where: the method, the host, the path,
//! the header name, the point and the parameter names.
//!
//! Over a real engine (`macros_run::World`: a project in a temporary
//! directory, private HOME, loopback only, the testbed in scope).

use std::fmt::Write as _;

use serde_json::Value;

use crate::macros_run::World;

/// A header value typed on the command line.
const K: &str = "K1hdr-5c1e9a7b3d";
/// A query parameter value with a sensitive name.
const K2: &str = "K2url-8f2b6d4a0e";
/// A password in a typed body.
const K3: &str = "K3body-2a7c9e1b5f";
/// A `--set` value.
const K4: &str = "K4set-6d3f1b8c2a";
/// The password of a URL's user information.
const K5: &str = "K5user-9b4e2c7a1d";

/// Every marker this test plants.
const MARKERS: [&str; 5] = [K, K2, K3, K4, K5];

fn holds_marker(text: &str) -> Vec<&'static str> {
    MARKERS.into_iter().filter(|m| text.contains(m)).collect()
}

/// The audit rows of `command`, once there is one (newest first).
fn rows(world: &World, command: &str) -> Vec<Value> {
    world
        .audited(command, 1)
        .into_iter()
        .filter(|e| e.command == command)
        .map(|e| serde_json::from_str(&e.args).expect("args are JSON"))
        .collect()
}

/// Every row of the `jobs` table, every column, as text.
fn job_table(world: &World) -> String {
    let conn = world.store();
    let mut st = conn.prepare("SELECT * FROM jobs").expect("jobs");
    let columns = st.column_count();
    let mut out = String::new();
    let mut q = st.query([]).expect("query");
    while let Some(row) = q.next().expect("row") {
        for c in 0..columns {
            let _ = write!(out, "{:?}|", row.get_ref(c).expect("cell"));
        }
        out.push('\n');
    }
    out
}

#[test]
fn typed_credentials_never_reach_the_audit_log_and_the_row_still_says_where() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let host = tb.trim_start_matches("http://").to_owned();

    // 1. `requests send` with a header, a URL parameter and a body.
    let header = format!("X-Api-Key: {K}");
    let url = format!("{tb}/app/p?q=hello&api_key={K2}");
    let body = format!("password={K3}");
    let set = format!("query:page={K4}");
    let (exit, answer) = world.json(&[
        "requests",
        "send",
        "POST",
        &url,
        "--session",
        "none",
        "-H",
        &header,
        "--body",
        &body,
        "--set",
        &set,
    ]);
    assert!(matches!(exit, 0 | 2), "{answer:#}");
    let flow = answer["sent"]["flow"].as_u64().expect("a flow").to_string();

    let send = rows(&world, "requests.send");
    assert_eq!(send.len(), 1, "{send:#?}");
    let row = &send[0];
    let text = row.to_string();
    assert!(
        holds_marker(&text).is_empty(),
        "the audit row holds {:?}: {text}",
        holds_marker(&text)
    );
    // What was sent where: method, host, path, header and parameter names.
    // bn-13yf round 10: the method has no class: its size.
    assert_eq!(row["method"], "[REDACTED 4 bytes]", "{row:#}");
    let recorded = row["url"].as_str().expect("the URL");
    assert!(
        recorded.contains(&host) && recorded.contains("/app/p"),
        "{recorded}"
    );
    assert!(
        recorded.contains("q=hello") && recorded.contains("api_key="),
        "{recorded}"
    );
    assert_eq!(row["header"][0]["name"], "X-Api-Key", "{row:#}");
    assert_eq!(row["header"][0]["value"]["length"], K.len(), "{row:#}");
    assert_eq!(row["body"]["length"], body.len(), "{row:#}");
    assert_eq!(row["set"][0]["point"], "query:page", "{row:#}");

    // 2. `flows replay` of that flow, with user information in nothing but
    // the same kinds of inline parts.
    let (exit, replayed) = world.json(&[
        "flows",
        "replay",
        &flow,
        "--session",
        "none",
        "--header",
        &header,
        "--body",
        &body,
        "--set",
        &set,
    ]);
    assert!(matches!(exit, 0 | 2), "{replayed:#}");
    let replay = rows(&world, "flows.replay");
    let text = Value::Array(replay.clone()).to_string();
    assert!(holds_marker(&text).is_empty(), "{text}");
    assert_eq!(replay[0]["header"][0]["name"], "X-Api-Key", "{text}");
    assert_eq!(replay[0]["set"][0]["point"], "query:page", "{text}");

    // 3. `scan start` with a URL target: user information and a secret
    // parameter in it. Whatever the scan answers, the row and the job row
    // hold neither.
    let target = format!("http://bob:{K5}@{host}/app/p?api_key={K2}");
    let (_exit, scanned) = world.json(&["scan", "start", &target, "--passive", "--wait", "--yes"]);
    let scan = rows(&world, "scan.start");
    let text = Value::Array(scan.clone()).to_string();
    assert!(holds_marker(&text).is_empty(), "{text}");
    let recorded = scan[0]["target"].as_str().unwrap_or_default();
    assert!(
        recorded.starts_with(&format!("http://{host}/app/p?api_key=")),
        "{recorded} ({scanned:#})"
    );

    // Nothing else in the audit log or the job rows holds a marker either
    // (the engine's own `proxy start` row included).
    let all = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    assert!(holds_marker(&all).is_empty(), "{all}");
    let jobs = job_table(&world);
    assert!(holds_marker(&jobs).is_empty(), "{jobs}");

    // Not vacuous: the request that went out held the markers.
    let shown = world.flow(flow.parse().expect("id")).to_string();
    assert!(
        shown.contains(K) && shown.contains(K3),
        "the flow should hold what was sent"
    );
}

/// bn-4j5i: a `set-header` value.
const R1: &str = "R1hdr-3e8a1c5b7d";
/// A `replace` pattern.
const R2: &str = "R2pat-7b2d9f4a1c";
/// A `replace` replacement.
const R3: &str = "R3rep-1c6e3a8d5f";
/// The password of a `map-remote` destination's user information.
const R4: &str = "R4user-5a9c2e7b3d";
/// A sensitive query value of a `map-remote` destination.
const R5: &str = "R5url-8d1f6b3a9e";
/// A word after `run --`.
const R6: &str = "R6word-2f7a4c9e1b";
/// A credential inside a later word after `run --`.
const R7: &str = "R7flag-6c3e8a1d5f";

/// Every marker the rules and run test plants.
const RULE_MARKERS: [&str; 7] = [R1, R2, R3, R4, R5, R6, R7];

fn holds_rule_marker(text: &str) -> Vec<&'static str> {
    RULE_MARKERS
        .into_iter()
        .filter(|m| text.contains(m))
        .collect()
}

/// The audit rows of `command`, once there are `n` (in the order written).
fn rows_n(world: &World, command: &str, n: usize) -> Vec<Value> {
    world
        .audited(command, n)
        .into_iter()
        .filter(|e| e.command == command)
        .map(|e| serde_json::from_str(&e.args).expect("args are JSON"))
        .collect()
}

/// A reference to `text`, as the record holds it.
fn reference(text: &str) -> Value {
    teapot_api::registry::reference(text)
}

/// The audit rows of `rules add` and `run --` hold no value typed in a
/// rule's arguments or in the command's words; they keep the rule kind, the
/// filter, the name, the target, the header name, the destination's host and
/// path, the file, and the program.
///
/// Only the RECORD of the command is redacted. The stored rule keeps its
/// real value (it must, to work), so `rules list` still shows it: this test
/// checks that too, and nothing here changes what `rules list` prints.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, every rule kind and run, read back in one place"
)]
fn rule_arguments_and_run_words_never_reach_the_audit_log() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let host = tb.trim_start_matches("http://").to_owned();

    // Every kind `rules add` takes (`RuleKind`): block, map-remote,
    // map-local, set-header (set and --remove), replace (body and headers).
    let header = format!("Authorization: Bearer {R1}");
    // A destination is a scheme, a host and a port; one with user
    // information and a query is refused (exit 1), and the refusal is
    // recorded all the same.
    let to = format!("http://bob:{R4}@{host}/staging?api_key={R5}&q=1");
    let adds: Vec<(Vec<String>, i32)> = vec![
        (
            vec![
                "block".into(),
                "path:/blocked".into(),
                "--name".into(),
                "no-ads".into(),
            ],
            0,
        ),
        (
            vec!["map-remote".into(), "path:/moved".into(), tb.clone()],
            0,
        ),
        (vec!["map-remote".into(), "path:/moved".into(), to], 1),
        (
            vec![
                "map-local".into(),
                "path:/local".into(),
                "fixtures/answer.json".into(),
            ],
            0,
        ),
        (
            vec![
                "set-header".into(),
                "-".into(),
                header,
                "--name".into(),
                "auth".into(),
            ],
            0,
        ),
        (
            vec![
                "set-header".into(),
                "-".into(),
                "X-Debug".into(),
                "--remove".into(),
            ],
            0,
        ),
        (
            vec![
                "replace".into(),
                "-".into(),
                R2.into(),
                R3.into(),
                "--target".into(),
                "headers".into(),
            ],
            0,
        ),
    ];
    for (add, want) in &adds {
        let mut args = vec!["rules", "add"];
        args.extend(add.iter().map(String::as_str));
        let (exit, answer) = world.json(&args);
        assert_eq!(exit, *want, "{args:?}: {answer:#}");
    }

    // In the order of `adds`.
    let rules = rows_n(&world, "rules.add", adds.len());
    assert_eq!(rules.len(), adds.len(), "{rules:#?}");
    let text = Value::Array(rules.clone()).to_string();
    assert!(
        holds_rule_marker(&text).is_empty(),
        "the audit rows hold {:?}: {text}",
        holds_rule_marker(&text)
    );
    // block: kind, filter and name kept; it takes no arguments.
    assert_eq!(rules[0]["kind"], "block", "{text}");
    assert_eq!(rules[0]["filter"], "path:/blocked", "{text}");
    // bn-13yf round 10: a rule's name has no class: its size.
    assert_eq!(rules[0]["name"], "[REDACTED 6 bytes]", "{text}");
    assert!(rules[0].get("args").is_none(), "{text}");
    // map-remote: the destination is recorded as a URL (host and path
    // kept, user information gone, a sensitive parameter value masked).
    assert_eq!(rules[1]["args"], serde_json::json!([tb]), "{text}");
    assert_eq!(
        rules[2]["args"],
        serde_json::json!([format!("http://{host}/staging?api_key=[REDACTED]&q=1")]),
        "{text}"
    );
    // map-local: the file is kept (a path on this machine, not a value).
    assert_eq!(
        rules[3]["args"],
        serde_json::json!(["fixtures/answer.json"]),
        "{text}"
    );
    // set-header: the name kept, the value a reference.
    assert_eq!(
        rules[4]["args"],
        serde_json::json!([{"name": "Authorization", "value": reference(&format!("Bearer {R1}"))}]),
        "{text}"
    );
    assert_eq!(rules[4]["name"], "[REDACTED 4 bytes]", "{text}");
    // set-header --remove: only a name, kept.
    assert_eq!(
        rules[5]["args"],
        serde_json::json!([{"name": "X-Debug"}]),
        "{text}"
    );
    assert_eq!(rules[5]["remove"], true, "{text}");
    // replace: the pattern and the replacement are references; the target kept.
    assert_eq!(
        rules[6]["args"],
        serde_json::json!([reference(R2), reference(R3)]),
        "{text}"
    );
    assert_eq!(rules[6]["target"], "headers", "{text}");

    // The stored rules keep their values (not vacuous: what was typed
    // reached the rule), and `rules list` shows them as before.
    let (exit, listed) = world.json(&["rules", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    let listed = listed.to_string();
    for marker in [R1, R2, R3] {
        assert!(listed.contains(marker), "{marker} not in {listed}");
    }

    // `run -- <program> <words>`: the program kept, every later word a
    // reference.
    let flag = format!("--token={R7}");
    let out = world.run(&["run", "--", "/bin/echo", R6, &flag]); // skip-guard: test data: a path given to the code under test, never looked up here
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(R6),
        "the command ran with its words"
    );
    let run = rows_n(&world, "run", 1);
    assert_eq!(run.len(), 1, "{run:#?}");
    let text = run[0].to_string();
    assert!(
        holds_rule_marker(&text).is_empty(),
        "the audit row holds {:?}: {text}",
        holds_rule_marker(&text)
    );
    assert_eq!(
        run[0]["command"],
        // skip-guard: test data: a path given to the code under test, never looked up here
        serde_json::json!(["/bin/echo", reference(R6), reference(&flag)]),
        "{text}"
    );

    // Nothing else in the audit log or the job rows holds a marker either.
    let all = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    assert!(holds_rule_marker(&all).is_empty(), "{all}");
    let jobs = job_table(&world);
    assert!(holds_rule_marker(&jobs).is_empty(), "{jobs}");
}

/// bn-f11l: a credential under a name the rules do not know.
const D1: &str = "D1key-4b8e2a6c0d";
/// A typed message body under a name the rules do not know.
const D2: &str = "D2note-7a3c9e5b1f";
/// The same two values given to the command that declares nothing.
const D3: &str = "D3key-9c1e5a7b3d";
const D4: &str = "D4note-2e6b8d0a4c";

/// A script command that declares how its arguments are recorded, and one
/// that does not.
const ACME: &str = r#"local t = require("teapot")

t.command("acme.login", {
  summary = "Logs in",
  mutates = true,
  level = 1,
  args = {
    { name = "key", type = "string", secret = true, help = "The key" },
    { name = "note", type = "string", redact = "body", help = "A message" },
    { name = "label", type = "string", redact = "kept", help = "A name, no value" },
  },
}, function(args) return { ok = true } end)

t.command("acme.plain", {
  summary = "Declares nothing",
  mutates = true,
  level = 1,
  args = {
    { name = "key", type = "string" },
    { name = "note", type = "string" },
  },
}, function(args) return { ok = true } end)
"#;

/// A script's `secret = true` and `redact = "body"` keep the typed values out
/// of every audit row and the jobs table, and the row still has the shape the
/// declaration promises. The control command, with the same arguments and no
/// declaration, shows what the declarations prevent: its row holds them.
#[test]
fn a_script_commands_declared_secret_and_class_keep_typed_values_out_of_the_log() {
    let world = World::with_scripts(&[], &[("acme", ACME)]);
    let (exit, answer) = world.json(&[
        "acme", "login", "--key", D1, "--note", D2, "--label", "primary",
    ]);
    assert_eq!(exit, 0, "{answer:#}");
    let declared = rows(&world, "acme.login");
    assert_eq!(declared.len(), 1, "{declared:#?}");
    let row = &declared[0];
    // The recorded structure.
    assert_eq!(row["key"], serde_json::json!({"secret": "key"}), "{row:#}");
    assert_eq!(row["note"]["length"], D2.len(), "{row:#}");
    assert_eq!(
        row["note"]["sha256"].as_str().map(str::len),
        Some(64),
        "{row:#}"
    );
    assert_eq!(row["label"], "primary", "kept: recorded as given: {row:#}");
    println!("redacted audit row: {row}");

    // Control: the same values under a command that declares nothing. Since
    // bn-13yf round 10 text of no class is recorded as its size, so the
    // undeclared command's row holds the sizes, not the values.
    let (exit, answer) = world.json(&["acme", "plain", "--key", D3, "--note", D4]);
    assert_eq!(exit, 0, "{answer:#}");
    let plain = rows(&world, "acme.plain");
    assert_eq!(
        plain[0]["key"],
        format!("[REDACTED {} bytes]", D3.len()),
        "undeclared: its size: {plain:#?}"
    );

    // Nothing the declared command was given is anywhere in the log or jobs.
    let all = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    let jobs = job_table(&world);
    for marker in [D1, D2, D3, D4] {
        assert!(!all.contains(marker), "{marker} in the audit log: {all}");
        assert!(!jobs.contains(marker), "{marker} in the jobs table: {jobs}");
    }
}

/// bn-36jp: the password of a scan target's user information.
const S1: &str = "S1user-4d8b2f6a9c";
/// A value of the target's `api_key` (a sensitive name).
const S2: &str = "S2key-7e3a9c1d5b";
/// An AWS access key id under the neutral name `ref` (a secret format).
const S3: &str = "AKIAK6MARKQ7Z3X9W2V4";

/// Every marker the scan target test plants.
const SCAN_MARKERS: [&str; 3] = [S1, S2, S3];

fn holds_scan_marker(text: &str) -> Vec<&'static str> {
    SCAN_MARKERS
        .into_iter()
        .filter(|m| text.contains(m))
        .collect()
}

/// Every file under `dir`, recursively.
fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() && !path.is_symlink() {
            out.extend(files_under(&path));
        } else if path.is_file() {
            out.push(path);
        }
    }
    out
}

/// bn-3o32: nowhere in `value` is a `command` or a `fix` present beside a
/// `command_redacted: true`, and no advice carries a command whose text holds
/// the sanitized marker `[REDACTED]`.
fn no_actionable_redacted_command(value: &Value) {
    match value {
        Value::Object(map) => {
            if map.get("command_redacted") == Some(&Value::Bool(true)) {
                assert!(
                    map.get("command").is_none_or(Value::is_null),
                    "a redacted command is a command field: {value:#}"
                );
            }
            if let Some(Value::String(command)) = map.get("command") {
                assert!(
                    !command.contains("[REDACTED]"),
                    "a sanitized line is a command: {command}"
                );
            }
            map.values().for_each(no_actionable_redacted_command);
        }
        Value::Array(items) => items.iter().for_each(no_actionable_redacted_command),
        _ => {}
    }
}

/// bn-36jp: a scan's derived rerun commands (`probe.command`, the thorough
/// profile; `methods.command`) and its selection are built from the target
/// as the audit log records it. A target with user information, a
/// sensitive parameter and a secret-formatted value under a neutral name
/// leaves none of them in the dry run, the start result, `scan status`,
/// `jobs list`, the job row (initial settings and the stored result), the
/// audit log or the engine's log; the command is still given, redacted, and
/// the advice says so.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, one scan, every place its commands could surface"
)]
fn a_scan_targets_credentials_never_reach_its_derived_commands_rows_or_logs() {
    let world = World::with_log(&[], Some("trace"));
    let tb = world.tb_origin();
    let host = tb.trim_start_matches("http://").to_owned();
    // History under the target: a page whose `page` is silent, so the
    // checks that wait for a reaction skip it and the advice names the
    // thorough command.
    let (exit, sent) = world.json(&[
        "requests",
        "send",
        "GET",
        &format!("{tb}/app/vuln/xss/html?page=1"),
        "--session",
        "none",
    ]);
    assert!(matches!(exit, 0 | 2), "{sent:#}");
    // A POST under the target: an endpoint whose method the scan skips, so
    // the advice names the command that includes it (`methods.command`).
    let (exit, sent) = world.json(&[
        "requests",
        "send",
        "POST",
        &format!("{tb}/app/vuln/xss/html?page=2"),
        "--session",
        "none",
    ]);
    assert!(matches!(exit, 0 | 2), "{sent:#}");
    let target = format!("http://bob:{S1}@{host}/app/vuln/xss/html?api_key={S2}&ref={S3}");
    let clean = |what: &str, text: &str| {
        let found = holds_scan_marker(text);
        assert!(found.is_empty(), "{what} holds {found:?}: {text}");
    };

    // The dry run: the plan, the selection and the commands.
    let (exit, dry) = world.json(&["scan", "start", &target, "--checks", "xss", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    clean("the dry run", &dry.to_string());
    // bn-3o32: a line that recording changed is never a command field: the
    // field is null, the flag says why, and the sanitized line is in the
    // text of the advice with the note.
    no_actionable_redacted_command(&dry);
    assert!(dry["scan"]["probe"]["command"].is_null(), "{dry:#}");
    assert_eq!(dry["scan"]["probe"]["command_redacted"], true, "{dry:#}");
    let gated = dry["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "reaction-gated")
        .unwrap_or_else(|| panic!("{dry:#}"));
    let message = gated["message"].as_str().expect("a message");
    assert!(
        message.contains("redacted in that command")
            && message.contains("--profile thorough")
            && message.contains(&format!("http://{host}/app/vuln/xss/html?api_key=")),
        "{gated:#}"
    );
    assert!(gated["command"].is_null(), "{gated:#}");

    // The scan itself, its status and the job list.
    let (exit, started) = world.json(&[
        "scan", "start", &target, "--checks", "xss", "--wait", "--yes",
    ]);
    assert!(matches!(exit, 0 | 3), "{started:#}");
    clean("the start result", &started.to_string());
    assert_eq!(started["scan"]["state"], "completed", "{started:#}");
    assert!(
        started["scan"]["probe"]["skipped_silent"].as_u64() > Some(0),
        "{started:#}"
    );
    assert!(
        started["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "skipped-silent"),
        "{started:#}"
    );
    let job = started["scan"]["job"].as_u64().expect("a job").to_string();
    let (exit, status) = world.json(&["scan", "status", &job]);
    assert_eq!(exit, 0, "{status:#}");
    clean("scan status", &status.to_string());
    // The stored result round-trips with the same shape: no command, the flag.
    no_actionable_redacted_command(&status);
    assert!(status["scan"]["probe"]["command"].is_null(), "{status:#}");
    assert_eq!(
        status["scan"]["probe"]["command_redacted"], true,
        "{status:#}"
    );
    assert!(
        status["scan"]["methods"]["points"].as_u64() > Some(0),
        "the POST under the target is skipped: {status:#}"
    );
    assert!(status["scan"]["methods"]["command"].is_null(), "{status:#}");
    assert_eq!(
        status["scan"]["methods"]["command_redacted"], true,
        "{status:#}"
    );
    let skipped = status["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "methods-skipped")
        .unwrap_or_else(|| panic!("{status:#}"));
    assert!(skipped["command"].is_null(), "{skipped:#}");
    // bn-1fva: the stored report has no line; the advice says it is not
    // stored and what to add, never that it holds a credential.
    let message = skipped["message"].as_str().expect("a message");
    assert!(
        message.contains("the same call with `--methods all --yes` (its line is not stored")
            && !message.contains("holds a credential"),
        "{message}"
    );
    no_actionable_redacted_command(&started);
    let (exit, jobs) = world.json(&["jobs", "list"]);
    assert_eq!(exit, 0, "{jobs:#}");
    clean("jobs list", &jobs.to_string());

    // The job row (settings and result), the audit log and the logs.
    clean("the jobs table", &job_table(&world));
    clean(
        "the audit log",
        &format!(
            "{:?}",
            teapot_store::audit::recent(&world.store(), 1000).expect("rows")
        ),
    );
    crate::engine_log::settled(|| world.json(&["proxy", "status"]).1);
    let logs = files_under(&world.root().join("state/teapot/logs"));
    assert!(!logs.is_empty(), "no engine log");
    for path in logs {
        let text = String::from_utf8_lossy(&std::fs::read(&path).expect("read")).into_owned();
        clean(&path.display().to_string(), &text);
    }
}

/// A username alone in a URL's user information (no password): the shape a
/// URL rule that looks only for `user:password` misses.
const USER_ONLY: &str = "U6sensitive-user-4d8a1c";

/// A value under a sensitive query name (`session_id`) of a URL term that
/// follows a tab in a filter: the filter lexer splits there, a recorder that
/// splits at spaces only does not.
const AFTER_TAB: &str = "T7after-tab-9b2e5f";

/// bn-3o32: the `scan start` target is a FILTER, a URL or a flow, and is
/// recorded by the strictest rule that could apply. A username-only user
/// information in a `url:` term of a filter, and in a bare URL, is in none of
/// the audit rows, the job rows, the output or the stored result; the derived
/// commands (`probe`, `methods`) are null with their flag.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, two targets, every place a target could surface"
)]
fn a_username_only_in_a_scan_target_never_reaches_a_record_or_a_command() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let host = tb.trim_start_matches("http://").to_owned();
    for (method, page) in [("GET", 1), ("POST", 2)] {
        let (exit, sent) = world.json(&[
            "requests",
            "send",
            method,
            &format!("{tb}/app/vuln/xss/html?page={page}"),
            "--session",
            "none",
        ]);
        assert!(matches!(exit, 0 | 2), "{sent:#}");
    }
    let clean = |what: &str, text: &str| {
        for marker in [USER_ONLY, AFTER_TAB] {
            assert!(!text.contains(marker), "{what} holds {marker}: {text}");
        }
    };
    let filter =
        format!("url:http://{host}/app/vuln/xss/html* or url:http://{USER_ONLY}@private.example/*");
    let bare = format!("http://{USER_ONLY}@{host}/app/vuln/xss/html?page=1");
    let tabbed = format!(
        "url:http://{host}/app/vuln/xss/html?page=1\tor\turl:http://private.example/?session_id={AFTER_TAB}"
    );
    for (what, target) in [
        ("a filter term", filter),
        ("a bare URL", bare),
        ("a term after a tab", tabbed),
    ] {
        let (exit, dry) = world.json(&["scan", "start", &target, "--checks", "xss", "--dry-run"]);
        assert_eq!(exit, 0, "{what}: {dry:#}");
        clean(what, &dry.to_string());
        no_actionable_redacted_command(&dry);
        let text = world.run(&["scan", "start", &target, "--checks", "xss", "--dry-run"]);
        clean(
            what,
            &format!(
                "{}{}",
                String::from_utf8_lossy(&text.stdout),
                String::from_utf8_lossy(&text.stderr)
            ),
        );
        let (exit, started) = world.json(&[
            "scan", "start", &target, "--checks", "xss", "--wait", "--yes",
        ]);
        assert!(matches!(exit, 0 | 3), "{what}: {started:#}");
        clean(what, &started.to_string());
        no_actionable_redacted_command(&started);
        let job = started["scan"]["job"].as_u64().expect("a job").to_string();
        let (exit, status) = world.json(&["scan", "status", &job]);
        assert_eq!(exit, 0, "{what}: {status:#}");
        clean(what, &status.to_string());
        no_actionable_redacted_command(&status);
        for part in ["probe", "methods"] {
            let slot = &status["scan"][part];
            if slot["command_redacted"] == true {
                assert!(slot["command"].is_null(), "{what} {part}: {status:#}");
            } else {
                assert!(
                    slot["command"]
                        .as_str()
                        .is_none_or(|c| !c.contains(USER_ONLY)),
                    "{what} {part}: {status:#}"
                );
            }
        }
        let (_, jobs) = world.json(&["jobs", "list"]);
        clean(what, &jobs.to_string());
        clean(what, &job_table(&world));
        clean(
            what,
            &format!(
                "{:?}",
                teapot_store::audit::recent(&world.store(), 1000).expect("rows")
            ),
        );
    }
}

/// A username alone, in the second URL term of a filter, as an older teapot
/// wrote it into a job row.
const LEGACY: &str = "L7legacy-user-5e2b8d";

/// bn-3o32: a value read from storage is untrusted until the current rules
/// have classed it. A scan job row in the shape an older teapot wrote (the
/// derived commands as plain strings, no `command_redacted`) holds a filter
/// target whose second URL term carries a username alone. `scan status`
/// (JSON and text), `jobs list` and the advice never show it, and the slots
/// the current rules change or cannot class are null and flagged.
#[test]
fn an_older_scan_row_with_plain_string_commands_never_shows_a_credential_again() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let host = tb.trim_start_matches("http://").to_owned();
    for (method, page) in [("GET", 1), ("POST", 2)] {
        let (exit, sent) = world.json(&[
            "requests",
            "send",
            method,
            &format!("{tb}/app/vuln/xss/html?page={page}"),
            "--session",
            "none",
        ]);
        assert!(matches!(exit, 0 | 2), "{sent:#}");
    }
    let (exit, started) = world.json(&[
        "scan",
        "start",
        &format!("http://{host}/app/vuln/xss/html?page=1"),
        "--checks",
        "xss",
        "--wait",
        "--yes",
    ]);
    assert!(matches!(exit, 0 | 3), "{started:#}");
    let job = i64::try_from(started["scan"]["job"].as_u64().expect("a job")).expect("small");
    // Rewrite the row as the base (pre-range) shape had it: plain-string
    // command slots, no flags. The first holds the multi-URL filter whose
    // second term has a username alone; the second is text no command
    // declares.
    let legacy_filter = format!(
        "teapot scan start 'url:http://{host}/* or url:http://{LEGACY}@private.example/*' --profile thorough"
    );
    let unclassable = format!("teapot not-a-command --token {LEGACY}");
    {
        // Write the row with the engine stopped (it holds the project).
        let (exit, stopped) = world.json(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(exit, 0, "{stopped:#}");
        let dir = teapot_store::project::ProjectDir::new(world.project());
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        let text: String = conn
            .query_row("SELECT result FROM jobs WHERE id = ?1", [job], |r| r.get(0))
            .expect("a result");
        let mut result: Value = serde_json::from_str(&text).expect("json");
        for (part, line) in [("probe", &legacy_filter), ("methods", &unclassable)] {
            let slot = result[part].as_object_mut().expect("a stage");
            slot.insert("command".to_owned(), Value::String(line.clone()));
            slot.remove("command_redacted");
        }
        conn.execute(
            "UPDATE jobs SET result = ?1 WHERE id = ?2",
            (result.to_string(), job),
        )
        .expect("rewrite");
    }
    let id = job.to_string();
    let clean = |what: &str, text: &str| {
        assert!(
            !text.contains(LEGACY),
            "{what} shows the credential: {text}"
        );
    };
    let (exit, status) = world.json(&["scan", "status", &id]);
    assert_eq!(exit, 0, "{status:#}");
    clean("scan status", &status.to_string());
    no_actionable_redacted_command(&status);
    for part in ["probe", "methods"] {
        let slot = &status["scan"][part];
        assert!(slot["command"].is_null(), "{part}: {status:#}");
        assert_eq!(slot["command_redacted"], true, "{part}: {status:#}");
    }
    // No advice offers a command (the derived lines are the only candidates).
    for advice in status["advice"].as_array().expect("advice") {
        assert!(
            advice["command"]
                .as_str()
                .is_none_or(|c| !c.contains("--profile thorough") && !c.contains("--methods")),
            "{advice:#}"
        );
    }
    let text = world.run(&["scan", "status", &id]);
    clean(
        "scan status (text)",
        &format!(
            "{}{}",
            String::from_utf8_lossy(&text.stdout),
            String::from_utf8_lossy(&text.stderr)
        ),
    );
    let (_, jobs) = world.json(&["jobs", "list"]);
    clean("jobs list", &jobs.to_string());
    let (_, shown) = world.json(&["jobs", "show", &id]);
    clean("jobs show", &shown.to_string());
}

/// bn-1fva: a scan as a session the project has, narrowed to registered
/// checks, stores its rerun lines: the record keeps the session's name (read
/// from the session store) and the check ids (from the check registry), so
/// `scan status` and the job row hold the line the start printed,
/// runnable as it stands, and nothing says it is not stored. The audit row
/// of the call still records the typed session as its size.
/// The text cells of every row of the `jobs` table.
fn stored_texts(world: &World) -> String {
    let conn = world.store();
    let mut st = conn.prepare("SELECT * FROM jobs").expect("jobs");
    let columns = st.column_count();
    let mut out = String::new();
    let mut q = st.query([]).expect("query");
    while let Some(row) = q.next().expect("row") {
        for c in 0..columns {
            if let Ok(text) = row.get_ref(c).expect("cell").as_str() {
                out.push_str(text);
                out.push('|');
            }
        }
        out.push('\n');
    }
    out
}

#[test]
fn a_scan_as_an_existing_session_stores_its_rerun_lines() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    // History: a silent GET point (the thorough rerun) and a POST (the
    // methods rerun), as in the test above.
    for method in ["GET", "POST"] {
        let (exit, sent) = world.json(&[
            "requests",
            "send",
            method,
            &format!("{tb}/app/vuln/xss/html?page=1"),
            "--session",
            "none",
        ]);
        assert!(matches!(exit, 0 | 2), "{sent:#}");
    }
    let target = format!("{tb}/app/vuln/xss/html");
    let (exit, started) = world.json(&[
        "scan",
        "start",
        &target,
        "--checks",
        "xss",
        "--session",
        "alice",
        "--wait",
        "--yes",
    ]);
    assert!(matches!(exit, 0 | 3), "{started:#}");
    assert_eq!(started["scan"]["session"]["name"], "alice", "{started:#}");
    let printed = |value: &Value, slot: &str| -> String {
        let block = &value["scan"][slot];
        assert_ne!(block["command_held"], true, "{slot}: {value:#}");
        assert_ne!(block["command_redacted"], true, "{slot}: {value:#}");
        block["command"]
            .as_str()
            .unwrap_or_else(|| panic!("{slot} has a line: {value:#}"))
            .to_owned()
    };
    let probe = printed(&started, "probe");
    let methods = printed(&started, "methods");
    for line in [&probe, &methods] {
        assert!(
            line.contains("--session alice") && line.contains("--checks xss"),
            "{line}"
        );
    }
    assert!(probe.contains("--profile thorough"), "{probe}");
    assert!(methods.contains("--methods all"), "{methods}");

    // The stored result gives the same lines back.
    let job = started["scan"]["job"].as_u64().expect("a job").to_string();
    let (exit, status) = world.json(&["scan", "status", &job]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(printed(&status, "probe"), probe, "{status:#}");
    assert_eq!(printed(&status, "methods"), methods, "{status:#}");
    let advice = status["advice"].to_string();
    assert!(!advice.contains("not stored"), "{advice}");
    assert!(!advice.contains("holds a credential"), "{advice}");
    assert!(
        advice.contains(&probe) || advice.contains(&methods),
        "{advice}"
    );
    // The job row's stored result holds the same lines.
    let stored = stored_texts(&world);
    // The CLI adds ` --project <dir>` last (the directory as the harness
    // gave it); the engine stores the line without it.
    let project = |line: &str| line.split(" --project ").next().unwrap_or(line).to_owned();
    for line in [&probe, &methods] {
        let line = project(line);
        assert!(stored.contains(&format!("\"{line}\"")), "{line}: {stored}");
    }

    // The stored line runs as it stands: the same scan, as alice (the
    // harness gives the project itself).
    let probe = project(&probe);
    let words: Vec<&str> = probe
        .strip_prefix("teapot ")
        .expect("a teapot line")
        .split(' ')
        .collect();
    let mut dry = words.clone();
    dry.retain(|w| *w != "--yes");
    dry.push("--dry-run");
    let (exit, again) = world.json(&dry);
    assert_eq!(exit, 0, "{again:#}");
    assert_eq!(again["scan"]["session"]["name"], "alice", "{again:#}");
    assert_eq!(
        again["scan"]["settings"]["profile"], "thorough",
        "{again:#}"
    );

    // The audit row of the call keeps no typed text beyond what the record
    // classes keep: its own arguments are recorded without the store's names.
    let row = rows(&world, "scan.start")
        .into_iter()
        .find(|r| r["wait"] == true)
        .expect("the audit row of the scan");
    assert_eq!(row["session"], "[REDACTED 5 bytes]", "{row:#}");
}

/// Opaque text a tampered row plants in its stored lines.
const OPAQUE: &str = "OPAQUE1fva";

/// The printed line without the ` --project <dir>` the CLI adds last.
fn without_project(line: &str) -> String {
    line.split(" --project ").next().unwrap_or(line).to_owned()
}

/// The job's stored result, changed by `edit`, written with the engine
/// stopped (it holds the project).
fn rewrite_result(world: &World, job: u64, edit: impl FnOnce(&mut Value)) {
    let dir = teapot_store::project::ProjectDir::new(world.project());
    let acquired = dir.acquire("test").expect("acquire");
    let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    let id = i64::try_from(job).expect("small");
    let text: String = conn
        .query_row("SELECT result FROM jobs WHERE id = ?1", [id], |r| r.get(0))
        .expect("a result");
    let mut result: Value = serde_json::from_str(&text).expect("json");
    edit(&mut result);
    conn.execute(
        "UPDATE jobs SET result = ?1 WHERE id = ?2",
        (result.to_string(), id),
    )
    .expect("rewrite");
}

/// bn-1fva (review th-j02b72): a stored line is untrusted until it is
/// checked, when read, against the names the project has then. A line the
/// engine stored with `--session alice` (a session of the project) comes
/// back runnable after the engine restarts, and is dropped once alice is
/// removed. A row edited to hold other typed text in a scan's rerun lines
/// or a crawl's overrides (a `--ref`, a `--session` that is no name, an
/// `Authorization` value), with the flags of an older row (none), is never
/// a command: `scan status` and `crawl status` (JSON and text) show no
/// line and none of the text, and the advice says the line is not stored.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, stored and tampered rows of both kinds, a restart and a removal"
)]
fn stored_lines_are_checked_against_the_projects_names_when_read() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    for method in ["GET", "POST"] {
        let (exit, sent) = world.json(&[
            "requests",
            "send",
            method,
            &format!("{tb}/app/vuln/xss/html?page=1"),
            "--session",
            "none",
        ]);
        assert!(matches!(exit, 0 | 2), "{sent:#}");
    }
    let target = format!("{tb}/app/vuln/xss/html");
    let scan = || {
        let (exit, started) = world.json(&[
            "scan",
            "start",
            &target,
            "--checks",
            "xss",
            "--session",
            "alice",
            "--wait",
            "--yes",
        ]);
        assert!(matches!(exit, 0 | 3), "{started:#}");
        started
    };
    let crawl = || {
        let (exit, started) = world.json(&[
            "crawl",
            "start",
            &format!("{tb}/app/vuln/xss/html?page=1"),
            "--session",
            "alice",
            "--max-requests",
            "2",
            "--wait",
        ]);
        assert!(matches!(exit, 0 | 3), "{started:#}");
        started
    };
    let job = |v: &Value, kind: &str| v[kind]["job"].as_u64().expect("a job");
    let lines = |v: &Value| -> Vec<String> {
        ["probe", "methods"]
            .iter()
            .map(|p| {
                without_project(
                    v["scan"][p]["command"]
                        .as_str()
                        .unwrap_or_else(|| panic!("{p} has a line: {v:#}")),
                )
            })
            .collect()
    };
    let overrides = |v: &Value| -> Vec<String> {
        v["crawl"]["mode_guess"]["overrides"]
            .as_array()
            .expect("overrides")
            .iter()
            .filter_map(Value::as_str)
            .map(without_project)
            .collect()
    };
    let (kept_scan, edited_scan) = (scan(), scan());
    let (kept_crawl, edited_crawl) = (crawl(), crawl());
    let scan_lines = lines(&kept_scan);
    let crawl_lines = overrides(&kept_crawl);
    assert_eq!(crawl_lines.len(), 2, "{kept_crawl:#}");
    assert!(crawl_lines.iter().all(|l| l.contains("--session alice")));

    // The engine stops; the rows are edited as an older teapot or a hand
    // could have left them: no held flags, typed text in the lines.
    let (exit, stopped) = world.json(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(exit, 0, "{stopped:#}");
    let base = &scan_lines[0];
    let planted_scan = [
        format!("{base} --ref {OPAQUE}"),
        base.replace("--session alice", &format!("--session '{OPAQUE}!'")),
    ];
    rewrite_result(&world, job(&edited_scan, "scan"), |r| {
        for (part, line) in ["probe", "methods"].iter().zip(&planted_scan) {
            let slot = r[*part].as_object_mut().expect("a stage");
            slot.insert("command".to_owned(), Value::String(line.clone()));
            slot.remove("command_held");
            slot.remove("command_redacted");
        }
    });
    let planted_crawl = [
        format!("{} --ref {OPAQUE}", crawl_lines[0]),
        format!("{} --ref 'Authorization: Bearer {OPAQUE}'", crawl_lines[1]),
    ];
    rewrite_result(&world, job(&edited_crawl, "crawl"), |r| {
        let guess = r["mode_guess"].as_object_mut().expect("a guess");
        guess.insert("overrides".to_owned(), serde_json::json!(planted_crawl));
        guess.remove("overrides_held");
        guess.insert("overrides_redacted".to_owned(), Value::Bool(false));
    });
    let pass = world.pass_path();
    let (exit, started) = world.json(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--pass",
        &pass.to_string_lossy(),
    ]);
    assert_eq!(exit, 0, "{started:#}");

    // After the restart the engine's own lines come back, runnable.
    let status = |kind: &str, id: u64| -> (Value, String) {
        let id = id.to_string();
        let (exit, value) = world.json(&[kind, "status", &id]);
        assert_eq!(exit, 0, "{value:#}");
        let out = world.run(&[kind, "status", &id]);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (value, text)
    };
    let (kept, _) = status("scan", job(&kept_scan, "scan"));
    assert_eq!(lines(&kept), scan_lines, "{kept:#}");
    let (kept, _) = status("crawl", job(&kept_crawl, "crawl"));
    assert_eq!(overrides(&kept), crawl_lines, "{kept:#}");

    // The edited rows offer no command and none of their text.
    let (edited, text) = status("scan", job(&edited_scan, "scan"));
    for what in [edited.to_string(), text] {
        assert!(!what.contains(OPAQUE), "{what}");
    }
    for part in ["probe", "methods"] {
        let slot = &edited["scan"][part];
        assert!(slot["command"].is_null(), "{part}: {edited:#}");
        assert_eq!(slot["command_held"], true, "{part}: {edited:#}");
    }
    let advice = edited["advice"].to_string();
    assert!(advice.contains("which is not stored"), "{advice}");
    assert!(!advice.contains("teapot scan start"), "{advice}");
    let (edited, text) = status("crawl", job(&edited_crawl, "crawl"));
    for what in [edited.to_string(), text] {
        assert!(!what.contains(OPAQUE), "{what}");
    }
    assert_eq!(
        edited["crawl"]["mode_guess"]["overrides"],
        serde_json::json!([null, null]),
        "{edited:#}"
    );
    let advice = edited["advice"].to_string();
    assert!(!advice.contains("teapot crawl start"), "{advice}");

    // alice removed: her stored lines are dropped when read, and said so.
    let (exit, removed) = world.json(&["sessions", "remove", "alice", "--yes"]);
    assert_eq!(exit, 0, "{removed:#}");
    let (gone, _) = status("scan", job(&kept_scan, "scan"));
    for part in ["probe", "methods"] {
        assert!(gone["scan"][part]["command"].is_null(), "{gone:#}");
        assert_eq!(gone["scan"][part]["command_held"], true, "{gone:#}");
    }
    assert!(
        gone["advice"].to_string().contains("which is not stored"),
        "{gone:#}"
    );
    let (gone, _) = status("crawl", job(&kept_crawl, "crawl"));
    assert_eq!(
        gone["crawl"]["mode_guess"]["overrides"],
        serde_json::json!([null, null]),
        "{gone:#}"
    );
}

// ---- bn-3o32: every other command teapot prints for a person to run ------

/// The password of a target's user information.
const D1U: &str = "D1user-5b9e3a7c1d";
/// A value under a sensitive query name (`token`).
const D2T: &str = "D2token-2c8f6a4e0b";
/// An AWS access key id under the neutral name `ref` (a secret format).
const D3R: &str = "AKIAD3MARKQ7Z3X9W2V4";

/// The userinfo, the `token=` value and the secret-formatted value.
const DERIVED_MARKERS: [&str; 3] = [D1U, D2T, D3R];

/// What `args` print as JSON and as text (standard output and error both),
/// with no marker in either; the exit code and the JSON envelope.
fn printed_clean(world: &World, args: &[&str]) -> (i32, Value, String) {
    let (exit, json) = world.json(args);
    let text_out = world.run(args);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&text_out.stdout),
        String::from_utf8_lossy(&text_out.stderr)
    );
    let all = format!("{json}\n{text}");
    let found: Vec<_> = DERIVED_MARKERS
        .into_iter()
        .filter(|m| all.contains(m))
        .collect();
    assert!(
        found.is_empty(),
        "{args:?} printed {found:?}: json {json:#} text {text}"
    );
    (exit, json, text)
}

/// `authz matrix` refuses a wildcard and offers the call with the
/// term cut. The filter argument has a redaction class: user information,
/// a sensitive parameter and a secret-formatted value of any term are
/// masked in the message and the line, and a line recording changed is no
/// fix.
#[test]
fn an_authz_matrix_wildcard_fix_never_carries_a_filters_credentials() {
    let world = World::new(&[]);
    let filter = format!("host:h.test path:/app/*/x?token={D2T}&ref={D3R}");
    let (exit, json, text) = printed_clean(&world, &["authz", "matrix", &filter]);
    assert_eq!(exit, 1, "{json:#}");
    assert!(
        json.to_string().contains("wildcard") && text.contains("wildcard"),
        "{json:#} {text}"
    );
    // The fix is the call with the term cut at its wildcard: the cut drops
    // the parameters, so the line holds nothing to hide and stays a fix.
    assert!(
        json["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot authz matrix 'host:h.test path:/app'")),
        "{json:#}"
    );
    // A wildcard before the credentials leaves them in the cut call:
    // that line is recorded, and shown with the note instead of as a fix.
    let kept = format!(
        "path:/app/*/x host:h.test req.header:referer=http://bob:{D1U}@h.test/?token={D2T}&ref={D3R}"
    );
    let (exit, json, _) = printed_clean(&world, &["authz", "matrix", &kept]);
    assert_eq!(exit, 1, "{json:#}");

    // A term the matrix refuses (it needs the flows read) is named as the
    // audit log records a filter: no user information of its URL.
    let referer = format!("req.header:referer=http://bob:{D1U}@h.test/x?token={D2T}");
    let (exit, json, _) = printed_clean(&world, &["authz", "matrix", &referer]);
    assert_eq!(exit, 1, "{json:#}");

    // Control: a filter with nothing to hide keeps its runnable fix.
    let (exit, json) = world.json(&["authz", "matrix", "path:/app/*/x"]);
    assert_eq!(exit, 1, "{json:#}");
    assert!(
        json["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot authz matrix path:/app ")),
        "{json:#}"
    );
}

/// A destructive command called without `--yes` is refused with
/// the call as the audit log records it: no credential of a filter target,
/// and no runnable fix when recording changed the line.
#[test]
fn a_confirmation_error_never_echoes_a_targets_credentials() {
    let world = World::new(&[]);
    let target =
        format!("host:h.test res.header:location=http://bob:{D1U}@h.test/a?token={D2T}&ref={D3R}");
    let (exit, json, _text) = printed_clean(&world, &["flows", "delete", &target]);
    assert_eq!(exit, 1, "{json:#}");
    assert_eq!(json["error"]["reason"], "confirmation-required", "{json:#}");
    assert!(json["error"]["fix"].is_null(), "{json:#}");
    assert!(
        json.to_string().contains("redacted in that command"),
        "{json:#}"
    );
    // Control: nothing to redact, the fix runs as printed.
    let (_, json) = world.json(&["flows", "delete", "host:h.test"]);
    assert!(
        json["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot flows delete host:h.test --yes")),
        "{json:#}"
    );
}

/// `flows delete --dry-run` offers the real deletion; its target
/// is a filter, so it is recorded and the offer is marked when changed.
#[test]
fn a_flows_delete_dry_run_offers_the_recorded_target_not_the_typed_one() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let (exit, sent) = world.json(&[
        "requests",
        "send",
        "GET",
        &format!("{tb}/app/p"),
        "--session",
        "none",
    ]);
    assert!(matches!(exit, 0 | 2), "{sent:#}");
    // The second term matches nothing; the first picks the flow.
    let target = format!(
        "path:/app/p or res.header:location=http://bob:{D1U}@h.test/a?token={D2T}&ref={D3R}"
    );
    let (exit, json, _) = printed_clean(&world, &["flows", "delete", &target, "--dry-run"]);
    assert_eq!(exit, 0, "{json:#}");
    let dry = json["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "dry-run")
        .unwrap_or_else(|| panic!("{json:#}"));
    assert!(dry["command"].is_null(), "{dry:#}");
    assert!(
        dry["message"].as_str().is_some_and(
            |m| m.contains("teapot flows delete") && m.contains("redacted in that command")
        ),
        "{dry:#}"
    );
}

/// `scope remove --dry-run` offers the real removal.
#[test]
fn a_scope_remove_dry_run_offers_the_recorded_entry() {
    let world = World::new(&[]);
    let (exit, added) = world.json(&["scope", "add", "keep.test"]);
    assert_eq!(exit, 0, "{added:#}");
    let (exit, json, _) = printed_clean(&world, &["scope", "remove", "keep.test", "--dry-run"]);
    assert_eq!(exit, 0, "{json:#}");
    let next = json["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "next")
        .unwrap_or_else(|| panic!("{json:#}"));
    assert!(
        next["command"].as_str().is_some_and(
            |c| c.starts_with("teapot scope remove keep.test") && !c.contains("--dry-run")
        ),
        "{next:#}"
    );
    // An entry that carries credentials is refused, and nothing echoes them.
    let bad = format!("http://bob:{D1U}@h.test/?token={D2T}&ref={D3R}");
    let (exit, json, _) = printed_clean(&world, &["scope", "remove", &bad, "--dry-run"]);
    assert_ne!(exit, 0, "{json:#}");
}

/// Every audit row and job row of the project, as text.
fn recorded_everywhere(world: &World) -> String {
    format!(
        "{:?}{}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows"),
        job_table(world)
    )
}

/// A credential that spans two command-line words (`bearer TOKEN`)
/// is one text to the record: it is in neither the audit log, nor the next
/// page's command, nor the output, whether the words come as positionals or
/// as repeated `--filter` flags.
#[test]
fn a_filter_credential_spanning_words_is_never_recorded_or_printed() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let host = tb.trim_start_matches("http://").to_owned();
    for path in ["/app/p", "/app/q"] {
        let (exit, sent) = world.json(&[
            "requests",
            "send",
            "GET",
            &format!("{tb}{path}"),
            "--session",
            "none",
        ]);
        assert!(matches!(exit, 0 | 2), "{sent:#}");
    }
    let host_term = "path:/app/*".to_owned();
    let _ = &host;
    let close = format!("{D1U})");
    let positional = ["flows", "list", &host_term, "or", "(bearer", &close];
    let flagged = [
        "flows", "list", "--filter", &host_term, "--filter", "or", "--filter", "(bearer",
        "--filter", &close,
    ];
    for argv in [&positional[..], &flagged[..]] {
        let mut args = argv.to_vec();
        args.extend(["--limit", "1"]);
        let (exit, json, text) = printed_clean(&world, &args);
        assert_eq!(exit, 0, "{json:#}");
        // One flow of two: the next page is offered, marked, not runnable.
        let advice = json["advice"].as_array().expect("advice");
        let page = advice
            .iter()
            .find(|a| {
                a["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("--after") && m.contains("teapot flows list"))
            })
            .unwrap_or_else(|| panic!("{json:#} {text}"));
        assert!(page["command"].is_null(), "{page:#}");
        assert!(
            page["message"]
                .as_str()
                .is_some_and(|m| m.contains("redacted in that command")),
            "{page:#}"
        );
        assert!(
            advice
                .iter()
                .all(|a| a["command"].as_str().is_none_or(|c| !c.contains("--after"))),
            "{json:#}"
        );
    }
    // A command the audit log records (`flows tag` takes the filter as one
    // text): the row says what was asked and holds no credential.
    let target = format!("path:/app/* or (bearer {D1U})");
    let (exit, tagged) = world.json(&["flows", "tag", &target, "seen"]);
    assert_eq!(exit, 0, "{tagged:#}");
    let recorded = recorded_everywhere(&world);
    assert!(!recorded.contains(D1U), "{recorded}");
    let listed = rows(&world, "flows.tag");
    assert!(!listed.is_empty(), "no audit row for flows tag");
    assert!(listed[0].to_string().contains("path:/app/*"), "{listed:#?}");
}

// ---- bn-3o32: one helper, every derived command ------------------------------

use crate::markers::{self, credential_words, forms, observe, observe_stream};

/// A HAR of `n` GET entries to `https://e.test/e/<i>.js` that answer 200.
fn har_of(n: usize) -> String {
    let mut out =
        String::from(r#"{"log":{"version":"1.2","creator":{"name":"markers"},"entries":["#);
    for i in 0..n {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            r#"{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"https://e.test/e/{i}.png","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"e.test"}}],"bodySize":0}},"response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{{"name":"Content-Type","value":"image/png"}}],"bodySize":0,"content":{{"size":0,"mimeType":"image/png","text":""}}}}}}"#
        );
    }
    out.push_str("]}}");
    out
}

/// A world holding more flows than one scan checks (10,000) and more than
/// a tail replays (1,000).
fn world_with_many_flows() -> World {
    let world = World::new(&[]);
    let path = world.root().join("many.har");
    std::fs::write(&path, har_of(10_050)).expect("har");
    let (exit, done) = world.json(&["flows", "import", &path.to_string_lossy()]);
    assert_eq!(exit, 0, "{done:#}");
    assert_eq!(done["import"]["imported"], 10_050, "{done:#}");
    world
}

/// Runs `prefix` with the credential filter in both forms; each answer is
/// looked over for markers, and `then` looks at it.
fn both_forms(
    world: &World,
    prefix: &[&str],
    first: &str,
    suffix: &[&str],
    then: &dyn Fn(&str, &markers::Observed),
) {
    let words = if first.starts_with("method:") {
        markers::grouped(&credential_words(first))
    } else {
        credential_words(first)
    };
    for (form, argv) in forms(prefix, &words, suffix) {
        let seen = observe(&|a| world.run(a), &|| recorded_everywhere(world), &argv);
        then(form, &seen);
    }
}

#[test]
fn a_flows_list_never_prints_or_records_a_filters_credentials() {
    let world = world_with_many_flows();
    // The next page, and the noise advice (the rows are scripts).
    both_forms(
        &world,
        &["flows", "list"],
        "path:/e/*",
        &["--limit", "1"],
        &|form, seen| {
            assert_eq!(seen.exit, 0, "{form}: {:#}", seen.envelope);
            seen.assert_not_runnable("next-page");
            seen.assert_no_command_with("--after");
            // The rows are images: the list that leaves them out is marked too.
            seen.assert_not_runnable("noise-shown");
        },
    );
    // Nothing matches and `in:scope` is decided flow by flow: the scan stops
    // at its bound with a cursor to go on.
    both_forms(
        &world,
        &["flows", "list"],
        "in:scope",
        &["--limit", "1"],
        &|form, seen| {
            assert_eq!(seen.exit, 0, "{form}: {:#}", seen.envelope);
            seen.assert_not_runnable("scan-stopped");
        },
    );
    // The count stops at the same bound and offers the list.
    both_forms(
        &world,
        &["flows", "list", "--count"],
        "in:scope",
        &[],
        &|form, seen| {
            assert_eq!(seen.exit, 0, "{form}: {:#}", seen.envelope);
            seen.assert_not_runnable("count-incomplete");
        },
    );
}

#[test]
fn a_flows_tail_gap_never_prints_a_filters_credentials() {
    let world = world_with_many_flows();
    // `flows tail` takes its filter as positionals only.
    let words = credential_words("path:/e/1.js");
    for (form, argv) in &forms(&["flows", "tail", "--since", "0"], &words, &[])[..1] {
        let seen = observe_stream(
            &|a| world.command(a),
            &|| recorded_everywhere(&world),
            argv,
            "\"missed\"",
        );
        let gap = seen
            .lines
            .iter()
            .find(|l| l.get("gap").is_some() || l.to_string().contains("\"missed\""))
            .unwrap_or_else(|| panic!("{form}: no gap row"));
        assert!(
            gap.to_string().contains("redacted in that command")
                || gap.to_string().contains("\"command_redacted\":true"),
            "{form}: {gap:#}"
        );
        assert!(
            !gap.to_string().contains("\"command\":\"teapot flows list"),
            "{form}: {gap:#}"
        );
    }
}

#[test]
fn a_sitemap_never_prints_or_records_a_filters_credentials() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    for path in ["/app/p", "/app/q", "/app/r"] {
        let (exit, sent) = world.json(&[
            "requests",
            "send",
            "GET",
            &format!("{tb}{path}"),
            "--session",
            "none",
        ]);
        assert!(matches!(exit, 0 | 2), "{sent:#}");
    }
    // The follower folds them; wait until the map has them.
    let began = std::time::Instant::now();
    loop {
        let (_, shown) = world.json(&["sitemap", "show"]);
        if shown["sitemap"]["backlog"] == 0 && shown["sitemap"]["nodes"].as_u64().unwrap_or(0) >= 3
            || began.elapsed() > std::time::Duration::from_secs(20)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // The rows past `--limit`: the command that shows more.
    both_forms(
        &world,
        &["sitemap", "show", "127.0.0.1"],
        "method:GET",
        &["--limit", "1"],
        &|form, seen| {
            assert_eq!(seen.exit, 0, "{form}: {:#}", seen.envelope);
            seen.assert_not_runnable("more");
        },
    );
}

/// A command made from the shipped template (`scripts new
/// command`) records its `filter` argument as a filter: a credential in any
/// of the four forms, in a word of its own or spanning two, is in no audit
/// row, no job row and no output, as positionals or as `--filter`.
#[test]
fn the_shipped_command_template_records_its_filter_and_url_without_credentials() {
    let world = World::new(&[]);
    let (exit, made) = world.json(&["scripts", "new", "command", "orders"]);
    assert_eq!(exit, 0, "{made:#}");
    // `count` only reads, so the template does not audit it: make it a
    // command that writes, the way a real script that does is declared.
    let path = world.root().join("config/teapot/scripts/orders.lua");
    let text = std::fs::read_to_string(&path).expect("the generated script");
    assert!(text.contains("mutates = false"), "the template changed");
    std::fs::write(&path, text.replace("mutates = false", "mutates = true")).expect("write");
    let (exit, reloaded) = world.json(&["scripts", "reload"]);
    assert_eq!(exit, 0, "{reloaded:#}");
    // The template's `filter` is one string: the words as one text.
    let words = vec![credential_words("in:scope").join(" ")];
    // (A script's positional has no flag form.)
    let (form, argv) = &forms(&["orders", "count"], &words, &[])[0];
    let seen = observe(&|a| world.run(a), &|| recorded_everywhere(&world), argv);
    assert_eq!(seen.exit, 0, "{form}: {:#}", seen.envelope);
    let logged = rows(&world, "orders.count");
    assert!(!logged.is_empty(), "no audit row for orders.count");
    // What was asked is still there: the filter's own terms.
    assert!(
        logged.iter().any(|r| r.to_string().contains("in:scope")),
        "{logged:#?}"
    );
    // The probe's URL: user information and a sensitive parameter.
    let url = format!(
        "http://bob:{}@127.0.0.1:1/x?token={}&ref={}",
        markers::USERINFO,
        markers::TOKEN,
        markers::AKIA
    );
    let argv = ["orders", "probe", url.as_str()]
        .map(str::to_owned)
        .to_vec();
    let _ = observe(&|a| world.run(a), &|| recorded_everywhere(&world), &argv);
    let probed = rows(&world, "orders.probe");
    assert!(!probed.is_empty(), "no audit row for orders.probe");
}

// ---- bn-3o32: values are recorded by their argument's class -----------------

/// What `args` print as advice (JSON), as the lines of the text view that
/// name a command, and the audit and job rows afterwards: none holds
/// [`markers::OPAQUE`]. The rule's own summary is not looked at: a stored
/// rule shows its value on purpose.
fn advice_never_holds_the_opaque_marker(world: &World, args: &[&str]) -> Value {
    let mut json_args = args.to_vec();
    json_args.push("--json");
    let (exit, json) = {
        let out = world.run(&json_args);
        (
            crate::exit_codes::code(&out),
            serde_json::from_str::<Value>(
                crate::exit_codes::stdout(&out)
                    .lines()
                    .last()
                    .unwrap_or("null"),
            )
            .expect("JSON"),
        )
    };
    assert_eq!(exit, 0, "{args:?}: {json:#}");
    let advice = json["advice"].to_string();
    assert!(!advice.contains(markers::OPAQUE), "{args:?}: {advice}");
    let out = world.run(args);
    let text = format!(
        "{}{}",
        crate::exit_codes::stdout(&out),
        crate::exit_codes::stderr(&out)
    );
    for line in text.lines().filter(|l| l.contains("teapot rules")) {
        assert!(!line.contains(markers::OPAQUE), "{args:?}: {line}");
    }
    let held = recorded_everywhere(world);
    assert!(!held.contains(markers::OPAQUE), "{args:?}: {held}");
    json
}

/// bn-3o32: a rule's header value, replace pattern and replacement are
/// references in the audit log, so the `rules add` line a dry run or a
/// removal prints holds none of them. The marker is an opaque credential no
/// format detector knows and no name marks as sensitive: only the argument's
/// class keeps it out.
#[test]
fn a_rules_restore_line_never_repeats_a_header_value_or_a_replace_pattern() {
    let world = World::new(&[]);
    let header = format!("X-Custom: {}", markers::OPAQUE);
    let pattern = markers::OPAQUE.to_owned();
    let advice_of = |json: &Value, kind: &str| -> Value {
        json["advice"]
            .as_array()
            .and_then(|a| a.iter().find(|a| a["type"] == kind))
            .cloned()
            .unwrap_or_else(|| panic!("no `{kind}` advice: {json:#}"))
    };
    // The dry runs: the line that makes the rule is offered as text only.
    for args in [
        &[
            "rules",
            "add",
            "set-header",
            "-",
            &header,
            "--name",
            "custom",
            "--dry-run",
        ][..],
        &[
            "rules",
            "add",
            "replace",
            "-",
            &pattern,
            "other",
            "--name",
            "pat",
            "--dry-run",
        ][..],
        &[
            "rules",
            "add",
            "replace",
            "-",
            "other",
            &pattern,
            "--name",
            "repl",
            "--dry-run",
        ][..],
    ] {
        let json = advice_never_holds_the_opaque_marker(&world, args);
        let next = advice_of(&json, "next");
        assert!(next["command"].is_null(), "{args:?}: {next:#}");
        assert!(
            next["message"]
                .as_str()
                .is_some_and(|m| m.contains("redacted in that command")),
            "{args:?}: {next:#}"
        );
    }
    // A removal offers the line that puts the rule back: the same.
    for (name, args) in [
        (
            "custom",
            &[
                "rules",
                "add",
                "set-header",
                "-",
                &header,
                "--name",
                "custom",
            ][..],
        ),
        (
            "pat",
            &[
                "rules", "add", "replace", "-", &pattern, "other", "--name", "pat",
            ][..],
        ),
    ] {
        let _ = advice_never_holds_the_opaque_marker(&world, args);
        let json = advice_never_holds_the_opaque_marker(&world, &["rules", "remove", name]);
        let restore = advice_of(&json, "restore");
        assert!(restore["command"].is_null(), "{name}: {restore:#}");
        assert!(
            restore["message"]
                .as_str()
                .is_some_and(|m| m.contains("redacted in that command")),
            "{name}: {restore:#}"
        );
    }
}

/// bn-td0z: a crawl's seed is echoed, listed and stored as the audit log
/// records a URL (user information gone, a sensitive query value and an
/// AWS-format value under a neutral name masked, the names kept) on every
/// surface: the dry run, the started result, `crawl status`, the job tables
/// (`jobs list`, `jobs show`, the `jobs` rows) and the stored result. The
/// crawl itself still sends the seed as typed, read at the testbed.
#[test]
fn a_crawl_seed_never_echoes_a_credential_and_the_crawl_still_sends_it() {
    let world = World::new(&[]);
    let host = world.tb_origin().trim_start_matches("http://").to_owned();
    let seed = format!(
        "http://bob:{}@{host}/app/account?token={}&ref={}",
        markers::USERINFO,
        markers::TOKEN,
        markers::AKIA
    );
    let start: Vec<String> = [
        "crawl",
        "start",
        &seed,
        "--mode",
        "http",
        "--session",
        "none",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let with = |extra: &[&str]| -> Vec<String> {
        let mut argv = start.clone();
        argv.extend(extra.iter().map(|s| (*s).to_owned()));
        argv
    };
    let tables = || recorded_everywhere(&world);
    let run = |a: &[&str]| world.run(a);
    // What a seed looks like recorded: the host and path, the names.
    let shows_recorded = |value: &Value| {
        let seed = value["crawl"]["seeds"][0].as_str().unwrap_or_default();
        assert!(
            seed.starts_with(&format!("http://{host}/app/account?"))
                && seed.contains("token=")
                && seed.contains("ref="),
            "{value:#}"
        );
    };

    let dry = observe(&run, &tables, &with(&["--dry-run"]));
    assert_eq!(dry.exit, 0, "{:#}", dry.envelope);
    shows_recorded(&dry.envelope);
    assert!(dry.text.contains("/app/account"), "{}", dry.text);

    // Started and waited for (JSON, then text: two crawls).
    let done = observe(&run, &tables, &with(&["--max-requests", "3", "--wait"]));
    assert_eq!(done.exit, 0, "{:#}", done.envelope);
    shows_recorded(&done.envelope);
    let job = done.envelope["crawl"]["job"].as_u64().expect("a job");

    // Started without waiting: the live result.
    let bg = observe(&run, &tables, &with(&["--max-requests", "3"]));
    assert_eq!(bg.exit, 0, "{:#}", bg.envelope);
    shows_recorded(&bg.envelope);

    let id = job.to_string();
    for args in [
        vec!["crawl", "status", id.as_str()],
        vec!["crawl", "status"],
        vec!["jobs", "list"],
        vec!["jobs", "show", id.as_str()],
    ] {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let shown = observe(&run, &tables, &argv);
        assert_eq!(shown.exit, 0, "{args:?}: {:#}", shown.envelope);
    }
    let rows = world.jobs_of("crawl", 2);
    let mut stored = String::new();
    for row in &rows {
        let _ = write!(stored, "{:?}{:?}", row.settings, row.result);
    }
    assert!(stored.contains("/app/account"), "{stored}");

    // The crawl sends the seed as typed: the testbed saw the real values.
    // (A seed with user information is not sent: the send refuses it, as
    // `requests send` does; so this seed has none.)
    let plain = format!(
        "http://{host}/app/account?token={}&ref={}",
        markers::TOKEN,
        markers::AKIA
    );
    let argv: Vec<String> = [
        "crawl",
        "start",
        &plain,
        "--mode",
        "http",
        "--session",
        "none",
        "--max-requests",
        "3",
        "--wait",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let reached = observe(&run, &tables, &argv);
    assert_eq!(reached.exit, 0, "{:#}", reached.envelope);
    shows_recorded(&reached.envelope);
    let sent = world.testbed_targets();
    let real = format!(
        "GET /app/account?token={}&ref={}",
        markers::TOKEN,
        markers::AKIA
    );
    assert!(
        sent.iter().any(|t| t.starts_with(&real)),
        "the testbed saw {sent:#?}; the crawl said {:#}",
        reached.envelope
    );
}

/// `text` percent-encoded: everything but letters and digits.
fn encoded(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

/// An origin that answers by path: `/start` redirects to a sign-in page
/// with the markers in `next`, `/off` redirects off the scope to a URL that
/// holds them, everything else is a 404. It ends with the test process.
fn serve_redirects(listener: &std::net::TcpListener, answers: Vec<(String, String)>) {
    use std::io::{Read as _, Write as _};
    let listener = listener.try_clone().expect("clone");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut head = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 65_536 {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&chunk[..n]),
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let path = text.split(' ').nth(1).unwrap_or("/").to_owned();
            let reply = answers
                .iter()
                .find(|(p, _)| *p == path)
                .map_or_else(
                    || "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                    |(_, location)| {
                        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    },
                );
            let _ = stream.write_all(reply.as_bytes());
        }
    });
}

/// bn-td0z: the credentials a target sends back inside a redirect (the URL
/// a sign-in page returns to, percent-encoded once or twice, with user
/// information, a user name alone, a `token=` value and an AWS-format
/// value) and the ones in a refusal's subject (an off-scope redirect) are
/// recorded on every surface and in the job row.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one origin, every redirect shape, read on every surface"
)]
fn a_redirect_that_carries_credentials_is_never_printed_or_stored_by_a_crawl() {
    let world = World::new(&[]);
    let nested = format!(
        "http://bob:{}@h.test/p?token={}&ref={}",
        markers::USERINFO,
        markers::TOKEN,
        markers::AKIA
    );
    let alone = format!("http://{}@h.test/z", markers::OPAQUE);
    let once = format!("/login?next={}&u={}", encoded(&nested), encoded(&alone));
    let twice = format!(
        "/login?next={}&u={}",
        encoded(&encoded(&nested)),
        encoded(&encoded(&alone))
    );
    let off = format!(
        "http://bob:{}@other.test/x?token={}&ref={}&u={}",
        markers::USERINFO,
        markers::TOKEN,
        markers::AKIA,
        encoded(&alone)
    );
    // Network-path references: user information with a password, a user
    // name alone, a query and a fragment; as the redirect itself, and
    // encoded once, twice and three times in `next`.
    let net = format!(
        "//bob:{}@other.test/x?token={}&ref={}#f",
        markers::USERINFO,
        markers::TOKEN,
        markers::AKIA
    );
    let net_alone = format!("//{}@other.test/z?a=1#g", markers::OPAQUE);
    let net_login = |layers: usize| {
        let (mut a, mut b) = (net.clone(), net_alone.clone());
        for _ in 0..layers {
            a = encoded(&a);
            b = encoded(&b);
        }
        format!("/login?next={a}&u={b}#frag")
    };
    // Not encoded at all: a `//` after `=` in a query, in a name that is not
    // sensitive, and in a fragment.
    let raw = format!(
        "/login?go=//bob:{}@other.test/x?token={}&u=//{}@other.test/z&ref={}#//bob:{}@h.test/f",
        markers::USERINFO,
        markers::TOKEN,
        markers::OPAQUE,
        markers::AKIA,
        markers::USERINFO
    );
    serve_redirects(
        &world.a,
        vec![
            ("/raw".to_owned(), raw),
            ("/once".to_owned(), once),
            ("/twice".to_owned(), twice),
            ("/off".to_owned(), off),
            ("/net".to_owned(), net.clone()),
            ("/netalone".to_owned(), net_alone.clone()),
            ("/net1".to_owned(), net_login(1)),
            ("/net2".to_owned(), net_login(2)),
            ("/net3".to_owned(), net_login(3)),
        ],
    );
    let host = world.authority_a();
    let tables = || recorded_everywhere(&world);
    let run = |a: &[&str]| world.run(a);
    let mut jobs = Vec::new();
    for path in [
        "/raw",
        "/once",
        "/twice",
        "/off",
        "/net",
        "/netalone",
        "/net1",
        "/net2",
        "/net3",
    ] {
        let seed = format!("http://{host}{path}");
        let argv: Vec<String> = [
            "crawl",
            "start",
            &seed,
            "--mode",
            "http",
            "--session",
            "none",
            "--max-requests",
            "5",
            "--wait",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let answer = observe(&run, &tables, &argv);
        assert_eq!(answer.exit, 0, "{path}: {:#}", answer.envelope);
        jobs.push(
            answer.envelope["crawl"]["job"]
                .as_u64()
                .expect("a job")
                .to_string(),
        );
        if path == "/raw"
            || path.starts_with("/once")
            || path.starts_with("/twice")
            || path.starts_with("/net") && path.len() > 4 && path != "/netalone"
        {
            let redirects = &answer.envelope["crawl"]["login_redirects"];
            assert!(
                redirects[0]["location"]
                    .as_str()
                    .is_some_and(|l| l.starts_with("/login?")),
                "{path}: {:#}",
                answer.envelope
            );
        }
    }
    for id in &jobs {
        for args in [
            vec!["crawl", "status", id.as_str()],
            vec!["jobs", "show", id.as_str()],
        ] {
            let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            let shown = observe(&run, &tables, &argv);
            assert_eq!(shown.exit, 0, "{args:?}: {:#}", shown.envelope);
        }
    }
    observe(&run, &tables, &["jobs".to_owned(), "list".to_owned()]);
    // Not vacuous: the refusal was listed, as the record holds it.
    let mut stored = String::new();
    for row in world.jobs_of("crawl", 9) {
        let _ = write!(stored, "{:?}", row.result);
    }
    assert!(
        stored.contains("other.test") && stored.contains("token="),
        "{stored}"
    );
}

/// bn-td0z: a crawl row an older teapot wrote holds URLs as they came (the
/// seeds, a redirect, the logged-out answer, a rejected header's URL, the
/// browser's pages and refusals). Every way to read one applies the current
/// record rules, online and offline; the stored bytes are not rewritten.
#[test]
#[allow(clippy::too_many_lines, reason = "one legacy row, every reader")]
fn a_legacy_crawl_row_is_recorded_when_it_is_read() {
    use serde_json::json;
    let world = World::new(&[]);
    let host = world.tb_origin().trim_start_matches("http://").to_owned();
    let seed = format!("http://{host}/app/account");
    let (exit, done) = world.json(&[
        "crawl",
        "start",
        &seed,
        "--mode",
        "http",
        "--session",
        "none",
        "--max-requests",
        "2",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{done:#}");
    let id = done["crawl"]["job"].as_u64().expect("a job");
    let raw = format!(
        "http://bob:{}@h.test/p?token={}&ref={}#f",
        markers::USERINFO,
        markers::TOKEN,
        markers::AKIA
    );
    let alone = format!("//{}@h.test/z?a=1", markers::OPAQUE);
    let mut result = world.jobs_of("crawl", 1)[0]
        .result
        .clone()
        .expect("a stored result");
    // An older teapot wrote no evidence version (bn-1nc4).
    result
        .as_object_mut()
        .expect("an object")
        .remove("evidence_version");
    result["seeds"] = json!([raw, alone]);
    result["avoided"] = json!([{"method": "GET", "url": raw, "rule": "logout", "found_on": alone}]);
    result["login_redirects"] = json!([{"from": raw, "status": 302, "location": format!("/login?next={alone}&u={raw}"), "flow": null}]);
    result["logged_out"] = json!({"url": raw, "flow": null, "status": 401, "rule": "r"});
    result["browser"] = json!({
        "executable": "/x", "found_by": "path", "headless": true, "args": [], "pid": null,
        "max_actions": 1, "pages_explored": 0, "states": 0, "actions": 0,
        "avoided_actions": [{"page": raw, "selector": "a", "label": "l", "rule": "logout"}],
        "avoided_actions_count": 1, "skipped_actions": [], "requests": 0,
        "refused": [{"reason": "out-of-scope", "what": alone}],
        "own_traffic": 0, "never_quiet": [raw], "never_quiet_count": 1, "caps": [],
        "routes_dropped": 0, "dialogs": 0, "windows_closed": 0, "relaunches": 0,
        "sandbox": null, "cleaned_up": null,
        "session_headers": {"names": [], "applied": 0, "replaced": 0, "withheld": 0, "refused": 0, "rejected_at": raw},
    });
    let interrupted = json!({
        "seeds": [raw, alone],
        "session": {"name": null, "source": "flag"},
        "settings": {"mode": "http", "max_requests": 5, "max_time_secs": 60, "depth": 1,
                     "max_pages": 5, "rate": null, "forms": "get", "robots": "list"},
    });
    // Offline: the engine is stopped, and the rows are written as an older
    // teapot did.
    let (exit, stopped) = world.json(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(exit, 0, "{stopped:#}");
    {
        let dir = teapot_store::project::ProjectDir::new(world.project());
        let acquired = dir.acquire("test").expect("project");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute(
            "UPDATE jobs SET result = ?1 WHERE id = ?2",
            (result.to_string(), i64::try_from(id).expect("id")),
        )
        .expect("update");
        teapot_store::jobs::insert(
            &conn,
            &teapot_store::jobs::NewJob {
                id: 90,
                kind: "crawl".to_owned(),
                instance: "engine-old".to_owned(),
                started_at: time::macros::datetime!(2026-11-01 10:00:00 UTC),
                session: None,
                scope: json!([]),
                settings: interrupted,
                pass: None,
                max_requests: None,
                max_time: None,
                reference: None,
                run: None,
                accounting: None,
                pass_path: None,
            },
        )
        .expect("job");
    }
    let looked = |args: &[&str]| {
        let mut shown = String::new();
        for flag in [&["--json"][..], &[][..]] {
            let mut argv = args.to_vec();
            argv.extend_from_slice(flag);
            let out = world.run(&argv);
            let _ = write!(
                shown,
                "{}{}",
                crate::exit_codes::stdout(&out),
                crate::exit_codes::stderr(&out)
            );
        }
        shown
    };
    let one = id.to_string();
    for args in [
        vec!["crawl", "status", one.as_str()],
        vec!["crawl", "status", "90"],
        vec!["crawl", "stop", one.as_str()],
        vec!["jobs", "show", one.as_str()],
        vec!["jobs", "show", "90"],
        vec!["jobs", "list"],
    ] {
        let text = looked(&args);
        for marker in markers::MARKERS {
            assert!(!text.contains(marker), "{args:?} holds {marker}: {text}");
        }
        if args[0] == "crawl" && args[1] == "status" {
            // Not vacuous: the row was read, and its URLs are there recorded.
            assert!(text.contains("h.test"), "{args:?}: {text}");
        }
    }
    // The stored bytes were not rewritten.
    let still = world.jobs_of("crawl", 1);
    assert!(
        format!(
            "{:?}",
            still.iter().map(|r| r.result.clone()).collect::<Vec<_>>()
        )
        .contains(markers::TOKEN),
        "the row was rewritten"
    );
}

// ---- bn-1nc4: evidence URLs are recorded before they are cut -----------------

/// What a cut of [`CREDENTIAL`] could leave and the user information
/// shape: none may be kept anywhere.
const CREDENTIAL_LEAKS: [&str; 2] = ["SECRET1", "pass@"];

/// bn-1nc4: a crawl lists the links it refused as evidence (`avoided`), the
/// URL cut to 512 bytes. Each is recorded whole first: no credential in user
/// information, a `token=` value, a `;jsessionid=` path parameter or an
/// `#access_token=` fragment, before the cut or across it (the testbed's
/// `/app/traps/creds`), reaches the live result, `crawl status` (JSON and
/// text), `jobs show`, the job rows, the audit log or the engine log, and
/// every refusal is still listed with its rule.
#[test]
fn a_crawls_refused_links_hold_no_credential_wherever_the_cut_falls() {
    use teapot_testbed::endpoints::app::crawl_traps::CREDENTIAL;
    assert!(CREDENTIAL.starts_with(CREDENTIAL_LEAKS[0]));
    let world = World::with_log(&[], Some("trace"));
    let seed = format!("{}/app/traps/creds", world.tb_origin());
    let (exit, done) = world.json(&[
        "crawl",
        "start",
        &seed,
        "--mode",
        "http",
        "--session",
        "none",
        "--max-requests",
        "5",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{done:#}");
    let id = done["crawl"]["job"].as_u64().expect("a job").to_string();
    // Not vacuous: every link was refused and is listed, with its rule.
    assert_eq!(done["crawl"]["avoided_count"], 7, "{done:#}");
    let avoided = done["crawl"]["avoided"].as_array().expect("a list");
    assert_eq!(avoided.len(), 7, "{done:#}");
    for a in avoided {
        let url = a["url"].as_str().expect("a URL");
        assert!(url.contains("/app/traps/delete"), "{a:#}");
        // Cut to 512 bytes; a row read back is recorded again, which can
        // complete a mask the cut split (`[REDACT` to `[REDACTED]`).
        assert!(url.len() <= 512 + "[REDACTED]".len(), "{a:#}");
        assert_eq!(a["rule"], "delete", "{a:#}");
        assert!(
            a["found_on"]
                .as_str()
                .is_some_and(|p| p.ends_with("/app/traps/creds")),
            "{a:#}"
        );
    }
    let clean = |what: &str, text: &str| {
        for leak in CREDENTIAL_LEAKS {
            assert!(!text.contains(leak), "{what} holds {leak:?}: {text}");
        }
    };
    clean("the live result", &done.to_string());
    for args in [
        vec!["crawl", "status", id.as_str()],
        vec!["jobs", "show", id.as_str()],
        vec!["jobs", "list"],
    ] {
        for flag in [&["--json"][..], &[][..]] {
            let mut argv = args.clone();
            argv.extend_from_slice(flag);
            let out = world.run(&argv);
            assert_eq!(crate::exit_codes::code(&out), 0, "{argv:?}");
            let text = format!(
                "{}{}",
                crate::exit_codes::stdout(&out),
                crate::exit_codes::stderr(&out)
            );
            // Not vacuous: the JSON status lists the refusals (the text
            // view counts them).
            if args[0] == "crawl" && !flag.is_empty() {
                assert!(text.contains("/app/traps/delete"), "{argv:?}: {text}");
            }
            clean(&format!("{argv:?}"), &text);
        }
    }
    clean("the jobs table", &job_table(&world));
    clean(
        "the audit log",
        &format!(
            "{:?}",
            teapot_store::audit::recent(&world.store(), 1000).expect("rows")
        ),
    );
    crate::engine_log::settled(|| world.json(&["proxy", "status"]).1);
    let logs = files_under(&world.root().join("state/teapot/logs"));
    assert!(!logs.is_empty(), "no engine log");
    for path in logs {
        let text = String::from_utf8_lossy(&std::fs::read(&path).expect("read")).into_owned();
        clean(&path.display().to_string(), &text);
    }
}

/// bn-1nc4: a crawl row an older teapot wrote holds evidence URLs it CUT
/// before it recorded them: a 512-byte prefix can end inside user
/// information before its `@` (here, right before it, and after a
/// multibyte character), where no rule can recognise the credential any
/// more. Such evidence is never recorded again and shown: every value of a
/// row without current provenance (the avoided links and pages, the
/// redirects, the logged-out answer, the browser's pages, and, bn-2sga,
/// every action's label and selector and every refusal subject: an older
/// teapot kept page text unrecorded, `token=SECRET2sga` in a label or an
/// escaped id) is withheld whole, and the count is reported; online and
/// offline, in JSON and in text. A row this teapot writes
/// (`evidence_version: 3`) is shown as written.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one legacy row, every field, every reader"
)]
fn a_legacy_crawl_rows_cut_evidence_is_withheld_not_recorded_again() {
    use serde_json::json;
    use teapot_core::redact::{EVIDENCE_VERSION, WITHHELD_EVIDENCE};
    const CAP: usize = 512;
    let secret = "SECRET1nc4legacy";
    let text_secret = "SECRET2sga";
    let world = World::new(&[]);
    let seed = format!("{}/app/traps/creds", world.tb_origin());
    let (exit, done) = world.json(&[
        "crawl",
        "start",
        &seed,
        "--mode",
        "http",
        "--session",
        "none",
        "--max-requests",
        "2",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{done:#}");
    let id = done["crawl"]["job"].as_u64().expect("a job");
    // What the old code kept: the first CAP bytes of the raw URL.
    let cut = |raw: &str| raw[..raw.floor_char_boundary(CAP)].to_owned();
    let head = "http://bob:";
    // (1) cut immediately before the `@`.
    let before_at = cut(&format!(
        "{head}{secret}{}@h.test/delete",
        "p".repeat(CAP - head.len() - secret.len())
    ));
    assert!(
        before_at.ends_with('p') && before_at.len() == CAP,
        "{before_at}"
    );
    // (2) cut at a multibyte boundary, inside the password.
    let multibyte = cut(&format!("{head}{secret}{}@h.test/delete", "é".repeat(400)));
    assert!(!multibyte.contains('@') && multibyte.contains(secret));
    // (3) exactly the cap and (4) a whole URL.
    let exact = format!(
        "{head}{secret}@h.test/{}",
        "x".repeat(CAP - head.len() - secret.len() - 8)
    );
    assert_eq!(exact.len(), CAP);
    let full = format!("http://h.test/delete?token={secret}");
    let mut legacy = world.jobs_of("crawl", 1)[0]
        .result
        .clone()
        .expect("a stored result");
    let obj = legacy.as_object_mut().expect("an object");
    obj.remove("evidence_version");
    obj.insert(
        "avoided".to_owned(),
        json!([
            {"method": "GET", "url": before_at, "rule": "delete", "found_on": multibyte},
            {"method": "GET", "url": exact, "rule": "delete", "found_on": full},
        ]),
    );
    obj.insert(
        "login_redirects".to_owned(),
        json!([{"from": before_at, "status": 302, "location": multibyte, "flow": null}]),
    );
    obj.insert(
        "logged_out".to_owned(),
        json!({"url": exact, "flow": null, "status": 401, "rule": "r"}),
    );
    obj.insert("browser".to_owned(), json!({
        "executable": "/x", "found_by": "path", "headless": true, "args": [], "pid": null,
        "max_actions": 1, "pages_explored": 0, "states": 0, "actions": 0,
        "avoided_actions": [
            {"page": before_at, "selector": format!("#token\\={text_secret}"), "label": format!("Delete token={text_secret}"), "rule": "delete"},
            {"page": "", "selector": "", "label": multibyte, "rule": "delete", "source": "boundary"},
            {"page": full, "selector": format!("route {}", cut(&format!("{head}{secret}{}@h.test/x", "p".repeat(600)))), "label": "l", "rule": "delete"},
        ],
        "avoided_actions_count": 3, "skipped_actions": [], "requests": 0,
        "refused": [{"reason": "state-change-avoided", "what": before_at}],
        "own_traffic": 0, "never_quiet": [multibyte, exact], "never_quiet_count": 2, "caps": [],
        "routes_dropped": 0, "dialogs": 0, "windows_closed": 0, "relaunches": 0,
        "sandbox": null, "cleaned_up": null, "session_headers": null,
    }));
    // A row this teapot wrote: shown as written.
    let mut current = legacy.clone();
    current["evidence_version"] = json!(EVIDENCE_VERSION);
    current["avoided"] = json!([{"method": "GET", "url": "http://h.test/delete?token=[REDACTED]",
        "rule": "delete", "found_on": "http://h.test/page"}]);
    current["browser"] = serde_json::Value::Null;
    current["login_redirects"] = json!([]);
    current["logged_out"] = serde_json::Value::Null;
    let (exit, stopped) = world.json(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(exit, 0, "{stopped:#}");
    {
        let dir = teapot_store::project::ProjectDir::new(world.project());
        let acquired = dir.acquire("test").expect("project");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute(
            "UPDATE jobs SET result = ?1 WHERE id = ?2",
            (legacy.to_string(), i64::try_from(id).expect("id")),
        )
        .expect("update");
        teapot_store::jobs::insert(
            &conn,
            &teapot_store::jobs::NewJob {
                id: 91,
                kind: "crawl".to_owned(),
                instance: "engine-old".to_owned(),
                started_at: time::macros::datetime!(2026-11-01 10:00:00 UTC),
                session: None,
                scope: json!([]),
                settings: json!({}),
                pass: None,
                max_requests: None,
                max_time: None,
                reference: None,
                run: None,
                accounting: None,
                pass_path: None,
            },
        )
        .expect("job");
        conn.execute(
            "UPDATE jobs SET result = ?1 WHERE id = 91",
            [current.to_string()],
        )
        .expect("update");
    }
    let looked = |args: &[&str]| {
        let mut shown = String::new();
        for flag in [&["--json"][..], &[][..]] {
            let mut argv = args.to_vec();
            argv.extend_from_slice(flag);
            let out = world.run(&argv);
            assert_eq!(
                crate::exit_codes::code(&out),
                0,
                "{argv:?}: {}",
                crate::exit_codes::stderr(&out)
            );
            let _ = write!(
                shown,
                "{}{}",
                crate::exit_codes::stdout(&out),
                crate::exit_codes::stderr(&out)
            );
        }
        shown
    };
    let one = id.to_string();
    let check = |when: &str| {
        for args in [
            vec!["crawl", "status", one.as_str()],
            vec!["jobs", "show", one.as_str()],
            vec!["jobs", "list"],
        ] {
            let text = looked(&args);
            for leak in [secret, &secret[..7], "bob:", text_secret] {
                assert!(
                    !text.contains(leak),
                    "{when} {args:?} holds {leak:?}: {text}"
                );
            }
        }
        // The placeholder and the count, in the status JSON.
        let (exit, status) = world.json(&["crawl", "status", one.as_str()]);
        assert_eq!(exit, 0, "{status:#}");
        let crawl = &status["crawl"];
        // bn-2sga: the three labels and the selectors of the actions too.
        assert_eq!(crawl["legacy_evidence_withheld"], 17, "{when}: {crawl:#}");
        assert_eq!(
            crawl["avoided"][0]["url"], WITHHELD_EVIDENCE,
            "{when}: {crawl:#}"
        );
        assert_eq!(crawl["avoided"][1]["found_on"], WITHHELD_EVIDENCE);
        assert_eq!(crawl["logged_out"]["url"], WITHHELD_EVIDENCE);
        let actions = &crawl["browser"]["avoided_actions"];
        assert_eq!(actions[1]["label"], WITHHELD_EVIDENCE, "{actions:#}");
        assert_eq!(actions[2]["selector"], WITHHELD_EVIDENCE, "{actions:#}");
        // bn-2sga: page text an older teapot kept is withheld too.
        assert_eq!(actions[0]["label"], WITHHELD_EVIDENCE, "{actions:#}");
        assert_eq!(actions[0]["selector"], WITHHELD_EVIDENCE, "{actions:#}");
        assert_eq!(crawl["browser"]["refused"][0]["what"], WITHHELD_EVIDENCE);
        // A current row is shown as written, nothing withheld.
        let (exit, v2) = world.json(&["crawl", "status", "91"]);
        assert_eq!(exit, 0, "{v2:#}");
        assert_eq!(
            v2["crawl"]["avoided"][0]["url"], "http://h.test/delete?token=[REDACTED]",
            "{v2:#}"
        );
        assert_eq!(v2["crawl"]["avoided"][0]["found_on"], "http://h.test/page");
        assert!(v2["crawl"]["legacy_evidence_withheld"].is_null(), "{v2:#}");
    };
    check("offline");
    let (exit, started) = world.json(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--pass",
        &world.pass_path().to_string_lossy(),
    ]);
    assert_eq!(exit, 0, "{started:#}");
    check("online");
}
