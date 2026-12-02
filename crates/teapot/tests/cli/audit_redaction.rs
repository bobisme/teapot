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
    assert_eq!(row["method"], "POST", "{row:#}");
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
    assert_eq!(rules[0]["name"], "no-ads", "{text}");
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
    assert_eq!(rules[4]["name"], "auth", "{text}");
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
    let out = world.run(&["run", "--", "/bin/echo", R6, &flag]);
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

    // Control: the same values under a command that declares nothing.
    let (exit, answer) = world.json(&["acme", "plain", "--key", D3, "--note", D4]);
    assert_eq!(exit, 0, "{answer:#}");
    let plain = rows(&world, "acme.plain");
    assert_eq!(
        plain[0]["key"], D3,
        "undeclared: stored as typed: {plain:#?}"
    );

    // Nothing the declared command was given is anywhere in the log or jobs.
    let all = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    let jobs = job_table(&world);
    for marker in [D1, D2] {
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

/// bn-36jp: a scan's derived rerun commands (`probe.command`, the thorough
/// profile; `methods.command`) and its selection are built from the target
/// as the audit log records it. A target with user information, a
/// sensitive parameter and a secret-formatted value under a neutral name
/// leaves none of them in the dry run, the start result, `scan status`,
/// `jobs list`, the job row (initial settings and the stored result), the
/// audit log or the engine's log; the command is still given, redacted, and
/// the advice says so.
#[test]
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
    let target = format!("http://bob:{S1}@{host}/app/vuln/xss/html?api_key={S2}&ref={S3}");
    let clean = |what: &str, text: &str| {
        let found = holds_scan_marker(text);
        assert!(found.is_empty(), "{what} holds {found:?}: {text}");
    };

    // The dry run: the plan, the selection and the commands.
    let (exit, dry) = world.json(&["scan", "start", &target, "--checks", "xss", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    clean("the dry run", &dry.to_string());
    let command = dry["scan"]["probe"]["command"]
        .as_str()
        .unwrap_or_else(|| panic!("a thorough command: {dry:#}"));
    assert!(
        command.contains(&format!("http://{host}/app/vuln/xss/html?api_key="))
            && command.contains("--profile thorough"),
        "{command}"
    );
    assert_eq!(dry["scan"]["probe"]["command_redacted"], true, "{dry:#}");
    let gated = dry["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "reaction-gated")
        .unwrap_or_else(|| panic!("{dry:#}"));
    assert!(
        gated["message"]
            .as_str()
            .is_some_and(|m| m.contains("redacted in that command")),
        "{gated:#}"
    );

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
    assert_eq!(status["scan"]["probe"]["command"], command, "{status:#}");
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
    let logs = files_under(&world.root().join("state/teapot/logs"));
    assert!(!logs.is_empty(), "no engine log");
    for path in logs {
        let text = String::from_utf8_lossy(&std::fs::read(&path).expect("read")).into_owned();
        clean(&path.display().to_string(), &text);
    }
}
