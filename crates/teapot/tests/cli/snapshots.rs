//! insta snapshots of text and JSON output, every `--help` and every schema
//! (bn-2nv), and the checks that keep the agent-facing surface honest.
//!
//! Everything here is driven from the registry (`teapot_api::commands::all`),
//! never from a list of command names, so a command that is added is covered
//! the day it is registered, or fails a test that says what to add:
//!
//! - `help_of_every_command`: a snapshot of every command's `--help` (and of
//!   every noun's), each with `--json`, examples, an agent workflow and the
//!   exit codes.
//! - `schema_of_every_command`: a snapshot of every command's schemas as
//!   `teapot schema <command> --json` prints them, equal to the registry's.
//! - `guide_*`: the topics, snapshotted; every command is in some topic.
//! - `real_output_validates_against_the_published_schema`: real output of the
//!   commands that can run in a scratch project (and with a real engine) is
//!   checked against the schema `teapot schema` prints; the commands that
//!   cannot are listed in [`STRUCTURAL_ONLY`] with the reason.
//! - `help_examples_run_offline`: every example of every command that can run
//!   without an engine is run in a scratch project and exits with the code
//!   its help documents.
//! - `exit_codes_documented_are_produced`: a refusal that can be made offline
//!   for each of the codes 1, 2, 3 and 4.
//! - `every_command_is_classified_for_captured_data`: which commands print
//!   captured bytes; each of those escapes them by default.
//!
//! The unit tests in `src/guide.rs` hold the same commands to the real
//! argument parser, and `teapot-engine/src/policy_lock/tests.rs` to the
//! policy lock.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::{TOPICS, command_of, split_command_line};
use teapot_api::registry::{CommandInfo, Effect, error_schema};

use crate::exit_codes::{code, stderr, stdout, teapot};
use crate::flows::{project, spec};
use crate::json_schema::check;

/// The public commands, from the registry.
fn infos() -> Vec<CommandInfo> {
    all().expect("the declarations are valid")
}

/// bn-1ud0: [`infos`] built once per test process, for code that looks a
/// command up for every line it runs (each lookup built the whole registry,
/// and each schema check generated that command's schemas again).
fn infos_once() -> &'static [CommandInfo] {
    static INFOS: std::sync::OnceLock<Vec<CommandInfo>> = std::sync::OnceLock::new();
    INFOS.get_or_init(infos)
}

/// bn-1ud0: how many runs [`par_map`] and `help_examples_run_offline` keep
/// going at once: the cores this test may use (`available_parallelism`
/// honours `taskset` and the cgroup's CPU limit), at most 8. A fixed 8 put
/// 8 processes on each test slot of a 2-core CI runner that nextest already
/// fills 8 deep.
pub fn width() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(8))
}

/// The words of a command: `flows.list` is `["flows", "list"]`.
fn words(info: &CommandInfo) -> Vec<&'static str> {
    info.name().split('.').collect()
}

/// bn-2358: `f` of each item, [`width`] at a time (bn-1ud0; 8 before), the
/// results in the order of `items`. For runs that are independent of each
/// other (no shared project or engine): the callers check and snapshot the
/// results one after another on the test's own thread, as when the runs
/// were serial.
pub fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut done: Vec<(usize, R)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..width())
            .map(|_| {
                scope.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(item) = items.get(i) else { break mine };
                        mine.push((i, f(item)));
                    }
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|t| {
                t.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    done.sort_by_key(|(i, _)| *i);
    assert_eq!(done.len(), items.len());
    done.into_iter().map(|(_, r)| r).collect()
}

/// `teapot` with each of `lines` ([`par_map`]).
fn outputs(lines: &[Vec<&str>]) -> Vec<Output> {
    par_map(lines, |args| teapot(args))
}

fn pretty(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("serializes");
    text.push('\n');
    text
}

// ------------------------------------------------------------------ help

#[test]
fn help_of_every_command() {
    let infos = infos();
    assert!(infos.len() >= 30, "{} commands", infos.len());
    let mut nouns = BTreeSet::new();
    let lines: Vec<Vec<&str>> = infos
        .iter()
        .map(|info| {
            let mut args = words(info);
            args.push("--help");
            args
        })
        .collect();
    for (info, out) in infos.iter().zip(outputs(&lines)) {
        assert_eq!(code(&out), 0, "{}: {}", info.name(), stderr(&out));
        let help = stdout(&out);
        assert!(
            help.contains("--json"),
            "{}: help has no --json",
            info.name()
        );
        assert!(
            help.contains("Examples:\n  # "),
            "{}: no examples",
            info.name()
        );
        assert!(help.contains("Agent workflow:\n  # "), "{}", info.name());
        assert!(
            help.contains(
                "Exit codes: 0 ok, 1 usage error, 2 system error, 3 gate failed, 4 refused."
            ),
            "{}: exit codes are not documented",
            info.name()
        );
        for e in info.spec().examples {
            assert!(help.contains(e.command), "{}: {}", info.name(), e.command);
        }
        insta::assert_snapshot!(format!("help-{}", info.name()), help);
        let parts = words(info);
        for end in 1..parts.len() {
            nouns.insert(parts[..end].join(" "));
        }
    }
    // A noun alone lists its verbs.
    let lines: Vec<Vec<&str>> = nouns
        .iter()
        .map(|noun| {
            let mut args: Vec<&str> = noun.split(' ').collect();
            args.push("--help");
            args
        })
        .collect();
    for (noun, out) in nouns.iter().zip(outputs(&lines)) {
        assert_eq!(code(&out), 0, "{noun}: {}", stderr(&out));
        let help = stdout(&out);
        assert!(help.contains("--json"), "{noun}: help has no --json");
        insta::assert_snapshot!(format!("help-noun-{}", noun.replace(' ', "-")), help);
    }
}

#[test]
fn the_root_help_and_the_quick_start_name_guide_and_schema() {
    let root = stdout(&teapot(&["--help"]));
    for command in ["guide", "schema"] {
        assert!(
            root.contains(&format!("  {command}  ")),
            "{command} in:\n{root}"
        );
    }
    let quick = stdout(&teapot(&[]));
    assert!(quick.contains("teapot guide"), "{quick}");
    assert!(quick.contains("teapot schema <command>"), "{quick}");
    insta::assert_snapshot!("quick-start", quick);
}

// ---------------------------------------------------------------- schema

#[test]
fn schema_of_every_command() {
    let infos = infos();
    let listing = teapot(&["schema", "--json"]);
    assert_eq!(code(&listing), 0, "{}", stderr(&listing));
    let listing: Value = serde_json::from_str(stdout(&listing).trim()).expect("JSON");
    let listed: BTreeSet<&str> = listing["schema"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|c| c["name"].as_str().expect("name"))
        .collect();
    let registered: BTreeSet<&str> = infos.iter().map(CommandInfo::name).collect();
    assert_eq!(listed, registered, "`teapot schema` lists every command");
    insta::assert_snapshot!("schema-list", pretty(&listing));

    let error = error_schema();
    let lines: Vec<Vec<&str>> = infos
        .iter()
        .map(|info| {
            let mut args = vec!["schema"];
            args.extend(words(info));
            args.push("--json");
            args
        })
        .collect();
    for (info, out) in infos.iter().zip(outputs(&lines)) {
        assert_eq!(code(&out), 0, "{}: {}", info.name(), stderr(&out));
        let printed: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
        let schema = &printed["schema"];
        let want = info.schema();
        assert_eq!(schema["name"], info.name());
        assert_eq!(schema["arguments"], want.arguments, "{}", info.name());
        assert_eq!(schema["result"], want.result, "{}", info.name());
        assert_eq!(schema["error"], error, "{}", info.name());
        assert_eq!(
            schema.get("item").cloned(),
            want.item.clone(),
            "{}: streaming commands publish their item",
            info.name()
        );
        assert_eq!(schema["streaming"], info.is_streaming());
        // The result is the envelope: the collection key and `advice`.
        let key = info.spec().collection;
        assert!(
            schema["result"]["properties"].get(key).is_some()
                && schema["result"]["properties"].get("advice").is_some(),
            "{}: the result schema has no `{key}` and `advice`",
            info.name()
        );
        insta::assert_snapshot!(format!("schema-{}", info.name()), pretty(schema));
    }
}

/// bn-3an3: the commands whose generated schema still names an internal
/// bone ID (`bn-...`) or a Rust doc link (``[`Type::field`]``). A schema is
/// public documentation for callers: describe fields in their terms. Take a
/// command off this list when its schema is cleaned; never add one.
const SCHEMA_INTERNAL_REFERENCES: &[&str] = &[
    "authz.compare",
    "authz.matrix",
    "checks.list",
    "checks.show",
    "commands.list",
    "config.keys",
    "crawl.start",
    "crawl.status",
    "crawl.stop",
    "flows.diff",
    "flows.minimise",
    "flows.tail",
    "jobs.lookup",
    "macros.list",
    "macros.record",
    "macros.show",
    "params.list",
    "pass.check",
    "pass.show",
    "requests.lookup",
    "runs.show",
    "scan.start",
    "scan.status",
    "scan.stop",
    "scope.add",
    "scope.clear",
    "scope.remove",
    "scripts.check",
    "scripts.list",
    "scripts.reload",
    "sessions.capture",
    "sessions.show",
    "sitemap.show",
];

/// The internal references in `text`: bone IDs and Rust doc links.
fn internal_references(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (at, _) in text.match_indices("bn-") {
        let before = text[..at].chars().next_back();
        let id: String = text[at + 3..]
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        if before.is_none_or(|c| !c.is_ascii_alphanumeric())
            && (2..=5).contains(&id.len())
            && id
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
        {
            found.push(format!("bn-{id}"));
        }
    }
    for (at, _) in text.match_indices("[`") {
        if let Some(end) = text[at..].find("`]") {
            found.push(text[at..at + end + 2].to_owned());
        }
    }
    found
}

#[test]
fn schemas_name_no_internal_references() {
    assert!(internal_references("see bn-jo96.").contains(&"bn-jo96".to_owned()));
    assert_eq!(internal_references("[`Self::retried_as`] x").len(), 1);
    assert_eq!(
        internal_references("hbn-12 bn-toolong7 `bn-x`"),
        Vec::<String>::new()
    );
    let mut leaking = BTreeMap::new();
    for info in infos() {
        let schema = info.schema();
        let text = serde_json::to_string(&serde_json::json!({
            "arguments": schema.arguments,
            "result": schema.result,
            "item": schema.item,
        }))
        .expect("schema JSON");
        let found = internal_references(&text);
        if !found.is_empty() {
            leaking.insert(info.name().to_owned(), found);
        }
    }
    let known: BTreeSet<&str> = SCHEMA_INTERNAL_REFERENCES.iter().copied().collect();
    let now: BTreeSet<&str> = leaking.keys().map(String::as_str).collect();
    let new: Vec<_> = now.difference(&known).map(|n| (n, &leaking[*n])).collect();
    assert!(
        new.is_empty(),
        "describe these fields in caller terms: {new:?}"
    );
    let cleaned: Vec<_> = known.difference(&now).collect();
    assert!(
        cleaned.is_empty(),
        "now clean; take them off SCHEMA_INTERNAL_REFERENCES: {cleaned:?}"
    );
}

/// The property names under every `properties` object of `schema`, with
/// the path to each.
fn property_names(schema: &Value, at: &str, out: &mut Vec<String>) {
    match schema {
        Value::Object(map) => {
            for (key, value) in map {
                if key == "properties"
                    && let Value::Object(properties) = value
                {
                    for (name, inner) in properties {
                        out.push(format!("{at}.{name}"));
                        property_names(inner, &format!("{at}.{name}"), out);
                    }
                } else {
                    property_names(value, &format!("{at}.{key}"), out);
                }
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                property_names(item, &format!("{at}[{i}]"), out);
            }
        }
        _ => {}
    }
}

/// bn-3cav: every key a command's JSON has is `snake_case` (or kebab-case):
/// no published arguments, result or item schema names a property with a
/// space in it.
#[test]
fn schemas_have_no_keys_with_spaces() {
    let mut spaced = Vec::new();
    for info in infos() {
        let schema = info.schema();
        let mut names = Vec::new();
        property_names(&schema.arguments, "arguments", &mut names);
        property_names(&schema.result, "result", &mut names);
        if let Some(item) = &schema.item {
            property_names(item, "item", &mut names);
        }
        spaced.extend(
            names
                .into_iter()
                .filter(|path| {
                    path.rsplit('.')
                        .next()
                        .is_some_and(|n| n.contains(char::is_whitespace))
                })
                .map(|path| format!("{}: {path}", info.name())),
        );
    }
    assert!(spaced.is_empty(), "keys with spaces: {spaced:#?}");
    let mut names = Vec::new();
    property_names(
        &serde_json::json!({"properties": {"a b": {"properties": {"c": {}}}}}),
        "result",
        &mut names,
    );
    assert_eq!(names, ["result.a b", "result.a b.c"]);
}

/// bn-bxb9: the TUI's own arguments (`flows list --fence/--ids`, `flows
/// tail --watch-changes/--batch-changes`) are not in help, the command
/// line or the published schema, and a socket call still takes them.
#[test]
fn tui_only_arguments_are_hidden_but_accepted() {
    for (command, hidden) in [
        ("flows.list", ["fence", "ids"]),
        ("flows.tail", ["watch_changes", "batch_changes"]),
    ] {
        let info = infos()
            .into_iter()
            .find(|i| i.name() == command)
            .expect("command");
        let words: Vec<&str> = command.split('.').collect();
        let help = stdout(&teapot(&[words[0], words[1], "--help"]));
        let schema = serde_json::to_string(&info.schema().arguments).expect("JSON");
        for name in hidden {
            let long = format!("--{}", name.replace('_', "-"));
            assert!(!help.contains(&long), "{command}: {long} in help");
            assert!(
                !schema.contains(&format!("\"{name}\"")),
                "{command}: {name} in schema"
            );
            assert!(
                info.arg(name).is_some(),
                "{command}: the socket still takes {name}"
            );
            assert!(
                info.cli_args().all(|a| a.name != name),
                "{command}: {name} on the line"
            );
        }
    }
    let out = teapot(&["flows", "list", "--fence", "x", "--json"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
}

/// bn-2vt5: a usage error for a left-out argument names it, positional or
/// flag, in the message and in the `missing` field (by its schema name).
#[test]
fn a_json_usage_error_names_the_missing_arguments() {
    let out = teapot(&["config", "get", "--json"]);
    assert_eq!(code(&out), 1);
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("error envelope");
    assert_eq!(
        error["error"]["missing"],
        serde_json::json!(["key"]),
        "{error}"
    );
    assert!(
        error["error"]["message"]
            .as_str()
            .expect("message")
            .contains("<KEY>"),
        "{error}"
    );
    let out = teapot(&["findings", "fix", "--json"]);
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("error envelope");
    assert_eq!(
        error["error"]["missing"],
        serde_json::json!(["reason", "target"]),
        "{error}"
    );
    let message = error["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("--reason <TEXT>") && message.contains("<ID|FINGERPRINT>"),
        "{error}"
    );
    // Text names it as before (clap's lines), with the fix.
    let out = teapot(&["config", "get"]);
    assert!(stderr(&out).contains("<KEY>"), "{}", stderr(&out));
    // An error with nothing missing has no `missing` field.
    let out = teapot(&["flows", "list", "--nope", "--json"]);
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("error envelope");
    assert!(error["error"].get("missing").is_none(), "{error}");
}

#[test]
fn schema_names_the_nearest_command_and_lists_a_noun() {
    let out = teapot(&["schema", "flows", "lst", "--json"]);
    assert_eq!(code(&out), 1);
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("error envelope");
    assert_eq!(error["error"]["reason"], "unknown-command");
    assert_eq!(error["error"]["fix"], "teapot schema flows list");
    let out = teapot(&["schema", "flows", "--json"]);
    assert_eq!(code(&out), 0);
    let listed: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    let names: Vec<&str> = listed["schema"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|c| c["name"].as_str().expect("name"))
        .collect();
    // Every `flows` command, whichever bone added it: M2 adds more nouns' verbs.
    assert!(names.iter().all(|n| n.starts_with("flows.")), "{names:?}");
    for name in ["flows.list", "flows.show", "flows.tail", "flows.export"] {
        assert!(names.contains(&name), "{name} is not listed: {names:?}");
    }
    // Dotted names work too.
    assert_eq!(code(&teapot(&["schema", "flows.list"])), 0);
}

// ----------------------------------------------------------------- guide

#[test]
fn guide_topics_and_recipes() {
    let infos = infos();
    let out = teapot(&["guide", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let list: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    let names: Vec<&str> = list["guide"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|t| t["topic"].as_str().expect("topic"))
        .collect();
    assert_eq!(names, TOPICS.iter().map(|t| t.name).collect::<Vec<_>>());
    insta::assert_snapshot!("guide-list", stdout(&teapot(&["guide"])));

    let mut mentioned = BTreeSet::new();
    for topic in TOPICS {
        let out = teapot(&["guide", topic.name, "--json"]);
        assert_eq!(code(&out), 0, "{}: {}", topic.name, stderr(&out));
        let printed: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
        let guide = &printed["guide"];
        let steps = guide["steps"].as_array().expect("steps");
        assert_eq!(steps.len(), topic.steps.len());
        for step in steps {
            let line = step["command"].as_str().expect("command");
            let info = command_of(&infos, line)
                .unwrap_or_else(|| panic!("{}: `{line}` is no command", topic.name));
            mentioned.insert(info.name());
        }
        // The text is the recipe alone, steps numbered.
        let text = stdout(&teapot(&["guide", topic.name]));
        assert_eq!(text, guide["content"].as_str().expect("content"));
        insta::assert_snapshot!(format!("guide-{}", topic.name), text);
    }
    let missing: Vec<&str> = infos
        .iter()
        .map(CommandInfo::name)
        .filter(|n| !mentioned.contains(n))
        .collect();
    assert!(missing.is_empty(), "no recipe mentions {missing:?}");

    let sitemap = teapot(&["guide", "sitemap", "--json"]);
    assert_eq!(code(&sitemap), 0, "{}", stderr(&sitemap));
    for name in ["discovery", "params"] {
        let alias = teapot(&["guide", name, "--json"]);
        assert_eq!(code(&alias), 0, "{}", stderr(&alias));
        assert_eq!(stdout(&alias), stdout(&sitemap));
    }

    let out = teapot(&["guide", "nonesuch", "--json"]);
    assert_eq!(code(&out), 1);
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("error envelope");
    assert_eq!(error["error"]["reason"], "unknown-topic");
    assert_eq!(error["error"]["fix"], "teapot guide");
}

// --------------------------------------------------------------- the lab

const PASS: &str = r#"format = 1
id = "snapshots-1"
name = "snapshot tests"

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
names = ["app.example.test"]
"#;

/// A small HAR for `flows import` (bn-2p7): one flow, one entry that cannot be.
const CAPTURE_HAR: &str = r#"{"log":{"version":"1.2","creator":{"name":"snapshot\u001b[2J"},"entries":[
{"startedDateTime":"2026-11-19T10:00:00Z","request":{"method":"GET","url":"https://app.example.test/a","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"app.example.test"}],"bodySize":0},
 "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{"size":2,"text":"ok"}}},
{"request":{"method":"GET","url":"ftp://app.example.test/b","headers":[]},"response":{"status":200}}]}}"#;

/// A scratch project holding flows, a private HOME and XDG directories, and a
/// working directory with the files the examples name. The binary runs here.
struct Lab {
    tmp: tempfile::TempDir,
    project: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let evil = b"\x1b]0;pwned\x07\x1b[2J\x1b]52;c;aGk=\x07\x00\xff\r".to_vec();
        let (tmp, project) = project(vec![
            spec("/a"),
            spec("/b"),
            crate::flows::Spec {
                path: b"/\x1b[31mred\x00".to_vec(),
                request_headers: vec![(b"x-evil".to_vec(), evil.clone())],
                body: evil,
                ..spec("/")
            },
        ]);
        for dir in ["home", "run", "work"] {
            std::fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        std::fs::set_permissions(
            tmp.path().join("run"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("chmod");
        let pass = tmp.path().join("work/engagement.pass.toml");
        std::fs::write(&pass, PASS).expect("pass");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        Self { tmp, project }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn work(&self) -> PathBuf {
        self.root().join("work")
    }

    /// `teapot <args>` here, with `--project` and `--json` in front unless
    /// the arguments name a project themselves.
    fn run(&self, args: &[&str]) -> Output {
        self.run_as(args, "json")
    }

    /// As [`Lab::run`], in the named output format.
    fn run_as(&self, args: &[&str], format: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        if !args.contains(&"--project") {
            command.arg("--project").arg(&self.project);
        }
        command
            .args(["--format", format])
            .args(args)
            .env("HOME", self.root().join("home"))
            .env("PATH", "/usr/bin:/bin") // skip-guard: test data: a path given to the code under test, never looked up here
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .env("TERM", "xterm")
            .current_dir(self.work())
            .stdin(Stdio::null());
        command.output().expect("teapot runs")
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // An engine this test started must not outlive it. bn-1ud0: an
        // engine keeps its control socket under XDG_RUNTIME_DIR, this lab's
        // `run`, so while `run` is empty no engine was started here and there
        // is nothing to stop (300 of the 770 runs of
        // `help_examples_run_offline` were this `proxy stop`). When `run`
        // cannot be read, stop as before.
        let started = std::fs::read_dir(self.root().join("run"))
            .map_or(true, |mut entries| entries.next().is_some());
        if started {
            let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
        }
    }
}

/// What a run checked.
#[derive(Default)]
struct Validated {
    /// Commands whose real success output was checked against `result`.
    result: BTreeSet<&'static str>,
    /// Commands whose streamed items were checked against `item`.
    item: BTreeSet<&'static str>,
    /// Commands whose real error output was checked against the error schema.
    error: BTreeSet<&'static str>,
}

/// Commands whose output cannot be produced in a test, with why. They are
/// checked structurally only: the schema is snapshotted and has the envelope
/// shape (`schema_of_every_command`), but no real output is compared to it.
const STRUCTURAL_ONLY: &[(&str, &str)] = &[
    (
        "browser",
        "launches a real Chromium inside its sandbox; CI has none (the browser tests are bn-3mn's)",
    ),
    (
        "browser.visit",
        "launches a real Chromium inside its sandbox; browser_visit.rs's real_chromium tests check every field of its output where one is found",
    ),
    (
        "proxy.capture.resume",
        "succeeds only after capture failed (disk full, writer stopped); a healthy engine answers exit 1, and that error is checked",
    ),
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    // bn-1ih: stop, resume.
    // bn-21q: flows replay.
    // bn-2tc: requests send.
    (
        "requests.send",
        "succeeds only against a running engine with a scope and a pass that lists the destination; m2_surface.rs checks its real output against this schema",
    ),
    // bn-1gah: requests lookup.
    (
        "requests.lookup",
        "succeeds only for a reference a send recorded, and a scratch project has none (its unknown-ref error is checked below); requests_ref.rs checks its real output in every state against this schema",
    ),
    // bn-186x: jobs lookup.
    (
        "jobs.lookup",
        "succeeds only for a reference a job recorded, and the scratch project has none; jobs.rs checks its real output and stable unknown/invalid-ref errors, while this module snapshots the complete schema",
    ),
    // bn-2co8: jobs show.
    (
        "jobs.show",
        "succeeds only for a job the store holds, and the scratch project has none; jobs.rs checks its real output for a race with and without groups and an unknown id, while this module snapshots the complete schema",
    ),
    // bn-u4h5: current accounting snapshots of caller-grouped work.
    (
        "runs.show",
        "succeeds only for a run with durable referenced members, and a scratch project has none; jobs.rs checks its offline JSON result and stable unknown/invalid-run errors",
    ),
    // bn-1w9: flows diff.
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    (
        "intercept.queue.show",
        "succeeds only for a flow paused in a running engine; m2_surface.rs pauses one and checks its real output against this schema",
    ),
    (
        "intercept.queue.resume",
        "succeeds only for a flow paused in a running engine; m2_surface.rs pauses one and checks its real output against this schema",
    ),
    (
        "intercept.queue.drop",
        "succeeds only for a flow paused in a running engine; m2_surface.rs pauses one and checks its real output against this schema",
    ),
    // bn-2us: rules add|list|remove|toggle.
    (
        "rules.approve",
        "level 3: succeeds only with a typed confirmation at a terminal; off one it exits 4, and that error is checked",
    ),
    // bn-3g0: decode, encode.
    // bn-2p7: flows import.
    // bn-pfv: flows tag|note|delete.
    // bn-1nb: clients (provisional).
    (
        "clients.attach",
        "succeeds only on a running engine and runs until the connection closes; tests/sel.rs and sim-tests/attach.rs drive it",
    ),
    (
        "clients.select",
        "succeeds only for a client attached to a running engine; tests/sel.rs drives it",
    ),
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    (
        "scripts.reload",
        "needs a running engine; scripts.rs runs it against one, with a script added, broken and fixed, and m3_surface.rs checks its real output against this schema",
    ),
    (
        "scripts.run",
        "needs a running engine; scripts.rs runs it against one, and m3_surface.rs checks its real output against this schema",
    ),
    // bn-26nu: scripts check.
    // bn-2wv9: scripts new.
    // bn-1s43: scripts trust|untrust.
    // bn-hnd4: lua eval.
    (
        "lua.eval",
        "needs a running engine; lua_eval.rs runs it against one, and m3_surface.rs checks its real output against this schema",
    ),
    // bn-1wd5: scope suggest.
    // bn-6keo: script commands.
    // M4 (notes/m4-layout.md): one slot per bone.
    // bn-3v8u: macros run.
    (
        "macros.run",
        "needs a running engine, sessions and an origin; macros_run.rs checks every run's real output against this schema",
    ),
    // bn-17hn: sessions capture.
    (
        "sessions.capture",
        "succeeds only on a login flow, and the lab has none; sessions_capture.rs checks its real output (success and error) against this schema",
    ),
    // bn-2pcb: sessions check.
    (
        "sessions.check",
        "needs a running engine and a target answering as a session and as anon; sessions_check.rs checks its real output against this schema",
    ),
    // bn-k64x: sessions resume.
    (
        "sessions.resume",
        "its useful output needs a session the engine paused; macros_run.rs (a_paused_session_resumes_...) checks its real output (paused, not paused, unknown) against this schema",
    ),
    // bn-1752: macros record|stop (macros create is run below).
    (
        "macros.record",
        "needs a running engine; m4_surface.rs records against one and checks its real output (success and error) against this schema",
    ),
    (
        "macros.stop",
        "needs a running engine and a recording; m4_surface.rs stops one (with and without --dry-run) and checks its real output against this schema",
    ),
    // bn-1ocx: macros verify.
    (
        "macros.verify",
        "needs a running engine, sessions and an origin; macros_verify.rs checks every verification's real output against this schema",
    ),
    // bn-32p3: crawl start|status|stop.
    (
        "crawl.start",
        "needs a running engine and an origin in scope; crawl.rs checks its real output (success and error) against this schema",
    ),
    (
        "crawl.status",
        "shows a crawl, and the scratch project has none; crawl.rs checks its real output while a crawl runs and after against this schema",
    ),
    (
        "crawl.stop",
        "needs a running engine and a running crawl; crawl.rs checks its real output against this schema",
    ),
    // bn-yur1: authz compare.
    (
        "authz.compare",
        "needs a running engine, logged-in sessions and recorded flows; authz_compare.rs checks every comparison's real output against this schema",
    ),
];

impl Validated {
    /// Runs `args` and checks what came out against the schema of the command
    /// they run. The exit code must be one of `exits`. Returns the parsed
    /// envelope: the result on success (exit 0 or 3), the error otherwise.
    fn case(&mut self, lab: &Lab, args: &[&str], exits: &[i32]) -> Value {
        let infos = infos_once();
        let line = format!("teapot {}", args.join(" "));
        let info = command_of(infos, &line).unwrap_or_else(|| panic!("{line} is no command"));
        let out = lab.run(args);
        let exit = code(&out);
        assert!(
            exits.contains(&exit),
            "{line}: exit {exit}, wanted {exits:?}\nstdout: {}\nstderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let name = info.name();
        let leak = |s: &str| -> &'static str { Box::leak(s.to_owned().into_boxed_str()) };
        let name_static = leak(name);
        if exit == 0 || exit == 3 {
            // `run` owns standard output, so its result is on standard error.
            let text = if name == "run" {
                stderr(&out)
            } else {
                stdout(&out)
            };
            let lines: Vec<Value> = text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{line}: {e}: {l}")))
                .collect();
            let (last, items) = lines.split_last().expect("some output");
            let errors = check(&info.schema().result, last);
            assert!(errors.is_empty(), "{line}: {errors:#?}\n{last}");
            self.result.insert(name_static);
            if let Some(item) = &info.schema().item {
                for value in items {
                    let errors = check(item, value);
                    assert!(errors.is_empty(), "{line}: item {errors:#?}\n{value}");
                }
                if !items.is_empty() {
                    self.item.insert(name_static);
                }
            } else {
                assert!(
                    items.is_empty(),
                    "{line}: items from a non-streaming command"
                );
            }
            last.clone()
        } else {
            let value: Value = serde_json::from_str(stderr(&out).trim())
                .unwrap_or_else(|e| panic!("{line}: {e}: {}", stderr(&out)));
            let errors = check(&error_schema(), &value);
            assert!(errors.is_empty(), "{line}: {errors:#?}\n{value}");
            self.error.insert(name_static);
            value
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one line per case, in the order a session runs them"
)]
fn real_output_validates_against_the_published_schema() {
    let lab = Lab::new();
    let mut seen = Validated::default();
    let work = lab.work();
    let w = |name: &str| work.join(name).to_string_lossy().into_owned();
    let (new_project, backup, ca_out) = (w("new"), w("backup"), w("ca.pem"));

    // No engine runs yet.
    seen.case(&lab, &["version"], &[0]);
    seen.case(&lab, &["proxy", "status"], &[0]);
    seen.case(&lab, &["proxy", "stop"], &[0]);
    seen.case(&lab, &["proxy", "capture", "resume"], &[2]);
    seen.case(&lab, &["flows", "tail"], &[2]);
    seen.case(&lab, &["doctor"], &[0, 3]);
    seen.case(&lab, &["guide"], &[0]);
    seen.case(&lab, &["guide", "capture"], &[0]);
    seen.case(&lab, &["schema"], &[0]);
    seen.case(&lab, &["schema", "flows", "list"], &[0]);

    seen.case(&lab, &["flows", "list"], &[0]);
    seen.case(&lab, &["flows", "show", "1"], &[0]);
    seen.case(&lab, &["flows", "export", "1", "--as", "curl"], &[0]);
    seen.case(&lab, &["flows", "export", "1", "2"], &[0]);

    seen.case(&lab, &["ca", "regenerate", "--yes"], &[0]);
    seen.case(&lab, &["ca", "show"], &[0]);
    seen.case(&lab, &["ca", "export"], &[0]);
    seen.case(&lab, &["ca", "export", &ca_out], &[0]);
    seen.case(&lab, &["ca", "install"], &[0]);
    seen.case(&lab, &["ca", "removal"], &[0]);
    seen.case(&lab, &["ca", "removal", "--certificate", &ca_out], &[0]);

    seen.case(&lab, &["config", "list"], &[0]);
    seen.case(&lab, &["config", "keys"], &[0]);
    seen.case(&lab, &["config", "set", "log.keep-files", "3"], &[0]);
    seen.case(&lab, &["config", "get", "log.keep-files"], &[0]);
    seen.case(&lab, &["config", "unset", "log.keep-files"], &[0]);
    seen.case(&lab, &["config", "path"], &[0]);
    seen.case(&lab, &["config", "reload"], &[0]);

    seen.case(&lab, &["projects", "init", &new_project], &[0]);
    seen.case(&lab, &["projects", "list"], &[0]);
    seen.case(&lab, &["projects", "show"], &[0]);
    seen.case(&lab, &["projects", "verify"], &[0]);
    seen.case(&lab, &["projects", "backup", &backup], &[0]);
    seen.case(
        &lab,
        &["projects", "remove", "--yes", "--project", &backup],
        &[0],
    );

    seen.case(&lab, &["pass", "attach", "engagement.pass.toml"], &[0]);
    seen.case(&lab, &["pass", "show"], &[0]);
    seen.case(&lab, &["hosts", "suggest"], &[0]);
    seen.case(&lab, &["hosts", "add", "app.example.test=192.0.2.10"], &[0]);
    seen.case(&lab, &["pass", "check", "app.example.test:443"], &[0]);
    // A refusal, with its error checked against the error schema.
    seen.case(&lab, &["pass", "check", "app.example.test:8443"], &[4]);
    seen.case(&lab, &["hosts", "list"], &[0]);
    seen.case(&lab, &["hosts", "remove", "app.example.test"], &[0]);
    seen.case(&lab, &["pass", "detach", "--yes"], &[0]);

    // A real engine, started the way an agent starts it.
    let started = seen.case(
        &lab,
        &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        &[0],
    );
    assert_eq!(started["proxy"]["state"], "running", "{started}");
    seen.case(&lab, &["proxy", "status"], &[0]);
    seen.case(&lab, &["version"], &[0]);
    seen.case(&lab, &["flows", "list"], &[0]);
    seen.case(&lab, &["flows", "tail", "--since", "0", "--max", "2"], &[0]);
    // The streamed lines of a flow with hostile bytes are escaped in text.
    let tail = lab.run_as(&["flows", "tail", "--since", "0", "--max", "3"], "text");
    assert_eq!(code(&tail), 0, "{}", stderr(&tail));
    assert!(stdout(&tail).lines().count() >= 3, "{}", stdout(&tail));
    for (i, c) in stdout(&tail).char_indices() {
        assert!(
            !(c.is_control() && c != '\n'),
            "control {c:?} at {i} in a tailed line"
        );
    }
    seen.case(&lab, &["proxy", "capture", "resume"], &[1]);
    seen.case(&lab, &["run", "--", "true"], &[0]);
    seen.case(&lab, &["proxy", "stop"], &[0]);

    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot. Real-output cases (`seen.case`).
    // bn-3hf: scope add|remove|list|clear.
    seen.case(&lab, &["scope", "add", "app.example.test"], &[0]);
    seen.case(
        &lab,
        &["scope", "add", "app.example.test", "--dry-run"],
        &[0],
    );
    seen.case(&lab, &["scope", "list"], &[0]);
    seen.case(&lab, &["scope", "remove", "app.example.test"], &[0]);
    seen.case(&lab, &["scope", "remove", "app.example.test"], &[1]);
    seen.case(&lab, &["scope", "clear"], &[0]);
    // bn-1ih: stop, resume.
    seen.case(&lab, &["stop"], &[0]);
    seen.case(&lab, &["resume"], &[0]);
    // bn-21q: flows replay.
    // It needs an engine. Scope is empty here: the dry run says so (and
    // looks nothing up), and the send is refused with exit 4.
    seen.case(&lab, &["flows", "replay", "1"], &[2]);
    seen.case(
        &lab,
        &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        &[0],
    );
    seen.case(&lab, &["flows", "replay", "1", "--dry-run"], &[0]);
    seen.case(&lab, &["flows", "replay", "1"], &[4]);
    seen.case(&lab, &["proxy", "stop"], &[0]);
    // bn-2tc: requests send.
    seen.case(
        &lab,
        &["requests", "send", "GET", "http://127.0.0.1:9/"],
        &[2],
    );
    // bn-1gah: requests lookup (no reference is recorded here).
    seen.case(&lab, &["requests", "lookup", "order-7"], &[1]);
    // bn-1w9: flows diff.
    seen.case(&lab, &["flows", "diff", "1", "2"], &[0]);
    // bn-24ts: flows values.
    seen.case(&lab, &["flows", "values", "tag"], &[0]);
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    seen.case(&lab, &["intercept", "rules", "add", "method:POST"], &[0]);
    seen.case(&lab, &["intercept", "rules", "add", "method:POST"], &[0]);
    seen.case(&lab, &["intercept", "rules", "list"], &[0]);
    seen.case(&lab, &["intercept", "off"], &[0]);
    seen.case(&lab, &["intercept", "on"], &[0]);
    seen.case(&lab, &["intercept", "status"], &[0]);
    seen.case(&lab, &["intercept", "queue", "list"], &[0]);
    seen.case(&lab, &["intercept", "queue", "list", "--wait"], &[2]);
    seen.case(&lab, &["intercept", "queue", "show", "1"], &[2]);
    seen.case(&lab, &["intercept", "queue", "resume", "1"], &[2]);
    seen.case(&lab, &["intercept", "queue", "drop", "1"], &[2]);
    seen.case(&lab, &["intercept", "rules", "remove", "1"], &[0]);
    seen.case(&lab, &["intercept", "rules", "remove", "1"], &[1]);
    // bn-2us: rules add|list|remove|toggle.
    seen.case(
        &lab,
        &["scope", "add", "example.test", "--subdomains"],
        &[0],
    );
    seen.case(
        &lab,
        &[
            "rules",
            "add",
            "set-header",
            "host:api.example.test",
            "X-Test: 1",
        ],
        &[0],
    );
    seen.case(
        &lab,
        &[
            "rules",
            "add",
            "block",
            "host:ads.example.test",
            "--dry-run",
        ],
        &[0],
    );
    // A host no scope entry covers: refused, and the error names the fix.
    seen.case(
        &lab,
        &["rules", "add", "block", "host:out.example.net"],
        &[4],
    );
    seen.case(
        &lab,
        &["rules", "add", "map-local", "-", "fixture.json"],
        &[0],
    );
    seen.case(&lab, &["rules", "list"], &[0]);
    seen.case(&lab, &["rules", "toggle", "1"], &[0]);
    // Level 3 off a terminal.
    seen.case(&lab, &["rules", "approve", "map-local-1"], &[4]);
    seen.case(&lab, &["rules", "revoke", "map-local-1"], &[0]);
    seen.case(&lab, &["rules", "remove", "1"], &[0]);
    seen.case(&lab, &["rules", "remove", "9"], &[1]);
    seen.case(
        &lab,
        &["scope", "remove", "example.test", "--subdomains"],
        &[0],
    );
    // bn-3g0: decode, encode.
    seen.case(&lab, &["decode", "eyJ1c2VyIjoiYWxpY2UifQ=="], &[0]);
    seen.case(&lab, &["encode", "a b", "--as", "url"], &[0]);
    // bn-2p7: flows import.
    std::fs::write(lab.work().join("capture.har"), CAPTURE_HAR).expect("har");
    seen.case(&lab, &["flows", "import", "capture.har"], &[0]);
    seen.case(&lab, &["flows", "import", "capture.har", "--dry-run"], &[0]);
    seen.case(&lab, &["flows", "import", "missing.har"], &[1]);
    // bn-pfv: flows tag|note|delete.
    seen.case(&lab, &["flows", "tag", "1", "todo"], &[0]);
    seen.case(&lab, &["flows", "note", "1", "a note"], &[0]);
    seen.case(&lab, &["flows", "delete", "1", "--dry-run"], &[0]);
    // Off a terminal without --yes: exit 1 and nothing deleted.
    seen.case(&lab, &["flows", "delete", "1"], &[1]);
    seen.case(&lab, &["flows", "delete", "3", "--yes"], &[0]);
    // bn-1nb: clients (provisional).
    seen.case(&lab, &["clients", "list"], &[0]);

    // M3 (notes/m3-layout.md): real-output cases (`seen.case`), one slot per
    // bone. A command that needs scripts loaded in a running engine is
    // checked in m3_surface.rs (bn-61zf) and listed in STRUCTURAL_ONLY with
    // that reason.
    // bn-3j1u: scripts list|reload|run.
    seen.case(&lab, &["scripts", "list"], &[0]);
    // bn-26nu: scripts check.
    seen.case(&lab, &["scripts", "check"], &[0]);
    // bn-2wv9: scripts new.
    seen.case(&lab, &["scripts", "new", "hook", "my-hook"], &[0]);
    seen.case(&lab, &["scripts", "new", "hook", "my-hook"], &[1]);
    seen.case(&lab, &["scripts", "new", "check", "x"], &[1]);
    // bn-1s43: scripts trust|untrust.
    // (bn-2o5i: the first form of scripts trust|untrust|approvals.)
    std::fs::create_dir_all(lab.project.join(".teapot/scripts")).expect("scripts");
    std::fs::write(
        lab.project.join(".teapot/scripts/hello.lua"),
        "local t = require('teapot')\nt.on('request', function() end)\n",
    )
    .expect("script");
    seen.case(&lab, &["scripts", "trust", "hello", "--dry-run"], &[0]);
    // Level 3: off a terminal exit 4 and nothing trusted.
    seen.case(&lab, &["scripts", "trust", "hello"], &[4]);
    seen.case(&lab, &["scripts", "untrust", "hello"], &[0]);
    seen.case(&lab, &["scripts", "approvals"], &[0]);
    // bn-hnd4: lua eval.
    // bn-1wd5: scope suggest.
    seen.case(&lab, &["scope", "suggest"], &[0]);
    // bn-6keo: script commands.
    seen.case(&lab, &["commands", "list"], &[0]);
    // M4 (notes/m4-layout.md): real-output cases, one slot per bone.
    // bn-19mi: jobs list|stop (the scratch project has no job: an empty list, a stop of
    // nothing, and an id no job has).
    seen.case(&lab, &["jobs", "list"], &[0]);
    seen.case(&lab, &["jobs", "stop", "--all"], &[0]);
    seen.case(&lab, &["jobs", "stop", "7"], &[1]);
    // bn-ybs6: sitemap show (an empty site map; sitemap.rs has the real one).
    seen.case(&lab, &["sitemap", "show"], &[0]);
    // bn-2mm2: macros list|show|remove.
    std::fs::create_dir_all(lab.project.join(".teapot/macros")).expect("macros");
    std::fs::write(
        lab.project.join(".teapot/macros/checkout.toml"),
        "format = 1\n\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"https://shop.test/cart\"\n",
    )
    .expect("macro");
    seen.case(&lab, &["macros", "list"], &[0]);
    seen.case(&lab, &["macros", "show", "checkout"], &[0]);
    seen.case(&lab, &["macros", "show", "nothing"], &[1]);
    seen.case(&lab, &["macros", "remove", "checkout", "--dry-run"], &[0]);
    // Off a terminal without --yes: exit 1 and nothing removed.
    seen.case(&lab, &["macros", "remove", "checkout"], &[1]);
    seen.case(&lab, &["macros", "remove", "checkout", "--yes"], &[0]);
    // bn-9y70: params list (a HAR with a query and a cookie, folded into the
    // site map as the engine's follower would).
    std::fs::write(lab.work().join("params.har"), crate::params::PARAMS_HAR).expect("har");
    seen.case(&lab, &["flows", "import", "params.har"], &[0]);
    crate::params::fold(&lab.project);
    seen.case(&lab, &["params", "list"], &[0]);
    seen.case(&lab, &["params", "list", "--location", "cookie"], &[0]);
    seen.case(&lab, &["params", "list", "--values", "--yes"], &[0]);
    // Off a terminal without --yes: exit 1 and nothing shown.
    seen.case(&lab, &["params", "list", "--values"], &[1]);
    seen.case(&lab, &["params", "list", "--limit", "0"], &[1]);
    // bn-1752: macros create (record and stop need an engine).
    seen.case(
        &lab,
        &["macros", "create", "snap", "--from", "1,2", "--dry-run"],
        &[0],
    );
    seen.case(&lab, &["macros", "create", "snap", "--from", "999"], &[1]);

    // M4 (notes/m4-layout.md): each bone adds its lines under its own slot.
    // bn-4rt6: sessions create|list|show|set|use|remove.
    seen.case(
        &lab,
        &[
            "sessions",
            "create",
            "alice",
            "--origin",
            "https://app.example.test",
            "--domain",
            "app.example.test",
            "--cookie",
            "sid=abc",
            "--header",
            "X-Api-Key: abc",
        ],
        &[0],
    );
    seen.case(&lab, &["sessions", "create", "alice"], &[1]);
    seen.case(&lab, &["sessions", "list"], &[0]);
    seen.case(&lab, &["sessions", "show", "alice"], &[0]);
    seen.case(
        &lab,
        &["sessions", "show", "alice", "--values", "--yes"],
        &[0],
    );
    seen.case(
        &lab,
        &[
            "sessions",
            "set",
            "alice",
            "--add-origin",
            "https://api.example.test",
        ],
        &[0],
    );
    seen.case(&lab, &["sessions", "use", "alice"], &[0]);
    seen.case(&lab, &["sessions", "remove", "alice", "--dry-run"], &[0]);
    seen.case(&lab, &["sessions", "remove", "alice", "--yes"], &[0]);
    seen.case(&lab, &["sessions", "show", "alice"], &[1]);

    // bn-211n: macros check (a macro with a state-changing step; no flows named).
    std::fs::write(
        lab.project.join(".teapot/macros/order.toml"),
        "format = 1\n\n[[steps]]\nstate_changing = true\n\n[steps.request]\nmethod = \"POST\"\nurl = \"https://shop.test/order\"\n",
    )
    .expect("macro");
    seen.case(&lab, &["macros", "check", "order", "--no-responses"], &[0]);
    seen.case(&lab, &["macros", "check", "order"], &[3]);
    seen.case(&lab, &["macros", "check", "nothing"], &[1]);

    // bn-10kq: authz matrix (no result stored: the empty state; a refused
    // filter term; authz_matrix.rs has the real grid).
    seen.case(&lab, &["authz", "matrix"], &[0]);
    seen.case(&lab, &["authz", "matrix", "status:200"], &[1]);

    // M5 (notes/m5-layout.md): every M5 bone's cases, from its own surface
    // (`m5_surface.rs`); no M5 bone edits this test.
    crate::m5_surface::real_output(&mut |args, exits| seen.case(&lab, args, exits));

    // M6 (notes/m6-layout.md): each bone adds its lines under its own slot.
    // bn-2m4t: exact-host clearance revocation (empty is idempotent success).
    seen.case(&lab, &["clearances", "drop", "app.example.test"], &[0]);
    // bn-3rgp: browser approve, refused for a digest the values do not have
    // (its message names theirs), then approved with it.
    let set = lab.run(&["config", "set", "browser.path", "/bin/sh"]); // skip-guard: test data: a path given to the code under test, never looked up here
    assert_eq!(code(&set), 0, "{}", stderr(&set));
    let zeros = "0".repeat(64);
    let refused = seen.case(
        &lab,
        // skip-guard: test data: a path given to the code under test, never looked up here
        &["browser", "approve", "/bin/sh", "--digest", &zeros, "--yes"],
        &[1],
    );
    let message = refused["error"]["message"].as_str().expect("message");
    let digest = message
        .split("have the digest ")
        .nth(1)
        .and_then(|rest| rest.get(..64))
        .unwrap_or_else(|| panic!("no digest in {message}"))
        .to_owned();
    seen.case(
        &lab,
        &[
            // skip-guard: test data: a path given to the code under test, never looked up here
            "browser", "approve", "/bin/sh", "--digest", &digest, "--yes",
        ],
        &[0],
    );
    let unset = lab.run(&["config", "unset", "browser.path"]);
    assert_eq!(code(&unset), 0, "{}", stderr(&unset));

    // Which commands were checked how.
    let infos = infos();
    let structural: BTreeSet<&str> = STRUCTURAL_ONLY
        .iter()
        .chain(crate::m5_surface::structural_only())
        .map(|(n, _)| *n)
        .collect();
    let names: BTreeSet<&str> = infos.iter().map(CommandInfo::name).collect();
    for name in &structural {
        assert!(
            names.contains(name),
            "STRUCTURAL_ONLY names no command: {name}"
        );
        assert!(
            !seen.result.contains(name),
            "{name} was validated with real output: take it off STRUCTURAL_ONLY"
        );
    }
    let unchecked: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| !seen.result.contains(n) && !structural.contains(n))
        .collect();
    assert!(
        unchecked.is_empty(),
        "no real output of {unchecked:?} was checked against its schema: add a case, or \
         list the command in STRUCTURAL_ONLY with the reason"
    );
    // `proxy start --detach` streams nothing (a foreground start prints the
    // engine's start-up lines, which `proxy.rs` checks); its item schema is
    // checked structurally only.
    assert!(
        seen.item.contains("flows.tail"),
        "no tailed item was checked"
    );
    eprintln!(
        "validated with real output ({}): {:?}\nstreamed items checked: {:?}\nerror output checked for: {:?}\nstructural only: {:?}",
        seen.result.len(),
        seen.result,
        seen.item,
        seen.error,
        STRUCTURAL_ONLY
    );
}

// ------------------------------------------- text and JSON of the M2 commands

/// Output with what differs between runs replaced: the scratch directory, and
/// every RFC 3339 time.
fn steady(lab: &Lab, text: &str) -> String {
    let text = crate::test_support::normalize_temp_path(text, lab.root(), "<root>");
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        // `2026-11-20T10:00:00` and what follows it up to a space, quote or comma.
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

/// A text and a JSON snapshot of each M2 command no other module snapshots,
/// the output as an agent reads it: `teapot <args>` as text on stdout, and
/// `--json` as the envelope. Every case runs in a fresh copy of the lab.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one line per case, in the order a session runs them"
)]
fn text_and_json_of_the_remaining_m2_commands() {
    /// (snapshot name, setup commands, the command, the exit it makes)
    type Case = (
        &'static str,
        &'static [&'static [&'static str]],
        &'static [&'static str],
        i32,
    );
    let cases: &[Case] = &[
        ("stop-nothing-to-stop", &[], &["stop"], 0),
        ("resume-nothing-to-lift", &[], &["resume"], 0),
        (
            "scope-add-from-pass",
            &[&["pass", "attach", "engagement.pass.toml"]],
            &["scope", "add", "--from-pass"],
            0,
        ),
        (
            "scope-add-from-pass-dry-run",
            &[&["pass", "attach", "engagement.pass.toml"]],
            &["scope", "add", "--from-pass", "--dry-run"],
            0,
        ),
        (
            "scope-add-from-pass-no-pass",
            &[],
            &["scope", "add", "--from-pass"],
            1,
        ),
        (
            "flows-import",
            &[],
            &["flows", "import", "capture.har", "--tag", "browser"],
            0,
        ),
        (
            "flows-import-dry-run",
            &[],
            &["flows", "import", "capture.har", "--dry-run"],
            0,
        ),
        (
            "flows-tag",
            &[],
            &["flows", "tag", "1", "todo", "suspect"],
            0,
        ),
        (
            "flows-tag-remove",
            &[&["flows", "tag", "1", "todo"]],
            &["flows", "tag", "1", "todo", "--remove"],
            0,
        ),
        (
            "flows-note",
            &[],
            &["flows", "note", "1", "token is reflected"],
            0,
        ),
        (
            "flows-note-clear",
            &[&["flows", "note", "1", "x"]],
            &["flows", "note", "1", "--clear"],
            0,
        ),
        (
            "flows-delete-dry-run",
            &[],
            &["flows", "delete", "1", "--dry-run"],
            0,
        ),
        ("flows-delete", &[], &["flows", "delete", "1", "--yes"], 0),
        ("flows-delete-needs-yes", &[], &["flows", "delete", "1"], 1),
        ("clients-list-empty", &[], &["clients", "list"], 0),
        (
            "encode-base64",
            &[],
            &["encode", "{\"user\":\"bob\"}", "--as", "base64"],
            0,
        ),
        (
            "rules-approve-off-a-terminal",
            &[],
            &["rules", "approve", "map-local-1"],
            4,
        ),
        (
            "rules-revoke-missing",
            &[],
            &["rules", "revoke", "fixture"],
            1,
        ),
        ("flows-replay-no-engine", &[], &["flows", "replay", "1"], 2),
        (
            "requests-send-no-engine",
            &[],
            &["requests", "send", "GET", "http://127.0.0.1:9/"],
            2,
        ),
    ];
    // bn-2358: each run has a fresh lab of its own; 8 run at a time, then
    // each is checked and snapshotted in order.
    let runs: Vec<(&Case, &str)> = cases
        .iter()
        .flat_map(|case| ["text", "json"].map(|format| (case, format)))
        .collect();
    let done = par_map(&runs, |&(&(name, setup, args, _), format)| {
        let lab = Lab::new();
        std::fs::write(lab.work().join("capture.har"), CAPTURE_HAR).expect("har");
        for line in setup {
            let out = lab.run(line);
            assert_eq!(code(&out), 0, "{name} setup {line:?}: {}", stderr(&out));
        }
        let out = lab.run_as(args, format);
        (lab, out)
    });
    for (&(&(name, _, _, want), format), (lab, out)) in runs.iter().zip(done) {
        assert_eq!(
            code(&out),
            want,
            "{name} {format}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        // A success speaks on standard output, a failure on standard error.
        let shown = if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        insta::assert_snapshot!(format!("m2-{name}-{format}"), steady(&lab, &shown));
    }
}

// ------------------------------------------------- examples run offline

/// Commands whose examples are not run: they start an engine, a browser or
/// a child process, or need one running.
const NOT_RUN: &[(&str, &str)] = &[
    (
        "doctor",
        "target examples need a running engine (m6_doctor_target.rs covers them)",
    ),
    (
        "proxy.start",
        "starts an engine (covered by the real-output test)",
    ),
    (
        "proxy.stop",
        "stops an engine (covered by the real-output test)",
    ),
    ("proxy.capture.resume", "needs a running engine"),
    ("flows.tail", "needs a running engine"),
    ("browser", "launches a browser"),
    ("run", "runs the child process through an engine"),
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    // bn-1ih: stop, resume.
    // bn-21q: flows replay.
    (
        "flows.replay",
        "sends through a running engine (m2_surface.rs runs its examples against one)",
    ),
    // bn-2tc: requests send.
    (
        "requests.send",
        "needs a running engine and a pass listing the origin (m2_surface.rs runs its examples)",
    ),
    // bn-1w9: flows diff.
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    (
        "intercept.queue.show",
        "needs a flow paused in a running engine (m2_surface.rs pauses one per example and runs them)",
    ),
    (
        "intercept.queue.resume",
        "needs a flow paused in a running engine (m2_surface.rs pauses one per example and runs them)",
    ),
    (
        "intercept.queue.drop",
        "needs a flow paused in a running engine (m2_surface.rs pauses one per example and runs them)",
    ),
    // bn-2us: rules add|list|remove|toggle.
    // bn-3g0: decode, encode.
    // bn-2p7: flows import.
    // bn-pfv: flows tag|note|delete.
    // bn-1nb: clients (provisional).
    (
        "clients.attach",
        "holds a registration open on a running engine (tests/sel.rs, sim-tests/attach.rs)",
    ),
    (
        "clients.select",
        "needs a running engine and an attached TUI (tests/sel.rs)",
    ),
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    (
        "scripts.reload",
        "needs a running engine (scripts.rs runs its examples against one)",
    ),
    (
        "scripts.run",
        "needs a running engine and a file (scripts.rs runs its examples against one)",
    ),
    // bn-26nu: scripts check.
    // bn-2wv9: scripts new.
    // bn-1s43: scripts trust|untrust.
    // bn-hnd4: lua eval.
    (
        "lua.eval",
        "needs a running engine (lua_eval.rs runs its examples against one)",
    ),
    // bn-1wd5: scope suggest.
    // bn-6keo: script commands.
    // bn-3v8u: macros run.
    (
        "macros.run",
        "needs a running engine, a session and an origin (m4_surface.rs runs its examples against the testbed)",
    ),
    // bn-2pcb: sessions check.
    (
        "sessions.check",
        "needs a running engine and a target answering as a session and as anon (m4_surface.rs runs its examples against the testbed)",
    ),
    // bn-1752: macros record|stop.
    (
        "macros.record",
        "needs a running engine (m4_surface.rs runs its examples against the testbed)",
    ),
    (
        "macros.stop",
        "needs a running engine and a recording (m4_surface.rs runs its examples against the testbed)",
    ),
    // bn-1ocx: macros verify.
    (
        "macros.verify",
        "needs a running engine, a session and an origin (m4_surface.rs runs its examples against the testbed)",
    ),
    // bn-32p3: crawl start|stop.
    (
        "crawl.start",
        "needs a running engine and an origin in scope (m4_surface.rs runs its examples against the testbed; the browser one is skipped there, with its reason)",
    ),
    // bn-yur1: authz compare.
    (
        "authz.compare",
        "needs a running engine and sessions (m4_surface.rs runs its examples against the testbed)",
    ),
    (
        "crawl.stop",
        "needs a running engine and a running crawl (m4_surface.rs runs its examples against the testbed)",
    ),
];

/// Examples that exit with something other than 0 in a scratch project, and
/// the code they document: the project has three flows (not 412), no
/// `~/backups/acme` and a CA only once `ca regenerate` has run.
const EXAMPLE_EXITS: &[(&str, i32)] = &[
    ("teapot pass detach", 1), // off a terminal it needs --yes
    ("teapot flows show 412", 1),
    ("teapot flows show 412 --max-body 1048576", 1),
    ("teapot flows show 412 --binary --json", 1),
    // bn-1ti: a window of a long body.
    (
        "teapot flows show 412 --part response --offset 1048576 --max-body 1048576",
        1,
    ),
    ("teapot flows export path:/login --output login.har", 1),
    (
        "teapot flows export 412 --as raw --part response -o 412.http",
        1,
    ),
    ("teapot flows export 412 398 --no-redact -o full.har", 1),
    // Refusals by the pass: the port or the IP address is not what it lists.
    ("teapot pass check app.example.test:8443", 4),
    ("teapot pass check 192.0.2.10:443 --json", 4),
    // Level 3: a person at a terminal only.
    (
        "teapot ca export ./teapot-ca.pem --with-key --key-out ./teapot-ca.key",
        4,
    ),
    // The backup the example names does not exist yet in a scratch lab.
    ("teapot projects verify --project ~/backups/acme", 1),
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    // Nothing is in scope in a scratch project, so there is nothing to remove.
    ("teapot scope remove app.example.com", 1),
    ("teapot scope remove example.com --subdomains", 1),
    // bn-1ih: stop, resume.
    // bn-21q: flows replay.
    // bn-2tc: requests send.
    // bn-1gah: requests lookup: no reference is recorded in a scratch project.
    ("teapot requests lookup order-7", 1),
    // bn-3rgp: a scratch project sets no browser.path, so there is nothing
    // to approve.
    (
        "teapot browser approve /opt/chrome/chrome --digest 3f1c... --yes",
        1,
    ),
    // bn-32o40: a visit runs in an engine; the scratch project has none.
    (
        "teapot browser visit https://app.example.test/board/7 --session alice --binding s1 --json",
        2,
    ),
    (
        "teapot browser visit https://app.example.test/board/7 --session alice --action click=#show --action wait=500 --binding s1 --call probe-token --json",
        2,
    ),
    // bn-u4h5: no run members are recorded in a scratch project.
    ("teapot runs show nightly-2026-11-25 --json", 1),
    // bn-1w9: flows diff.
    ("teapot flows diff 412 431", 1),
    // bn-2u5o: no such flow in a scratch project.
    ("teapot flows diff 412 431 --original", 1),
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    // A scratch project has no intercept rule to remove, and no engine to wait in.
    ("teapot intercept rules remove 1", 1),
    ("teapot intercept rules remove intercept-1", 1),
    ("teapot intercept rules remove 'method:POST'", 1),
    ("teapot intercept queue list --wait --timeout 120 --json", 2),
    // bn-2us: rules add|list|remove|toggle.
    // Nothing is a rule in a scratch project, so there is nothing to remove or toggle.
    ("teapot rules remove 2", 1),
    ("teapot rules remove set-header-1", 1),
    ("teapot rules toggle 1", 1),
    ("teapot rules toggle set-header-1", 1),
    ("teapot rules revoke fixture", 1),
    // Level 3: a person at a terminal only (--approve, and approve).
    (
        "teapot rules add map-local path:/config.json fixtures/config.json --approve",
        4,
    ),
    ("teapot rules approve 3", 4),
    ("teapot rules approve fixture", 4),
    // bn-3g0: decode, encode.
    // bn-2p7: flows import.
    ("teapot flows import ./capture.har --dry-run", 1), // no such file in a scratch lab
    (
        "teapot flows import ./capture.har --tag browser --tag login",
        1,
    ),
    // bn-pfv: flows tag|note|delete.
    // Flow 412 does not exist in the scratch project; nothing is deleted without --yes.
    ("teapot flows tag 412 todo", 1),
    // No flow in the scratch project is a server error from that host.
    (
        "teapot flows tag 'host:api.example.com status:5xx' todo suspect",
        1,
    ),
    ("teapot flows tag 412 todo --remove", 1),
    (
        "teapot flows note 412 'token is reflected in the error page'",
        1,
    ),
    ("teapot flows note 412 --clear", 1),
    ("teapot flows delete 412 --dry-run", 1),
    ("teapot flows delete 412 --yes", 1),
    ("teapot flows delete host:ads.example.com --yes", 1),
    // bn-1nb: clients (provisional).
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    // bn-26nu: scripts check.
    ("teapot scripts check orders", 1),
    ("teapot scripts check ./draft.lua --json", 3),
    // bn-2wv9: scripts new.
    // bn-1s43: scripts trust|untrust.
    // (bn-2o5i: the scratch project has no project script; level 3 off a terminal.)
    ("teapot scripts trust add-debug-header --dry-run", 1),
    ("teapot scripts trust add-debug-header --digest 3f1c...", 4),
    ("teapot scripts trust add-debug-header --dry-run --json", 1),
    // bn-1s43: `3f1c...` is not a digest (exit 1); --follow is level 3 off a terminal.
    (
        "teapot scripts trust add-debug-header --changed --digest 3f1c... --yes",
        1,
    ),
    ("teapot scripts trust add-debug-header --follow", 4),
    // M4 (notes/m4-layout.md): each bone adds its lines under its own slot.
    // bn-4rt6: the file `sid.txt` is not in a scratch project.
    (
        "teapot sessions create alice --domain app.example.test --cookie sid=@sid.txt",
        1,
    ),
    // bn-17hn: the scratch project's flows are not logins (exit 1), and
    // --wait needs a running engine (exit 2).
    ("teapot sessions capture alice --from @last --dry-run", 1),
    ("teapot sessions capture alice --wait --timeout 300", 2),
    (
        "teapot sessions capture alice --from @last --hide-field username --dry-run",
        1,
    ),
    // bn-hnd4: lua eval.
    // bn-1wd5: scope suggest.
    // bn-6keo: script commands.
    // M4 (notes/m4-layout.md): one slot per bone.
    // bn-19mi: jobs stop (the scratch project has no job 3).
    ("teapot jobs stop 3", 1),
    // bn-2co8: jobs show (the scratch project has no job 9).
    ("teapot jobs show 9 --json", 1),
    // bn-1m2s: jobs show of a params-discover job (no job 12 here).
    ("teapot jobs show 12 --json", 1),
    ("teapot jobs stop 3 --json", 1),
    // bn-2mm2: macros list|show|remove (the scratch project has no macro `checkout`).
    ("teapot macros show checkout", 1),
    ("teapot macros show checkout --json", 1),
    ("teapot macros remove checkout --dry-run", 1),
    ("teapot macros remove checkout --yes", 1),
    // bn-1752: macros create (the scratch project has no flow 401).
    ("teapot macros create checkout --from 401,405,412", 1),
    (
        "teapot macros create checkout --from 401,405,412 --dry-run --json",
        1,
    ),
    // bn-211n: macros check (the scratch project has no macro `checkout`).
    ("teapot macros check checkout --no-responses", 1),
    ("teapot macros check checkout --flows 401,405,412", 1),
    // bn-36pg: a second recording.
    (
        "teapot macros check checkout --flows 401,405,412 --again 520,524,531",
        1,
    ),
    ("teapot macros check checkout --flows 401,405,412 --json", 1),
    // bn-32p3: crawl status (the scratch project has no crawl, and no job 7).
    ("teapot crawl status", 1),
    ("teapot crawl status 7 --json", 1),
];

/// What a command's examples need to exist before they run: `ca` (a CA),
/// `pass` (the pass attached) and `pin` (`app.example.test` pinned).
const FIXTURES: &[(&str, &[&str])] = &[
    ("ca.show", &["ca"]),
    ("ca.export", &["ca"]),
    ("ca.install", &["ca"]),
    ("ca.removal", &["ca"]),
    ("pass.show", &["pass"]),
    ("pass.detach", &["pass"]),
    ("pass.check", &["pass", "pin"]),
    ("hosts.suggest", &["pass"]),
    ("hosts.remove", &["pin"]),
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    ("scope.add", &["pass"]),
    // bn-1ih: stop, resume.
    // bn-21q: flows replay.
    // bn-2tc: requests send.
    // bn-1w9: flows diff.
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    // bn-2us: rules add|list|remove|toggle.
    // `rules add` examples name hosts under example.com: put it in scope first.
    ("rules.add", &["scope"]),
    // bn-3g0: decode, encode.
    // bn-2p7: flows import.
    // bn-pfv: flows tag|note|delete.
    // bn-1nb: clients (provisional).
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    // bn-26nu: scripts check.
    // bn-2wv9: scripts new.
    // bn-1s43: scripts trust|untrust.
    // bn-hnd4: lua eval.
    // bn-1wd5: scope suggest.
    // bn-6keo: script commands.
    // M4 (notes/m4-layout.md): each bone adds its lines under its own slot.
    // bn-4rt6: sessions show|set|use|remove name the session `alice`.
    ("sessions.show", &["session"]),
    ("sessions.set", &["session"]),
    ("sessions.use", &["session"]),
    ("sessions.remove", &["session"]),
    // bn-k64x: sessions resume names the session `alice` (not paused there:
    // exit 0, nothing changes).
    ("sessions.resume", &["session"]),
];

#[test]
fn help_examples_run_offline() {
    let infos = infos();
    let skipped: BTreeSet<&str> = NOT_RUN
        .iter()
        .chain(crate::m5_surface::not_run())
        .map(|(n, _)| *n)
        .collect();
    for name in &skipped {
        assert!(
            infos.iter().any(|i| i.name() == *name),
            "NOT_RUN names no command: {name}"
        );
    }
    let mut examples = Vec::new();
    for info in infos.iter().filter(|i| !skipped.contains(i.name())) {
        // bn-gg3q: an engine-only read (`needs_engine`) runs its examples
        // too; they document its refusal (exit 2) in `example_exits`.
        assert!(
            info.spec().runs_offline()
                || info.spec().effect == Effect::Mutating
                || info.spec().engine_only.is_some(),
            "{}",
            info.name()
        );
        for example in info.spec().examples {
            examples.push((info, example));
        }
    }
    // bn-qky8: the examples run on 8 threads, each still in a fresh lab of
    // its own; one after another they took about 24 s. bn-1ud0: on
    // [`width`] threads, the cores this test may use.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let per_thread: Vec<(usize, Vec<String>)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..width())
            .map(|_| scope.spawn(|| run_examples(&examples, &next)))
            .collect();
        threads
            .into_iter()
            .map(|t| {
                t.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    let ran: usize = per_thread.iter().map(|(n, _)| n).sum();
    let mut mismatches: Vec<String> = per_thread.into_iter().flat_map(|(_, m)| m).collect();
    mismatches.sort();
    assert!(ran >= 60, "{ran} examples ran");
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    eprintln!("{ran} examples ran offline");
}

/// Runs the examples of [`help_examples_run_offline`] that `next` hands this
/// thread; returns how many ran and the mismatches.
fn run_examples(
    examples: &[(&CommandInfo, &teapot_api::registry::command::Example)],
    next: &std::sync::atomic::AtomicUsize,
) -> (usize, Vec<String>) {
    let mut ran = 0;
    let mut mismatches = Vec::new();
    while let Some((info, example)) =
        examples.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    {
        // A fresh copy of the lab for every example: some change state.
        let lab = Lab::new();
        std::fs::create_dir_all(lab.work().join("~/backups")).expect("backups dir");
        let fixtures = FIXTURES
            .iter()
            .find(|(n, _)| *n == info.name())
            .map_or(&[][..], |(_, f)| *f);
        for fixture in fixtures {
            let setup: &[&str] = match *fixture {
                "ca" => &["ca", "regenerate", "--yes"],
                "pass" => &["pass", "attach", "engagement.pass.toml"],
                "scope" => &["scope", "add", "example.com", "--subdomains"],
                // bn-4rt6: a session `alice`, as the sessions examples name it.
                "session" => &[
                    "sessions",
                    "create",
                    "alice",
                    "--origin",
                    "https://app.example.test",
                    "--domain",
                    "app.example.test",
                    "--cookie",
                    "sid=abc",
                ],
                _ => &["hosts", "add", "app.example.test=192.0.2.10"],
            };
            let out = lab.run(setup);
            assert_eq!(code(&out), 0, "fixture {setup:?}: {}", stderr(&out));
        }
        // M5 (notes/m5-layout.md): an M5 command's setup lines come from
        // its surface (`m5_surface.rs`).
        for setup in crate::m5_surface::fixtures(info.name()) {
            let out = lab.run(setup);
            assert_eq!(code(&out), 0, "fixture {setup:?}: {}", stderr(&out));
        }
        let args = split_command_line(example.command);
        let args: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
        let plain = lab.run(&args);
        let exit = code(&plain);
        let want = EXAMPLE_EXITS
            .iter()
            .find(|(line, _)| *line == example.command)
            .map(|(_, c)| *c)
            .or_else(|| crate::m5_surface::example_exit(example.command))
            .unwrap_or(0);
        ran += 1;
        if exit != want {
            mismatches.push(format!(
                "{}: exit {exit}, wanted {want}: {}",
                example.command,
                stderr(&plain).trim()
            ));
        }
    }
    (ran, mismatches)
}

// ------------------------------------------------------------ exit codes

#[test]
fn exit_codes_documented_are_produced() {
    let lab = Lab::new();
    let infos = infos();
    // (what is documented, the command line, the exit code it documents)
    let cases: [(&str, &[&str], i32); 5] = [
        (
            "1 usage error: an argument that does not exist",
            &["flows", "list", "--nonesuch"],
            1,
        ),
        (
            "1: a destructive command with no --yes, off a terminal",
            &["ca", "regenerate"],
            1,
        ),
        (
            "2 system error: a command that needs an engine, none running",
            &["proxy", "capture", "resume"],
            2,
        ),
        (
            "4 refused: the CA key, off a terminal",
            &["ca", "export", "--with-key", "--key-out", "k.pem"],
            4,
        ),
        (
            "3 gate failed: a project that is not whole",
            &["projects", "verify"],
            3,
        ),
    ];
    // The project is damaged for the last case only.
    for (what, args, want) in cases {
        if want == 3 {
            let db = lab.project.join(".teapot/flows.db");
            let candidates: Vec<PathBuf> = std::fs::read_dir(lab.project.join(".teapot"))
                .expect("store dir")
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "db") || p == &db)
                .collect();
            assert!(!candidates.is_empty(), "no database in the project");
            for path in candidates {
                std::fs::write(&path, b"this is not a database").expect("damage");
            }
        }
        let out = lab.run(args);
        assert_eq!(code(&out), want, "{what}: {}{}", stdout(&out), stderr(&out));
        let info = command_of(&infos, &format!("teapot {}", args.join(" "))).expect("command");
        // The help of the command says what the code means.
        let mut help_args = words(info);
        help_args.push("--help");
        let help = stdout(&teapot(&help_args));
        let meaning = match want {
            1 => "1 usage error",
            2 => "2 system error",
            3 => "3 gate failed",
            _ => "4 refused",
        };
        assert!(
            help.contains(meaning),
            "{}: {meaning} is not in its help",
            info.name()
        );
        if want >= 3 {
            // A command that exits 3 or 4 says so in its own description.
            let about = info.spec().about;
            assert!(
                about.to_lowercase().contains(&format!("exit {want}"))
                    || about.to_lowercase().contains(&format!("exits {want}"))
                    || about.contains(&format!("Exits 0 when no check failed and {want}")),
                "{}: its description does not mention exit {want}",
                info.name()
            );
        }
    }
}

// --------------------------------------------------------- captured data

/// Commands that print bytes a peer sent (flow data), and so must escape
/// them: each is run on hostile data below.
const SHOWS_CAPTURED: &[&str] = &[
    "flows.list",
    "flows.show",
    "flows.tail",
    "flows.export",
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    // bn-1ih: stop, resume.
    // bn-21q: flows replay.
    "flows.replay",
    // bn-2tc: requests send.
    "requests.send",
    // bn-1w9: flows diff.
    "flows.diff",
    // bn-24ts: flows values.
    "flows.values",
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    "intercept.queue.list",
    "intercept.queue.show",
    "intercept.queue.resume",
    "intercept.queue.drop",
    // bn-2us: rules add|list|remove|toggle.
    // bn-3g0: decode, encode.
    // bn-2p7: flows import.
    // bn-pfv: flows tag|note|delete.
    // bn-1nb: clients (provisional).
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    "scripts.list",
    "scripts.reload",
    "scripts.run",
    // bn-26nu: scripts check.
    "scripts.check",
    // bn-2wv9: scripts new.
    // bn-1s43: scripts trust|untrust. (`scripts trust` shows the first lines
    // of a script file and the diff of a change: text a script supplies.)
    "scripts.trust",
    // bn-hnd4: lua eval.
    "lua.eval",
    // bn-1wd5: scope suggest.
    "scope.suggest",
    // bn-6keo: script commands. (Their help and summaries are script text.)
    "commands.list",
    // M4 (notes/m4-layout.md): one slot per bone.
    // bn-19mi: jobs list|stop (kinds, sessions and reasons come from store rows; jobs.rs
    // tests the escaping).
    "jobs.list",
    "jobs.stop",
    // bn-ybs6: sitemap show (hosts, paths, operation names and content types
    // come from the target; sitemap.rs tests the escaping).
    "sitemap.show",
    // bn-2mm2: macros list|show|remove (names and messages come from files a
    // project can bring; macros.rs tests the escaping).
    "macros.list",
    "macros.show",
    "macros.remove",
    // bn-9y70: params list (parameter names and sample values come from the
    // target and from clients; params.rs tests the escaping).
    "params.list",
    // bn-211n: macros check (names from a file and from recorded flows are
    // escaped; macros_check.rs tests no value is printed).
    "macros.check",
    // bn-17hn: sessions capture (field, cookie and header names and the
    // path shape come from the captured login).
    "sessions.capture",
    // bn-1752: macros stop|create (URLs, header and parameter names come
    // from captured flows).
    "macros.stop",
    "macros.create",
    // bn-32p3: crawl start|status|stop (avoided URLs, redirect locations
    // and seeds come from the target).
    "crawl.start",
    "crawl.status",
    "crawl.stop",
    // bn-32o40: browser visit (call arguments, dialog messages and URLs
    // come from the page).
    "browser.visit",
    // bn-yur1: authz compare (methods and paths come from captured flows).
    "authz.compare",
    // bn-10kq: authz matrix (hosts and paths come from captured flows, session
    // names from the project).
    "authz.matrix",
];

/// Every other command, and why it prints no captured bytes. A new command is
/// in neither list until someone decides, and the test fails until then.
const NO_CAPTURED: &[(&str, &str)] = &[
    (
        "browser.approve",
        "the project's browser.path and browser.args the caller set, and a digest; no peer bytes",
    ),
    (
        "jobs.show",
        "fixed job kind/state words and counts, outcome states and statuses the engine recorded; no peer payload bytes",
    ),
    (
        "jobs.lookup",
        "a caller reference, fixed job kind/state/reason words, destination addresses, and Hallpass receipt facts; no peer payload bytes",
    ),
    (
        "runs.show",
        "caller run/reference keys, fixed job kind/state/reason words, destination addresses, and Hallpass receipt facts from jobs/requests lookup; no stored flow request or response payload fields",
    ),
    ("proxy.start", "engine facts and addresses"),
    ("proxy.stop", "engine facts"),
    ("proxy.status", "engine facts and counters"),
    ("proxy.capture.resume", "capture state"),
    ("version", "build facts"),
    (
        "pass.attach",
        "the pass file's fields, which the operator wrote",
    ),
    (
        "pass.show",
        "the pass file's fields, which the operator wrote",
    ),
    ("pass.detach", "the pass file's path"),
    (
        "pass.check",
        "a destination the caller typed, and the pass's answer",
    ),
    (
        "hosts.add",
        "pins the caller typed (names validated as DNS names)",
    ),
    ("hosts.remove", "pins the caller typed"),
    ("hosts.list", "pins the caller typed"),
    (
        "hosts.suggest",
        "names from the pass, printed escaped (hosts.rs `safe`)",
    ),
    ("ca.show", "certificate facts teapot made"),
    ("ca.export", "the certificate teapot made"),
    ("ca.install", "instructions"),
    ("ca.regenerate", "certificate facts teapot made"),
    (
        "ca.removal",
        "the path the caller typed and a fingerprint teapot computed",
    ),
    ("config.list", "settings the operator wrote"),
    ("config.keys", "the key catalog teapot ships"),
    ("config.get", "settings the operator wrote"),
    ("config.set", "settings the operator wrote"),
    ("config.unset", "settings the operator wrote"),
    ("config.path", "a path"),
    ("config.reload", "settings the operator wrote"),
    ("projects.init", "paths"),
    ("projects.list", "paths"),
    ("projects.show", "paths and counts"),
    ("projects.remove", "paths"),
    ("projects.backup", "paths"),
    (
        "projects.verify",
        "counts and the names of broken references",
    ),
    ("browser", "paths and the browser's own facts"),
    ("run", "the exit status of a command the caller named"),
    ("doctor", "facts about the installation"),
    ("guide", "text written here"),
    ("schema", "schemas written here"),
    // M2 (notes/m2-layout.md): each bone adds its lines directly under its own slot.
    // bn-3hf: scope add|remove|list|clear.
    (
        "scope.add",
        "the entries the caller typed or the attached pass lists, and counts",
    ),
    ("scope.remove", "the entry the caller typed"),
    ("scope.list", "the entries the caller wrote to config.toml"),
    (
        "scope.clear",
        "the entries removed, as the caller wrote them",
    ),
    // bn-1ih: stop, resume.
    (
        "stop",
        "the stop, its generation and the work cancelled (kind, label, byte counts)",
    ),
    (
        "resume",
        "the lifted stop: its reason and the gate's refusal line",
    ),
    // bn-21q: flows replay.
    // bn-2tc: requests send.
    // bn-1gah: requests lookup.
    (
        "requests.lookup",
        "the reference (A-Z a-z 0-9 . _ : - only), teapot's state and reason words, times, units, flow ids, flow states and statuses: no byte a peer sent",
    ),
    // bn-1w9: flows diff.
    // bn-2bn: intercept rules add|list|remove, intercept on|off, intercept queue list|resume|drop.
    (
        "intercept.rules.add",
        "the filter and name the caller typed",
    ),
    ("intercept.rules.list", "filters and names the caller wrote"),
    (
        "intercept.rules.remove",
        "the filter and name the caller wrote",
    ),
    ("intercept.on", "the switch, its settings and counts"),
    ("intercept.off", "the switch, its settings and counts"),
    ("intercept.status", "the switch, its settings and counts"),
    // bn-2us: rules add|list|remove|toggle.
    (
        "rules.add",
        "the rule the caller typed, escaped, and counts and flow IDs",
    ),
    (
        "rules.list",
        "the rules the caller wrote to config.toml, and counts",
    ),
    ("rules.remove", "the rule the caller wrote"),
    ("rules.toggle", "the rule the caller wrote"),
    ("rules.approve", "the rule the caller wrote"),
    ("rules.revoke", "the rule the caller wrote"),
    // bn-3g0: decode, encode.
    (
        "decode",
        "decodes text the caller typed; output is escaped like any data",
    ),
    ("encode", "encodes text the caller typed"),
    // bn-2p7: flows import.
    (
        "flows.import",
        "counts, the path the caller typed, and fixed reasons; the HAR's creator name has control characters replaced (har.rs `clean`)",
    ),
    // bn-pfv: flows tag|note|delete.
    (
        "flows.tag",
        "flow IDs, counts and the tags the caller typed",
    ),
    ("flows.note", "the note the caller typed, and the flow ID"),
    ("flows.delete", "flow IDs and counts"),
    // bn-1nb: clients (provisional).
    ("clients.attach", "the client ID the engine gave out"),
    (
        "clients.select",
        "the client ID and flow ID the caller typed",
    ),
    (
        "clients.list",
        "client IDs, flow IDs and times from the engine",
    ),
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    // bn-26nu: scripts check.
    // bn-2wv9: scripts new.
    (
        "scripts.new",
        "prints the path it wrote and the template's own name; the name is validated to letters, digits, `-` and `_`",
    ),
    // bn-1s43: scripts trust|untrust.
    // (bn-2o5i: the first form.)
    (
        "scripts.untrust",
        "the caller's own script files: names, paths and digests; no captured bytes",
    ),
    (
        "scripts.approvals",
        "the user's approvals: script names, paths and digests; no captured bytes",
    ),
    // bn-hnd4: lua eval.
    // bn-1wd5: scope suggest.
    // bn-6keo: script commands.
    // M4 (notes/m4-layout.md): each bone adds its lines under its own slot.
    // bn-4rt6: sessions create|list|show|set|use|remove.
    (
        "sessions.create",
        "names and counts of what the caller typed; no value is ever printed",
    ),
    (
        "sessions.list",
        "session names, origins and counts the caller wrote, and the login macro and rule declared in config.toml",
    ),
    (
        "sessions.show",
        "cookie names, domains and paths are tokens the jar checked (no control bytes: cookie.rs `has_ctl`), the other fields are what the caller wrote, and the text formatter escapes any string; no value without --values",
    ),
    ("sessions.set", "names and counts of what the caller typed"),
    ("sessions.use", "the session name the caller typed"),
    (
        "sessions.remove",
        "the session name the caller typed, and counts",
    ),
    // bn-3v8u: macros run.
    (
        "macros.run",
        "statuses, classes, flow IDs, variable names and lengths, and the macro file's own method, URL and rule text (escaped); never a response's bytes or an extracted value",
    ),
    // bn-2pcb: sessions check.
    (
        "sessions.check",
        "statuses, flow ids and rule text; a literal in a proposed rule is taken from the target only when it is printable ASCII letters, digits, space and `/._~-,.!?'` (teapot_core::session::logged_out), and the text formatter escapes any string",
    ),
    // bn-k64x: sessions resume.
    (
        "sessions.resume",
        "the session name the caller typed, the pause reason teapot wrote (bounded, no peer bytes) and flow IDs",
    ),
    // bn-1752: macros record.
    (
        "macros.record",
        "the macro and session names the caller typed, a time and a flow ID",
    ),
    // bn-1ocx: macros verify.
    (
        "macros.verify",
        "statuses, classes, flow IDs, steps, locations, parameter names and sizes of values (escaped), and the macro file's own method and URL; never a response's bytes or a value of a request",
    ),
    // M6 (notes/m6-layout.md): each bone classifies its public command.
    (
        "clearances.drop",
        "the exact canonical host the caller typed and whether a private row existed; never credential values",
    ),
];

#[test]
fn every_command_is_classified_for_captured_data() {
    let infos = infos();
    // M5 (notes/m5-layout.md): the M5 commands' rows come from their surfaces.
    let shows: Vec<&str> = SHOWS_CAPTURED
        .iter()
        .chain(crate::m5_surface::shows_captured())
        .copied()
        .collect();
    let none: Vec<&str> = NO_CAPTURED
        .iter()
        .chain(crate::m5_surface::no_captured())
        .map(|(n, _)| *n)
        .collect();
    let listed: BTreeSet<&str> = shows.iter().chain(&none).copied().collect();
    let names: BTreeSet<&str> = infos.iter().map(CommandInfo::name).collect();
    let unclassified: Vec<&&str> = names.iter().filter(|n| !listed.contains(**n)).collect();
    assert!(
        unclassified.is_empty(),
        "{unclassified:?} is in neither SHOWS_CAPTURED nor NO_CAPTURED: decide whether it \
         can print bytes a peer sent, and if so test that it escapes them"
    );
    let stale: Vec<&&str> = listed.iter().filter(|n| !names.contains(**n)).collect();
    assert!(stale.is_empty(), "classified but not registered: {stale:?}");
    assert_eq!(
        listed.len(),
        shows.len() + none.len(),
        "a command is in both lists"
    );
}

/// The commands of [`SHOWS_CAPTURED`] that the test below does not run, and
/// where each is run on hostile bytes (they need an engine, an origin or a
/// paused flow). A command of `SHOWS_CAPTURED` is in the test below or here.
const ESCAPE_TESTED_IN: &[(&str, &str)] = &[
    (
        "flows.tail",
        "snapshots.rs: real_output_validates_against_the_published_schema",
    ),
    (
        "flows.replay",
        "replay.rs: a_dry_run_escapes_captured_bytes; m2_surface.rs",
    ),
    (
        "requests.send",
        "m2_surface.rs: real_output_of_the_engine_commands_matches_the_schema_and_is_inert",
    ),
    (
        "flows.diff",
        "flows_diff.rs: control_sequences_in_captured_bytes_are_escaped_in_text_output",
    ),
    (
        "flows.values",
        "flows_values.rs: a_name_with_control_bytes_is_escaped_in_text_and_intact_in_json",
    ),
    (
        "intercept.queue.list",
        "intercept.rs: an_agent_intercepts_edits_and_resumes_a_request_with_json_only",
    ),
    ("intercept.queue.show", "intercept.rs and m2_surface.rs"),
    ("intercept.queue.resume", "m2_surface.rs"),
    ("intercept.queue.drop", "m2_surface.rs"),
    // M3 (notes/m3-layout.md): each bone adds its lines directly under its own slot.
    // bn-3j1u: scripts list|reload|run.
    (
        "scripts.list",
        "scripts.rs: hostile_script_names_and_errors_are_escaped_everywhere",
    ),
    (
        "scripts.reload",
        "scripts.rs: hostile_script_names_and_errors_are_escaped_everywhere",
    ),
    (
        "scripts.run",
        "scripts.rs: hostile_script_names_and_errors_are_escaped_everywhere",
    ),
    // bn-26nu: scripts check.
    (
        "scripts.check",
        "scripts_check.rs: a_hostile_script_is_reported_without_raw_control_bytes",
    ),
    // bn-2wv9: scripts new.
    // bn-1s43: scripts trust|untrust.
    (
        "scripts.trust",
        "m3_surface.rs: script_supplied_text_is_escaped_in_text_output_and_intact_in_json",
    ),
    // bn-hnd4: lua eval.
    (
        "lua.eval",
        "lua_eval.rs: a_hostile_result_is_escaped_in_text",
    ),
    // bn-1wd5: scope suggest.
    (
        "scope.suggest",
        "scope_suggest.rs: a_hostile_host_name_is_not_offered_or_printed_raw",
    ),
    // bn-6keo: script commands.
    (
        "commands.list",
        "m3_surface.rs: script_supplied_text_is_escaped_in_text_output_and_intact_in_json",
    ),
    // M4 (notes/m4-layout.md): one slot per bone.
    // bn-19mi: jobs list|stop.
    (
        "jobs.list",
        "jobs.rs: hostile_kinds_sessions_and_reasons_are_escaped_in_text_and_intact_in_json",
    ),
    (
        "jobs.stop",
        "jobs.rs: hostile_kinds_sessions_and_reasons_are_escaped_in_text_and_intact_in_json",
    ),
    // bn-ybs6: sitemap show.
    (
        "sitemap.show",
        "sitemap.rs: hostile_hosts_paths_operations_and_types_are_escaped_in_text_and_intact_in_json",
    ),
    // bn-2mm2: macros list|show|remove.
    (
        "macros.list",
        "macros.rs: hostile_names_and_messages_are_escaped_in_text_and_intact_in_json",
    ),
    (
        "macros.show",
        "macros.rs: hostile_names_and_messages_are_escaped_in_text_and_intact_in_json",
    ),
    (
        "macros.remove",
        "macros.rs: hostile_names_and_messages_are_escaped_in_text_and_intact_in_json",
    ),
    // bn-9y70: params list.
    (
        "params.list",
        "params.rs: hostile_names_and_values_are_escaped_in_text_and_intact_in_json",
    ),
    // bn-211n: macros check.
    (
        "macros.check",
        "macros_check.rs: no_credential_value_reaches_text_json_or_errors",
    ),
    // bn-17hn: sessions capture.
    (
        "sessions.capture",
        "sessions_capture.rs: captured_field_names_are_escaped_in_text_and_intact_in_json",
    ),
    // bn-1752: macros stop|create (stop prints what create prints, from a
    // recording; it needs an engine).
    (
        "macros.stop",
        "macros_record.rs: hostile_bytes_in_a_flow_are_escaped_in_text_and_intact_in_json",
    ),
    (
        "macros.create",
        "macros_record.rs: hostile_bytes_in_a_flow_are_escaped_in_text_and_intact_in_json",
    ),
    // bn-32o40: browser visit (a page's call and alert with control bytes;
    // needs a Chromium, so it is a real_chromium test).
    (
        "browser.visit",
        "browser_visit.rs: real_chromium_a_pages_control_bytes_are_escaped_in_text_and_intact_in_json",
    ),
    // bn-32p3: crawl start|status|stop (a hostile `Location`).
    (
        "crawl.start",
        "crawl.rs: the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out",
    ),
    (
        "crawl.status",
        "crawl.rs: the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out",
    ),
    (
        "crawl.stop",
        "crawl.rs: the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out",
    ),
    // bn-yur1: authz compare.
    (
        "authz.compare",
        "authz_compare.rs: a_hostile_path_is_escaped_in_text_and_the_row_is_still_reported",
    ),
    // bn-10kq: authz matrix.
    (
        "authz.matrix",
        "authz_matrix.rs: a_right_to_left_override_in_a_path_does_not_move_the_columns",
    ),
];

#[test]
fn every_command_that_shows_captured_data_is_run_on_hostile_bytes_somewhere() {
    let run_here = ["flows.list", "flows.show", "flows.export"];
    // M5 (notes/m5-layout.md): the M5 commands' rows come from their surfaces.
    let elsewhere: BTreeSet<&str> = ESCAPE_TESTED_IN
        .iter()
        .chain(crate::m5_surface::escape_tested_in())
        .map(|(n, _)| *n)
        .collect();
    let shows: Vec<&str> = SHOWS_CAPTURED
        .iter()
        .chain(crate::m5_surface::shows_captured())
        .copied()
        .collect();
    for name in &shows {
        assert!(
            run_here.contains(name) ^ elsewhere.contains(name),
            "{name} shows captured data: run it on hostile bytes in \
             `commands_that_show_captured_data_escape_it_by_default`, or name the test that does in \
             ESCAPE_TESTED_IN"
        );
    }
    for name in &elsewhere {
        assert!(shows.contains(name), "{name} is not in SHOWS_CAPTURED");
    }
}

#[test]
fn commands_that_show_captured_data_escape_it_by_default() {
    // Hostile bytes in every place a flow carries them; text and pretty
    // output of each command that shows captured data has no control byte.
    // (The document path at a terminal is checked in `format::tests`.)
    let evil = b"\x1b]0;pwned\x07\x1b[2J\x1b]52;c;aGk=\x07\x00\xff\r".to_vec();
    let (_tmp, root) = project(vec![crate::flows::Spec {
        path: b"/\x1b[31mred\x00".to_vec(),
        request_headers: vec![(b"x-evil".to_vec(), evil.clone())],
        body: [&b"body\x1b[2J\r\n"[..], &evil].concat(),
        ..spec("/")
    }]);
    let run = |args: &[&str], format: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .args(["--project"])
            .arg(&root)
            .args(["--format", format])
            .env("HOME", &root)
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null());
        command.output().expect("runs")
    };
    let inert = |what: &str, text: &str| {
        for (i, c) in text.char_indices() {
            assert!(
                !(c.is_control() && c != '\n'),
                "{what}: control {c:?} at {i} in {text:?}"
            );
        }
    };
    let lines: [(&str, &[&str]); 3] = [
        ("flows.list", &["flows", "list"]),
        ("flows.show", &["flows", "show", "1"]),
        ("flows.export", &["flows", "export", "1", "--as", "curl"]),
    ];
    for (name, args) in lines {
        assert!(SHOWS_CAPTURED.contains(&name));
        for format in ["text", "pretty"] {
            let out = run(args, format);
            assert_eq!(code(&out), 0, "{name} {format}: {}", stderr(&out));
            // `flows export` writes a document as a file would hold it when
            // standard output is not a terminal; the others always escape.
            if name != "flows.export" {
                inert(&format!("{name} {format}"), &stdout(&out));
            }
            inert(&format!("{name} {format} stderr"), &stderr(&out));
        }
    }
}
