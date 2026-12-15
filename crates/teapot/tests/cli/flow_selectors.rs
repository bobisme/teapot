//! bn-aaw1: every command argument documented as taking a flow ID (or a
//! list of them) takes every selector form: an ID, `@last`, `@-n`, and `@sel`
//! (refused as TUI-only when no TUI is attached). Plan section 4: the
//! selectors work wherever an ID does, and the next exception must not slip
//! in.
//!
//! The arguments come from the command registry (the source of `teapot
//! schema` and `--help`): an argument is a flow argument when its help or
//! value name names a selector (`@last`, `@-n`, `@sel`) or its value name is
//! `FLOW`. [`CASES`] holds the command line that exercises each one, and the
//! test fails when the registry has a flow argument [`CASES`] lacks, or the
//! other way round. Arguments that take a flow ID but no selector (a cursor, a
//! queue number) are listed in [`PLAIN_IDS`] with the reason, and a new
//! argument that looks like one must be added to one of the two lists.
//!
//! One engine over one project of three flows serves every case: the
//! commands run as `--dry-run` where they send traffic, and the test checks
//! that the answer is not a selector refusal.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Output;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::registry::{ArgKind, ArgSpec};

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};

/// Where the selector goes in a command line.
const HOLE: &str = "{}";

/// Each flow argument (`<command>.<argument>`) and a command line that
/// takes the selector at [`HOLE`]. A flow argument that is not in this list
/// fails `every_flow_argument_takes_every_selector`.
const CASES: &[(&str, &[&str])] = &[
    ("flows.show.flow", &["flows", "show", HOLE]),
    ("flows.export.flows", &["flows", "export", HOLE]),
    ("flows.replay.flow", &["flows", "replay", HOLE, "--dry-run"]),
    ("flows.diff.a", &["flows", "diff", HOLE, "1"]),
    ("flows.diff.b", &["flows", "diff", "1", HOLE]),
    ("flows.tag.target", &["flows", "tag", HOLE, "probe"]),
    ("flows.note.flow", &["flows", "note", HOLE, "probe"]),
    (
        "flows.delete.target",
        &["flows", "delete", HOLE, "--dry-run"],
    ),
    (
        "sessions.capture.from",
        &["sessions", "capture", "probe", "--from", HOLE, "--dry-run"],
    ),
    (
        "macros.create.from",
        &["macros", "create", "made", "--from", HOLE, "--dry-run"],
    ),
    (
        "macros.check.flows",
        &["macros", "check", "recorded", "--flows", HOLE],
    ),
    (
        "macros.check.from",
        &["macros", "check", "recorded", "--from", HOLE],
    ),
    (
        "macros.check.again",
        &[
            "macros", "check", "recorded", "--flows", "1,2,3", "--again", HOLE,
        ],
    ),
    ("scan.start.target", &["scan", "start", HOLE, "--dry-run"]),
    ("fuzz.start.target", &["fuzz", "start", HOLE, "--dry-run"]),
    (
        "flows.race.flow",
        &["flows", "race", HOLE, "--with", "1", "--dry-run"],
    ),
    (
        "flows.race.with",
        &["flows", "race", "1", "--with", HOLE, "--dry-run"],
    ),
    (
        "flows.minimise.flow",
        &["flows", "minimise", HOLE, "--dry-run"],
    ),
    // bn-1645: refused for no token (`no-token`), never for the selector.
    ("token.decode.from", &["token", "decode", "--from", HOLE]),
    // bn-2znx: token edit|sign take the token as decode does.
    (
        "token.edit.from",
        &["token", "edit", "--from", HOLE, "--set", "/a=1"],
    ),
    (
        "token.sign.from",
        &["token", "sign", "--from", HOLE, "--key", "k"],
    ),
    // bn-2r2w: --apply takes the flow the token comes from; --plan sends
    // nothing (the flows carry no token, so the call is refused as such).
    (
        "token.edit.apply",
        &["token", "edit", "--apply", HOLE, "--set", "/a=1", "--plan"],
    ),
    (
        "token.sign.apply",
        &["token", "sign", "--apply", HOLE, "--key", "k", "--plan"],
    ),
    // bn-1r3d: token crack takes the token as decode does.
    (
        "token.crack.from",
        &[
            "token",
            "crack",
            "--from",
            HOLE,
            "--wordlist",
            "/nonexistent",
        ],
    ),
    // bn-a4rr: the flow a label is minted for. The engine of this test
    // names no oob server, so mint refuses after the selector resolved.
    ("oob.mint.flow", &["oob", "mint", "--flow", HOLE]),
    // bn-2bvs: params discover takes one flow, as minimise does.
    (
        "params.discover.flow",
        &["params", "discover", HOLE, "--class", "query", "--dry-run"],
    ),
    // bn-1hvi: token attack takes one flow, as params discover does.
    (
        "token.attack.flow",
        &["token", "attack", HOLE, "--accept-status", "200", "--plan"],
    ),
    ("flows.ws.list.flow", &["flows", "ws", "list", HOLE]),
    ("flows.ws.show.flow", &["flows", "ws", "show", HOLE, "1"]),
    (
        "flows.ws.send.flow",
        &[
            "flows",
            "ws",
            "send",
            HOLE,
            "--to",
            "server",
            "--text",
            "x",
            "--dry-run",
        ],
    ),
];

/// Arguments that name a flow by its ID only, and why they take no selector.
const PLAIN_IDS: &[(&str, &str)] = &[
    (
        "flows.list.ids",
        "socket only: the TUI's lookup of the rows it shows",
    ),
    (
        "flows.tail.since",
        "a cursor into the stream: `0` is the start",
    ),
    (
        "clients.select.flow",
        "records the TUI's selection, which is what `@sel` reads",
    ),
    (
        "intercept.queue.show.id",
        "a number in the intercept queue, not a flow",
    ),
    (
        "intercept.queue.resume.id",
        "a number in the intercept queue, not a flow",
    ),
    (
        "intercept.queue.drop.id",
        "a number in the intercept queue, not a flow",
    ),
];

/// Reasons of a command that did not accept its flow reference.
const SELECTOR_REFUSALS: &[&str] = &[
    "invalid-selector",
    "bad-flow-id",
    "no-such-flow",
    "no-flow-matches",
    "needs-tui",
    "sel-no-client",
];

/// How an argument takes several flows.
#[derive(Clone, Copy, Default)]
struct Several {
    /// Its help says the value is a comma-separated list.
    comma: bool,
    /// It is given more than once (a flag repeated, or several words).
    repeated: bool,
}

/// `(key, how it takes several)` of every registry argument for which `keep`
/// holds.
fn arguments(keep: impl Fn(&ArgSpec) -> bool) -> Vec<(String, Several)> {
    let mut found = Vec::new();
    for info in all().expect("the declarations are valid") {
        for arg in info.args() {
            if keep(arg) {
                let several = Several {
                    comma: arg.help.as_deref().is_some_and(|h| h.contains("comma")),
                    repeated: matches!(arg.kind, ArgKind::Repeated),
                };
                found.push((format!("{}.{}", info.name(), arg.name), several));
            }
        }
    }
    found
}

/// The help or value name of `arg` names a selector form or a flow.
fn takes_selector(arg: &ArgSpec) -> bool {
    let help = arg.help.as_deref().unwrap_or_default();
    let words = |text: &str| -> Vec<String> {
        text.split(|c: char| !c.is_ascii_alphanumeric())
            .map(str::to_ascii_uppercase)
            .collect()
    };
    ["@last", "@-n", "@-N", "@sel"]
        .iter()
        .any(|form| help.contains(form) || arg.value_name.contains(form))
        || words(&arg.value_name).iter().any(|w| w == "FLOW")
}

/// An ID-like argument of a flow, whatever its help says of selectors.
fn takes_flow_id(arg: &ArgSpec) -> bool {
    let help = arg.help.as_deref().unwrap_or_default().to_ascii_lowercase();
    help.contains("flow") && matches!(arg.value_name.as_str(), "ID" | "IDS")
}

struct World {
    tmp: tempfile::TempDir,
    project: std::path::PathBuf,
}

impl World {
    /// Three flows (IDs 1 to 3, `@last` is 3) in a project with an engine.
    fn start() -> Self {
        let (tmp, project) = project(vec![spec("/a"), spec("/b"), spec("/c")]);
        for dir in ["bin", "run"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self { tmp, project };
        let out = world.run(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        world
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut all = args.to_vec();
        all.push("--json");
        teapot_command(self.tmp.path(), &self.project, &all)
            .output()
            .expect("teapot runs")
    }

    /// Runs `line` with `selector` at the hole; the exit code and the
    /// error's reason and message (empty on success).
    fn try_line(&self, line: &[&str], selectors: &[&str]) -> (i32, String, String) {
        let mut args: Vec<&str> = Vec::new();
        for (at, word) in line.iter().enumerate() {
            if *word != HOLE {
                args.push(word);
                continue;
            }
            // A repeated flag is repeated with its selectors; words follow.
            let flag = at
                .checked_sub(1)
                .map(|i| line[i])
                .filter(|w| w.starts_with("--"));
            for (n, selector) in selectors.iter().enumerate() {
                if let (Some(flag), true) = (flag, n > 0) {
                    args.push(flag);
                }
                args.push(selector);
            }
        }
        let out = self.run(&args);
        let (exit, text) = (code(&out), stderr(&out));
        if exit == 0 {
            return (exit, String::new(), String::new());
        }
        let error: Value = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .and_then(|l| serde_json::from_str(l).ok())
            .unwrap_or_else(|| panic!("{args:?}: no JSON error: {text}"));
        let field = |name: &str| error["error"][name].as_str().unwrap_or_default().to_owned();
        (exit, field("reason"), field("message"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

#[test]
fn the_flow_arguments_are_the_ones_this_test_covers() {
    let found: BTreeSet<String> = arguments(takes_selector)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let covered: BTreeSet<String> = CASES.iter().map(|(k, _)| (*k).to_owned()).collect();
    assert_eq!(
        found, covered,
        "a command argument documented as a flow ID or ID list (its help or value name names \
         `@last`, `@-n` or `@sel`, or its value name is FLOW) is missing from CASES, or CASES \
         names one the registry does not have"
    );
    let plain: BTreeSet<String> = arguments(takes_flow_id)
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| !covered.contains(k))
        .collect();
    let listed: BTreeSet<String> = PLAIN_IDS.iter().map(|(k, _)| (*k).to_owned()).collect();
    assert_eq!(
        plain, listed,
        "an ID argument that mentions flows is neither in CASES (takes selectors) nor in \
         PLAIN_IDS (takes only an ID, with the reason)"
    );
    // Each case's command line holds its argument, and a list argument is
    // tried with a list.
    for (key, line) in CASES {
        assert_eq!(line.iter().filter(|w| **w == HOLE).count(), 1, "{key}");
    }
}

#[test]
fn every_flow_argument_takes_every_selector() {
    let world = World::start();
    // The macro `macros check` reads: its three steps are flows 1 to 3.
    let made = world.run(&["macros", "create", "recorded", "--from", "1,2,3"]);
    assert_eq!(code(&made), 0, "{}", stderr(&made));
    let several: BTreeMap<String, Several> = arguments(takes_selector).into_iter().collect();
    let mut failures = Vec::new();
    for (key, line) in CASES {
        let how = several[*key];
        let mut forms: Vec<Vec<&str>> = vec![vec!["@last"], vec!["@-2"], vec!["1"]];
        if how.comma {
            forms.extend([vec!["1,@-2,@last"], vec!["@-3,2,@-1"]]);
        }
        if how.repeated {
            forms.extend([vec!["1", "@-2", "@last"], vec!["@-3", "2", "@-1"]]);
        }
        for form in forms {
            let (exit, reason, message) = world.try_line(line, &form);
            if exit != 0
                && (SELECTOR_REFUSALS.contains(&reason.as_str())
                    || message.contains("is not a flow"))
            {
                failures.push(format!("{key} {form:?}: {reason}: {message}"));
            }
        }
        // `@sel` is the TUI's: with none attached it is refused as such
        // (`needs-tui` offline, `sel-no-client` from an engine).
        let mut sels = vec![vec!["@sel"]];
        if how.comma {
            sels.push(vec!["1,@sel"]);
        }
        if how.repeated {
            sels.push(vec!["1", "@sel"]);
        }
        for form in sels {
            let (exit, reason, message) = world.try_line(line, &form);
            if exit == 0 || !["needs-tui", "sel-no-client"].contains(&reason.as_str()) {
                failures.push(format!("{key} {form:?}: exit {exit}, {reason}: {message}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "selector forms refused:\n{}",
        failures.join("\n")
    );
}

/// bn-e3up: a confirmation names the flows its selectors resolved to, and
/// nothing else of the call: request content that the command classifies
/// for redaction is not echoed, in any output form.
#[test]
fn a_confirmation_names_the_flow_and_echoes_no_request_content() {
    let world = World::start();
    let marks = [
        "MARK-BODY-1",
        "MARK-HEADER-2",
        "MARK-SET-3",
        "MARK-REQUEST-4",
    ];
    let request = world.tmp.path().join("request.txt");
    fs::write(
        &request,
        format!("GET / HTTP/1.1\r\nHost: x\r\nX-Note: {}\r\n\r\n", marks[3]),
    )
    .expect("request file");
    let request = request.display().to_string();
    let call = [
        "flows",
        "replay",
        "@last",
        "--macro",
        "m",
        "--step",
        "1",
        "--body",
        marks[0],
        "--header",
        &format!("X-Secret: {}", marks[1]),
        "--set",
        &format!("json:a={}", marks[2]),
        "--request",
        &request,
    ];
    let run = |extra: &[&str]| {
        let mut args = call.to_vec();
        args.extend_from_slice(extra);
        teapot_command(world.tmp.path(), &world.project, &args)
            .output()
            .expect("teapot runs")
    };
    for (form, extra) in [
        ("json", &["--json"][..]),
        ("text", &[][..]),
        ("quiet", &["--quiet"][..]),
    ] {
        let out = run(extra);
        // The confirmation's own fix line is the command line as typed
        // (bn-3o32 records it redacted); what the selector advice adds must
        // not carry any content of the call.
        let all: String = format!("{}{}", stdout(&out), stderr(&out))
            .lines()
            .filter(|l| !l.contains("teapot flows replay") && !l.contains("\"fix\""))
            .collect::<Vec<_>>()
            .join("\n");
        assert_ne!(code(&out), 0, "{form}: {all}");
        for mark in marks {
            assert!(!all.contains(mark), "{form}: {mark} echoed: {all}");
        }
    }
    let out = run(&["--json"]);
    let text = stderr(&out);
    let error: Value = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .and_then(|l| serde_json::from_str(l).ok())
        .unwrap_or_else(|| panic!("no JSON error: {text}"));
    assert_eq!(error["error"]["reason"], "confirmation-required", "{error}");
    let advice = error["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "resolved-call"))
        .unwrap_or_else(|| panic!("a resolved-call advice: {error}"));
    let replaced: Value =
        serde_json::from_str(advice["message"].as_str().expect("text")).expect("JSON");
    assert_eq!(
        replaced,
        serde_json::json!([{"arg": "flow", "typed": "@last", "id": 3}]),
        "only the selector: {advice}"
    );
}
