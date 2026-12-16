//! CLI tests of `findings fix` and `findings reopen`, and their `SURFACE`
//! (`crate::m5_surface`). Owner: bn-1nu2 (M5, notes/m5-layout.md).
//!
//! The findings are put in through the store's `record` by the world of
//! `findings.rs` (five findings, ids 1 to 5), in a project made in a private
//! temporary directory with private HOME and XDG directories. The binary
//! runs over it with no engine, and once against a real engine on loopback
//! (the change goes through the store writer). Every wait has a hang guard
//! of at least 30 s; each test stops its engine.
//!
//! Where the reason lives: the schema has no column for it, so each change
//! adds one line (`fixed: REASON` or `reopened: REASON`) to the finding's
//! `note`, which `findings show` prints (JSON `note`; a `Note` section in
//! text), and the registry audit row keeps the arguments.

use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout};
use crate::findings::{World, advice, command_of, ids, run_printed, seed_five};
use crate::m5_surface::{Case, Surface};
use crate::test_support::LockedWrongEngine;

/// The surface of `findings fix` and `findings reopen` (`m5_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-1nu2",
    commands: &["findings.fix", "findings.reopen"],
    structural_only: &[
        (
            "findings.fix",
            "a scratch project holds no finding and no check produces one yet; findings_state.rs runs it over findings put in through the store",
        ),
        (
            "findings.reopen",
            "a scratch project holds no finding and no check produces one yet; findings_state.rs runs it over findings put in through the store",
        ),
    ],
    example_exits: &[
        // An empty scratch project has no finding 4.
        (
            "teapot findings fix 4 --reason \"escaped in release 1.8\"",
            1,
        ),
        (
            "teapot findings fix 4 --reason \"escaped in release 1.8\" --json",
            1,
        ),
        (
            "teapot findings reopen 4 --reason \"the fix did not hold\"",
            1,
        ),
        (
            "teapot findings reopen 4 --reason \"the fix did not hold\" --json",
            1,
        ),
    ],
    no_captured: &[
        (
            "findings.fix",
            "the finding's id, fingerprint and check id, and the reason the caller typed (escaped, run on hostile bytes in findings_state.rs: a_hostile_reason_is_escaped_in_text_and_bounded); no byte a peer sent",
        ),
        (
            "findings.reopen",
            "the finding's id, fingerprint and check id, and the reason the caller typed (escaped, run on hostile bytes in findings_state.rs: a_hostile_reason_is_escaped_in_text_and_bounded); no byte a peer sent",
        ),
    ],
    real_output,
    printed_templates: &[
        (
            "teapot findings reopen {} --reason TEXT",
            "teapot/tests/cli/findings_state.rs",
        ),
        (
            "teapot findings fix {} --reason 'judged fixed after reading the diff'",
            "teapot/tests/cli/findings_state.rs",
        ),
    ],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["findings", "fix", "1", "--reason", "escaped"], &[1]);
    case(
        &["findings", "reopen", "1", "--reason", "did not hold"],
        &[1],
    );
}

/// A printed line without the `--project` the CLI adds.
fn bare(line: &Value) -> String {
    let line = line.as_str().expect("a printed line");
    line.split(" --project ").next().unwrap_or(line).to_owned()
}

/// The `note` and `state` of finding `id` from `findings show`.
fn shown(w: &World, id: &str) -> Value {
    let (exit, v) = w.json(&["findings", "show", id]);
    assert_eq!(exit, 0, "{v:#}");
    v["finding"].clone()
}

#[test]
fn fix_marks_an_open_finding_fixed_idempotently_and_show_prints_the_reason() {
    let w = World::new();
    seed_five(&w);
    let (exit, v) = w.json(&["findings", "fix", "3", "--reason", "escaped in 1.8"]);
    assert_eq!(exit, 0, "{v:#}");
    let d = &v["finding"];
    assert_eq!(
        (&d["id"], &d["previous"], &d["state"], &d["changed"]),
        (&json!(3), &json!("open"), &json!("fixed"), &json!(true))
    );
    assert_eq!(
        (&d["reason"], &d["result"]),
        (&json!("escaped in 1.8"), &json!("fixed"))
    );
    insta::assert_snapshot!("fix_json", serde_json::to_string_pretty(d).expect("json"));

    // Gone from the default list, there with --state fixed.
    let (_, listed) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(ids(&listed), [1, 2, 4, 5]);
    let (_, listed) = w.json(&["findings", "list", "--state", "fixed"]);
    assert_eq!(ids(&listed), [3]);

    // `findings show` keeps the reason: the note, in JSON and in text.
    let f = shown(&w, "3");
    assert_eq!(f["state"], "fixed");
    assert_eq!(f["note"], "fixed: escaped in 1.8");
    let page = w.run(&["findings", "show", "3", "--format", "text"]);
    assert_eq!(code(&page), 0);
    let page = stdout(&page);
    assert!(page.contains("Note\n  fixed: escaped in 1.8\n"), "{page}");
    assert!(page.contains("state        fixed"), "{page}");
    insta::assert_snapshot!("fixed_page", page);

    // Again: an honest answer, the first reason kept, nothing changed.
    let (exit, v) = w.json(&["findings", "fix", "3", "--reason", "another reason"]);
    assert_eq!(exit, 0, "{v:#}");
    let d = &v["finding"];
    assert_eq!(
        (&d["changed"], &d["result"], &d["reason"]),
        (
            &json!(false),
            &json!("already fixed"),
            &json!("escaped in 1.8")
        )
    );
    assert_eq!(advice(&v, "already-fixed").len(), 1, "{v:#}");
    assert_eq!(shown(&w, "3")["note"], "fixed: escaped in 1.8");
    let text = w.run(&["findings", "fix", "3", "--reason", "x", "--format", "text"]);
    assert_eq!(code(&text), 0);
    assert!(stdout(&text).contains("already fixed"), "{}", stdout(&text));
    insta::assert_snapshot!(
        "already_fixed_text",
        stdout(&text)
            .lines()
            .filter(|l| !l.contains("--project"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // By fingerprint, too.
    let fingerprint = shown(&w, "4")["fingerprint"]
        .as_str()
        .expect("fp")
        .to_owned();
    let (exit, v) = w.json(&[
        "findings",
        "fix",
        &fingerprint,
        "--reason",
        "by fingerprint",
    ]);
    assert_eq!((exit, v["finding"]["id"].as_i64()), (0, Some(4)), "{v:#}");
}

#[test]
fn reopen_opens_a_fixed_and_a_dismissed_finding_and_the_second_call_changes_nothing() {
    let w = World::new();
    seed_five(&w);
    // Fixed, then reopened.
    assert_eq!(
        w.json(&["findings", "fix", "3", "--reason", "fixed it"]).0,
        0
    );
    let (exit, v) = w.json(&["findings", "reopen", "3", "--reason", "did not hold"]);
    assert_eq!(exit, 0, "{v:#}");
    let d = &v["finding"];
    assert_eq!(
        (&d["previous"], &d["state"], &d["changed"], &d["result"]),
        (
            &json!("fixed"),
            &json!("open"),
            &json!(true),
            &json!("reopened")
        )
    );
    assert_eq!(d["reason"], "did not hold");
    let (_, listed) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(ids(&listed), [1, 2, 3, 4, 5]);
    let f = shown(&w, "3");
    assert_eq!(f["state"], "open");
    // Both reasons stay, oldest first.
    assert_eq!(f["note"], "fixed: fixed it\nreopened: did not hold");

    // Again: nothing changes.
    let (exit, v) = w.json(&["findings", "reopen", "3", "--reason", "once more"]);
    assert_eq!(exit, 0, "{v:#}");
    let d = &v["finding"];
    assert_eq!(
        (&d["changed"], &d["result"], &d["reason"]),
        (
            &json!(false),
            &json!("already open"),
            &json!("did not hold")
        )
    );
    assert_eq!(advice(&v, "already-open").len(), 1, "{v:#}");
    assert_eq!(shown(&w, "3")["note"], f["note"]);

    // Dismissed, then reopened: the dismissal and its reason are cleared,
    // and the old reason stays in the note.
    assert_eq!(
        w.json(&["findings", "dismiss", "4", "--reason", "test account"])
            .0,
        0
    );
    let (_, listed) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(ids(&listed), [1, 2, 3, 5]);
    let (exit, v) = w.json(&["findings", "reopen", "4", "--reason", "it is real"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(
        (&v["finding"]["previous"], &v["finding"]["state"]),
        (&json!("dismissed"), &json!("open"))
    );
    let f = shown(&w, "4");
    assert_eq!(f["state"], "open");
    assert!(
        f["dismissed_reason"].is_null() && f["dismissed_at"].is_null(),
        "{f:#}"
    );
    assert_eq!(
        f["note"],
        "reopened: it is real (was dismissed: test account)"
    );
    let (_, listed) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(ids(&listed), [1, 2, 3, 4, 5]);
    let (_, v) = w.json(&["findings", "reopen", "4", "--reason", "again"]);
    assert_eq!(v["finding"]["changed"], false, "{v:#}");

    // A finding that was never closed is already open.
    let (_, v) = w.json(&["findings", "reopen", "1", "--reason", "x"]);
    assert_eq!(
        (&v["finding"]["result"], &v["finding"]["reason"]),
        (&json!("already open"), &Value::Null)
    );
    assert!(shown(&w, "1")["note"].is_null());
    insta::assert_snapshot!("reopened_page", {
        let page = w.run(&["findings", "show", "4", "--format", "text"]);
        stdout(&page)
    });
}

#[test]
fn a_dismissed_finding_is_not_fixed_until_it_is_reopened() {
    let w = World::new();
    seed_five(&w);
    assert_eq!(
        w.json(&["findings", "dismiss", "2", "--reason", "noise"]).0,
        0
    );
    let (exit, v) = w.json(&["findings", "fix", "2", "--reason", "x"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "finding-dismissed", "{v:#}");
    // The fix the error prints runs, and then the fix works.
    let fix = bare(&v["error"]["fix"]);
    assert!(
        fix.starts_with("teapot findings reopen 2 --reason"),
        "{fix}"
    );
    let (exit, v) = run_printed(&w, &fix);
    assert_eq!((exit, &v["finding"]["state"]), (0, &json!("open")), "{v:#}");
    let (exit, v) = w.json(&["findings", "fix", "2", "--reason", "now fixed"]);
    assert_eq!(
        (exit, &v["finding"]["state"]),
        (0, &json!("fixed")),
        "{v:#}"
    );
    // Findings have one dismissal scope (the finding): nothing wider
    // survives a reopen.
    let f = shown(&w, "2");
    assert!(f["dismissed_reason"].is_null(), "{f:#}");
}

#[test]
fn the_printed_next_and_fix_lines_run_as_printed() {
    let w = World::new();
    seed_five(&w);
    let (_, v) = w.json(&["findings", "fix", "5", "--reason", "done"]);
    let next = command_of(&v, "next").expect("next line");
    assert_eq!(next, "teapot findings show 5");
    let (exit, v) = run_printed(&w, &next);
    assert_eq!(
        (exit, &v["finding"]["state"]),
        (0, &json!("fixed")),
        "{v:#}"
    );

    // The line `findings repro --verify` prints beside the diff line.
    let line = "teapot findings fix 1 --reason 'judged fixed after reading the diff'";
    let (exit, v) = run_printed(&w, line);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["finding"]["state"], "fixed");
    assert_eq!(
        shown(&w, "1")["note"],
        "fixed: judged fixed after reading the diff"
    );

    // The fix line of the dismissed error, as printed.
    assert_eq!(
        w.json(&["findings", "dismiss", "2", "--reason", "noise"]).0,
        0
    );
    let (_, v) = w.json(&["findings", "fix", "2", "--reason", "x"]);
    let fix = bare(&v["error"]["fix"]);
    assert_eq!(fix, "teapot findings reopen 2 --reason TEXT");
    let (exit, v) = run_printed(&w, &fix);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(
        shown(&w, "2")["note"],
        "reopened: TEXT (was dismissed: noise)"
    );
}

#[test]
fn bad_arguments_are_errors_that_change_nothing() {
    let w = World::new();
    seed_five(&w);
    for command in ["fix", "reopen"] {
        let (exit, v) = w.json(&["findings", command, "1"]);
        assert_eq!(exit, 1, "{v:#}");
        let (exit, v) = w.json(&["findings", command, "1", "--reason", "  "]);
        assert_eq!(
            (exit, &v["error"]["reason"]),
            (1, &json!("no-reason")),
            "{v:#}"
        );
        let long = "x".repeat(4_001);
        let (exit, v) = w.json(&["findings", command, "1", "--reason", &long]);
        assert_eq!(
            (exit, &v["error"]["reason"]),
            (1, &json!("reason-too-long")),
            "{v:#}"
        );
        let (exit, v) = w.json(&["findings", command, "99", "--reason", "x"]);
        assert_eq!(
            (exit, &v["error"]["reason"]),
            (1, &json!("no-such-finding")),
            "{v:#}"
        );
        let (exit, v) = w.json(&["findings", command, "x1", "--reason", "x"]);
        assert_eq!(
            (exit, &v["error"]["reason"]),
            (1, &json!("bad-finding")),
            "{v:#}"
        );
    }
    let f = shown(&w, "1");
    assert!(f["note"].is_null(), "{f:#}");
    assert_eq!(f["state"], "open");
    // The longest allowed reason fits the note.
    let longest = "y".repeat(4_000);
    let (exit, v) = w.json(&["findings", "fix", "1", "--reason", &longest]);
    assert_eq!(exit, 0, "{v:#}");
    let (exit, v) = w.json(&["findings", "reopen", "1", "--reason", &longest]);
    assert_eq!(exit, 0, "{v:#}");
    // The oldest line goes when both do not fit; the note stays bounded.
    let note = shown(&w, "1")["note"].as_str().expect("note").to_owned();
    assert!(note.len() <= 4_096, "{}", note.len());
    assert!(note.starts_with("reopened: yyyy"), "{}", &note[..20]);
}

#[test]
fn a_hostile_reason_is_escaped_in_text_and_bounded() {
    let w = World::new();
    seed_five(&w);
    let hostile = "ok\u{1b}[31mred\u{7}\u{202e}evil\r\nsecond line";
    let out = w.run(&[
        "findings", "fix", "3", "--reason", hostile, "--format", "text",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("fixed"), "{text}");
    for bad in ['\u{1b}', '\u{7}', '\u{202e}', '\r'] {
        assert!(!text.contains(bad), "{text:?}");
        assert!(!stderr(&out).contains(bad), "{:?}", stderr(&out));
    }
    // The page escapes it as well (a finding's note is printed text).
    let page = w.run(&["findings", "show", "3", "--format", "text"]);
    let page = stdout(&page);
    assert!(page.contains("Note"), "{page}");
    for bad in ['\u{1b}', '\u{7}', '\u{202e}', '\r'] {
        assert!(!page.contains(bad), "{page:?}");
    }
    assert!(page.lines().all(|l| l.chars().count() <= 80), "{page}");
    // The reopen line, too, and JSON keeps the bytes intact.
    let out = w.run(&[
        "findings", "reopen", "3", "--reason", hostile, "--format", "text",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    for bad in ['\u{1b}', '\u{7}', '\u{202e}', '\r'] {
        assert!(!stdout(&out).contains(bad), "{:?}", stdout(&out));
    }
    // A long hostile reason is refused, not truncated into the note.
    let long = format!("\u{1b}{}", "z".repeat(4_100));
    let (exit, v) = w.json(&["findings", "fix", "3", "--reason", &long]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("reason-too-long")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["findings", "fix", "\u{1b}[2J", "--reason", "x"]);
    assert_eq!(exit, 1, "{v:#}");
    let text = v.to_string();
    assert!(!text.contains('\u{1b}'), "{text:?}");
}

/// Review th-3ogavv (bn-irhh0): a reason within its input bound that
/// masking makes longer than the note's bound (`password=x` 230 times is
/// 2,529 bytes typed and about 4,600 masked). `fix`, `reopen` of a fixed
/// finding, `fix` again over the note, and `reopen` of a dismissed finding
/// all change the state; the stored note fits its bound, holds no value
/// and still ends in the reason's line.
///
/// Review round 2: the same with 200 `password=x` lines joined by CRLF
/// (2,398 bytes typed, about 4,200 masked, of which 200 are `\r`): every
/// byte counts, so the note still fits and the state changes.
#[test]
fn a_reason_that_grows_when_masked_still_changes_the_state() {
    let w = World::new();
    seed_five(&w);
    let line = "password=x ".repeat(230);
    let crlf = vec!["password=x"; 200].join("\r\n");
    for (reason, fixed, dismissed, one_line) in [(&line, "1", "2", true), (&crlf, "3", "4", false)]
    {
        let stored = |id: &str, label: &str| {
            let (exit, v) = w.json(&["findings", "show", id, "--values", "--yes"]);
            assert_eq!(exit, 0, "{v:#}");
            let note = v["finding"]["note"].as_str().expect("a note").to_owned();
            assert!(note.len() <= 4 * 1024, "{}", note.len());
            assert!(!note.contains("password=x"), "{note:?}");
            assert!(note.contains("password=[REDACTED]"), "{note:?}");
            if one_line {
                let last = note.lines().last().unwrap_or_default();
                assert!(
                    last.starts_with(&format!("{label}: password=[REDACTED]")),
                    "{last}"
                );
            }
            v["finding"]["state"].clone()
        };
        for (verb, label, state) in [
            ("fix", "fixed", "fixed"),
            ("reopen", "reopened", "open"),
            ("fix", "fixed", "fixed"),
        ] {
            let (exit, v) = w.json(&["findings", verb, fixed, "--reason", reason]);
            assert_eq!(exit, 0, "{verb}: {v:#}");
            assert_eq!(v["finding"]["changed"], true, "{v:#}");
            assert!(!v.to_string().contains("password=x"), "{v:#}");
            assert_eq!(stored(fixed, label), state, "{verb}");
        }
        let (exit, v) = w.json(&["findings", "dismiss", dismissed, "--reason", reason]);
        assert_eq!(exit, 0, "{v:#}");
        let (exit, v) = w.json(&["findings", "reopen", dismissed, "--reason", reason]);
        assert_eq!(exit, 0, "{v:#}");
        assert_eq!(stored(dismissed, "reopened"), "open");
    }
}

#[test]
fn a_held_project_lock_stops_the_write_and_changes_nothing() {
    let w = World::new();
    seed_five(&w);
    let held = LockedWrongEngine::start(
        &w.root,
        &w.root.parent().expect("project parent").join("run"),
    );
    let (exit, v) = w.json(&["findings", "fix", "1", "--reason", "x"]);
    assert_eq!(exit, 2, "{v:#}");
    assert_eq!(v["error"]["reason"], "wrong-engine", "{v:#}");
    drop(held);
    assert_eq!(shown(&w, "1")["state"], "open");
}

#[test]
fn with_an_engine_the_change_goes_through_the_store_writer_and_the_header_follows() {
    let w = World::new();
    seed_five(&w);
    w.start();
    let critical = |w: &World| {
        let (exit, status) = w.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        counts_in(&status).expect("open counts in proxy status")["critical"].clone()
    };
    assert_eq!(critical(&w), json!(1));
    let (exit, v) = w.json(&["findings", "fix", "5", "--reason", "from the engine"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["finding"]["changed"], true);
    assert_eq!(critical(&w), json!(0));
    let (_, v) = w.json(&["findings", "fix", "5", "--reason", "again"]);
    assert_eq!(v["finding"]["result"], "already fixed", "{v:#}");
    let (exit, v) = w.json(&["findings", "reopen", "5", "--reason", "back"]);
    assert_eq!((exit, &v["finding"]["state"]), (0, &json!("open")), "{v:#}");
    assert_eq!(critical(&w), json!(1));
    assert_eq!(
        shown(&w, "5")["note"],
        "fixed: from the engine\nreopened: back"
    );
}

/// The open counts by severity somewhere in a `proxy status` answer.
fn counts_in(v: &Value) -> Option<&Value> {
    match v {
        Value::Object(map) => map
            .get("findings")
            .filter(|f| f.get("critical").is_some())
            .or_else(|| map.values().find_map(counts_in)),
        Value::Array(items) => items.iter().find_map(counts_in),
        _ => None,
    }
}

#[test]
fn both_commands_are_level_1_mutating_and_have_json() {
    // The policy lock's tests (`policy_lock.rs`) classify every mutating
    // command; here the help names `--json` and neither command asks.
    let w = World::new();
    for command in ["fix", "reopen"] {
        let help = w.run(&["findings", command, "--help"]);
        assert_eq!(code(&help), 0);
        assert!(stdout(&help).contains("--json"), "{}", stdout(&help));
    }
}
