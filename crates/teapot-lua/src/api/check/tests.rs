//! Tests of `t.check` registration through the real loader (bn-2324).

use mlua::Lua;

use super::*;
use crate::loader::{Choice, Planned, Prepared, ScriptFile, check_setup, commit, prepare};

fn state() -> Lua {
    let lua = Lua::new();
    (check_setup(&[]))(&lua).expect("setup");
    lua
}

fn file(name: &str, source: Source, text: &str) -> ScriptFile {
    ScriptFile::new(ScriptId::new(name, source, None), text.as_bytes().to_vec())
}

fn load(lua: &Lua, files: &[ScriptFile]) -> Prepared {
    prepare(lua, Generation(1), files, &|| {})
}

const HEADERS: &str = r#"local t = require("teapot")
t.check.passive{
  id = "headers.csp", title = "Content-Security-Policy is missing", severity = "low",
  confidence = "certain", profile = "quick", methods = { "get", "HEAD" },
  description = "No CSP.", remediation = "Send one.",
  run = function(flow) end,
}
t.check.active{
  id = "xss.reflected", title = "Reflected XSS", severity = "high",
  points = { "query", "body" }, timing = false,
  run = function(ctx) return "ran" end,
}
"#;

#[test]
fn both_kinds_register_with_their_fields_and_the_check_state_keeps_run() {
    let lua = state();
    let answers = load(&lua, &[file("headers", Source::Bundled, HEADERS)]);
    let regs = answers[0].as_ref().expect("loads");
    assert_eq!(regs.checks.len(), 2);
    let csp = &regs.checks[0];
    assert_eq!(
        (
            csp.id.as_str(),
            csp.kind,
            csp.severity,
            csp.confidence,
            csp.profile
        ),
        (
            "headers.csp",
            CheckKind::Passive,
            Severity::Low,
            Confidence::Certain,
            Profile::Quick
        )
    );
    assert_eq!(csp.methods, ["GET", "HEAD"]);
    assert_eq!(csp.description.as_deref(), Some("No CSP."));
    assert_eq!(csp.line, Some(2));
    let xss = &regs.checks[1];
    assert_eq!(
        (xss.kind, xss.confidence, xss.profile, xss.timing),
        (
            CheckKind::Active,
            Confidence::Firm,
            Profile::Standard,
            false
        )
    );
    assert_eq!(xss.points, [PointClass::Query, PointClass::Body]);
    assert_eq!(xss.line, Some(8));

    commit(
        &lua,
        Generation(1),
        &[Planned {
            name: "headers".to_owned(),
            choice: Choice::New,
        }],
    )
    .expect("commit");
    let run = crate::loader::check_handler(&lua, "headers", "xss.reflected").expect("kept");
    assert_eq!(run.call::<String>(()).expect("runs"), "ran");
    assert!(crate::loader::check_handler(&lua, "headers", "nope.nope").is_none());
    assert!(crate::loader::check_handler(&lua, "other", "xss.reflected").is_none());
}

fn load_error(text: &str) -> ScriptError {
    let lua = state();
    load(&lua, &[file("bad", Source::User, text)])
        .remove(0)
        .expect_err("fails to load")
}

#[test]
fn invalid_fields_fail_the_load_with_the_line_and_the_reason() {
    let cases: &[(&str, &str)] = &[
        (
            "t.check.passive{ id = 'Headers.CSP', title = 'x', severity = 'low', run = function() end }",
            "bad id `Headers.CSP`",
        ),
        (
            "t.check.passive{ id = 'nodot', title = 'x', severity = 'low', run = function() end }",
            "<family>.<name>",
        ),
        (
            "t.check.passive{ id = 'a.b.c', title = 'x', severity = 'low', run = function() end }",
            "bad id",
        ),
        (
            &format!(
                "t.check.passive{{ id = 'a.{}', title = 'x', severity = 'low', run = function() end }}",
                "b".repeat(70)
            ),
            "at most 64 bytes",
        ),
        (
            "t.check.passive{ id = 'a.b', titel = 'x', severity = 'low', run = function() end }",
            "Did you mean `title`?",
        ),
        (
            "t.check.passive{ id = 'a.b', title = 'x', run = function() end }",
            "needs a `severity`",
        ),
        (
            "t.check.passive{ id = 'a.b', title = 'x', severity = 'severe', run = function() end }",
            "is one of info, low, medium, high, critical",
        ),
        (
            "t.check.passive{ id = 'a.b', title = 'x', severity = 'low' }",
            "needs `run = function(flow) ... end`",
        ),
        (
            "t.check.passive{ id = 'a.b', title = 'x', severity = 'low', points = {'query'}, run = function() end }",
            "`points` is for active checks",
        ),
        (
            "t.check.active{ id = 'a.b', title = 'x', severity = 'low', points = {'qury'}, run = function() end }",
            "Did you mean `query`?",
        ),
        (
            "t.check.active{ id = 'authz.idor', title = 'x', severity = 'low', run = function() end }",
            "built into teapot",
        ),
        (
            "t.check.active{ id = 'a.b', title = 'two\\nlines', severity = 'low', run = function() end }",
            "one non-empty line",
        ),
        (
            "t.check.active{ id = 'a.b', title = 'x', severity = 'low', profile = 'deep', run = function() end }",
            "quick, standard, thorough",
        ),
        (
            "t.check.passive{ id = 'a.b', title = 'x', severity = 'low', methods = {'G ET'}, run = function() end }",
            "HTTP methods",
        ),
        ("t.check.passive('a.b')", "needs one table"),
    ];
    for (call, wants) in cases {
        let e = load_error(&format!("local t = require('teapot')\n{call}\n"));
        assert_eq!(e.kind, ErrorKind::Load, "{call}");
        assert_eq!(e.line, Some(2), "{call}: {e}");
        assert!(e.message.contains(wants), "{call}: {}", e.message);
    }
}

#[test]
fn an_id_twice_in_one_script_fails_with_both_lines() {
    let e = load_error(
        "local t = require('teapot')\n\
         t.check.passive{ id = 'a.b', title = 'x', severity = 'low', run = function() end }\n\
         \n\
         t.check.active{ id = 'a.b', title = 'y', severity = 'high', run = function() end }\n",
    );
    assert_eq!(e.line, Some(4), "{e}");
    assert!(
        e.message
            .contains("registered twice in this script (first at line 2)"),
        "{}",
        e.message
    );
}

const A_B: &str = "local t = require('teapot')\n\
     t.check.passive{ id = 'a.b', title = 'x', severity = 'low', run = function() return 'mine' end }\n";

#[test]
fn two_scripts_of_one_place_with_one_id_fail_the_later_naming_both_lines() {
    let lua = state();
    let later = format!("-- a comment\n{A_B}");
    let answers = load(
        &lua,
        &[
            file("first", Source::User, A_B),
            file("second", Source::User, &later),
        ],
    );
    assert!(answers[0].is_ok());
    let e = answers[1].as_ref().expect_err("the later one fails");
    assert_eq!((e.script.as_str(), e.line), ("second", Some(3)));
    assert!(
        e.message
            .contains("registered by two user scripts: `first` line 2 and `second` line 3"),
        "{}",
        e.message
    );
}

#[test]
fn a_later_place_may_reuse_an_id_and_both_scripts_load() {
    let lua = state();
    let answers = load(
        &lua,
        &[
            file("headers", Source::Bundled, A_B),
            file("mine", Source::User, A_B),
            file("theirs", Source::Project, A_B),
        ],
    );
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
}

#[test]
fn outside_a_top_level_it_raises_and_registers_nothing() {
    // The check state: from a command or job (after the load).
    let lua = state();
    let (ok, message, reason): (bool, String, String) = lua
        .load(
            "local t = require('teapot')\n\
             local ok, e = pcall(t.check.passive, { id = 'a.b', title = 'x', severity = 'low', run = function() end })\n\
             return ok, tostring(e), e.reason",
        )
        .eval()
        .expect("runs");
    assert!(!ok);
    assert!(
        message.contains("t.check.passive can only be called while a script loads"),
        "{message}"
    );
    assert_eq!(reason, "load-only");
    // The hook state.
    let lua = Lua::new();
    let t = crate::api::module(&lua, Role::Hook).expect("module");
    lua.globals().set("t", t).expect("set");
    let (ok, message, reason): (bool, String, String) = lua
        .load(
            "local ok, e = pcall(t.check.active, { id = 'a.b', title = 'x', severity = 'low', run = function() end })\n\
             return ok, tostring(e), e.reason",
        )
        .eval()
        .expect("runs");
    assert!(!ok);
    assert!(
        message.contains("t.check.active is not available in hooks"),
        "{message}"
    );
    assert_eq!(reason, "not-in-hook");
}

#[test]
fn the_hook_state_checks_the_same_but_keeps_no_function() {
    let lua = Lua::new();
    (crate::loader::hook_setup(&[]))(&lua).expect("setup");
    let answers = load(&lua, &[file("headers", Source::Bundled, HEADERS)]);
    assert_eq!(answers[0].as_ref().expect("loads").checks.len(), 2);
    let e = load(
        &lua,
        &[file(
            "bad",
            Source::User,
            "local t = require('teapot')\nt.check.passive{ id = 'x' }\n",
        )],
    )
    .remove(0)
    .expect_err("fails in the hook state too");
    assert_eq!(e.line, Some(2));
}

#[test]
fn the_catalogue_runs_only_the_bundled_scripts_given() {
    let scripts = [
        Bundled {
            name: "headers",
            text: HEADERS,
        },
        Bundled {
            name: "broken",
            text: "local t = require('teapot')\nt.check.passive{ id = 'nope' }\n",
        },
    ];
    let found = catalogue(&scripts, &[]);
    assert_eq!(found.len(), 2);
    let headers = found
        .iter()
        .find(|b| b.script == "headers")
        .expect("headers");
    let ids: Vec<&str> = headers
        .checks
        .as_ref()
        .expect("loads")
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(ids, ["headers.csp", "xss.reflected"]);
    let broken = found.iter().find(|b| b.script == "broken").expect("broken");
    assert!(broken.checks.is_err());
    assert_eq!(catalogue(&[], &[]), []);
}

#[test]
fn ids_follow_the_shared_rule() {
    for good in ["headers.csp", "xss.reflected", "a1.b-2", "0day.x"] {
        assert!(bad_id("t.check", good).is_none(), "{good}");
    }
    for bad in [
        "", ".", "a.", ".b", "a..b", "A.b", "a.b-", "a.-b", "a b.c", "a.b.c", "é.b",
    ] {
        assert!(bad_id("t.check", bad).is_some(), "{bad:?}");
    }
    let long = format!("a.{}", "b".repeat(62));
    assert_eq!(long.len(), 64);
    assert!(bad_id("t.check", &long).is_none());
    assert!(bad_id("t.check", &format!("{long}b")).is_some());
}
