//! Tests of the check registry and of `checks list|show` over it (bn-2324).
//!
//! The registrations come from real Lua: each script text below runs
//! through `teapot_lua::api::check::catalogue`, which loads it with the
//! production loader, so every `CheckReg` here is one `t.check` produced.
//! The script sets are then laid out as a load leaves them (statuses,
//! places, files), which is what the registry reads; the engine's loader
//! itself always loads the binary's bundled list, which has no check yet.

use std::path::PathBuf;
use std::sync::Arc;

use teapot_api::commands::checks::ChecksListArgs;
use teapot_lua::api::check::{BundledChecks, CheckKind, CheckReg, Profile, catalogue};
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::loader::Discovered;
use teapot_lua::loader::bundled::Bundled;
use teapot_lua::registrations::Registrations;
use teapot_lua::script::{Generation, ScriptId, Source};

use super::*;
use crate::commands::checks::{list_reply, show_reply};
use crate::lua::loader::{ScriptEntry, ScriptSet, ScriptStatus};

const BUNDLED_HEADERS: &str = r#"local t = require("teapot")
t.check.passive{ id = "headers.csp", title = "CSP missing", severity = "low", profile = "quick", run = function(flow) end }
t.check.passive{ id = "headers.hsts", title = "HSTS missing", severity = "low", run = function(flow) end }
"#;

const PROJECT_CSP: &str = r#"local t = require("teapot")
-- a stricter CSP check
t.check.passive{ id = "headers.csp", title = "CSP missing or weak", severity = "medium", run = function(flow) end }
"#;

const ACTIVE: &str = r#"local t = require("teapot")
t.check.active{ id = "xss.reflected", title = "Reflected XSS", severity = "high", profile = "thorough", run = function(ctx) end }
"#;

/// The checks `text` registers, through the real loader.
fn checks_of(text: &'static str) -> Vec<CheckReg> {
    let found = catalogue(&[Bundled { name: "s", text }], &[]);
    found[0].checks.clone().expect("loads")
}

fn regs(text: &'static str) -> Registrations {
    Registrations {
        checks: checks_of(text),
        ..Registrations::default()
    }
}

fn project_file(name: &str) -> PathBuf {
    PathBuf::from(format!("/work/shop/.teapot/scripts/{name}.lua"))
}

fn entry(
    name: &str,
    source: Source,
    status: ScriptStatus,
    registrations: Registrations,
) -> ScriptEntry {
    let path = (source == Source::Project).then(|| project_file(name));
    ScriptEntry {
        id: ScriptId::new(name, source, path),
        status,
        registrations,
    }
}

fn set(generation: u64, scripts: Vec<ScriptEntry>) -> ScriptSet {
    ScriptSet {
        generation: Generation(generation),
        scripts,
        ..ScriptSet::empty()
    }
}

fn catalogue_of(script: &str, text: &'static str) -> Vec<BundledChecks> {
    vec![BundledChecks {
        script: script.to_owned(),
        checks: Ok(checks_of(text)),
    }]
}

#[test]
fn a_project_check_with_a_bundled_id_replaces_that_check_and_show_names_the_file() {
    let s = set(
        3,
        vec![
            entry(
                "passive-headers",
                Source::Bundled,
                ScriptStatus::Loaded,
                regs(BUNDLED_HEADERS),
            ),
            entry(
                "my-headers",
                Source::Project,
                ScriptStatus::Loaded,
                regs(PROJECT_CSP),
            ),
        ],
    );
    let r = Registry::of_set(&s, &[], &catalogue_of("passive-headers", BUNDLED_HEADERS));
    let csp = r.get("headers.csp").expect("runs");
    assert_eq!(csp.origin.script(), Some("my-headers"));
    assert_eq!(csp.check.severity.as_str(), "medium");
    assert_eq!(csp.replaces.len(), 1);
    // The bundled one is kept, overridden, naming the winner.
    let all: Vec<&Entry> = r.all_of("headers.csp").collect();
    assert_eq!(all.len(), 2);
    let State::Overridden { by } = &all[1].state else {
        panic!("{:?}", all[1].state);
    };
    assert_eq!(by.origin.script(), Some("my-headers"));
    assert_eq!(by.line, Some(3));
    // The other bundled check runs.
    assert_eq!(
        r.get("headers.hsts").map(|e| e.origin.source_str()),
        Some("bundled")
    );

    let shown = show_reply(&r, "headers.csp").expect("shown");
    let v = serde_json::to_value(shown.value).expect("json");
    assert_eq!(v["source"], "project");
    assert_eq!(v["state"], "enabled");
    assert_eq!(v["file"], "/work/shop/.teapot/scripts/my-headers.lua");
    assert_eq!(v["line"], 3);
    assert!(
        v["reason"]
            .as_str()
            .is_some_and(|t| t.contains("replaces the bundled check of script `passive-headers`")),
        "{v:#}"
    );
    assert_eq!(v["others"][0]["source"], "bundled");
    assert_eq!(v["others"][0]["state"], "overridden");
    assert_eq!(v["others"][0]["replaced_by"]["script"], "my-headers");
    assert_eq!(
        v["others"][0]["replaced_by"]["file"],
        "/work/shop/.teapot/scripts/my-headers.lua"
    );

    let listed = list_reply(&r, &ChecksListArgs::default()).expect("listed");
    let advice = listed.advice;
    assert!(
        advice.iter().any(|a| a.kind == "check-overridden"
            && a.message.contains("headers.csp: the bundled check is replaced by the project check of script `my-headers`")),
        "{advice:?}"
    );
}

#[test]
fn a_bundled_file_replaced_by_name_lists_the_checks_that_left_with_it() {
    let s = set(
        1,
        vec![
            entry(
                "passive-headers",
                Source::Project,
                ScriptStatus::Loaded,
                regs(PROJECT_CSP),
            ),
            entry(
                "passive-headers",
                Source::Bundled,
                ScriptStatus::Overridden {
                    by: Source::Project,
                },
                Registrations::default(),
            ),
        ],
    );
    let r = Registry::of_set(&s, &[], &catalogue_of("passive-headers", BUNDLED_HEADERS));
    assert_eq!(
        r.get("headers.csp").map(|e| e.origin.source_str()),
        Some("project")
    );
    let hsts: Vec<&Entry> = r.all_of("headers.hsts").collect();
    assert_eq!(hsts.len(), 1);
    assert!(
        matches!(&hsts[0].state, State::FileReplaced { by: Source::Project, file: Some(f) } if *f == project_file("passive-headers")),
        "{:?}",
        hsts[0].state
    );
    assert!(r.get("headers.hsts").is_none(), "nothing runs for it");
    let listed = list_reply(&r, &ChecksListArgs::default()).expect("listed");
    assert!(
        listed
            .advice
            .iter()
            .any(|a| a.kind == "check-file-replaced" && a.message.starts_with("headers.hsts:"))
    );
}

#[test]
fn an_untrusted_project_script_registers_nothing_and_the_list_says_so() {
    let s = set(
        2,
        vec![
            entry(
                "passive-headers",
                Source::Bundled,
                ScriptStatus::Loaded,
                regs(BUNDLED_HEADERS),
            ),
            entry(
                "evil",
                Source::Project,
                ScriptStatus::Untrusted {
                    changed: false,
                    would_override: None,
                },
                Registrations::default(),
            ),
        ],
    );
    let r = Registry::of_set(&s, &[], &[]);
    assert!(
        r.entries()
            .iter()
            .all(|e| e.origin.script() != Some("evil"))
    );
    assert_eq!(r.unregistered().len(), 1);
    let listed = list_reply(&r, &ChecksListArgs::default()).expect("listed");
    let message = listed
        .advice
        .iter()
        .find(|a| a.kind == "checks-untrusted")
        .map(|a| a.message.clone())
        .expect("named");
    assert!(
        message.contains("project script `evil`")
            && message.contains("none of its checks is registered"),
        "{message}"
    );
}

#[test]
fn two_scripts_of_one_place_conflict_and_the_first_runs() {
    let s = set(
        1,
        vec![
            entry("a", Source::User, ScriptStatus::Loaded, regs(PROJECT_CSP)),
            entry(
                "b",
                Source::User,
                ScriptStatus::Failed {
                    error: ScriptError::new("b", ErrorKind::Load, "boom"),
                    previous_running: true,
                },
                regs(PROJECT_CSP),
            ),
        ],
    );
    let r = Registry::of_set(&s, &[], &[]);
    assert_eq!(
        r.get("headers.csp").and_then(|e| e.origin.script()),
        Some("a")
    );
    let all: Vec<&Entry> = r.all_of("headers.csp").collect();
    assert!(
        matches!(all[1].state, State::Conflict { .. }),
        "{:?}",
        all[1].state
    );
}

fn builtin() -> CheckReg {
    let mut c = checks_of(ACTIVE).remove(0);
    c.id = "authz.idor".to_owned();
    c.profile = Profile::Standard;
    c.line = None;
    c
}

#[test]
fn kinds_profiles_and_built_ins() {
    let s = set(
        1,
        vec![
            entry(
                "passive-headers",
                Source::Bundled,
                ScriptStatus::Loaded,
                regs(BUNDLED_HEADERS),
            ),
            entry("xss", Source::User, ScriptStatus::Loaded, regs(ACTIVE)),
        ],
    );
    let r = Registry::of_set(&s, &[builtin()], &[]);
    assert_eq!(r.passive().count(), 2);
    let quick: Vec<&str> = r
        .active(Profile::Quick)
        .map(|e| e.check.id.as_str())
        .collect();
    assert!(quick.is_empty(), "{quick:?}");
    let thorough: Vec<&str> = r
        .active(Profile::Thorough)
        .map(|e| e.check.id.as_str())
        .collect();
    assert_eq!(thorough, ["authz.idor", "xss.reflected"]);
    assert_eq!(
        r.get("authz.idor").map(|e| &e.origin),
        Some(&Origin::Builtin)
    );

    let rows = |kind: Option<&str>, profile: Option<&str>| {
        let args = ChecksListArgs {
            kind: kind.map(ToOwned::to_owned),
            profile: profile.map(ToOwned::to_owned),
        };
        list_reply(&r, &args).map(|reply| {
            reply
                .value
                .iter()
                .map(|row| row.id.clone())
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(
        rows(Some("active"), None).expect("ok"),
        ["authz.idor", "xss.reflected"]
    );
    assert_eq!(rows(None, Some("quick")).expect("ok"), ["headers.csp"]);
    assert_eq!(
        rows(Some("passive"), Some("standard")).expect("ok").len(),
        2
    );
    assert_eq!(
        rows(Some("lead"), None).expect_err("bad").reason(),
        "bad-kind"
    );
    assert_eq!(
        rows(None, Some("deep")).expect_err("bad").reason(),
        "bad-profile"
    );
    let e = show_reply(&r, "xss.reflectd").expect_err("unknown");
    assert_eq!(e.reason(), "check-not-found");
    assert!(
        e.message().contains("did you mean `xss.reflected`?"),
        "{}",
        e.message()
    );
    assert_eq!(e.fix(), Some("teapot checks list"));
    assert_eq!(r.entries()[0].check.kind, CheckKind::Active);
}

#[test]
fn offline_lists_the_binary_and_names_what_it_does_not_run() {
    let found = Discovered {
        scripts: Vec::new(),
        overridden: vec![ScriptId::new("passive-headers", Source::Bundled, None)],
        problems: Vec::new(),
        untrusted: Vec::new(),
    };
    let r = Registry::offline(
        &found,
        &[builtin()],
        &catalogue_of("passive-headers", BUNDLED_HEADERS),
    );
    assert_eq!(r.generation(), None);
    assert!(r.get("headers.csp").is_none());
    assert_eq!(r.get("authz.idor"), None);
    let states: Vec<(&str, &str)> = r
        .entries()
        .iter()
        .map(|e| (e.check.id.as_str(), e.state.as_str()))
        .collect();
    assert_eq!(
        states,
        [
            ("authz.idor", "not-loaded"),
            ("headers.csp", "file-replaced"),
            ("headers.hsts", "file-replaced"),
        ]
    );
    let listed = list_reply(&r, &ChecksListArgs::default()).expect("listed");
    assert!(listed.advice.iter().any(|a| a.kind == "engine-not-running"));
}

#[test]
fn the_holder_rebuilds_only_for_a_new_generation() {
    let checks = Checks::new();
    let one = set(1, Vec::new());
    let a = checks.registry(&one);
    let b = checks.registry(&one);
    assert!(Arc::ptr_eq(&a, &b));
    let c = checks.registry(&set(2, Vec::new()));
    assert!(!Arc::ptr_eq(&a, &c));
    assert_eq!(c.generation(), Some(2));
}
