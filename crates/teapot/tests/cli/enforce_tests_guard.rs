//! bn-2g72: the real-playpen enforcement tests cannot pass by skipping, and
//! cannot drop out of `just enforce-tests`.
//!
//! The recipe (`scripts/enforce-tests.sh`) runs every ignored test whose name
//! contains `real_playpen_`. These tests read every `#[ignore = "..."]` in the
//! workspace's Rust sources and fail when:
//!
//! - an ignored test whose reason mentions playpen is not named by the rule
//!   (the real-browser test under playpen follows the browser rule instead);
//! - a test named by the rule is not ignored with a reason that names the
//!   recipe, so an ordinary run would run it, find no playpen, and fail, or
//!   (as before bn-2g72) skip and pass;
//! - a role (an ignored helper run by another test, its reason starting
//!   `a role of`) is named by the rule, so the recipe would run it on its own,
//!   where it does nothing and passes.

use std::fs;
use std::path::Path;

use crate::browser_tests_guard::{Ignored, all_ignored, rust_files};

/// The naming rule; `scripts/enforce-tests.sh` carries the same string.
const RULE: &str = "real_playpen_";
/// The browser rule (`scripts/browser-tests.sh`): a browser test under
/// playpen runs there, not here.
const BROWSER_RULE: &str = "real_chromium_";
/// What every rule test's ignore reason names.
const RECIPE: &str = "just enforce-tests";

fn is_role(reason: &str) -> bool {
    reason.to_ascii_lowercase().starts_with("a role of")
}

fn show(t: &Ignored) -> String {
    format!(
        "{}:{} `{}`: {:?}",
        t.file.display(),
        t.line,
        t.name,
        t.reason
    )
}

/// The name of every function in the workspace's sources whose name follows
/// the rule, with its file.
fn rule_functions() -> Vec<(String, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    let mut found = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).expect("read");
        for line in text.lines() {
            let Some(rest) = line.trim_start().strip_prefix("fn ") else {
                continue;
            };
            let name = rest.split(['(', '<']).next().unwrap_or("").trim();
            if name.starts_with(RULE) {
                found.push((name.to_owned(), file.display().to_string()));
            }
        }
    }
    found
}

#[test]
fn every_ignored_playpen_test_follows_the_name_rule_the_recipe_runs() {
    let all = all_ignored();
    let playpen: Vec<&Ignored> = all
        .iter()
        .filter(|t| {
            t.reason
                .as_deref()
                .is_some_and(|r| r.to_ascii_lowercase().contains("playpen") && !is_role(r))
        })
        .collect();
    // Not vacuous: the five enforce lab tests, the spend, the TUI and the
    // socket handshake, and the browser test under playpen.
    assert!(
        playpen.len() >= 9,
        "the scan found only {} ignored playpen tests: {:?}",
        playpen.len(),
        playpen.iter().map(|t| &t.name).collect::<Vec<_>>()
    );
    let bad: Vec<String> = playpen
        .iter()
        .filter(|t| !t.name.contains(RULE) && !t.name.contains(BROWSER_RULE))
        .map(|t| show(t))
        .collect();
    assert!(
        bad.is_empty(),
        "an ignored test whose reason mentions playpen must be named `{RULE}...` so \
         `{RECIPE}` runs it (docs/limits.md); or, if it does not need a real playpen, \
         reword its reason:\n{}",
        bad.join("\n")
    );
}

#[test]
fn every_rule_test_is_ignored_for_the_recipe_and_no_role_follows_the_rule() {
    let all = all_ignored();
    let functions = rule_functions();
    assert!(
        functions.len() >= 8,
        "the scan found only {} `{RULE}` tests: {functions:?}",
        functions.len()
    );
    let mut bad = Vec::new();
    for (name, file) in &functions {
        match all.iter().find(|t| &t.name == name) {
            None => bad.push(format!(
                "{file} `{name}` is not #[ignore]d: an ordinary run would run it"
            )),
            Some(t) => {
                let reason = t.reason.as_deref().unwrap_or_default();
                if is_role(reason) {
                    bad.push(format!(
                        "{}: a role must not be named `{RULE}...`: the recipe would run it alone",
                        show(t)
                    ));
                } else if !reason.contains(RECIPE) {
                    bad.push(format!("{}: the reason must name `{RECIPE}`", show(t)));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn the_rule_and_the_pin_appear_in_the_recipe_and_the_docs() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = fs::read_to_string(root.join("scripts/enforce-tests.sh")).expect("script");
    assert!(
        script.contains(&format!("RULE='{RULE}'")),
        "scripts/enforce-tests.sh does not run the rule {RULE}"
    );
    for needed in ["PLAYPEN_REV=", "--run-ignored only", "--no-tests fail"] {
        assert!(
            script.contains(needed),
            "scripts/enforce-tests.sh lacks {needed}"
        );
    }
    let justfile = fs::read_to_string(root.join("justfile")).expect("justfile");
    assert!(
        justfile.contains("\nenforce-tests "),
        "no enforce-tests recipe"
    );
    let limits = fs::read_to_string(root.join("docs/limits.md")).expect("limits");
    for needed in [RECIPE, RULE] {
        assert!(
            limits.contains(needed),
            "docs/limits.md does not name {needed}"
        );
    }
}
