//! bn-1z1b: the list of ignored real-browser tests cannot grow without
//! `just browser-tests` knowing.
//!
//! The recipe (`scripts/browser-tests.sh`) runs every test whose name contains
//! `real_chromium_`. This test reads every `#[ignore = "..."]` in the
//! workspace's Rust sources and fails when one whose reason mentions a browser
//! (Chromium, Chrome, Playwright, browser) is not named by that rule, so a new
//! ignored real-browser test is either named by the rule or fails `just check`.
//!
//! An ignored test that only plays a role for another test (its reason starts
//! `a role of`) is a helper run by that test, not a test of its own.

use std::fs;
use std::path::{Path, PathBuf};

/// The naming rule; `scripts/browser-tests.sh` carries the same string.
const RULE: &str = "real_chromium_";

/// Words in an ignore reason that make a test a real-browser test.
const BROWSER_WORDS: &[&str] = &["chrom", "playwright", "browser"];

pub struct Ignored {
    pub file: PathBuf,
    pub line: usize,
    pub reason: Option<String>,
    pub name: String,
}

pub fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read_dir").flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every `#[ignore]` attribute line in code (doc comments are not code) with
/// the name of the function it marks.
fn ignored_tests(source: &str, file: &Path) -> Vec<Ignored> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        let Some(rest) = t.strip_prefix("#[ignore") else {
            continue;
        };
        let reason = rest
            .strip_prefix(" = \"")
            .and_then(|r| r.split_once("\"]"))
            .map(|(r, _)| r.to_owned());
        let name = lines[i..]
            .iter()
            .find_map(|l| {
                let l = l.trim_start();
                let l = l.strip_prefix("pub ").unwrap_or(l);
                let l = l.strip_prefix("fn ")?;
                Some(l.split(['(', '<']).next().unwrap_or("").trim().to_owned())
            })
            .unwrap_or_default();
        found.push(Ignored {
            file: file.to_owned(),
            line: i + 1,
            reason,
            name,
        });
    }
    found
}

pub fn all_ignored() -> Vec<Ignored> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    files.sort();
    files
        .iter()
        .flat_map(|f| ignored_tests(&fs::read_to_string(f).expect("read"), f))
        .collect()
}

fn is_browser_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    !lower.starts_with("a role of") && BROWSER_WORDS.iter().any(|w| lower.contains(w))
}

#[test]
fn every_ignored_real_browser_test_follows_the_name_rule_the_recipe_runs() {
    let all = all_ignored();
    // Not vacuous: the scan sees the ignored tests the workspace has.
    assert!(all.len() > 30, "the scan found only {} ignores", all.len());
    let browser: Vec<&Ignored> = all
        .iter()
        .filter(|t| t.reason.as_deref().is_some_and(is_browser_reason))
        .collect();
    assert!(
        browser.len() >= 10,
        "the scan found only {} real-browser ignores",
        browser.len()
    );
    let bad: Vec<String> = browser
        .iter()
        .filter(|t| !t.name.contains(RULE))
        .map(|t| {
            format!(
                "{}:{} `{}`: {:?}",
                t.file.display(),
                t.line,
                t.name,
                t.reason
            )
        })
        .collect();
    assert!(
        bad.is_empty(),
        "an ignored test whose reason mentions a browser must be named `{RULE}...` so \
         `just browser-tests` runs it (notes/browser-tests.md); or, if it is not a browser \
         test, reword its reason:\n{}",
        bad.join("\n")
    );
}

#[test]
fn every_ignore_has_a_reason() {
    let bare: Vec<String> = all_ignored()
        .iter()
        .filter(|t| t.reason.is_none())
        .map(|t| format!("{}:{} `{}`", t.file.display(), t.line, t.name))
        .collect();
    assert!(
        bare.is_empty(),
        "`#[ignore]` without a reason, so the browser guard cannot read it:\n{}",
        bare.join("\n")
    );
}

#[test]
fn the_name_rule_appears_in_the_recipe_and_the_notes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for file in ["scripts/browser-tests.sh", "notes/browser-tests.md"] {
        let text = fs::read_to_string(root.join(file)).expect(file);
        assert!(text.contains(RULE), "{file} does not name the rule {RULE}");
    }
    let justfile = fs::read_to_string(root.join("justfile")).expect("justfile");
    assert!(
        justfile.contains("browser-tests:"),
        "no browser-tests recipe"
    );
}

#[test]
fn browser_test_preflight_uses_the_engine_discovery_example() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = fs::read_to_string(root.join("scripts/browser-tests.sh")).expect("recipe");
    assert!(
        script.contains("cargo run --quiet --locked -p teapot-engine --example browser-discover"),
        "browser-tests.sh must ask teapot-engine's Rust discovery"
    );
    assert!(
        !script.contains("browser-tests-discover.sh"),
        "do not duplicate the engine's executable discovery in shell"
    );
}
