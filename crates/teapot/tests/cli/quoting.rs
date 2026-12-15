//! bn-12nr: one rule writes a value as a shell word, `teapot_core::shell`
//! (`teapot_api::shell::word`). This fails on a second one: a hand-written
//! quote helper, or the `'\''` escape of single quotes spelled out in a
//! `replace` anywhere in the workspace's Rust source (tests included).
//!
//! It is a text check, so it is plain and fast. What it cannot see (a
//! helper that quotes some other way) the table test in
//! `crates/teapot-engine/src/printed_quoting.rs` catches: it reads printed
//! commands back through sh, bash, zsh and fish.

use std::fs;
use std::path::{Path, PathBuf};

/// Where the one rule lives (and says what it does in its comments).
const THE_RULE: &[&str] = &["crates/teapot-core/src/shell.rs"];

/// Names a quote helper would have.
const HELPER_NAMES: &[&str] = &[
    "fn shell_quote",
    "fn shell_word",
    "fn sh_quote",
    "fn quote_shell",
    "fn shquote",
    "fn shell_escape",
    "fn sh_escape",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The problems in `text` (a file's source): a line is one when it declares a
/// quote helper by name, or replaces `'` with the shell escape `'\''`.
fn problems(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        if let Some(name) = HELPER_NAMES
            .iter()
            .find(|name| line.contains(&format!("{name}(")) || line.contains(&format!("{name}<")))
        {
            found.push((n + 1, format!("declares `{name}`")));
        }
        // `'\\''` in an escaped string, or `r"'\''"` in a raw one, next to a
        // `replace(`: the escape of a quote for sh, written by hand.
        let escape = line.contains(r"'\\''") || line.contains(r#"r"'\''""#);
        if escape && line.contains("replace(") {
            found.push((n + 1, "writes the sh quote escape by hand".to_owned()));
        }
    }
    found
}

#[test]
fn no_hand_written_quote_helper_outside_the_one_shell_rule() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 100, "the walk found only {}", files.len());
    let mut bad = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .into_owned();
        // This file names what it forbids.
        if THE_RULE.contains(&rel.as_str()) || rel.ends_with("tests/cli/quoting.rs") {
            continue;
        }
        let text = fs::read_to_string(&file).expect("read");
        for (line, why) in problems(&text) {
            bad.push(format!("{rel}:{line}: {why}"));
        }
    }
    assert!(
        bad.is_empty(),
        "quote a printed command with `teapot_api::shell::word` (bn-12nr), not with a helper:\n{}",
        bad.join("\n")
    );
}

/// `text` has no problem.
fn clean(text: &str) {
    assert_eq!(problems(text), Vec::new(), "{text}");
}

/// The check sees what it is for.
#[test]
fn the_guard_flags_a_helper_and_a_hand_written_escape() {
    assert_eq!(
        problems("fn shell_quote(text: &str) -> String {").len(),
        1,
        "a helper by name"
    );
    assert_eq!(
        problems(r#"format!("'{}'", w.replace('\'', "'\\''"))"#).len(),
        1,
        "the escape in a replace"
    );
    assert_eq!(
        problems(r#"format!("'{}'", w.replace('\'', r"'\''"))"#).len(),
        1,
        "the escape in a raw string"
    );
    // SQL and HTML quoting, an expected value, and a comment are not it.
    clean(r#"format!("'{}'", t.replace('\'', "''"))"#);
    clean(r#"x.replace('\'', "&#39;")"#);
    clean(r#"assert_eq!(a, "teapot x '/it'\\''s'");"#);
    clean("// fn shell_quote(x) is gone");
}
