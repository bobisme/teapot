//! bn-gg3q: a secret is in a reply only where a reply shows one on purpose.
//!
//! The mechanism, in two parts:
//!
//! 1. The type. A secret the masker knows (the oob client secret, the setup
//!    URL) is a `teapot_core::session::Secret`: no `Serialize`, no
//!    `Display`, a `Debug` that prints no part of it. Every reply type is
//!    `Serialize`, so a reply cannot hold one: that fails to compile
//!    (`Secret::issue_to_reply`'s `compile_fail` doc tests).
//! 2. The one way out. `Secret::issue_to_reply` makes an `Issued`, which
//!    serializes as the value and whose schema carries `ISSUED_MARK`. This
//!    test fails when a command's result schema carries the mark and the
//!    command is not in [`ISSUERS`], and when `issue_to_reply` is called
//!    anywhere but the files in [`CALLERS`] (so a copy into a `String`
//!    field is caught where it is made).
//!
//! Proxy setup and qr show their URL on purpose (the device needs it), and
//! `oob client add` shows the new client secret once; nothing else does.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use teapot_core::session::ISSUED_MARK;

/// The registered commands whose result holds an issued secret, and why.
const ISSUERS: &[(&str, &str)] = &[
    (
        "proxy.setup",
        "the setup URL's path is the secret; the call that opens it shows it",
    ),
    (
        "proxy.qr",
        "shows the open setup URL again, as a QR code, to the operator",
    ),
];

/// `(file, calls)`: every place `issue_to_reply` is called outside tests.
const CALLERS: &[(&str, usize)] = &[
    ("crates/teapot-engine/src/commands/proxy_setup.rs", 1),
    ("crates/teapot-engine/src/commands/proxy_qr.rs", 1),
    // `oob client add` (a front-end command, not in the registry).
    ("crates/teapot/src/oob.rs", 1),
];

fn has_mark(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.contains_key(ISSUED_MARK) || map.values().any(has_mark),
        Value::Array(items) => items.iter().any(has_mark),
        _ => false,
    }
}

#[test]
fn issued_secrets_only_in_their_replies() {
    let infos = teapot_api::commands::all().expect("registry");
    let mut carrying: Vec<&str> = infos
        .iter()
        .filter(|info| {
            let schema = info.schema();
            has_mark(&schema.result) || schema.item.as_ref().is_some_and(has_mark)
        })
        .map(teapot_api::registry::CommandInfo::name)
        .collect();
    carrying.sort_unstable();
    let mut allowed: Vec<&str> = ISSUERS.iter().map(|(name, _)| *name).collect();
    allowed.sort_unstable();
    assert_eq!(
        carrying, allowed,
        "a command's result holds an issued secret; add it to ISSUERS with the reason it shows one, or keep the secret out of its reply"
    );
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_owned()
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Calls in code, not in comments, and not in a `#[cfg(test)] mod tests`
/// (taken as the file's tail from that line on, as this repository writes
/// them).
fn calls(text: &str) -> usize {
    let code = text
        .split("\n#[cfg(test)]\nmod tests")
        .next()
        .unwrap_or(text);
    code.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| line.matches("issue_to_reply(").count())
        .sum()
}

#[test]
fn issue_to_reply_is_called_only_where_a_reply_issues_a_secret() {
    let root = root();
    let mut files = Vec::new();
    for entry in fs::read_dir(root.join("crates")).expect("crates").flatten() {
        sources(&entry.path().join("src"), &mut files);
    }
    assert!(files.len() > 100, "{} source files", files.len());
    let mut found: Vec<(String, usize)> = files
        .iter()
        .filter_map(|path| {
            let text = fs::read_to_string(path).ok()?;
            let rel = path
                .strip_prefix(&root)
                .ok()?
                .to_string_lossy()
                .into_owned();
            // The definition (`fn issue_to_reply(self)`, whatever qualifies it).
            let n = calls(&text) - usize::from(text.contains("fn issue_to_reply(self)"));
            (n > 0).then_some((rel, n))
        })
        .collect();
    found.sort();
    let mut want: Vec<(String, usize)> = CALLERS
        .iter()
        .map(|(file, n)| ((*file).to_owned(), *n))
        .collect();
    want.sort();
    assert_eq!(
        found, want,
        "issue_to_reply puts a secret in a reply; each call needs an entry in CALLERS (and its command in ISSUERS)"
    );
}
