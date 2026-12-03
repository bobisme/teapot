//! bn-3o32: a command slot is typed `CommandLine`, never a string.
//!
//! A string field that holds a command is a way round the redaction rule: a
//! line built from a recorded value but stored as text prints as runnable
//! whatever its class (the crawl `overrides` were one). This guard reads the
//! type definitions of the API crate and refuses a serialized `String`,
//! `&str` or `Cow` field that is named as a command slot, unless the list
//! below names it with the reason it is not a printed command line.

use std::fs;
use std::path::{Path, PathBuf};

/// Field names that are command slots wherever they appear.
const SLOT_NAMES: &[&str] = &[
    "command",
    "commands",
    "overrides",
    "fix",
    "next",
    "follow_up",
    "flows_command",
    "suggested",
];

/// `(file suffix, field, why)`: not a printed command line. A new entry needs
/// a reason a reviewer can check.
const NOT_A_COMMAND_LINE: &[(&str, &str, &str)] = &[
    (
        "commands/run.rs",
        "command",
        "argv of the program `run` starts, after `--`; not a teapot line",
    ),
    (
        "commands/debug.rs",
        "command",
        "the dotted name of a registry command, a name not a line",
    ),
    (
        "commands/schema.rs",
        "command",
        "a registry command name as typed, a name not a line",
    ),
    ("registry/audit.rs", "command", "dotted command name"),
    ("registry/mod.rs", "command", "dotted command name"),
    (
        "registry/command.rs",
        "command",
        "a registry command's own full name",
    ),
    (
        "socket/protocol.rs",
        "command",
        "dotted command name on the wire",
    ),
    (
        "registry/schema.rs",
        "command",
        "a registry command name as typed",
    ),
    (
        "commands/guide.rs",
        "command",
        "the guide's own static recipe text (`&'static str`): no recorded argument exists to redact; `StepOut` and `TopicBrief` are typed",
    ),
    (
        "commands/scripts_check.rs",
        "fix",
        "what to write in a Lua file instead (source text), not a command",
    ),
    (
        "commands/scripts.rs",
        "commands",
        "dotted names the script registered",
    ),
    (
        "commands/guide.rs",
        "commands",
        "command names as typed (`flows list`), not lines",
    ),
    (
        "commands/ca.rs",
        "commands",
        "static shell steps of `ca install`; no recorded argument, only the CA's own public path",
    ),
    (
        "commands/findings_repro.rs",
        "teapot",
        "the reproduction the user asked for: real values on purpose, empty with --output",
    ),
    (
        "commands/findings_repro.rs",
        "race",
        "the reproduction the user asked for, as `teapot`",
    ),
    (
        "commands/config.rs",
        "change_with",
        "the words of the command that changes a key (`scope add`), no arguments",
    ),
];

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `(field, type)` of each `pub name: type,` in `source`.
fn fields(source: &str) -> Vec<(String, String)> {
    source
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("pub ")?;
            let (name, ty) = rest.split_once(": ")?;
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                .then(|| (name.to_owned(), ty.trim_end_matches(',').to_owned()))
        })
        .collect()
}

fn is_text(ty: &str) -> bool {
    let mut inner = ty;
    while let Some(rest) = inner
        .strip_prefix("Option<")
        .or_else(|| inner.strip_prefix("Vec<"))
    {
        inner = rest;
    }
    ["String", "&'static str", "&str", "Cow<"]
        .iter()
        .any(|t| inner.starts_with(t))
}

/// The command slots in `source` that hold text and are not listed.
fn offenders(file: &str, source: &str) -> Vec<String> {
    let source = source.split("#[cfg(test)]").next().unwrap_or(source);
    fields(source)
        .into_iter()
        .filter(|(name, ty)| SLOT_NAMES.contains(&name.as_str()) && is_text(ty))
        .filter(|(name, _)| {
            !NOT_A_COMMAND_LINE
                .iter()
                .any(|(f, n, _)| file.ends_with(f) && n == name)
        })
        .map(|(name, ty)| format!("{file}: `{name}: {ty}`"))
        .collect()
}

#[test]
fn no_command_slot_is_a_string() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = Vec::new();
    files(&src, &mut all);
    let mut bad = Vec::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        let name = path
            .strip_prefix(&src)
            .expect("under src")
            .to_string_lossy()
            .into_owned();
        bad.extend(offenders(&name, &text));
    }
    assert!(
        bad.is_empty(),
        "a command slot must be a `CommandLine` (bn-3o32), or be listed in NOT_A_COMMAND_LINE with a reason:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_guard_sees_a_string_slot() {
    let seen = offenders(
        "commands/x.rs",
        "pub struct S {\n    pub overrides: Vec<String>,\n    pub fix: Option<String>,\n    pub ok: CommandLine,\n    pub next: Vec<Option<CommandLine>>,\n}\n",
    );
    assert_eq!(seen.len(), 2, "{seen:?}");
}

#[test]
fn every_listed_entry_still_names_a_text_field() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for (file, name, _) in NOT_A_COMMAND_LINE {
        let text = fs::read_to_string(src.join(file)).unwrap_or_else(|_| panic!("{file} exists"));
        let hit = fields(&text)
            .into_iter()
            .any(|(n, ty)| n == *name && is_text(&ty));
        assert!(
            hit,
            "{file} `{name}` is no longer a text field: drop it from the list"
        );
    }
}

/// bn-3o32: a value read from storage is untrusted until the current rules
/// have classed it. `CommandLine` must read a string through its own
/// `Deserialize` (never a derived one that takes the text as it stands), and
/// no slot may read through a `serde(with = ...)` or `deserialize_with`
/// function that would shadow it.
#[test]
fn a_command_line_read_from_storage_is_classed_again() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let envelope = fs::read_to_string(src.join("registry/envelope.rs")).expect("envelope");
    let at = envelope
        .find("pub struct CommandLine")
        .expect("the CommandLine type");
    let derive = envelope[..at]
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with("#[derive("))
        .expect("a derive");
    assert!(!derive.contains("Deserialize"), "derived: {derive}");
    assert!(
        envelope.contains("impl<'de> Deserialize<'de> for CommandLine")
            && envelope.contains("Self::untrusted(&text)"),
        "CommandLine must read its text through `untrusted`"
    );
    let mut all = Vec::new();
    files(&src, &mut all);
    let mut shadows = Vec::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        let text = text.split("#[cfg(test)]").next().unwrap_or(&text);
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let Some((name, ty)) = line
                .trim()
                .strip_prefix("pub ")
                .and_then(|r| r.split_once(": "))
            else {
                continue;
            };
            if !ty.contains("CommandLine") && !SLOT_NAMES.contains(&name) {
                continue;
            }
            let attrs = lines[..i].iter().rev().take_while(|l| {
                l.trim_start().starts_with("#[") || l.trim_start().starts_with("///")
            });
            for attr in attrs {
                if attr.contains("deserialize_with") || attr.contains("serde(with") {
                    shadows.push(format!("{}: {line}", path.display()));
                }
            }
        }
    }
    assert!(
        shadows.is_empty(),
        "a command slot reads through a custom function: {shadows:?}"
    );
}

#[test]
fn a_plain_string_read_back_is_never_a_runnable_line() {
    use teapot_api::registry::CommandLine;
    // A line an older teapot stored as text: a credential in a URL's
    // user information, a username alone in a later filter term, a secret
    // value under a neutral name, and text no command declares.
    for old in [
        "teapot scan start http://bob:M1pw-7c1d@h.test/a",
        "teapot scan start 'url:http://h.test/* or url:http://M2user-9f3b@p.test/*'",
        "teapot flows replay 7 --set query:ref=AKIAM3MARKQ7Z3X9W2V4",
        "teapot not-a-command --token M4token-1a2b",
    ] {
        let line: CommandLine =
            serde_json::from_value(serde_json::json!(old)).expect("a string reads");
        assert!(line.is_redacted(), "{old}: {line}");
        assert!(
            serde_json::to_value(&line).expect("json").is_null(),
            "{old}"
        );
        for m in [
            "M1pw-7c1d",
            "M2user-9f3b",
            "AKIAM3MARKQ7Z3X9W2V4",
            "M4token-1a2b",
        ] {
            assert!(!line.as_str().contains(m), "{old}: {line}");
        }
    }
    // What the current rules class unchanged stays a line.
    let kept: CommandLine =
        serde_json::from_value(serde_json::json!("teapot flows show 7")).expect("a string reads");
    assert!(!kept.is_redacted(), "{kept}");
}

/// bn-3o32: only a front end reading the engine's reply takes a command
/// line's text as it stands (`from_wire`, `reading_wire`). The engine reads
/// job rows, stored results and settings: it must never enter that scope, so
/// everything it reads is classed again by the current rules.
#[test]
fn the_engine_never_reads_a_command_line_as_it_stands() {
    let engine = Path::new(env!("CARGO_MANIFEST_DIR")).join("../teapot-engine/src");
    let mut all = Vec::new();
    files(&engine, &mut all);
    assert!(all.len() > 50, "the scan saw the engine sources");
    let mut found = Vec::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        if text.contains("registry::from_wire")
            || text.contains("registry::reading_wire")
            || text.contains("use teapot_api::registry::{from_wire")
        {
            found.push(path.display().to_string());
        }
    }
    assert!(
        found.is_empty(),
        "the engine reads in the wire scope: {found:?}"
    );
}

#[test]
fn a_plain_string_is_classed_again_unless_read_from_the_wire() {
    use teapot_api::registry::{CommandLine, from_wire};
    let old = serde_json::json!("teapot scan start http://bob:M5pw-8d2e@h.test/a");
    let stored: CommandLine = serde_json::from_value(old).expect("reads");
    assert!(stored.is_redacted() && !stored.as_str().contains("M5pw-8d2e"));
    // The engine's own reply says the same thing in the same words.
    let wired: CommandLine = from_wire(serde_json::json!("teapot flows show 7")).expect("reads");
    assert!(!wired.is_redacted());
}

/// bn-3o32: no `CommandLine` is built from or extended with an unrecorded
/// string. The ways to add text to a line take a literal (`with_tail`), another
/// line (`then`) or a recorded part (`reworded`, whose only source is
/// `Recorded`, made by a recording function).
#[test]
fn a_line_is_extended_only_with_literals_lines_or_recorded_parts() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/registry");
    let envelope = fs::read_to_string(src.join("envelope.rs")).expect("envelope");
    for signature in [
        "pub fn with_tail(mut self, tail: &'static str)",
        "pub fn then(mut self, tail: &Self)",
        "part: &super::redaction::Recorded,",
    ] {
        assert!(envelope.contains(signature), "{signature}");
    }
    // `Recorded` has constructors that record, never one from raw text.
    let redaction = fs::read_to_string(src.join("redaction.rs")).expect("redaction");
    let at = redaction.find("impl Recorded {").expect("the impl");
    let body = &redaction[at..];
    let body = &body[..body.find("\n}\n").expect("the impl ends")];
    let constructors: Vec<&str> = body
        .lines()
        .filter(|l| l.trim_start().starts_with("pub fn "))
        .collect();
    assert!(
        constructors
            .iter()
            .all(|l| l.contains("pub fn path(") || l.contains("(&self)")),
        "{constructors:?}"
    );
    // Callers of `reworded`: only the CLI's printed-project rule, with a
    // reference to the flag's recorded part.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut callers = Vec::new();
    for krate in fs::read_dir(&crates).expect("crates").flatten() {
        let mut all = Vec::new();
        let dir = krate.path().join("src");
        if dir.is_dir() {
            files(&dir, &mut all);
        }
        for path in all {
            let text = fs::read_to_string(&path).expect("read");
            for (i, line) in text.lines().enumerate() {
                if line.contains(".reworded(") {
                    callers.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
                }
            }
        }
    }
    assert!(!callers.is_empty(), "the scan saw the caller");
    for caller in &callers {
        assert!(
            caller.contains("teapot/src/printed.rs") && caller.contains(".reworded(&"),
            "an unrecorded part reaches a line: {caller}"
        );
    }
}

// ---- bn-td0z: the Lua boundary ---------------------------------------------------------

/// `(file suffix, field, why)`: a text field named as a command slot in the
/// Lua boundary that is not a printed command line. A new entry needs a
/// reason a reviewer can check.
const LUA_NOT_A_COMMAND_LINE: &[(&str, &str, &str)] = &[
    (
        "teapot-lua/src/ops.rs",
        "fix",
        "`OpError.fix` is the text of a line that was a `CommandLine`; the engine fills it only through `lua/ops/mod.rs::fix_text`, which drops a line recording changed (the test below)",
    ),
    (
        "teapot-lua/src/api/lead.rs",
        "follow_up",
        "a lead rule's follow-up TEMPLATE as the script author wrote it (`{flow}`, `{host}`, `{point}` shell-quoted); the engine stores it, and the lead is read back as a `CommandLine` (`leads` results), which classes it again by the command's declared arguments",
    ),
    (
        "teapot-engine/src/lua/health.rs",
        "fix",
        "a `&'static str` constant (`FIX_RELOAD`, `FIX_RESTART`): no argument in it",
    ),
    (
        "teapot-lua/src/lint/mod.rs",
        "fix",
        "a lint finding's replacement Lua source (`t.on(\"request\", ...)`), not a command",
    ),
];

/// The fields of the `struct` bodies in `source` (public or not), as
/// `(name, type)`; struct literals are not read.
fn struct_fields(source: &str) -> Vec<(String, String)> {
    let source = source.split("#[cfg(test)]").next().unwrap_or(source);
    let mut out = Vec::new();
    let mut inside = false;
    for line in source.lines() {
        let t = line.trim();
        if !inside {
            let head = t
                .strip_prefix("pub(crate) ")
                .or_else(|| t.strip_prefix("pub(super) "))
                .or_else(|| t.strip_prefix("pub "))
                .unwrap_or(t);
            inside = head.starts_with("struct ") && t.ends_with('{');
            continue;
        }
        if t == "}" {
            inside = false;
            continue;
        }
        let rest = t
            .strip_prefix("pub(crate) ")
            .or_else(|| t.strip_prefix("pub(super) "))
            .or_else(|| t.strip_prefix("pub "))
            .unwrap_or(t);
        if let Some((name, ty)) = rest.split_once(": ")
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            out.push((name.to_owned(), ty.trim_end_matches(',').to_owned()));
        }
    }
    out
}

/// bn-td0z: the structs a script reads an operation's result through (the
/// `teapot-lua` crate's op types and the engine's `lua` module) hold no
/// command slot as text, unless listed with a reason.
#[test]
fn no_lua_boundary_command_slot_is_a_string() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut all = Vec::new();
    files(&crates.join("teapot-lua/src"), &mut all);
    files(&crates.join("teapot-engine/src/lua"), &mut all);
    assert!(all.len() > 20, "the scan saw the Lua boundary");
    let mut bad = Vec::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        let name = path.to_string_lossy().into_owned();
        for (field, ty) in struct_fields(&text) {
            if SLOT_NAMES.contains(&field.as_str())
                && is_text(&ty)
                && !LUA_NOT_A_COMMAND_LINE
                    .iter()
                    .any(|(f, n, _)| name.ends_with(f) && *n == field)
            {
                bad.push(format!("{name}: `{field}: {ty}`"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "a command slot of the Lua boundary must be a `CommandLine`, or be listed in LUA_NOT_A_COMMAND_LINE with a reason (bn-td0z):\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_lua_guard_sees_a_string_slot_and_skips_literals() {
    let seen = struct_fields(
        "pub struct S {\n    pub fix: Option<String>,\n    next: Vec<String>,\n    pub ok: CommandLine,\n}\nfn f() -> S {\n    S {\n        fix: String::new(),\n    }\n}\n",
    );
    let slots = seen
        .iter()
        .filter(|(n, t)| SLOT_NAMES.contains(&n.as_str()) && is_text(t))
        .count();
    assert_eq!(slots, 2, "{seen:?}");
}

#[test]
fn every_listed_lua_entry_still_names_a_text_field() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for (file, name, _) in LUA_NOT_A_COMMAND_LINE {
        let text =
            fs::read_to_string(crates.join(file)).unwrap_or_else(|_| panic!("{file} exists"));
        assert!(
            struct_fields(&text)
                .into_iter()
                .any(|(n, ty)| n == *name && is_text(&ty)),
            "{file} `{name}` is no longer a text field: drop it from the list"
        );
    }
}

/// bn-td0z: what the engine puts into a script's `OpError.fix` is a line
/// recording left as it was: every non-`None` `fix:` of the engine's Lua ops
/// goes through `fix_text`, and nothing there reads a command error's `fix()`
/// text directly.
#[test]
fn the_engine_fills_a_script_error_fix_only_through_fix_text() {
    let ops = Path::new(env!("CARGO_MANIFEST_DIR")).join("../teapot-engine/src/lua/ops");
    let mut all = Vec::new();
    files(&ops, &mut all);
    let mut seen_use = false;
    let mut bad = Vec::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        let text = text.split("#[cfg(test)]").next().unwrap_or(&text);
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            let at = format!("{}:{}: {t}", path.display(), i + 1);
            if t.contains(".fix()") {
                bad.push(at.clone());
            }
            if let Some(value) = t.strip_prefix("fix: ") {
                if value.starts_with("super::fix_text(") {
                    seen_use = true;
                } else if !value.starts_with("None") && !value.starts_with("fix,") {
                    bad.push(at);
                }
            }
        }
    }
    assert!(seen_use, "the scan saw `fix_text` used");
    assert!(
        bad.is_empty(),
        "a script error's fix is not made by `fix_text`: {bad:#?}"
    );
}
