//! bn-2phr: no engine code outside [`super::replay_source`] takes a stored
//! flow's request by value.
//!
//! A new send from a stored flow must start from `replay_source`, which
//! strips a clearance flow's captured cookie and browser identity. The
//! request field cannot be hidden from the rest of the engine (it is read
//! for display, analysis and export), so this test reads the engine's own
//! source instead: a `flow.request.clone()` or a move of `flow.request`
//! (also `snapshot.flow.request`, `main_flow.request`) is refused outside
//! the allowed sites. Borrowing it (`&flow.request`) to read is fine.
//!
//! The guard knows the binding by its name (`flow`, `*_flow`), which is
//! what the engine calls a stored flow. A stored flow bound to another name
//! is not seen here; the command tests in
//! `crates/teapot/tests/cli/replay_source_clearance.rs` check the wire for
//! every command that sends from a stored flow.

use std::path::Path;

/// Where a stored flow's request may be taken by value, and why.
const ALLOWED: &[(&str, &str)] = &[(
    "replay/mod.rs",
    // The one function every new send from a stored flow starts from.
    "let mut source = flow.request.clone();",
)];

/// True when `text[..at]` ends a binding that names a stored flow: `flow`,
/// `x.flow` or `*_flow`, as a whole identifier.
fn names_a_flow(before: &str) -> bool {
    let ident_start = before
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let ident = &before[ident_start..];
    ident == "flow" || ident.ends_with("_flow")
}

/// The by-value uses of a stored flow's `request` in `code`: one line each.
fn by_value_uses(code: &str) -> Vec<String> {
    const FIELD: &str = ".request";
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(pos) = code[from..].find(FIELD) {
        let at = from + pos;
        let end = at + FIELD.len();
        from = end;
        // `.request` as a whole field name (not `.request_sent`, `.requests`).
        if code[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let before = &code[..at];
        if !names_a_flow(before) {
            continue;
        }
        let line_start = before.rfind('\n').map_or(0, |i| i + 1);
        let line_end = code[at..].find('\n').map_or(code.len(), |i| at + i);
        let line = code[line_start..line_end].trim();
        if line.starts_with("//") {
            continue;
        }
        let rest = code[end..].trim_start();
        let cloned = rest.starts_with(".clone()");
        // A move: the expression ends here (the next character on any line
        // ends it), and it is not borrowed.
        let ident_start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .map_or(0, |i| i + 1);
        let prefix = before[..ident_start].trim_end();
        let borrowed = prefix.ends_with('&') || prefix.ends_with("&mut");
        let moved = !borrowed && rest.starts_with([',', ';', ')', '}']);
        if cloned || moved {
            found.push(line.to_owned());
        }
    }
    found
}

/// `text` up to its inline test module (`#[cfg(test)] mod tests {`): test
/// modules may build whatever they like. A `#[cfg(test)] mod name;` line
/// does not end the code.
fn without_test_module(text: &str) -> &str {
    const ATTR: &str = "#[cfg(test)]";
    let mut from = 0;
    while let Some(pos) = text[from..].find(ATTR) {
        let at = from + pos;
        from = at + ATTR.len();
        let mut rest = text[from..].trim_start();
        while rest.starts_with("#[") {
            rest = rest.split_once('\n').map_or("", |(_, r)| r).trim_start();
        }
        let item = rest.split_once('\n').map_or(rest, |(line, _)| line);
        if item.starts_with("mod ") && item.contains('{') {
            return &text[..at];
        }
    }
    text
}

/// The engine's non-test source files, relative to `src`.
fn sources(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "tests") {
                    stack.push(path);
                }
                continue;
            }
            let name = path
                .file_name()
                .map_or_default(|n| n.to_string_lossy().into_owned());
            if path.extension().is_none_or(|e| e != "rs")
                || name == "tests.rs"
                || name.ends_with("_tests.rs")
            {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .expect("under src")
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path).expect("read source");
            out.push((rel, without_test_module(&text).to_owned()));
        }
    }
    out
}

#[test]
fn a_stored_flows_request_is_taken_by_value_only_in_replay_source() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut allowed_seen = 0;
    for (rel, code) in sources(&root) {
        for line in by_value_uses(&code) {
            if ALLOWED.iter().any(|(f, l)| *f == rel && *l == line) {
                allowed_seen += 1;
            } else {
                found.push(format!("{rel}: {line}"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a send from a stored flow starts from crate::replay::replay_source, not from its request: {found:#?}"
    );
    assert_eq!(allowed_seen, ALLOWED.len(), "an allowed site moved");
}

#[test]
fn the_guard_sees_clones_and_moves_and_not_borrows() {
    let seen = by_value_uses(
        "let a = flow.request.clone();\n\
         let b = snapshot.flow.request.clone();\n\
         push(Target { request: flow.request, body });\n\
         send_of(id, main_flow.request, body);\n\
         let c = Input::from_request(d, &flow.request, &[]);\n\
         let e = &mut flow.request;\n\
         let m = flow.request\n    .line\n    .as_ref();\n\
         let s = flow.request_sent.clone();\n\
         let o = active.request.clone();\n\
         // a comment: flow.request.clone()\n",
    );
    assert_eq!(
        seen,
        [
            "let a = flow.request.clone();",
            "let b = snapshot.flow.request.clone();",
            "push(Target { request: flow.request, body });",
            "send_of(id, main_flow.request, body);",
        ]
    );
}

/// bn-gg6g: where the engine may build a `FlowSnapshot` (what a script
/// reads a flow through) itself: only in [`super::script_snapshot`], which
/// withholds the request's clearance identity by its provenance. Stored and
/// live flows alike go through it.
const SNAPSHOT_SITES: &[(&str, &str)] = &[("replay/mod.rs", "teapot_lua::handoff::FlowSnapshot {")];

/// bn-gg6g: every call of `script_snapshot`, per file, and where the
/// clearance fact (the flow's provenance) it withholds by comes from. A new
/// caller is added here with that reason, checked in the code.
const SNAPSHOT_CALLERS: &[(&str, usize, &str)] = &[
    // `t.flows.list` and `t.flows.get`: the stored provenance (also a
    // scan's `ctx.flow`, which `commands/scan.rs` reads through `get`).
    ("lua/ops/flows.rs", 2, "stored provenance"),
    // Passive checks and lead rules: the stored provenance.
    ("checks/passive.rs", 1, "stored provenance"),
    // The flow `t.http.send` returns: `clearance` when the hop had one,
    // the rule the replay client stores.
    ("lua/ops/http.rs", 1, "hop.clearance"),
    // Request hooks: `RequestEdit::clearance_provenance` (the clearance
    // stage marks the edit; it is a finalizer, after these hooks). Response
    // hooks: `ResponseEdit::provenance`, the exchange's policy, which is
    // `clearance-sent` once the finalizer applied a clearance.
    ("lua/stage.rs", 2, "the edit's clearance fact"),
    // `flow_error` and `websocket_message`: the exchange's policy
    // (`Exchange::provenance`, `Upgrade::provenance`); `tls_connect`:
    // `relayed`, its request is the `CONNECT`, which no finalizer touches.
    ("lua/events.rs", 2, "the exchange's policy"),
    // A `--macro` scan's step: built by the runner before anything is sent,
    // `originated`.
    ("scan/fresh.rs", 1, "originated, nothing sent"),
];

/// The lines of `code` that build a `FlowSnapshot` (a struct literal, not
/// a type in a signature).
fn snapshot_literals(code: &str) -> Vec<String> {
    const LITERAL: &str = "FlowSnapshot {";
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(pos) = code[from..].find(LITERAL) {
        let at = from + pos;
        from = at + LITERAL.len();
        let before = &code[..at];
        let line_start = before.rfind('\n').map_or(0, |i| i + 1);
        let line_end = code[at..].find('\n').map_or(code.len(), |i| at + i);
        let line = code[line_start..line_end].trim();
        if line.starts_with("//") || line.starts_with("pub struct") {
            continue;
        }
        let path_start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
            .map_or(0, |i| i + 1);
        // `-> FlowSnapshot {` is a function's return type.
        if before[..path_start].trim_end().ends_with("->") {
            continue;
        }
        found.push(line.to_owned());
    }
    found
}

#[test]
fn a_script_sees_a_flow_only_through_script_snapshot() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found: Vec<(String, String)> = Vec::new();
    for (rel, code) in sources(&root) {
        for line in snapshot_literals(&code) {
            found.push((rel.clone(), line));
        }
    }
    found.sort();
    let mut allowed: Vec<(String, String)> = SNAPSHOT_SITES
        .iter()
        .map(|(f, l)| ((*f).to_owned(), (*l).to_owned()))
        .collect();
    allowed.sort();
    assert_eq!(
        found, allowed,
        "every flow reaches a script through crate::replay::script_snapshot"
    );
}

#[test]
fn every_script_snapshot_caller_is_listed_with_its_clearance_fact() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found: Vec<(String, usize)> = Vec::new();
    for (rel, code) in sources(&root) {
        let calls = code
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .filter(|l| l.contains("script_snapshot(") && !l.contains("fn script_snapshot("))
            .count();
        if calls > 0 {
            found.push((rel, calls));
        }
    }
    found.sort();
    let mut listed: Vec<(String, usize)> = SNAPSHOT_CALLERS
        .iter()
        .map(|(f, n, _)| ((*f).to_owned(), *n))
        .collect();
    listed.sort();
    assert_eq!(
        found, listed,
        "a new caller of crate::replay::script_snapshot belongs in SNAPSHOT_CALLERS, \
         with where the provenance it withholds by comes from"
    );
}

#[test]
fn the_snapshot_guard_sees_literals_and_not_types() {
    let seen = snapshot_literals(
        "fn a() -> FlowSnapshot {\n\
         FlowSnapshot {\n\
         let s = Arc::new(FlowSnapshot {\n\
         fn b(x: u8) -> teapot_lua::handoff::FlowSnapshot {\n\
         teapot_lua::handoff::FlowSnapshot {\n\
         // FlowSnapshot { in a comment\n\
         let t: FlowSnapshot = *snapshot;\n",
    );
    assert_eq!(
        seen,
        [
            "FlowSnapshot {",
            "let s = Arc::new(FlowSnapshot {",
            "teapot_lua::handoff::FlowSnapshot {",
        ]
    );
}
