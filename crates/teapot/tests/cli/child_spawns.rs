//! bn-3mc2: a child of an engine must not inherit the engine's markers
//! (`TEAPOT_ENGINE_LOG`, `TEAPOT_DETACHED`, `TEAPOT_STARTED_BY_TUI`) or its
//! lock-bearing standard input. `teapot_core::child` is the one place that
//! says so; this fails on a file of the product that starts a process
//! (`std::process::Command::new`) at more places than it has sites that go
//! through that module or say, with an `engine-child:` comment, why they do
//! not.
//!
//! bn-rjsa0: nor may it inherit a descriptor teapot inherited. Every start
//! also goes through `teapot_core::child::no_inherited_fds`, or says why not
//! with an `inherited-fds:` comment. That module is also the one place that
//! may allow `unsafe_code`.
//!
//! bn-11alw: the check is per start, not a count per file. Each
//! `Command::new(` in the code of a file (test items are skipped one by
//! one: an item under `#[cfg(test)]`, not the rest of the file) must itself
//! be covered: the call that covers it is in its own statement, or is
//! applied to the variable it is bound to later in the same block, or a
//! comment block directly above its statement (or inside it) gives the
//! reason. A covered start elsewhere in the file counts for nothing. The
//! behaviour of each site is tested where it is (`teapot_core::child`, the
//! process tests `a_child_of_a_detached_engine_...` in `proxy_mode.rs`, and
//! `no_ssh_master_or_engine_keeps_a_descriptor_teapot_inherited` in
//! `m6_5_remote.rs`).

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            // Tests, benches and the build's own files start processes as
            // they like.
            if !matches!(name.as_ref(), "target" | "tests" | "benches") && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && name != "build.rs" {
            out.push(path);
        }
    }
}

/// One place the code starts a process.
#[derive(Debug, PartialEq, Eq)]
struct Site {
    /// 1-based line of `Command::new(`.
    line: usize,
    /// Covered for the engine's markers: `plain_child`,
    /// `without_engine_markers`, or an `engine-child:` note.
    markers: bool,
    /// Covered for inherited descriptors: `no_inherited_fds`, or an
    /// `inherited-fds:` note.
    fds: bool,
}

const fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn blank(m: &mut [u8], from: usize, to: usize) {
    let to = to.min(m.len());
    for c in &mut m[from..to] {
        if *c != b'\n' {
            *c = b' ';
        }
    }
}

/// The end of the block comment that starts at `from`.
fn block_comment_end(b: &[u8], from: usize) -> usize {
    let mut depth = 0;
    let mut j = from;
    while j < b.len() {
        if b[j..].starts_with(b"/*") {
            depth += 1;
            j += 2;
        } else if b[j..].starts_with(b"*/") {
            depth -= 1;
            j += 2;
            if depth == 0 {
                break;
            }
        } else {
            j += 1;
        }
    }
    j
}

/// The end of the raw string that starts at `i` (`r"`, `r#"`, `br"`), if one
/// does.
fn raw_string_end(b: &[u8], i: usize) -> Option<usize> {
    if b[i] != b'r' {
        return None;
    }
    let prefixed = i > 0 && b[i - 1] == b'b';
    let before = if prefixed {
        i.checked_sub(2)
    } else {
        i.checked_sub(1)
    };
    if before.is_some_and(|k| is_ident(b[k])) {
        return None;
    }
    let hashes = b[i + 1..].iter().take_while(|&&c| c == b'#').count();
    if b.get(i + 1 + hashes) != Some(&b'"') {
        return None;
    }
    let mut close = vec![b'"'];
    close.extend(std::iter::repeat_n(b'#', hashes));
    let from = i + 2 + hashes;
    Some(
        b[from..]
            .windows(close.len())
            .position(|w| w == close)
            .map_or(b.len(), |n| from + n + close.len()),
    )
}

/// The end of the character literal that starts at `i`; `None` for a
/// lifetime.
fn char_literal_end(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i + 1) == Some(&b'\\') {
        b[i + 2..]
            .iter()
            .position(|&c| c == b'\'')
            .map(|n| i + 2 + n + 1)
    } else if b.get(i + 2) == Some(&b'\'') {
        Some(i + 3)
    } else if b.get(i + 1).is_some_and(|c| *c >= 0x80) {
        b[i + 1..]
            .iter()
            .take(6)
            .position(|&c| c == b'\'')
            .map(|n| i + 1 + n + 1)
    } else {
        None
    }
}

/// `text` with every comment, string and character literal blanked (line
/// ends kept, so offsets and lines stay), and every byte outside ASCII.
fn mask(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut m = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        let end = if b[i..].starts_with(b"//") {
            Some(
                b[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(b.len(), |n| i + n),
            )
        } else if b[i..].starts_with(b"/*") {
            Some(block_comment_end(b, i))
        } else if let Some(end) = raw_string_end(b, i) {
            Some(end)
        } else if b[i] == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            Some(j + 1)
        } else if b[i] == b'\'' {
            char_literal_end(b, i)
        } else {
            None
        };
        match end {
            Some(end) => {
                blank(&mut m, i, end);
                i = end;
            }
            None => i += 1,
        }
    }
    for c in &mut m {
        if *c >= 0x80 {
            *c = b' ';
        }
    }
    m
}

/// The offset after the item that starts at `from` (more attributes first):
/// its `{..}` body, or its `;`.
fn item_end(m: &[u8], mut from: usize) -> usize {
    loop {
        while m.get(from).is_some_and(u8::is_ascii_whitespace) {
            from += 1;
        }
        if m[from..].starts_with(b"#[") {
            from += m[from..]
                .iter()
                .position(|&c| c == b']')
                .map_or(m.len() - from, |n| n + 1);
        } else {
            break;
        }
    }
    let mut paren = 0usize;
    let mut j = from;
    while j < m.len() {
        match m[j] {
            b'(' | b'[' => paren += 1,
            b')' | b']' => paren = paren.saturating_sub(1),
            b';' if paren == 0 => return j + 1,
            b'{' if paren == 0 => return group_end(m, j),
            _ => {}
        }
        j += 1;
    }
    m.len()
}

/// The offset after the `{` group that opens at `open`.
fn group_end(m: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (k, &c) in m.iter().enumerate().skip(open) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return k + 1;
                }
            }
            _ => {}
        }
    }
    m.len()
}

/// `m` with each item under `#[cfg(test)]` blanked, and all of it for a file
/// that is `#![cfg(test)]`. The rest of the file stays.
fn without_test_items(mut m: Vec<u8>) -> Vec<u8> {
    let mut i = 0;
    while let Some(n) = m[i..].windows(2).position(|w| w == b"#[" || w == b"#!") {
        let at = i + n;
        let inner = m[at + 1] == b'!';
        let open = if inner { at + 2 } else { at + 1 };
        let Some(close) = m[open..].iter().position(|&c| c == b']').map(|n| open + n) else {
            break;
        };
        let attr: String = m[open + 1..close]
            .iter()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|&c| char::from(c))
            .collect();
        if attr == "cfg(test)" {
            let end = if inner {
                m.len()
            } else {
                item_end(&m, close + 1)
            };
            blank(&mut m, at, end);
            i = end;
        } else {
            i = close + 1;
        }
    }
    m
}

/// The identifier that ends `code[..end]`, and where it starts.
fn ident_before(code: &str, end: usize) -> (&str, usize) {
    let b = code.as_bytes();
    let mut start = end;
    while start > 0 && is_ident(b[start - 1]) {
        start -= 1;
    }
    (&code[start..end], start)
}

/// The statements of the (masked) code that start with `keyword`, up to
/// their `;`.
fn statements_with<'a>(code: &'a str, keyword: &str) -> Vec<&'a str> {
    let b = code.as_bytes();
    code.match_indices(keyword)
        .filter(|(at, _)| (*at == 0 || !is_ident(b[at - 1])) && !is_ident(b[at + keyword.len()]))
        .filter_map(|(at, _)| code[at..].split_once(';').map(|(s, _)| s))
        .collect()
}

/// One leaf of a `use` tree: the full path it imports, and the name it
/// binds (`*` for a glob).
#[derive(Debug, PartialEq, Eq)]
struct Leaf {
    path: Vec<String>,
    name: String,
}

/// The tokens of a `use` statement: identifiers, `::`, `{`, `}`, `,`, `*`.
fn use_tokens(statement: &str) -> Vec<String> {
    let b = statement.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if is_ident(b[i]) {
            let from = i;
            while i < b.len() && is_ident(b[i]) {
                i += 1;
            }
            out.push(statement[from..i].to_owned());
        } else if b[i..].starts_with(b"::") {
            out.push("::".to_owned());
            i += 2;
        } else {
            if matches!(b[i], b'{' | b'}' | b',' | b'*') {
                out.push(char::from(b[i]).to_string());
            }
            i += 1;
        }
    }
    out
}

/// One tree of a `use` (a path, a group, or a glob) under `prefix`, from
/// token `*i`; its leaves go to `out`. Groups nest to any depth.
fn use_tree(tokens: &[String], i: &mut usize, prefix: &[String], out: &mut Vec<Leaf>) {
    let mut path = prefix.to_vec();
    loop {
        let Some(token) = tokens.get(*i) else { return };
        match token.as_str() {
            "::" => *i += 1,
            "{" => {
                *i += 1;
                loop {
                    let before = *i;
                    use_tree(tokens, i, &path, out);
                    match tokens.get(*i).map(String::as_str) {
                        Some(",") => *i += 1,
                        Some("}") => {
                            *i += 1;
                            return;
                        }
                        _ if *i == before => return,
                        None => return,
                        _ => {}
                    }
                }
            }
            "*" => {
                *i += 1;
                out.push(Leaf {
                    path,
                    name: "*".to_owned(),
                });
                return;
            }
            "}" | "," => return,
            ident => {
                *i += 1;
                if ident != "self" {
                    path.push(ident.to_owned());
                }
                if tokens.get(*i).map(String::as_str) == Some("::") {
                    continue;
                }
                let mut name = path.last().cloned().unwrap_or_default();
                if tokens.get(*i).map(String::as_str) == Some("as") {
                    *i += 1;
                    if let Some(alias) = tokens.get(*i) {
                        name.clone_from(alias);
                        *i += 1;
                    }
                }
                out.push(Leaf { path, name });
                return;
            }
        }
    }
}

/// Every leaf of every `use` of the (masked) code.
fn use_leaves(code: &str) -> Vec<Leaf> {
    let mut out = Vec::new();
    for statement in statements_with(code, "use") {
        let tokens = use_tokens(statement);
        let mut i = 1; // after `use`
        while i < tokens.len() {
            let before = i;
            use_tree(&tokens, &mut i, &[], &mut out);
            if i == before {
                i += 1;
            }
        }
    }
    out
}

/// Whether the leaf imports from clap.
fn is_clap(leaf: &Leaf) -> bool {
    leaf.path.first().is_some_and(|s| s == "clap")
}

/// The names `Command` has in the (masked) code, other than clap's: every
/// leaf `..::Command as NAME` that is not clap's, and every
/// `type NAME = ..Command;` that is not.
fn command_aliases(code: &str) -> Vec<String> {
    let mut out: Vec<String> = use_leaves(code)
        .into_iter()
        .filter(|l| {
            !is_clap(l) && l.path.last().is_some_and(|s| s == "Command") && l.name != "Command"
        })
        .map(|l| l.name)
        .collect();
    for statement in statements_with(code, "type") {
        if statement.contains("clap") {
            continue;
        }
        if let Some((name, target)) = statement.trim_start()["type".len()..].split_once('=')
            && target.trim_end().ends_with("Command")
        {
            out.push(name.trim().to_owned());
        }
    }
    out
}

/// Whether a bare `Command` in the (masked) code is clap's: the file
/// imports clap's and no process one.
fn bare_command_is_clap(code: &str) -> bool {
    let leaves = use_leaves(code);
    let names = |l: &&Leaf| l.name == "Command" || l.name == "*";
    let clap = leaves.iter().filter(names).any(is_clap);
    let process = leaves.iter().filter(names).any(|l| !is_clap(l));
    clap && !process
}

/// The full path of the real helper `n`.
const fn real_of(n: &str) -> [&str; 3] {
    ["teapot_core", "child", n]
}

/// The names that stand for the real helpers of `teapot_core::child` in a
/// file (bn-11alw, th-2s16vf): a call counts only when it resolves to the
/// real one. Source reading only: no macros, no other file.
struct Resolver<'a> {
    code: &'a str,
    leaves: Vec<Leaf>,
}

impl<'a> Resolver<'a> {
    fn new(code: &'a str) -> Self {
        Self {
            code,
            leaves: use_leaves(code),
        }
    }

    /// Whether the file defines a `fn` called `name`, at any nesting.
    fn defines(&self, name: &str) -> bool {
        let b = self.code.as_bytes();
        self.code.match_indices(name).any(|(at, _)| {
            (at == 0 || !is_ident(b[at - 1]))
                && !b.get(at + name.len()).is_some_and(|c| is_ident(*c))
                && ident_before(self.code[..at].trim_end(), self.code[..at].trim_end().len()).0
                    == "fn"
        })
    }

    fn real_path(leaf: &Leaf, expected: &[&str]) -> bool {
        leaf.path
            .iter()
            .map(String::as_str)
            .eq(expected.iter().copied())
    }

    /// Whether `name`, called as `prefix::name(`, is the real helper.
    fn real(&self, name: &str, prefix: &[String]) -> bool {
        if self.defines(name) {
            return false;
        }
        let bound_elsewhere = |bound: &str, expected: &[&str]| {
            self.leaves
                .iter()
                .any(|l| l.name == bound && !Self::real_path(l, expected))
        };
        let imported = |bound: &str, expected: &[&str]| {
            self.leaves
                .iter()
                .any(|l| l.name == bound && Self::real_path(l, expected))
        };
        match prefix {
            [] => imported(name, &real_of(name)) && !bound_elsewhere(name, &real_of(name)),
            [a, b] if a == "teapot_core" && b == "child" => !bound_elsewhere(name, &real_of(name)),
            [a] if a == "child" => {
                imported("child", &["teapot_core", "child"])
                    && !bound_elsewhere("child", &["teapot_core", "child"])
                    && !bound_elsewhere(name, &real_of(name))
            }
            _ => false,
        }
    }
}

/// The segments of the path that ends at `end` (`a::b::` before it), in
/// order, and where the path starts.
fn path_before(code: &str, mut end: usize) -> (Vec<String>, usize) {
    let mut segments = Vec::new();
    while let Some(path) = code[..end].trim_end().strip_suffix("::") {
        let path = path.trim_end();
        let (segment, start) = ident_before(path, path.len());
        if segment.is_empty() {
            break;
        }
        segments.push(segment.to_owned());
        end = start;
    }
    segments.reverse();
    (segments, end)
}

/// The offset of the first call in `code` of one of `calls` that is the real
/// helper, whose first argument is `var`: `name(&mut var`, `name(&var` or
/// `name(var`.
fn applied_at(code: &str, calls: &[&str], var: &str, real: &Resolver) -> Option<usize> {
    let b = code.as_bytes();
    calls
        .iter()
        .flat_map(|call| {
            let open = format!("{call}(");
            code.match_indices(&open)
                .filter(|(at, _)| {
                    let arg = code[at + open.len()..].trim_start();
                    let arg = arg.strip_prefix('&').unwrap_or(arg).trim_start();
                    let arg = arg.strip_prefix("mut ").unwrap_or(arg).trim_start();
                    (*at == 0 || !is_ident(b[at - 1]))
                        && real.real(call, &path_before(code, *at).0)
                        && arg
                            .strip_prefix(var)
                            .is_some_and(|rest| !rest.bytes().next().is_some_and(is_ident))
                })
                .map(|(at, _)| at)
                .collect::<Vec<_>>()
        })
        .min()
}

/// The offset in `code` where the command `var` first runs or is handed on:
/// `var.spawn(`, `.status(`, `.output(`, or `var` as an argument to a call
/// that is none of `helpers`.
fn first_run(code: &str, helpers: &[&str], var: &str) -> usize {
    let b = code.as_bytes();
    for (at, _) in code.match_indices(var) {
        if (at > 0 && is_ident(b[at - 1])) || b.get(at + var.len()).is_some_and(|c| is_ident(*c)) {
            continue;
        }
        let after = code[at + var.len()..].trim_start();
        let runs = [".spawn", ".status", ".output"]
            .iter()
            .any(|m| after.starts_with(m));
        // As an argument: `name(&mut var`, `name(var`.
        let before = code[..at].trim_end();
        let before = before.strip_suffix("mut").map_or(before, str::trim_end);
        let before = before.strip_suffix('&').map_or(before, str::trim_end);
        let handed = before.strip_suffix('(').is_some_and(|callee| {
            let (name, _) = ident_before(callee.trim_end(), callee.trim_end().len());
            !name.is_empty() && !helpers.contains(&name)
        });
        if runs || handed {
            return at;
        }
    }
    code.len()
}

const MARKER_CALLS: [&str; 2] = ["plain_child", "without_engine_markers"];
const FD_CALLS: [&str; 1] = ["no_inherited_fds"];
const HELPERS: [&str; 3] = ["plain_child", "without_engine_markers", "no_inherited_fds"];

/// The statement around `at`: from after the last `;`, `{` or `}` before it
/// (outside the groups that close before `at`) to the `;` or the closer of
/// its block.
const fn statement_around(m: &[u8], at: usize) -> (usize, usize) {
    let mut start = at;
    let mut depth = 0usize;
    while start > 0 {
        match m[start - 1] {
            b')' | b']' => depth += 1,
            b'(' | b'[' => depth = depth.saturating_sub(1),
            b';' | b'{' | b'}' if depth == 0 => break,
            _ => {}
        }
        start -= 1;
    }
    (start, block_or_statement_end(m, at, true))
}

/// The offset of the `;` that ends the statement `from` is in (when
/// `statement`), or of the `}` that closes the block it is in.
const fn block_or_statement_end(m: &[u8], from: usize, statement: bool) -> usize {
    let mut end = from;
    let mut depth = 0usize;
    while end < m.len() {
        match m[end] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => break,
            b')' | b']' | b'}' => depth -= 1,
            b';' if depth == 0 && statement => break,
            _ => {}
        }
        end += 1;
    }
    end
}

/// The offsets of every `NAME::new(` of the (masked) code that starts a
/// process: `Command` under any path (`std::process::`, an alias of the
/// module) unless the path is clap's, and a rename of `Command`.
fn start_offsets(code: &str) -> Vec<usize> {
    let aliases = command_aliases(code);
    let clap_bare = bare_command_is_clap(code);
    code.match_indices("new")
        .filter_map(|(at, _)| {
            // `NAME :: new (`, blanks (and masked comments) allowed.
            if code.as_bytes().get(at + 3).is_some_and(|c| is_ident(*c))
                || !code[at + 3..].trim_start().starts_with('(')
            {
                return None;
            }
            let before = code[..at].trim_end().strip_suffix("::")?.trim_end();
            let (name, start) = ident_before(before, before.len());
            let named = name == "Command" || aliases.iter().any(|a| a == name);
            if !named {
                return None;
            }
            let path = code[..start].trim_end().strip_suffix("::");
            match path {
                Some(path) if ident_before(path.trim_end(), path.trim_end().len()).0 == "clap" => {
                    return None;
                }
                None if name == "Command" && clap_bare => return None,
                _ => {}
            }
            Some(start)
        })
        .collect()
}

/// The helpers of `names` that wrap the start at `at` directly: the start
/// is, with only `&`, `&mut` and other helpers' calls between, the argument
/// of `helper(`, and each is the real one. A helper elsewhere in the
/// statement is not it.
fn wrapping_helpers<'a>(code: &str, at: usize, names: &[&'a str], real: &Resolver) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut end = path_before(code, at).1;
    loop {
        let head = code[..end].trim_end();
        if let Some(rest) = head.strip_suffix('&') {
            end = rest.len();
        } else if head.ends_with("mut")
            && !head[..head.len() - 3]
                .bytes()
                .next_back()
                .is_some_and(is_ident)
        {
            end = head.len() - 3;
        } else if let Some(call) = head.strip_suffix('(') {
            let call = call.trim_end();
            let (name, start) = ident_before(call, call.len());
            let (prefix, path_start) = path_before(code, start);
            match names.iter().find(|n| **n == name) {
                Some(n) if real.real(name, &prefix) => found.push(*n),
                // A helper's name that is not the real one covers nothing,
                // but it does not hide a real one around it.
                Some(_) => {}
                None => return found,
            }
            end = path_start;
        } else {
            return found;
        }
    }
}

/// The places `text` starts a process, outside its test items, and what
/// covers each.
fn sites(text: &str) -> Vec<Site> {
    let code = String::from_utf8(without_test_items(mask(text))).expect("ASCII");
    let m = code.as_bytes();
    let starts_at = start_offsets(&code);
    let resolver = Resolver::new(&code);
    let lines: Vec<&str> = text.lines().collect();
    let line_of = |offset: usize| code[..offset].matches('\n').count();
    let mut out = Vec::new();
    for &at in &starts_at {
        let (start, end) = statement_around(m, at);
        // The helpers count only when they wrap this very start (before it,
        // so a call after `spawn` covers nothing), not when they are
        // elsewhere in the statement.
        let wrapped = wrapping_helpers(&code, at, &HELPERS, &resolver);
        let before = |names: &[&str]| names.iter().any(|n| wrapped.contains(n));
        // The variable the start is bound to, and the rest of its block.
        let statement = &code[start..end];
        let head = statement.trim_start();
        let head = head.strip_prefix("let ").map_or(head, str::trim_start);
        let head = head.strip_prefix("mut ").unwrap_or(head).trim_start();
        let name: String = head
            .bytes()
            .take_while(|&c| is_ident(c))
            .map(char::from)
            .collect();
        let after = head[name.len()..].trim_start();
        let bound = !name.is_empty() && after.starts_with(['=', ':']) && !after.starts_with("==");
        let later = &code[end..block_or_statement_end(m, end, false)];
        let on_var = |calls: &[&str]| {
            bound
                && applied_at(later, calls, &name, &resolver)
                    .is_some_and(|at| at < first_run(later, &HELPERS, &name))
        };
        // The comment block directly above the statement, and the comments
        // inside it.
        let first = line_of(start + (statement.len() - statement.trim_start().len()));
        let mut above = first;
        while above > 0
            && lines
                .get(above - 1)
                .is_some_and(|l| l.trim_start().starts_with("//"))
        {
            above -= 1;
        }
        let notes: Vec<&str> = lines
            .iter()
            .take(line_of(end) + 1)
            .skip(above)
            .filter_map(|l| l.trim_start().strip_prefix("//"))
            .map(str::trim_start)
            .collect();
        let has_note = |prefix: &str| notes.iter().any(|n| n.starts_with(prefix));
        out.push(Site {
            line: line_of(at) + 1,
            markers: has_note("engine-child:") || before(&MARKER_CALLS) || on_var(&MARKER_CALLS),
            fds: has_note("inherited-fds:") || before(&FD_CALLS) || on_var(&FD_CALLS),
        });
    }
    out
}

#[test]
fn every_process_the_product_starts_goes_through_the_child_module_or_says_why_not() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 100, "the walk found only {}", files.len());
    let mut bad = Vec::new();
    let mut total = 0;
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .into_owned();
        // The module itself, and the test helpers whose children are the
        // tests' own.
        if rel.ends_with("teapot-core/src/child.rs")
            || rel.contains("teapot-test-support/")
            || rel.contains("teapot-lab/")
            || rel.contains("teapot-testbed/")
            || rel.ends_with("teapot-engine/src/test_owner.rs")
        {
            continue;
        }
        let text = fs::read_to_string(&file).expect("read");
        for site in sites(&text) {
            total += 1;
            let at = format!("{rel}:{}", site.line);
            if !site.markers {
                bad.push(format!(
                    "{at}: this start does not go through `teapot_core::child::plain_child` or `without_engine_markers`, and no `engine-child:` note is above it"
                ));
            }
            if !site.fds {
                bad.push(format!(
                    "{at}: this start does not go through `teapot_core::child::no_inherited_fds`, and no `inherited-fds:` note is above it"
                ));
            }
        }
    }
    assert!(total >= 10, "the guard found only {total} process starts");
    assert!(
        bad.is_empty(),
        "start a child with `teapot_core::child::plain_child` or `without_engine_markers` \
         (bn-3mc2), or say why not in a `// engine-child: ...` comment; and with \
         `teapot_core::child::no_inherited_fds` (bn-rjsa0), or say why not in a \
         `// inherited-fds: ...` comment:\n{}",
        bad.join("\n")
    );
}

/// bn-rjsa0: the workspace denies `unsafe_code`; `teapot-core/src/child.rs`
/// is the one file that allows it. No other source file, test or crate
/// manifest names the lint.
#[test]
fn only_the_child_module_allows_unsafe_code() {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("read dir").flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    walk(&path, out);
                }
            } else if name.ends_with(".rs") || name == "Cargo.toml" {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("crates"), &mut files);
    assert!(files.len() > 100, "the walk found only {}", files.len());
    let guard = Path::new(file!()).file_name().expect("a name");
    let named: Vec<String> = files
        .iter()
        .filter(|f| !f.ends_with("teapot-core/src/child.rs") && f.file_name() != Some(guard))
        .filter(|f| fs::read_to_string(f).is_ok_and(|t| t.contains("unsafe_code")))
        .map(|f| f.strip_prefix(&root).unwrap_or(f).display().to_string())
        .collect();
    assert_eq!(
        named,
        Vec::<String>::new(),
        "only teapot-core::child may allow unsafe_code"
    );
    let child = fs::read_to_string(root.join("crates/teapot-core/src/child.rs")).expect("read");
    assert!(
        child.starts_with("#![allow(\n    unsafe_code,"),
        "{}",
        &child[..80]
    );
}

fn covered(text: &str) -> Vec<(bool, bool)> {
    sites(text).iter().map(|s| (s.markers, s.fds)).collect()
}

#[test]
fn the_guard_checks_each_start_for_what_it_is_for() {
    let head = "use std::process::Command;\n";
    let with = |body: &str| format!("{head}{body}");
    assert_eq!(
        covered(&with("fn f() { Command::new(\"x\"); }")),
        [(false, false)]
    );
    assert_eq!(
        covered(&with(
            "fn f() { teapot_core::child::no_inherited_fds(teapot_core::child::plain_child(Command::new(\"x\"))); }"
        )),
        [(true, true)]
    );
    // Applied to the variable the start is bound to.
    assert_eq!(
        covered(&with(
            "fn f() {\n let mut c = Command::new(\"x\");\n teapot_core::child::plain_child(&mut c);\n teapot_core::child::no_inherited_fds(&mut c);\n}"
        )),
        [(true, true)]
    );
    // Applied to other variables: not it.
    assert_eq!(
        covered(&with(
            "fn f() {\n let mut c = Command::new(\"x\");\n teapot_core::child::plain_child(&mut other);\n teapot_core::child::no_inherited_fds(&mut cc);\n}"
        )),
        [(false, false)]
    );
    // Notes, in the comment block above the statement.
    assert_eq!(
        covered(&with(
            "fn f() {\n // engine-child: why\n // inherited-fds: why\n Command::new(\"x\");\n}"
        )),
        [(true, true)]
    );
    // A note above a blank line is not above the statement; nor is one of
    // another start.
    assert_eq!(
        covered(&with(
            "fn f() {\n // engine-child: why\n\n Command::new(\"x\");\n}"
        )),
        [(false, false)]
    );
    assert_eq!(
        covered(&with(
            "fn f() {\n // engine-child: why\n Command::new(\"a\");\n Command::new(\"b\");\n}"
        )),
        [(true, false), (false, false)]
    );
}

/// The review findings of bn-11alw.
#[test]
fn a_bare_start_does_not_hide_behind_a_covered_one() {
    let head = "use std::process::Command;\n";
    // A covered start, then a bare one in the same file.
    assert_eq!(
        covered(&format!(
            "{head}fn a() {{\n teapot_core::child::no_inherited_fds(teapot_core::child::plain_child(&mut Command::new(\"a\")));\n}}\nfn b() {{\n Command::new(\"b\");\n}}"
        )),
        [(true, true), (false, false)]
    );
    // The helpers applied to the first command, the second spawned bare.
    assert_eq!(
        covered(&format!(
            "{head}fn f() {{\n let mut a = Command::new(\"a\");\n let mut b = Command::new(\"b\");\n teapot_core::child::plain_child(&mut a);\n teapot_core::child::no_inherited_fds(&mut a);\n b.spawn();\n}}"
        )),
        [(true, true), (false, false)]
    );
    // A test method before live code does not end the file's code, and a
    // test module after it is skipped.
    assert_eq!(
        covered(&format!(
            "{head}struct S;\nimpl S {{\n #[cfg(test)]\n fn t(&self) {{ Command::new(\"t\"); }}\n fn live(&self) {{ Command::new(\"live\"); }}\n}}\n#[cfg(test)]\nmod tests {{ fn t() {{ Command::new(\"u\"); }} }}"
        )),
        [(false, false)]
    );
    // The live start is the one reported, at its own line.
    assert_eq!(
        sites(&format!(
            "{head}#[cfg(test)]\nfn t() {{ Command::new(\"t\"); }}\nfn live() {{\n Command::new(\"live\");\n}}"
        ))[0]
            .line,
        5
    );
}

#[test]
fn the_guard_reads_code_not_text() {
    // Strings, comments and a clap Command are not starts.
    assert_eq!(
        covered("use clap::Command;\nfn f() { Command::new(\"teapot\"); }"),
        []
    );
    assert_eq!(
        covered(
            "use std::process::Command;\n// Command::new(\"x\");\nconst S: &str = \"Command::new(\"; const R: &str = r#\"Command::new(\"#;\n/* Command::new( */"
        ),
        []
    );
    assert_eq!(
        covered(
            "use std::process::{Command, Stdio};\nfn f<'a>(c: char) { let _ = '{'; Command::new(\"x\"); }"
        ),
        [(false, false)]
    );
    // `#![cfg(test)]` is all test code.
    assert_eq!(
        covered("#![cfg(test)]\nuse std::process::Command;\nfn f() { Command::new(\"x\"); }"),
        []
    );
}

/// th-1umqd4: a start is found whatever path or name `Command` goes by.
#[test]
fn a_start_is_found_under_any_alias_of_the_process_module_or_command() {
    for text in [
        "use std::process as proc;\nfn f() { proc::Command::new(\"sh\").spawn(); }",
        "use std::process::Command as ProcCommand;\nfn f() { ProcCommand::new(\"sh\").spawn(); }",
        "use std::process::{Command as ProcCommand, Stdio};\nfn f() { ProcCommand::new(\"sh\").spawn(); }",
        "use std::{process as p};\nfn f() { p::Command::new(\"sh\").spawn(); }",
        "type Cmd = std::process::Command;\nfn f() { Cmd::new(\"sh\").spawn(); }",
        "fn f() { std::process::Command::new(\"sh\").spawn(); }",
        "use std::process::*;\nfn f() { Command::new(\"sh\").spawn(); }",
        "use tokio::process::Command;\nfn f() { Command::new(\"sh\").spawn(); }",
        "use clap::Command;\nfn f() { std::process::Command::new(\"sh\").spawn(); clap::Command::new(\"a\"); }",
        "use clap::Command as Cli;\nuse std::process::Command;\nfn f() { Command::new(\"sh\").spawn(); Cli::new(\"a\"); }",
    ] {
        assert_eq!(covered(text), [(false, false)], "{text}");
    }
    // clap's, whatever it is called, is not one.
    for text in [
        "use clap::Command;\nfn f() { Command::new(\"a\"); }",
        "use clap::{Arg, Command};\nfn f() { Command::new(\"a\"); }",
        "use clap::Command as Cli;\nfn f() { Cli::new(\"a\"); }",
        "fn f() { clap::Command::new(\"a\"); }",
        "use std::process::exit;\nuse clap::Command;\nfn f() { Command::new(\"a\"); }",
    ] {
        assert_eq!(covered(text), [], "{text}");
    }
}

/// th-2s16vf: a helper applied after the command has run covers nothing.
#[test]
fn a_helper_after_the_start_runs_covers_nothing() {
    let head = "use std::process::Command;\n";
    // On the variable, after `spawn`, `status`, `output`, or after the
    // command is handed on.
    for run in [
        "c.spawn();",
        "c.status();",
        "c.output();",
        "spawn_retry::spawn(&mut c);",
    ] {
        let text = format!(
            "{head}fn f() {{\n let mut c = Command::new(\"x\");\n {run}\n teapot_core::child::plain_child(&mut c);\n teapot_core::child::no_inherited_fds(&mut c);\n}}"
        );
        assert_eq!(covered(&text), [(false, false)], "{text}");
    }
    // The same helpers before it count.
    let text = format!(
        "{head}fn f() {{\n let mut c = Command::new(\"x\");\n teapot_core::child::plain_child(&mut c);\n teapot_core::child::no_inherited_fds(&mut c);\n c.spawn();\n}}"
    );
    assert_eq!(covered(&text), [(true, true)], "{text}");
    // In one statement, after the start.
    let text = format!(
        "{head}fn f() {{\n Command::new(\"x\").status().map(|s| teapot_core::child::plain_child(&mut s));\n}}"
    );
    assert_eq!(covered(&text), [(false, false)], "{text}");
}

/// th-1umqd4 (round 2): blanks around `::` and `(` do not hide a start.
#[test]
fn blanks_between_the_path_segments_do_not_hide_a_start() {
    for text in [
        "use std::process::Command;\nfn f() { Command :: new (\"sh\").spawn(); }",
        "use std::process::Command;\nfn f() { Command\n    ::new(\"sh\").spawn(); }",
        "fn f() { std :: process :: Command :: new(\"sh\").spawn(); }",
        "use std :: process as p;\nfn f() { p :: Command :: new(\"sh\").spawn(); }",
        "use std::process::Command as C;\nfn f() { C /* c */ :: new(\"sh\").spawn(); }",
    ] {
        assert_eq!(covered(text), [(false, false)], "{text}");
    }
    assert_eq!(
        covered(
            "use clap::Command;\nfn f() { clap :: Command :: new(\"a\"); Command :: new(\"b\"); }"
        ),
        []
    );
}

/// th-2s16vf (round 2): in one statement, a helper covers the start it
/// wraps, not another start of the statement.
#[test]
fn a_helper_covers_only_the_start_it_wraps() {
    let head = "use std::process::Command;\n";
    let both = "teapot_core::child::no_inherited_fds(teapot_core::child::plain_child(";
    // Helpers on `a`; `b` is bare.
    assert_eq!(
        covered(&format!(
            "{head}fn f() {{ both({both}&mut Command::new(\"a\"))), Command::new(\"sh\").spawn()); }}"
        )),
        [(true, true), (false, false)]
    );
    // The other way round.
    assert_eq!(
        covered(&format!(
            "{head}fn f() {{ both(Command::new(\"sh\").spawn(), {both}&mut Command::new(\"a\")))); }}"
        )),
        [(false, false), (true, true)]
    );
    // A wrapped start with a long chain, and a path before it.
    assert_eq!(
        covered(&format!(
            "{head}fn f() {{ {both}std::process::Command::new(\"a\").args([\"x\"]))).spawn(); }}"
        )),
        [(true, true)]
    );
}

/// th-1umqd4 (round 3): a `use` tree is read leaf by leaf, to any depth.
#[test]
fn a_use_tree_is_read_leaf_by_leaf() {
    for text in [
        "use {clap::Arg, std::process::Command as ProcCommand};\nfn f() { ProcCommand::new(\"sh\").spawn(); }",
        "use std::{process::{Command as P, Stdio}, io};\nfn f() { P::new(\"sh\").spawn(); }",
        "use std::{io, process::{self as pr}};\nfn f() { pr::Command::new(\"sh\").spawn(); }",
        "use {clap::{Arg, Command as Cli}, std::process::{Stdio, Command}};\nfn f() { Command::new(\"sh\").spawn(); Cli::new(\"a\"); }",
        "use {std::process::*, clap::Arg};\nfn f() { Command::new(\"sh\").spawn(); }",
    ] {
        assert_eq!(covered(text), [(false, false)], "{text}");
    }
    for text in [
        "use {clap::{Arg, Command}, std::io};\nfn f() { Command::new(\"a\"); }",
        "use {std::io, clap::{Command as Cli}};\nfn f() { Cli::new(\"a\"); }",
        "use clap::{self, Command};\nfn f() { Command::new(\"a\"); clap::Command::new(\"b\"); }",
    ] {
        assert_eq!(covered(text), [], "{text}");
    }
    let leaves = use_leaves("use a::{b::{c, d as e, self}, f::*};");
    let pairs: Vec<(String, &str)> = leaves
        .iter()
        .map(|l| (l.path.join("::"), l.name.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("a::b::c".to_owned(), "c"),
            ("a::b::d".to_owned(), "e"),
            ("a::b".to_owned(), "b"),
            ("a::f".to_owned(), "*"),
        ]
    );
}

/// th-2s16vf (round 3): a helper counts only when it is the real one of
/// `teapot_core::child`: by its full path, or imported from it, and not
/// shadowed by a `fn` of the file or another import of the name.
#[test]
fn a_helper_counts_only_when_it_is_the_real_one() {
    let head = "use std::process::Command;\n";
    let call = "fn f() {\n let mut c = Command::new(\"x\");\n plain_child(&mut c);\n no_inherited_fds(&mut c);\n c.spawn();\n}\n";
    let wrap = "fn f() { no_inherited_fds(plain_child(&mut Command::new(\"x\"))); }\n";
    let import = "use teapot_core::child::{no_inherited_fds, plain_child};\n";
    for body in [call, wrap] {
        // The real forms, imported: covered.
        assert_eq!(
            covered(&format!("{head}{import}{body}")),
            [(true, true)],
            "{body}"
        );
        // No import: not the real one.
        assert_eq!(
            covered(&format!("{head}{body}")),
            [(false, false)],
            "{body}"
        );
        // A local fn of that name shadows the import.
        for shadow in [
            "fn plain_child(c: &mut Command) -> &mut Command { c }\n",
            "mod m { pub fn plain_child() {} }\n",
        ] {
            assert_eq!(
                covered(&format!("{head}{import}{shadow}{body}")),
                [(false, true)],
                "{body}"
            );
        }
        // An import of the name from another module.
        assert_eq!(
            covered(&format!("{head}{import}use other::plain_child;\n{body}")),
            [(false, true)],
            "{body}"
        );
        assert_eq!(
            covered(&format!(
                "{head}use other::{{no_inherited_fds, plain_child}};\n{body}"
            )),
            [(false, false)],
            "{body}"
        );
    }
    // The full path, and a module import of `child`.
    let full = "fn f() { teapot_core::child::no_inherited_fds(teapot_core::child::plain_child(&mut Command::new(\"x\"))); }\n";
    assert_eq!(covered(&format!("{head}{full}")), [(true, true)]);
    let by_module = "use teapot_core::child;\nfn f() { child::no_inherited_fds(child::plain_child(&mut Command::new(\"x\"))); }\n";
    assert_eq!(covered(&format!("{head}{by_module}")), [(true, true)]);
    let other_module = "use other::child;\nfn f() { child::no_inherited_fds(child::plain_child(&mut Command::new(\"x\"))); }\n";
    assert_eq!(covered(&format!("{head}{other_module}")), [(false, false)]);
    // A fn that only has the name as a part of its own is not a shadow.
    let near = "fn plain_child_of() {}\n";
    assert_eq!(covered(&format!("{head}{near}{full}")), [(true, true)]);
}
