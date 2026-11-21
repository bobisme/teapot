//! Variables that hold `require("teapot")` or a field of it (bn-36rx).
//!
//! `local t = require("teapot")`, `local on = t.on`, `local http = t.http`,
//! `local send = http.send`: the common idioms. A name counts as an alias
//! only when the file binds it exactly once (one `local`, or one plain
//! assignment, with nothing else of that name: no second `local`, no
//! parameter, no loop variable, no function of that name, no later
//! assignment, no table key written `name =`) and the value is a plain path
//! with nothing after it (`t.on`, not `t.on or f` or `t.on(...)`). A path
//! alias other than `require` must be written at the script's top level.
//! Anything else stays unknown, so a reassigned alias is never a false
//! positive.

use std::collections::{HashMap, HashSet};

use super::lex::{Kind, Token};

/// The names that stand for a part of `t`: the path below `t` (empty for
/// `t` itself, `["http", "send"]` for `t.http.send`).
#[derive(Debug, Default)]
pub struct Aliases {
    map: HashMap<String, Vec<String>>,
}

/// One `name = value` the scan saw, to resolve once the counts are known.
struct Candidate {
    name: String,
    /// The first token of the value.
    value: usize,
    top: bool,
}

impl Aliases {
    /// The path below `t` that `name` stands for.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[String]> {
        self.map.get(name).map(Vec::as_slice)
    }

    /// True when `name` stands for part of `t`.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.map.contains_key(name)
    }

    /// Finds the aliases in `toks`.
    #[must_use]
    pub fn find(toks: &[Token]) -> Self {
        let (bindings, candidates) = scan(toks);
        let mut found = Self::default();
        for c in candidates {
            if bindings.get(&c.name) != Some(&1) {
                continue;
            }
            let Some((path, end)) = found.value(toks, c.value) else {
                continue;
            };
            if !ends_value(toks, end) {
                continue;
            }
            // `require("teapot")` is found at any depth (it always was); a
            // path below `t` only at the top level, where its scope is the
            // whole file.
            if path.is_empty() || c.top {
                found.map.insert(c.name, path);
            }
        }
        found
    }

    /// The path a value expression stands for, and the index after it:
    /// `require("teapot")`, or an alias followed by `.field`s.
    fn value(&self, toks: &[Token], at: usize) -> Option<(Vec<String>, usize)> {
        let first = toks.get(at)?;
        if first.is_name() && first.text == "require" {
            let (arg, after) = match toks.get(at + 1) {
                Some(t) if t.is("(") => (toks.get(at + 2), at + 4),
                other => (other, at + 2),
            };
            let closed = after == at + 2 || toks.get(at + 3).is_some_and(|t| t.is(")"));
            return (closed && arg.is_some_and(|t| t.kind == Kind::Str && t.text == "teapot"))
                .then(|| (Vec::new(), after));
        }
        if !first.is_name() {
            return None;
        }
        let mut path = self.map.get(&first.text)?.clone();
        let mut next = at + 1;
        while toks.get(next).is_some_and(|t| t.is("."))
            && let Some(name) = toks.get(next + 1).filter(|t| t.is_name())
        {
            path.push(name.text.clone());
            next += 2;
        }
        Some((path, next))
    }
}

/// True when the token at `at` cannot continue an expression that ended at
/// `at - 1`.
fn ends_value(toks: &[Token], at: usize) -> bool {
    let Some(next) = toks.get(at) else {
        return true;
    };
    match next.kind {
        Kind::Name => true,
        Kind::Keyword => !matches!(next.text.as_str(), "and" | "or"),
        Kind::Sym => matches!(next.text.as_str(), ";" | ")" | "}" | ","),
        Kind::Str | Kind::Number => false,
    }
}

/// How often each name is bound, and the single-name `name = value`
/// statements.
fn scan(toks: &[Token]) -> (HashMap<String, usize>, Vec<Candidate>) {
    let mut bindings: HashMap<String, usize> = HashMap::new();
    let mut candidates = Vec::new();
    let mut consumed: HashSet<usize> = HashSet::new();
    let mut depth = 0usize;
    let mut awaiting_do = 0usize;
    let mut at = 0;
    while at < toks.len() {
        let tok = &toks[at];
        match tok.kind {
            Kind::Keyword => match tok.text.as_str() {
                "local" if toks.get(at + 1).is_some_and(|t| t.is("function")) => {
                    if let Some(name) = toks.get(at + 2).filter(|t| t.is_name()) {
                        *bindings.entry(name.text.clone()).or_default() += 1;
                        consumed.insert(at + 2);
                    }
                }
                "local" => {
                    let mut next = at + 1;
                    let mut names = Vec::new();
                    while let Some(t) = toks.get(next).filter(|t| t.is_name()) {
                        names.push(t.text.clone());
                        *bindings.entry(t.text.clone()).or_default() += 1;
                        consumed.insert(next);
                        next += 1;
                        if toks.get(next).is_some_and(|t| t.is("<")) {
                            next += 3;
                        }
                        if toks.get(next).is_some_and(|t| t.is(",")) {
                            next += 1;
                        } else {
                            break;
                        }
                    }
                    if let [name] = names.as_slice()
                        && toks.get(next).is_some_and(|t| t.is("="))
                    {
                        candidates.push(Candidate {
                            name: name.clone(),
                            value: next + 1,
                            top: depth == 0,
                        });
                    }
                    at = next;
                    continue;
                }
                "function" => {
                    depth += 1;
                    function_names(toks, at, &mut bindings, &mut consumed);
                }
                "if" | "repeat" => depth += 1,
                "for" => {
                    depth += 1;
                    awaiting_do += 1;
                    let mut next = at + 1;
                    while let Some(t) = toks.get(next).filter(|t| t.is_name()) {
                        *bindings.entry(t.text.clone()).or_default() += 1;
                        consumed.insert(next);
                        next += 1;
                        if toks.get(next).is_some_and(|t| t.is(",")) {
                            next += 1;
                        } else {
                            break;
                        }
                    }
                }
                "while" => {
                    depth += 1;
                    awaiting_do += 1;
                }
                "do" => {
                    if awaiting_do > 0 {
                        awaiting_do -= 1;
                    } else {
                        depth += 1;
                    }
                }
                "end" | "until" => depth = depth.saturating_sub(1),
                _ => {}
            },
            Kind::Name if !consumed.contains(&at) && !after_dot(toks, at) => {
                assignment(
                    toks,
                    at,
                    depth == 0,
                    &mut bindings,
                    &mut candidates,
                    &mut consumed,
                );
            }
            _ => {}
        }
        at += 1;
    }
    (bindings, candidates)
}

fn after_dot(toks: &[Token], at: usize) -> bool {
    at > 0 && (toks[at - 1].is(".") || toks[at - 1].is(":"))
}

/// `function name(...)` binds `name`; its parameters are bound too.
fn function_names(
    toks: &[Token],
    at: usize,
    bindings: &mut HashMap<String, usize>,
    consumed: &mut HashSet<usize>,
) {
    let mut next = at + 1;
    // The name path: `a.b:c`. A plain `name` is a binding of `name`.
    if let Some(root) = toks.get(next).filter(|t| t.is_name())
        && toks.get(next + 1).is_some_and(|t| t.is("("))
    {
        *bindings.entry(root.text.clone()).or_default() += 1;
        consumed.insert(next);
    }
    while toks
        .get(next)
        .is_some_and(|t| t.is_name() || t.is(".") || t.is(":"))
    {
        next += 1;
    }
    if toks.get(next).is_some_and(|t| t.is("(")) {
        let close = super::calls::matching(toks, next);
        for (i, t) in toks
            .iter()
            .enumerate()
            .take(close.min(toks.len()))
            .skip(next + 1)
        {
            if t.is_name() {
                *bindings.entry(t.text.clone()).or_default() += 1;
                consumed.insert(i);
            }
        }
    }
}

/// `a, b.c, d = ...`: the plain names on the left are bound again.
fn assignment(
    toks: &[Token],
    at: usize,
    top: bool,
    bindings: &mut HashMap<String, usize>,
    candidates: &mut Vec<Candidate>,
    consumed: &mut HashSet<usize>,
) {
    let mut roots: Vec<(usize, bool)> = Vec::new();
    let mut next = at;
    loop {
        if !toks.get(next).is_some_and(Token::is_name) {
            return;
        }
        let root = next;
        next += 1;
        let mut plain = true;
        loop {
            if toks.get(next).is_some_and(|t| t.is("."))
                && toks.get(next + 1).is_some_and(Token::is_name)
            {
                plain = false;
                next += 2;
            } else if toks.get(next).is_some_and(|t| t.is("[")) {
                plain = false;
                next = super::calls::matching(toks, next) + 1;
            } else {
                break;
            }
        }
        roots.push((root, plain));
        if toks.get(next).is_some_and(|t| t.is(","))
            && toks.get(next + 1).is_some_and(Token::is_name)
        {
            next += 1;
        } else {
            break;
        }
    }
    if !toks.get(next).is_some_and(|t| t.is("=")) {
        return;
    }
    for &(root, plain) in &roots {
        consumed.insert(root);
        if plain {
            *bindings.entry(toks[root].text.clone()).or_default() += 1;
        }
    }
    if let [(root, true)] = roots.as_slice() {
        candidates.push(Candidate {
            name: toks[*root].text.clone(),
            value: next + 1,
            top,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::lex::tokens;
    use super::*;

    fn aliases(src: &str) -> Aliases {
        Aliases::find(&tokens(src.as_bytes()))
    }

    fn path(a: &Aliases, name: &str) -> Option<String> {
        a.get(name).map(|p| p.join("."))
    }

    #[test]
    fn follows_single_assignment_aliases() {
        let a = aliases(
            "local t = require('teapot')\nlocal on = t.on\nlocal http = t.http\nlocal send = http.send\nlocal tp = require 'teapot'\n",
        );
        assert_eq!(path(&a, "t").as_deref(), Some(""));
        assert_eq!(path(&a, "tp").as_deref(), Some(""));
        assert_eq!(path(&a, "on").as_deref(), Some("on"));
        assert_eq!(path(&a, "http").as_deref(), Some("http"));
        assert_eq!(path(&a, "send").as_deref(), Some("http.send"));
    }

    #[test]
    fn anything_reassigned_or_rebound_stays_unknown() {
        let reassigned = aliases("local t = require('teapot')\nlocal on = t.on\non = print\n");
        assert!(!reassigned.contains("on"));
        let twice = aliases("local t = require('teapot')\nlocal on = t.on\nlocal on = 1\n");
        assert!(!twice.contains("on"));
        let param = aliases("local t = require('teapot')\nlocal on = t.on\nfunction f(on) end\n");
        assert!(!param.contains("on"));
        let multi = aliases("local t = require('teapot')\nlocal on = t.on\non, x = 1, 2\n");
        assert!(!multi.contains("on"));
        let looped = aliases("local t = require('teapot')\nlocal on = t.on\nfor on in x do end\n");
        assert!(!looped.contains("on"));
        let key = aliases("local t = require('teapot')\nlocal on = t.on\nlocal c = { on = 1 }\n");
        assert!(!key.contains("on"));
        // t itself rebound.
        assert!(!aliases("local t = require('teapot')\nt = {}\n").contains("t"));
    }

    #[test]
    fn only_plain_paths_count() {
        let a = aliases(
            "local t = require('teapot')\nlocal a = t.on or f\nlocal b = t.http.send()\nlocal c = t.on .. 'x'\nlocal d = t.store\n",
        );
        assert!(!a.contains("a") && !a.contains("b") && !a.contains("c"));
        assert!(a.contains("d"));
    }

    #[test]
    fn a_path_alias_inside_a_function_is_not_followed() {
        let a =
            aliases("local t = require('teapot')\nlocal function f()\n  local on = t.on\nend\n");
        assert!(!a.contains("on"));
    }

    #[test]
    fn a_name_that_is_only_passed_around_stays_an_alias() {
        let a = aliases("local t = require('teapot')\nlocal on = t.on\nprint(t, on)\nx.t = 1\n");
        assert!(a.contains("t") && a.contains("on"));
    }
}
