//! `scripts check`: syntax and API errors without running anything (plan
//! 8.3, risk 12; bn-26nu).
//!
//! # What it does, and what it cannot see
//!
//! The check reads the source and never runs it. This is a decision: the
//! bone first said "run the top level in a stub state", but a script that is
//! being checked may be an untrusted project script, and the top level of a
//! Lua script can do anything (`os.execute`, `io.open(..., "w")`, an endless
//! loop). Plan 8.3 says "without running anything", and a check that cannot
//! be tricked into running is worth more than one that sees dynamic names.
//!
//! 1. **Syntax.** The file is compiled (text only, never binary chunks) in a
//!    throwaway state with no standard library, and not called. A syntax
//!    error is reported with its line and Lua's message.
//! 2. **Reading the tokens.** A small lexer ([`lex`]) and a walk that tracks
//!    functions and blocks find, for names written out in the source:
//!    - `t.on` and `t.command` calls: unknown event (with the nearest event),
//!      unknown option, a bad filter (the filter language's own error with
//!      the caret), a filter on `start` or `stop`, a level that cannot be
//!      declared, a missing handler, `t.on` inside a hook or a command.
//!    - `t.` names that do not exist, with the nearest name, from
//!      [`crate::api::reference::REFERENCE`] (the one table of what exists).
//!    - A waiting call (`t.http.send`, `t.flows.*`, `t.cmd`) inside a function
//!      given to `t.on` (it raises at run time), or at a script's top level
//!      (it raises outside a coroutine).
//!    - A hook-only method inside a function given to `t.command`.
//!    - APIs of later versions (`t.check`, `t.lead`, ...).
//! 3. **Shared state (a heuristic, and the output says so).** A global or a
//!    file-level local that a hook writes and a command reads, or the other
//!    way round. The hook state and the check state are two Lua states that
//!    share no variables, so each has its own copy; the fix is `t.store`.
//!
//! What it cannot see: names built at run time (`t[name]`, `t["ht".."tp"]`),
//! an event or a filter held in a variable, a handler that is not a function
//! literal or a function defined in the same file, an API reached through
//! another alias (`local on = t.on`), helper functions (which role calls
//! them is not known, so nothing is said inside them), code in a `require`d
//! module, and `load`ed strings. A clean check is not a proof; the real
//! errors still come at load and at run time with the same texts.
//!
//! Plain names of the API are found through the variable that holds
//! `require("teapot")`.
//!
//! Owner: bn-26nu.

mod calls;
mod known;
mod lex;
mod walk;

use std::collections::HashSet;

use mlua::chunk::ChunkMode;
use mlua::{Lua, LuaOptions, StdLib};

use crate::api::reference::{ApiEntry, REFERENCE};
use crate::error::ErrorKind;
use crate::hook::script_error;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// The script fails to load or fails when it runs that line.
    Error,
    /// Probably a mistake; the script still loads.
    Warning,
}

impl Severity {
    /// The stable spelling (`error`, `warning`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

/// One problem found in one script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The 1-based line, when there is one.
    pub line: Option<u32>,
    /// How serious.
    pub severity: Severity,
    /// A stable kebab-case code (`syntax-error`, `unknown-event`,
    /// `bad-filter`, `unknown-api`, `check-api-in-hook`, `waits-at-load`,
    /// `hook-api-in-command`, `shared-state`, ...).
    pub code: &'static str,
    /// What is wrong, in one line. Text taken from the script is escaped.
    pub message: String,
    /// More lines, for example the filter with a caret under the mistake.
    pub detail: Option<String>,
    /// What to write instead, when teapot knows.
    pub fix: Option<String>,
}

/// The result of checking one script.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The findings, by line.
    pub findings: Vec<Finding>,
    /// `t.on` calls whose event is written out in the source.
    pub hooks: usize,
    /// `t.command` calls found.
    pub commands: usize,
    /// bn-1s43: what the `t.on` and `t.command` calls written out in the
    /// source register, in source order, as `line 3: on request` or `line
    /// 9: command orders.dump` (`?` for a name that is not a literal; at
    /// most `calls::REGISTERED_MAX`). A static read: names built at run time
    /// and code in modules are not seen.
    pub registered: Vec<String>,
}

impl Report {
    /// How many findings are errors.
    #[must_use]
    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }

    /// How many findings are warnings.
    #[must_use]
    pub fn warnings(&self) -> usize {
        self.findings.len() - self.errors()
    }
}

/// `text` with control characters escaped: script text that a message quotes
/// may hold terminal escapes.
#[must_use]
pub(crate) fn shown(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// Checks the source of one script against the API reference. Runs nothing.
#[must_use]
pub fn check(source: &[u8]) -> Report {
    check_with(source, REFERENCE)
}

/// [`check`] against another reference (tests).
#[must_use]
pub fn check_with(source: &[u8], reference: &[ApiEntry]) -> Report {
    if let Some(finding) = syntax(source) {
        return Report {
            findings: vec![finding],
            ..Report::default()
        };
    }
    let toks = lex::tokens(source);
    let aliases = aliases(&toks);
    let known = known::Known::new(reference);
    let mut findings = Vec::new();
    let scan = calls::scan(&toks, &aliases, &mut findings);
    walk::walk(&toks, &aliases, &scan.handlers, &known, &mut findings);
    findings.sort_by(|a, b| {
        (a.line, a.severity, a.code, &a.message).cmp(&(b.line, b.severity, b.code, &b.message))
    });
    findings.dedup();
    Report {
        findings,
        hooks: scan.hooks,
        commands: scan.commands,
        registered: scan
            .registered
            .iter()
            .map(|(line, what)| format!("line {line}: {what}"))
            .collect(),
    }
}

/// Compiles `source` without calling it; the syntax error, if any.
fn syntax(source: &[u8]) -> Option<Finding> {
    let lua = match Lua::new_with(StdLib::NONE, LuaOptions::new()) {
        Ok(lua) => lua,
        Err(e) => {
            return Some(Finding {
                line: None,
                severity: Severity::Error,
                code: "check-failed",
                message: format!("cannot start the Lua parser: {e}"),
                detail: None,
                fix: None,
            });
        }
    };
    // Text only: a precompiled chunk is never loaded, not even to look at it.
    let compiled = lua
        .load(source)
        .set_name("=script")
        .set_mode(ChunkMode::Text)
        .into_function();
    let error = compiled.err()?;
    let e = script_error("script", &error);
    let code = if e.kind == ErrorKind::Syntax {
        "syntax-error"
    } else {
        "check-failed"
    };
    Some(Finding {
        line: e.line,
        severity: Severity::Error,
        code,
        message: shown(&e.message),
        detail: None,
        fix: None,
    })
}

/// The variables that hold `require("teapot")`.
fn aliases(toks: &[lex::Token]) -> HashSet<String> {
    let mut found = HashSet::new();
    for (at, tok) in toks.iter().enumerate() {
        if !(tok.is_name()
            && toks.get(at + 1).is_some_and(|t| t.is("="))
            && toks
                .get(at + 2)
                .is_some_and(|t| t.is_name() && t.text == "require"))
        {
            continue;
        }
        let arg = match toks.get(at + 3) {
            Some(t) if t.is("(") => toks.get(at + 4),
            other => other,
        };
        if arg.is_some_and(|t| t.kind == lex::Kind::Str && t.text == "teapot") {
            found.insert(tok.text.clone());
        }
    }
    found
}

#[cfg(test)]
mod tests;
