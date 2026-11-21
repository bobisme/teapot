//! One pass over the tokens that knows where it is: at a script's top
//! level, or inside a function registered with `t.on` (a hook) or
//! `t.command` (a command).
//!
//! It checks the use of `t.` names (unknown names, waiting calls in hooks
//! and at load, hook-only methods in commands, APIs of later versions) and
//! records which shared names each role writes and reads.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::calls::{COMMAND, HOOK};
use super::known::{Known, Resolution};
use super::lex::{Kind, Token};
use super::{Finding, Severity, shown};
use crate::api::reference::Availability;
use crate::error::{not_available, not_in_hook, outside_coroutine};

/// Where a piece of code runs, as far as the file shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    /// Not inside any function: runs when the script loads, in both states.
    Top,
    /// Inside a function registered with `t.on` for a flow event.
    Hook,
    /// Inside a function registered with `t.command`.
    Command,
    /// Inside some other function (a helper, a lifecycle hook, a function
    /// registered both ways): where it runs is not known.
    Other,
}

enum Frame {
    Func { ctx: Ctx, locals: HashSet<String> },
    Block { awaiting_do: bool },
    Repeat,
    Paren,
    Brace,
}

/// The Lua standard names: never shared state.
const STD: &[&str] = &[
    "_G",
    "_ENV",
    "_VERSION",
    "assert",
    "collectgarbage",
    "coroutine",
    "debug",
    "dofile",
    "error",
    "getmetatable",
    "io",
    "ipairs",
    "load",
    "loadfile",
    "loadstring",
    "math",
    "next",
    "os",
    "package",
    "pairs",
    "pcall",
    "print",
    "rawequal",
    "rawget",
    "rawlen",
    "rawset",
    "require",
    "select",
    "setmetatable",
    "string",
    "table",
    "tonumber",
    "tostring",
    "type",
    "unpack",
    "utf8",
    "warn",
    "xpcall",
    "self",
];

/// What the two roles did with one name.
#[derive(Debug, Default)]
struct Use {
    module_local: bool,
    hook_write: Option<u32>,
    hook_read: Option<u32>,
    command_write: Option<u32>,
    command_read: Option<u32>,
}

/// Walks `toks`; findings are appended to `out`.
pub fn walk(
    toks: &[Token],
    aliases: &HashSet<String>,
    handlers: &HashMap<usize, u8>,
    known: &Known<'_>,
    out: &mut Vec<Finding>,
) {
    let mut w = Walker {
        toks,
        aliases,
        handlers,
        known,
        stack: Vec::new(),
        top_locals: HashSet::new(),
        uses: BTreeMap::new(),
        write_marks: HashSet::new(),
        out,
    };
    w.run();
    w.shared_state();
}

struct Walker<'a, 'o> {
    toks: &'a [Token],
    aliases: &'a HashSet<String>,
    handlers: &'a HashMap<usize, u8>,
    known: &'a Known<'a>,
    stack: Vec<Frame>,
    top_locals: HashSet<String>,
    uses: BTreeMap<String, Use>,
    /// Token indexes that are written through a call (`table.insert(x, ..)`).
    write_marks: HashSet<usize>,
    out: &'o mut Vec<Finding>,
}

impl Walker<'_, '_> {
    fn ctx(&self) -> Ctx {
        self.stack
            .iter()
            .rev()
            .find_map(|f| match f {
                Frame::Func { ctx, .. } => Some(*ctx),
                _ => None,
            })
            .unwrap_or(Ctx::Top)
    }

    fn tok(&self, at: usize) -> Option<&Token> {
        self.toks.get(at)
    }

    fn is_at(&self, at: usize, text: &str) -> bool {
        self.tok(at).is_some_and(|t| t.is(text))
    }

    fn declare(&mut self, name: &str) {
        for frame in self.stack.iter_mut().rev() {
            if let Frame::Func { locals, .. } = frame {
                locals.insert(name.to_owned());
                return;
            }
        }
        self.top_locals.insert(name.to_owned());
    }

    /// Pops frames up to and including the nearest one `stop` accepts.
    fn pop_until(&mut self, stop: impl Fn(&Frame) -> bool) {
        while let Some(frame) = self.stack.pop() {
            if stop(&frame) {
                break;
            }
        }
    }

    fn run(&mut self) {
        let mut at = 0;
        while at < self.toks.len() {
            at = self.step(at);
        }
    }

    /// Handles the token at `at`; returns the index of the next to handle.
    fn step(&mut self, at: usize) -> usize {
        let tok = &self.toks[at];
        match tok.kind {
            Kind::Keyword => self.keyword(at),
            Kind::Sym => {
                match tok.text.as_str() {
                    "(" => self.stack.push(Frame::Paren),
                    "{" => self.stack.push(Frame::Brace),
                    ")" => self.pop_until(|f| matches!(f, Frame::Paren)),
                    "}" => self.pop_until(|f| matches!(f, Frame::Brace)),
                    ":" => self.method(at),
                    _ => {}
                }
                at + 1
            }
            Kind::Name => self.name(at),
            _ => at + 1,
        }
    }

    fn keyword(&mut self, at: usize) -> usize {
        let text = self.toks[at].text.as_str();
        match text {
            "function" => return self.function(at),
            "local" => return self.local(at),
            "if" => self.stack.push(Frame::Block { awaiting_do: false }),
            "for" | "while" => {
                self.stack.push(Frame::Block { awaiting_do: true });
                if text == "for" {
                    return self.for_names(at);
                }
            }
            "do" => {
                if let Some(Frame::Block { awaiting_do }) = self.stack.last_mut()
                    && *awaiting_do
                {
                    *awaiting_do = false;
                } else {
                    self.stack.push(Frame::Block { awaiting_do: false });
                }
            }
            "repeat" => self.stack.push(Frame::Repeat),
            "until" => self.pop_until(|f| matches!(f, Frame::Repeat)),
            "end" => self.pop_until(|f| matches!(f, Frame::Block { .. } | Frame::Func { .. })),
            _ => {}
        }
        at + 1
    }

    /// `for a, b in` / `for i =`: declares the variables.
    fn for_names(&mut self, at: usize) -> usize {
        let mut next = at + 1;
        while let Some(t) = self.tok(next) {
            if t.is_name() {
                let name = t.text.clone();
                self.declare(&name);
                next += 1;
                if self.is_at(next, ",") {
                    next += 1;
                    continue;
                }
            }
            break;
        }
        next
    }

    /// `local a, b <const> = ...` and `local function f`.
    fn local(&mut self, at: usize) -> usize {
        if self.is_at(at + 1, "function") {
            if let Some(name) = self.tok(at + 2).filter(|t| t.is_name()) {
                let name = name.text.clone();
                self.declare(&name);
            }
            return at + 1;
        }
        let mut next = at + 1;
        while let Some(t) = self.tok(next) {
            if !t.is_name() {
                break;
            }
            let name = t.text.clone();
            self.declare(&name);
            next += 1;
            if self.is_at(next, "<") && self.is_at(next + 2, ">") {
                next += 3;
            }
            if self.is_at(next, ",") {
                next += 1;
            } else {
                break;
            }
        }
        next
    }

    /// A `function` keyword: opens a function frame with its parameters.
    fn function(&mut self, at: usize) -> usize {
        let parent = self.ctx();
        let ctx = match self.handlers.get(&at).copied() {
            Some(HOOK) => Ctx::Hook,
            Some(COMMAND) => Ctx::Command,
            None if matches!(parent, Ctx::Hook | Ctx::Command) => parent,
            _ => Ctx::Other,
        };
        let mut locals = HashSet::new();
        // The name path (`function a.b:c(`), then the parameter list.
        let mut next = at + 1;
        while let Some(t) = self.tok(next) {
            if t.is_name() || t.is(".") || t.is(":") {
                if t.is(":") {
                    locals.insert("self".to_owned());
                }
                next += 1;
            } else {
                break;
            }
        }
        if self.is_at(next, "(") {
            let close = super::calls::matching(self.toks, next);
            for t in &self.toks[next + 1..close.min(self.toks.len())] {
                if t.is_name() {
                    locals.insert(t.text.clone());
                }
            }
            next = close + 1;
        }
        self.stack.push(Frame::Func { ctx, locals });
        next
    }

    /// `:name(` after an expression: a hook-only method in a command.
    fn method(&mut self, at: usize) {
        if self.ctx() != Ctx::Command {
            return;
        }
        let (Some(name), true) = (self.tok(at + 1), self.is_at(at + 2, "(")) else {
            return;
        };
        if name.is_name() && self.known.hook_only_methods().contains(&name.text) {
            let message = format!(
                "`:{}()` works only in hooks, and this is a command: a command is not handed a flow to change",
                shown(&name.text)
            );
            self.out.push(Finding {
                line: Some(name.line),
                severity: Severity::Error,
                code: "hook-api-in-command",
                message,
                detail: None,
                fix: Some(
                    "make the change in a hook (t.on), and share what it needs through t.store"
                        .to_owned(),
                ),
            });
        }
    }

    fn name(&mut self, at: usize) -> usize {
        let tok = &self.toks[at];
        let after_dot = at > 0 && (self.toks[at - 1].is(".") || self.toks[at - 1].is(":"));
        if after_dot {
            return at + 1;
        }
        if self.aliases.contains(&tok.text) && self.is_at(at + 1, ".") {
            return self.api_chain(at);
        }
        if tok.text == "table"
            && self.is_at(at + 1, ".")
            && self
                .tok(at + 2)
                .is_some_and(|t| matches!(t.text.as_str(), "insert" | "remove" | "sort"))
            && self.is_at(at + 3, "(")
            && self.tok(at + 4).is_some_and(Token::is_name)
        {
            self.write_marks.insert(at + 4);
        }
        // `_G.name` is the global `name`.
        let (name, line, mut next) = if tok.text == "_G"
            && self.is_at(at + 1, ".")
            && self.tok(at + 2).is_some_and(Token::is_name)
        {
            (self.toks[at + 2].text.clone(), tok.line, at + 3)
        } else {
            (tok.text.clone(), tok.line, at + 1)
        };
        let ctx = self.ctx();
        if !matches!(ctx, Ctx::Hook | Ctx::Command) {
            return next;
        }
        // A field key in a table constructor is not a use.
        if matches!(self.stack.last(), Some(Frame::Brace)) && self.is_at(next, "=") {
            return next;
        }
        let write = self.write_marks.contains(&at) || {
            let mut after = next;
            loop {
                if self.is_at(after, ".") && self.tok(after + 1).is_some_and(Token::is_name) {
                    after += 2;
                } else if self.is_at(after, "[") {
                    after = super::calls::matching(self.toks, after) + 1;
                } else {
                    break;
                }
            }
            self.is_at(after, "=")
        };
        if write && self.is_at(next, "=") {
            next += 1;
        }
        self.record(&name, line, ctx, write);
        next
    }

    fn record(&mut self, name: &str, line: u32, ctx: Ctx, write: bool) {
        if STD.contains(&name) || self.aliases.contains(name) {
            return;
        }
        let local_to_function = self.stack.iter().any(|f| match f {
            Frame::Func { locals, .. } => locals.contains(name),
            _ => false,
        });
        if local_to_function {
            return;
        }
        let entry = self.uses.entry(name.to_owned()).or_default();
        entry.module_local = self.top_locals.contains(name);
        let slot = match (ctx, write) {
            (Ctx::Hook, true) => &mut entry.hook_write,
            (Ctx::Hook, false) => &mut entry.hook_read,
            (Ctx::Command, true) => &mut entry.command_write,
            (Ctx::Command, false) => &mut entry.command_read,
            _ => return,
        };
        slot.get_or_insert(line);
    }

    /// `t.a.b(...)`: resolves the chain against the reference.
    fn api_chain(&mut self, at: usize) -> usize {
        let mut segments = Vec::new();
        let mut next = at + 1;
        while self.is_at(next, ".") && self.tok(next + 1).is_some_and(Token::is_name) {
            segments.push(self.toks[next + 1].text.clone());
            next += 2;
        }
        let line = self.toks[at].line;
        let ctx = self.ctx();
        let called = self
            .tok(next)
            .is_some_and(|t| t.is("(") || t.is("{") || t.kind == Kind::Str);
        if segments.as_slice() == ["on"] && called && matches!(ctx, Ctx::Hook | Ctx::Command) {
            self.out.push(Finding {
                line: Some(line),
                severity: Severity::Error,
                code: "registration-after-load",
                message: "t.on can only be called while a script loads (at its top level), not inside a hook or a command".to_owned(),
                detail: None,
                fix: Some("move the t.on call out of the function".to_owned()),
            });
        }
        match self.known.resolve(&segments) {
            Resolution::Unknown {
                path,
                parent,
                suggestion,
                fields,
            } => {
                let hint = suggestion
                    .as_ref()
                    .map_or_else(String::new, |s| format!(" Did you mean `{s}`?"));
                self.out.push(Finding {
                    line: Some(line),
                    severity: Severity::Error,
                    code: "unknown-api",
                    message: format!(
                        "`{}` is not part of the teapot API.{hint} Fields of {parent}: {}",
                        shown(&path),
                        fields.join(", ")
                    ),
                    detail: None,
                    fix: suggestion,
                });
            }
            Resolution::Entry(entry) => {
                let finding = |code, message: String, fix: Option<String>| Finding {
                    line: Some(line),
                    severity: Severity::Error,
                    code,
                    message,
                    detail: None,
                    fix,
                };
                match entry.availability {
                    Availability::Later(_) => {
                        self.out
                            .push(finding("not-available", not_available(entry.name), None));
                    }
                    Availability::CheckOnly if ctx == Ctx::Hook => self.out.push(finding(
                        "check-api-in-hook",
                        not_in_hook(entry.name),
                        Some(
                            "call it from a command (t.command), and share results through t.store"
                                .to_owned(),
                        ),
                    )),
                    Availability::CheckOnly if ctx == Ctx::Top && called => self.out.push(finding(
                        "waits-at-load",
                        outside_coroutine(entry.name),
                        Some("call it inside the function given to t.command".to_owned()),
                    )),
                    Availability::HookOnly if matches!(ctx, Ctx::Command | Ctx::Top) => {
                        self.out.push(finding(
                            "hook-api-in-command",
                            format!("{} works only in hooks", entry.name),
                            None,
                        ));
                    }
                    _ => {}
                }
            }
            Resolution::Fine => {}
        }
        next
    }

    /// The warning for names one role writes and the other reads.
    fn shared_state(&mut self) {
        for (name, u) in &self.uses {
            let pair = match (u.hook_write, u.command_read, u.command_write, u.hook_read) {
                (Some(w), Some(r), _, _) => Some(("a hook", w, "a command", r)),
                (_, _, Some(w), Some(r)) => Some(("a command", w, "a hook", r)),
                _ => None,
            };
            let Some((writer, wline, reader, rline)) = pair else {
                continue;
            };
            let kind = if u.module_local {
                "local variable"
            } else {
                "global"
            };
            let name = shown(name);
            self.out.push(Finding {
                line: Some(wline),
                severity: Severity::Warning,
                code: "shared-state",
                message: format!(
                    "the {kind} `{name}` is written in {writer} (line {wline}) and read in {reader} (line {rline}), but hooks and commands run in two separate Lua states that share no variables: each has its own copy, so {reader} never sees the value (heuristic: found by reading the source)"
                ),
                detail: None,
                fix: Some(format!(
                    "keep `{name}` in t.store, which both states read and write"
                )),
            });
        }
    }
}
