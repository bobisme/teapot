//! One pass over the tokens that knows where it is: at a script's top
//! level, or inside a function registered with `t.on` (a hook) or
//! `t.command` (a command).
//!
//! It checks the use of `t.` names (unknown names, waiting calls in hooks
//! and at load, hook-only methods in commands, APIs of later versions) and
//! records which shared names each role writes and reads.
//!
//! bn-240q: it warns on `__gc` and `__close` keys (in a table constructor,
//! or assigned as a field) and on `<close>` locals. Warnings only: the
//! run-time check is the gate (`setmetatable` refuses a table with either
//! field; a `__close` that never ends gets its Lua state replaced and the
//! script disabled), and a static read cannot tell a metatable from any
//! other table.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::alias::Aliases;
use super::calls::{ACTIVE, COMMAND, HOOK, PASSIVE, Phase};
use super::known::{Known, Resolution};
use super::lex::{Kind, Token};
use super::{Finding, Severity, shown};
use crate::api::cmd::refused;
use crate::api::reference::Availability;
use crate::error::{body_not_read, not_available, not_in_hook, outside_coroutine};

/// Where a piece of code runs, as far as the file shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    /// Not inside any function: runs when the script loads, in both states.
    Top,
    /// Inside a function registered with `t.on` for a flow event.
    Hook,
    /// Inside a function registered with `t.command`.
    Command,
    /// bn-dev6: inside the `run` of `t.check.passive` or `t.lead`: it never sends.
    Passive,
    /// bn-dev6: inside the `run` of `t.check.active`: it sends with `ctx:send`.
    Active,
    /// Inside some other function (a helper, a lifecycle hook, a function
    /// registered both ways): where it runs is not known.
    Other,
}

/// What a hook function knows about the flow it is handed.
#[derive(Debug, Clone)]
struct HookInfo {
    phase: Phase,
    /// The first parameter, while nothing in the function rebinds it.
    flow: Option<String>,
}

enum Frame {
    Func {
        ctx: Ctx,
        locals: HashSet<String>,
        hook: Option<HookInfo>,
    },
    Block {
        awaiting_do: bool,
    },
    Repeat,
    /// A `(`; true after `pcall` or `xpcall`, which catch what raises inside.
    Paren(bool),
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
    aliases: &Aliases,
    handlers: &HashMap<usize, u8>,
    phases: &HashMap<usize, Phase>,
    known: &Known<'_>,
    out: &mut Vec<Finding>,
) {
    let mut w = Walker {
        toks,
        aliases,
        handlers,
        phases,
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
    aliases: &'a Aliases,
    handlers: &'a HashMap<usize, u8>,
    phases: &'a HashMap<usize, Phase>,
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
            if let Frame::Func { locals, hook, .. } = frame {
                locals.insert(name.to_owned());
                // A local of the same name hides the flow: stay silent.
                if let Some(h) = hook
                    && h.flow.as_deref() == Some(name)
                {
                    h.flow = None;
                }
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

    fn push_warning(&mut self, line: u32, code: &'static str, message: String, fix: String) {
        self.out.push(Finding {
            line: Some(line),
            severity: Severity::Warning,
            code,
            message,
            detail: None,
            fix: Some(fix),
        });
    }

    /// bn-240q: a `__gc` or `__close` key at `at` (a name or a string)
    /// that is given a value: `{ __gc = f }`, `mt.__close = f`,
    /// `mt["__gc"] = f`, `{ ["__close"] = f }`.
    fn finalizer_key(&mut self, at: usize) {
        let tok = &self.toks[at];
        let key = tok.text.as_str();
        if key != "__gc" && key != "__close" {
            return;
        }
        let set = match tok.kind {
            // `{ __gc = ` or `.__gc =`.
            Kind::Name => {
                self.is_at(at + 1, "=")
                    && !self.is_at(at + 2, "=")
                    && (matches!(self.stack.last(), Some(Frame::Brace))
                        || (at > 0 && self.toks[at - 1].is(".")))
            }
            // `["__gc"] =`.
            Kind::Str => {
                at > 0
                    && self.toks[at - 1].is("[")
                    && self.is_at(at + 1, "]")
                    && self.is_at(at + 2, "=")
                    && !self.is_at(at + 3, "=")
            }
            _ => false,
        };
        if !set {
            return;
        }
        let line = tok.line;
        if key == "__gc" {
            self.push_warning(
                line,
                "gc-refused",
                "`__gc` finalizers are refused: `setmetatable` raises for a table with a `__gc` field, as a finalizer would run where no instruction limit reaches".to_owned(),
                "drop the finalizer and release what you hold explicitly".to_owned(),
            );
        } else {
            self.push_warning(
                line,
                "close-handler",
                "`__close` handlers are refused: `setmetatable` raises for a table with a `__close` field, and one set later runs with no instruction limit; if it does not end, the host gives up the Lua state, replaces it and disables this script".to_owned(),
                "close what you hold explicitly instead of in a __close handler".to_owned(),
            );
        }
    }

    /// bn-240q: `local x <close> = ...`.
    fn close_local(&mut self, line: u32) {
        self.push_warning(
            line,
            "close-handler",
            "a `<close>` variable runs its value's `__close` with no instruction limit (and `setmetatable` refuses a table with one); if it does not end, the host gives up the Lua state, replaces it and disables this script".to_owned(),
            "drop `<close>` and close what you hold explicitly".to_owned(),
        );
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
                    "(" => {
                        let protected = at > 0
                            && self.toks[at - 1].is_name()
                            && matches!(self.toks[at - 1].text.as_str(), "pcall" | "xpcall");
                        self.stack.push(Frame::Paren(protected));
                    }
                    "{" => self.stack.push(Frame::Brace),
                    ")" => self.pop_until(|f| matches!(f, Frame::Paren(_))),
                    "}" => self.pop_until(|f| matches!(f, Frame::Brace)),
                    ":" => self.method(at),
                    _ => {}
                }
                at + 1
            }
            Kind::Name => {
                self.finalizer_key(at);
                self.name(at)
            }
            Kind::Str => {
                self.finalizer_key(at);
                at + 1
            }
            Kind::Number => at + 1,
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
                if self.tok(next + 1).is_some_and(|t| t.text == "close") {
                    self.close_local(self.toks[next + 1].line);
                }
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
            Some(PASSIVE) => Ctx::Passive,
            Some(ACTIVE) => Ctx::Active,
            None if matches!(
                parent,
                Ctx::Hook | Ctx::Command | Ctx::Passive | Ctx::Active
            ) =>
            {
                parent
            }
            _ => Ctx::Other,
        };
        let mut locals = HashSet::new();
        let mut first_param = None;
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
            first_param = self
                .tok(next + 1)
                .filter(|t| t.is_name())
                .map(|t| t.text.clone());
            for t in &self.toks[next + 1..close.min(self.toks.len())] {
                if t.is_name() {
                    locals.insert(t.text.clone());
                }
            }
            next = close + 1;
        }
        let hook = (self.handlers.get(&at) == Some(&HOOK))
            .then(|| self.phases.get(&at).copied())
            .flatten()
            .filter(|p| *p != Phase::Other)
            .map(|phase| HookInfo {
                phase,
                flow: first_param.clone(),
            });
        self.stack.push(Frame::Func { ctx, locals, hook });
        next
    }

    /// The phase of the hook whose flow parameter is `name`, here.
    fn hook_phase(&self, name: &str) -> Option<Phase> {
        for frame in self.stack.iter().rev() {
            if let Frame::Func { locals, hook, .. } = frame
                && locals.contains(name)
            {
                return hook
                    .as_ref()
                    .filter(|h| h.flow.as_deref() == Some(name))
                    .map(|h| h.phase);
            }
        }
        None
    }

    /// True inside the parentheses of a `pcall`: what raises there is caught.
    fn protected(&self) -> bool {
        self.stack.iter().any(|f| matches!(f, Frame::Paren(true)))
    }

    fn push_error(&mut self, line: u32, code: &'static str, message: String, fix: String) {
        self.out.push(Finding {
            line: Some(line),
            severity: Severity::Error,
            code,
            message,
            detail: None,
            fix: Some(fix),
        });
    }

    /// `flow.request.body` and `flow.request.raw_body` in a headers hook of
    /// the same message: the body has not arrived, and every body reader
    /// raises (reference: `body_state`).
    fn body_read(&mut self, at: usize) {
        let Some(phase) = self.hook_phase(&self.toks[at].text) else {
            return;
        };
        let (side, event, body_event) = match phase {
            Phase::RequestHeaders => ("request", "request_headers", "request"),
            Phase::ResponseHeaders => ("response", "response_headers", "response"),
            _ => return,
        };
        if !(self.is_at(at + 1, ".")
            && self
                .tok(at + 2)
                .is_some_and(|t| t.text == side && t.is_name())
            && self.is_at(at + 3, ".")
            && self
                .tok(at + 4)
                .is_some_and(|t| t.is_name() && matches!(t.text.as_str(), "body" | "raw_body")))
            || self.is_at(at + 5, "=")
            || self.protected()
        {
            return;
        }
        let member = self.toks[at + 4].text.clone();
        let line = self.toks[at].line;
        let api = format!("flow.{side}.{member}");
        self.push_error(
            line,
            "body-read-in-headers-hook",
            format!(
                "{} (this is a {event} hook)",
                body_not_read(&api, side == "response")
            ),
            format!(
                "read the body in t.on(\"{body_event}\", ...), or stream it with flow:stream()"
            ),
        );
    }

    /// `flow:intercept()` in a headers hook, `flow:stream()` in a body hook,
    /// and `flow.request:text()` (`:json()`, `:form()`) in a headers hook of
    /// the same message: each raises when it runs.
    fn flow_method(&mut self, at: usize) {
        let (Some(method), true) = (self.tok(at + 1), self.is_at(at + 2, "(")) else {
            return;
        };
        if at == 0 || !self.toks[at - 1].is_name() {
            return;
        }
        let method = method.text.clone();
        let line = self.toks[at].line;
        let dotted = |i: usize| i > 0 && (self.toks[i - 1].is(".") || self.toks[i - 1].is(":"));
        // `flow:m(` or `flow.request:m(`.
        let (recv, side) = if at >= 3
            && self.toks[at - 2].is(".")
            && self.toks[at - 3].is_name()
            && !dotted(at - 3)
            && matches!(self.toks[at - 1].text.as_str(), "request" | "response")
        {
            (at - 3, Some(self.toks[at - 1].text.clone()))
        } else if !dotted(at - 1) {
            (at - 1, None)
        } else {
            return;
        };
        let Some(phase) = self.hook_phase(&self.toks[recv].text) else {
            return;
        };
        if self.protected() {
            return;
        }
        let headers = matches!(phase, Phase::RequestHeaders | Phase::ResponseHeaders);
        match (side.as_deref(), method.as_str()) {
            (None, "intercept") if headers => self.push_error(
                line,
                "intercept-in-headers-hook",
                "flow:intercept() raises in a request_headers or response_headers hook: the intercept queue holds whole messages, and a headers hook does not have the body yet".to_owned(),
                "intercept in t.on(\"request\", ...) or t.on(\"response\", ...)".to_owned(),
            ),
            (None, "stream") if phase == Phase::Body => self.push_error(
                line,
                "stream-in-body-hook",
                "flow:stream() raises in a request or response hook: only a request_headers or response_headers hook can stream a body, here the body is already read".to_owned(),
                "call flow:stream() in t.on(\"request_headers\", ...) or t.on(\"response_headers\", ...)".to_owned(),
            ),
            (Some(side), "text" | "json" | "form")
                if (side == "request" && phase == Phase::RequestHeaders)
                    || (side == "response" && phase == Phase::ResponseHeaders) =>
            {
                let api = format!("flow.{side}:{method}");
                self.push_error(
                    line,
                    "body-read-in-headers-hook",
                    format!(
                        "{} (this is a {side}_headers hook)",
                        body_not_read(&api, side == "response")
                    ),
                    format!("read the body in t.on(\"{side}\", ...), or stream it with flow:stream()"),
                );
            }
            _ => {}
        }
    }

    /// bn-dev6: `t.http.send` or `t.http.send_all` in the `run` of a passive
    /// check or a lead rule: the check state answers it `not-in-passive`.
    fn send_in_passive(&mut self, line: u32, api: &str) {
        self.push_warning(
            line,
            "send-in-passive-check",
            format!(
                "{api} in a passive check's run function: a passive check and a lead rule never send, and the call fails when it runs"
            ),
            "read what the flow holds (flow.request, flow.response), or write an active check (t.check.active) and send with ctx:send".to_owned(),
        );
    }

    /// bn-34w5: `t.http.send` or `t.http.send_all` in the `run` of an active
    /// check: the engine answers it `not-in-check`, since only `ctx:send`
    /// and `ctx:timing` are counted by the scan. (A `t.cmd` is not flagged:
    /// a read-only built-in is allowed there, and the lint does not know
    /// which commands send.)
    fn send_in_active(&mut self, line: u32, api: &str) {
        self.push_warning(
            line,
            "send-in-active-check",
            format!(
                "{api} in an active check's run function: an active check sends only through ctx:send and ctx:timing, which the scan counts against its budget, and the call fails when it runs"
            ),
            "send with ctx:send(ctx.point:with(payload)) or measure with ctx:timing{...}".to_owned(),
        );
    }

    /// bn-dev6: `ctx:send(` outside the `run` of an active check. Only the
    /// name `ctx` is known; helpers (where the role is not known) are skipped.
    fn ctx_send(&mut self, at: usize) {
        let ctx = self.ctx();
        if !matches!(ctx, Ctx::Top | Ctx::Hook | Ctx::Command | Ctx::Passive) {
            return;
        }
        let (Some(obj), Some(name)) = (
            at.checked_sub(1).and_then(|i| self.tok(i)),
            self.tok(at + 1),
        ) else {
            return;
        };
        if !(obj.is_name() && obj.text == "ctx" && name.text == "send" && self.is_at(at + 2, "(")) {
            return;
        }
        if at >= 2 && (self.toks[at - 2].is(".") || self.toks[at - 2].is(":")) {
            return;
        }
        if ctx == Ctx::Top && self.top_locals.contains("ctx") {
            return;
        }
        let line = name.line;
        self.push_warning(
            line,
            "send-outside-active-check",
            "ctx:send works only in the run function of an active check (t.check.active): this is not one, so `ctx` is not a check context".to_owned(),
            "move the sending code into the run function of t.check.active{...}".to_owned(),
        );
    }

    /// `:name(` after an expression: a hook-only method in a command.
    fn method(&mut self, at: usize) {
        self.flow_method(at);
        self.ctx_send(at);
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
        if let Some(base) = self.aliases.get(&tok.text)
            && (!base.is_empty() || self.is_at(at + 1, "."))
        {
            return self.api_chain(at, base.to_vec());
        }
        self.body_read(at);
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
    fn api_chain(&mut self, at: usize, base: Vec<String>) -> usize {
        let mut segments = base;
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
        if segments.as_slice() == ["cmd"] {
            self.refused_command(next, line);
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
                    _ if ctx == Ctx::Passive
                        && called
                        && matches!(entry.name, "t.http.send" | "t.http.send_all") =>
                    {
                        self.send_in_passive(line, entry.name);
                    }
                    _ if ctx == Ctx::Active
                        && called
                        && matches!(entry.name, "t.http.send" | "t.http.send_all") =>
                    {
                        self.send_in_active(line, entry.name);
                    }
                    _ => {}
                }
            }
            Resolution::Fine => {}
        }
        next
    }

    /// `t.cmd("scripts.trust", ...)`: a command a script may never call. The
    /// list is the one `t.cmd` itself refuses by (`api::cmd::SCRIPT_REFUSED`).
    fn refused_command(&mut self, open: usize, line: u32) {
        if !self.is_at(open, "(") {
            return;
        }
        let Some(name) = self.tok(open + 1).filter(|t| {
            t.kind == Kind::Str && (self.is_at(open + 2, ",") || self.is_at(open + 2, ")"))
        }) else {
            return;
        };
        let name = name.text.clone();
        let Some(entry) = refused(&name) else {
            return;
        };
        let message = format!(
            "{} cannot be called from a script: {}; a person runs it",
            shown(&name),
            entry.why
        );
        self.out.push(Finding {
            line: Some(line),
            severity: Severity::Error,
            code: "cmd-refused",
            message,
            detail: None,
            fix: Some(format!(
                "a person runs it: teapot {}",
                shown(&name).replace('.', " ")
            )),
        });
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
