//! Script errors: what a failed load, hook call or job reports, and the
//! documented texts of the errors scripts can catch with `pcall`.
//!
//! Every failure that reaches a person or an agent names the script and,
//! when Lua knows it, the line (plan 8; bn-2zkj, bn-6keo: "exit 1 with
//! script, line and message"). The engine turns a [`ScriptError`] into a
//! command error, a flow tag (`script-error:<name>`, bn-30oe) or a
//! `scripts list` row.
//!
//! Owner: bn-3pqx (the type and the texts). bn-2zkj, bn-2zqg, bn-1qnr,
//! bn-3tp9 and bn-3vtc produce these; a new [`ErrorKind`] variant is a
//! one-line addition named in the report.

use std::fmt;

use mlua::{Function, Lua, Table, Value};

use crate::api::reference::{ApiEntry, Availability};
use crate::ops::OpError;

/// The text `t.http.send`, `t.cmd` and `t.flows` raise in the hook state
/// (plan 8; spike 3: raise, not return). `$api` is the function's name.
///
/// Catchable with `pcall`; tests compare against [`not_in_hook`].
pub const NOT_IN_HOOK: &str = "$api is not available in hooks: a hook may not wait (it would stop every connection); call it from a command, or keep state in t.store";

/// The text an API of a later milestone raises (`t.check`, `t.lead`,
/// `t.findings`: M5; `t.sessions` was here until M4, bn-1vwh). Lead
/// decision, bn-3pqx.
pub const NOT_AVAILABLE: &str = "$api is not available in this version of teapot";

/// The text a yielding call raises outside a coroutine, for example at a
/// script's top level (plan 8; bn-1qnr).
pub const OUTSIDE_COROUTINE: &str = "$api must be called inside a command (t.command) or a job; it cannot run at a script's top level";

/// The text a body reader raises in a headers hook (bn-s57n).
///
/// A `request_headers` or `response_headers` hook runs before the body is
/// read, so there is nothing to read. `$api` is the reader (`flow.request.body`),
/// `$hook` the headers hook and `$body` the body hook that sees the body.
///
/// Catchable with `pcall`; tests compare against [`body_not_read`].
pub const BODY_NOT_READ: &str = "$api: body not read yet: a $hook hook runs before the body arrives; read it in a $body hook (t.on(\"$body\", ...)), or check body_state";

/// [`BODY_NOT_READ`] for `api` on the request (`response == false`) or the
/// response.
#[must_use]
pub fn body_not_read(api: &str, response: bool) -> String {
    let (hook, body) = if response {
        ("response_headers", "response")
    } else {
        ("request_headers", "request")
    };
    BODY_NOT_READ
        .replace("$api", api)
        .replace("$hook", hook)
        .replace("$body", body)
}

/// [`NOT_IN_HOOK`] for `api` (`"t.http.send"`).
#[must_use]
pub fn not_in_hook(api: &str) -> String {
    NOT_IN_HOOK.replace("$api", api)
}

/// The text `t.sessions.get(name, {values = true})` raises in a hook (bn-1vwh).
///
/// A hook sees session names and states only; values are read from a
/// command, where the engine counts and audits each read.
#[must_use]
pub fn values_in_hook() -> String {
    "t.sessions.get: values = true is not available in hooks: a hook sees session names and states only; read values from a command (t.command), where the engine counts and audits the read".to_owned()
}

/// [`NOT_AVAILABLE`] for `api` (`"t.check"`).
#[must_use]
pub fn not_available(api: &str) -> String {
    NOT_AVAILABLE.replace("$api", api)
}

/// [`OUTSIDE_COROUTINE`] for `api` (`"t.http.send"`).
#[must_use]
pub fn outside_coroutine(api: &str) -> String {
    OUTSIDE_COROUTINE.replace("$api", api)
}

/// The text a yielding call raises inside a coroutine the script made.
///
/// In `coroutine.wrap` or `coroutine.create` its yield would go to the
/// script, not to teapot, and the operation would never run (bn-2f2m).
pub const NESTED_COROUTINE: &str = "$api cannot be called inside a coroutine the script made (coroutine.wrap or coroutine.create): its yield would never reach teapot; call it from the command or job itself";

/// [`NESTED_COROUTINE`] for `api` (`"t.http.send"`).
#[must_use]
pub fn nested_coroutine(api: &str) -> String {
    NESTED_COROUTINE.replace("$api", api)
}

/// The text a passive check or lead rule gets when it calls something that
/// sends or changes state (`t.http.send`, a mutating `t.cmd`; bn-kmq3,
/// notes/m5-plan-fixes.md fix 9). `$api` is the function's name.
pub const NOT_IN_PASSIVE: &str = "$api is not available in a passive check: a passive check reads what teapot already recorded and never sends or changes anything; report what it sees with a finding or a lead, or move the send to an active check (t.check.active)";

/// [`NOT_IN_PASSIVE`] for `api` (`"t.http.send"`).
#[must_use]
pub fn not_in_passive(api: &str) -> String {
    NOT_IN_PASSIVE.replace("$api", api)
}

/// A reason a script can see from teapot's own API, and the one error shape
/// (M5, bn-kmq3).
///
/// Every error a script can catch from teapot's own API is the same value
/// in both states: a table `{code, reason, message, fix}` whose `tostring`
/// is the message (`fix` is nil when there is none). `reason` is one of
/// [`Reason::ALL`], kebab-case and stable, and for a refusal the CLI also
/// makes it is the CLI's word (`out-of-scope`, `session-paused`,
/// `outcome-unknown`, ...). A script tests `e.reason`, never the text.
///
/// Two ways to raise it:
///
/// - From Lua code or a stub function: [`thrower`] makes a function that
///   raises a fresh table with `error(table, 0)`; the value is a real
///   `table`.
/// - From a Rust callback (a userdata method, a registration): return
///   `Err(raised(op_error))` ([`raised`]). Rust cannot throw a Lua table, so the
///   state's `pcall` and `xpcall` ([`install_raised`], which every state's
///   module installs) turn it into the same table when a script catches it.
///   (`coroutine.resume` hands back the raw error value: `tostring` is the
///   message, but it has no fields.)
///
/// An uncaught one in a command ends the job as the same refusal (code,
/// reason, fix kept).
///
/// [`Reason::ALL`] is the one table: add a variant here (and a row in the
/// Lua reference) for a new word; a test keeps the words kebab-case and
/// unique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// A waiting call (`t.http.send`, `t.cmd`, `t.flows`, `t.sessions.check`)
    /// in a hook ([`NOT_IN_HOOK`]).
    NotInHook,
    /// A send or a mutating command in a passive check or lead rule
    /// ([`NOT_IN_PASSIVE`]).
    NotInPassive,
    /// bn-34w5: a direct send or change (`t.http.send`, `t.http.send_all`,
    /// `t.sessions.check`, a `t.cmd` that is not a read-only built-in) in an
    /// active check's run, which sends only through `ctx:send` and
    /// `ctx:timing` (the engine's `lua::ops::check::refusal`).
    NotInCheck,
    /// bn-34w5: the same in a fuzz payload command (`cmd:NAME`), which only
    /// returns values (the engine's `lua::payload::refusal`; bn-200o).
    NotInPayload,
    /// A waiting call outside a coroutine ([`OUTSIDE_COROUTINE`]).
    OutsideCoroutine,
    /// A waiting call inside a coroutine the script made
    /// ([`NESTED_COROUTINE`]).
    NestedCoroutine,
    /// An API of a later version ([`NOT_AVAILABLE`]).
    NotAvailable,
    /// A body read or set in a headers hook ([`BODY_NOT_READ`]).
    BodyNotRead,
    /// `t.sessions.get` with `values = true` in a hook ([`values_in_hook`]).
    ValuesInHook,
    /// `t.cmd` of a command no script may run
    /// ([`crate::api::cmd::REFUSED_REASON`]).
    NotFromScript,
    /// `t.cmd` with a `-` (standard input) argument
    /// ([`crate::api::cmd::STDIN_REASON`]).
    NeedsStdin,
    /// A script command called more than 8 deep
    /// ([`crate::api::cmd::DEPTH_REASON`]).
    CallTooDeep,
    /// A call that only works while a script loads (`t.check.passive`,
    /// `t.check.active`) made later, from a command or a job (bn-2324).
    LoadOnly,
    /// `t.html` was given a selector it does not accept
    /// ([`crate::api::html`], bn-hpz2).
    BadSelector,
    /// `t.html.parse` was given more than 2 MiB.
    InputTooLarge,
    /// A `t.html` document spent its work, or a state its share of
    /// documents.
    HtmlBudget,
}

impl Reason {
    /// Every reason teapot-lua itself raises, in the order the reference
    /// lists them. An operation's own refusal (`out-of-scope`,
    /// `session-paused`, `outcome-unknown`, ...) carries the engine's word
    /// and is not in this table.
    pub const ALL: &'static [Self] = &[
        Self::NotInHook,
        Self::NotInPassive,
        Self::NotInCheck,
        Self::NotInPayload,
        Self::OutsideCoroutine,
        Self::NestedCoroutine,
        Self::NotAvailable,
        Self::BodyNotRead,
        Self::ValuesInHook,
        Self::NotFromScript,
        Self::NeedsStdin,
        Self::CallTooDeep,
        Self::LoadOnly,
        Self::BadSelector,
        Self::InputTooLarge,
        Self::HtmlBudget,
    ];

    /// The stable kebab-case word a script sees in `e.reason`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInHook => "not-in-hook",
            Self::NotInPassive => "not-in-passive",
            Self::NotInCheck => "not-in-check",
            Self::NotInPayload => "not-in-payload",
            Self::OutsideCoroutine => "outside-coroutine",
            Self::NestedCoroutine => "nested-coroutine",
            Self::NotAvailable => "not-available",
            Self::BodyNotRead => "body-not-read",
            Self::ValuesInHook => "values-in-hook",
            Self::NotFromScript => crate::api::cmd::REFUSED_REASON,
            Self::NeedsStdin => crate::api::cmd::STDIN_REASON,
            Self::CallTooDeep => crate::api::cmd::DEPTH_REASON,
            Self::LoadOnly => "load-only",
            Self::BadSelector => "bad-selector",
            Self::InputTooLarge => "input-too-large",
            Self::HtmlBudget => "html-budget",
        }
    }

    /// The error with this reason: exit code 1 (the call was wrong for
    /// this state), `message` for people (no credential value, ever), and
    /// the `fix` command or advice when there is one.
    ///
    /// Raise it with [`thrower`] (a stub function) or [`raised`] (from a
    /// Rust callback). The helper bn-2324 (registration errors) and bn-hga0
    /// (`not-in-passive`) call:
    /// `Reason::NotInPassive.error(not_in_passive("t.http.send"), None)`.
    #[must_use]
    pub fn error(self, message: impl Into<String>, fix: Option<String>) -> OpError {
        OpError {
            code: 1,
            reason: self.as_str().to_owned(),
            message: message.into(),
            fix,
        }
    }
}

/// The error of `reason` for `api` (`"t.http.send"`).
///
/// The message is the documented text: [`not_in_hook`], [`not_in_passive`], [`outside_coroutine`],
/// [`nested_coroutine`] or [`not_available`]. Any other reason gets
/// `"{api}: {reason}"`; use [`Reason::error`] with a message instead.
#[must_use]
pub fn api_error(reason: Reason, api: &str) -> OpError {
    let message = match reason {
        Reason::NotInHook => not_in_hook(api),
        Reason::NotInPassive => not_in_passive(api),
        Reason::OutsideCoroutine => outside_coroutine(api),
        Reason::NestedCoroutine => nested_coroutine(api),
        Reason::NotAvailable => not_available(api),
        other => format!("{api}: {}", other.as_str()),
    };
    reason.error(message, None)
}

/// The table an [`OpError`] is raised as: `code`, `reason`, `message`,
/// `fix` (nil when none), and a `__tostring` that gives the message.
///
/// # Errors
///
/// A Lua error while making the table (out of memory).
pub fn error_table(lua: &Lua, error: &OpError) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    table.set("code", error.code)?;
    table.set("reason", error.reason.as_str())?;
    table.set("message", error.message.as_str())?;
    table.set("fix", error.fix.as_deref())?;
    let meta = lua.create_table()?;
    meta.set(
        "__tostring",
        lua.create_function(|_, t: Table| t.get::<String>("message"))?,
    )?;
    table.set_metatable(Some(meta))?;
    Ok(table)
}

/// A Lua function that raises a fresh [`error_table`] of `error` whatever
/// it is called with, for a stub (`t.http.send` in a hook, a not-yet API).
///
/// # Errors
///
/// A Lua error while making the function (out of memory).
pub fn thrower(lua: &Lua, error: OpError) -> mlua::Result<Function> {
    thrower_at(lua, error, None)
}

/// [`thrower`] for a wrapper function a script calls directly.
///
/// With `named_level` the script's frame (counted from the builder: 0 the
/// builder, 1 the thrower, 2 the wrapper, 3 the script), `tostring(e)`
/// reads `name:line: message` as Lua's own `error(message, 2)` did, so an
/// uncaught one still names the script's line. `e.message` stays clean.
///
/// # Errors
///
/// A Lua error while making the function (out of memory).
pub fn thrower_at(lua: &Lua, error: OpError, named_level: Option<usize>) -> mlua::Result<Function> {
    let build = lua.create_function(move |lua, ()| {
        let table = error_table(lua, &error)?;
        let place = named_level.and_then(|level| {
            lua.inspect_stack(level, |frame| {
                let line = frame.current_line()?;
                let source = frame.source().short_src?.into_owned();
                Some(format!("{source}:{line}: {}", error.message))
            })
            .flatten()
        });
        if let Some(text) = place {
            let meta = lua.create_table()?;
            meta.set(
                "__tostring",
                lua.create_function(move |_, _: Value| Ok(text.clone()))?,
            )?;
            table.set_metatable(Some(meta))?;
        }
        Ok(table)
    })?;
    lua.load("local build = ... return function() error(build(), 0) end")
        .set_name("=teapot.error")
        .call(build)
}

/// `error` as the Rust error a callback returns.
///
/// A script's `pcall` sees the value described in [`Reason`] (indexes like the table, `tostring`
/// is the message); uncaught in a command it ends the job with the same
/// code, reason and fix.
#[must_use]
pub fn raised(error: OpError) -> mlua::Error {
    mlua::Error::external(crate::api::command::Refusal(error))
}

/// The reference rows of the error shape and of each [`Reason`], in
/// [`Reason::ALL`] order after the shape's own row (`teapot guide lua-api`).
/// A test keeps them equal to [`Reason::ALL`].
pub const REFERENCE: [ApiEntry; 17] = [
    ApiEntry {
        name: "error",
        availability: Availability::Both,
        signature: "local ok, e = pcall(f); e.code, e.reason, e.message, e.fix; tostring(e)",
        summary: "What a script catches from teapot's own API, in a hook and in a command alike: a table {code, reason, message, fix} (fix is nil when there is none) whose tostring is the message. Test e.reason, a stable kebab-case word (the rows error.reason.<word> below, plus the CLI's own word for a refusal the CLI also makes: out-of-scope, session-paused, outcome-unknown, ...), never the text. e.code is the CLI's exit code. A credential value never appears in message or fix. pcall and xpcall give the table; coroutine.resume hands back an error whose tostring is the message.",
    },
    ApiEntry {
        name: "error.reason.not-in-hook",
        availability: Availability::Both,
        signature: "e.reason == \"not-in-hook\"",
        summary: "A call that waits (t.http.send, t.http.send_all, t.cmd, t.flows.list, t.flows.get, t.sessions.check) was made in a hook: a hook may not wait. Call it from a command (t.command), or keep state in t.store.",
    },
    ApiEntry {
        name: "error.reason.not-in-passive",
        availability: Availability::Both,
        signature: "e.reason == \"not-in-passive\"",
        summary: "A passive check or lead rule called something that sends or changes state (t.http.send, a mutating t.cmd): a passive check reads what teapot already recorded. Report with a finding or a lead, or move the send to an active check.",
    },
    ApiEntry {
        name: "error.reason.not-in-check",
        availability: Availability::CheckOnly,
        signature: "e.reason == \"not-in-check\"",
        summary: "An active check's run called something that sends or changes state itself (t.http.send, t.http.send_all, t.sessions.check, a t.cmd that is not a read-only built-in): an active check sends only through ctx:send and ctx:timing, which the scan counts against its budget, --max-requests and the pass. Nothing was sent. Reads (t.flows, t.findings, t.sessions.list, a read-only t.cmd) work.",
    },
    ApiEntry {
        name: "error.reason.not-in-payload",
        availability: Availability::CheckOnly,
        signature: "e.reason == \"not-in-payload\"",
        summary: "A fuzz payload command (cmd:NAME) called something that sends or changes state (t.http.send, t.http.send_all, t.sessions.check, a t.cmd that is not a read-only built-in): a payload command only returns the payload values, and the fuzz job sends and counts every request. Nothing was sent. Reads work.",
    },
    ApiEntry {
        name: "error.reason.outside-coroutine",
        availability: Availability::Both,
        signature: "e.reason == \"outside-coroutine\"",
        summary: "A waiting call at a script's top level: it must run inside a command (t.command) or a job.",
    },
    ApiEntry {
        name: "error.reason.nested-coroutine",
        availability: Availability::Both,
        signature: "e.reason == \"nested-coroutine\"",
        summary: "A waiting call inside a coroutine the script made (coroutine.wrap or coroutine.create): its yield would never reach teapot. Call it from the command or job itself.",
    },
    ApiEntry {
        name: "error.reason.not-available",
        availability: Availability::Both,
        signature: "e.reason == \"not-available\"",
        summary: "An API of a later version of teapot, or an operation the engine cannot run here.",
    },
    ApiEntry {
        name: "error.reason.body-not-read",
        availability: Availability::HookOnly,
        signature: "e.reason == \"body-not-read\"",
        summary: "A body was read or set in a request_headers or response_headers hook, which runs before the body arrives. Read it in the request or response hook, or check body_state.",
    },
    ApiEntry {
        name: "error.reason.values-in-hook",
        availability: Availability::HookOnly,
        signature: "e.reason == \"values-in-hook\"",
        summary: "t.sessions.get(name, {values = true}) in a hook: a hook sees session names and states only; read values from a command, where the engine counts and audits the read.",
    },
    ApiEntry {
        name: "error.reason.not-from-script",
        availability: Availability::CheckOnly,
        signature: "e.reason == \"not-from-script\"",
        summary: "t.cmd of a command no script may run (exit code 4); see t.cmd for the list.",
    },
    ApiEntry {
        name: "error.reason.needs-stdin",
        availability: Availability::CheckOnly,
        signature: "e.reason == \"needs-stdin\"",
        summary: "t.cmd with `-` (standard input) as an argument: give the text itself.",
    },
    ApiEntry {
        name: "error.reason.call-too-deep",
        availability: Availability::CheckOnly,
        signature: "e.reason == \"call-too-deep\"",
        summary: "A script command called from a script command more than 8 deep.",
    },
    ApiEntry {
        name: "error.reason.load-only",
        availability: Availability::CheckOnly,
        signature: "e.reason == \"load-only\"",
        summary: "t.check.passive or t.check.active called from a command or a job: a check is registered while its script loads, at the top level.",
    },
    ApiEntry {
        name: "error.reason.bad-selector",
        availability: Availability::Both,
        signature: "e.reason == \"bad-selector\"",
        summary: "t.html was given a CSS selector it does not accept: too long, malformed, or outside the supported subset (:not, :nth-child, :has, pseudo-elements, escapes). The message names the construct and its byte position.",
    },
    ApiEntry {
        name: "error.reason.input-too-large",
        availability: Availability::Both,
        signature: "e.reason == \"input-too-large\"",
        summary: "t.html.parse was given more than 2 MiB of text; nothing was parsed. Cut it first.",
    },
    ApiEntry {
        name: "error.reason.html-budget",
        availability: Availability::Both,
        signature: "e.reason == \"html-budget\"",
        summary: "A t.html document spent its work budget (4,000,000 steps over its queries and reads), or a state already holds 8 live documents. Select narrower, or drop documents you are done with.",
    },
];

/// The Lua side of [`install_raised`].
const CATCH: &str = r"
local convert = ...
local pcall0, xpcall0, type = pcall, xpcall, type
local function caught(ok, e, ...)
  if not ok and type(e) == 'userdata' then
    local table_ = convert(e)
    if table_ ~= nil then e = table_ end
  end
  return ok, e, ...
end
pcall = function(f, ...) return caught(pcall0(f, ...)) end
xpcall = function(f, handler, ...)
  local function wrapped(e)
    if type(e) == 'userdata' then
      local table_ = convert(e)
      if table_ ~= nil then e = table_ end
    end
    return handler(e)
  end
  return caught(xpcall0(f, wrapped, ...))
end
";

/// Makes a script's `pcall` and `xpcall` catch a [`raised`] error as a table.
///
/// It is the same table [`thrower`] raises: Rust cannot throw a table, so the
/// state's `pcall` and `xpcall` turn the error value into
/// `{code, reason, message, fix}` (the `xpcall` handler gets the table too).
/// Any other error value passes through untouched. `coroutine.resume` is
/// not wrapped: its caller sees the value `tostring` can read (the message).
///
/// [`crate::api::module`] calls it for every state; calling it twice does
/// nothing the second time.
///
/// # Errors
///
/// A Lua error while making the functions (out of memory).
pub fn install_raised(lua: &Lua) -> mlua::Result<()> {
    struct Installed;
    if lua.app_data_ref::<Installed>().is_some() {
        return Ok(());
    }
    let convert = lua.create_function(|lua, e: Value| match e {
        Value::Error(err) => match crate::api::command::refusal(&err) {
            Some(refusal) => Ok(Value::Table(error_table(lua, &refusal)?)),
            None => Ok(Value::Nil),
        },
        _ => Ok(Value::Nil),
    })?;
    // A state without `pcall` has no script that could catch the error
    // either: nothing to wrap.
    if lua
        .load(CATCH)
        .set_name("=teapot.error")
        .call::<()>(convert)
        .is_ok()
    {
        lua.set_app_data(Installed);
    }
    Ok(())
}

/// What kind of failure a [`ScriptError`] is. Stable spellings
/// ([`ErrorKind::as_str`]) go into JSON (`reason`) and flow tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The file does not compile (bn-3vtc, bn-26nu).
    Syntax,
    /// The top level raised, or registered something invalid (bad event
    /// name, bad filter, a command name that collides with a built-in).
    Load,
    /// A hook or a job raised a Lua error.
    Runtime,
    /// The hook call ran past its deadline (bn-2zkj). The flow went on
    /// unedited.
    Timeout,
    /// The hook queue was full (bn-2zkj). The flow went on unedited.
    Busy,
    /// The per-call or per-resume instruction budget ran out (bn-2zqg,
    /// bn-3tp9).
    InstructionLimit,
    /// The state's memory limit was reached (bn-2zqg).
    MemoryLimit,
    /// A hook returned or edited something the engine cannot apply (a
    /// wrong type, an edit the stage refuses).
    BadResult,
    /// The script was disabled: repeated failures (bn-30oe), or changed
    /// since it was trusted (bn-2o5i).
    Disabled,
    /// The Lua thread stopped before it answered (engine stop, reload).
    Stopped,
}

impl ErrorKind {
    /// The stable spelling (`script-timeout` style tags use it after
    /// `script-`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Load => "load",
            Self::Runtime => "error",
            Self::Timeout => "timeout",
            Self::Busy => "busy",
            Self::InstructionLimit => "instruction-limit",
            Self::MemoryLimit => "memory-limit",
            Self::BadResult => "bad-result",
            Self::Disabled => "disabled",
            Self::Stopped => "stopped",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failure of one script: which script, where, what.
///
/// `message` is Lua's text without the `file:line:` prefix (which is in
/// `line`). It may quote captured data, so every printer escapes it like
/// captured bytes (bn-1904, bn-30oe).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub struct ScriptError {
    /// The script's name ([`crate::script::ScriptId::name`]).
    pub script: String,
    /// The line in the script's file, when Lua reported one.
    pub line: Option<u32>,
    /// What kind of failure.
    pub kind: ErrorKind,
    /// Lua's message, or teapot's for the kinds Lua does not raise.
    pub message: String,
    /// bn-pba0: for [`ErrorKind::Stopped`] by the engine's stop path
    /// (`teapot stop`, a pass stop, a job's ceiling), the stop as a refusal:
    /// exit code 4, `reason` the stop reason (`operator`, `pass-revoked`,
    /// ...), and the fix when there is one. `None` for every other error,
    /// and for a job ended because the check state itself stopped. Boxed:
    /// every `Result` carrying a script error stays small.
    pub stop: Option<Box<crate::ops::OpError>>,
}

impl ScriptError {
    /// A failure of `script` of the given kind.
    #[must_use]
    pub fn new(script: impl Into<String>, kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            script: script.into(),
            line: None,
            kind,
            message: message.into(),
            stop: None,
        }
    }

    /// The same, stopped by the engine's stop path (bn-pba0, [`Self::stop`]).
    #[must_use]
    pub fn with_stop(mut self, stop: crate::ops::OpError) -> Self {
        self.stop = Some(Box::new(stop));
        self
    }

    /// The same, at `line`.
    #[must_use]
    pub const fn at_line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }
}

impl fmt::Display for ScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{line}: {}", self.script, self.message),
            None => write!(f, "{}: {}", self.script, self.message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_name_the_api() {
        assert!(not_in_hook("t.cmd").starts_with("t.cmd is not available in hooks"));
        assert_eq!(
            not_available("t.check"),
            "t.check is not available in this version of teapot"
        );
        assert!(outside_coroutine("t.http.send").starts_with("t.http.send must be called"));
    }

    use crate::api::{Role, module};

    /// A state with `t` of `role`, and what `pcall(code)` caught as
    /// `(type, code, reason, message, fix, tostring)`.
    #[allow(clippy::type_complexity)] // a test's tuple of the six fields
    fn caught(role: Role, code: &str) -> (String, i64, String, String, Option<String>, String) {
        let lua = Lua::new();
        lua.globals()
            .set("t", module(&lua, role).expect("module"))
            .expect("set");
        lua.load(format!(
            "local ok, e = pcall(function() {code} end)
             assert(not ok)
             return type(e), e.code, e.reason, e.message, e.fix, tostring(e)"
        ))
        .eval()
        .expect("runs")
    }

    #[test]
    fn a_hook_gets_the_one_error_shape_for_not_in_hook() {
        // bn-kmq3: `tostring(e)` is the old text; `reason` is the contract.
        for api in [
            "t.http.send",
            "t.http.send_all",
            "t.cmd",
            "t.flows.list",
            "t.flows.get",
            "t.sessions.check",
        ] {
            let (ty, code, reason, message, fix, text) =
                caught(Role::Hook, &format!("{api}({{}})"));
            assert_eq!(ty, "table", "{api}");
            assert_eq!(
                (code, reason.as_str(), fix),
                (1, "not-in-hook", None),
                "{api}"
            );
            assert_eq!(message, not_in_hook(api));
            assert_eq!(text, message, "tostring is the old text");
        }
    }

    #[test]
    fn a_hook_sees_values_in_hook_as_the_same_table() {
        let (ty, code, reason, message, _, text) =
            caught(Role::Hook, "return t.sessions.get('a', {values = true})");
        assert_eq!(ty, "table");
        assert_eq!((code, reason.as_str()), (1, "values-in-hook"));
        assert_eq!(message, values_in_hook());
        assert_eq!(text, message);
    }

    #[test]
    fn later_apis_are_not_available_in_both_states() {
        for role in [Role::Hook, Role::Check] {
            let (ty, code, reason, message, _, text) = caught(role, "return t.later.x");
            assert_eq!(ty, "table");
            assert_eq!((code, reason.as_str()), (1, "not-available"));
            assert_eq!(message, not_available("t.later"));
            assert_eq!(text, message);
        }
    }

    #[test]
    fn the_check_state_names_outside_and_nested_coroutines() {
        let (ty, _, reason, message, _, text) = caught(Role::Check, "t.http.send({})");
        assert_eq!(
            (ty.as_str(), reason.as_str()),
            ("table", "outside-coroutine")
        );
        assert_eq!(message, outside_coroutine("t.http.send"));
        // As Lua's own `error(message, 2)` read: with the script's place.
        assert!(
            text.ends_with(&message) && text.len() > message.len(),
            "{text}"
        );
        let (_, _, reason, message, _, _) = caught(Role::Check, "t.cmd('scope.list')");
        assert_eq!(reason, "outside-coroutine");
        assert_eq!(message, outside_coroutine("t.cmd"));
    }

    #[test]
    fn not_in_passive_is_the_same_shape() {
        let lua = Lua::new();
        let stub = thrower(&lua, api_error(Reason::NotInPassive, "t.http.send")).expect("stub");
        lua.globals().set("send", stub).expect("set");
        let (ty, code, reason, message, text): (String, i64, String, String, String) = lua
            .load(
                "local ok, e = pcall(send, {})
                 return type(e), e.code, e.reason, e.message, tostring(e)",
            )
            .eval()
            .expect("runs");
        assert_eq!(
            (ty.as_str(), code, reason.as_str()),
            ("table", 1, "not-in-passive")
        );
        assert_eq!(message, not_in_passive("t.http.send"));
        assert_eq!(text, message);
    }

    #[test]
    fn every_reason_is_kebab_case_and_listed_once() {
        let mut seen = std::collections::HashSet::new();
        for reason in Reason::ALL {
            let word = reason.as_str();
            assert!(
                !word.is_empty()
                    && !word.starts_with('-')
                    && !word.ends_with('-')
                    && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{word}"
            );
            assert!(seen.insert(word), "{word} twice");
        }
        // The exhaustive match in `as_str` and this count move together.
        assert_eq!(Reason::ALL.len(), 16);
    }

    #[test]
    fn the_reference_lists_every_reason_in_order() {
        assert_eq!(REFERENCE[0].name, "error");
        let listed: Vec<&str> = REFERENCE[1..]
            .iter()
            .map(|e| e.name.strip_prefix("error.reason.").expect("a reason row"))
            .collect();
        let table: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(listed, table);
        for entry in &REFERENCE[1..] {
            let word = entry.name.strip_prefix("error.reason.").unwrap_or_default();
            assert_eq!(entry.signature, format!("e.reason == \"{word}\""));
        }
    }

    #[test]
    fn the_lua_reference_holds_every_error_row() {
        // `api::reference` lists the rows one index at a time: a new reason
        // whose row is not added there would be missing from the guide.
        for entry in &REFERENCE {
            assert!(
                crate::api::reference::REFERENCE
                    .iter()
                    .any(|e| e.name == entry.name),
                "{} is not in teapot guide lua-api",
                entry.name
            );
        }
    }

    #[test]
    fn a_reason_raised_by_this_crate_is_in_the_table() {
        // Every `Reason::X` and every `*_REASON` constant of the crate's
        // sources is a variant of the table (a new constant needs a variant).
        let table: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
        let cmd = include_str!("api/cmd.rs");
        for line in cmd
            .lines()
            .filter(|l| l.starts_with("pub const") && l.contains("_REASON"))
        {
            let word = line.split('"').nth(1).expect("a literal");
            assert!(table.contains(&word), "{word} is not in Reason::ALL");
        }
    }

    #[test]
    fn xpcall_handlers_get_the_table_and_other_errors_pass_through() {
        let lua = Lua::new();
        lua.globals()
            .set("t", module(&lua, Role::Hook).expect("module"))
            .expect("set");
        let (reason, plain, rethrown): (String, String, String) = lua
            .load(
                "local _, r = xpcall(function() return t.sessions.get('a', {values = true}) end,
                    function(e) return e.reason end)
                 local _, p = pcall(error, 'plain', 0)
                 local _, q = pcall(function() local ok, e = pcall(t.cmd, {}) error(e) end)
                 return r, p, q.reason",
            )
            .eval()
            .expect("runs");
        assert_eq!(reason, "values-in-hook");
        assert_eq!(plain, "plain");
        assert_eq!(rethrown, "not-in-hook", "a script may rethrow the table");
    }

    #[test]
    fn display_names_script_and_line() {
        let e = ScriptError::new("orders", ErrorKind::Runtime, "boom").at_line(7);
        assert_eq!(e.to_string(), "orders:7: boom");
        let e = ScriptError::new("orders", ErrorKind::Timeout, "past the deadline");
        assert_eq!(e.to_string(), "orders: past the deadline");
        assert_eq!(ErrorKind::InstructionLimit.as_str(), "instruction-limit");
    }
}
