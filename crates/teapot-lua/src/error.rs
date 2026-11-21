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

    #[test]
    fn display_names_script_and_line() {
        let e = ScriptError::new("orders", ErrorKind::Runtime, "boom").at_line(7);
        assert_eq!(e.to_string(), "orders:7: boom");
        let e = ScriptError::new("orders", ErrorKind::Timeout, "past the deadline");
        assert_eq!(e.to_string(), "orders: past the deadline");
        assert_eq!(ErrorKind::InstructionLimit.as_str(), "instruction-limit");
    }
}
