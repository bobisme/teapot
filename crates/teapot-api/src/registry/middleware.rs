//! Middleware hook around every command: used by the policy lock (bn-3p1) and
//! the audit log ([`AuditLog`](super::AuditLog)).
//!
//! Order of one invocation in [`Registry::invoke`](super::Registry::invoke):
//!
//! 1. Look the command up and parse its arguments. Unknown commands, unknown
//!    argument names and arguments that do not parse fail here with exit 1,
//!    and no middleware runs (nothing was attempted).
//! 2. Each middleware's [`Middleware::before`], in the order added. The first
//!    that returns an error refuses the command; later `before` hooks do not
//!    run. The policy lock refuses here with exit 4.
//! 3. The destructive-level check against the request's
//!    [`Confirmation`](super::Confirmation).
//! 4. The handler.
//! 5. Every middleware's [`Middleware::after`], in reverse order, with the
//!    outcome of steps 2 to 4, including a refusal by an earlier hook. The
//!    audit log records here, so refused attempts are recorded too, whatever
//!    the order the middleware was added in.
//!
//! Before step 2, an audited command is refused when the engine is about to
//! close the writer of the audit log ([`InFlight`](super::InFlight),
//! bn-2b6i8); no middleware runs then.
//!
//! Before step 1, the registry's one [`Prepare`] hook, if set, may rewrite
//! the arguments (bn-1nb: the engine resolves `@sel` there, once, when the
//! command is accepted). Its advice is added to the result.
//!
//! Hooks are synchronous and must not block for long: they run on the caller's
//! task. They see the raw arguments, secrets included, for checks such as the
//! policy lock's `config set pass.*`; anything a hook stores or logs must come
//! from [`Invocation::redacted_args`].

use serde_json::Value;

use super::Request;
use super::command::Destructive;
use super::envelope::{Advice, Envelope};
use super::error::{CommandError, Exit};
use super::schema::CommandInfo;

/// A hook around every command.
pub trait Middleware: Send + Sync {
    /// Runs before the handler. Return an error to refuse the command; for a
    /// refusal use [`CommandError::refused`] (exit 4) with a stable reason and,
    /// where one exists, the fixing command.
    ///
    /// # Errors
    ///
    /// The refusal.
    fn before(&self, invocation: &Invocation<'_>) -> Result<(), CommandError> {
        let _ = invocation;
        Ok(())
    }

    /// Runs after the command finished, failed or was refused.
    fn after(&self, invocation: &Invocation<'_>, outcome: Outcome<'_>) {
        let _ = (invocation, outcome);
    }
}

/// bn-1nb: rewrites a request's arguments before they are checked and
/// parsed, such as a selector only the engine can resolve (`@sel`).
pub trait Prepare: Send + Sync {
    /// The arguments to use instead of `request.args`, with advice for the
    /// result; `None` to leave the request as it is.
    ///
    /// # Errors
    ///
    /// The command is not run; no middleware runs (as for arguments that do
    /// not parse).
    fn prepare(&self, request: &Request) -> Result<Option<Prepared>, CommandError>;

    /// bn-3cbh: fills in a successful result of a request this hook
    /// rewrote, from the request as it was sent (the selector as written).
    /// The default leaves it as it is.
    fn finish(&self, request: &Request, envelope: &mut Envelope) {
        let _ = (request, envelope);
    }

    /// bn-e3up: the flow selectors of `sent` that name another flow by the
    /// time the call was accepted (`@sel` resolved by [`Self::prepare`],
    /// `@last` and `@-n` as of now), and the ids they name. A confirmation
    /// asks about these and the answer sends them. Only declared selector
    /// arguments appear, and nothing else of the call. Empty when there are
    /// none, or when one cannot be resolved. The default has none.
    fn replacements(&self, sent: &Request, prepared: &Request) -> Vec<Replacement> {
        let _ = (sent, prepared);
        Vec::new()
    }
}

/// One selector of a call and the flow it named when a confirmation was
/// asked (bn-e3up): where it is, what was typed, the flow id. Carries no
/// other part of the call.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Replacement {
    /// The argument's name (declared as a flow selector).
    pub arg: String,
    /// The index in a repeated argument.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<usize>,
    /// The index in a comma-separated list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<usize>,
    /// The selector as typed (`@last`, `@-2`, `@sel`, `@sel:tui-2`).
    pub typed: String,
    /// The flow it named.
    pub id: u64,
}

/// What a [`Prepare`] hook made of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// The arguments to run with.
    pub args: Value,
    /// Advice added to a successful result (what a selector resolved to).
    pub advice: Vec<Advice>,
}

/// One invocation as middleware sees it.
#[derive(Debug, Clone, Copy)]
pub struct Invocation<'a> {
    /// The command.
    pub command: &'a CommandInfo,
    /// The request: raw arguments, client, confirmation and time.
    pub request: &'a Request,
    /// The destructive level of these arguments.
    pub destructive: Destructive,
    /// The effect of these arguments, which may be narrower than the
    /// command's maximum capability.
    pub effect: super::Effect,
}

impl Invocation<'_> {
    /// The dotted command name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.command.name()
    }

    /// The raw arguments, as a JSON object (secrets included).
    #[must_use]
    pub const fn args(&self) -> &Value {
        &self.request.args
    }

    /// The arguments with secrets replaced by references; the only form that
    /// may be stored or logged.
    #[must_use]
    pub fn redacted_args(&self) -> Value {
        self.command.for_record(&self.request.args)
    }

    /// Whether this invocation is audited: the command is mutating, or these
    /// arguments make it destructive level 2 or 3 (such as `ca export
    /// --with-key`, which changes nothing but hands out the CA key).
    #[must_use]
    pub fn is_audited(&self) -> bool {
        self.effect == super::Effect::Mutating || self.destructive > Destructive::Reversible
    }
}

/// How an invocation ended.
#[derive(Debug, Clone, Copy)]
pub enum Outcome<'a> {
    /// The handler returned a result (exit 0, or 3 if a gate failed).
    Done(&'a Envelope),
    /// Refused by middleware or the confirmation check, or failed in the
    /// handler.
    Failed(&'a CommandError),
}

impl Outcome<'_> {
    /// The exit code.
    #[must_use]
    pub const fn exit(&self) -> Exit {
        match self {
            Self::Done(envelope) => envelope.exit,
            Self::Failed(error) => error.exit(),
        }
    }

    /// The stable reason, for failures and failed gates.
    #[must_use]
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::Done(envelope) => envelope
                .advice
                .iter()
                .find(|a| a.kind == "gate-failed")
                .map(|_| "gate-failed".to_owned()),
            Self::Failed(error) => Some(error.reason().to_owned()),
        }
    }
}
