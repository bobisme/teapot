//! Typed command errors with exit code (0 to 4) and a stable `reason`.
//!
//! teapot's five exit codes (plan 7):
//!
//! | Code | [`Exit`] | Meaning |
//! |---|---|---|
//! | 0 | `Success` | Success |
//! | 1 | `Usage` | Usage or input error |
//! | 2 | `System` | System or runtime error (I/O, network, engine unreachable) |
//! | 3 | `GateFailed` | A gate failed (`--fail-on`, run too incomplete to judge) |
//! | 4 | `Refused` | Refused by scope, pass, policy lock or a missing human confirmation |
//!
//! A module's own error type (a `thiserror` enum) implements [`Failure`] to say
//! which class each variant is, its stable reason and the fixing command; `?`
//! then converts it into a [`CommandError`].

use std::borrow::Cow;
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use super::envelope::{Advice, CommandLine, Envelope, Reply, from_wire};
use super::redaction::message_for_record;

/// A teapot process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Exit {
    /// 0: success.
    Success,
    /// 1: usage or input error.
    Usage,
    /// 2: system or runtime error.
    System,
    /// 3: a gate failed.
    GateFailed,
    /// 4: refused by scope, pass, policy lock or confirmation.
    Refused,
}

impl Exit {
    /// The numeric code, 0 to 4.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Usage => 1,
            Self::System => 2,
            Self::GateFailed => 3,
            Self::Refused => 4,
        }
    }

    /// The exit for a numeric code, 0 to 4.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Success),
            1 => Some(Self::Usage),
            2 => Some(Self::System),
            3 => Some(Self::GateFailed),
            4 => Some(Self::Refused),
            _ => None,
        }
    }

    /// Translates the exit status of hallpass or playpen into teapot's codes.
    ///
    /// The sibling tools use 0 for ok or allowed, 2 for "refused" and 1 for
    /// every other error, including usage errors (`notes/hallpass-api.md`).
    /// Decided 2026-11-19: teapot keeps its five codes and translates.
    ///
    /// - 0 is `Success`.
    /// - 2 ("refused") is `Refused` (4).
    /// - 1 is `System` (2): the sibling failed for a reason teapot cannot
    ///   classify from the code alone (a bad pass file and an I/O error look
    ///   the same), and it is not a mistake in the teapot command line.
    /// - Anything else, and `None` (killed by a signal), is `System`.
    ///
    /// Apply this to the sibling's own verdict only. When playpen runs a child
    /// and passes the child's status through, that status is the child's.
    #[must_use]
    pub const fn from_sibling_tool(status: Option<i32>) -> Self {
        match status {
            Some(0) => Self::Success,
            Some(2) => Self::Refused,
            _ => Self::System,
        }
    }
}

impl From<Exit> for std::process::ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.code())
    }
}

impl Serialize for Exit {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.code())
    }
}

impl<'de> Deserialize<'de> for Exit {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u8::deserialize(deserializer)?;
        Self::from_code(code).ok_or_else(|| serde::de::Error::custom("exit code must be 0 to 4"))
    }
}

impl JsonSchema for Exit {
    fn schema_name() -> Cow<'static, str> {
        "Exit".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Exit code: 0 success, 1 usage, 2 system, 3 gate failed, 4 refused.",
            "type": "integer",
            "minimum": 0,
            "maximum": 4
        })
    }
}

/// The class of a failure; each is one non-zero exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// Exit 1: the request was wrong; fix the command line.
    Usage,
    /// Exit 2: something failed at run time.
    System,
    /// Exit 3: a gate failed.
    GateFailed,
    /// Exit 4: not permitted.
    Refused,
}

impl ErrorClass {
    /// The exit code of this class.
    #[must_use]
    pub const fn exit(self) -> Exit {
        match self {
            Self::Usage => Exit::Usage,
            Self::System => Exit::System,
            Self::GateFailed => Exit::GateFailed,
            Self::Refused => Exit::Refused,
        }
    }

    const fn from_exit(exit: Exit) -> Option<Self> {
        match exit {
            Exit::Success => None,
            Exit::Usage => Some(Self::Usage),
            Exit::System => Some(Self::System),
            Exit::GateFailed => Some(Self::GateFailed),
            Exit::Refused => Some(Self::Refused),
        }
    }
}

/// Implemented by each module's error type so that `?` turns it into a
/// [`CommandError`].
///
/// ```
/// use teapot_api::registry::{ArgClass, CommandLine, ErrorClass, Failure};
///
/// #[derive(Debug, thiserror::Error)]
/// enum ScopeError {
///     #[error("{0} is not in scope")]
///     OutOfScope(String),
/// }
///
/// impl Failure for ScopeError {
///     fn class(&self) -> ErrorClass {
///         ErrorClass::Refused
///     }
///     fn reason(&self) -> &'static str {
///         "out-of-scope"
///     }
///     fn fix(&self) -> Option<CommandLine> {
///         match self {
///             Self::OutOfScope(host) => Some(CommandLine::with_classed(
///                 "teapot scope add {}",
///                 &[(ArgClass::Url, host)],
///             )),
///         }
///     }
/// }
/// ```
pub trait Failure: std::error::Error {
    /// The class, and so the exit code.
    fn class(&self) -> ErrorClass;
    /// Stable kebab-case reason for programs to match on.
    fn reason(&self) -> &'static str;
    /// The command that fixes it, if there is one.
    fn fix(&self) -> Option<CommandLine> {
        None
    }
}

impl<F: Failure + ?Sized> Failure for &F {
    fn class(&self) -> ErrorClass {
        (**self).class()
    }
    fn reason(&self) -> &'static str {
        (**self).reason()
    }
    fn fix(&self) -> Option<CommandLine> {
        (**self).fix()
    }
}

/// A failed command: class (exit code), stable reason, message and the fixing
/// command where one exists, and advice for the envelope (a scope refusal
/// carries its `teapot scope add` there too, bn-1xl).
///
/// Its JSON form, printed on stderr by the CLI and sent by the socket, is an
/// envelope with the collection key `error`:
///
/// ```json
/// {"error": {"code": 4, "reason": "policy-locked",
///            "message": "pass attach is refused while the policy is locked",
///            "fix": "teapot proxy stop"},
///  "advice": []}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct CommandError {
    class: ErrorClass,
    reason: Cow<'static, str>,
    message: String,
    fix: Option<CommandLine>,
    // Boxed: most errors carry none, and a large error makes every
    // `Result` that holds one larger.
    extra: Option<Box<Extra>>,
}

/// What few errors carry, boxed as one allocation: the advice of a
/// [`CommandError`] and (bn-2vt5) the required arguments a call left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Extra {
    advice: Vec<Advice>,
    missing: Vec<String>,
}

/// Secrets a call knows: a key it was given, a token it took from a flow, one it made.
/// What it answers shows none of them ([`Withheld::answer`]).
///
/// Only a whole secret is found, so each is added in every part that may stand alone, and
/// text is cut after [`Withheld::text`], never before.
#[derive(Default)]
pub struct Withheld(Vec<String>);

impl Withheld {
    /// Adds a secret. A token's signature on its own goes with the token.
    pub fn add(&mut self, secret: impl Into<String>) {
        self.0.push(secret.into());
    }

    /// `text` with each part of it that holds one of them, in any view the token search
    /// reads, or any other token, replaced (`token::select::withhold_text`).
    #[must_use]
    pub fn text(&self, text: &str) -> String {
        let known: Vec<&str> = self.0.iter().map(String::as_str).collect();
        teapot_core::token::select::withhold_text(text, &known)
    }

    /// What a command answers, without them: every text of the reply's value and its
    /// advice, or the error. The value may hold no [`CommandLine`]: it is read back from
    /// JSON when a text of it changed.
    ///
    /// # Errors
    ///
    /// The error given, or that the changed value does not read back.
    pub fn answer<T>(
        &self,
        answer: Result<Reply<T>, CommandError>,
    ) -> Result<Reply<T>, CommandError>
    where
        T: Serialize + serde::de::DeserializeOwned,
    {
        let mut reply = answer.map_err(|e| e.withhold(self))?;
        let unread = |e: serde_json::Error| {
            let kind = e.classify();
            CommandError::system(
                reason::INTERNAL,
                format!("the result is not shown: {kind:?}"),
            )
        };
        let mut value = serde_json::to_value(&reply.value).map_err(unread)?;
        if self.clean_value(&mut value) {
            reply.value = from_wire(value).map_err(unread)?;
        }
        self.clean_advice(&mut reply.advice);
        Ok(reply)
    }

    /// Whether a text of `value` changed.
    fn clean_value(&self, value: &mut Value) -> bool {
        match value {
            Value::String(text) => {
                let clean = self.text(text);
                let changed = clean != *text;
                *text = clean;
                changed
            }
            Value::Array(items) => items.iter_mut().fold(false, |c, v| self.clean_value(v) | c),
            Value::Object(map) => map.values_mut().fold(false, |c, v| self.clean_value(v) | c),
            _ => false,
        }
    }

    /// A command that holds a secret is left out, and a `next` is its command.
    fn clean_advice(&self, advice: &mut Vec<Advice>) {
        advice.retain(|a| a.kind != "next" || a.command.as_ref().is_none_or(|c| self.lets(c)));
        for one in advice {
            one.message = message_for_record(&self.text(&one.message));
            one.command = one.command.take().filter(|c| self.lets(c));
        }
    }

    fn lets(&self, line: &CommandLine) -> bool {
        self.text(line.as_str()) == line.as_str()
    }
}

impl std::fmt::Debug for Withheld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Withheld({})", self.0.len())
    }
}

impl CommandError {
    /// An error of the given class. `reason` should be kebab-case; this is
    /// checked in debug builds.
    ///
    /// bn-13yf: the message is stored as the record keeps free text
    /// ([`message_for_record`]): a URL's user information, a value under a
    /// sensitive name and a secret-formatted value it quotes are masked here,
    /// so no constructor (nor `?` on a [`Failure`]) holds them. Every other
    /// way a message is made goes through this one.
    pub fn new(class: ErrorClass, reason: &'static str, message: impl Into<String>) -> Self {
        debug_assert!(is_kebab(reason), "reason {reason:?} is not kebab-case");
        Self {
            class,
            reason: Cow::Borrowed(reason),
            message: message_for_record(&message.into()),
            fix: None,
            extra: None,
        }
    }

    /// bn-6keo: an error whose reason is only known at run time (a refusal a
    /// script command passes on from an operation inside it). A reason that
    /// is not kebab-case is replaced by `fallback`.
    pub fn with_reason(
        class: ErrorClass,
        reason: String,
        fallback: &'static str,
        message: impl Into<String>,
    ) -> Self {
        let mut error = Self::new(class, fallback, message);
        if is_kebab(&reason) {
            error.reason = Cow::Owned(reason);
        }
        error
    }

    /// Exit 1.
    pub fn usage(reason: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorClass::Usage, reason, message)
    }

    /// Exit 2.
    pub fn system(reason: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorClass::System, reason, message)
    }

    /// Exit 4.
    pub fn refused(reason: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorClass::Refused, reason, message)
    }

    /// Adds the fixing command.
    ///
    /// A [`CommandLine`] that recording changed is no fix: the
    /// message shows it with the note.
    #[must_use]
    pub fn with_fix(mut self, fix: impl Into<CommandLine>) -> Self {
        let fix = fix.into();
        // bn-1fva: a stored line not checked against the project's names is
        // no fix, and its text is not shown.
        if fix.is_unverified() {
            return self;
        }
        if fix.is_redacted() {
            let _ = write!(
                self.message,
                ": `{}`{}",
                fix.as_str(),
                super::REDACTED_COMMAND_NOTE
            );
        } else {
            self.fix = Some(fix);
        }
        self
    }

    /// The fix of a typed failure ([`Failure::fix`]): text its type owns (a
    /// command of teapot, or a hint about a path or a variable of the
    /// project), never a value a person typed into this call.
    #[must_use]
    pub fn with_failure_fix(mut self, failure: &impl Failure) -> Self {
        if let Some(fix) = failure.fix() {
            self.fix = Some(fix);
        }
        self
    }

    /// The fix as a [`CommandLine`], to carry it on to another error or
    /// advice (it was one when it was set).
    #[must_use]
    pub fn fix_line(&self) -> Option<CommandLine> {
        self.fix.clone()
    }

    /// bn-2dth0: adds a clause to the message (`<message>; <note>`), kept as
    /// the record keeps free text; the class, reason, fix and advice stay.
    #[must_use]
    pub fn with_note(mut self, note: &str) -> Self {
        let _ = write!(self.message, "; {}", message_for_record(note));
        self
    }

    /// The error without `known`, in any view the token search reads: the parts of its
    /// texts that hold one are replaced, and a command that holds one is left out.
    #[must_use]
    pub fn withhold(mut self, known: &Withheld) -> Self {
        self.message = message_for_record(&known.text(&self.message));
        self.fix = self.fix.filter(|line| known.lets(line));
        if let Some(extra) = &mut self.extra {
            known.clean_advice(&mut extra.advice);
        }
        self
    }

    /// Replaces the fix with a line this module already holds.
    pub(crate) fn set_fix(mut self, fix: String) -> Self {
        self.fix = Some(CommandLine::from_call_clean(fix));
        self
    }

    /// bn-2vt5: names the required arguments the call left out (their names
    /// as `teapot schema` gives them); the envelope's `missing` field.
    #[must_use]
    pub fn with_missing(mut self, names: Vec<String>) -> Self {
        if !names.is_empty() {
            self.extra.get_or_insert_default().missing = names;
        }
        self
    }

    /// The required arguments the call left out, by name.
    #[must_use]
    pub fn missing(&self) -> &[String] {
        self.extra.as_ref().map_or(&[], |e| e.missing.as_slice())
    }

    /// Adds an advice entry to the error envelope.
    #[must_use]
    pub fn with_advice(mut self, mut advice: Advice) -> Self {
        advice.message = message_for_record(&advice.message);
        self.extra.get_or_insert_default().advice.push(advice);
        self
    }

    /// The advice the error envelope carries.
    #[must_use]
    pub fn advice(&self) -> &[Advice] {
        self.extra.as_ref().map_or(&[], |e| e.advice.as_slice())
    }

    /// The class.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        self.class
    }

    /// The exit code.
    #[must_use]
    pub const fn exit(&self) -> Exit {
        self.class.exit()
    }

    /// The stable reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The fixing command.
    #[must_use]
    pub fn fix(&self) -> Option<&str> {
        self.fix.as_deref()
    }

    /// The JSON body: `{"error": {...}, "advice": []}`.
    #[must_use]
    pub fn to_envelope(&self) -> Envelope {
        let body = ErrorBody {
            code: self.exit(),
            reason: self.reason.clone(),
            message: self.message.clone(),
            fix: self.fix.clone(),
            missing: self.missing().to_vec(),
        };
        Envelope {
            key: Cow::Borrowed("error"),
            // The reply to the caller: its fix runs as printed.
            value: super::envelope::for_person(|| serde_json::to_value(body))
                .unwrap_or(Value::Null),
            advice: self.advice().to_vec(),
            exit: self.exit(),
        }
    }

    /// Parses the JSON body made by [`CommandError::to_envelope`], as a socket
    /// client receives it. `None` if it is not an error envelope.
    #[must_use]
    pub fn from_envelope(envelope: &Envelope) -> Option<Self> {
        if envelope.key != "error" {
            return None;
        }
        let body: ErrorBody = from_wire(envelope.value.clone()).ok()?;
        Some(Self {
            class: ErrorClass::from_exit(body.code)?,
            reason: body.reason,
            message: message_for_record(&body.message),
            fix: body.fix,
            extra: (!envelope.advice.is_empty() || !body.missing.is_empty()).then(|| {
                Box::new(Extra {
                    advice: envelope
                        .advice
                        .iter()
                        .cloned()
                        .map(|mut a| {
                            a.message = message_for_record(&a.message);
                            a
                        })
                        .collect(),
                    missing: body.missing,
                })
            }),
        })
    }
}

impl<E: Failure> From<E> for CommandError {
    fn from(error: E) -> Self {
        let mut out = Self::new(error.class(), error.reason(), error.to_string());
        out.fix = error.fix();
        out
    }
}

/// The value under `error` in an error envelope. Published by `teapot schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorBody {
    /// Exit code, 1 to 4.
    pub code: Exit,
    /// Stable kebab-case reason.
    pub reason: Cow<'static, str>,
    /// One line for people.
    pub message: String,
    /// The command that fixes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<CommandLine>,
    /// For a call that left out required arguments: their names, as the
    /// command's arguments schema gives them (`key`). Absent otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
}

/// Stable reasons the registry itself produces.
pub mod reason {
    /// No command has this name (exit 1).
    pub const UNKNOWN_COMMAND: &str = "unknown-command";
    /// An argument name the command does not have (exit 1).
    pub const UNKNOWN_ARGUMENT: &str = "unknown-argument";
    /// Arguments that do not parse: wrong type, missing required (exit 1).
    pub const INVALID_ARGUMENTS: &str = "invalid-arguments";
    /// A level-2 command without `--yes` (exit 1).
    pub const CONFIRMATION_REQUIRED: &str = "confirmation-required";
    /// A level-3 command without a typed confirmation at a terminal (exit 4).
    pub const HUMAN_CONFIRMATION_REQUIRED: &str = "human-confirmation-required";
    /// A bug inside the registry or a handler's result (exit 2).
    pub const INTERNAL: &str = "internal";
    /// bn-f6h6: the command was dropped before it ended because its caller
    /// went away (exit 2). Only the audit log sees it: there is no one left
    /// to answer.
    pub const CANCELLED: &str = "cancelled";
}

/// A command declaration the registry refuses. These are programming errors
/// found when the command is registered (and so by the registry tests).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RegistryError {
    /// Two commands with one name.
    #[error("command {0} is registered twice")]
    Duplicate(&'static str),
    /// A name that is not dotted lowercase segments.
    #[error("command name {0:?} must be dotted lowercase segments, such as flows.list")]
    BadName(&'static str),
    /// A summary that is empty, more than one line or ends with a period.
    #[error("command {0}: summary must be one line without a trailing period")]
    BadSummary(&'static str),
    /// A collection key that is reserved or not `snake_case`.
    #[error("command {0}: collection key {1:?} is reserved or not snake_case")]
    BadCollection(&'static str, &'static str),
    /// No example, or an example that does not run this command.
    #[error("command {0}: needs at least one example, each starting with {1:?}")]
    BadExamples(&'static str, String),
    /// No workflow step that runs this command.
    #[error("command {0}: the agent workflow must include a step running {1:?}")]
    BadWorkflow(&'static str, String),
    /// bn-gg3q: `needs_engine` on a command that is also `.offline()`
    /// (which says the opposite), or with an empty reason.
    #[error("command {0}: needs_engine cannot go with .offline(), and needs a reason")]
    BadEngineOnly(&'static str),
    /// bn-gg3q: `register_engine_only` for a command that does not declare
    /// `needs_engine`, or `register` in an offline registry for one that
    /// does.
    #[error(
        "command {0}: an engine-only command is registered offline only by register_engine_only"
    )]
    EngineOnlyHandler(&'static str),
    /// The argument type is not a struct with named fields.
    #[error("command {0}: arguments must be a struct with named fields")]
    ArgsNotObject(&'static str),
    /// An argument of a type the CLI cannot take.
    #[error("command {0}: argument {1} must be a scalar or an array of scalars")]
    UnsupportedArgument(&'static str, String),
    /// A boolean argument that is required (a flag cannot be required).
    #[error("command {0}: boolean argument {1} needs #[serde(default)]")]
    RequiredFlag(&'static str, String),
    /// A hint for an argument that does not exist.
    #[error("command {0}: hint for unknown argument {1}")]
    UnknownHint(&'static str, &'static str),
    /// Two hints for one argument.
    #[error("command {0}: two hints for argument {1}")]
    DuplicateHint(&'static str, &'static str),
    /// Positional arguments in an order clap cannot parse.
    #[error("command {0}: positional argument {1}: {2}")]
    BadPositional(&'static str, String, &'static str),
    /// Two arguments with one short flag.
    #[error("command {0}: short flag -{1} used twice")]
    DuplicateShort(&'static str, char),
    /// An argument whose name looks secret but whose type is not `Secret`.
    #[error("command {0}: argument {1} looks secret; declare it as Secret<T>")]
    UnmarkedSecret(&'static str, String),
}

/// Whether `s` is non-empty kebab-case ASCII: lowercase letters, digits and
/// single `-` between them.
#[must_use]
pub fn is_kebab(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
