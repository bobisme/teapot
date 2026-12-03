//! What a script's top level registered: hooks and commands.
//!
//! The loader (bn-3vtc) runs each script's top level in both states and
//! collects one [`Registrations`] per script; `scripts check` (bn-26nu) gets
//! the same from its stub run; `scripts list` and `scripts trust` (bn-3j1u,
//! bn-1s43) show it; the engine compiles the hook filters (bn-2430) and adds
//! the commands to its registry (bn-6keo). Registrations of one script are
//! replaced together.
//!
//! Owner: bn-3pqx (the types). bn-2430 fills [`HookReg`], bn-6keo
//! [`CommandReg`]; each may add fields (defaulted) and says so.

use crate::handoff::HookEvent;

/// Everything one script registered, in registration order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registrations {
    /// `t.on(...)` calls.
    pub hooks: Vec<HookReg>,
    /// `t.command(...)` calls.
    pub commands: Vec<CommandReg>,
    /// `t.challenge.signature(...)` calls (bn-1jao): data, compiled by the
    /// engine into the challenge matcher while the script runs.
    pub signatures: Vec<SignatureReg>,
    // M5 (notes/m5-layout.md): one field per bone, under its own slot (the
    // type defaults, so every `Registrations { .. }` keeps building).
    // bn-2324: `checks: Vec<CheckReg>` (`t.check.passive|active`).
    /// `t.check.passive{...}` and `t.check.active{...}` calls (bn-2324), in
    /// call order, each checked at the call (`crate::api::check`).
    pub checks: Vec<crate::api::check::CheckReg>,
    // bn-3jf5: `leads: Vec<LeadReg>` (`t.lead`).
    /// `t.lead{...}` calls (bn-3jf5), in call order, each checked at the
    /// call (`crate::api::lead`).
    pub leads: Vec<crate::api::lead::LeadReg>,
}

/// One `t.challenge.signature{...}` (bn-1jao), already checked with
/// `Signature::check_user`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureReg {
    /// The signature.
    pub signature: teapot_core::challenge::Signature,
    /// The line of the call, for errors and `scripts list`.
    pub line: Option<u32>,
}

/// One `t.on(event, {filter = ...}, fn)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookReg {
    /// The event.
    pub event: HookEvent,
    /// The filter text, if any (M1 filter language; compiled at load, an
    /// error fails the load: bn-2430).
    pub filter: Option<String>,
    /// The line of the `t.on` call, for errors and `scripts list`.
    pub line: Option<u32>,
}

/// The confirmation level a script command declares (`level = 1|2`; level
/// 3 cannot be declared: bn-6keo). The levels are the registry's
/// (`teapot_api::registry::Destructive`).
///
/// The default is level 2, so a command that declares nothing is never run
/// silently by a client with no terminal (lead decision, bn-6keo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CommandLevel {
    /// Level 1: reversible; no confirmation.
    One,
    /// Level 2: needs `--yes` (or `yes = true`) off a terminal.
    #[default]
    Two,
}

impl CommandLevel {
    /// The level number, 1 or 2.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// The type of a script command's argument (`type = "..."`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ArgKind {
    /// Text (the default).
    #[default]
    String,
    /// A whole number.
    Integer,
    /// A number.
    Number,
    /// `true` or `false`; on the command line a switch (`--name`).
    Boolean,
    /// A flow ID (a whole number from 1).
    Flow,
}

impl ArgKind {
    /// Every kind, in the order help lists them.
    pub const ALL: [Self; 5] = [
        Self::String,
        Self::Integer,
        Self::Number,
        Self::Boolean,
        Self::Flow,
    ];

    /// The name a script writes (`type = "integer"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Flow => "flow",
        }
    }

    /// The kind called `name`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }
}

/// How a script command's argument is recorded in the audit log (bn-f11l).
///
/// The six words of `redact = "..."`. The names are the registry's
/// redaction classes (`teapot_api::registry::Redaction`); the engine maps
/// each one. The richer classes of the built-in rules (`rules add`, `run --`,
/// `scripts run --`) are not offered to scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Redact {
    /// `Name: value`: the name kept, the value a reference.
    Header,
    /// A body or a whole message: a reference.
    Body,
    /// `LOCATION:PATH=VALUE` or `NAME=VALUE`: the point kept, the value a reference.
    Set,
    /// A URL: user information removed, secret query values masked.
    Url,
    /// `name=value; name2=value2`: the names kept, the values references.
    Cookie,
    /// A flow filter: user information, sensitive and secret values masked.
    Filter,
    /// Not a value: recorded as given.
    Kept,
}

impl Redact {
    /// Every word, in the order messages list them.
    pub const ALL: [Self; 7] = [
        Self::Header,
        Self::Body,
        Self::Set,
        Self::Url,
        Self::Cookie,
        Self::Filter,
        Self::Kept,
    ];

    /// The word a script writes (`redact = "header"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Body => "body",
            Self::Set => "set",
            Self::Url => "url",
            Self::Cookie => "cookie",
            Self::Filter => "filter",
            Self::Kept => "kept",
        }
    }

    /// The class called `word`.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == word)
    }
}

/// One argument of a script command (`args = { {name=..., type=..., ...} }`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArgSpec {
    /// The argument's name (`snake_case`; the flag is its kebab case).
    pub name: String,
    /// Its type.
    pub kind: ArgKind,
    /// True when it must be given.
    pub required: bool,
    /// One line of help.
    pub help: String,
    /// A positional word rather than a `--flag` (in declaration order).
    pub positional: bool,
    /// bn-f11l: `secret = true` or `secret = false` as written; `None` when
    /// the script wrote neither (the name rule decides).
    pub secret: Option<bool>,
    /// bn-f11l: `redact = "..."` as written; `None` when absent. Never
    /// together with `secret = true`.
    pub redact: Option<Redact>,
}

/// One `t.command(name, {summary = ..., args = ..., mutates = ..., level = ...}, fn)`
/// (`help` is accepted for `summary`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CommandReg {
    /// The dotted name (`orders.dump`).
    pub name: String,
    /// The one-line summary the command lists show (`summary` in the script;
    /// the field keeps its older name).
    pub help: String,
    /// The arguments, in declaration order.
    pub args: Vec<ArgSpec>,
    /// Whether it changes state (default true: it is audited and needs a
    /// running engine).
    pub mutates: bool,
    /// The declared level (default 2).
    pub level: CommandLevel,
    /// Whether the script wrote `level` (bn-2e30); false when it is the default.
    pub level_declared: bool,
    /// The line of the `t.command` call.
    pub line: Option<u32>,
}
