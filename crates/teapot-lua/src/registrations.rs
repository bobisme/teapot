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

/// The destructive level a script command declares (`level = 1|2`; level 3
/// cannot be declared: bn-6keo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommandLevel {
    /// Read-only (the default).
    #[default]
    Zero,
    /// Changes state.
    One,
    /// Needs `--yes` off a terminal.
    Two,
}

/// One argument of a script command (`args = { {name=..., type=..., ...} }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgSpec {
    /// The argument's name.
    pub name: String,
    /// `string`, `integer`, `number`, `boolean` or `flow` (bn-6keo decides
    /// the list).
    pub kind: String,
    /// True when it must be given.
    pub required: bool,
    /// One line of help.
    pub help: String,
}

/// One `t.command(name, {help = ..., args = ..., level = ...}, fn)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandReg {
    /// The dotted name (`orders.dump`).
    pub name: String,
    /// One line of help.
    pub help: String,
    /// The arguments.
    pub args: Vec<ArgSpec>,
    /// The declared level.
    pub level: CommandLevel,
    /// The line of the `t.command` call.
    pub line: Option<u32>,
}
