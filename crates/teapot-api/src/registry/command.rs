//! Command declaration: dotted name, argument and result types, help text with
//! real examples and an "agent workflow" block, read-only or mutating, and
//! destructive level.
//!
//! A command is declared once, in `teapot-api::commands::<noun>`, as a unit
//! struct implementing [`Command`] (or [`Streaming`] as well). Its handler is
//! written in `teapot-engine::commands::<noun>` by implementing [`Handler`] (or
//! [`StreamHandler`]) for the same struct with the engine's context type, and is
//! registered with [`Registry::register`](super::Registry::register).
//!
//! ```
//! use schemars::JsonSchema;
//! use serde::{Deserialize, Serialize};
//! use teapot_api::registry::{ArgHint, Command, CommandSpec, Example};
//!
//! /// Arguments of `teapot hosts list`.
//! #[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
//! pub struct HostsListArgs {
//!     /// Only names matching this glob.
//!     #[serde(default)]
//!     pub name: Option<String>,
//! }
//!
//! /// One pinned name.
//! #[derive(Debug, Serialize, Deserialize, JsonSchema)]
//! pub struct Host {
//!     pub name: String,
//!     pub addresses: Vec<String>,
//! }
//!
//! pub struct HostsList;
//!
//! impl Command for HostsList {
//!     type Args = HostsListArgs;
//!     type Output = Vec<Host>;
//!     const SPEC: CommandSpec = CommandSpec::new("hosts.list", "List pinned names", "hosts")
//!         .args(&[ArgHint::positional("name")])
//!         .examples(&[Example::new("Every pinned name", "teapot hosts list")])
//!         .workflow(&[
//!             Example::new("See what is pinned", "teapot hosts list --json"),
//!             Example::new("Pin a missing name", "teapot hosts add api.example.com 10.0.0.5"),
//!         ]);
//! }
//! ```

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::envelope::Reply;
use super::error::{CommandError, Withheld};

/// A named command: its argument type, its result type and its declaration.
///
/// Implemented in `teapot-api::commands` on a unit struct. The registry derives
/// the argument list (for clap and `--help`) and the JSON schemas (for
/// `teapot schema`) from `Args`, `Output` and [`Command::SPEC`].
pub trait Command: Sized + 'static {
    /// Arguments. Must be a struct with named fields whose values are scalars
    /// (string, integer, number, boolean, unit-variant enum) or arrays of
    /// scalars, because every field is a CLI flag or positional argument. Use
    /// `#[serde(default)]` for optional arguments with a default, `Option<T>`
    /// for optional arguments without one, and [`Secret`] for any value that
    /// must never be logged. Doc comments on fields become the flag help.
    type Args: Serialize + DeserializeOwned + JsonSchema + Send + 'static;

    /// The value placed under [`CommandSpec::collection`] in the result
    /// envelope.
    type Output: Serialize + JsonSchema;

    /// The declaration: name, help, effect, destructive level and CLI hints.
    const SPEC: CommandSpec;

    /// The destructive level of one invocation. Defaults to
    /// [`CommandSpec::destructive`], which is the highest level the command can
    /// reach. Override it when the level depends on the arguments, for example
    /// `ca export` is level 3 only with `--with-key`, and every command with a
    /// `dry_run` argument is level 1 when it is set.
    fn destructive(args: &Self::Args) -> Destructive {
        let _ = args;
        Self::SPEC.destructive
    }

    /// The effect of one invocation. Defaults to the command declaration;
    /// override when an optional mode changes the outside world while the
    /// ordinary command remains genuinely read-only.
    fn effect(args: &Self::Args) -> Effect {
        let _ = args;
        Self::SPEC.effect
    }
}

/// A command that yields a stream of items before its final envelope.
///
/// Such as `flows tail`. Each item is sent through [`Items`] as it is produced;
/// the transport decides the framing (one JSON object per line on the socket).
pub trait Streaming: Command {
    /// One streamed item. Should serialize to a JSON object.
    type Item: Serialize + JsonSchema;
}

/// The handler of a [`Command`] for a context type `C` (the engine, or a
/// read-only store when no engine runs). Implemented in `teapot-engine`.
///
/// Implementations may be written as `async fn run(...)`; the future must be
/// `Send`.
pub trait Handler<C>: Command {
    /// Runs the command.
    ///
    /// # Errors
    ///
    /// A [`CommandError`] with its exit code and stable reason. Any error type
    /// that implements [`Failure`](super::Failure) converts with `?`.
    fn run(
        ctx: &C,
        args: Self::Args,
    ) -> impl Future<Output = Result<Reply<Self::Output>, CommandError>> + Send;

    /// Runs with the transport's invocation metadata. The
    /// registry calls this only after its confirmation gate has succeeded.
    /// Most handlers do not need caller identity and use the default.
    fn run_with_request<'a>(
        ctx: &'a C,
        args: Self::Args,
        _request: &'a super::Request,
    ) -> impl Future<Output = Result<Reply<Self::Output>, CommandError>> + Send + 'a {
        Self::run(ctx, args)
    }

    /// bn-2tajq: whatever would refuse this call, once confirmed, before it
    /// does anything. Asked, as [`Handler::confirm_detail`] is, only when a
    /// call arrives without the `--yes` it needs: an error is the answer in
    /// place of `confirmation-required`, so nobody is asked to confirm, or
    /// told to run again, a call that cannot work. Changes nothing, and that
    /// includes what the process keeps (the mask of stored secrets). What it
    /// checks can change until the call is confirmed, so `run` checks again.
    ///
    /// Every secret it comes to know, such as a token taken from a flow or a
    /// key it was given, goes into `known` at once: the registry withholds
    /// them from the error.
    fn confirm_check(
        ctx: &C,
        args: &Self::Args,
        known: &mut Withheld,
    ) -> impl Future<Output = Result<(), CommandError>> + Send {
        let _ = (ctx, args, known);
        std::future::ready(Ok(()))
    }

    /// What the confirmation of these arguments should tell the person
    /// besides the command's name (bn-1ocx: `macros verify` names the
    /// state-changing steps and says the macro "will run 2 times"). Asked
    /// only when a level-2 call arrives without `--yes`; the text goes in
    /// the `confirmation-required` error's message and in a `will-do` advice
    /// that a prompt shows before the question. Reads, never changes
    /// anything, never holds a credential value.
    fn confirm_detail(ctx: &C, args: &Self::Args) -> Option<String> {
        let _ = (ctx, args);
        None
    }

    /// bn-2vhz: the flags this call still needs besides `--yes`, each as
    /// written on the command line (`--session alice`), so the
    /// confirmation error's fix is the whole call and one rerun gets past
    /// every known requirement. Reads, never changes anything; leave out a
    /// flag the arguments already carry.
    fn confirm_requires(ctx: &C, args: &Self::Args) -> Vec<String> {
        let _ = (ctx, args);
        Vec::new()
    }

    /// bn-29js: lowers the destructive level `declared` (from
    /// [`Command::destructive`]) by what only the context knows. `findings
    /// repro --verify` asks for `--yes` only when the stored request is not a
    /// `GET` or `HEAD`, and the method is in the project, not in the
    /// arguments. It may lower the level, never raise it (the registry keeps
    /// the lower of the two), and it must answer `declared` or lower when it
    /// cannot tell: the handler then reports the real error.
    fn confirm_level(ctx: &C, args: &Self::Args, declared: Destructive) -> Destructive {
        let _ = (ctx, args);
        declared
    }
}

/// The handler of a [`Streaming`] command for a context type `C`.
pub trait StreamHandler<C>: Streaming {
    /// Runs the command, sending items through `items` as they are produced,
    /// and returns the final envelope once the stream ends.
    ///
    /// # Errors
    ///
    /// As for [`Handler::run`]. When [`Items::send`] reports that the receiver
    /// has gone, stop and return; the result is then discarded.
    fn run(
        ctx: &C,
        args: Self::Args,
        items: Items<'_, Self::Item>,
    ) -> impl Future<Output = Result<Reply<Self::Output>, CommandError>> + Send;
}

/// Where a streaming command's items go. The socket server implements it by
/// writing one line per item; the CLI by printing; tests by collecting.
///
/// A receiver that cannot keep up must not buffer without limit: it may drop
/// items and tell its client there was a gap (plan 5.1), or return
/// [`StreamClosed`].
pub trait ItemSink: Send {
    /// Delivers one item.
    ///
    /// # Errors
    ///
    /// [`StreamClosed`] when the receiver has gone; the handler should stop.
    fn send(&mut self, item: Value) -> Result<(), StreamClosed>;
}

/// The receiver of a stream has gone (client disconnected, sink closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the receiver of the stream has gone")]
pub struct StreamClosed;

/// A sink that keeps every item, for tests and in-process callers.
#[derive(Debug, Default, Clone)]
pub struct CollectItems(pub Vec<Value>);

impl ItemSink for CollectItems {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        self.0.push(item);
        Ok(())
    }
}

/// A sink for commands that do not stream: any item sent to it is refused.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoItems;

impl ItemSink for NoItems {
    fn send(&mut self, _item: Value) -> Result<(), StreamClosed> {
        Err(StreamClosed)
    }
}

/// Typed sender handed to a [`StreamHandler`].
pub struct Items<'a, T> {
    sink: &'a mut (dyn ItemSink + Send),
    item: PhantomData<fn(&T)>,
}

impl<'a, T: Serialize> Items<'a, T> {
    pub(crate) fn new(sink: &'a mut (dyn ItemSink + Send)) -> Self {
        Self {
            sink,
            item: PhantomData,
        }
    }

    /// Sends one item.
    ///
    /// # Errors
    ///
    /// [`StreamClosed`] when the receiver has gone (stop and return), or when
    /// the item cannot be serialized (a bug; also reported as closed so the
    /// handler stops).
    pub fn send(&mut self, item: &T) -> Result<(), StreamClosed> {
        // A streamed item is the reply to the caller.
        let value =
            super::envelope::for_person(|| serde_json::to_value(item)).map_err(|_| StreamClosed)?;
        self.sink.send(value)
    }
}

impl<T> fmt::Debug for Items<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Items")
    }
}

/// Whether a command changes state. Sending traffic counts as changing state.
///
/// Read-only commands may run against a read-only store when no engine runs
/// (plan 5.1). Mutating commands are written to the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    /// Reads only.
    ReadOnly,
    /// Changes project state, engine state or the outside world.
    Mutating,
}

/// Destructive level, from the CLI conventions ("Destructive Operations").
///
/// Serialized as the integer 1, 2 or 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Destructive {
    /// Level 1: reversible; no confirmation.
    Reversible,
    /// Level 2: destructive but scriptable; needs `--yes` when not interactive,
    /// otherwise a prompt.
    Confirm,
    /// Level 3: human only; needs a typed confirmation at a terminal. No flag
    /// skips it.
    HumanOnly,
}

impl Destructive {
    /// The level number, 1 to 3.
    #[must_use]
    pub const fn level(self) -> u8 {
        match self {
            Self::Reversible => 1,
            Self::Confirm => 2,
            Self::HumanOnly => 3,
        }
    }

    /// The level for a number, 1 to 3.
    #[must_use]
    pub const fn from_level(level: u8) -> Option<Self> {
        match level {
            1 => Some(Self::Reversible),
            2 => Some(Self::Confirm),
            3 => Some(Self::HumanOnly),
            _ => None,
        }
    }

    /// Whether `given` is enough confirmation for this level.
    #[must_use]
    pub const fn is_confirmed_by(self, given: Confirmation) -> bool {
        match self {
            Self::Reversible => true,
            Self::Confirm => matches!(given, Confirmation::Yes | Confirmation::Typed),
            Self::HumanOnly => matches!(given, Confirmation::Typed),
        }
    }
}

impl Serialize for Destructive {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.level())
    }
}

impl<'de> Deserialize<'de> for Destructive {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let level = u8::deserialize(deserializer)?;
        Self::from_level(level)
            .ok_or_else(|| serde::de::Error::custom("destructive level must be 1, 2 or 3"))
    }
}

impl JsonSchema for Destructive {
    fn schema_name() -> Cow<'static, str> {
        "Destructive".into()
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "description": "Destructive level: 1 reversible, 2 needs --yes, 3 human only.",
            "type": "integer",
            "minimum": 1,
            "maximum": 3
        })
    }
}

/// The confirmation a caller gives with an invocation.
///
/// The CLI sets it: `Yes` from `--yes` or an answered prompt, `Typed` only from
/// a typed phrase at a real terminal. The registry refuses a command whose
/// destructive level is not met (exit 1 for level 2, exit 4 for level 3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Confirmation {
    /// None given.
    #[default]
    None,
    /// `--yes`, or a yes/no prompt answered yes.
    Yes,
    /// A typed confirmation phrase at a terminal.
    Typed,
}

/// One help example or one step of an agent workflow: a comment, a command
/// line that really works, and optionally what it prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Example {
    /// What the example does, one line.
    pub comment: &'static str,
    /// The full command line, starting with `teapot `.
    pub command: &'static str,
    /// Sample output, if worth showing (usually `--json` output in workflows).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<&'static str>,
}

impl Example {
    /// An example without sample output.
    #[must_use]
    pub const fn new(comment: &'static str, command: &'static str) -> Self {
        Self {
            comment,
            command,
            output: None,
        }
    }

    /// Adds sample output.
    #[must_use]
    pub const fn output(mut self, output: &'static str) -> Self {
        self.output = Some(output);
        self
    }
}

/// What kind of value a CLI argument takes, for shell completion. Mirrors the
/// part of clap's `ValueHint` teapot uses, so this crate does not depend on
/// clap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValueHint {
    /// No hint.
    #[default]
    Unknown,
    /// A file path.
    FilePath,
    /// A directory path.
    DirPath,
    /// A URL.
    Url,
    /// A host name.
    Hostname,
    /// A program name, for `run -- <cmd…>`.
    CommandName,
}

/// bn-3mhv: how an argument names a file the engine reads or writes.
///
/// An engine has another working directory than the caller, so the CLI (and
/// the TUI `:` line) makes a relative path absolute against its own working
/// directory before the call ([`resolve_paths`](super::resolve_paths)); the
/// engine refuses a relative one it receives. The form says which part of the
/// value is a path: an argument that is text, `-` or a source word as well
/// is resolved only in its path form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathForm {
    /// The whole value is a path.
    File,
    /// A path, or `-` (standard input), which is kept.
    FileOrStdin,
    /// Text, unless it starts with one `@`: then `@FILE`. `@@text` is the
    /// text `@text`, and `@-` (standard input) is kept.
    AtFile,
    /// `LOCATION=VALUE` (`--set`): a path when VALUE is `@FILE`.
    SetAtFile,
    /// A `--payloads` source: a path, unless it is `list:NAME`,
    /// `range:A-B[:STEP]`, `cmd:NAME` or `-`.
    PayloadSource,
    /// A script name, or a path when it has a `/` or ends in `.lua`.
    NameOrFile,
    /// bn-1r35: a path, unless it is a URL (`scheme://...`,
    /// [`looks_like_a_url`](super::paths::looks_like_a_url)), which is kept.
    FileOrUrl,
}

/// bn-37b2: how an argument that can carry part of a request is recorded.
///
/// The audit log (and every other record of the arguments) says what was
/// sent where (method, host, path, names), never a value a person typed.
/// Applied by [`CommandInfo::for_record`](super::CommandInfo::for_record); an
/// argument declared [`Secret`] stays a secret whatever its class.
///
/// A *reference* is `{"sha256": "<hex>", "length": <bytes>}` (the form of
/// bn-hnd4's digests): which text, never the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Redaction {
    /// Decided: the value carries no part of a request (a flow or finding id,
    /// a payload source, a file path, a filter). Recorded as given.
    Kept,
    /// `Name: value`: `{"name": "Name", "value": <reference>}`. The value is a
    /// reference whatever the name: a value typed on a command line may be a
    /// credential under any header name.
    Header,
    /// A body or a whole message: a reference. `-` (standard input) and
    /// `@FILE` (a file) are kept: they are not the bytes.
    Body,
    /// `LOCATION:PATH=VALUE` or `NAME=VALUE`: `{"point": "LOCATION:PATH",
    /// "value": <reference>}`. A value `@FILE` is kept.
    Set,
    /// A URL: scheme, host, port and path kept, user information removed,
    /// query parameter names kept and their values through the export
    /// redactor ([`teapot_core::redact::Redactor::url`]). Text that is not a
    /// URL (a flow id, a host) passes through the same redactor.
    Url,
    /// A flow filter (`host:x path:/a?token=Q`): its words recorded
    /// as [`Url`](Self::Url) records them (user information removed, values of
    /// sensitive parameter names and secret formats masked), the rest of
    /// the text through the same redactor. Terms that name no credential
    /// are kept, so a filter stays readable.
    Filter,
    /// `name=value; name2=value2`: `[{"name": "name", "value": <reference>}, ...]`.
    Cookie,
    /// bn-4j5i: the arguments of `rules add`, recorded by the rule's `kind`
    /// (the sibling argument): `map-remote` a URL as [`Url`](Self::Url)
    /// records it; `map-local` the file kept; `set-header` a
    /// [`Header`](Self::Header) (`Name` alone, with `--remove`, is
    /// `{"name": "Name"}`); `replace` the pattern and the replacement
    /// references. A word a kind does not take, or any word of an unknown
    /// kind, is a reference.
    RuleArgs,
    /// bn-4j5i: a program and its arguments (`run -- <cmd…>`): the first word
    /// (the program) kept, every later word a reference. A first word with
    /// white space in it is not a program name and is a reference too.
    Program,
    /// bn-4j5i: free words handed to something else (`scripts run FILE --
    /// ARGS`): every word a reference.
    Words,
}

/// bn-1fva: an argument of no class whose value the record keeps when it
/// passes a check.
///
/// It records the value as its size (`[REDACTED N bytes]`) when it does
/// not. Applied by [`CommandInfo::for_record_known`](super::CommandInfo::for_record_known)
/// only: a printed line is not changed by it.
///
/// The check is against names teapot already holds, never against the
/// shape of the text alone: a word a person typed is kept only when it is
/// the name of something the project declared, so arbitrary typed text
/// (a password given by mistake) is never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kept {
    /// One session: `anon` or `none` (reserved words), or a valid session
    /// name ([`SessionName`](teapot_core::session::SessionName)) that names a
    /// session the project has ([`Known`](super::Known)); recorded as the
    /// store's name. Every argument named `session` has it (set where the
    /// argument list is derived, not per command).
    Session,
    /// Comma-separated sessions (`--sessions alice,bob`): each element as
    /// [`Session`](Self::Session) keeps it. Every argument named `sessions`
    /// has it.
    SessionList,
    /// Comma-separated check ids or families (`--checks xss.reflected,sqli`):
    /// an element is kept when it is a registered check's id or the family
    /// above one (the part before a `.`), from the engine's check registry
    /// ([`Known`](super::Known)).
    CheckIds,
    /// Comma-separated words of a fixed vocabulary of teapot's own
    /// (`--points query,body`): an element is kept when it is one of them.
    WordList(&'static [&'static str]),
}

/// CLI-only facts about one argument that cannot be derived from its type:
/// whether it is positional, its short flag, its value name and value hint.
///
/// Everything else (long flag, help, required, default, repeated, choices,
/// secret) is derived from the argument struct's schema. The long flag is the
/// field name in kebab case (`max_requests` is `--max-requests`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ArgHint {
    /// The field name in the argument struct (as serialized).
    pub name: &'static str,
    /// Positional rather than a flag. Positional arguments take their order
    /// from the order of hints in [`CommandSpec::args`].
    pub positional: bool,
    /// Takes every remaining word, including ones starting with `-`, after
    /// `--` (for `run -- <cmd…>`). Implies positional; must be last.
    pub trailing: bool,
    /// Short flag, such as `n` for `-n`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short: Option<char>,
    /// Placeholder in usage, such as `FILTER`. Default: the name in capitals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_name: Option<&'static str>,
    /// Completion hint.
    pub hint: ValueHint,
    /// bn-2nvu: an optional repeated positional argument that is also taken
    /// as a flag (`--filter <FILTER>`, repeatable); both forms add to the
    /// same list.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub also_flag: bool,
    /// bn-37b2: how the value is recorded; `None` records it as given. Not
    /// part of `teapot schema`.
    #[serde(skip)]
    pub redact: Option<Redaction>,
    /// bn-3mhv: set when the value (or a form of it) names a file the engine
    /// reads or writes. Not part of `teapot schema`.
    #[serde(skip)]
    pub path: Option<PathForm>,
    /// bn-e3up: set when the argument's grammar takes a flow selector (a flow
    /// ID, `@last`, `@-n`, `@sel`); the one place that says so. Only such
    /// arguments are ever rewritten as selectors (a client's `@sel`, a
    /// confirmation's resolved call); any other string, whatever it holds,
    /// is left as it was given. Default: not a selector. Not part of
    /// `teapot schema`.
    #[serde(skip)]
    pub selector: Option<SelectorKind>,
    /// bn-13yf round 10: the words of teapot's own vocabulary the argument
    /// takes (a scan profile): the record keeps a value that is one of them,
    /// any other text of an argument of no class is recorded as its size.
    /// Not part of `teapot schema`.
    #[serde(skip)]
    pub words: Option<&'static [&'static str]>,
    /// bn-1fva: how the record checks the value before it keeps it
    /// ([`Kept`]). Not part of `teapot schema`.
    #[serde(skip)]
    pub kept: Option<Kept>,
}

/// What kind of flow selector an argument takes ([`ArgHint::selector`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorKind {
    /// One flow (or, for a repeated argument, one per value).
    Flow,
    /// A comma-separated list of flows (`3,@last,@-2`).
    FlowList,
}

impl ArgHint {
    /// A flag (`--name value`) with extra hints to add.
    #[must_use]
    pub const fn flag(name: &'static str) -> Self {
        Self {
            name,
            positional: false,
            trailing: false,
            short: None,
            value_name: None,
            hint: ValueHint::Unknown,
            also_flag: false,
            redact: None,
            path: None,
            selector: None,
            words: None,
            kept: None,
        }
    }

    /// A positional argument.
    #[must_use]
    pub const fn positional(name: &'static str) -> Self {
        Self {
            positional: true,
            ..Self::flag(name)
        }
    }

    /// A trailing positional argument taking every remaining word after `--`.
    #[must_use]
    pub const fn trailing(name: &'static str) -> Self {
        Self {
            positional: true,
            trailing: true,
            hint: ValueHint::CommandName,
            ..Self::flag(name)
        }
    }

    /// Sets the short flag.
    #[must_use]
    pub const fn short(mut self, short: char) -> Self {
        self.short = Some(short);
        self
    }

    /// Sets the value placeholder.
    #[must_use]
    pub const fn value_name(mut self, value_name: &'static str) -> Self {
        self.value_name = Some(value_name);
        self
    }

    /// bn-2nvu: also takes the positional argument as a flag; see
    /// [`ArgHint::also_flag`].
    #[must_use]
    pub const fn also_flag(mut self) -> Self {
        self.also_flag = true;
        self
    }

    /// Sets the completion hint.
    #[must_use]
    pub const fn hint(mut self, hint: ValueHint) -> Self {
        self.hint = hint;
        self
    }

    /// bn-3mhv: says the value names a file, in the given form
    /// ([`PathForm`]); the CLI resolves it against its working directory.
    #[must_use]
    pub const fn path(mut self, form: PathForm) -> Self {
        self.path = Some(form);
        self
    }

    /// bn-e3up: the argument takes a flow selector (see [`ArgHint::selector`]).
    #[must_use]
    pub const fn flow(mut self) -> Self {
        self.selector = Some(SelectorKind::Flow);
        self
    }

    /// bn-e3up: the argument takes a comma-separated list of flow selectors.
    #[must_use]
    pub const fn flow_list(mut self) -> Self {
        self.selector = Some(SelectorKind::FlowList);
        self
    }

    /// bn-37b2: sets how the value is recorded ([`Redaction`]).
    #[must_use]
    pub const fn redact(mut self, redact: Redaction) -> Self {
        self.redact = Some(redact);
        self
    }

    /// bn-13yf round 10: the words of teapot's own vocabulary this argument
    /// takes, which the record keeps ([`ArgHint::words`]).
    #[must_use]
    pub const fn words(mut self, words: &'static [&'static str]) -> Self {
        self.words = Some(words);
        self
    }

    /// bn-1fva: the record keeps the value when it passes `kept`'s check
    /// ([`ArgHint::kept`]).
    #[must_use]
    pub const fn kept(mut self, kept: Kept) -> Self {
        self.kept = Some(kept);
        self
    }
}

/// The declaration of a command. Built in a `const` with [`CommandSpec::new`]
/// and the builder methods; checked when the command is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "a declaration of independent yes/no traits of one command, built in a const"
)]
pub struct CommandSpec {
    /// Dotted name, noun then verb: `flows.list`, `pass.attach`; one segment
    /// for meta commands (`version`, `doctor`). Lowercase ASCII letters, digits
    /// and `-` in each segment.
    pub name: &'static str,
    /// One-line summary for `--help` and command lists. No trailing period.
    pub summary: &'static str,
    /// Longer description for `--help`, if any.
    #[serde(skip_serializing_if = "str::is_empty")]
    pub about: &'static str,
    /// The named collection key of the result envelope: `flows`, `flow`,
    /// `hosts`. Never `advice`, `error` or `data`.
    pub collection: &'static str,
    /// Read-only or mutating.
    pub effect: Effect,
    /// A mutating command that can also run in the CLI's own process when no
    /// engine runs, because it changes project files directly (`projects
    /// init`, `config set`). Read-only commands always can; mutating ones need
    /// a running engine unless this is set. See [`CommandSpec::runs_offline`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub offline: bool,
    /// bn-gg3q: a command that works only in an engine (a read of what only
    /// an engine holds, or, bn-152oa, a change of it), and why, as the rest
    /// of a sentence after `teapot <words>` ("talks to attached
    /// TUIs"). The one place that says a command needs an engine: with it
    /// [`CommandSpec::runs_offline`] is false, so the CLI refuses the
    /// command with [`CommandSpec::engine_refusal`] when no engine runs, an
    /// offline registry answers the same
    /// ([`Registry::register_engine_only`](super::Registry::register_engine_only)),
    /// and the help's effect line says it needs a running engine. A
    /// command that needs an engine only with some arguments (`--wait`)
    /// runs offline and refuses those itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_only: Option<&'static str>,
    /// bn-2ife: the command originates traffic to a target (a replay, a
    /// request, a probe, a crawl). Every such command takes `--session` (the
    /// registry test in `teapot-engine` fails for one that does not), or is
    /// listed there with the reason it does not.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sends: bool,
    /// The highest destructive level the command can reach; see
    /// [`Command::destructive`].
    pub destructive: Destructive,
    /// Real examples for `--help`. At least one, each starting with this
    /// command's words (`teapot flows list`).
    pub examples: &'static [Example],
    /// The "agent workflow" block: the calls before and after this one, with
    /// `--json` output where it shows what to read next. At least one step uses
    /// this command.
    pub workflow: &'static [Example],
    /// CLI hints for arguments that need them; see [`ArgHint`].
    pub args: &'static [ArgHint],
    /// The fields text and pretty output show by default, in order, when
    /// `--fields` is not given (bn-30v: plan 7.3's `flows list` columns).
    /// Empty: every field, `id` first. JSON is not affected. A name ending in
    /// `?` is shown only in a table, and only when some row has a value for
    /// it (bn-drg4: `flows list`'s GraphQL operation).
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub columns: &'static [&'static str],
    /// Text and pretty output lays a table wider than 100 columns out as one
    /// wrapped block per record instead of one line per row. Off by default,
    /// so a list keeps one line per row whatever its data. Not in JSON.
    #[serde(skip)]
    pub wide_as_blocks: bool,
    /// bn-32pm: text and pretty output show a result's nested objects one
    /// fact per line (`health.flows.total  12`) instead of each object as
    /// one `key=value, ...` line. Not in JSON.
    #[serde(skip)]
    pub facts_as_lines: bool,
    /// Text and pretty output leave out a record's fields that hold nothing
    /// (null, an empty string, list or object) when `--fields` does not name
    /// them, so a result with many optional fields shows what it has. Not in
    /// JSON.
    #[serde(skip)]
    pub omit_empty: bool,
    /// The CLI prints streamed items only in JSON. Text and pretty show
    /// the final result.
    #[serde(skip)]
    pub json_only_items: bool,
    /// bn-21o9: text and pretty output show every character that is not
    /// plain ASCII escaped (`h\u{43e}\u{43e}k`), so a script name or path
    /// that only looks like another reads as what it is. Not in JSON.
    #[serde(skip)]
    pub ascii_text: bool,
    /// bn-339l: text and pretty output show a boolean column as a word:
    /// `(column, word when true, word when false)`, so the cell says what it
    /// means without the header. Not in JSON.
    #[serde(skip)]
    pub bool_words: &'static [(&'static str, &'static str, &'static str)],
    /// bn-gg3q: text and pretty output show a null field as a word:
    /// `(field, word)`, at any depth (`oob show`'s `source_verified` is
    /// `unknown` when the server did not say). JSON keeps the null. Not in
    /// JSON.
    #[serde(skip)]
    pub null_words: &'static [(&'static str, &'static str)],
    /// The result field that holds the rows of a table inside a record
    /// (bn-61zf: `scripts reload`'s `scripts`). Text and pretty output print
    /// the other fields as key and value lines, then the rows as a table with
    /// [`CommandSpec::columns`]. Not in JSON.
    #[serde(skip)]
    pub rows_field: Option<&'static str>,
    /// The result field that is a document (bn-30v: `flows export`'s
    /// `content`). When the result has it as a string, text and pretty
    /// output print it alone on stdout, as a file would hold it (escaped at a
    /// terminal, where a line break ends it if it has none), and the advice on
    /// stderr. JSON is not affected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<&'static str>,
    /// bn-1s43: what the CLI shows a person before it asks them to confirm
    /// (see [`Preview`]); `None` for most commands. Not in JSON.
    #[serde(skip)]
    pub preview: Option<Preview>,
}

/// bn-1s43: a look a command declares for its confirmation prompt.
///
/// When a person at a terminal is about to confirm the command (level 2 or
/// 3), the CLI first runs the same call with the boolean argument `flag`
/// set (a call that records nothing, level 1), prints every string of the
/// `text` field of each result row (already escaped by the command), then
/// asks for the confirmation, and sends the confirmed call with the
/// `pin_field` value of each row in the list argument `pin_arg`, unless
/// the caller gave that argument. The command refuses a pinned call whose
/// thing changed since the look, so what is confirmed is what was shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preview {
    /// The argument that makes the call a look: `dry_run`.
    pub flag: &'static str,
    /// The field of each result row holding the lines to show: `preview`.
    pub text: &'static str,
    /// The field of each result row that pins the confirmed call: `digest`.
    pub pin_field: &'static str,
    /// The list argument the pins go in: `digest`.
    pub pin_arg: &'static str,
}

impl CommandSpec {
    /// A read-only, level-1 command with no examples yet.
    #[must_use]
    pub const fn new(name: &'static str, summary: &'static str, collection: &'static str) -> Self {
        Self {
            name,
            summary,
            about: "",
            collection,
            effect: Effect::ReadOnly,
            offline: false,
            engine_only: None,
            sends: false,
            destructive: Destructive::Reversible,
            examples: &[],
            workflow: &[],
            args: &[],
            columns: &[],
            wide_as_blocks: false,
            facts_as_lines: false,
            omit_empty: false,
            json_only_items: false,
            ascii_text: false,
            bool_words: &[],
            null_words: &[],
            rows_field: None,
            document: None,
            preview: None,
        }
    }

    /// Sets the longer description.
    #[must_use]
    pub const fn about(mut self, about: &'static str) -> Self {
        self.about = about;
        self
    }

    /// Marks the command as mutating.
    #[must_use]
    pub const fn mutating(mut self) -> Self {
        self.effect = Effect::Mutating;
        self
    }

    /// Shows streamed items only in JSON CLI output.
    #[must_use]
    pub const fn json_only_items(mut self) -> Self {
        self.json_only_items = true;
        self
    }

    /// Marks the command as one that originates traffic to a target, so it
    /// must take `--session` (see [`CommandSpec::sends`]).
    #[must_use]
    pub const fn sends(mut self) -> Self {
        self.sends = true;
        self
    }

    /// Lets a mutating command run without an engine; see
    /// [`CommandSpec::offline`].
    #[must_use]
    pub const fn offline(mut self) -> Self {
        self.offline = true;
        self
    }

    /// bn-gg3q: a command that works only in an engine; `why`
    /// ends the sentence `teapot <words> ...; no engine runs for this
    /// project` ([`CommandSpec::engine_only`]).
    #[must_use]
    pub const fn needs_engine(mut self, why: &'static str) -> Self {
        self.engine_only = Some(why);
        self
    }

    /// Whether the command can run with no engine: read-only or declared
    /// [`CommandSpec::offline`], and not [`CommandSpec::needs_engine`].
    #[must_use]
    pub const fn runs_offline(&self) -> bool {
        self.engine_only.is_none() && (matches!(self.effect, Effect::ReadOnly) || self.offline)
    }

    /// bn-gg3q: the refusal of a command that declares
    /// [`CommandSpec::needs_engine`], when no engine runs
    /// (`engine-not-running`, exit 2): the CLI's and an offline registry's,
    /// from the one declaration ([`CommandSpec::engine_only`]). `None` for
    /// a command that does not declare it: bn-18t3t, no text of its own.
    #[must_use]
    pub fn engine_refusal(&self) -> Option<CommandError> {
        let words = self.words();
        self.engine_only.map(|why| {
            CommandError::system(
                "engine-not-running",
                format!("teapot {words} {why}; no engine runs for this project"),
            )
            .with_fix("teapot proxy start")
        })
    }

    /// Sets the highest destructive level.
    #[must_use]
    pub const fn destructive(mut self, level: Destructive) -> Self {
        self.destructive = level;
        self
    }

    /// Sets the help examples.
    #[must_use]
    pub const fn examples(mut self, examples: &'static [Example]) -> Self {
        self.examples = examples;
        self
    }

    /// Sets the agent workflow block.
    #[must_use]
    pub const fn workflow(mut self, workflow: &'static [Example]) -> Self {
        self.workflow = workflow;
        self
    }

    /// Sets the CLI hints.
    #[must_use]
    pub const fn args(mut self, args: &'static [ArgHint]) -> Self {
        self.args = args;
        self
    }

    /// Sets the default text columns; see [`CommandSpec::columns`].
    #[must_use]
    pub const fn columns(mut self, columns: &'static [&'static str]) -> Self {
        self.columns = columns;
        self
    }

    /// Lays a too-wide table out as blocks; see [`CommandSpec::wide_as_blocks`].
    #[must_use]
    pub const fn wide_as_blocks(mut self) -> Self {
        self.wide_as_blocks = true;
        self
    }

    /// Shows nested objects one fact per line; see
    /// [`CommandSpec::facts_as_lines`].
    #[must_use]
    pub const fn facts_as_lines(mut self) -> Self {
        self.facts_as_lines = true;
        self
    }

    /// Leaves empty fields out of text records; see
    /// [`CommandSpec::omit_empty`].
    #[must_use]
    pub const fn omit_empty(mut self) -> Self {
        self.omit_empty = true;
        self
    }

    /// Escapes non-ASCII text output; see [`CommandSpec::ascii_text`].
    #[must_use]
    pub const fn ascii_text(mut self) -> Self {
        self.ascii_text = true;
        self
    }

    /// Shows boolean columns as words; see [`CommandSpec::bool_words`].
    #[must_use]
    pub const fn bool_words(
        mut self,
        words: &'static [(&'static str, &'static str, &'static str)],
    ) -> Self {
        self.bool_words = words;
        self
    }

    /// Shows null fields as words; see [`CommandSpec::null_words`].
    #[must_use]
    pub const fn null_words(mut self, words: &'static [(&'static str, &'static str)]) -> Self {
        self.null_words = words;
        self
    }

    /// Names the field of the result that holds a table's rows; see
    /// [`CommandSpec::rows_field`].
    #[must_use]
    pub const fn rows_field(mut self, field: &'static str) -> Self {
        self.rows_field = Some(field);
        self
    }

    /// Names the document field; see [`CommandSpec::document`].
    #[must_use]
    pub const fn document(mut self, field: &'static str) -> Self {
        self.document = Some(field);
        self
    }

    /// bn-1s43: declares the look shown before the confirmation prompt.
    #[must_use]
    pub const fn preview(mut self, preview: Preview) -> Self {
        self.preview = Some(preview);
        self
    }

    /// The command's words on the command line: `flows.list` is `flows list`.
    #[must_use]
    pub fn words(&self) -> String {
        self.name.replace('.', " ")
    }
}

/// Arguments of a command that takes none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

// Written by hand: serde's derive for a struct with no fields makes an empty
// enum, which clippy denies.
impl<'de> Deserialize<'de> for NoArgs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map =
            std::collections::BTreeMap::<String, serde::de::IgnoredAny>::deserialize(deserializer)?;
        map.keys().next().map_or(Ok(Self {}), |key| {
            Err(serde::de::Error::custom(format!(
                "unknown argument `{key}`: this command takes none"
            )))
        })
    }
}

/// The schema extension key that marks a secret argument.
pub const SECRET_MARK: &str = "x-teapot-secret";

/// The schema extension key that marks a secret argument whose audit
/// reference also carries the SHA-256 and byte length of its text.
pub const DIGEST_MARK: &str = "x-teapot-digest";
/// A secret text argument that the audit log identifies by content.
///
/// The reference holds the text's SHA-256 and byte length, never the text
/// reference holds the text's SHA-256 and byte length, never the text
/// (bn-hnd4: `lua eval`'s code). Only for text of enough variety that a
/// digest does not reveal it; a password is a [`Secret`], not this.
///
/// Everything said of [`Secret`] holds here as well.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digested(String);

impl Digested {
    /// Wraps the text.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// The text. Name the use at the call site; never log it.
    #[must_use]
    pub const fn expose(&self) -> &String {
        &self.0
    }
}

impl fmt::Debug for Digested {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Digested(<redacted>)")
    }
}

impl JsonSchema for Digested {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "Digested".into()
    }

    fn schema_id() -> Cow<'static, str> {
        "teapot_api::Digested".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let mut schema = generator.subschema_for::<String>();
        schema.insert("writeOnly".to_owned(), Value::Bool(true));
        schema.insert(SECRET_MARK.to_owned(), Value::Bool(true));
        schema.insert(DIGEST_MARK.to_owned(), Value::Bool(true));
        schema
    }
}

/// A secret argument value: a password, token, cookie or key.
///
/// Using this type is how an argument is declared secret. Its schema carries
/// `"writeOnly": true` and [`SECRET_MARK`], from which the registry marks the
/// argument secret, so the audit log records a reference instead of the value.
/// `Debug` never prints the value. Serialization is transparent so that typed
/// in-process callers can build requests; never log a serialized argument
/// struct, use [`Invocation::redacted_args`](super::Invocation::redacted_args).
///
/// The registry refuses to register an argument whose name looks secret
/// (`password`, `token`, `cookie`, …) unless it has this type.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    /// Wraps a secret value.
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The value. Name the use at the call site; never log it.
    pub const fn expose(&self) -> &T {
        &self.0
    }

    /// Unwraps the value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl<T: JsonSchema> JsonSchema for Secret<T> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        format!("Secret_{}", T::schema_name()).into()
    }

    fn schema_id() -> Cow<'static, str> {
        format!("teapot_api::Secret<{}>", T::schema_id()).into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let mut schema = generator.subschema_for::<T>();
        schema.insert("writeOnly".to_owned(), Value::Bool(true));
        schema.insert(SECRET_MARK.to_owned(), Value::Bool(true));
        schema
    }
}
