//! The command registry (plan 7): commands are data with a dotted name, argument
//! and result types, help text and a handler.
//!
//! Owner: bn-3je.
//!
//! Every action in teapot is a named command. The CLI, the control socket, the
//! TUI and Lua all call the same [`Registry`], so `--json`, `teapot schema` and
//! help fall out of one declaration.
//!
//! - **Declare** a command in `teapot-api::commands::<noun>`: a unit struct
//!   implementing [`Command`] (and [`Streaming`] for commands such as
//!   `flows tail`), with a [`CommandSpec`] in a `const`. See [`command`].
//! - **Handle** it in `teapot-engine::commands::<noun>` by implementing
//!   [`Handler<C>`] (or [`StreamHandler<C>`]) for the same struct, where `C` is
//!   the engine's context type. This crate knows nothing of the engine.
//! - **Register** with [`Registry::register`] (or
//!   [`Registry::register_streaming`]). Registration checks the declaration
//!   and fails with a [`RegistryError`] on a broken rule.
//! - **Wrap** every invocation with [`Middleware`]: the policy lock (bn-3p1)
//!   and the [`AuditLog`].
//! - **Invoke** by name with JSON arguments: [`Registry::invoke`] returns an
//!   [`Envelope`] or a [`CommandError`] carrying one of the five exit codes.
//! - **Describe** for clap and `teapot schema`: [`CommandInfo`] has the derived
//!   [`ArgSpec`] list and the JSON schemas.

pub mod audit;
pub mod command;
pub mod envelope;
pub mod error;
pub mod in_flight;
pub mod middleware;
pub mod paths;
pub mod redaction;
pub mod schema;
// bn-2c0y: the command line grammar the CLI and the TUI share.
pub mod argv;

#[cfg(test)]
mod tests;

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;

pub use audit::{AuditError, AuditLog, AuditRecord, AuditSink, MemorySink, PassInForce};
pub use command::Redaction as ArgClass;
pub use command::{
    ArgHint, CollectItems, Command, CommandSpec, Confirmation, Destructive, Digested, Effect,
    Example, Handler, ItemSink, Items, Kept, NoArgs, NoItems, PathForm, Preview, Redaction, Secret,
    SelectorKind, StreamClosed, StreamHandler, Streaming, ValueHint,
};
pub use envelope::{
    Advice, AdviceLevel, CommandLine, Envelope, EnvelopeError, GateFailed, Reply, default_command,
    from_wire, reading_wire,
};
pub use error::{
    CommandError, ErrorBody, ErrorClass, Exit, Failure, RegistryError, Withheld, reason,
};
pub use in_flight::InFlight;
pub use middleware::{Invocation, Middleware, Outcome, Prepare, Prepared, Replacement};
pub use paths::resolve_paths;
pub use redaction::{
    Known, Recorded, class_by_name, clipped_for_record, filter_for_record, message_for_record,
    reference, text_for_record, url_for_record,
};
pub use schema::{
    ArgKind, ArgSpec, CommandInfo, CommandSchema, ValueType, error_schema, kept_by_name,
};

/// Which front end a request came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientKind {
    /// A `teapot` CLI process (over the socket, or in-process with no engine).
    Cli,
    /// The TUI.
    Tui,
    /// A Lua script (`teapot.cmd`).
    Lua,
    /// Another program speaking the socket protocol.
    Socket,
    /// The engine itself (start-up, jobs).
    Engine,
}

/// Who sent a request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Client {
    /// The front end.
    pub kind: ClientKind,
    /// An identifier the transport assigns (socket connection, TUI client).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl Client {
    /// A client of the given kind with no identifier.
    #[must_use]
    pub const fn new(kind: ClientKind) -> Self {
        Self { kind, id: None }
    }
}

/// One request: command name, JSON arguments and the facts the transport
/// knows about the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Dotted command name.
    pub command: String,
    /// The arguments: a JSON object keyed by field name (`null` is taken as
    /// `{}`).
    pub args: Value,
    /// Who sent it.
    pub client: Client,
    /// The confirmation given for destructive commands.
    pub confirmation: Confirmation,
    /// When it was accepted, from the engine's clock.
    pub at: OffsetDateTime,
}

impl Request {
    /// A request with no confirmation.
    pub fn new(
        command: impl Into<String>,
        args: Value,
        client: Client,
        at: OffsetDateTime,
    ) -> Self {
        Self {
            command: command.into(),
            args,
            client,
            confirmation: Confirmation::None,
            at,
        }
    }

    /// A request for command `K` from typed arguments (TUI, tests).
    ///
    /// # Errors
    ///
    /// Exit 2 (`internal`) if the arguments do not serialize.
    pub fn typed<K: Command>(
        args: &K::Args,
        client: Client,
        at: OffsetDateTime,
    ) -> Result<Self, CommandError> {
        let args = serde_json::to_value(args)
            .map_err(|e| CommandError::system(reason::INTERNAL, e.to_string()))?;
        Ok(Self::new(K::SPEC.name, args, client, at))
    }

    /// Sets the confirmation.
    #[must_use]
    pub const fn confirmed(mut self, confirmation: Confirmation) -> Self {
        self.confirmation = confirmation;
        self
    }
}

type Parsed = Box<dyn Any + Send>;
type RunFuture<'a> = Pin<Box<dyn Future<Output = Result<Envelope, CommandError>> + Send + 'a>>;
type ParseFn = fn(Value) -> Result<(Parsed, Destructive, Effect), serde_json::Error>;
type RunFn<C> =
    for<'a> fn(&'a C, Parsed, &'a Request, &'a mut (dyn ItemSink + Send)) -> RunFuture<'a>;

/// The advice type of a command's own confirmation text (bn-1ocx).
pub const WILL_DO: &str = "will-do";

/// The advice type that names the flows a confirmation asks about (bn-e3up).
///
/// It rides on a confirmation of a call with flow selectors that name a
/// flow by what is current (`@last`, `@-n`, `@sel`): its message is a JSON
/// list of [`Replacement`]s, each the argument, the place in it, the selector
/// as typed and the flow id. Nothing else of the call is in it. A client's
/// yes merges them into its own call, so a selection that moves, or a flow
/// that arrives, while the prompt is open changes nothing.
pub const RESOLVED_CALL: &str = "resolved-call";

/// The message of a [`RESOLVED_CALL`] advice: the replacements as JSON with a
/// space after each `:` and `,`.
///
/// A message is recorded like any text, and the user-information rule reads a
/// run with no white space as one word (th-2j54c8, round 5): compact JSON
/// would be one word with a colon before the `@` of `"@last"`, and its
/// selector would be masked. The spaces end each word at its own value. A
/// client's tests build the message with it, as the engine does.
///
/// # Errors
///
/// A replacement that cannot be written as JSON.
pub fn resolved_call_text(replaced: &[Replacement]) -> Result<String, serde_json::Error> {
    struct Spaced;
    impl serde_json::ser::Formatter for Spaced {
        fn begin_array_value<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                writer.write_all(b", ")
            }
        }
        fn begin_object_key<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                writer.write_all(b", ")
            }
        }
        fn begin_object_value<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
        ) -> std::io::Result<()> {
            writer.write_all(b": ")
        }
    }
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, Spaced);
    replaced.serialize(&mut serializer)?;
    String::from_utf8(out).map_err(<serde_json::Error as serde::ser::Error>::custom)
}

/// The advice type that counts requests sent (bn-e3up).
///
/// It rides on a scope refusal or failure of a command that sends: its
/// message is the number of requests the call wrote to the wire before it
/// stopped, counted by the engine (the job's own account, or none written
/// at all when the refusal came before the first send). `0`
/// proves nothing was sent, so the call may run again; a command that does
/// not say is never assumed to have sent none.
pub const REQUESTS_SENT: &str = "requests-sent";

/// bn-2tajq: what refuses a call before it is to be confirmed
/// (`Handler::confirm_check`).
type CheckFn<C> = for<'a> fn(&'a C, &'a Parsed, &'a mut Withheld) -> CheckFuture<'a>;
type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<(), CommandError>> + Send + 'a>>;

/// bn-1ocx: what a command adds to its confirmation (`Handler::confirm_detail`).
type DetailFn<C> = fn(&C, &Parsed) -> Option<String>;

/// bn-29js: the level the context lowers a call to (`Handler::confirm_level`).
type LevelFn<C> = fn(&C, &Parsed, Destructive) -> Destructive;

/// The flags a call still needs besides `--yes` (`Handler::confirm_requires`).
type RequiresFn<C> = fn(&C, &Parsed) -> Vec<String>;

struct Entry<C> {
    info: CommandInfo,
    parse: ParseFn,
    run: RunFn<C>,
    check: CheckFn<C>,
    detail: DetailFn<C>,
    level: LevelFn<C>,
    requires: RequiresFn<C>,
    /// bn-gg3q: registered by [`Registry::register_engine_only`].
    refuses: bool,
}

/// The future a [`Dynamic`] command's run returns.
pub type DynamicFuture<'a> = RunFuture<'a>;

/// bn-6keo: commands that exist at run time beside the static ones.
///
/// A script's `t.command`. The registry asks it for a name it does not
/// know; such a command goes through the same argument checks, middleware
/// (policy lock, audit) and confirmation as a static one.
pub trait Dynamic<C>: Send + Sync {
    /// The command called `name`, if there is one now.
    fn get(&self, ctx: &C, name: &str) -> Option<CommandInfo>;

    /// Every name there is now, for the nearest-name suggestion.
    fn names(&self, ctx: &C) -> Vec<String>;

    /// Runs `info` with `args`, which the registry has checked against
    /// `info`'s arguments. Dropping the future cancels the command.
    fn run<'a>(
        &'a self,
        ctx: &'a C,
        info: &'a CommandInfo,
        request: &'a Request,
        args: Value,
    ) -> DynamicFuture<'a>;
}

/// The command registry for handlers with context `C`.
pub struct Registry<C> {
    commands: BTreeMap<&'static str, Entry<C>>,
    middleware: Vec<Box<dyn Middleware>>,
    // bn-2b6i8: the audited commands that run.
    in_flight: Option<InFlight>,
    // bn-1nb: the argument hook (`@sel`).
    prepare: Option<Box<dyn Prepare>>,
    // bn-6keo: run-time commands (scripts).
    dynamic: Option<Box<dyn Dynamic<C>>>,
}

impl<C> Default for Registry<C> {
    fn default() -> Self {
        Self {
            commands: BTreeMap::new(),
            middleware: Vec::new(),
            in_flight: None,
            prepare: None,
            dynamic: None,
        }
    }
}

impl<C> std::fmt::Debug for Registry<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("commands", &self.commands.keys().collect::<Vec<_>>())
            .field("middleware", &self.middleware.len())
            .field("in_flight", &self.in_flight)
            .field("prepare", &self.prepare.is_some())
            .field("dynamic", &self.dynamic.is_some())
            .finish()
    }
}

impl<C: Sync + 'static> Registry<C> {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers command `K` with its handler for `C`.
    ///
    /// # Errors
    ///
    /// [`RegistryError`] if the declaration breaks a rule or the name is taken.
    pub fn register<K: Handler<C>>(&mut self) -> Result<(), RegistryError> {
        let info = CommandInfo::of::<K>()?;
        self.insert(Entry {
            info,
            parse: parse::<K>,
            run: run::<C, K>,
            check: check::<C, K>,
            detail: detail::<C, K>,
            level: level::<C, K>,
            requires: requires::<C, K>,
            refuses: false,
        })
    }

    /// Registers streaming command `K` with its handler for `C`.
    ///
    /// # Errors
    ///
    /// As [`Registry::register`].
    pub fn register_streaming<K: StreamHandler<C>>(&mut self) -> Result<(), RegistryError> {
        let info = CommandInfo::of_streaming::<K>()?;
        self.insert(Entry {
            info,
            parse: parse::<K>,
            run: run_streaming::<C, K>,
            check: |_, _, _| no_check(),
            detail: |_, _| None,
            level: |_, _, declared| declared,
            requires: |_, _| Vec::new(),
            refuses: false,
        })
    }

    /// bn-gg3q: registers `K`, which declares
    /// [`CommandSpec::needs_engine`](CommandSpec::needs_engine),
    /// in a registry that has no engine: its arguments are checked as for
    /// any command, then it is refused with
    /// [`CommandSpec::engine_refusal`](CommandSpec::engine_refusal),
    /// the CLI's own refusal, so an in-process caller with no engine gets
    /// the same answer. No handler runs.
    ///
    /// # Errors
    ///
    /// [`RegistryError::EngineOnlyHandler`] when `K` does not declare it,
    /// and as [`Registry::register`].
    pub fn register_engine_only<K: Command>(&mut self) -> Result<(), RegistryError> {
        if K::SPEC.engine_only.is_none() {
            return Err(RegistryError::EngineOnlyHandler(K::SPEC.name));
        }
        let info = CommandInfo::of::<K>()?;
        self.insert(Entry {
            info,
            parse: parse::<K>,
            run: refuse::<C, K>,
            check: |_, _, _| no_check(),
            detail: |_, _| None,
            level: |_, _, declared| declared,
            requires: |_, _| Vec::new(),
            refuses: true,
        })
    }

    /// As [`Registry::register_engine_only`], for a streaming command.
    ///
    /// # Errors
    ///
    /// As [`Registry::register_engine_only`].
    pub fn register_streaming_engine_only<K: Streaming>(&mut self) -> Result<(), RegistryError> {
        if K::SPEC.engine_only.is_none() {
            return Err(RegistryError::EngineOnlyHandler(K::SPEC.name));
        }
        let info = CommandInfo::of_streaming::<K>()?;
        self.insert(Entry {
            info,
            parse: parse::<K>,
            run: refuse::<C, K>,
            check: |_, _, _| no_check(),
            detail: |_, _| None,
            level: |_, _, declared| declared,
            requires: |_, _| Vec::new(),
            refuses: true,
        })
    }

    /// bn-gg3q: every command that declares
    /// [`CommandSpec::needs_engine`](CommandSpec::needs_engine)
    /// but was registered with a handler, for a registry with no engine,
    /// where none may run (`teapot_engine::commands::offline_registry`
    /// refuses to build with one).
    #[must_use]
    pub fn engine_only_with_handlers(&self) -> Vec<&'static str> {
        self.commands
            .values()
            .filter(|e| e.info.spec().engine_only.is_some() && !e.refuses)
            .map(|e| e.info.name())
            .collect()
    }

    /// bn-152oa: the commands registered with a handler that runs, and the
    /// ones registered to be refused ([`Registry::register_engine_only`]):
    /// `(with handler, refused)`. The front end's routing test sorts both
    /// against `CommandSpec::runs_offline`, so a handler no caller can
    /// reach fails a test, whichever bone adds it.
    #[must_use]
    pub fn offline_sides(&self) -> (Vec<&CommandInfo>, Vec<&CommandInfo>) {
        let (refused, handled): (Vec<_>, Vec<_>) = self.commands.values().partition(|e| e.refuses);
        (
            handled.into_iter().map(|e| &e.info).collect(),
            refused.into_iter().map(|e| &e.info).collect(),
        )
    }

    fn insert(&mut self, entry: Entry<C>) -> Result<(), RegistryError> {
        let name = entry.info.name();
        if self.commands.contains_key(name) {
            return Err(RegistryError::Duplicate(name));
        }
        self.commands.insert(name, entry);
        Ok(())
    }

    /// Adds middleware. `before` hooks run in the order added, `after` hooks in
    /// reverse; see [`middleware`].
    pub fn add_middleware(&mut self, middleware: impl Middleware + 'static) {
        self.middleware.push(Box::new(middleware));
    }

    /// bn-2b6i8: counts every audited command in `in_flight`, from before the
    /// first middleware until the last one's `after` has returned, however the
    /// command ends. Once that is closed an audited command is refused before
    /// any middleware runs: nothing could record it.
    pub fn set_in_flight(&mut self, in_flight: InFlight) {
        self.in_flight = Some(in_flight);
    }

    fn admit(
        &self,
        invocation: &Invocation<'_>,
    ) -> Result<Option<in_flight::Running>, CommandError> {
        match &self.in_flight {
            Some(in_flight) if invocation.is_audited() => {
                in_flight.begin(invocation.name()).map(Some).ok_or_else(|| {
                    CommandError::system(
                        crate::socket::protocol::reason::ENGINE_STOPPING,
                        format!(
                            "the engine is stopping and can no longer record {} in the audit log, so it was not run",
                            invocation.command.spec().words()
                        ),
                    )
                    .with_fix("teapot proxy status")
                })
            }
            _ => Ok(None),
        }
    }

    /// bn-1nb: sets the hook that may rewrite arguments before every
    /// invocation (see [`middleware`]).
    pub fn set_prepare(&mut self, prepare: impl Prepare + 'static) {
        self.prepare = Some(Box::new(prepare));
    }

    /// bn-6keo: sets the layer of run-time commands; see [`Dynamic`].
    pub fn set_dynamic(&mut self, dynamic: impl Dynamic<C> + 'static) {
        self.dynamic = Some(Box::new(dynamic));
    }

    /// bn-6keo: a run-time command's description, as the [`Dynamic`]
    /// layer gives it now (`None` for static names and unknown ones).
    #[must_use]
    pub fn get_dynamic(&self, ctx: &C, name: &str) -> Option<CommandInfo> {
        if self.commands.contains_key(name) {
            return None;
        }
        self.dynamic.as_ref()?.get(ctx, name)
    }

    /// One command's description.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CommandInfo> {
        self.commands.get(name).map(|e| &e.info)
    }

    /// Every command, by name.
    pub fn commands(&self) -> impl Iterator<Item = &CommandInfo> {
        self.commands.values().map(|e| &e.info)
    }

    /// Runs one request through middleware and the handler.
    ///
    /// Items of a streaming command go to `items`; pass [`NoItems`] otherwise.
    ///
    /// # Errors
    ///
    /// A [`CommandError`]: exit 1 for an unknown command or arguments that do
    /// not parse, or a missing `--yes`; exit 4 for a refusal by middleware or
    /// a missing human confirmation; whatever the handler returned otherwise.
    pub async fn invoke(
        &self,
        ctx: &C,
        request: &Request,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        // bn-1nb: `@sel` and the like, resolved once, before anything else.
        let prepared = match &self.prepare {
            Some(hook) => hook.prepare(request)?,
            None => None,
        };
        let (rewritten, advice) = match prepared {
            Some(p) => (
                Some(Request {
                    args: p.args,
                    ..request.clone()
                }),
                p.advice,
            ),
            None => (None, Vec::new()),
        };
        let sent = request;
        let request = rewritten.as_ref().unwrap_or(request);
        let mut result = self.invoke_prepared(ctx, request, items).await;
        // bn-e3up: a confirmation names the call it asks about, selectors
        // resolved, when they were any.
        result = match result {
            Err(e) if e.reason() == reason::CONFIRMATION_REQUIRED => {
                let replaced = self
                    .prepare
                    .as_ref()
                    .map_or_else(Vec::new, |hook| hook.replacements(sent, request));
                Err(match resolved_call_text(&replaced) {
                    Ok(text) if !replaced.is_empty() => {
                        e.with_advice(Advice::new(AdviceLevel::Info, RESOLVED_CALL, text))
                    }
                    _ => e,
                })
            }
            other => other,
        };
        if let Ok(envelope) = &mut result {
            envelope.advice.extend(advice);
            if rewritten.is_some()
                && let Some(hook) = &self.prepare
            {
                hook.finish(sent, envelope);
            }
        }
        result
    }

    async fn invoke_prepared(
        &self,
        ctx: &C,
        request: &Request,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let Some(entry) = self.commands.get(request.command.as_str()) else {
            // bn-6keo: a run-time command, or the nearest name.
            if let Some(info) = self.get_dynamic(ctx, &request.command) {
                return self.invoke_dynamic(ctx, &info, request).await;
            }
            return Err(self.unknown(ctx, &request.command));
        };
        let args = check_args(&entry.info, &request.args)?;
        let help = format!("teapot {} --help", entry.info.spec().words());
        let (parsed, declared, effect) = (entry.parse)(args).map_err(|e| {
            let message = e.to_string();
            // bn-2vt5: serde names a left-out field as "missing field `key`".
            let missing: Vec<String> = message
                .split_once("missing field `")
                .and_then(|(_, rest)| rest.split_once('`'))
                .map_or_else(Vec::new, |(name, _)| vec![name.to_owned()]);
            CommandError::usage(reason::INVALID_ARGUMENTS, message)
                .with_missing(missing)
                .with_fix(crate::registry::CommandLine::from_call_clean(help.clone()))
        })?;
        // bn-29js: a context may lower the level, never raise it.
        let destructive = (entry.level)(ctx, &parsed, declared).min(declared);
        let invocation = Invocation {
            command: &entry.info,
            request,
            destructive,
            effect,
        };
        // Dropped after `unfinished`, so after the audit row is handed in.
        let _running = self.admit(&invocation)?;

        let before = self
            .middleware
            .iter()
            .try_for_each(|m| m.before(&invocation));
        let mut unfinished = Unfinished::new(&self.middleware, invocation);
        let result = match before.and_then(|()| confirm(&entry.info, destructive, request)) {
            Ok(()) => (entry.run)(ctx, parsed, request, items).await,
            Err(e) if e.reason() == reason::CONFIRMATION_REQUIRED => {
                let mut known = Withheld::default();
                let check = (entry.check)(ctx, &parsed, &mut known);
                Err(match check.await {
                    Ok(()) => explain(
                        with_requirements(e, &(entry.requires)(ctx, &parsed)),
                        (entry.detail)(ctx, &parsed),
                    ),
                    Err(refused) => refused.withhold(&known),
                })
            }
            Err(e) => Err(e),
        };
        // bn-2vhz: a failure's fix that reruns this command keeps what the
        // call already gave, `--yes` included.
        let result = result.map_err(|e| complete_fix(e, &entry.info, destructive, request));
        unfinished.finished(&result);
        result
    }
}

impl<C: Sync + 'static> Registry<C> {
    /// bn-6keo: the error for a name no command has, with the nearest name
    /// (static or run-time) as the fix.
    fn unknown(&self, ctx: &C, name: &str) -> CommandError {
        let dynamic = self
            .dynamic
            .as_ref()
            .map_or_else(Vec::new, |d| d.names(ctx));
        let names = self
            .commands
            .keys()
            .copied()
            .chain(dynamic.iter().map(String::as_str));
        teapot_core::filter::error::nearest(name, names).map_or_else(
            || {
                CommandError::usage(reason::UNKNOWN_COMMAND, format!("no command named {name}"))
                    .with_fix("teapot --help")
            },
            |near| {
                CommandError::usage(
                    reason::UNKNOWN_COMMAND,
                    format!("no command named {name}; did you mean {near}?"),
                )
                .with_fix(crate::registry::CommandLine::from_call_clean(format!(
                    "teapot {} --help",
                    near.replace('.', " ")
                )))
            },
        )
    }

    /// bn-6keo: one run-time command through the same steps as a static
    /// one: arguments, middleware, confirmation, handler, middleware.
    async fn invoke_dynamic(
        &self,
        ctx: &C,
        info: &CommandInfo,
        request: &Request,
    ) -> Result<Envelope, CommandError> {
        let dynamic = self
            .dynamic
            .as_ref()
            .ok_or_else(|| CommandError::system(reason::INTERNAL, "no run-time command layer"))?;
        let args = check_args(info, &request.args)?;
        let args = check_values(info, args)?;
        let destructive = info.spec().destructive;
        let invocation = Invocation {
            command: info,
            request,
            destructive,
            effect: info.spec().effect,
        };
        let _running = self.admit(&invocation)?;
        let before = self
            .middleware
            .iter()
            .try_for_each(|m| m.before(&invocation));
        let mut unfinished = Unfinished::new(&self.middleware, invocation);
        let result = match before.and_then(|()| confirm(info, destructive, request)) {
            Ok(()) => dynamic.run(ctx, info, request, args).await,
            Err(e) => Err(e),
        };
        unfinished.finished(&result);
        result
    }
}

/// bn-6keo: checks the values of a run-time command's arguments against
/// its argument list (its handler has no Rust type to parse them into):
/// required ones present, each of its declared type. `null` counts as
/// absent and is dropped.
fn check_values(info: &CommandInfo, args: Value) -> Result<Value, CommandError> {
    let help = format!("teapot {} --help", info.spec().words());
    let mut map = match args {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    map.retain(|_, v| !v.is_null());
    for arg in info.args() {
        let Some(value) = map.get(&arg.name) else {
            if arg.required {
                return Err(CommandError::usage(
                    reason::INVALID_ARGUMENTS,
                    format!("{} needs --{}", info.name(), arg.long),
                )
                .with_fix(crate::registry::CommandLine::from_call_clean(help)));
            }
            continue;
        };
        let fits = match &arg.value {
            ValueType::Boolean => value.is_boolean(),
            ValueType::String => value.is_string(),
            ValueType::Integer => value.is_i64() || value.is_u64(),
            ValueType::Number => value.is_number(),
            ValueType::Choice(choices) => value
                .as_str()
                .is_some_and(|v| choices.iter().any(|c| c == v)),
        };
        if !fits {
            return Err(CommandError::usage(
                reason::INVALID_ARGUMENTS,
                format!(
                    "{}: --{} takes {}, not {value}",
                    info.name(),
                    arg.long,
                    match &arg.value {
                        ValueType::Boolean => "true or false",
                        ValueType::String => "text",
                        ValueType::Integer => "a whole number",
                        ValueType::Number => "a number",
                        ValueType::Choice(_) => "one of its choices",
                    }
                ),
            )
            .with_fix(crate::registry::CommandLine::from_call_clean(help)));
        }
    }
    Ok(Value::Object(map))
}

/// Rejects arguments that are not an object or name an argument the command
/// does not have; `null` is `{}`.
fn check_args(info: &CommandInfo, args: &Value) -> Result<Value, CommandError> {
    let help = format!("teapot {} --help", info.spec().words());
    let map = match args {
        Value::Null => return Ok(Value::Object(Map::new())),
        Value::Object(map) => map,
        _ => {
            return Err(CommandError::usage(
                reason::INVALID_ARGUMENTS,
                "arguments must be a JSON object",
            )
            .with_fix(crate::registry::CommandLine::from_call_clean(help)));
        }
    };
    if let Some(unknown) = map.keys().find(|k| info.arg(k).is_none()) {
        let known: Vec<String> = info
            .args()
            .iter()
            .map(|a| format!("--{}", a.long))
            .collect();
        let known = if known.is_empty() {
            "none".to_owned()
        } else {
            known.join(", ")
        };
        return Err(CommandError::usage(
            reason::UNKNOWN_ARGUMENT,
            format!(
                "{} has no argument {unknown}; it takes: {known}",
                info.name()
            ),
        )
        .with_fix(crate::registry::CommandLine::from_call_clean(help)));
    }
    Ok(args.clone())
}

/// The command line a person runs at a terminal for a level-3 call (bn-61zf):
/// the call's own words and arguments as the CLI takes them, or, when the
/// command has a look (`Preview`, as `scripts trust` has), the look first:
/// the same line with `--dry-run`, which an agent may run and show a person
/// before the person confirms.
fn person_command(info: &CommandInfo, args: &Value) -> (String, bool, bool) {
    recorded_line(info, args, true, &Known::EMPTY)
}

/// What a printed command says after a redacted line.
///
/// A line is redacted when its arguments lost something to the record (user information of a URL, a masked value, a
/// header or body left out): the line is not the call as typed. One text
/// for every derived command (bn-36jp's scan and crawl, the confirmation
/// errors, advice).
pub const REDACTED_COMMAND_NOTE: &str = " (credentials and secret values are redacted in \
     that command; give the arguments as you gave them)";

/// [`REDACTED_COMMAND_NOTE`] when `redacted`, else nothing.
#[must_use]
pub const fn redacted_note(redacted: bool) -> &'static str {
    if redacted { REDACTED_COMMAND_NOTE } else { "" }
}

/// The line for `args` as it is printed back to its caller
/// ([`CommandInfo::for_line`]), whether that changed it, and whether it
/// holds text the record keeps as a size alone
/// ([`CommandInfo::for_record_known`] with `known`; such a line is never
/// stored).
pub(crate) fn recorded_line(
    info: &CommandInfo,
    args: &Value,
    preview: bool,
    known: &Known,
) -> (String, bool, bool) {
    let printed = info.for_line(args);
    let line = command_line(info, &printed, preview);
    // bn-2tajq: a secret argument is never on the line, which then lacks it.
    let mut secrets = info.args().iter().filter(|arg| arg.secret);
    let lacks = secrets.any(|arg| {
        let given = args.get(&arg.name);
        given.is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|v| !v.is_empty()))
    });
    let redacted = lacks || line != command_line(info, args, preview);
    // Held when the line shows text the record keeps as a size. A value equal
    // to its declared default is not on the line, so it is compared as it is.
    let mut record = info.for_record_known(args, known);
    if let (Value::Object(record), Value::Object(printed)) = (&mut record, &printed) {
        for arg in info.args() {
            if let Some(value) = printed.get(&arg.name)
                && arg.default.as_ref() == Some(value)
            {
                record.insert(arg.name.clone(), value.clone());
            }
        }
    }
    let held = line != command_line(info, &record, preview);
    (line, redacted, held)
}

/// The line of a call of `K` with `args`, as the CLI takes it, in its
/// recorded form, that says whether recording changed it.
///
/// bn-36jp: a derived command is printed, stored in job rows and results
/// and repeated in advice, so it is built from the arguments as the audit
/// log records them ([`CommandInfo::for_line`]): a URL argument (`target`,
/// `url`, ...) without user information and with sensitive or
/// secret-formatted parameter values masked (`[REDACTED]`); an argument
/// whose recorded form is a reference (a header, a cookie, a body) is left
/// out. `true` when any argument lost something, so the caller can say the
/// line is not the call as typed.
#[must_use]
pub fn call_command<K: Command>(args: &K::Args) -> Option<CommandLine> {
    call_command_known::<K>(args, &Known::EMPTY)
}

/// bn-1fva: [`call_command`] whose line is stored when the record keeps
/// every argument of no class on it.
///
/// Kept: a session the project has, a registered check id, a word of a
/// fixed list ([`Known`], [`CommandInfo::for_record_known`]). A line with
/// any other typed text is held, as with [`call_command`].
#[must_use]
pub fn call_command_known<K: Command>(args: &K::Args, known: &Known) -> Option<CommandLine> {
    let info = CommandInfo::of::<K>().ok()?;
    let value = serde_json::to_value(args).ok()?;
    let (line, redacted, held) = recorded_line(&info, &value, false, known);
    Some(CommandLine::from_call_held(line, redacted, held))
}

/// The call's own words and arguments as the CLI takes them (secret
/// arguments left out); with `preview`, a command's look ([`person_command`]).
fn command_line(info: &CommandInfo, args: &Value, preview: bool) -> String {
    let spec = info.spec();
    let mut line = format!("teapot {}", spec.words());
    let Value::Object(map) = args else {
        return line;
    };
    let quote = crate::shell::word;
    let words = |value: &Value| -> Vec<String> {
        match value {
            Value::String(s) => vec![quote(s)],
            Value::Number(n) => vec![n.to_string()],
            Value::Array(items) => items
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(quote(s)),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    };
    let mut positional: Vec<_> = info
        .args()
        .iter()
        .filter(|a| a.position.is_some() && !a.secret)
        .collect();
    positional.sort_by_key(|a| a.position);
    // A positional after one that is absent would be read as the absent one
    // (`sitemap show status:5xx` is host `status:5xx`): it is given by its
    // flag instead.
    let mut gap = false;
    for arg in positional {
        let given = map.get(&arg.name).map(words).filter(|w| !w.is_empty());
        let Some(given) = given else {
            gap = true;
            continue;
        };
        for word in given {
            line.push(' ');
            if gap {
                let _ = write!(line, "--{} ", arg.name.replace('_', "-"));
            }
            line.push_str(&word);
        }
    }
    if let Some(look) = spec.preview.as_ref().filter(|_| preview) {
        let _ = write!(line, " --{}", look.flag.replace('_', "-"));
        return line;
    }
    for arg in info
        .args()
        .iter()
        .filter(|a| a.position.is_none() && !a.secret)
    {
        let Some(value) = map.get(&arg.name) else {
            continue;
        };
        match arg.kind {
            ArgKind::Switch => {
                if value == &Value::Bool(true) && arg.default != Some(Value::Bool(true)) {
                    let _ = write!(line, " --{}", arg.long);
                }
            }
            ArgKind::Single | ArgKind::Repeated => {
                if arg.default.as_ref() == Some(value) {
                    continue;
                }
                for word in words(value) {
                    let _ = write!(line, " --{} {word}", arg.long);
                }
            }
        }
    }
    line
}

fn confirm(info: &CommandInfo, level: Destructive, request: &Request) -> Result<(), CommandError> {
    if level.is_confirmed_by(request.confirmation) {
        return Ok(());
    }
    let words = info.spec().words();
    // bn-3o32: the line is built from the arguments as the audit log records
    // them. When recording changed it, it is not runnable: it is shown in the
    // message with the note, and no fix is given.
    Err(match level {
        Destructive::HumanOnly => {
            let (line, redacted, held) = person_command(info, &request.args);
            let line = CommandLine::from_call_held(line, redacted, held);
            CommandError::refused(
                reason::HUMAN_CONFIRMATION_REQUIRED,
                format!("teapot {words} needs a person to confirm it at a terminal"),
            )
            .with_fix(line)
        }
        Destructive::Confirm | Destructive::Reversible => {
            // bn-slr6 (bn-7121): the whole call with --yes, so the fix runs as
            // printed (it was the command's words alone).
            let (line, redacted, held) = recorded_line(info, &request.args, false, &Known::EMPTY);
            let line = CommandLine::from_call_held(format!("{line} --yes"), redacted, held);
            CommandError::usage(
                reason::CONFIRMATION_REQUIRED,
                format!("teapot {words} is destructive; confirm it with --yes"),
            )
            .with_fix(line)
        }
    })
}

/// bn-2vhz: the confirmation error's fix with the flags the command is known
/// to need besides `--yes` (a macro that names another session's secrets
/// needs `--session`), so one rerun gets past both.
fn with_requirements(error: CommandError, needs: &[String]) -> CommandError {
    if needs.is_empty() {
        return error;
    }
    let Some(mut line) = error.fix().map(ToOwned::to_owned) else {
        return error;
    };
    for need in needs {
        let flag = need.split(' ').next().unwrap_or(need);
        if !line.split(' ').any(|w| w == flag) {
            line.push(' ');
            line.push_str(need);
        }
    }
    rewrite_fix(error, line)
}

/// `error` with its fix replaced (everything else kept).
fn rewrite_fix(error: CommandError, fix: String) -> CommandError {
    error.set_fix(fix)
}

/// bn-2vhz: a failed call's fix that reruns this same command, on a call
/// that was confirmed with `--yes`, keeps the `--yes`: the rerun needs it
/// as much as the call did. A fix for another command, a look (`--dry-run`)
/// or help is left alone.
fn complete_fix(
    error: CommandError,
    info: &CommandInfo,
    level: Destructive,
    request: &Request,
) -> CommandError {
    let Some(fix) = error.fix().map(ToOwned::to_owned) else {
        return error;
    };
    let head = format!("teapot {}", info.spec().words());
    let same = fix == head || fix.starts_with(&format!("{head} "));
    let words: Vec<&str> = fix.split(' ').collect();
    let skip = ["--yes", "--dry-run", "--help", "-h"];
    if !same
        || !matches!(level, Destructive::Confirm)
        || request.confirmation != Confirmation::Yes
        || words.iter().any(|w| skip.contains(w))
    {
        return error;
    }
    rewrite_fix(error, format!("{fix} --yes"))
}

/// bn-1ocx: the command's own words in a missing-confirmation error: in its
/// message (an agent reads it) and as a `will-do` advice (a prompt shows it
/// before it asks).
fn explain(error: CommandError, detail: Option<String>) -> CommandError {
    let Some(detail) = detail else {
        return error;
    };
    let fix = error.fix().map(ToOwned::to_owned);
    let mut out = CommandError::new(
        error.class(),
        reason::CONFIRMATION_REQUIRED,
        format!("{}: {detail}", error.message()),
    )
    .with_advice(Advice::new(AdviceLevel::Info, WILL_DO, detail));
    if let Some(fix) = fix {
        out = out.with_fix(crate::registry::CommandLine::from_call_clean(fix));
    }
    out
}

fn check<'a, C: Sync + 'static, K: Handler<C>>(
    ctx: &'a C,
    parsed: &'a Parsed,
    known: &'a mut Withheld,
) -> CheckFuture<'a> {
    match parsed.downcast_ref::<K::Args>() {
        Some(args) => Box::pin(K::confirm_check(ctx, args, known)),
        None => no_check(),
    }
}

fn no_check<'a>() -> CheckFuture<'a> {
    Box::pin(std::future::ready(Ok(())))
}

fn detail<C: Sync + 'static, K: Handler<C>>(ctx: &C, parsed: &Parsed) -> Option<String> {
    parsed
        .downcast_ref::<K::Args>()
        .and_then(|args| K::confirm_detail(ctx, args))
}

fn requires<C: Sync + 'static, K: Handler<C>>(ctx: &C, parsed: &Parsed) -> Vec<String> {
    parsed
        .downcast_ref::<K::Args>()
        .map_or_else(Vec::new, |args| K::confirm_requires(ctx, args))
}

fn level<C: Sync + 'static, K: Handler<C>>(
    ctx: &C,
    parsed: &Parsed,
    declared: Destructive,
) -> Destructive {
    parsed
        .downcast_ref::<K::Args>()
        .map_or(declared, |args| K::confirm_level(ctx, args, declared))
}

fn parse<K: Command>(args: Value) -> Result<(Parsed, Destructive, Effect), serde_json::Error> {
    let args: K::Args = serde_json::from_value(args)?;
    let level = K::destructive(&args).min(K::SPEC.destructive);
    let effect = K::effect(&args);
    Ok((Box::new(args), level, effect))
}

fn downcast<K: Command>(parsed: Parsed) -> Result<K::Args, CommandError> {
    parsed
        .downcast::<K::Args>()
        .map(|b| *b)
        .map_err(|_| CommandError::system(reason::INTERNAL, "argument type mismatch"))
}

fn finish<K: Command>(reply: Reply<K::Output>) -> Result<Envelope, CommandError> {
    // The reply to the caller: its lines run as printed.
    let value = envelope::for_person(|| serde_json::to_value(&reply.value)).map_err(|e| {
        CommandError::system(reason::INTERNAL, format!("result did not serialize: {e}"))
    })?;
    Ok(Envelope {
        key: K::SPEC.collection.into(),
        value,
        advice: reply.advice,
        exit: if reply.gate.is_some() {
            Exit::GateFailed
        } else {
            Exit::Success
        },
    })
}

fn run<'a, C: Sync + 'static, K: Handler<C>>(
    ctx: &'a C,
    parsed: Parsed,
    request: &'a Request,
    _items: &'a mut (dyn ItemSink + Send),
) -> RunFuture<'a> {
    Box::pin(async move {
        let args = downcast::<K>(parsed)?;
        finish::<K>(K::run_with_request(ctx, args, request).await?)
    })
}

/// bn-gg3q: the run of a command registered by
/// [`Registry::register_engine_only`].
fn refuse<'a, C: Sync + 'static, K: Command>(
    _ctx: &'a C,
    _parsed: Parsed,
    _request: &'a Request,
    _items: &'a mut (dyn ItemSink + Send),
) -> RunFuture<'a> {
    Box::pin(std::future::ready(Err(K::SPEC
        .engine_refusal()
        .unwrap_or_else(|| {
            // Registration checks the mark; a spec without it never gets here.
            CommandError::system(
                reason::INTERNAL,
                format!(
                    "teapot {} is registered engine-only without the mark",
                    K::SPEC.words()
                ),
            )
        }))))
}

fn run_streaming<'a, C: Sync + 'static, K: StreamHandler<C>>(
    ctx: &'a C,
    parsed: Parsed,
    _request: &'a Request,
    items: &'a mut (dyn ItemSink + Send),
) -> RunFuture<'a> {
    Box::pin(async move {
        let args = downcast::<K>(parsed)?;
        finish::<K>(K::run(ctx, args, Items::new(items)).await?)
    })
}

/// bn-f6h6: runs the middleware's `after` for one invocation exactly once:
/// with its result when it ends, or, when its future is dropped first (the
/// caller went away: Ctrl-C on a `--wait`, Esc in the TUI), with a
/// [`reason::CANCELLED`] failure. So an audited command whose caller left
/// (a scan started with `--wait`, whose job goes on sending) still has its
/// audit row.
struct Unfinished<'a> {
    middleware: &'a [Box<dyn Middleware>],
    invocation: Invocation<'a>,
    done: bool,
}

impl<'a> Unfinished<'a> {
    const fn new(middleware: &'a [Box<dyn Middleware>], invocation: Invocation<'a>) -> Self {
        Self {
            middleware,
            invocation,
            done: false,
        }
    }

    fn after(&self, outcome: Outcome<'_>) {
        for m in self.middleware.iter().rev() {
            m.after(&self.invocation, outcome);
        }
    }

    fn finished(&mut self, result: &Result<Envelope, CommandError>) {
        self.done = true;
        self.after(match result {
            Ok(envelope) => Outcome::Done(envelope),
            Err(error) => Outcome::Failed(error),
        });
    }
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if !self.done {
            let error = CommandError::system(
                reason::CANCELLED,
                "the caller went away before the command ended; it was cancelled",
            );
            self.after(Outcome::Failed(&error));
        }
    }
}
