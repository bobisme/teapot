//! Reach the engine through the control socket, or open the store read-only for
//! read-only commands when no engine runs.
//!
//! Owner: bn-1qi.
//!
//! A parsed command line becomes a [`Call`] sent to a [`Backend`]:
//!
//! - An engine runs for the project: the call goes to it over the control
//!   socket, for every command ([`SocketEngines`]: discovery and the client
//!   of bn-2rt, wired by bn-6vy). After `proxy stop` the CLI waits for the
//!   engine to be gone.
//! - No engine runs and the command is `proxy start`: [`Start`] runs the
//!   engine from this process (bn-6vy).
//! - No engine runs and the command runs offline (`CommandSpec::runs_offline`:
//!   read-only and not `.needs_engine(..)`, or a mutating command declared
//!   `.offline()` because it edits project files directly): the call runs in
//!   this process ([`InProcess`]) through
//!   `teapot_engine::commands::offline_registry`.
//! - No engine runs and the command needs one (mutating, not declared
//!   offline, or read-only and `.needs_engine(..)`): exit 2 with
//!   `CommandSpec::engine_refusal` and the command that starts one.
//!
//! [`invoke`] adds the confirmation step: the registry decides whether an
//! invocation needs one; when it says so and a person is at the terminal, the
//! CLI asks and sends the call again with the answer.

use std::ffi::OsString;
use std::future::Future;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use serde_json::Value;
use teapot_api::commands::browser as browser_api;
use teapot_api::commands::proxy::{self as proxy_api, ProxyStartArgs};
use teapot_api::commands::run as run_api;
use teapot_api::registry::{
    Client, ClientKind, CommandError, CommandInfo, Confirmation, Envelope, ItemSink, Preview,
    Registry, Request, reason,
};
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_engine::commands::proxy::{self, FoundEngine, StartRequest};
use teapot_engine::commands::run as engine_run;
use teapot_store::project::{ProjectDir, ProjectError};
use time::OffsetDateTime;

/// One command to run: what the socket protocol carries (`{command, args}`)
/// plus the confirmation the CLI collected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// Dotted command name.
    pub command: String,
    /// Arguments, a JSON object.
    pub args: Value,
    /// The confirmation given.
    pub confirmation: Confirmation,
}

/// Something that runs commands: the engine over its socket, or the registry
/// in this process.
pub trait Backend {
    /// Runs one call. Items of a streaming command go to `items` as they
    /// arrive; the final envelope, or the error, is returned.
    ///
    /// # Errors
    ///
    /// The command's [`CommandError`], or exit 2 when the engine cannot be
    /// reached.
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError>;

    /// Whether this process prints the final envelope (or the error). False
    /// for the engine under playpen: its launcher prints the one final
    /// envelope for the run (bn-6vy).
    fn prints_result(&self) -> bool {
        true
    }

    /// bn-3mhv: whether a call goes to an engine process, which has another
    /// working directory: the file arguments are then made absolute first.
    fn reaches_engine(&self) -> bool {
        false
    }
}

/// Finds the engine running for a project.
pub trait Engines {
    /// The engine's backend, or `None` when none runs. An engine that is live
    /// but does not answer is an error (exit 2, "busy"), never `None`, so the
    /// CLI never treats a slow engine as absent (plan 5.1).
    ///
    /// # Errors
    ///
    /// Exit 2 when an engine exists but cannot be reached or fails the
    /// handshake.
    fn connect(&self, project: Option<&Path>) -> Result<Option<Box<dyn Backend>>, CommandError>;

    /// Like [`Engines::connect`], for the one question that must never hold
    /// up or fail a command: the engine's script commands (bn-61zf). It waits
    /// at most [`LISTING_WAIT`] for each step (the lock's database, the
    /// handshake, the reply), so a stale, stuck or foreign engine costs a
    /// fraction of a second and the caller falls back to the built-in
    /// catalog. The default is `connect`.
    ///
    /// # Errors
    ///
    /// As `connect`, within the shorter bounds.
    fn connect_for_listing(
        &self,
        project: Option<&Path>,
    ) -> Result<Option<Box<dyn Backend>>, CommandError> {
        self.connect(project)
    }

    /// bn-2boh: engines a thread can open its own connection with (the
    /// progress of `scan start --wait`); `None` when there are none.
    fn detached(&self) -> Option<SocketEngines> {
        None
    }
}

/// How long the script-command listing waits for the engine at each step:
/// the project ID, the handshake and the reply (bn-61zf: about 300 ms).
pub const LISTING_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

/// No engine ever runs: for tests of the offline path.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEngine;

#[cfg(test)]
impl Engines for NoEngine {
    fn connect(&self, _project: Option<&Path>) -> Result<Option<Box<dyn Backend>>, CommandError> {
        Ok(None)
    }
}

/// Finds the engine by project ID over its control socket
/// (`teapot_engine::commands::proxy::find_engine`).
#[derive(Debug, Clone)]
pub struct SocketEngines {
    env: teapot_core::dirs::Env,
}

impl SocketEngines {
    /// Discovery with this process's environment (`XDG_RUNTIME_DIR` names
    /// where sockets are).
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            env: std::env::vars_os().collect(),
        }
    }
}

pub fn locate_error(error: ProjectError) -> CommandError {
    match error {
        ProjectError::NotOwned { .. } => {
            CommandError::refused("project-not-owned", error.to_string())
                .with_fix("teapot projects init --project <your own directory>")
        }
        other => CommandError::system("project-error", other.to_string()).with_fix("teapot doctor"),
    }
}

impl SocketEngines {
    fn connect_with(
        &self,
        project: Option<&Path>,
        config: &DiscoveryConfig,
    ) -> Result<Option<Box<dyn Backend>>, CommandError> {
        let cwd = std::env::current_dir().map_err(|e| {
            CommandError::system(
                "no-working-directory",
                format!("cannot read the working directory: {e}"),
            )
        })?;
        let dir = teapot_store::project::locate(project, &cwd, &self.env)
            .map_err(locate_error)?
            .dir;
        let found = proxy::find_engine(&dir, &self.env, config)?;
        Ok(found.map(|found| Box::new(SocketBackend { dir, found }) as Box<dyn Backend>))
    }
}

impl Engines for SocketEngines {
    fn connect(&self, project: Option<&Path>) -> Result<Option<Box<dyn Backend>>, CommandError> {
        self.connect_with(project, &DiscoveryConfig::default())
    }

    fn detached(&self) -> Option<SocketEngines> {
        Some(self.clone())
    }

    fn connect_for_listing(
        &self,
        project: Option<&Path>,
    ) -> Result<Option<Box<dyn Backend>>, CommandError> {
        let base = DiscoveryConfig::default();
        let config = DiscoveryConfig {
            start_grace: LISTING_WAIT,
            client: teapot_api::socket::client::ClientConfig {
                handshake_timeout: LISTING_WAIT,
                request_timeout: Some(LISTING_WAIT),
                ..base.client.clone()
            },
            ..base
        };
        self.connect_with(project, &config)
    }
}

/// The running engine, over its control socket.
#[derive(Debug)]
pub struct SocketBackend {
    dir: ProjectDir,
    found: FoundEngine,
}

impl Backend for SocketBackend {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        call_engine(&self.dir, &mut self.found, call, items)
    }

    fn reaches_engine(&self) -> bool {
        true
    }
}

/// bn-1n7m: the engine on another host (`--remote DEST`), over ssh
/// ([`crate::remote`]). Every command goes there: [`Engines::connect`]
/// never answers "no engine", so no command runs offline here, and no
/// local project or store is opened.
#[derive(Debug, Clone)]
pub struct RemoteEngines {
    remote: crate::remote::Remote,
}

impl RemoteEngines {
    /// Engines at `remote`.
    #[must_use]
    pub const fn new(remote: crate::remote::Remote) -> Self {
        Self { remote }
    }
}

impl Engines for RemoteEngines {
    fn connect(&self, _project: Option<&Path>) -> Result<Option<Box<dyn Backend>>, CommandError> {
        let connection = self.remote.connect(ClientKind::Cli)?;
        Ok(Some(Box::new(RemoteBackend {
            remote: self.remote.clone(),
            connection,
        })))
    }
}

/// The engine on another host, over one ssh connection.
#[derive(Debug)]
pub struct RemoteBackend {
    remote: crate::remote::Remote,
    connection: teapot_api::socket::client::Connection,
}

impl Backend for RemoteBackend {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.remote.refuse_local(&call.command, &call.args)?;
        let mut args = call.args.clone();
        // bn-2tc: `requests send --body -` reads standard input here; a
        // file argument is the remote host's and was checked absolute
        // (`remote::check_paths`), so nothing else changes.
        if call.command
            == <teapot_api::commands::requests::RequestsSend as teapot_api::registry::Command>::SPEC
                .name
            && let Value::Object(map) = &mut args
        {
            teapot_engine::commands::requests::localize(map, Path::new("/"), &mut || {
                let mut bytes = Vec::new();
                std::io::stdin()
                    .lock()
                    .take(teapot_core::edit::MAX_VALUE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)?;
                Ok(bytes)
            })?;
        }
        if call.command == proxy_api::STOP {
            // The engine's lock is on the remote host: the stop is the
            // engine's answer, within the same deadline.
            let timeout = serde_json::from_value::<proxy_api::ProxyStopArgs>(args.clone())
                .map_or(proxy_api::DEFAULT_STOP_TIMEOUT_SECS, |value| value.timeout);
            let answer = self.connection.call_until(
                &call.command,
                &args,
                call.confirmation,
                items,
                proxy::stop_deadline(timeout),
            );
            return proxy::stop_answer(answer, &self.connection.welcome().instance);
        }
        let mut envelope = self
            .connection
            .call(&call.command, &args, call.confirmation, items)?;
        if call.command == "proxy.status"
            && let Value::Object(map) = &mut envelope.value
        {
            map.insert(
                "remote".to_owned(),
                self.remote.identity(self.connection.welcome()),
            );
        }
        Ok(envelope)
    }

    fn reaches_engine(&self) -> bool {
        true
    }
}

/// bn-1a5: `browser` and `run` start an engine when none runs.
#[must_use]
pub fn starts_engine(command: &str) -> bool {
    command == browser_api::NAME || command == run_api::NAME
}

/// One call to the engine over its socket.
fn call_engine(
    dir: &ProjectDir,
    found: &mut FoundEngine,
    call: &Call,
    items: &mut (dyn ItemSink + Send),
) -> Result<Envelope, CommandError> {
    // bn-1a5: `--pass`/`--enforce` on `browser` and `run` are checked
    // against the running engine; `run` runs its command in this process.
    if starts_engine(&call.command) {
        let (pass, enforce) = engine_run::start_flags(&call.args);
        engine_run::check_start_flags(found, pass.as_deref(), enforce)?;
    }
    if call.command == run_api::NAME {
        let env: teapot_core::dirs::Env = std::env::vars_os().collect();
        return engine_run::execute(found, &call.args, call.confirmation, &env, items);
    }
    {
        // The engine runs elsewhere: a relative `--pass` means the caller's
        // working directory, so `proxy start` compares it absolute.
        let mut args = call.args.clone();
        if call.command == proxy_api::START
            && let Some(Value::String(pass)) = args.get_mut("pass")
            && Path::new(pass.as_str()).is_relative()
            && let Ok(cwd) = std::env::current_dir()
        {
            *pass = cwd.join(pass.as_str()).to_string_lossy().into_owned();
        }
        // bn-2tc: `requests send` reads files and standard input here, in the
        // caller's directory, not in the engine's.
        if call.command
            == <teapot_api::commands::requests::RequestsSend as teapot_api::registry::Command>::SPEC
                .name
            && let Value::Object(map) = &mut args
            && let Ok(cwd) = std::env::current_dir()
        {
            teapot_engine::commands::requests::localize(map, &cwd, &mut || {
                let mut bytes = Vec::new();
                std::io::stdin()
                    .lock()
                    .take(teapot_core::edit::MAX_VALUE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)?;
                Ok(bytes)
            })?;
        }
        if call.command == proxy_api::STOP {
            let timeout = serde_json::from_value::<proxy_api::ProxyStopArgs>(args.clone())
                .map_or(proxy_api::DEFAULT_STOP_TIMEOUT_SECS, |value| value.timeout);
            let deadline = proxy::stop_deadline(timeout);
            let answer = found.connection.call_until(
                &call.command,
                &args,
                call.confirmation,
                items,
                deadline,
            );
            let envelope = proxy::stop_answer(answer, &found.holder.instance)?;
            return proxy::finish_stop_until(dir, found, deadline, timeout, envelope);
        }
        let envelope = found
            .connection
            .call(&call.command, &args, call.confirmation, items)?;
        Ok(envelope)
    }
}

/// bn-1a5: `browser` or `run` with no engine running: one is started
/// through `proxy start --detach`, used, and stopped again.
#[derive(Debug, Clone)]
pub struct Launching {
    project: Option<PathBuf>,
}

impl Launching {
    /// For `--project` `project`.
    #[must_use]
    pub const fn new(project: Option<PathBuf>) -> Self {
        Self { project }
    }
}

impl Backend for Launching {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let env: teapot_core::dirs::Env = std::env::vars_os().collect();
        let (pass, enforce) = engine_run::start_flags(&call.args);
        let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
        let mut engine = engine_run::EngineFor::reach(&engine_run::Reach {
            project: self.project.as_deref(),
            env: &env,
            pass,
            enforce,
            argv: &argv,
        })?;
        let result = call_engine(&engine.dir, &mut engine.found, call, items);
        let started = engine.started;
        let stop_failed = engine.finish();
        result.map(|mut envelope| {
            engine_run::mark_engine_started(&mut envelope, started, stop_failed);
            envelope
        })
    }
}

/// `proxy start` with no engine running: the engine runs from this process.
#[derive(Debug, Clone)]
pub struct Start {
    project: Option<PathBuf>,
    argv: Vec<OsString>,
}

impl Start {
    /// `proxy start` for `--project` `project`, from the command line `argv`
    /// (re-run for `--detach` and under playpen).
    #[must_use]
    pub const fn new(project: Option<PathBuf>, argv: Vec<OsString>) -> Self {
        Self { project, argv }
    }
}

impl Backend for Start {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let args: ProxyStartArgs = serde_json::from_value(call.args.clone())
            .map_err(|e| CommandError::usage(reason::INVALID_ARGUMENTS, e.to_string()))?;
        let request = StartRequest {
            args,
            project: self.project.clone(),
            argv: self.argv.clone(),
            env: std::env::vars_os().collect(),
        };
        proxy::start(&request, &mut |info| {
            if let Ok(value) = serde_json::to_value(info) {
                let _ = items.send(value);
            }
        })
    }

    fn prints_result(&self) -> bool {
        teapot_engine::enforce::shutdown::Enforced::marker(&std::env::vars_os().collect()).is_none()
    }
}

/// Something holds the project, or may, and no engine answers for it.
const UNREACHED: [&str; 4] = [
    teapot_engine::commands::projects::PROJECT_BUSY,
    "project-held",
    "lock-unreadable",
    teapot_api::socket::protocol::reason::ENGINE_UNREACHABLE,
];

/// Chooses where `info` runs: the engine if one runs, otherwise `offline()`
/// for commands that run offline.
///
/// # Errors
///
/// Exit 2 when the engine cannot be reached, or when the command changes state
/// and no engine runs; the offline backend's error if it cannot be opened.
pub fn select(
    info: &CommandInfo,
    project: Option<&Path>,
    engines: &dyn Engines,
    offline: impl FnOnce() -> Result<Box<dyn Backend>, CommandError>,
) -> Result<Box<dyn Backend>, CommandError> {
    match engines.connect(project) {
        Ok(Some(engine)) => return Ok(engine),
        Ok(None) => {}
        // bn-292ew: `doctor` is the command to look with, and only reads: its
        // `engine` check says what holds the project. `projects list` only
        // reads too, and marks the project (bn-37n0h). Not for an engine on
        // another host: this one's answer would say nothing of it.
        Err(error)
            if ["doctor", "projects.list"].contains(&info.name())
                && engines.detached().is_some()
                && UNREACHED.contains(&error.reason()) => {}
        Err(error) => return Err(error),
    }
    // bn-gg3q: the spec's own refusal, which an offline registry gives too
    // (`Registry::register_engine_only`). bn-18t3t: the one mark that says a
    // command needs an engine.
    if let Some(refusal) = info.spec().engine_refusal() {
        return Err(refusal);
    }
    if info.spec().runs_offline() || starts_an_engine(info.name()) {
        offline()
    } else {
        // No mark and no way to run: a command the registry test would have
        // failed on. Refused, not run into "unknown command".
        Err(CommandError::system(
            reason::INTERNAL,
            format!(
                "teapot {} neither runs offline nor declares needs_engine",
                info.spec().words()
            ),
        ))
    }
}

/// The three commands that start an engine themselves (`proxy start`,
/// `browser`, `run`): they run in this process with none running, and are
/// not `needs_engine`.
fn starts_an_engine(command: &str) -> bool {
    command == proxy_api::START || starts_engine(command)
}

/// A registry run in this process with context `C`.
pub struct InProcess<C> {
    registry: Registry<C>,
    ctx: C,
}

impl<C> InProcess<C> {
    /// Runs `registry`'s handlers with `ctx`.
    pub const fn new(registry: Registry<C>, ctx: C) -> Self {
        Self { registry, ctx }
    }
}

impl<C: Sync + 'static> Backend for InProcess<C> {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let request = Request::new(
            call.command.clone(),
            call.args.clone(),
            Client::new(ClientKind::Cli),
            OffsetDateTime::now_utc(),
        )
        .confirmed(call.confirmation);
        block_on(self.registry.invoke(&self.ctx, &request, items))
    }
}

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs a future on this thread, parking while it waits. The offline handlers
/// read a local database and do not need a reactor.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        thread::park();
    }
}

/// Asks a person at the terminal.
pub trait Prompt {
    /// A yes/no question; `true` for yes. The default is no.
    fn yes_no(&mut self, question: &str) -> bool;
    /// Asks for a phrase and returns what was typed.
    fn typed(&mut self, question: &str) -> Option<String>;
    /// bn-1s43: shows `lines` before a question (a command's look).
    fn show(&mut self, _lines: &[String]) {}
    /// bn-obj1: whether to ask yes/no questions. `false` returns the
    /// `confirmation-required` refusal at once; typed questions still run.
    fn asks_yes_no(&self) -> bool {
        true
    }
}

/// bn-obj1: a prompt for JSON output. A caller that reads JSON is a program,
/// so a yes/no question returns the structured refusal at once, as with no
/// terminal. A command that only a person may run still asks for its typed
/// confirmation.
pub struct TypedOnly<'a>(pub &'a mut dyn Prompt);

impl Prompt for TypedOnly<'_> {
    fn yes_no(&mut self, _question: &str) -> bool {
        false
    }
    fn typed(&mut self, question: &str) -> Option<String> {
        self.0.typed(question)
    }
    fn show(&mut self, lines: &[String]) {
        self.0.show(lines);
    }
    fn asks_yes_no(&self) -> bool {
        false
    }
}

/// Reads at most one short line for a terminal confirmation.
pub fn read_prompt_line(input: &mut impl BufRead, line: &mut String) -> std::io::Result<usize> {
    input.take(1024).read_line(line)
}

/// A prompt on a terminal. The reader is called only while asking a question,
/// so earlier command input resolution can use stdin independently.
pub struct TerminalPrompt<R, W> {
    read_line: R,
    output: W,
}

impl<R: FnMut(&mut String) -> std::io::Result<usize>, W: Write> TerminalPrompt<R, W> {
    /// A prompt using `read_line` to read an answer after writing to `output`.
    pub const fn new(read_line: R, output: W) -> Self {
        Self { read_line, output }
    }

    fn ask(&mut self, question: &str) -> Option<String> {
        write!(self.output, "{question}").ok()?;
        self.output.flush().ok()?;
        let mut line = String::new();
        let read = (self.read_line)(&mut line).ok()?;
        (read > 0).then(|| line.trim().to_owned())
    }
}

impl<R: FnMut(&mut String) -> std::io::Result<usize>, W: Write> Prompt for TerminalPrompt<R, W> {
    fn yes_no(&mut self, question: &str) -> bool {
        self.ask(question)
            .is_some_and(|a| matches!(a.as_str(), "y" | "Y" | "yes" | "YES" | "Yes"))
    }

    fn typed(&mut self, question: &str) -> Option<String> {
        self.ask(question)
    }

    fn show(&mut self, lines: &[String]) {
        // bn-21o9: the look a person confirms (a script's name, path and
        // lines) shows every character that is not plain ASCII escaped, so
        // nothing in it reads as other text. Backslashes are left as they
        // are: the engine's diff lines are escaped already (`\\` for one).
        for line in lines {
            let line: String = line
                .chars()
                .map(|c| {
                    if crate::format::escape::needs_escape(c, crate::format::escape::Mode::Ascii) {
                        format!("\\u{{{:x}}}", u32::from(c))
                    } else {
                        c.to_string()
                    }
                })
                .collect();
            let _ = writeln!(self.output, "{line}");
        }
        let _ = self.output.flush();
    }
}

/// Runs `call`, asking for confirmation when the registry says the invocation
/// needs one and `prompt` is given (a person is at the terminal).
///
/// Level 2 asks yes/no, unless `--yes` already confirmed it. Level 3 asks the
/// person to type the command's words; `--yes` does not skip it, and with no
/// terminal it is refused (exit 4).
///
/// bn-1s43: when the command declares a [`Preview`], the look is run and
/// shown before the first question, and the confirmed call is pinned to
/// what it showed (unless the caller pinned it).
///
/// # Errors
///
/// The command's error; the registry's confirmation error when there is no
/// prompt or the answer was no.
pub fn invoke(
    backend: &mut dyn Backend,
    mut call: Call,
    words: &str,
    preview: Option<Preview>,
    mut prompt: Option<&mut dyn Prompt>,
    items: &mut (dyn ItemSink + Send),
) -> Result<Envelope, CommandError> {
    let mut previewed = false;
    loop {
        let err = match backend.invoke(&call, items) {
            Err(err) => err,
            ok => return ok,
        };
        let Some(p) = prompt.as_deref_mut() else {
            return Err(err);
        };
        let needs_yes = err.reason() == reason::CONFIRMATION_REQUIRED
            && call.confirmation == Confirmation::None;
        let needs_typed = err.reason() == reason::HUMAN_CONFIRMATION_REQUIRED
            && call.confirmation != Confirmation::Typed;
        if needs_yes && !p.asks_yes_no() {
            return Err(err);
        }
        if (needs_yes || needs_typed)
            && !previewed
            && let Some(preview) = preview
        {
            previewed = true;
            look(backend, &mut call, preview, p)?;
        }
        if needs_yes {
            // bn-1ocx: a command's own words about what it will do.
            let will: Vec<String> = err
                .advice()
                .iter()
                .filter(|a| a.kind == "will-do")
                .map(|a| a.message.clone())
                .collect();
            if !will.is_empty() {
                p.show(&will);
            }
            if !p.yes_no(&format!("teapot {words} is destructive. Run it? [y/N] ")) {
                return Err(err);
            }
            call.confirmation = Confirmation::Yes;
        } else if needs_typed {
            let typed = p.typed(&format!(
                "teapot {words} needs a person to confirm it. Type '{words}' to confirm: "
            ));
            if typed.as_deref() != Some(words) {
                return Err(CommandError::refused(
                    reason::HUMAN_CONFIRMATION_REQUIRED,
                    format!("the confirmation did not match '{words}'; nothing was done"),
                ));
            }
            call.confirmation = Confirmation::Typed;
        } else {
            return Err(err);
        }
    }
}

/// bn-1s43: runs the command's look, shows it, and pins `call` to it.
fn look(
    backend: &mut dyn Backend,
    call: &mut Call,
    preview: Preview,
    prompt: &mut dyn Prompt,
) -> Result<(), CommandError> {
    let Value::Object(args) = &call.args else {
        return Ok(());
    };
    if args.get(preview.flag).and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    let mut look_args = args.clone();
    look_args.insert(preview.flag.to_owned(), Value::Bool(true));
    let look_call = Call {
        command: call.command.clone(),
        args: Value::Object(look_args),
        confirmation: Confirmation::None,
    };
    let envelope = backend.invoke(&look_call, &mut teapot_api::registry::NoItems)?;
    let rows = envelope.value.as_array().cloned().unwrap_or_default();
    let mut lines = Vec::new();
    let mut pins = Vec::new();
    for row in &rows {
        lines.extend(
            row[preview.text]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned),
        );
        if let Some(pin) = row[preview.pin_field].as_str() {
            pins.push(Value::String(pin.to_owned()));
        }
    }
    prompt.show(&lines);
    let given = args
        .get(preview.pin_arg)
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if !given && let Value::Object(args) = &mut call.args {
        args.insert(preview.pin_arg.to_owned(), Value::Array(pins));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::io::Cursor;
    use std::sync::Mutex;

    use serde_json::json;
    use teapot_api::commands::debug;
    use teapot_api::registry::{CollectItems, ErrorClass, Exit};

    use super::*;

    /// A stand-in engine: records calls and answers with a fixed envelope.
    #[derive(Clone, Default)]
    struct FakeEngine {
        calls: Arc<Mutex<Vec<Call>>>,
    }

    impl Backend for FakeEngine {
        fn invoke(
            &mut self,
            call: &Call,
            items: &mut (dyn ItemSink + Send),
        ) -> Result<Envelope, CommandError> {
            self.calls.lock().expect("lock").push(call.clone());
            items.send(json!({"id": 1})).ok();
            Ok(Envelope {
                key: Cow::Borrowed("engine"),
                value: json!(true),
                advice: Vec::new(),
                exit: Exit::Success,
            })
        }
    }

    impl Engines for FakeEngine {
        fn connect(
            &self,
            _project: Option<&Path>,
        ) -> Result<Option<Box<dyn Backend>>, CommandError> {
            Ok(Some(Box::new(self.clone())))
        }
    }

    fn echo_info() -> CommandInfo {
        CommandInfo::of::<debug::Echo>().expect("valid")
    }

    fn in_process() -> Box<dyn Backend> {
        let mut registry: Registry<()> = Registry::new();
        debug::register(&mut registry).expect("registers");
        Box::new(InProcess::new(registry, ()))
    }

    fn call(args: Value) -> Call {
        Call {
            command: "debug.echo".into(),
            args,
            confirmation: Confirmation::None,
        }
    }

    #[test]
    fn a_running_engine_gets_every_call() {
        let engine = FakeEngine::default();
        let mut backend =
            select(&echo_info(), None, &engine, || panic!("not offline")).expect("engine");
        let mut items = CollectItems::default();
        let env = backend.invoke(&call(json!({})), &mut items).expect("runs");
        assert_eq!(env.key, "engine");
        assert_eq!(items.0, [json!({"id": 1})]);
        assert_eq!(engine.calls.lock().expect("lock").len(), 1);
    }

    #[test]
    fn read_only_without_engine_runs_in_process() {
        let mut backend =
            select(&echo_info(), None, &NoEngine, || Ok(in_process())).expect("offline");
        let env = backend
            .invoke(&call(json!({"text": ["a"]})), &mut CollectItems::default())
            .expect("runs");
        assert_eq!(env.key, "echoes");
        assert_eq!(env.value[0]["text"], "a");
    }

    #[test]
    fn mutating_without_engine_is_a_system_error_with_the_fix() {
        use schemars::JsonSchema;
        use serde::{Deserialize, Serialize};
        use teapot_api::registry::{Command, CommandSpec, Example};

        #[derive(Serialize, Deserialize, JsonSchema)]
        struct A {}
        struct K;
        impl Command for K {
            type Args = A;
            type Output = ();
            const SPEC: CommandSpec = CommandSpec::new("x.y", "X", "x")
                .mutating()
                .needs_engine("changes what a running engine holds")
                .examples(&[Example::new("x", "teapot x y")])
                .workflow(&[Example::new("x", "teapot x y")]);
        }
        struct Offline;
        impl Command for Offline {
            type Args = A;
            type Output = ();
            const SPEC: CommandSpec = CommandSpec::new("x.z", "X", "x")
                .mutating()
                .offline()
                .examples(&[Example::new("x", "teapot x z")])
                .workflow(&[Example::new("x", "teapot x z")]);
        }
        let info = CommandInfo::of::<K>().expect("valid");
        let err = select(&info, None, &NoEngine, || panic!("not offline"))
            .err()
            .expect("refused");
        assert_eq!(err.class(), ErrorClass::System);
        assert_eq!(err.fix(), Some("teapot proxy start"));
        assert_eq!(
            err.message(),
            info.spec().engine_refusal().expect("marked").message()
        );

        // A command declared offline runs in this process.
        let info = CommandInfo::of::<Offline>().expect("valid");
        assert!(info.spec().runs_offline());
        assert!(select(&info, None, &NoEngine, || Ok(in_process())).is_ok());
    }

    /// bn-152oa: the offline registry and the front end's routing agree, for
    /// every command the registry holds (so for one a later bone adds): a
    /// command with an offline handler is one `select` runs in this process
    /// when no engine runs, and a command registered to be refused
    /// (`Registry::register_engine_only`) is one `select` refuses with its
    /// own `engine_refusal`. A handler `select` never reaches is dead code
    /// with its own error text, which this test fails on.
    #[test]
    fn an_offline_handler_is_one_the_front_end_reaches() {
        let registry = teapot_engine::commands::offline_registry(None).expect("offline registry");
        let (handled, refused) = registry.offline_sides();
        assert!(handled.len() > 100, "{} handlers", handled.len());
        assert!(refused.len() > 5, "{} refusals", refused.len());
        let dead: Vec<&str> = handled
            .iter()
            .copied()
            .filter(|info| select(info, None, &NoEngine, || Ok(in_process())).is_err())
            .map(teapot_api::registry::CommandInfo::name)
            .collect();
        assert!(
            dead.is_empty(),
            "offline handlers the front end never reaches (no engine runs, and `runs_offline` is false): {dead:?}; \
             mark the command `needs_engine` and register it with `register_engine_only`, or make it `.offline()`"
        );
        let leaked: Vec<&str> = refused
            .iter()
            .copied()
            .filter(|info| select(info, None, &NoEngine, || Ok(in_process())).is_ok())
            .map(teapot_api::registry::CommandInfo::name)
            .collect();
        assert!(
            leaked.is_empty(),
            "registered to be refused, but the front end runs them offline: {leaked:?}"
        );
        // The other way: a command that runs offline (`proxy start`,
        // `browser` and `run` start an engine instead) has a handler there,
        // or the CLI would answer "unknown command".
        let handlers: std::collections::BTreeSet<&str> = handled
            .iter()
            .copied()
            .map(teapot_api::registry::CommandInfo::name)
            .collect();
        let unhandled: Vec<&str> = teapot_api::commands::all()
            .expect("valid")
            .iter()
            .filter(|info| info.spec().runs_offline())
            .map(teapot_api::registry::CommandInfo::name)
            .filter(|name| !handlers.contains(name))
            .collect();
        assert!(
            unhandled.is_empty(),
            "the front end runs these offline, but the offline registry has no handler: {unhandled:?}"
        );
        // bn-18t3t: every command that does not run offline is `needs_engine`,
        // or one of the three that start an engine. A new engine-only
        // command with no mark is one the front end would refuse with
        // text of no spec's, and the offline registry would answer "unknown
        // command" for.
        let unmarked: Vec<&str> = teapot_api::commands::all()
            .expect("valid")
            .iter()
            .filter(|info| {
                !info.spec().runs_offline()
                    && info.spec().engine_only.is_none()
                    && !starts_an_engine(info.name())
            })
            .map(teapot_api::registry::CommandInfo::name)
            .collect();
        assert!(
            unmarked.is_empty(),
            "commands that need an engine without `.needs_engine(why)`: {unmarked:?}; mark each and register it \
             with `register_engine_only`, or make it `.offline()`"
        );
        // And each marked command has its refusal in the offline registry.
        let refused_names: std::collections::BTreeSet<&str> = refused
            .iter()
            .copied()
            .map(teapot_api::registry::CommandInfo::name)
            .collect();
        let unregistered: Vec<&str> = teapot_api::commands::all()
            .expect("valid")
            .iter()
            .filter(|info| info.spec().engine_only.is_some())
            .map(teapot_api::registry::CommandInfo::name)
            .filter(|name| !refused_names.contains(name))
            .collect();
        assert!(
            unregistered.is_empty(),
            "marked `needs_engine` but not registered with `register_engine_only`: {unregistered:?}"
        );
        for info in refused {
            let err = select(info, None, &NoEngine, || Ok(in_process()))
                .err()
                .expect("refused");
            assert_eq!(err.reason(), "engine-not-running", "{}", info.name());
            assert_eq!(err.fix(), Some("teapot proxy start"), "{}", info.name());
        }
    }

    struct Answers(Vec<&'static str>);

    impl Prompt for Answers {
        fn yes_no(&mut self, _q: &str) -> bool {
            self.0.pop() == Some("y")
        }
        fn typed(&mut self, _q: &str) -> Option<String> {
            self.0.pop().map(str::to_owned)
        }
    }

    #[test]
    fn level_two_asks_and_level_three_needs_the_phrase() {
        let mut backend = in_process();
        let mut items = CollectItems::default();
        // No terminal: level 2 is exit 1, level 3 exit 4.
        let err = invoke(
            &mut *backend,
            call(json!({"level": 2})),
            "debug echo",
            None,
            None,
            &mut items,
        )
        .expect_err("needs --yes");
        assert_eq!(err.exit(), Exit::Usage);
        let mut yes = call(json!({"level": 3}));
        yes.confirmation = Confirmation::Yes;
        let err = invoke(
            &mut *backend,
            yes.clone(),
            "debug echo",
            None,
            None,
            &mut items,
        )
        .expect_err("needs a person");
        assert_eq!(err.exit(), Exit::Refused);
        // At a terminal.
        let mut p = Answers(vec!["y"]);
        invoke(
            &mut *backend,
            call(json!({"level": 2})),
            "debug echo",
            None,
            Some(&mut p),
            &mut items,
        )
        .expect("confirmed");
        let mut p = Answers(vec!["n"]);
        invoke(
            &mut *backend,
            call(json!({"level": 2})),
            "debug echo",
            None,
            Some(&mut p),
            &mut items,
        )
        .expect_err("declined");
        let mut p = Answers(vec!["debug echo"]);
        invoke(
            &mut *backend,
            yes.clone(),
            "debug echo",
            None,
            Some(&mut p),
            &mut items,
        )
        .expect("typed");
        let mut p = Answers(vec!["y"]);
        let err = invoke(
            &mut *backend,
            yes,
            "debug echo",
            None,
            Some(&mut p),
            &mut items,
        )
        .expect_err("wrong phrase");
        assert_eq!(err.exit(), Exit::Refused);
    }

    #[test]
    fn terminal_prompt_reads_one_line() {
        let mut out = Vec::new();
        let mut input = Cursor::new(b"yes\nmore".to_vec());
        let mut p = TerminalPrompt::new(
            |line: &mut String| read_prompt_line(&mut input, line),
            &mut out,
        );
        assert!(p.yes_no("ok? "));
        assert_eq!(p.typed("phrase: ").as_deref(), Some("more"));
        assert_eq!(p.typed("again: "), None);
        assert_eq!(out, b"ok? phrase: again: ");
    }
}
