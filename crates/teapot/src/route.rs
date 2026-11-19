//! Reach the engine through the control socket, or open the store read-only for
//! read-only commands when no engine runs.
//!
//! Owner: bn-1qi.
//!
//! A parsed command line becomes a [`Call`] sent to a [`Backend`]:
//!
//! - An engine runs for the project: the call goes to it over the control
//!   socket, for every command. Discovery and the socket client are bn-2rt;
//!   until they land [`NoEngine`] reports that none runs.
//! - No engine runs and the command runs offline (`CommandSpec::runs_offline`:
//!   read-only, or a mutating command declared `.offline()` because it edits
//!   project files directly): the call runs in this process ([`InProcess`])
//!   through `teapot_engine::commands::offline_registry`.
//! - No engine runs and the command needs one (mutating, not declared
//!   offline): exit 2 with the command that starts one.
//!
//! [`invoke`] adds the confirmation step: the registry decides whether an
//! invocation needs one; when it says so and a person is at the terminal, the
//! CLI asks and sends the call again with the answer.

use std::future::Future;
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use serde_json::Value;
use teapot_api::registry::{
    Client, ClientKind, CommandError, CommandInfo, Confirmation, Envelope, ItemSink, Registry,
    Request, reason,
};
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
}

/// Engine discovery before the control socket exists: no engine ever runs.
///
/// bn-2rt: replace with discovery by project ID (`teapot_api::socket::discovery`)
/// and a [`Backend`] on `teapot_api::socket::client` that sends the call as
/// `{id, command, args}` and reads items and the envelope back.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEngine;

impl Engines for NoEngine {
    fn connect(&self, _project: Option<&Path>) -> Result<Option<Box<dyn Backend>>, CommandError> {
        Ok(None)
    }
}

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
    if let Some(engine) = engines.connect(project)? {
        return Ok(engine);
    }
    if info.spec().runs_offline() {
        offline()
    } else {
        Err(CommandError::system(
            "engine-not-running",
            format!(
                "teapot {} changes state and needs a running engine; none runs for this project",
                info.spec().words()
            ),
        )
        .with_fix("teapot proxy start"))
    }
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
}

/// A prompt on a terminal: the question on `output` (stderr), the answer from
/// `input` (stdin). Only built when both are terminals.
pub struct TerminalPrompt<R, W> {
    input: R,
    output: W,
}

impl<R: BufRead, W: Write> TerminalPrompt<R, W> {
    /// A prompt reading `input` and writing `output`.
    pub const fn new(input: R, output: W) -> Self {
        Self { input, output }
    }

    fn ask(&mut self, question: &str) -> Option<String> {
        write!(self.output, "{question}").ok()?;
        self.output.flush().ok()?;
        let mut line = String::new();
        // A bounded read: a confirmation is one short line.
        let read = self.input.by_ref().take(1024).read_line(&mut line).ok()?;
        (read > 0).then(|| line.trim().to_owned())
    }
}

impl<R: BufRead, W: Write> Prompt for TerminalPrompt<R, W> {
    fn yes_no(&mut self, question: &str) -> bool {
        self.ask(question)
            .is_some_and(|a| matches!(a.as_str(), "y" | "Y" | "yes" | "YES" | "Yes"))
    }

    fn typed(&mut self, question: &str) -> Option<String> {
        self.ask(question)
    }
}

/// Runs `call`, asking for confirmation when the registry says the invocation
/// needs one and `prompt` is given (a person is at the terminal).
///
/// Level 2 asks yes/no, unless `--yes` already confirmed it. Level 3 asks the
/// person to type the command's words; `--yes` does not skip it, and with no
/// terminal it is refused (exit 4).
///
/// # Errors
///
/// The command's error; the registry's confirmation error when there is no
/// prompt or the answer was no.
pub fn invoke(
    backend: &mut dyn Backend,
    mut call: Call,
    words: &str,
    mut prompt: Option<&mut dyn Prompt>,
    items: &mut (dyn ItemSink + Send),
) -> Result<Envelope, CommandError> {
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
        if needs_yes {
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
                .examples(&[Example::new("x", "teapot x y")])
                .workflow(&[Example::new("x", "teapot x y")]);
        }
        struct Offline;
        impl Command for Offline {
            type Args = A;
            type Output = ();
            const SPEC: CommandSpec = K::SPEC.offline();
        }
        let info = CommandInfo::of::<K>().expect("valid");
        let err = select(&info, None, &NoEngine, || panic!("not offline"))
            .err()
            .expect("refused");
        assert_eq!(err.class(), ErrorClass::System);
        assert_eq!(err.fix(), Some("teapot proxy start"));

        // The same command declared offline runs in this process.
        let info = CommandInfo::of::<Offline>().expect("valid");
        assert!(info.spec().runs_offline());
        assert!(select(&info, None, &NoEngine, || Ok(in_process())).is_ok());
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
            &mut items,
        )
        .expect_err("needs --yes");
        assert_eq!(err.exit(), Exit::Usage);
        let mut yes = call(json!({"level": 3}));
        yes.confirmation = Confirmation::Yes;
        let err = invoke(&mut *backend, yes.clone(), "debug echo", None, &mut items)
            .expect_err("needs a person");
        assert_eq!(err.exit(), Exit::Refused);
        // At a terminal.
        let mut p = Answers(vec!["y"]);
        invoke(
            &mut *backend,
            call(json!({"level": 2})),
            "debug echo",
            Some(&mut p),
            &mut items,
        )
        .expect("confirmed");
        let mut p = Answers(vec!["n"]);
        invoke(
            &mut *backend,
            call(json!({"level": 2})),
            "debug echo",
            Some(&mut p),
            &mut items,
        )
        .expect_err("declined");
        let mut p = Answers(vec!["debug echo"]);
        invoke(
            &mut *backend,
            yes.clone(),
            "debug echo",
            Some(&mut p),
            &mut items,
        )
        .expect("typed");
        let mut p = Answers(vec!["y"]);
        let err = invoke(&mut *backend, yes, "debug echo", Some(&mut p), &mut items)
            .expect_err("wrong phrase");
        assert_eq!(err.exit(), Exit::Refused);
    }

    #[test]
    fn terminal_prompt_reads_one_line() {
        let mut out = Vec::new();
        let mut p = TerminalPrompt::new(Cursor::new(b"yes\nmore".to_vec()), &mut out);
        assert!(p.yes_no("ok? "));
        assert_eq!(p.typed("phrase: ").as_deref(), Some("more"));
        assert_eq!(p.typed("again: "), None);
        drop(p);
        assert_eq!(out, b"ok? phrase: again: ");
    }
}
