//! `run` handler; refused from outside an enforced engine when enforcement is on.
//!
//! Also the CLI-side pieces `teapot browser` and `teapot run` share:
//!
//! - [`EngineFor`]: the engine the command uses. A running one is reused;
//!   with none, one is started through the same path as `teapot proxy
//!   start --detach` ([`super::proxy::start`]), and stopped again when the
//!   command is done ([`EngineFor::finish`]), so the command leaves no
//!   process behind.
//! - [`execute`]: `teapot run` once the engine is reached. The engine's
//!   `run` handler says what to set (its listener, its CA file); the CLI
//!   checks the enforcement rule (plan 9.5: from outside an enforced
//!   engine's sandbox it is refused), runs the command with those
//!   variables, the terminal and the CLI's own environment otherwise,
//!   passes SIGTERM on to it, and records its exit status. The `teapot`
//!   binary exits with that status ([`child_exit_code`]).
//!
//! Owner: bn-1a5.

use std::ffi::{OsStr, OsString};
use std::future::{Future, poll_fn, ready};
use std::io;
use std::path::Path;
use std::pin::pin;
use std::process::{Child, Command, ExitStatus};
use std::sync::OnceLock;
use std::task::Poll;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use asupersync::signal::{Signal, SignalKind, signal};
use serde_json::{Value, json};
use teapot_api::commands::proxy::{self as proxy_api, ProxyStartArgs, ProxyStarted, StartState};
use teapot_api::commands::run::{Run, RunArgs, RunOutcome};
use teapot_api::registry::{
    CommandError, Confirmation, Envelope, Handler, ItemSink, NoItems, Reply, reason,
};
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_core::dirs::Env;
use teapot_store::project::ProjectDir;

use super::proxy::{self, FoundEngine, StartRequest};
use crate::browser::flags::proxy_url;
use crate::child_env;
use crate::dispatch::SocksDispatch;
use crate::enforce::launcher::{self, check_run_from_outside};
use crate::engine::EngineCtx;
use crate::runtime::{self, RuntimeSettings};

/// How often the CLI looks whether the command has exited, between signals.
const WAIT_POLL: Duration = Duration::from_millis(20);

/// How long the CLI waits for an engine it started to stop.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

// ---- engine side ----------------------------------------------------------

impl Handler<EngineCtx> for Run {
    fn run(
        ctx: &EngineCtx,
        args: RunArgs,
    ) -> impl Future<Output = Result<Reply<RunOutcome>, CommandError>> + Send {
        ready(plan(ctx, args))
    }
}

fn plan(ctx: &EngineCtx, args: RunArgs) -> Result<Reply<RunOutcome>, CommandError> {
    if args.command.first().is_none_or(String::is_empty) {
        return Err(
            CommandError::usage("no-command", "give the command to run after --")
                .with_fix("teapot run -- curl https://example.com"),
        );
    }
    if args.no_socks && ctx.socks == SocksDispatch::Only {
        return Err(CommandError::usage(
            "socks-required",
            "the engine's socks5 mode requires SOCKS5 for teapot run",
        )
        .with_fix("teapot guide socks"));
    }
    let ca_file = ctx.ca_store.cert_path();
    if !ca_file.is_file() {
        return Err(CommandError::system(
            "ca-unavailable",
            format!("the CA certificate {} is missing", ca_file.display()),
        )
        .with_fix("teapot ca show"));
    }
    let http = (ctx.socks != SocksDispatch::Only).then(|| proxy_url(ctx.listener));
    let socks = if args.no_socks {
        None
    } else {
        ctx.socks.url(ctx.listener)
    };
    let (set, unset) = child_env::environment(&ca_file, http.as_deref(), socks.as_deref());
    Ok(Reply::new(RunOutcome {
        command: args.command,
        proxy: http.or(socks).expect("the listener serves HTTP or SOCKS5"),
        ca_file: ca_file.display().to_string(),
        enforced: ctx.enforced,
        set,
        unset,
        exit_code: None,
        signal: None,
        engine_started: false,
    }))
}

// ---- CLI side: the engine for a command -----------------------------------

/// `--pass` and `--enforce` given to `teapot browser` or `teapot run` while
/// an engine runs: checked against it through its own `proxy start`, which
/// refuses settings it does not run with (exit 2, with the fix).
///
/// # Errors
///
/// The running engine's refusal.
pub fn check_start_flags(
    found: &mut FoundEngine,
    pass: Option<&str>,
    enforce: Option<bool>,
) -> Result<(), CommandError> {
    if pass.is_none() && enforce.is_none() {
        return Ok(());
    }
    let mut args = json!({"detach": true, "enforce": enforce});
    if let Some(pass) = pass {
        let absolute = cwd()?.join(pass);
        args["pass"] = Value::String(absolute.to_string_lossy().into_owned());
    }
    found
        .connection
        .call(proxy_api::START, &args, Confirmation::None, &mut NoItems)
        .map(|_| ())
}

/// The engine-start flags of a `browser` or `run` call: `pass`, `enforce`.
#[must_use]
pub fn start_flags(args: &Value) -> (Option<String>, Option<bool>) {
    (
        args.get("pass").and_then(Value::as_str).map(str::to_owned),
        args.get("enforce").and_then(Value::as_bool),
    )
}

/// The engine `teapot browser` or `teapot run` uses, reached over its
/// socket.
#[derive(Debug)]
pub struct EngineFor {
    /// The project.
    pub dir: ProjectDir,
    /// The engine, connected.
    pub found: FoundEngine,
    /// This command started it, and stops it in [`EngineFor::finish`].
    pub started: bool,
}

/// What [`EngineFor::reach`] needs.
#[derive(Debug, Clone)]
pub struct Reach<'a> {
    /// `--project`.
    pub project: Option<&'a Path>,
    /// The CLI's environment.
    pub env: &'a Env,
    /// `--pass`.
    pub pass: Option<String>,
    /// `--enforce` / `--no-enforce`.
    pub enforce: Option<bool>,
    /// The command line of the command that needs the engine (its program
    /// first): a start refused because playpen cannot enforce the pass names
    /// this command with `--no-enforce` as the fix (bn-2803).
    pub argv: &'a [OsString],
}

fn cwd() -> Result<std::path::PathBuf, CommandError> {
    std::env::current_dir().map_err(|e| {
        CommandError::system(
            "no-working-directory",
            format!("cannot read the working directory: {e}"),
        )
    })
}

fn locate_error(error: &teapot_store::project::ProjectError) -> CommandError {
    CommandError::system("project-error", error.to_string()).with_fix("teapot doctor")
}

impl EngineFor {
    /// The running engine, or one started for this command.
    ///
    /// With `--pass` or `--enforce` given and an engine running, those are
    /// checked against it through its own `proxy start` (refused when they
    /// differ, with the fix).
    ///
    /// # Errors
    ///
    /// Those of [`proxy::find_engine`] and [`proxy::start`].
    pub fn reach(reach: &Reach<'_>) -> Result<Self, CommandError> {
        let here = cwd()?;
        let dir = teapot_store::project::locate(reach.project, &here, reach.env)
            .map_err(|e| locate_error(&e))?
            .dir;
        let start_args = ProxyStartArgs {
            detach: true,
            pass: reach.pass.clone(),
            enforce: reach.enforce,
            ..ProxyStartArgs::default()
        };
        if let Some(mut found) = proxy::find_engine(&dir, reach.env, &DiscoveryConfig::default())? {
            check_start_flags(&mut found, reach.pass.as_deref(), reach.enforce)?;
            return Ok(Self {
                dir,
                found,
                started: false,
            });
        }
        let mut argv: Vec<OsString> = vec![
            "teapot".into(),
            "proxy".into(),
            "start".into(),
            "--detach".into(),
            "--project".into(),
            dir.root().into(),
        ];
        if let Some(pass) = &reach.pass {
            argv.push("--pass".into());
            argv.push(pass.into());
        }
        match reach.enforce {
            Some(true) => argv.push("--enforce".into()),
            Some(false) => argv.push("--no-enforce".into()),
            None => {}
        }
        let request = StartRequest {
            args: start_args,
            project: Some(dir.root().to_owned()),
            argv,
            env: reach.env.clone(),
        };
        let envelope = proxy::start(&request, &mut |_| {}).map_err(|e| {
            // The fix proxy start gives names `proxy start`; this command
            // with --no-enforce is the one to run again.
            if e.reason() == launcher::PASS_NOT_ENFORCEABLE {
                e.with_fix(launcher::no_enforce_command(reach.argv, dir.root()))
            } else {
                e
            }
        })?;
        let state = serde_json::from_value::<ProxyStarted>(envelope.value)
            .map_or(StartState::Running, |s| s.state);
        let found =
            proxy::find_engine(&dir, reach.env, &DiscoveryConfig::default())?.ok_or_else(|| {
                CommandError::system(
                    "engine-unreachable",
                    "the engine started for this command does not answer",
                )
                .with_fix("teapot proxy status")
            })?;
        Ok(Self {
            dir,
            found,
            started: state == StartState::Running,
        })
    }

    /// Stops the engine when this command started it, and waits for it to
    /// be gone. Returns a line for the operator when that failed.
    #[must_use]
    pub fn finish(mut self) -> Option<String> {
        if !self.started {
            return None;
        }
        let args = json!({"timeout": STOP_TIMEOUT.as_secs()});
        let deadline = proxy::stop_deadline(STOP_TIMEOUT.as_secs());
        let stopped = self.found.connection.call_until(
            proxy_api::STOP,
            &args,
            Confirmation::None,
            &mut NoItems,
            deadline,
        );
        let stopped =
            proxy::stop_answer(stopped, &self.found.holder.instance).and_then(|envelope| {
                proxy::finish_stop_until(
                    &self.dir,
                    &self.found,
                    deadline,
                    STOP_TIMEOUT.as_secs(),
                    envelope,
                )
            });
        stopped.err().map(|e| {
            format!(
                "the engine this command started (pid {}) did not stop: {}",
                self.found.holder.pid,
                e.message()
            )
        })
    }
}

/// Marks a result envelope as coming from a command that started (and
/// stopped) the engine.
pub fn mark_engine_started(envelope: &mut Envelope, started: bool, stop_failed: Option<String>) {
    if let Value::Object(map) = &mut envelope.value {
        map.insert("engine_started".to_owned(), Value::Bool(started));
    }
    if started {
        envelope.advice.push(teapot_api::registry::Advice::new(
            teapot_api::registry::AdviceLevel::Info,
            "engine-started",
            "no engine was running, so one was started for this command and stopped afterwards",
        ));
    }
    if let Some(line) = stop_failed {
        envelope.advice.push(teapot_api::registry::Advice::new(
            teapot_api::registry::AdviceLevel::Warn,
            "engine-not-stopped",
            line,
        ));
    }
}

// ---- CLI side: running the command ----------------------------------------

static CHILD_EXIT: OnceLock<u8> = OnceLock::new();

/// The exit code `teapot run`'s command ended with, once it has run: the
/// `teapot` binary exits with it.
#[must_use]
pub fn child_exit_code() -> Option<u8> {
    CHILD_EXIT.get().copied()
}

/// The exit code for a child's status: its code, or 128 + the signal that
/// ended it (as shells report it).
#[must_use]
pub fn exit_code_of(status: ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt as _;
    status
        .code()
        .map(|c| u8::try_from(c).unwrap_or(1))
        .or_else(|| {
            status
                .signal()
                .map(|s| u8::try_from(128 + s).unwrap_or(u8::MAX))
        })
        .unwrap_or(1)
}

fn spawn_error(program: &OsStr, error: &io::Error) -> CommandError {
    let shown = program.to_string_lossy();
    let (why, fix) = match error.kind() {
        io::ErrorKind::NotFound => (
            "not found",
            CommandLine::with_classed("check that {} is on PATH", &[(ArgClass::Filter, &shown)]),
        ),
        io::ErrorKind::PermissionDenied => (
            "not executable",
            CommandLine::with_classed("chmod +x {}", &[(ArgClass::Filter, &shown)]),
        ),
        _ => ("cannot be started", CommandLine::fixed("teapot doctor")),
    };
    CommandError::usage(
        "command-failed-to-start",
        format!("{shown}: {why}: {error}"),
    )
    .with_fix(fix)
}

/// Waits for `child`, passing SIGTERM on to it. SIGINT and SIGHUP are
/// caught and dropped: from a terminal the kernel sends them to the child's
/// process group (it shares this one) already.
async fn wait_forwarding(
    cx: &Cx,
    child: &mut Child,
    (mut term, mut int, mut hup): (Signal, Signal, Signal),
) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let got_term = {
            let mut term = pin!(term.recv());
            let mut int = pin!(int.recv());
            let mut hup = pin!(hup.recv());
            let mut tick = pin!(asupersync::time::sleep(cx.now(), WAIT_POLL));
            poll_fn(|task| {
                if term.as_mut().poll(task).is_ready() {
                    return Poll::Ready(true);
                }
                if int.as_mut().poll(task).is_ready() || hup.as_mut().poll(task).is_ready() {
                    return Poll::Ready(false);
                }
                tick.as_mut().poll(task).map(|()| false)
            })
            .await
        };
        if got_term
            && let Some(pid) = i32::try_from(child.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
    }
}

/// Runs the command of `outcome` and waits for it.
fn run_child(outcome: &RunOutcome) -> Result<ExitStatus, CommandError> {
    let Some((program, rest)) = outcome.command.split_first() else {
        return Err(CommandError::usage(
            "no-command",
            "give the command to run after --",
        ));
    };
    let built = runtime::build(RuntimeSettings {
        workers: 1,
        platform_reactor: true,
    })
    .map_err(|e| CommandError::system(reason::INTERNAL, format!("runtime: {e}")))?;
    // inherited-fds: the user's own program, which may need a descriptor
    // the user gave teapot (`teapot run -- prog 3<file`); bn-rjsa0.
    let mut command = Command::new(program);
    command.args(rest);
    // bn-3mc2: the command may be a teapot, started from an engine's child.
    teapot_core::child::without_engine_markers(&mut command);
    for name in &outcome.unset {
        command.env_remove(name);
    }
    for var in &outcome.set {
        command.env(&var.name, &var.value);
    }
    // Handlers before the child exists, so no SIGTERM finds teapot with the
    // default action.
    let handler = |kind: SignalKind, name: &str| {
        signal(kind).map_err(|e| CommandError::system(reason::INTERNAL, format!("{name}: {e}")))
    };
    let signals = (
        handler(SignalKind::terminate(), "SIGTERM")?,
        handler(SignalKind::interrupt(), "SIGINT")?,
        handler(SignalKind::hangup(), "SIGHUP")?,
    );
    let mut child = command
        .spawn()
        .map_err(|e| spawn_error(OsStr::new(program), &e))?;
    built.runtime.block_on(async move {
        let Some(cx) = Cx::current() else {
            let _ = child.kill();
            return child.wait().map_err(|e| {
                CommandError::system("command-wait-failed", format!("waiting for {program}: {e}"))
            });
        };
        wait_forwarding(&cx, &mut child, signals)
            .await
            .map_err(|e| {
                CommandError::system("command-wait-failed", format!("waiting for {program}: {e}"))
            })
    })
}

/// `teapot run` once the engine is reached: asks it for the variables,
/// checks the enforcement rule, runs the command and returns the result
/// with its exit status. Records the exit code for [`child_exit_code`].
///
/// # Errors
///
/// The engine's error; exit 4 when the engine is enforced and this process
/// is outside its sandbox; exit 1 when the command cannot be started.
pub fn execute(
    found: &mut FoundEngine,
    args: &Value,
    confirmation: Confirmation,
    env: &Env,
    items: &mut (dyn ItemSink + Send),
) -> Result<Envelope, CommandError> {
    let mut envelope =
        found
            .connection
            .call(teapot_api::commands::run::NAME, args, confirmation, items)?;
    let mut outcome: RunOutcome = serde_json::from_value(envelope.value.clone()).map_err(|e| {
        CommandError::system(
            "engine-result-invalid",
            format!("the engine's run result does not parse: {e}"),
        )
    })?;
    check_run_from_outside(outcome.enforced, env).map_err(|e| {
        CommandError::refused("run-outside-sandbox", e.to_string()).with_fix(
            "start a shell inside the engine's sandbox and run teapot run there, or stop the engine and start it with --no-enforce",
        )
    })?;
    // The engine may be a long-running process with a different environment.
    // Inspect the invoking CLI's keys, preserving their exact spelling for removal.
    for (key, _) in std::env::vars_os() {
        let Some(key) = key.to_str() else { continue };
        if ["http_proxy", "https_proxy", "all_proxy", "no_proxy"]
            .iter()
            .any(|name| key.eq_ignore_ascii_case(name))
            && !outcome.set.iter().any(|var| var.name == key)
            && !outcome.unset.iter().any(|name| name == key)
        {
            outcome.unset.push(key.to_owned());
        }
    }
    let status = run_child(&outcome)?;
    let code = exit_code_of(status);
    let _ = CHILD_EXIT.set(code);
    {
        use std::os::unix::process::ExitStatusExt as _;
        outcome.exit_code = status.code();
        outcome.signal = status.signal();
    }
    envelope.value = serde_json::to_value(&outcome).map_err(|e| {
        CommandError::system(reason::INTERNAL, format!("cannot encode the result: {e}"))
    })?;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    #[test]
    fn exit_codes_pass_through_and_signals_are_128_plus() {
        assert_eq!(exit_code_of(ExitStatus::from_raw(0)), 0);
        assert_eq!(exit_code_of(ExitStatus::from_raw(7 << 8)), 7);
        assert_eq!(exit_code_of(ExitStatus::from_raw(255 << 8)), 255);
        // Killed by SIGTERM (15).
        assert_eq!(exit_code_of(ExitStatus::from_raw(15)), 143);
    }
}
