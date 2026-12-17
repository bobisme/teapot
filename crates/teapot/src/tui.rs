//! `teapot` with no command on a terminal opens the TUI (plan 5.1).
//!
//! Owner: bn-1nb.
//!
//! 1. Find the project and its engine as every CLI command does
//!    (`teapot_engine::commands::proxy::find_engine`: the engine lock, then
//!    the socket and the handshake). A live but unresponsive socket is
//!    "engine busy or unreachable" (exit 2, nothing started), never absent.
//! 2. An engine runs: attach to it. None runs: start a detached engine through
//!    the proxy launcher, check its identity, and show its log path.
//! 3. Either way the TUI then talks to the engine only through its control
//!    socket (`teapot_tui::app::attach`), so both modes run the same code.
//! 4. On quit (bn-1cq, plan 5.1): an attached TUI just detaches, and says how
//!    many flows stay paused in the engine. An engine started here is
//!    stopped when nothing was active; with paused flows, work in flight or
//!    browsers the person chose: *stop everything* (paused flows are
//!    forwarded unchanged, then the engine stops, with a `proxy.stop` audit
//!    row from client `tui`), or *leave running*: the TUI exits and the
//!    engine continues in its own process. A lost terminal (SIGHUP) leaves
//!    it running without a question.
//!
//! bn-1n7m: `teapot --remote DEST [--project DIR]` attaches to the engine on
//! DEST over SSH ([`crate::remote`]) and never starts one. Its first
//! connection is made before the TUI takes the terminal, so SSH can ask for
//! a host key or a password; the later ones cannot prompt. No local project
//! is opened: nothing is kept here per project (noise choice, offers,
//! tour). Quitting detaches and leaves the remote engine running.
//!
//! An automatic start uses the same enforcement rules as
//! `teapot proxy start --detach` (plan 9.5). With playpen available and a pass
//! attached, the engine runs in playpen and the TUI attaches from outside
//! through the exposed socket. `--enforce` requires playpen, and
//! `--no-enforce` starts the engine without playpen.

mod bootstrap;
mod detached;
mod result_text;

use std::ffi::OsString;
use std::io::Write;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(test)]
use std::sync::mpsc;
#[cfg(test)]
use std::thread::JoinHandle;
#[cfg(test)]
use std::time::Duration;

use teapot_api::commands::clients as clients_api;
#[cfg(test)]
use teapot_api::commands::proxy::ProxyStartArgs;
#[cfg(test)]
use teapot_api::registry::ClientKind;
use teapot_api::registry::{CommandError, Confirmation, Exit, NoItems};
use teapot_api::socket::dir::ProjectKey;
#[cfg(test)]
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_core::dirs::Env;
#[cfg(test)]
use teapot_engine::commands::proxy::audit_start;
#[cfg(test)]
use teapot_engine::commands::proxy::{engine_error, find_engine};
#[cfg(test)]
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
#[cfg(test)]
use teapot_engine::obs::log::{Installer, LogError, LogOptions};
#[cfg(test)]
use teapot_engine::policy_lock::StartPolicy;
#[cfg(test)]
use teapot_store::config::Config;
#[cfg(test)]
use teapot_store::config::pass::Pass as PassConfig;
#[cfg(test)]
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::attach::{Attachment, Dial, Endpoint};
use teapot_tui::app::client::SharedClient;
use teapot_tui::app::keymap::Keymap;
use teapot_tui::app::quit::{Choice, QuitHandle};
use teapot_tui::bridge::Bridge;
use teapot_tui::bridge::store::DEFAULT_CAPACITY;
use teapot_tui::overlays::command_values::CommandValues;
use teapot_tui::render_backend::{self, LogBuffer, log_sink};

use crate::format::Style;

/// How long an in-process engine may take to start. A hang guard.
#[cfg(test)]
const START_GUARD: Duration = Duration::from_secs(60);

/// The global flags `teapot` takes with no command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TuiArgs {
    /// `--project`.
    pub project: Option<PathBuf>,
    /// `--pass`, for an engine started here.
    pub pass: Option<PathBuf>,
    /// `--enforce` (`Some(true)`) or `--no-enforce`.
    pub enforce: Option<bool>,
    /// Explicitly enable the project tour.
    pub tour: bool,
    /// The local app address supplied by the demo launcher.
    pub demo_url: Option<String>,
    /// The demo's proxy URL.
    pub demo_proxy: Option<String>,
    /// bn-1n7m: `--remote`, the SSH destination of the engine.
    pub remote: Option<String>,
}

/// The TUI's arguments when `args` names no command: `--project`, `--pass`,
/// `--enforce`, `--no-enforce`, `--tour` and `--remote`. Path flags also accept
/// `--flag=value`. Anything else is a command line for clap.
#[must_use]
pub fn wants_tui(args: &[OsString]) -> Option<TuiArgs> {
    let mut out = TuiArgs::default();
    let mut words = args.iter().skip(1).map(|a| a.to_str());
    while let Some(word) = words.next() {
        let word = word?;
        let (flag, inline) = word
            .split_once('=')
            .map_or((word, None), |(f, v)| (f, Some(v)));
        let mut value = || {
            inline
                .map(str::to_owned)
                .or_else(|| words.next()?.map(str::to_owned))
        };
        match flag {
            "--project" => out.project = Some(PathBuf::from(value()?)),
            "--pass" => out.pass = Some(PathBuf::from(value()?)),
            "--enforce" if inline.is_none() => out.enforce = Some(true),
            "--no-enforce" if inline.is_none() => out.enforce = Some(false),
            "--tour" if inline.is_none() => out.tour = true,
            "--remote" => out.remote = Some(value()?),
            _ => return None,
        }
    }
    Some(out)
}

/// bn-1nb: `--client` binds every bare `@sel` in the arguments to that
/// attached client (`@sel:<client>`), which the engine resolves.
///
/// # Errors
///
/// Exit 1 when `client` cannot be a client ID.
pub fn bind_client(
    client: Option<&str>,
    command: &str,
    args: &mut serde_json::Value,
) -> Result<(), CommandError> {
    let Some(client) = client else {
        return Ok(());
    };
    if !clients_api::valid_client_id(client) {
        return Err(CommandError::usage(
            "invalid-client",
            format!(
                "--client {:?} is not a client ID such as tui-1",
                // bn-13yf: recorded before it is cut, so user information
                // longer than the cut never shows a prefix.
                teapot_api::registry::clipped_for_record(client, 64)
            ),
        )
        .with_fix("teapot clients list"));
    }
    clients_api::bind_selection(args, command, client);
    Ok(())
}

/// The parsed command line's global flags applied to its arguments
/// (`Parsed::apply_globals`), then `--client` ([`bind_client`]).
///
/// # Errors
///
/// Either step's usage error.
pub fn apply_globals(
    parsed: &mut crate::cli::Parsed<'_>,
    catalog: &crate::cli::Catalog,
) -> Result<(), CommandError> {
    parsed.apply_globals(catalog)?;
    bind_client(
        parsed.globals.client.as_deref(),
        parsed.info.name(),
        &mut parsed.args,
    )
}

/// An engine this process started for the TUI.
#[cfg(test)]
#[derive(Debug)]
pub struct InProcess {
    /// What started.
    pub started: Started,
    thread: Option<JoinHandle<Result<Stopped, EngineError>>>,
}

#[cfg(test)]
impl InProcess {
    /// Stops the engine and waits for it.
    ///
    /// # Errors
    ///
    /// The engine's own error when it stopped with one.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the quit path stops through the socket; tests stop directly"
        )
    )]
    pub fn stop(mut self) -> Result<(), CommandError> {
        self.started.shutdown.request();
        self.join()
    }

    /// Stops the engine through its control socket as this TUI, so the
    /// engine's own command path writes the `proxy.stop` audit row (client
    /// `tui`), then waits for it. When the socket refuses (a policy lock, a
    /// busy engine) it asks for the shutdown directly and says so in the log.
    ///
    /// # Errors
    ///
    /// The engine's own error when it stopped with one.
    pub fn stop_audited(mut self, endpoint: &Endpoint) -> Result<(), CommandError> {
        let stopped = endpoint.call(
            teapot_api::commands::proxy::STOP,
            &serde_json::json!({}),
            Confirmation::None,
            &mut NoItems,
        );
        if let Err(e) = stopped {
            tracing::warn!("proxy.stop through the control socket failed ({e}); stopping directly");
            self.started.shutdown.request();
        }
        self.join()
    }

    fn join(&mut self) -> Result<(), CommandError> {
        match self.thread.take().map(JoinHandle::join) {
            Some(Ok(Err(e))) => Err(CommandError::system("engine-failed", e.to_string())),
            Some(Err(_)) => Err(CommandError::system(
                "engine-failed",
                "the engine thread panicked",
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
impl Drop for InProcess {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.started.shutdown.request();
            let _ = self.join();
        }
    }
}

/// How to start an engine here.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct StartHere<'a> {
    /// `--pass`.
    pub pass: Option<&'a Path>,
    /// Handle SIGINT and SIGTERM (false in tests).
    pub handle_signals: bool,
    /// Route the engine's log to the file and this buffer (none in tests,
    /// which run several engines in one process).
    pub log: Option<&'a LogBuffer>,
}

/// Where the TUI attaches, and the engine it started, if it did.
#[cfg(test)]
#[derive(Debug)]
pub struct Reached {
    /// The engine's socket and identity.
    pub endpoint: Endpoint,
    /// Set when the engine was started here.
    pub engine: Option<InProcess>,
}

fn not_built() -> CommandError {
    CommandError::refused(
        "tui-enforce-not-built",
        "running the TUI and the engine together inside the sandbox is not built yet; \
         start the engine under enforcement in the background and attach to it",
    )
    .with_fix("teapot proxy start --enforce --detach, then teapot")
}

fn key_of(text: &str) -> Result<ProjectKey, CommandError> {
    ProjectKey::parse(text).map_err(|e| CommandError::system("project-error", e.to_string()))
}

/// Attaches to the engine running for `dir`, or starts one here.
///
/// # Errors
///
/// Exit 2 when an engine runs but is busy or unreachable (nothing is
/// started then); exit 4 for `--enforce` with no engine running; the
/// engine's start-up error.
#[cfg(test)]
pub fn reach(
    dir: &ProjectDir,
    env: &Env,
    enforce: Option<bool>,
    start: &StartHere<'_>,
) -> Result<Reached, CommandError> {
    if let Some(found) = find_engine(dir, env, &DiscoveryConfig::default())? {
        let endpoint = Endpoint {
            socket: found.socket.clone(),
            project: key_of(&found.connection.welcome().project)?,
            instance: found.holder.instance.clone(),
            via: None,
        };
        return Ok(Reached {
            endpoint,
            engine: None,
        });
    }
    let config = Config::load(&dir.config_path())
        .map_err(|e| CommandError::usage("config-invalid", e.to_string()))?;
    let wants_enforce = enforce.unwrap_or_else(|| {
        config
            .section::<PassConfig>()
            .is_ok_and(|p| p.enforce == Some(true))
    });
    if wants_enforce || teapot_engine::enforce::shutdown::Enforced::marker(env).is_some() {
        return Err(not_built());
    }
    let engine = start_here(dir, env, start)?;
    let endpoint = Endpoint {
        socket: engine.started.control_socket.clone(),
        project: key_of(&engine.started.project_id.to_string())?,
        instance: engine.started.instance.clone(),
        via: None,
    };
    Ok(Reached {
        endpoint,
        engine: Some(engine),
    })
}

/// Runs an engine for `dir` on its own thread and waits until it accepts.
#[cfg(test)]
fn start_here(
    dir: &ProjectDir,
    env: &Env,
    start: &StartHere<'_>,
) -> Result<InProcess, CommandError> {
    let mut options = EngineOptions::new(dir.clone(), env.clone());
    options.handle_signals = start.handle_signals;
    // The engine builds its file log as `proxy start` does (bn-x5q6); with a
    // buffer the TUI installs it wrapped, and never writes to the terminal.
    options.log = start.log.map(|_| LogOptions {
        level: None,
        stderr: false,
    });
    options.log_installer = start.log.map(buffer_installer);
    options.policy = StartPolicy {
        pass: start.pass.map(Path::to_owned),
        enforce: false,
        lock_policy: false,
        allow_eval: false,
    };
    let start_args = ProxyStartArgs {
        pass: start.pass.map(|p| p.display().to_string()),
        ..ProxyStartArgs::default()
    };
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("teapot-engine".to_owned())
        .spawn(move || {
            engine::run(options, |started| {
                // The start row `proxy start` writes, from the TUI.
                audit_start(started, &start_args, ClientKind::Tui);
                let _ = tx.send(started.clone());
            })
        })
        .map_err(|e| CommandError::system("thread-failed", e.to_string()))?;
    let Ok(started) = rx.recv_timeout(START_GUARD) else {
        // The engine's own error with its fix (an unwritable log, a bad
        // config), as `proxy start` reports it; the terminal is not open yet.
        return Err(match thread.join() {
            Ok(Err(e)) => engine_error(e),
            _ => CommandError::system("engine-start-failed", "the engine did not start")
                .with_fix("teapot doctor"),
        });
    };
    if let Some(buffer) = start.log {
        // The start-up summary `proxy start` prints, in the in-app log.
        for line in started.summary() {
            buffer.push(render_backend::Level::Info, "teapot::tui", &line);
        }
    }
    Ok(InProcess {
        started,
        thread: Some(thread),
    })
}

/// Installs the engine's own file subscriber wrapped so each line also
/// reaches the in-app buffer; standard error stays off (the one-writer rule).
/// The engine opens the file, so its log path is in `proxy status` as for
/// `proxy start`.
#[cfg(test)]
fn buffer_installer(buffer: &LogBuffer) -> Installer {
    let buffer = buffer.clone();
    Installer::new(move |subscriber| {
        log_sink::install(subscriber, &buffer).map_err(|_| LogError::AlreadyInstalled)
    })
}

/// Opens the TUI for `args`; returns the exit code.
pub fn run(args: &TuiArgs, env: &Env, stderr: &mut dyn Write, style: &Style) -> u8 {
    let answer = QuitHandle::new();
    match run_inner(args, env, stderr, &answer) {
        Ok(()) if answer.interrupted() => 130,
        Ok(()) if answer.terminated() => 143,
        Ok(()) => Exit::Success.code(),
        Err(e) => crate::errors::report(stderr, &e, style).code(),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one function owns TUI setup and teardown"
)]
fn run_inner(
    args: &TuiArgs,
    env: &Env,
    stderr: &mut dyn Write,
    answer: &QuitHandle,
) -> Result<(), CommandError> {
    if let Some(dest) = &args.remote {
        return run_remote(args, dest, env, stderr, answer);
    }
    let cwd = std::env::current_dir().map_err(|e| {
        CommandError::system(
            "no-working-directory",
            format!("cannot read the working directory: {e}"),
        )
    })?;
    let dir = teapot_store::project::locate(args.project.as_deref(), &cwd, env)
        .map_err(|e| {
            CommandError::system("project-error", e.to_string()).with_fix("teapot doctor")
        })?
        .dir;
    // bn-2e30: the trust command the TUI prints follows the CLI's one rule.
    let printed_project = crate::printed::project_flag(args.project.as_deref(), &cwd, env);
    let buffer = LogBuffer::new(log_sink::DEFAULT_CAPACITY);
    watch_signals(answer)?;
    let mut reached = match bootstrap::run(
        dir.clone(),
        env.clone(),
        args.enforce,
        args.pass.clone(),
        answer.clone(),
    ) {
        Err(error) if answer.terminated() && error.reason() == "engine-start-cancelled" => {
            return Ok(());
        }
        result => result?,
    };
    if answer.terminated() {
        return stop_owned(&mut reached);
    }
    if answer.lost() {
        reached.cleanup = false;
        return Ok(());
    }
    let _ = log_sink::install_buffer_only(&buffer, render_backend::Level::Info);
    if let Some(path) = reached.log_path() {
        buffer.push(
            render_backend::Level::Info,
            "teapot::tui",
            &format!("Engine log: {path}"),
        );
        let _ = writeln!(stderr, "teapot: engine log: {path}");
    }
    let (bridge, feed) = Bridge::new(DEFAULT_CAPACITY);
    // bn-2dne: the flow stream starts under the project's noise choice, so
    // the first load never holds the noise that is hidden.
    let noise_file = dir.store().join(teapot_tui::views::flows::noise::FILE_NAME);
    let first_filter = teapot_tui::views::flows::noise::effective(
        "",
        teapot_tui::views::flows::noise::stored_choice(&noise_file).unwrap_or(true),
    );
    let attachment = match Attachment::start_with(reached.endpoint.clone(), feed, first_filter) {
        Ok(attachment) => attachment,
        Err(_) if answer.terminated() => return stop_owned(&mut reached),
        Err(_) if answer.lost() => {
            reached.cleanup = false;
            return Ok(());
        }
        Err(error) => {
            if reached.owned
                && let Err(stop_error) = reached.stop(detached::StopPolicy::AbortPaused)
            {
                return Err(CommandError::system(
                    "tui-attach-cleanup-failed",
                    format!("{error}; the engine could not be stopped: {stop_error}"),
                )
                .with_fix("teapot proxy status, then teapot proxy stop"));
            }
            return Err(error);
        }
    };
    if let Err(error) = attachment.enable_local_refilter() {
        tracing::warn!(%error, "local refilter source unavailable");
    }
    let mut app = app_for(&attachment, buffer, bridge, env)
        .with_project_path(dir.root().display().to_string())
        .with_printed_project(printed_project.map(|flag| flag.text().to_owned()))
        // bn-2dne: the noise choice is kept per project; before the tail filter.
        .with_noise_file(noise_file)
        // bn-11e7: the dismissed scope offers are kept per project too.
        .with_scope_offer_file(dir.store().join(teapot_tui::shell::scope_offer::FILE_NAME))
        // bn-oy72: and the dismissed session offers.
        .with_session_offer_file(
            dir.store()
                .join(teapot_tui::shell::session_offer::FILE_NAME),
        )
        .with_tail_filter(attachment.tail_filter());
    if args.tour || teapot_engine::commands::demo::is_demo(&dir) {
        app = app.with_tour(
            dir.store()
                .join(teapot_tui::overlays::tour::progress::FILE_NAME),
        );
        app = app
            .with_demo_url(args.demo_url.clone())
            .with_demo_proxy(args.demo_proxy.clone());
    }
    app = if reached.owned {
        // The engine is ours: quitting asks what to do with it (bn-1cq).
        app.with_owned_engine(answer.clone())
    } else {
        app.with_quit_handle(answer.clone())
    };
    let shown = render_backend::run(app);
    drop(attachment);
    // A lost terminal or a termination signal ended the loop: whatever the
    // terminal library said about its own restore does not matter.
    let signalled = answer.lost() || answer.terminated();
    let shown = if signalled { Ok(()) } else { shown };
    if answer.terminated() {
        return stop_owned(&mut reached);
    }
    if !reached.owned {
        if !signalled {
            if answer.choice() == Some(Choice::Gone) {
                let _ = writeln!(stderr, "teapot: {ENGINE_HAD_STOPPED}");
            } else {
                say_paused_stay(&reached.endpoint, "teapot intercept queue list", stderr);
            }
        }
        return finish(shown, Ok(()));
    }
    if answer.lost()
        || (shown.is_ok() && matches!(answer.choice(), Some(Choice::Leave | Choice::Gone)))
    {
        reached.cleanup = false;
        if !signalled && answer.choice() == Some(Choice::Leave) {
            let _ = writeln!(
                stderr,
                "teapot: engine left running; stop it with teapot proxy stop"
            );
            say_paused_stay(&reached.endpoint, "teapot intercept queue list", stderr);
        } else if !signalled && answer.choice() == Some(Choice::Gone) {
            let _ = writeln!(stderr, "teapot: {ENGINE_HAD_STOPPED}");
            let timeout = teapot_api::commands::proxy::DEFAULT_STOP_TIMEOUT_SECS;
            return finish(
                shown,
                reached.wait_for_launcher(teapot_engine::commands::proxy::stop_deadline(timeout)),
            );
        }
        return finish(shown, Ok(()));
    }
    let stopped = reached.stop(detached::StopPolicy::ForwardPaused);
    finish(shown, stopped)
}

/// The app on `attachment`, as both a local and a remote TUI start it.
fn app_for(attachment: &Attachment, buffer: LogBuffer, bridge: Bridge, env: &Env) -> App {
    let client = SharedClient::new(attachment.command_client());
    App::new(buffer)
        .with_keymap(Keymap::load_user(teapot_tui::app::actions::ACTIONS, env))
        .with_bridge(bridge)
        .with_client(client.clone())
        // bn-zt85: the `:` line's results as the CLI prints them.
        .with_result_text(result_text::renderer())
        .with_filter_values(CommandValues::new(client))
        .with_selection(attachment.selection())
}

/// bn-1n7m: the TUI's later connections to a remote engine: ssh that
/// cannot prompt, through the attach's one login (bn-1j78,
/// `crate::remote::Shared`).
#[derive(Debug)]
struct RemoteDial(crate::remote::Remote);

impl Dial for RemoteDial {
    fn dial(
        &self,
        config: &teapot_api::socket::client::ClientConfig,
        opened: &mut dyn FnMut(teapot_api::socket::client::StreamHandle),
    ) -> Result<teapot_api::socket::client::Connection, CommandError> {
        self.0
            .open(teapot_api::registry::ClientKind::Tui, Some(config), opened)
    }

    /// bn-w1ky2: an idle connection the attach kept, else a new one
    /// (`crate::remote::Remote::short`).
    fn short(
        &self,
        config: &teapot_api::socket::client::ClientConfig,
        opened: &mut dyn FnMut(teapot_api::socket::client::StreamHandle),
    ) -> Result<teapot_api::socket::client::Connection, CommandError> {
        self.0
            .short(teapot_api::registry::ClientKind::Tui, config, opened)
    }

    fn keep(&self, conn: teapot_api::socket::client::Connection) {
        self.0.keep(conn);
    }
}

/// bn-1n7m: the TUI on the engine at `dest` (the module docs).
fn run_remote(
    args: &TuiArgs,
    dest: &str,
    env: &Env,
    stderr: &mut dyn Write,
    answer: &QuitHandle,
) -> Result<(), CommandError> {
    if args.pass.is_some() || args.enforce.is_some() || args.tour {
        return Err(CommandError::usage(
            teapot_api::socket::client::remote_reason::REMOTE_UNSUPPORTED,
            format!(
                "--pass, --enforce, --no-enforce and --tour set up an engine here; under --remote the engine runs on {dest} and is only attached to"
            ),
        )
        .with_fix("teapot --remote user@host --project /srv/project"));
    }
    let remote = crate::remote::Remote::new(dest, args.project.as_deref())?;
    // bn-1j78: the shared ssh connection's socket lives under
    // XDG_RUNTIME_DIR and nowhere else: no fallback place.
    let unknown = || {
        CommandError::system(
            "runtime-dir-unknown",
            "the TUI over --remote keeps its shared ssh connection's socket under XDG_RUNTIME_DIR, and XDG_RUNTIME_DIR is not set to an absolute path; teapot uses no other place for it",
        )
        .with_fix("export XDG_RUNTIME_DIR=/run/user/$(id -u)")
    };
    if teapot_core::dirs::runtime_dir_is_fallback(env) {
        return Err(unknown());
    }
    let runtime = teapot_core::dirs::runtime_dir(env).map_err(|_| unknown())?;
    watch_signals(answer)?;
    // SSH has the terminal: a host key or password prompt is answered now,
    // before the TUI takes it. bn-1j78: that login is the attach's only
    // one; every later connection goes through its master, which `shared`
    // ends on every way out of here (a drop included).
    let (mut shared, first) = remote.attach(teapot_api::registry::ClientKind::Tui, &runtime)?;
    let welcome = first.welcome().clone();
    drop(first);
    if answer.terminated() || answer.lost() || answer.interrupted() {
        return Ok(());
    }
    let endpoint = Endpoint {
        socket: remote.label(),
        project: key_of(&welcome.project)?,
        instance: welcome.instance.clone(),
        via: Some(std::sync::Arc::new(RemoteDial(shared.remote()))),
    };
    let buffer = LogBuffer::new(log_sink::DEFAULT_CAPACITY);
    let _ = log_sink::install_buffer_only(&buffer, render_backend::Level::Info);
    buffer.push(
        render_backend::Level::Info,
        "teapot::tui",
        &format!(
            "Attached over ssh to {dest}: project {}, engine {} (build {})",
            // The remote's words: escaped.
            welcome.project.escape_default(),
            welcome.instance.escape_default(),
            welcome.build.escape_default()
        ),
    );
    let (bridge, feed) = Bridge::new(DEFAULT_CAPACITY);
    let first_filter = teapot_tui::views::flows::noise::effective("", true);
    let attachment = Attachment::start_with(endpoint.clone(), feed, first_filter)?;
    if let Err(error) = attachment.enable_local_refilter() {
        tracing::warn!(%error, "local refilter source unavailable");
    }
    let app = app_for(&attachment, buffer, bridge, env)
        // bn-1n7m: the commands the TUI prints carry `--remote`, each word
        // quoted; what the engine sends was rebuilt by the connection
        // (`crate::printed::Printed::from_remote`).
        .with_printed_remote(dest.to_owned(), remote.dir().map(str::to_owned))
        .with_project_path(remote.dir().unwrap_or_default().to_owned())
        .with_remote(dest.to_owned())
        .with_tail_filter(attachment.tail_filter())
        .with_quit_handle(answer.clone());
    let shown = render_backend::run(app);
    shared.detaching();
    drop(attachment);
    shared.close();
    let signalled = answer.lost() || answer.terminated();
    let shown = if signalled { Ok(()) } else { shown };
    if !signalled {
        if answer.choice() == Some(Choice::Gone) {
            let _ = writeln!(stderr, "teapot: {ENGINE_HAD_STOPPED}");
        } else {
            say_paused_stay(
                &endpoint,
                &remote.here(&["intercept", "queue", "list"]),
                stderr,
            );
        }
    }
    finish(shown, Ok(()))
}

/// Stop only the exact instance this TUI started; attached engines are untouched.
fn stop_owned(reached: &mut detached::Reached) -> Result<(), CommandError> {
    if reached.owned {
        reached.stop(detached::StopPolicy::AbortPaused)?;
    }
    Ok(())
}

/// Has the signals the TUI must not die of set the handle's flags (the
/// terminal library's own handling is off, see `render_backend::run`). The
/// flags stay registered for the life of the process, so a SIGHUP after the
/// TUI has ended does not kill an engine that goes on without a terminal.
fn watch_signals(handle: &QuitHandle) -> Result<(), CommandError> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let failed = |e: std::io::Error| CommandError::system("signals-failed", e.to_string());
    signal_hook::flag::register(SIGHUP, handle.hangup_flag()).map_err(failed)?;
    signal_hook::flag::register(SIGINT, handle.interrupt_flag()).map_err(failed)?;
    signal_hook::flag::register(SIGTERM, handle.terminate_flag()).map_err(failed)?;
    Ok(())
}

/// Quitting an engine this TUI owns: paused flows are forwarded unchanged
/// (a quit must not leave a client hanging, and a dropped request would be
/// lost work), then the engine stops through its control path, which writes
/// the `proxy.stop` audit row for client `tui`.
#[cfg(test)]
fn stop_everything(
    engine: InProcess,
    endpoint: &Endpoint,
    stderr: &mut dyn Write,
) -> Result<(), CommandError> {
    let ctx = &engine.started.engine;
    let before = flows_finished(ctx);
    let released = ctx.intercept.queue().release_all(true);
    if released > 0 {
        // Let the released flows finish their exchange: stopping at once
        // would cut them off. Bounded, so a stuck upstream cannot hold the
        // quit for long.
        let began = std::time::Instant::now();
        while flows_finished(ctx) < before + released as u64 && began.elapsed() < RELEASE_DRAIN {
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = writeln!(
            stderr,
            "teapot: {} unchanged",
            paused_flows(
                u64::try_from(released).unwrap_or(u64::MAX),
                "was forwarded",
                "were forwarded"
            )
        );
    }
    engine.stop_audited(endpoint)
}

/// How long a quit waits for released flows to finish.
#[cfg(test)]
const RELEASE_DRAIN: Duration = Duration::from_secs(10);

/// Flows that have ended, whatever the outcome.
#[cfg(test)]
fn flows_finished(ctx: &teapot_engine::engine::EngineCtx) -> u64 {
    let flows = ctx.health().counters.flows;
    flows.completed + flows.client_gone + flows.upstream_failed + flows.timed_out + flows.refused
}

/// The terminal's error comes first.
fn finish(
    shown: Result<(), render_backend::ProgramError>,
    stopped: Result<(), CommandError>,
) -> Result<(), CommandError> {
    shown
        .map_err(|e| CommandError::system("terminal-failed", e.to_string()))
        .and(stopped)
}

/// What the TUI says on the way out when the engine was already gone.
const ENGINE_HAD_STOPPED: &str = "the engine had already stopped";

/// Says how many flows stay paused in the engine this TUI only attached to;
/// `list` is the command that lists them (bn-1n7m: with `--remote`).
fn say_paused_stay(endpoint: &Endpoint, list: &str, stderr: &mut dyn Write) {
    let asked = endpoint.call(
        "intercept.status",
        &serde_json::json!({}),
        Confirmation::None,
        &mut NoItems,
    );
    if let Err(e) = &asked
        && teapot_tui::app::attach::is_gone(e)
    {
        // Quit before the status poll noticed: still say it (bn-dqg3).
        let _ = writeln!(stderr, "teapot: {ENGINE_HAD_STOPPED}");
        return;
    }
    let paused = asked
        .ok()
        .and_then(|e| e.value.get("paused")?.as_u64())
        .unwrap_or(0);
    if paused > 0 {
        let _ = writeln!(
            stderr,
            "teapot: {} in the engine ({list})",
            paused_flows(paused, "stays paused", "stay paused")
        );
    }
}

/// `1 paused flow stays paused`, `2 paused flows stay paused`: the count and
/// the verb that agrees with it.
fn paused_flows(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 paused flow {one}")
    } else {
        format!("{n} paused flows {many}")
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::net::{SocketAddr, TcpStream};

    use serde_json::json;
    use teapot_api::registry::CollectItems;
    use teapot_test_support::sock::bounded_within;
    use teapot_testbed::server::Testbed;
    use teapot_tui::bridge::Bridge;

    use super::*;

    /// A hang guard for every wait here, not a performance bound.
    const GUARD: Duration = Duration::from_secs(60);

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    /// bn-1mg: the exit session saw "1 flows stay paused".
    #[test]
    fn paused_flow_counts_read_as_english() {
        assert_eq!(paused_flows(1, "stays", "stay"), "1 paused flow stays");
        assert_eq!(paused_flows(0, "stays", "stay"), "0 paused flows stay");
        assert_eq!(paused_flows(3, "was", "were"), "3 paused flows were");
    }

    #[test]
    fn only_global_start_flags_open_the_tui() {
        assert_eq!(wants_tui(&os(&["teapot"])), Some(TuiArgs::default()));
        assert_eq!(
            wants_tui(&os(&["teapot", "--tour"])),
            Some(TuiArgs {
                tour: true,
                ..TuiArgs::default()
            })
        );
        assert_eq!(
            wants_tui(&os(&[
                "teapot",
                "--project",
                "p",
                "--pass=x.toml",
                "--enforce"
            ])),
            Some(TuiArgs {
                project: Some("p".into()),
                pass: Some("x.toml".into()),
                enforce: Some(true),
                tour: false,
                demo_url: None,
                demo_proxy: None,
                remote: None,
            })
        );
        // bn-1n7m.
        assert_eq!(
            wants_tui(&os(&["teapot", "--remote", "me@jump", "--project=/srv/p"])),
            Some(TuiArgs {
                project: Some("/srv/p".into()), // skip-guard: test data: a path given to the code under test, never looked up here
                remote: Some("me@jump".into()),
                ..TuiArgs::default()
            })
        );
        for not in [
            &["teapot", "flows"][..],
            &["teapot", "--json"],
            &["teapot", "--project"],
            &["teapot", "--enforce=yes"],
            &["teapot", "--tour=yes"],
            &["teapot", "--help"],
        ] {
            assert_eq!(wants_tui(&os(not)), None, "{not:?}");
        }
    }

    #[test]
    fn client_binds_bare_selectors_and_is_checked() {
        let mut args = json!({"flow": "@sel"});
        bind_client(Some("tui-2"), "flows.show", &mut args).expect("valid");
        assert_eq!(args, json!({"flow": "@sel:tui-2"}));
        let err = bind_client(Some("a b"), "flows.show", &mut args).expect_err("invalid");
        assert_eq!(err.exit(), Exit::Usage);
        bind_client(None, "flows.show", &mut args).expect("nothing to do");
    }

    fn env_in(root: &Path) -> Env {
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
    }

    fn project_in(root: &Path) -> ProjectDir {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
        )
        .expect("config");
        ProjectDir::new(project)
    }

    const QUIET: StartHere<'static> = StartHere {
        pass: None,
        handle_signals: false,
        log: None,
    };

    fn get(proxy: SocketAddr, origin: SocketAddr, path: &str) {
        let mut stream = bounded_within(TcpStream::connect(proxy).expect("connect"), GUARD);
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
    }

    fn ids_of(bridge: &mut Bridge, want: usize) -> Vec<u64> {
        let began = std::time::Instant::now();
        loop {
            bridge.on_dirty();
            let ids: Vec<u64> = bridge.rows().iter().map(|r| r.id).collect();
            if ids.len() >= want || began.elapsed() > GUARD {
                return ids;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The in-process start and the attach to it: the first `reach` starts
    /// the engine, the second (another TUI) attaches to the same engine, and
    /// both views hold the flows `flows list` has.
    #[test]
    fn started_here_and_attached_show_the_same_flows() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env = env_in(tmp.path());
        let dir = project_in(tmp.path());
        let testbed = Testbed::start().expect("testbed");
        let origin = testbed.http_addr();

        let began = std::time::Instant::now();
        let here = reach(&dir, &env, None, &QUIET).expect("started here");
        eprintln!("in-process startup to engine ready: {:?}", began.elapsed());
        let engine = here.engine.as_ref().expect("an engine was started");
        let proxy = engine.started.listener;
        let (mut bridge_a, feed_a) = Bridge::new(1000);
        let a = Attachment::start(here.endpoint.clone(), feed_a).expect("attach a");
        for path in ["/one", "/two"] {
            get(proxy, origin, path);
        }

        let attached = reach(&dir, &env, None, &QUIET).expect("attached");
        assert!(attached.engine.is_none(), "the second TUI attaches");
        assert_eq!(attached.endpoint.instance, here.endpoint.instance);
        let (mut bridge_b, feed_b) = Bridge::new(1000);
        let b = Attachment::start(attached.endpoint, feed_b).expect("attach b");
        get(proxy, origin, "/three");

        // The writer commits on its own thread: wait until all three are stored.
        let began = std::time::Instant::now();
        let want: Vec<u64> = loop {
            let listed = here
                .endpoint
                .call(
                    "flows.list",
                    &json!({"order": "oldest"}),
                    Confirmation::None,
                    &mut CollectItems::default(),
                )
                .expect("flows list");
            let ids: Vec<u64> = listed
                .value
                .as_array()
                .expect("rows")
                .iter()
                .map(|r| r["id"].as_u64().expect("id"))
                .collect();
            if ids.len() == 3 {
                break ids;
            }
            assert!(began.elapsed() < GUARD, "{listed:?}");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            ids_of(&mut bridge_a, 3),
            want,
            "the TUI that started it: {:?}",
            bridge_a.stats()
        );
        assert_eq!(ids_of(&mut bridge_b, 3), want, "the attached TUI");
        assert_ne!(a.client(), b.client());

        drop((a, b));
        here.engine.expect("engine").stop().expect("stopped");
    }

    /// bn-x5q6: started the way `run_inner` starts it (a log buffer), the
    /// in-process engine has its file log in `proxy status` and writes the
    /// start row to the audit log, as `proxy start` does.
    #[test]
    fn in_process_engine_has_a_log_path_and_a_start_audit_row() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env = env_in(tmp.path());
        let dir = project_in(tmp.path());
        let buffer = LogBuffer::new(100);
        let start = StartHere {
            pass: None,
            handle_signals: false,
            log: Some(&buffer),
        };
        let here = reach(&dir, &env, None, &start).expect("started here");
        let status = here
            .endpoint
            .call(
                "proxy.status",
                &json!({}),
                Confirmation::None,
                &mut CollectItems::default(),
            )
            .expect("proxy status");
        let path = status.value["engine"]["health"]["log"]["file"]["path"]
            .as_str()
            .or_else(|| status.value.pointer("/health/log/file/path")?.as_str())
            .unwrap_or_else(|| panic!("no log path in {:#}", status.value))
            .to_owned();
        assert!(
            Path::new(&path).starts_with(tmp.path()) && Path::new(&path).exists(),
            "{path}"
        );
        // The writer commits on its own thread: wait for the row.
        let conn = teapot_store::open::open_read(&dir).expect("open");
        let began = std::time::Instant::now();
        let row = loop {
            let rows = teapot_store::audit::recent(&conn, 10).expect("rows");
            if let Some(r) = rows.into_iter().find(|r| r.command == "proxy.start") {
                break r;
            }
            assert!(began.elapsed() < GUARD, "no proxy.start audit row");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(row.client, "tui");
        assert_eq!(row.exit_code, 0);
        here.engine.expect("engine").stop().expect("stopped");
    }

    fn call(endpoint: &Endpoint, command: &str, args: &serde_json::Value) -> serde_json::Value {
        endpoint
            .call(
                command,
                args,
                Confirmation::None,
                &mut CollectItems::default(),
            )
            .unwrap_or_else(|e| panic!("{command}: {e}"))
            .value
    }

    /// bn-1cq: quitting with "stop everything" forwards the paused flow
    /// unchanged (the client gets the origin's answer), stops the engine
    /// and leaves a `proxy.stop` audit row for client `tui`.
    #[test]
    fn stop_everything_forwards_paused_flows_and_audits_the_stop() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env = env_in(tmp.path());
        let dir = project_in(tmp.path());
        let testbed = Testbed::start().expect("testbed");
        let origin = testbed.http_addr();
        let here = reach(&dir, &env, None, &QUIET).expect("started here");
        let proxy = here.engine.as_ref().expect("engine").started.listener;
        call(
            &here.endpoint,
            "intercept.rules.add",
            &json!({"filter": "method:GET"}),
        );
        call(&here.endpoint, "intercept.on", &json!({}));
        let sender = std::thread::spawn(move || {
            let mut stream = bounded_within(TcpStream::connect(proxy).expect("connect"), GUARD);
            write!(
                stream,
                "GET http://{origin}/held HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
            )
            .expect("write");
            let mut reply = Vec::new();
            let _ = stream.read_to_end(&mut reply);
            String::from_utf8_lossy(&reply).into_owned()
        });
        let began = std::time::Instant::now();
        while call(&here.endpoint, "intercept.status", &json!({}))["paused"] != 1 {
            assert!(began.elapsed() < GUARD, "nothing was paused");
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut said = Vec::new();
        stop_everything(here.engine.expect("engine"), &here.endpoint, &mut said).expect("stopped");
        assert!(
            String::from_utf8_lossy(&said).contains("1 paused flow was forwarded"),
            "{}",
            String::from_utf8_lossy(&said)
        );
        let reply = sender.join().expect("sender");
        // The origin answered (the testbed has no `/held`: 404 is its answer).
        assert!(
            reply.starts_with("HTTP/1.1 404"),
            "forwarded unchanged: {reply}"
        );
        let conn = teapot_store::open::open_read(&dir).expect("open");
        let rows = teapot_store::audit::recent(&conn, 50).expect("rows");
        let row = rows
            .iter()
            .find(|r| r.command == "proxy.stop")
            .unwrap_or_else(|| panic!("no proxy.stop row in {rows:?}"));
        assert_eq!(row.client, "tui");
        assert_eq!(row.exit_code, 0);
        assert!(
            teapot_store::lock::EngineLock::holder(&dir.lock_path())
                .expect("lock")
                .is_none(),
            "the engine is gone"
        );
    }

    /// bn-x5q6, bn-1cq: an in-process engine that cannot open its log does
    /// not start; the error comes back (the terminal is not open yet) as a
    /// failure with a fix, so the binary exits non-zero.
    #[test]
    fn a_start_that_cannot_open_its_log_fails_with_a_fix() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env = env_in(tmp.path());
        let dir = project_in(tmp.path());
        // The state directory is a file, so no log file can be made in it.
        std::fs::write(tmp.path().join("state"), b"not a directory").expect("file");
        let buffer = LogBuffer::new(10);
        let start = StartHere {
            pass: None,
            handle_signals: false,
            log: Some(&buffer),
        };
        let err = reach(&dir, &env, None, &start).expect_err("no engine");
        assert_ne!(err.exit(), Exit::Success);
        assert!(err.fix().is_some(), "{err:?}");
        assert!(
            err.message().to_lowercase().contains("log"),
            "the message names the log: {}",
            err.message()
        );
        assert!(
            teapot_store::lock::EngineLock::holder(&dir.lock_path())
                .ok()
                .flatten()
                .is_none(),
            "nothing runs"
        );
    }

    #[test]
    fn enforce_with_no_engine_is_refused_with_the_fix() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let env = env_in(tmp.path());
        let dir = project_in(tmp.path());
        let err = reach(&dir, &env, Some(true), &QUIET).expect_err("refused");
        assert_eq!(err.exit(), Exit::Refused);
        assert!(err.fix().is_some_and(|f| f.contains("--enforce --detach")));
        assert!(
            !dir.lock_path().exists()
                || teapot_store::lock::EngineLock::holder(&dir.lock_path())
                    .expect("lock")
                    .is_none()
        );
    }
}
