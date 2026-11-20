//! `teapot` with no command on a terminal opens the TUI (plan 5.1).
//!
//! Owner: bn-1nb.
//!
//! 1. Find the project and its engine as every CLI command does
//!    (`teapot_engine::commands::proxy::find_engine`: the engine lock, then
//!    the socket and the handshake). A live but unresponsive socket is
//!    "engine busy or unreachable" (exit 2, nothing started), never absent.
//! 2. An engine runs: attach to it. None runs: start one in this process
//!    (`engine::run` on its own thread, under the engine lock it takes), with
//!    its log to the file and the in-app buffer only, never the terminal.
//! 3. Either way the TUI then talks to the engine only through its control
//!    socket (`teapot_tui::app::attach`), so both modes run the same code.
//! 4. On quit, an engine started here is stopped (bn-1cq decides more:
//!    leaving it running in the background, a lost terminal).
//!
//! Under enforcement (plan 9.5) the supported way is the second one the
//! plan names: `teapot proxy start --enforce --detach`, then `teapot`
//! attaches from outside through the exposed socket. `teapot --enforce`
//! (engine and TUI together inside the sandbox) is not built: with no engine
//! running it is refused with that fix, and so is an in-process start of a
//! project whose config asks for enforcement.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use teapot_api::commands::clients as clients_api;
use teapot_api::commands::proxy::ProxyStartArgs;
use teapot_api::registry::{ClientKind, CommandError, Exit};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::discovery::DiscoveryConfig;
use teapot_core::dirs::Env;
use teapot_engine::commands::proxy::audit_start;
use teapot_engine::commands::proxy::find_engine;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::obs::log::{Installer, LogError, LogOptions};
use teapot_engine::policy_lock::StartPolicy;
use teapot_store::config::Config;
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::attach::{Attachment, Endpoint};
use teapot_tui::app::client::SharedClient;
use teapot_tui::app::keymap::Keymap;
use teapot_tui::bridge::Bridge;
use teapot_tui::bridge::store::DEFAULT_CAPACITY;
use teapot_tui::overlays::command_values::CommandValues;
use teapot_tui::render_backend::{self, LogBuffer, log_sink};

use crate::format::Style;

/// How long an in-process engine may take to start. A hang guard.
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
}

/// The TUI's arguments when `args` names no command: only `--project`,
/// `--pass`, `--enforce` and `--no-enforce` (each `--flag value` or
/// `--flag=value`). Anything else is a command line for clap.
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
pub fn bind_client(client: Option<&str>, args: &mut serde_json::Value) -> Result<(), CommandError> {
    let Some(client) = client else {
        return Ok(());
    };
    if !clients_api::valid_client_id(client) {
        return Err(CommandError::usage(
            "invalid-client",
            format!(
                "--client {:?} is not a client ID such as tui-1",
                client.chars().take(64).collect::<String>()
            ),
        )
        .with_fix("teapot clients list"));
    }
    clients_api::bind_selection(args, client);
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
    bind_client(parsed.globals.client.as_deref(), &mut parsed.args)
}

/// An engine this process started for the TUI.
#[derive(Debug)]
pub struct InProcess {
    /// What started.
    pub started: Started,
    thread: Option<JoinHandle<Result<Stopped, EngineError>>>,
}

impl InProcess {
    /// Stops the engine and waits for it.
    ///
    /// # Errors
    ///
    /// The engine's own error when it stopped with one.
    pub fn stop(mut self) -> Result<(), CommandError> {
        self.started.shutdown.request();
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

impl Drop for InProcess {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.started.shutdown.request();
            let _ = self.join();
        }
    }
}

/// How to start an engine here.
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
    };
    Ok(Reached {
        endpoint,
        engine: Some(engine),
    })
}

/// Runs an engine for `dir` on its own thread and waits until it accepts.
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
        let why = match thread.join() {
            Ok(Err(e)) => e.to_string(),
            _ => "the engine did not start".to_owned(),
        };
        return Err(CommandError::system("engine-start-failed", why).with_fix("teapot doctor"));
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
fn buffer_installer(buffer: &LogBuffer) -> Installer {
    let buffer = buffer.clone();
    Installer::new(move |subscriber| {
        log_sink::install(subscriber, &buffer).map_err(|_| LogError::AlreadyInstalled)
    })
}

/// Opens the TUI for `args`; returns the exit code.
pub fn run(args: &TuiArgs, env: &Env, stderr: &mut dyn Write, style: &Style) -> Exit {
    match run_inner(args, env) {
        Ok(()) => Exit::Success,
        Err(e) => crate::errors::report(stderr, &e, style),
    }
}

fn run_inner(args: &TuiArgs, env: &Env) -> Result<(), CommandError> {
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
    let buffer = LogBuffer::new(log_sink::DEFAULT_CAPACITY);
    let reached = reach(
        &dir,
        env,
        args.enforce,
        &StartHere {
            pass: args.pass.as_deref(),
            handle_signals: true,
            log: Some(&buffer),
        },
    )?;
    if reached.engine.is_none() {
        // Attached: the engine in the other process writes its own log.
        let _ = log_sink::install_buffer_only(&buffer, render_backend::Level::Info);
    }
    let (bridge, feed) = Bridge::new(DEFAULT_CAPACITY);
    let attachment = Attachment::start(reached.endpoint.clone(), feed)?;
    let client = SharedClient::new(attachment.command_client());
    let app = App::new(buffer)
        .with_keymap(Keymap::load_user(teapot_tui::app::actions::ACTIONS, env))
        .with_bridge(bridge)
        .with_client(client.clone())
        .with_filter_values(CommandValues::new(client))
        .with_selection(attachment.selection())
        .with_tail_filter(attachment.tail_filter());
    let shown = render_backend::run(app)
        .map_err(|e| CommandError::system("terminal-failed", e.to_string()));
    drop(attachment);
    // bn-1cq: ask before stopping an engine with work in flight; keep it on SIGHUP.
    let stopped = reached.engine.map_or(Ok(()), InProcess::stop);
    shown.and(stopped)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::net::{SocketAddr, TcpStream};

    use serde_json::json;
    use teapot_api::registry::{CollectItems, Confirmation};
    use teapot_testbed::server::Testbed;
    use teapot_tui::bridge::Bridge;

    use super::*;

    /// A hang guard for every wait here, not a performance bound.
    const GUARD: Duration = Duration::from_secs(60);

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_global_start_flags_open_the_tui() {
        assert_eq!(wants_tui(&os(&["teapot"])), Some(TuiArgs::default()));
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
            })
        );
        for not in [
            &["teapot", "flows"][..],
            &["teapot", "--json"],
            &["teapot", "--project"],
            &["teapot", "--enforce=yes"],
            &["teapot", "--help"],
        ] {
            assert_eq!(wants_tui(&os(not)), None, "{not:?}");
        }
    }

    #[test]
    fn client_binds_bare_selectors_and_is_checked() {
        let mut args = json!({"flow": "@sel"});
        bind_client(Some("tui-2"), &mut args).expect("valid");
        assert_eq!(args, json!({"flow": "@sel:tui-2"}));
        let err = bind_client(Some("a b"), &mut args).expect_err("invalid");
        assert_eq!(err.exit(), Exit::Usage);
        bind_client(None, &mut args).expect("nothing to do");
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
        let mut stream = TcpStream::connect(proxy).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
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

        let here = reach(&dir, &env, None, &QUIET).expect("started here");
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
