//! The engine value: start-up order and shutdown.
//!
//! # Start-up ([`run`])
//!
//! Each step that fails undoes the ones before it, so a failed start leaves
//! no socket file and no held lock behind:
//!
//! 1. Read `[proxy]` from `config.toml` (a plain read; nothing is created).
//! 2. Build the runtime with the configured worker count and refuse the
//!    timer-fallback reactor (`runtime::build`).
//! 3. Take the project: [`ProjectDir::acquire`] under the engine lock, with a
//!    fresh random engine instance ID. Migrations run under the lock.
//! 4. Start-up recovery (`teapot_store::recovery::recover`), still before any
//!    writer.
//! 5. The store writer (bn-2m6).
//! 6. Bind the control socket under the lock (`ControlServer::bind` removes a
//!    stale socket only because the lock proves its engine is dead).
//! 7. Bind the proxy listener: loopback unless configured; a non-loopback
//!    address is warned about in the summary ([`Started::summary`]).
//! 8. Signals: SIGINT and SIGTERM ask for the graceful shutdown below; a
//!    second one exits at once with status 2.
//! 9. Serve: the proxy listener and the control socket, until shutdown.
//!
//! # Shutdown
//!
//! Asked for by a signal, by [`EngineShutdown::request`] (`proxy stop`,
//! bn-6vy) or by a test. The reverse order: stop accepting proxy
//! connections, cancel their regions and give them the grace period, drain
//! the store writer, stop the control socket and remove its file, stop the
//! runtime, release the lock.
//!
//! Owner: bn-1kw. Wiring calls added by bn-32s, bn-1du, bn-2rt, bn-3p1, bn-wzw.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::signal::{ShutdownController, ShutdownReceiver, SignalKind, signal};
use serde::Serialize;
use teapot_api::registry::RegistryError;
use teapot_api::socket::dir::{BadProjectKey, ProjectKey, SocketDirError, SocketPaths};
use teapot_api::socket::handshake::EngineIdentity;
use teapot_api::socket::server::{ControlServer, ServerConfig, ServerError, UtcNow};
use teapot_core::dirs::{self, DirsError, Env};
use teapot_store::config::hosts::Hosts;
use teapot_store::config::proxy::{Proxy, ProxyConfigError, ProxySettings};
use teapot_store::config::{Config, ConfigError};
use teapot_store::project::{ProjectDir, ProjectError, ProjectId};
use teapot_store::recovery::{self, RecoveryError, RecoveryReport};
use time::OffsetDateTime;

use crate::clock::{SharedClock, SystemClock};
use crate::dispatch::{ConnContext, ConnSettings, Dispatcher};
use crate::listener::{
    self, Exposure, ListenError, ListenSpec, ListenerStats, RegionMode, ServeConfig, ServeError,
    ServeReport,
};
use crate::runtime::{self, RuntimeError, RuntimeReport, RuntimeSettings};
use crate::upstream::dial::TcpDialer;
use crate::upstream::resolve::{Resolve, ResolveError, Resolved};
use crate::upstream::system_resolver;

/// Exit status after a second SIGINT or SIGTERM: teapot's "system" code.
pub const FORCED_EXIT_STATUS: i32 = 2;

/// How to run an engine.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// The project.
    pub project: ProjectDir,
    /// The environment: where the control socket goes
    /// (`XDG_RUNTIME_DIR`).
    pub env: Env,
    /// Install SIGINT and SIGTERM handling. True for `teapot proxy start`;
    /// tests that run an engine inside the test process leave it off.
    pub handle_signals: bool,
    /// Start the platform reactor. Always true outside tests.
    pub platform_reactor: bool,
    /// Wait this long after shutdown is asked for, before tearing anything
    /// down. For tests of the second-signal path only.
    #[doc(hidden)]
    pub linger_before_teardown: Option<Duration>,
}

impl EngineOptions {
    /// Options for `project` with signals handled, as `teapot proxy start`
    /// runs it.
    #[must_use]
    pub const fn new(project: ProjectDir, env: Env) -> Self {
        Self {
            project,
            env,
            handle_signals: true,
            platform_reactor: true,
            linger_before_teardown: None,
        }
    }
}

/// Asks a running engine to shut down. Clone it freely.
#[derive(Debug, Clone)]
pub struct EngineShutdown(Arc<ShutdownController>);

impl EngineShutdown {
    fn new() -> Self {
        Self(Arc::new(ShutdownController::new()))
    }

    /// Starts the graceful shutdown. Idempotent.
    pub fn request(&self) {
        self.0.shutdown();
    }

    /// True once shutdown was asked for.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.0.is_shutting_down()
    }

    fn receiver(&self) -> ShutdownReceiver {
        self.0.subscribe()
    }
}

/// What a started engine is, for the start-up summary, `proxy status` and
/// tests.
#[derive(Debug, Clone)]
pub struct Started {
    /// The engine instance ID (also in the lock file and the handshake).
    pub instance: String,
    /// The project ID.
    pub project_id: ProjectId,
    /// The project directory.
    pub project_root: PathBuf,
    /// The proxy listener's address.
    pub listener: SocketAddr,
    /// When no port was configured and the default was taken: the port that
    /// was wanted.
    pub port_moved: Option<u16>,
    /// How far the listener reaches.
    pub exposure: Exposure,
    /// The control socket.
    pub control_socket: PathBuf,
    /// True when a socket left by a dead engine was replaced.
    pub replaced_stale_socket: bool,
    /// Workers and reactor.
    pub runtime: RuntimeReport,
    /// The `[proxy]` settings in force.
    pub proxy: ProxySettings,
    /// What start-up recovery did.
    pub recovery: RecoveryReport,
    /// Asks this engine to stop.
    pub shutdown: EngineShutdown,
}

impl Started {
    /// The start-up summary, one line per item. A non-loopback listener
    /// gets a `WARNING` line of its own.
    #[must_use]
    pub fn summary(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "teapot engine {} for project {} ({})",
            self.instance,
            self.project_id,
            self.project_root.display()
        )];
        let moved = self
            .port_moved
            .map_or_else(String::new, |wanted| format!(" (port {wanted} was in use)"));
        lines.push(format!("proxy listening on {}{moved}", self.listener));
        if let Some(warning) = self.exposure.warning(self.listener) {
            lines.push(warning);
        }
        lines.push(format!(
            "control socket {}{}",
            self.control_socket.display(),
            if self.replaced_stale_socket {
                " (replaced a stale socket)"
            } else {
                ""
            }
        ));
        let fallback = self
            .runtime
            .reactor
            .selection_fallback
            .as_deref()
            .map_or_else(String::new, |r| format!(", io_uring not used: {r}"));
        lines.push(format!(
            "runtime: {} worker threads, reactor {}{fallback}",
            self.runtime.workers, self.runtime.reactor.backend
        ));
        lines.push(format!(
            "limits: {} connections, backlog {}, header timeout {} s, idle timeout {} s",
            self.proxy.max_connections,
            self.proxy.backlog,
            self.proxy.header_timeout.as_secs(),
            self.proxy.idle_timeout.as_secs()
        ));
        if !self.recovery.is_clean() {
            lines.push(format!("store recovery: {:?}", self.recovery));
        }
        lines
    }
}

/// The context of command handlers in a running engine (`Registry<EngineCtx>`).
/// bn-6vy builds `proxy status` from it; bn-1du adds its counters.
///
/// SEAM (bn-p77, merged on main after this bone started): implement
/// `commands::ca::CaHost` for `EngineCtx` (`adopt` builds
/// `Minter::new(ca, MinterParts::production(clock))` and swaps it into the
/// connections' context; `relative_paths_ok` false) and invoke
/// `ca_handlers!(EngineCtx)`. The swap needs the `ConnContext::minter` slot to
/// become swappable (an `RwLock<Option<Arc<Minter>>>` or similar).
#[derive(Debug)]
pub struct EngineCtx {
    /// The engine instance ID.
    pub instance: String,
    /// The project ID.
    pub project_id: ProjectId,
    /// The proxy listener's address.
    pub listener: SocketAddr,
    /// Workers and reactor, for `proxy status`.
    pub runtime: RuntimeReport,
    /// The proxy listener's live counters.
    pub stats: Arc<ListenerStats>,
    /// `proxy stop` asks through this.
    pub shutdown: EngineShutdown,
    /// The engine's clock.
    pub clock: SharedClock,
    /// When the engine started.
    pub started_at: OffsetDateTime,
}

/// How the engine stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// What became of the proxy connections.
    pub proxy: ServeReport,
    /// The control server's error, if it stopped with one.
    pub control_error: Option<String>,
}

/// A status line for `proxy status` (bn-6vy): what the engine reports about
/// its runtime and listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListenerStatus {
    /// The proxy listener's address.
    pub listener: SocketAddr,
    /// Workers and reactor.
    pub runtime: RuntimeReport,
    /// Connection counters.
    pub connections: crate::listener::StatsSnapshot,
}

impl EngineCtx {
    /// The runtime and listener part of `proxy status`.
    #[must_use]
    pub fn listener_status(&self) -> ListenerStatus {
        ListenerStatus {
            listener: self.listener,
            runtime: self.runtime.clone(),
            connections: self.stats.snapshot(),
        }
    }
}

/// The engine could not start, or failed while running.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// `config.toml` could not be read or is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A `[proxy]` value is out of range.
    #[error(transparent)]
    ProxyConfig(#[from] ProxyConfigError),
    /// The runtime could not be built, or its reactor is the fallback.
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
    /// No engine instance ID could be generated.
    #[error("cannot generate an engine instance ID: {0}")]
    Instance(String),
    /// The project could not be taken (another engine holds it, or it is
    /// unsafe or broken).
    #[error(transparent)]
    Project(#[from] ProjectError),
    /// Start-up recovery failed.
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
    /// The runtime directory for the control socket is unknown.
    #[error(transparent)]
    Dirs(#[from] DirsError),
    /// The project ID does not make a socket path (a bug: IDs are checked).
    #[error(transparent)]
    SocketKey(#[from] BadProjectKey),
    /// The control socket path is unusable (too long, for one).
    #[error(transparent)]
    SocketDir(#[from] SocketDirError),
    /// The command registry could not be built (a bug in a registration).
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// The control socket could not be bound.
    #[error(transparent)]
    Control(#[from] ServerError),
    /// The proxy listener could not be bound.
    #[error(transparent)]
    Listen(#[from] ListenError),
    /// The accept loop could not start.
    #[error(transparent)]
    Serve(#[from] ServeError),
    /// Signal handling could not be installed.
    #[error("cannot install SIGINT/SIGTERM handling: {0}")]
    Signals(io::Error),
}

/// A resolver that knows no name, for tests that must not resolve. The
/// engine uses `upstream::system_resolver::production`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoResolver;

impl Resolve for NoResolver {
    fn resolve<'a>(
        &'a self,
        _cx: &'a Cx,
        name: &'a str,
    ) -> impl std::future::Future<Output = Result<Resolved, ResolveError>> + Send + 'a {
        std::future::ready(Err(ResolveError::Failed {
            name: name.to_owned(),
            source: io::Error::other("this engine has no resolver yet"),
        }))
    }
}

/// A fresh random instance ID: 16 bytes as 32 hex digits.
fn instance_id() -> Result<String, EngineError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| EngineError::Instance(e.to_string()))?;
    Ok(bytes.iter().fold(String::with_capacity(32), |mut hex, b| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}

/// Runs an engine: starts it (see the module doc), calls `on_started` once
/// it accepts, serves until shutdown, and stops it.
///
/// Blocks the calling thread for the engine's life.
///
/// # Errors
///
/// [`EngineError`] when a start-up step fails; nothing is left behind.
#[allow(clippy::too_many_lines)] // the start-up order reads best in one place
pub fn run(
    options: EngineOptions,
    on_started: impl FnOnce(&Started),
) -> Result<Stopped, EngineError> {
    let EngineOptions {
        project,
        env,
        handle_signals,
        platform_reactor,
        linger_before_teardown,
    } = options;
    let clock = SystemClock::shared();

    // 1. Settings.
    let config = Config::load(&project.config_path())?;
    let proxy = config.section::<Proxy>()?.settings()?;
    // bn-3as: `[hosts]` pins in front of the system resolver.
    let resolver = Arc::new(system_resolver::production(&config.section::<Hosts>()?));

    // 2. Runtime, refusing the fallback reactor.
    let rt = runtime::build(RuntimeSettings {
        workers: proxy.workers,
        platform_reactor,
    })?;

    // 3. The project, under the engine lock.
    let instance = instance_id()?;
    let acquired = project.acquire(&instance)?;

    // 4. Recovery, before any writer.
    let recovery = recovery::recover(&project, &acquired.lock)?;

    // 5. The store writer.
    start_store_writer(&project, &acquired.lock)?;

    // 6. The control socket, under the lock.
    let key = ProjectKey::parse(&acquired.id.to_string())?;
    let paths = SocketPaths::new(&dirs::runtime_dir(&env)?, &key)?;
    let server = ControlServer::bind(&paths, EngineIdentity::this_process(key, &instance))?;

    // 7. The proxy listener.
    let bound = listener::bind(ListenSpec {
        address: proxy.address,
        port: proxy.port,
        backlog: proxy.backlog,
    })?;
    if let Some(warning) = bound.exposure.warning(bound.addr) {
        tracing::warn!("{warning}");
    }

    // 8. Signals.
    let signals = if handle_signals {
        Some((
            signal(SignalKind::interrupt()).map_err(EngineError::Signals)?,
            signal(SignalKind::terminate()).map_err(EngineError::Signals)?,
        ))
    } else {
        None
    };

    let shutdown = EngineShutdown::new();
    let stats = Arc::new(ListenerStats::default());
    let engine_ctx = Arc::new(EngineCtx {
        instance: instance.clone(),
        project_id: acquired.id,
        listener: bound.addr,
        runtime: rt.report(),
        stats: Arc::clone(&stats),
        shutdown: shutdown.clone(),
        clock: clock.clone(),
        started_at: clock.now_utc(),
    });
    let registry = Arc::new(crate::commands::engine_registry()?);
    let conn_ctx = Arc::new(ConnContext {
        clock: clock.clone(),
        resolver,
        dialer: Arc::new(TcpDialer),
        // bn-3cn: load the CA here and pass its minter.
        minter: None,
        settings: ConnSettings::new(proxy.header_timeout, proxy.idle_timeout),
    });
    let started = Started {
        instance,
        project_id: acquired.id,
        project_root: project.root().to_owned(),
        listener: bound.addr,
        port_moved: bound.port_moved,
        exposure: bound.exposure,
        control_socket: server.path().to_owned(),
        replaced_stale_socket: server.replaced_stale(),
        runtime: rt.report(),
        proxy: proxy.clone(),
        recovery,
        shutdown: shutdown.clone(),
    };
    on_started(&started);

    // 9. Serve until shutdown, then tear down in reverse.
    let serve_config = ServeConfig {
        max_connections: proxy.max_connections,
        shutdown_grace: proxy.shutdown_grace,
        // notes/m1-region-overhead.md: a region per connection costs 54 %.
        regions: RegionMode::Shared,
    };
    let control_stop = EngineShutdown::new();
    let now: UtcNow = {
        let clock = clock.clone();
        Arc::new(move || clock.now_utc())
    };
    let linger = linger_before_teardown;
    let result = rt.runtime.block_on(async move {
        let Some(cx) = Cx::current() else {
            return Err(EngineError::Serve(ServeError::Region(
                "the runtime gave the engine no context".to_owned(),
            )));
        };
        let watcher_stop = EngineShutdown::new();
        let watcher = signals.and_then(|(int, term)| {
            let shutdown = shutdown.clone();
            let stop = watcher_stop.receiver();
            cx.spawn(move |_wcx| watch_signals(int, term, shutdown, stop))
                .ok()
        });
        let control = {
            let mut stop = control_stop.receiver();
            cx.spawn(move |ccx| async move {
                server
                    .serve(
                        &ccx,
                        registry,
                        engine_ctx,
                        now,
                        ServerConfig::default(),
                        async move {
                            stop.wait().await;
                        },
                    )
                    .await
            })
        };
        let mut wait = shutdown.receiver();
        let proxy_report = listener::serve(
            &cx,
            bound.listener,
            Arc::new(Dispatcher),
            conn_ctx,
            serve_config,
            stats,
            async move { wait.wait().await },
        )
        .await;
        if let Some(linger) = linger {
            asupersync::time::sleep(cx.now(), linger).await;
        }
        // bn-2m6: drain the store writer here, before the socket goes.
        control_stop.request();
        let control_error = match control {
            Ok(mut handle) => match handle.join(&cx).await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e.to_string()),
                Err(e) => Some(e.to_string()),
            },
            Err(e) => Some(format!("{e:?}")),
        };
        // The watcher keeps watching through teardown, so a second signal
        // still exits at once; `Signal::recv` does not see an abort, so it is
        // told to stop.
        watcher_stop.request();
        if let Some(mut watcher) = watcher {
            let _ = watcher.join(&cx).await;
        }
        Ok(Stopped {
            proxy: proxy_report?,
            control_error,
        })
    });
    // The runtime stops before the lock is released: nothing of this engine
    // runs once another may start.
    drop(rt);
    drop(acquired);
    result
}

/// Starts the store writer: the one call bn-ndu's disk-budget supervisor
/// replaces.
///
/// SEAM (bn-2m6, merged on main after this bone started): call
/// `teapot_store::writer::Writer::start(project, lock, WriterConfig, BlobConfig)`
/// here, return the handle, put its `Sender` in [`ConnContext`] and call
/// `Writer::shutdown` at the "drain the store writer" step in [`run`].
#[allow(clippy::unnecessary_wraps)] // the writer start is fallible once wired
const fn start_store_writer(
    _project: &ProjectDir,
    _lock: &teapot_store::lock::EngineLock,
) -> Result<(), EngineError> {
    Ok(())
}

/// The first SIGINT or SIGTERM asks for a graceful shutdown; the second
/// exits at once. Ends when `stop` completes.
async fn watch_signals(
    mut int: asupersync::signal::Signal,
    mut term: asupersync::signal::Signal,
    shutdown: EngineShutdown,
    mut stop: ShutdownReceiver,
) {
    let mut seen = 0_u32;
    let mut stopped = pin!(async move { stop.wait().await });
    loop {
        let name = {
            let mut a = pin!(int.recv());
            let mut b = pin!(term.recv());
            poll_fn(|task| {
                if a.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Some("SIGINT"));
                }
                if b.as_mut().poll(task).is_ready() {
                    return Poll::Ready(Some("SIGTERM"));
                }
                stopped.as_mut().poll(task).map(|()| None)
            })
            .await
        };
        let Some(name) = name else {
            return;
        };
        seen += 1;
        if seen == 1 {
            tracing::info!(
                signal = name,
                "shutting down; send it again to exit at once"
            );
            eprintln!("teapot: {name} received, shutting down (send it again to exit at once)");
            shutdown.request();
        } else {
            eprintln!("teapot: second {name}, exiting now");
            std::process::exit(FORCED_EXIT_STATUS);
        }
    }
}
