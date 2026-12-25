//! The engine value: start-up order and shutdown.
//!
//! # Start-up ([`run`])
//!
//! Each step that fails undoes the ones before it, so a failed start leaves
//! no socket file and no held lock behind:
//!
//! 1. Read `[proxy]`, `[hosts]`, `[writer]`, `[budget]` and `[log]` from `config.toml`
//!    (a plain read; nothing is created). Then the pass this run names
//!    (`--pass`, `TEAPOT_PASS`, `[pass] path`), its gate, and the policy lock
//!    they set (`crate::policy_lock`, bn-3p1): fixed here for the engine's
//!    life.
//! 2. Build the runtime with the configured worker count and refuse the
//!    timer-fallback reactor (`runtime::build`).
//! 3. Load the per-install CA, or create it on first start
//!    (`CaStore::load_or_create` in `<data>/ca`), and build the leaf minter.
//!    Before the project is taken: a CA that cannot be used (too-open key
//!    mode, foreign owner) stops start-up with nothing to undo, and a CA
//!    created here is kept for the next start.
//! 4. Take the project: [`ProjectDir::acquire`] under the engine lock, with a
//!    fresh random engine instance ID. Migrations run under the lock. A locked
//!    engine then writes `.teapot/policy-lock.json`, so the CLI refuses
//!    policy changes offline too; it is removed just before the lock goes.
//! 5. Logging, when [`EngineOptions::log`] asks for it (bn-1du): the file is
//!    keyed by project ID, so only the lock holder writes it, and everything
//!    after this step is logged.
//! 6. Start-up recovery (`teapot_store::recovery::recover`), still before any
//!    writer.
//! 7. The capture supervisor and its store writer
//!    (`teapot_store::budget::CaptureSupervisor`), with the engine's clock as
//!    its wall clock. A failure of any later step drops it, which stops the
//!    writer and its threads before the lock is released.
//! 8. Bind the control socket under the lock (`ControlServer::bind` removes a
//!    stale socket only because the lock proves its engine is dead).
//! 9. Bind the proxy listener: loopback unless configured; a non-loopback
//!    address is warned about in the summary ([`Started::summary`]).
//! 10. Signals: SIGINT and SIGTERM ask for the graceful shutdown below; a
//!     second one exits at once with status 2.
//! 11. Serve: the proxy listener and the control socket, until shutdown.
//!
//! # Shutdown
//!
//! Asked for by a signal, by [`EngineShutdown::request`] (`proxy stop`,
//! bn-6vy) or by a test. The reverse order: answer every paused intercept
//! flow (a request gets `502`, a response goes on; bn-1rux), stop accepting proxy
//! connections, cancel their regions and give them the grace period, drain
//! the store writer (`CaptureSupervisor::shutdown`: final commit, WAL
//! truncated), close the event bus so streaming commands end, drain the
//! control socket (requests in flight write their reply, bounded by
//! `ServerConfig::drain_timeout`; bn-e4pn) and remove its file, stop the
//! runtime, release the lock.
//!
//! An end that makes no progress for five minutes, on a file system that does
//! not answer, exits the process with status 2 (`crate::end_watch`, bn-1bpsq).
//!
//! Owner: bn-1kw. Wiring calls added by bn-32s, bn-1du, bn-2rt, bn-3p1, bn-wzw,
//! bn-2bfz (the browser sessions' listeners), bn-1wcr (the setup listener:
//! closed in the teardown, before the proxy connections are cancelled).

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::RuntimeHandle;
use asupersync::signal::{ShutdownController, ShutdownReceiver, SignalKind, signal};
use serde::Serialize;
use teapot_api::registry::{CommandError, InFlight, RegistryError};
use teapot_api::socket::dir::{BadProjectKey, ProjectKey, SocketDirError, SocketPaths};
use teapot_api::socket::handshake::EngineIdentity;
use teapot_api::socket::protocol::DirectoryId;
use teapot_api::socket::server::{ControlServer, ServerConfig, ServerError, UtcNow};
use teapot_core::dirs::{self, DirsError, Env};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{
    CaptureHandle, CaptureSupervisor, SuperviseError, SupervisorParts, SystemProbes,
};
use teapot_store::config::budget::{BadBudgetConfig, Budget};
use teapot_store::config::hosts::Hosts;
use teapot_store::config::ignore::{IgnoreError, IgnoreHosts};
use teapot_store::config::log::{BadLogConfig, Log};
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::config::proxy::{Proxy, ProxyConfigError, ProxySettings};
use teapot_store::config::writer::{BadWriterConfig, Writer};
use teapot_store::config::{Config, ConfigError};
use teapot_store::project::{ProjectDir, ProjectError, ProjectId};
use teapot_store::recovery::{self, RecoveryError, RecoveryReport};
use time::OffsetDateTime;

use crate::allocator::{Allocator, SpendOn, StateDirSpender};
use crate::ca::authority::{CaError, CaStore, CaSubject, CertificateAuthority};
use crate::ca::mint::RingKeys;
use crate::ca::resolver::{Minter, MinterParts};
use crate::ca::serial::OsRandom;
use crate::capture::bus::{BusConfig, EngineEvent, EventBus};
use crate::clock::{SharedClock, SystemClock};
use crate::commands::ca::CaHost;
use crate::demo_containment::DemoEgressPolicy;
use crate::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot, SocksDispatch};
use crate::enforce::shutdown::{Enforced, InsideError};
use crate::gate::{self, Gate, GateSettings};
use crate::listener::{
    self, Exposure, ListenError, ListenSpec, ListenerStats, RegionMode, ServeConfig, ServeError,
    ServeReport,
};
use crate::obs::counters::Counters;
use crate::obs::log::{LogError, LogHandle, LogOptions};
use crate::obs::status::{self, HealthSnapshot};
use crate::passthrough::Passthrough;
use crate::policy_lock::{PolicyLock, StartPolicy, pass_in_force};
use crate::relay::http1::RelayParts;
use crate::relay::streaming::StreamSettings;
use crate::relay::timeouts::RelayTimeouts;
use crate::runtime::{self, RuntimeError, RuntimeReport, RuntimeSettings};
use crate::start_watch::StartWatch;
use crate::tls::client_config::{TrustSettings, UpstreamTls};
use crate::tls::intercept::Interception;
use crate::upstream::connector::ConnectorSettings;
use crate::upstream::dial::TcpDialer;
use crate::upstream::resolve::{Resolve, ResolveError, Resolved};
use crate::upstream::system_resolver;

/// Exit status after a second SIGINT or SIGTERM, or after an end that got
/// stuck (bn-1bpsq): teapot's "system" code.
pub const FORCED_EXIT_STATUS: i32 = 2;

/// How to run an engine.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent start options, each set by its own flag and read once (bn-arg6 added keep_host)"
)]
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
    /// Log to `<state>/logs/<project-id>.log` (and to stderr if asked).
    /// `None` installs no subscriber: tests that run several engines in one
    /// process, or a caller that set up tracing itself.
    pub log: Option<LogOptions>,
    /// Takes over installing the log subscriber (the TUI wraps it). `None`
    /// installs it as the process-wide default.
    pub log_installer: Option<crate::obs::log::Installer>,
    /// Wait this long after shutdown is asked for, before tearing anything
    /// down. For tests of the second-signal path only.
    #[doc(hidden)]
    pub linger_before_teardown: Option<Duration>,
    /// Called with each step of an upgrade of the project store, in the
    /// upgrade. For tests that hold one (bn-38jzk).
    #[doc(hidden)]
    pub on_upgrade: Option<OnUpgrade>,
    /// Measures the disk instead of the system's probes. For tests of a file
    /// system that does not answer (bn-1bpsq).
    #[doc(hidden)]
    pub probes: Option<TestProbes>,
    /// Clock for explicit watchdog samples in integration tests.
    #[cfg(feature = "test-watchdog")]
    #[doc(hidden)]
    pub lua_watchdog_clock: Option<SharedClock>,
    /// `--pass`, `--enforce`, `--lock-policy` and `--allow-eval`: what the
    /// policy lock is set from (bn-3p1).
    pub policy: StartPolicy,
    /// Directory for hallpass witness and lock files. `None` uses the
    /// process's `XDG_STATE_HOME/hallpass` or `HOME/.local/state/hallpass`.
    /// Embedders must use the same directory for all accounting on a pass.
    pub hallpass_state_dir: Option<hallpass::StateDir>,
    /// Set when the engine runs under playpen (bn-wzw,
    /// `enforce::shutdown::Enforced::inside`): the socket must be in the
    /// exposed directory, the shutdown grace is capped, and the engine stops
    /// itself before the pass's window ends.
    pub enforced: Option<Enforced>,
    /// `proxy start --listen` (bn-6vy): this address and exactly this port
    /// instead of `[proxy] address` and `port`.
    pub listen: Option<SocketAddr>,
    /// `proxy start --insecure` (bn-6vy): a failed upstream certificate
    /// verification is let through for every host (and recorded).
    pub insecure: bool,
    /// `proxy start --mode` (bn-ouw4): this listener mode instead of
    /// `[proxy] mode`.
    pub mode: Option<teapot_core::mode::Mode>,
    /// `proxy start --keep-host` (bn-arg6): in reverse mode, send the
    /// client's `Host` instead of the target's (`crate::modes::reverse`).
    pub keep_host: bool,
    /// Immutable demo-only outbound policy; enabled only by
    /// [`Self::with_demo_containment`].
    demo_egress: DemoEgressPolicy,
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
            log: Some(LogOptions {
                level: None,
                stderr: false,
            }),
            log_installer: None,
            linger_before_teardown: None,
            on_upgrade: None,
            probes: None,
            #[cfg(feature = "test-watchdog")]
            lua_watchdog_clock: None,
            policy: StartPolicy {
                pass: None,
                enforce: false,
                lock_policy: false,
                allow_eval: false,
            },
            hallpass_state_dir: None,
            enforced: None,
            listen: None,
            insecure: false,
            mode: None,
            keep_host: false,
            demo_egress: DemoEgressPolicy::unrestricted(),
        }
    }

    /// Restricts every relayed or originated upstream target to a final
    /// loopback socket address for this engine's entire lifetime.
    ///
    /// This is the narrow start-up seam for the bundled demo. There is no
    /// inverse builder, configuration key, or runtime mutation path.
    #[must_use]
    pub const fn with_demo_containment(mut self) -> Self {
        self.demo_egress = DemoEgressPolicy::loopback_only();
        self
    }
}

/// What a test does in an upgrade ([`EngineOptions::on_upgrade`]).
#[doc(hidden)]
#[derive(Clone)]
pub struct OnUpgrade(pub Arc<dyn Fn(teapot_store::schema::Progress) + Send + Sync>);

impl std::fmt::Debug for OnUpgrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnUpgrade")
    }
}

/// Disk probes a test gives the engine ([`EngineOptions::probes`]).
#[doc(hidden)]
#[derive(Clone)]
pub struct TestProbes {
    /// The probes.
    pub probes: Arc<dyn teapot_store::budget::Probes>,
    /// Instead of [`teapot_store::budget::MONITOR_STOP`].
    pub monitor_stop: Duration,
    /// How long the end may go without progress, instead of five minutes.
    pub end_stall: Duration,
}

impl std::fmt::Debug for TestProbes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestProbes")
    }
}

/// Asks a running engine to shut down. Clone it freely.
#[derive(Debug, Clone)]
pub struct EngineShutdown(Arc<ShutdownState>);

#[derive(Debug)]
struct ShutdownState {
    controller: ShutdownController,
    forward_paused: std::sync::atomic::AtomicBool,
    drain_result: std::sync::atomic::AtomicU8,
    decision: std::sync::Mutex<()>,
    admission: std::sync::Mutex<Option<crate::intercept::queue::InterceptQueue>>,
    store_gone: std::sync::OnceLock<String>,
    /// Bounds the end once it is asked for (bn-1bpsq).
    end: std::sync::OnceLock<crate::end_watch::EndArm>,
}

impl EngineShutdown {
    pub(crate) fn new() -> Self {
        Self(Arc::new(ShutdownState {
            controller: ShutdownController::new(),
            forward_paused: std::sync::atomic::AtomicBool::new(false),
            drain_result: std::sync::atomic::AtomicU8::new(0),
            decision: std::sync::Mutex::new(()),
            admission: std::sync::Mutex::new(None),
            store_gone: std::sync::OnceLock::new(),
            end: std::sync::OnceLock::new(),
        }))
    }

    /// Why the engine stops itself, when its store is gone (bn-2025i).
    #[must_use]
    pub fn store_gone(&self) -> Option<&str> {
        self.0.store_gone.get().map(String::as_str)
    }

    /// Starts the graceful shutdown. Idempotent.
    pub fn request(&self) {
        self.request_with_forwarding(false);
    }

    /// Request shutdown, optionally forwarding paused requests unchanged.
    pub fn request_with_forwarding(&self, forward: bool) {
        if let Some(end) = self.0.end.get() {
            end.arm();
        }
        let _decision = self
            .0
            .decision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.0.controller.is_shutting_down() {
            if let Some(queue) = self
                .0
                .admission
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                queue.close_admission();
            }
            self.0
                .forward_paused
                .store(forward, std::sync::atomic::Ordering::Release);
            self.0.controller.shutdown();
        }
    }

    fn set_admission(&self, queue: crate::intercept::queue::InterceptQueue) {
        let _decision = self
            .0
            .decision
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.controller.is_shutting_down() {
            queue.close_admission();
        }
        *self
            .0
            .admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(queue);
    }

    /// True once shutdown was asked for.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.0.controller.is_shutting_down()
    }

    /// Wait for shutdown's bounded flow drain; false means it timed out or
    /// an earlier shutdown chose a different paused-flow policy.
    pub async fn forwarding_drained(&self, cx: &Cx) -> bool {
        use std::sync::atomic::Ordering;
        if !self.0.forward_paused.load(Ordering::Acquire) {
            return false;
        }
        loop {
            match self.0.drain_result.load(Ordering::Acquire) {
                1 => return true,
                2 => return false,
                _ => asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await,
            }
        }
    }

    pub(crate) fn receiver(&self) -> ShutdownReceiver {
        self.0.controller.subscribe()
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
    /// Where the CA lives, and whether this start created it.
    pub ca_dir: PathBuf,
    /// True when no CA existed and this start created one (the user must
    /// trust it: `teapot ca install`).
    pub ca_created: bool,
    /// The log file, when the engine logs.
    pub log_file: Option<PathBuf>,
    /// Asks this engine to stop.
    pub shutdown: EngineShutdown,
    /// The engine's command context: health, capture, minter (tests and an
    /// in-process TUI).
    pub engine: Arc<EngineCtx>,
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
        if self.ca_created {
            lines.push(format!(
                "created a new CA in {}; trust it with `teapot ca install`",
                self.ca_dir.display()
            ));
        }
        if let Some(log) = &self.log_file {
            lines.push(format!("log {}", log.display()));
        }
        let policy = &self.engine.policy;
        if policy.is_locked() {
            let why: Vec<&str> = policy.reasons().iter().map(|r| r.describe()).collect();
            lines.push(format!(
                "policy locked for this engine's life ({})",
                why.join(", ")
            ));
        }
        lines
    }
}

/// The context of command handlers in a running engine (`Registry<EngineCtx>`).
/// bn-6vy builds `proxy status` from [`EngineCtx::health`].
///
/// It implements [`CaHost`], so the `ca` commands run in the engine: `ca
/// regenerate` writes the new root and [`CaHost::adopt`] puts a minter for it
/// into the connections' [`MinterSlot`].
#[derive(Debug)]
pub struct EngineCtx {
    /// Whether the TUI initiated this engine.
    pub started_by_tui: bool,
    /// Shared context for synchronous command mutation leaves.
    self_ref: std::sync::Weak<Self>,
    pub(crate) mutations: crate::commands::writer::Mutations,
    pub(crate) decoded_body_cache: Arc<teapot_store::query::DecodedBodyCache>,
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
    /// Health counters, shared with every connection.
    pub counters: Arc<Counters>,
    /// Live events (bn-32s): `flows tail` subscribes here.
    pub bus: EventBus,
    /// Capture to the store: state, writer numbers, senders.
    pub capture: CaptureHandle,
    /// The audited commands that run now (bn-2b6i8).
    pub audited: InFlight,
    /// The connections' minter, swapped by `ca regenerate`.
    pub minter: Arc<MinterSlot>,
    /// The CA's location.
    pub ca_store: CaStore,
    /// The owner named in a new root.
    pub ca_subject: CaSubject,
    /// The project this engine runs (bn-lxs: `projects` and `config`).
    pub project: ProjectDir,
    /// The directory it holds, which `project` may not name any more
    /// (bn-1922t).
    pub store: teapot_store::project::StoreWatch,
    /// Keeps blob collection and `projects backup` apart (bn-287).
    pub gc_gate: GcGate,
    /// Logging, when the engine logs.
    pub log: Option<LogHandle>,
    /// The runtime, for live task counts.
    pub tasks: TaskSource,
    /// The policy lock, fixed at start (bn-3p1).
    pub policy: PolicyLock,
    /// The pass gate loaded at start. bn-3p1 reads it for the pass in force
    /// (audit rows, the lock report); handing it to connections is the proxy
    /// loop's (bn-2g9).
    pub gate: Gate,
    /// The drop count of the last finished enforced run (bn-wzw).
    pub playpen_last_drops: Option<u64>,
    /// Client-side TLS, shared with the connections; its pass-through
    /// report goes into the health snapshot (bn-1v0).
    pub interception: Arc<Interception>,
    /// The control socket (bn-6vy, `proxy status`).
    pub control_socket: PathBuf,
    /// The engine runs under playpen (bn-6vy, `proxy status`).
    pub enforced: bool,
    /// The lock, the capture supervisor and the indexer (bn-6vy: `proxy
    /// capture resume`, the index backlog). Weak: only `run` keeps them.
    pub control: std::sync::Weak<crate::commands::proxy::EngineControl>,
    /// The `teapot browser` sessions' own listeners (bn-2bfz).
    pub browser: Arc<crate::browser::listener::BrowserListeners>,
    // M2 fields (notes/m2-layout.md), one per bone under its slot.
    // bn-1ih: the stop controller (`crate::stop`).
    /// The stop path (bn-1ih): originated work registers here; `teapot
    /// stop` and `teapot resume` act here.
    pub stop: crate::stop::StopController,
    // bn-1xl: the scope snapshot (`gate::scope`).
    /// The scope originated traffic is checked against, shared with the
    /// gate. `teapot scope` (bn-3hf) saves `config.toml`, then calls
    /// [`gate::scope::ScopeSnapshot::replace`] here.
    pub scope: gate::scope::ScopeSnapshot,
    // bn-ppz: the request allocator (`crate::allocator`).
    /// The request allocator (bn-ppz): originated requests draw their
    /// `requests` units here.
    pub allocator: crate::allocator::Allocator,
    // bn-33l: the window self-stop (`gate::window`).
    /// The window checks (bn-33l): originated work is admitted here with
    /// its `needed` time; the engine's self-stop before `valid_until`.
    pub window: crate::gate::window::Window,
    // bn-2gv: the replay client (`crate::replay`).
    /// The replay client (bn-2gv): `flows replay` and `requests send`
    /// send through it ([`crate::replay::ReplayClient::send`]).
    pub replay: crate::replay::EngineReplay,
    // bn-1he: the intercept queue (`crate::intercept`).
    /// Intercept (bn-1he): the rules in force and the queue of paused flows.
    /// `teapot intercept` (bn-2bn) resumes and drops through
    /// [`crate::intercept::Intercept::queue`] and saves rules, then calls
    /// [`crate::intercept::Intercept::replace`].
    pub intercept: crate::intercept::Intercept,
    // bn-2je8: the command side of the same registry cloned into every
    // listener's ConnContext below.
    /// Live WebSocket injection lanes addressable by `flows ws send`.
    pub websocket_inject: crate::websocket::inject::Registry,
    // bn-g4f: the rules and the installed stages (`crate::rules`, `pipeline::installed`).
    /// The rule set in force (bn-g4f), shared with the rules stage of every
    /// listener. `teapot rules` (bn-2us) saves `config.toml`, compiles the
    /// new set and calls [`crate::rules::Rules::replace`] here.
    pub rules: crate::rules::Rules,
    // bn-1f9: the approval store (`crate::approval`).
    /// Approvals kept outside the project (plan 13); map-local rules read it.
    pub approvals: Arc<crate::approval::ApprovalStore>,
    // bn-1nb: attached clients and `@sel`.
    /// The attached TUIs and their selections (`commands::clients`).
    pub clients: Arc<crate::commands::clients::Clients>,
    // M3 fields (notes/m3-layout.md), one per bone under its slot.
    // bn-3pqx: the Lua host (`crate::lua`); M3 Lua bones add their state
    // inside `crate::lua::Lua`, not here.
    /// Both Lua states and what the engine keeps about them.
    pub lua: crate::lua::Lua,
    // bn-1wd5: the scope suggestion (`crate::scope_suggest`).
    /// The hosts of the last `scope suggest`: a hint for views, read by no gate.
    pub scope_suggest: Arc<crate::scope_suggest::SuggestedHosts>,
    // bn-272e: the noise settings (`crate::noise`), if commands need them.
    // M4 fields (notes/m4-layout.md), one per bone under its slot.
    // bn-1woy: the jobs (`crate::jobs`): running jobs, their handles and counters.
    /// The jobs (bn-1woy): every crawl, `authz compare` and macro run starts
    /// here ([`crate::jobs::Jobs::start`]); `proxy status` lists them.
    pub jobs: crate::jobs::Jobs,
    // bn-wef0: the sessions (`crate::sessions`): `SessionSend` and the loaded sessions.
    /// The send path for every sender that can name a session (bn-wef0):
    /// the replay client with the engine's sessions
    /// ([`crate::sessions::SessionSend::sessions`]).
    pub sessions: crate::sessions::EngineSessionSend,

    // bn-17hn: a waiting `sessions capture` (`crate::sessions::capture`).

    // bn-2de1: the site-map follower's handle and backlog (`crate::discovery`).
    /// The site-map follower (bn-2de1): `proxy status` reads its backlog;
    /// teardown stops it.
    pub discovery: Arc<crate::discovery::Discovery>,
    // bn-175c: the challenge matcher in force (`crate::challenge`).
    /// The challenge matcher and `[challenge]` settings (bn-175c), shared by
    /// the classify stage and the replay client; bn-1jao swaps signatures in
    /// with [`crate::challenge::Challenges::replace`].
    pub challenges: crate::challenge::Challenges,
    // bn-1752: the macro recording mark (`crate::macros::record`).
    /// The macro being recorded (`macros record`, bn-1752): one at a time,
    /// lost when the engine stops.
    pub macro_recorder: Arc<crate::macros::record::Recorder>,

    // bn-ouw4: the listener mode (`crate::modes`).
    /// The listener mode the engine runs in, from `--mode` or `proxy.mode`.
    /// Fixed for the engine's life: changing it needs a restart.
    pub mode: teapot_core::mode::Mode,
    // M5 fields (notes/m5-layout.md), one per bone under its slot.
    // bn-2324: the check registry (`crate::checks`), rebuilt on `scripts reload`.
    /// The check registry holder (bn-2324): `checks.registry(&lua.scripts())`
    /// is the registry of the running script set, rebuilt per generation.
    pub checks: crate::checks::Checks,
    // bn-hga0: the passive follower's handle and backlog (`crate::checks::passive`).
    /// The passive check runner (bn-hga0): started after the first script
    /// load; its backlog is `pending.passive_backlog`.
    pub passive: Arc<crate::checks::passive::Passive>,

    // bn-89xq: the findings recorder (`crate::findings`) and its event sender.
    /// The one writer of findings (bn-89xq): active, passive, lead and
    /// race reports go through it; it publishes `EngineEvent::FindingRecorded`.
    pub findings: Arc<crate::findings::Recorder>,
    // bn-2l53: the leads engine (`crate::leads`); bn-mnn6 runs inside it.
    /// The leads engine (bn-2l53): raises, ranks, dismisses and promotes
    /// leads over `capture`, through the findings recorder on a promote.
    pub leads: Arc<crate::leads::Leads>,
    // M6 (notes/m6-layout.md): engine context fields.
    // bn-x7lj: Shared backend choice and native backend.
    /// Configured modes and live host overrides for outbound HTTP.
    pub backends: Arc<crate::upstream::backend::BackendChoice>,
    // bn-1peh: Clearance store lifecycle.
    /// Project-wide exact-host clearances. Their credential and egress
    /// values have no status or debug representation.
    pub clearances: crate::clearance::Clearances,
    // bn-2f58: WebSocket intercept queue lifecycle.
    // bn-rii2: SOCKS listener lifecycle.
    /// SOCKS5 dispatch on the main listener, fixed at startup.
    pub(crate) socks: SocksDispatch,
    // bn-1nh4: Native upstream HTTP/2 pool lifecycle.
    // bn-1mm9: Optional backend lifecycle is owned by `impersonate` above.
    // M6.5 (notes/m6-5-layout.md): engine context fields.
    // bn-1wcr: the setup listener of `proxy setup` (`crate::setup_listener`).
    /// The setup listener (bn-1wcr): at most one session; `proxy status`
    /// shows it, engine shutdown closes it.
    pub setup: Arc<crate::setup_listener::SetupListener>,
}

/// The runtime handle the task counts of `proxy status` come from.
#[derive(Clone)]
pub struct TaskSource(pub RuntimeHandle);

impl std::fmt::Debug for TaskSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TaskSource")
    }
}

/// How the engine stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// What became of the proxy connections.
    pub proxy: ServeReport,
    /// The control server's error, if it stopped with one.
    pub control_error: Option<String>,
    /// The store writer's error, if it had failed.
    pub capture_error: Option<String>,
    /// Why an enforced engine stopped itself before its pass's window ended
    /// (bn-wzw), when it did.
    pub self_stop: Option<String>,
    /// Why the engine stopped itself because its store was removed or
    /// replaced (bn-2025i), when it did.
    pub store_gone: Option<String>,
}

/// bn-2025i: what is said when the store of `project` is lost.
/// What happened comes before the path: a status line may cut the end.
pub(crate) fn store_gone_message(
    project: &ProjectDir,
    loss: teapot_store::project::StoreLoss,
) -> String {
    format!(
        "the engine stopped itself: {loss}, in {}; what it captured since then is not kept",
        project.root().display()
    )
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
    pub(crate) async fn run_mutation<R: Send + 'static>(
        &self,
        mutation: impl FnOnce(&Self) -> Result<R, CommandError> + Send + 'static,
    ) -> Result<R, CommandError> {
        let engine = self
            .self_ref
            .upgrade()
            .ok_or_else(|| CommandError::system("engine-stopping", "the engine is stopping"))?;
        self.mutations.run(move || mutation(&engine)).await
    }

    /// The runtime and listener part of `proxy status`.
    #[must_use]
    pub fn listener_status(&self) -> ListenerStatus {
        ListenerStatus {
            listener: self.listener,
            runtime: self.runtime.clone(),
            connections: self.stats.snapshot(),
        }
    }

    /// Everything `proxy status --json` shows about the engine's health
    /// (bn-1du; bn-6vy prints it).
    #[must_use]
    pub fn health(&self) -> HealthSnapshot {
        let mut health = HealthSnapshot::new(status::Sources {
            now: self.clock.now_utc(),
            started_at: self.started_at,
            connections: self.stats.snapshot(),
            counters: self.counters.snapshot(),
            capture: &self.capture.status(),
            runtime: &self.runtime,
            tasks: status::task_counts(&self.tasks.0),
            log: self.log.as_ref().map(LogHandle::status),
        });
        health.policy_lock = Some(self.policy.status(pass_in_force(&self.gate)));
        health.pending.playpen_last_drops = self.playpen_last_drops;
        health.pending.pass = Some(pass_line(&self.gate));
        health.passthrough = Some(self.interception.passthrough().status());
        health.browser = Some(self.browser.status());
        health.stop = Some(self.stop.status());
        let gate = self.gate.status();
        health.pass_watch.clone_from(&gate.watch);
        health.gate = Some(gate);
        // bn-1s43: `scripts trust --follow`, for the TUI's pass line.
        health.scripts_following = self.lua.followed_names();
        health.requests = self.allocator.status();
        // bn-30oe: per-script hook health.
        let mut scripts = self.lua.health().report();
        // bn-240q: a stuck state was replaced, or Lua is off.
        scripts.host = self.lua.host_problem();
        health.pending.hook_latency_p95_us = scripts.scripts.iter().filter_map(|s| s.p95_us).max();
        health.scripts = Some(scripts);
        // bn-17me: script sends the pass or the scope refused.
        health.script_refusals = Some(self.lua.refusals().status());
        health.pending.index_backlog = self
            .control
            .upgrade()
            .and_then(|c| c.index_status())
            .map(|s| s.backlog_flows);
        // M4 (notes/m4-layout.md): status fields, one slot per bone.
        // bn-1woy: `pending.active_jobs` and the active jobs (id, kind, counters).
        let jobs = self.jobs.status();
        health.pending.active_jobs = Some(u64::try_from(jobs.active.len()).unwrap_or(u64::MAX));
        health.jobs = Some(jobs);

        // bn-2de1: the site-map follower's backlog.
        health.pending.sitemap_backlog = self.discovery.backlog();

        // bn-1752: the macro being recorded, if any.
        health.macro_recording = self.macro_recorder.status();
        // M5 (notes/m5-layout.md): status fields, one slot per bone.
        // bn-hga0: `pending.passive_backlog`.
        health.pending.passive_backlog = self.passive.backlog();
        // bn-3k31k: `pending.passive_waiting`.
        health.pending.passive_waiting = self.passive.waiting();

        // bn-gmw9: the quarantined checks and lead rules (`CheckHealth`):
        // those whose passive calls failed too often in a row, with the
        // reason; `None` until a passive call has run.
        health.checks = self.lua.check_health().report();

        // bn-89xq: the findings count by severity, for the TUI header.
        health.findings = Some(self.findings.counts());
        // M6 (notes/m6-layout.md): report live counts.
        // bn-ksw5: Live downstream HTTP/2 connection and stream counts.
        // bn-1nh4: Live upstream HTTP/2 connection and stream counts.
        // bn-2f58: Paused WebSocket message count.
        health.paused_ws_messages =
            Some(u64::try_from(self.intercept.queue().websocket_len()).unwrap_or(u64::MAX));
        // bn-1peh: Clearance count, without values.
        health.clearances = Some(self.clearances.count());
        // bn-vqs4: Drawn and used request accounting.
        health
    }
}

impl CaHost for EngineCtx {
    fn ca_store(&self) -> Result<CaStore, CommandError> {
        Ok(self.ca_store.clone())
    }

    fn clock(&self) -> SharedClock {
        self.clock.clone()
    }

    fn subject(&self) -> CaSubject {
        self.ca_subject.clone()
    }

    /// The engine's working directory is not the caller's.
    fn relative_paths_ok(&self) -> bool {
        false
    }

    /// New handshakes mint under the new root from now on.
    fn adopt(&self, ca: &Arc<CertificateAuthority>) -> bool {
        let minter = Minter::new(Arc::clone(ca), MinterParts::production(self.clock.clone()));
        self.minter.replace(Arc::new(minter));
        tracing::info!("the engine now mints under the regenerated CA");
        true
    }
}

crate::commands::ca::ca_handlers!(EngineCtx);

/// The gate's state for `pending.pass`: `unbound`, `invalid`, or `bound` /
/// `stopped` with the window's state and end (bn-2g9).
fn pass_line(gate: &Gate) -> String {
    let status = gate.status();
    let state = status.state.as_str();
    status.pass.map_or_else(
        || state.to_owned(),
        |pass| format!("{state} ({} until {})", pass.window, pass.valid_until),
    )
}

/// The engine could not start, or failed while running.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// The Playpen broker could not provide the authoritative pass.
    #[error("cannot load the Playpen broker pass: {0}")]
    PassBroker(hallpass::Error),
    /// The intercept stop controller could not be bound.
    #[error("cannot bind the intercept stop controller")]
    StopBinding,
    /// `config.toml` could not be read or is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A `[proxy]` value is out of range.
    #[error(transparent)]
    ProxyConfig(#[from] ProxyConfigError),
    /// The listener mode is valid but not served yet (bn-ouw4).
    #[error(transparent)]
    Mode(#[from] crate::modes::ModeNotBuilt),
    /// The reverse target cannot be served: the pass does not permit it, it
    /// does not resolve, or it is teapot's own listener (bn-arg6).
    #[error(transparent)]
    Reverse(#[from] crate::modes::reverse::StartRefused),
    /// Upstream mode cannot start: the proxy is not permitted, loops, does
    /// not resolve, or its credentials are unusable (bn-24i0).
    #[error(transparent)]
    UpstreamProxy(#[from] crate::upstream::proxy::ProxyStartError),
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
    /// The project moved while the engine started, or that cannot be told
    /// (bn-v362f).
    #[error(transparent)]
    Pass(#[from] crate::gate::load::NotAttached),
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
    /// The command mutation worker could not be started.
    #[error("cannot start the command mutation worker: {0}")]
    CommandWriter(io::Error),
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
    /// Section `writer` is unusable.
    #[error(transparent)]
    WriterConfig(#[from] BadWriterConfig),
    /// Section `budget` is unusable.
    #[error(transparent)]
    BudgetConfig(#[from] BadBudgetConfig),
    /// Section `log` is unusable.
    #[error(transparent)]
    LogConfig(#[from] BadLogConfig),
    /// Section `lua` is unusable (bn-3pqx).
    #[error(transparent)]
    LuaConfig(#[from] teapot_store::config::lua::BadLuaConfig),
    /// Section `noise` is unusable (bn-272e).
    #[error("config.toml: {0}")]
    NoiseConfig(#[from] teapot_core::noise::NoiseError),
    /// Flows from before schema version 4 could not be classified (bn-272e).
    #[error(transparent)]
    NoiseBackfill(#[from] teapot_store::writer::noise::BackfillError),
    /// An `ignore-hosts` entry is invalid (bn-1v0).
    #[error(transparent)]
    IgnoreHosts(#[from] IgnoreError),
    /// The CA could not be loaded or created.
    #[error(transparent)]
    Ca(#[from] CaError),
    /// Logging could not be set up.
    #[error(transparent)]
    Log(#[from] LogError),
    /// The capture supervisor (store writer, disk monitor) could not start.
    #[error(transparent)]
    Capture(#[from] SuperviseError),
    /// A locked engine could not write `.teapot/policy-lock.json`, so the
    /// CLI could not see the lock (bn-3p1).
    #[error("cannot record the policy lock for other teapot processes: {0}")]
    PolicyLock(io::Error),
    /// The engine runs under playpen and cannot run as the launcher set it
    /// up (bn-wzw).
    #[error(transparent)]
    Enforce(#[from] InsideError),
    /// Section `challenge` is unusable (bn-175c).
    #[error(transparent)]
    ChallengeConfig(#[from] teapot_store::config::challenge::BadChallengeConfig),
    /// The manual clearance cookie mapping is unusable.
    #[error("challenge clearance cookies: {0}")]
    ClearanceConfig(String),
    /// `[challenge] signatures` cannot be built into a matcher (bn-1jao;
    /// the config check refuses these first).
    #[error("challenge signatures: {0}")]
    ChallengeSignatures(String),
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

/// bn-2dth0: the instance ID the start of a detached engine chose for it, so
/// that it knows its own engine (`commands::proxy::detach`). Only with
/// [`DETACHED_ENV`], and only exactly as [`instance_id`] makes one; else the
/// engine makes its own.
///
/// [`DETACHED_ENV`]: teapot_core::child::DETACHED_ENV
fn chosen_instance(env: &Env) -> Option<String> {
    env.get(teapot_core::child::DETACHED_ENV)?;
    let id = env.get(teapot_core::child::INSTANCE_ENV)?.to_str()?;
    let exact = id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    exact.then(|| id.to_owned())
}

/// A fresh random instance ID: 16 bytes as 32 hex digits.
pub(crate) fn instance_id() -> Result<String, EngineError> {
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
/// An empty runtime directory younger than this may belong to an engine that
/// is still starting, so the start-up sweep leaves it.
const STALE_RUNTIME_DIR_GRACE: Duration = Duration::from_secs(10);

/// Removes the engine's (by then empty) socket directory when it ends.
struct RuntimeDirGuard(SocketPaths);

impl Drop for RuntimeDirGuard {
    fn drop(&mut self) {
        self.0.remove_dir();
    }
}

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
        log,
        log_installer,
        linger_before_teardown,
        on_upgrade,
        probes,
        #[cfg(feature = "test-watchdog")]
        lua_watchdog_clock,
        policy,
        hallpass_state_dir,
        enforced,
        listen,
        insecure,
        mode,
        keep_host,
        demo_egress,
    } = options;
    let clock = SystemClock::shared();

    // 1. Settings.
    let config = Config::load(&project.config_path())?;
    let proxy = config.section::<Proxy>()?.settings()?;
    let proxy = crate::commands::proxy::apply_listen(proxy, listen);
    // bn-ouw4: `--mode` over `[proxy] mode`; a mode nothing serves yet stops
    // the start here, before anything is taken or bound.
    let proxy = crate::commands::proxy::apply_mode(proxy, mode);
    crate::modes::require_built(&proxy.mode)?;
    // bn-3as: `[hosts]` pins in front of the system resolver.
    let resolver = Arc::new(system_resolver::production(&config.section::<Hosts>()?));
    let writer = config.section::<Writer>()?.resolve()?;
    let budget = config.section::<Budget>()?.resolve()?;
    let log_config = config.section::<Log>()?.resolve()?;
    // bn-1v0: `ignore-hosts` and `proxy.auto-passthrough`, shared by every
    // connection's interception.
    let interception = Arc::new(
        Interception::default()
            .with_http2(
                proxy
                    .http2
                    .then(|| crate::h2::driver::Limits::from_proxy(&proxy)),
            )
            .with_passthrough(
                // bn-zir9: automatic switches only when the operator chose so.
                Passthrough::from_config(&config.section::<IgnoreHosts>()?)?
                    .with_auto_passthrough(proxy.auto_passthrough),
            ),
    );
    // bn-3p1: the pass this run names, its gate, and the policy lock.
    let pass_config = config.section::<PassConfig>()?;
    let policy_enforce = policy.enforce;
    let pass_location =
        gate::load::locate(policy.pass.as_deref(), &env, &pass_config, project.root());
    let settings = GateSettings::from_config(&pass_config, policy_enforce);
    let gate = if let Some(enforced) = &enforced {
        enforced
            .pass_gate(settings, clock.clone())
            .map_err(EngineError::PassBroker)?
    } else {
        gate::load::open(pass_location.as_ref(), settings, clock.clone())
    };
    let policy_lock = PolicyLock::at_start(&policy, pass_location.as_ref(), &pass_config);

    // 2. Runtime, refusing the fallback reactor.
    let rt = runtime::build(RuntimeSettings {
        workers: proxy.workers,
        platform_reactor,
    })?;
    // bn-arg6: a reverse target the pass does not permit stops the start
    // here, before anything is bound or dialled (`crate::modes::reverse`).
    let reverse = crate::modes::reverse::ReverseRoute::of_mode(&proxy.mode, keep_host)
        .map_err(crate::modes::reverse::StartRefused::from)?;
    let reverse_addrs = match &reverse {
        Some(route) => {
            let (route, gate, resolver) = (route.clone(), gate.clone(), Arc::clone(&resolver));
            rt.runtime
                .block_on(async move {
                    let cx = Cx::current()?;
                    Some(crate::modes::reverse::check_target(&cx, &route, &gate, &*resolver).await)
                })
                .unwrap_or_else(|| Ok(Vec::new()))?
        }
        None => Vec::new(),
    };

    // 3. The CA and its minter.
    let ca_store = CaStore::default_location(&env)?;
    let user = env.get("USER").map_or_default(|u| u.to_string_lossy());
    let ca_subject = CaSubject::new(&user);
    let (ca, ca_created) = ca_store.load_or_create(
        &ca_subject,
        &RingKeys::production_root(),
        &OsRandom,
        clock.now_utc(),
    )?;
    let minter = Arc::new(MinterSlot::new(Arc::new(Minter::new(
        Arc::new(ca),
        MinterParts::production(clock.clone()),
    ))));

    // 4. The project, under the engine lock.
    let instance = chosen_instance(&env).map_or_else(instance_id, Ok)?;
    // bn-3mos, bn-38jzk: an upgrade of the store can take a while, and the log
    // starts only once the project is open (step 5), so it is said here how
    // far it has got.
    let start_watch = StartWatch::start();
    let acquired = project.acquire_reporting(&instance, &|p| {
        start_watch.doing(p);
        if let Some(hold) = &on_upgrade {
            (hold.0)(p);
        }
    })?;
    let project_id = acquired.id;
    // bn-3n727: clients tell this project from a copy of it by this. Not
    // known is not proven, so a client then trusts only the lock file.
    let directory = acquired.root_metadata().ok().map(|m| DirectoryId::from(&m));
    // bn-2025i: what this engine writes or removes at its end goes through
    // `own`, not by path: another project may be at that path by then. `store`
    // keeps the handles open and so is dropped after all that uses them.
    let store = acquired.store_watch()?;
    let own = store.held();
    // Nothing is bound yet; the engine lock goes with `acquired`.
    gate.read_through(project.root(), &store)?;
    // bn-6vy: the lock, and later the supervisor and indexer, live here so
    // `proxy capture resume` can reach them; dropped last.
    let control = Arc::new(crate::commands::proxy::EngineControl::new(
        project.clone(),
        acquired.lock,
    ));
    // bn-3p1: tell the CLI's own process that this engine's policy is locked.
    let policy_marker = policy_lock
        .publish(&own, &instance, pass_in_force(&gate))
        .map_err(EngineError::PolicyLock)?;

    // 5. Logging, keyed by the project, written only by the lock holder.
    let log = log
        .map(|options| {
            crate::obs::log::install_with(
                &env,
                &project_id.to_string(),
                &log_config,
                options,
                &clock,
                log_installer.as_ref(),
            )
        })
        .transpose()?;
    // bn-2t1km: a start that fails from here on also waits for its last lines.
    let mut log_end = crate::obs::log::LogEnd::new(log.clone());
    tracing::info!(engine = %instance, project = %project_id, "engine starting");

    // 6. Recovery, before any writer.
    start_watch.doing("checking what the last run left in the project store");
    let recovery = recovery::recover(&project, control.lock())?;
    // bn-272e: flows written before schema version 4 get their noise class
    // once, before any writer; new flows are classified by the writer with
    // the same rules (`crate::noise`).
    let noise_rules = config
        .section::<teapot_store::config::noise::Noise>()?
        .resolve()?;
    start_watch.doing("classifying flows captured before noise classes");
    {
        let at_start = crate::noise::EngineNoise::new(
            noise_rules.clone(),
            crate::gate::scope::ScopeSnapshot::new(
                config.section::<teapot_store::config::scope::Scope>()?.0,
            ),
        );
        let classified =
            teapot_store::writer::noise::backfill(&project, control.lock(), &at_start)?;
        if classified > 0 {
            tracing::info!(
                flows = classified,
                "classified flows captured before noise classes"
            );
        }
    }

    drop(start_watch);

    // 7. Capture: the supervisor owns the store writer. Dropped on any later
    // failure, which stops its threads before the lock goes.
    let gc_gate = GcGate::new();
    let measured = probes.unwrap_or_else(|| TestProbes {
        probes: Arc::new(SystemProbes),
        monitor_stop: teapot_store::budget::MONITOR_STOP,
        end_stall: crate::end_watch::END_STALL,
    });
    let mut supervisor = CaptureSupervisor::start(
        SupervisorParts {
            dir: project.clone(),
            writer,
            blobs: BlobConfig::default(),
            budget,
            probes: measured.probes,
            clock: {
                let clock = clock.clone();
                Arc::new(move || clock.now_utc())
            },
            gate: gc_gate.clone(),
        },
        control.lock(),
    )?;
    supervisor.set_monitor_stop(measured.monitor_stop);
    let capture = supervisor.handle();
    // bn-272e: the live classifier, over the scope in force. The writer
    // classifies with it as it records; the rules and intercept stages answer
    // `noise:` with it.
    let noise_source = Arc::new(crate::noise::EngineNoise::new(
        noise_rules,
        gate.scope().clone(),
    ));
    supervisor.noise_slot().set(noise_source.clone());
    control.adopt_capture(supervisor);
    let watched_capture = capture.clone();
    // bn-6vy (for bn-2r0): full-text indexing off the commit path.
    if let Err(e) = control.start_indexer() {
        tracing::warn!(error = %e, "no full-text indexing: the indexer did not start");
    }

    // 8. The control socket, under the lock.
    let key = ProjectKey::parse(&project_id.to_string())?;
    let paths = SocketPaths::new(&dirs::runtime_dir(&env)?, &key)?;
    // bn-wzw: under playpen the socket must be in the exposed directory.
    if let Some(enforced) = &enforced {
        enforced.check_socket_dir(paths.dir())?;
    }
    // bn-1ytf: empty directories of engines that are gone, not live ones.
    let _swept = paths.sweep_stale(STALE_RUNTIME_DIR_GRACE);
    // Declared before the server, so it drops after the socket file is gone,
    // on a clean stop and on a failed start alike.
    let _runtime_dir = RuntimeDirGuard(paths.clone());
    let server = ControlServer::bind(
        &paths,
        EngineIdentity::this_process(key, &instance).holding(directory),
    )?;

    // 9. The proxy listener.
    let bound = listener::bind(ListenSpec {
        address: proxy.address,
        port: proxy.port,
        backlog: proxy.backlog,
    })?;
    if let Some(warning) = bound.exposure.warning(bound.addr) {
        tracing::warn!("{warning}");
    }
    // bn-arg6: a reverse target that is this listener would loop.
    if let Some(route) = &reverse {
        crate::modes::reverse::refuse_own_listener(route, &reverse_addrs, bound.addr)?;
    }
    // bn-24i0: upstream mode: the proxy is resolved, checked by the gate and
    // against this listener, and pinned; a proxy the pass does not permit, or
    // one that is this listener, stops the start with the fix
    // (`crate::upstream::proxy`).
    let upstream = crate::upstream::proxy::at_start(
        &proxy.mode,
        &env,
        &config.section::<Hosts>()?,
        &gate,
        bound.addr,
    )?;

    // 10. Signals.
    let signals = if handle_signals {
        Some((
            signal(SignalKind::interrupt()).map_err(EngineError::Signals)?,
            signal(SignalKind::terminate()).map_err(EngineError::Signals)?,
        ))
    } else {
        None
    };

    let shutdown = EngineShutdown::new();
    // bn-1bpsq: dropped at the end of this function, past the last wait.
    let end = crate::end_watch::EndWatch::new(measured.end_stall, teapot_store::progress::steps);
    let _ = shutdown.0.end.set(end.starter());
    let stats = Arc::new(ListenerStats::default());
    let counters = Counters::shared();
    // bn-2g9: the connections share the gate loaded at start (clones share
    // its state); the watch task rechecks it.
    gate.attach_counters(Arc::clone(&counters));
    let conn_gate = Arc::new(gate.clone());
    // bn-32s: the event bus, shared by the connections and the commands.
    let bus = EventBus::new(BusConfig::default(), Arc::clone(&counters));
    bus.watch_capture(&capture);
    let log_file = log.as_ref().map(|l| l.file().path.clone());
    // M2 start-up steps (notes/m2-layout.md): one call per bone under its slot.
    // bn-1ih: the stop controller (`crate::stop`).
    let stop = crate::stop::start(
        &gate,
        &clock,
        &capture,
        &rt.runtime.handle(),
        shutdown.receiver(),
    );
    // bn-1xl: the scope snapshot (`gate::scope`).
    // `[[scope]]` was checked when the file was read; this is its value.
    let scope = gate.scope().clone();
    scope.replace(config.section::<teapot_store::config::scope::Scope>()?.0);
    // bn-ppz: the request allocator (`crate::allocator`).
    let allocator = hallpass_state_dir.map_or_else(
        || Allocator::start(&gate, &stop, &clock),
        |directory| {
            Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(directory)),
                SpendOn::Thread,
            )
        },
    );
    // bn-3akz, bn-isq4: units earlier engines of this project drew for this
    // pass and never used are taken over, before anything can reserve: the
    // note is rewritten without them and synced, then they are in hand.
    let start_pass = gate.start_pass();
    if let Some(start) = &start_pass {
        let _ = allocator.take_over_noted(&project, &start.path, &start.pass.id);
    }
    let (stopping_allocator, stopping_gate) = (allocator.clone(), gate.clone());
    // bn-33l: the window self-stop (`gate::window`).
    let window = crate::gate::window::Window::new(
        gate.clone(),
        stop.clone(),
        clock.clone(),
        crate::gate::window::RequestTime::from_proxy(&proxy),
    );
    let self_stop_window = window.clone();
    // bn-3uzz: one live set of teapot's own listeners for the proxy's connector
    // and the replay client's; the browser's listeners join it later.
    let own_listeners = crate::relay::loop_guard::OwnListeners::new(vec![bound.addr]);
    // Build one authoritative upstream trust snapshot. Native rustls and the
    // optional impersonate worker both consume it; neither rereads the host's
    // trust paths or chooses a transport-specific root bundle later.
    let upstream_tls = match UpstreamTls::new(clock.clone(), &TrustSettings::system()) {
        Ok(tls) => Some(tls),
        Err(e) => {
            tracing::warn!(error = %e, "no upstream TLS: https targets are refused");
            None
        }
    };
    let upstream_config = config.section::<teapot_store::config::upstream::Upstream>()?;
    let backend_rules = upstream_config
        .rules()
        .map_err(|message| ConfigError::Section {
            path: config.path().to_owned(),
            name: "upstream".to_owned(),
            message,
        })?;
    let backends = Arc::new(crate::upstream::backend::BackendChoice::new(backend_rules));
    // `[jobs]` was range-checked when the file was read.
    let job_limits = config
        .section::<teapot_store::config::jobs::Jobs>()?
        .resolve()
        .unwrap_or_default();
    // bn-8og9q: the impersonate backend runs as many requests at once to
    // one host as `[jobs] concurrency` allows, the engine's per-host limit;
    // the rest wait for a turn.
    #[cfg(feature = "impersonate")]
    let impersonate = crate::upstream::impersonate::ImpersonateBackend::spawn_with_limits(
        upstream_config.impersonate_default_profile(),
        upstream_tls
            .as_ref()
            .map_or(&[], UpstreamTls::trust_anchors),
        proxy.buffer_limit,
        teapot_impersonate::Concurrency {
            per_host: usize::try_from(job_limits.concurrency).unwrap_or(usize::MAX),
            ..teapot_impersonate::Concurrency::default()
        },
        crate::upstream::impersonate::native_body_idle(&proxy),
    )
    .map_err(|error| EngineError::Instance(format!("cannot start impersonate backend: {error}")))?;
    // bn-2gv: the replay client (`crate::replay`).
    let replay = crate::replay::start(&crate::replay::EngineStart {
        gate: &gate,
        window: &window,
        allocator: &allocator,
        capture: &capture,
        bus: &bus,
        clock: &clock,
        resolver: &resolver,
        listeners: &own_listeners,
        proxy: &proxy,
        enforced: enforced.is_some() || policy_enforce,
        insecure,
        // bn-24i0: the same upstream proxy hop as the relay's.
        upstream: upstream.as_ref(),
        backends: &backends,
        #[cfg(feature = "impersonate")]
        impersonate: &impersonate,
        demo_egress,
    });
    // bn-1he: the intercept queue (`crate::intercept`).
    // `[intercept]` was checked when the file was read.
    let intercept = crate::intercept::Intercept::load(
        &config.section::<teapot_store::config::intercept::Intercept>()?,
        gate.scope().clone(),
        clock.clone(),
        Some(bus.clone()),
    );
    if !intercept.bind_stop(stop.clone()) {
        return Err(EngineError::StopBinding);
    }
    shutdown.set_admission(intercept.queue().clone());
    // bn-g4f: the rules and the installed stages (`crate::rules`, `pipeline::installed`).
    // `[[rules]]` was checked when the file was read; map-local approvals
    // are looked up now (an unapproved rule is reported and never reads).
    let rules = crate::rules::Rules::load(
        &config.section::<teapot_store::config::rules::Rules>()?,
        &crate::rules::LoadContext {
            project_id: &project_id.to_string(),
            project_root: project.root(),
            approvals: &crate::approval::ApprovalStore::new(dirs::state_dir(&env)?),
        },
    );
    // bn-3pqx: the Lua host; its steps are in `crate::lua::Lua::start`. Started
    // before the stages, since the Lua stage shares its hook thread (bn-39op).
    let lua_config = config
        .section::<teapot_store::config::lua::Lua>()?
        .resolve()?;
    let start_lua = || crate::lua::Lua::start(&lua_config);
    #[cfg(feature = "test-watchdog")]
    let start_lua = || {
        lua_watchdog_clock.map_or_else(start_lua, |clock| {
            crate::lua::Lua::start_with_manual_watchdog(&lua_config, clock)
        })
    };
    let lua = start_lua();
    let challenge_section = config.section::<teapot_store::config::challenge::Challenge>()?;
    let mut installed = crate::pipeline::installed::Installed {
        rules: crate::rules::stage::RulesStage::new(rules.clone(), gate.scope().clone())
            .with_noise(noise_source.clone()),
        // bn-1he: the intercept stage.
        intercept: intercept.stage().with_noise(noise_source.clone()),
        // bn-39op: the Lua stage (`crate::lua::stage`).
        lua: lua
            .stage(gate.scope().clone())
            .with_intercept(intercept.clone())
            .with_noise(noise_source.clone()),
        // M4 (notes/m4-layout.md), as in `Installed`.
        // bn-wef0: the session stage.
        // Its sessions are read in below (start-up, bn-wef0).
        session: crate::sessions::stage::SessionStage::new(crate::sessions::Sessions::new(
            clock.clone(),
        )),

        // bn-175c: the challenge tag stage.
        challenge: crate::challenge::ChallengeStage::new(crate::challenge::Challenges::load(
            &challenge_section,
        )?),
    };
    // bn-2nel: the same classifier for the non-stage hooks' flows.
    let noise_events = noise_source;
    // bn-1f9: the approval store (`crate::approval`).
    let approvals = Arc::new(crate::approval::ApprovalStore::new(dirs::state_dir(&env)?));
    // bn-1nb: attached clients and `@sel`.
    // M3 start-up steps (notes/m3-layout.md): one call per bone under its slot.
    // bn-3pqx: the Lua host (started above, before the stages: bn-39op).
    // bn-1wd5: the scope suggestion (`crate::scope_suggest`).
    // bn-272e: the noise classifier (`crate::noise`).
    // M4 start-up steps (notes/m4-layout.md): one call per bone under its slot.
    // bn-1woy: mark jobs left `running` as `interrupted` and raise the job
    // counter (`crate::lua::next_job_id`) above the largest stored id.
    let _ = crate::jobs::record::at_start(&capture, &project, clock.now_utc());
    let jobs = crate::jobs::Jobs::new(crate::jobs::JobsParts {
        stop: stop.clone(),
        window: window.clone(),
        allocator: allocator.clone(),
        clock: clock.clone(),
        gate: gate.clone(),
        scope: gate.scope().clone(),
        instance: instance.clone(),
        limits: job_limits,
        records: match crate::jobs::WriterRecords::start(capture.clone()) {
            Ok(records) => Arc::new(records) as Arc<dyn crate::jobs::JobRecords>,
            Err(e) => {
                tracing::warn!(error = %e, "the job row thread did not start: no job can start");
                let records = crate::jobs::MemoryRecords::new();
                records.set_not_ready(Some("the job row thread did not start"));
                records
            }
        },
        // bn-32mb: `[challenge] host-limit`, for each job's blocked hosts.
        challenge_host_limit: installed.challenge.challenges().config().host_limit,
        challenge_solve: installed.challenge.challenges().config().solve,
    });

    // bn-wef0: load the sessions (`teapot_store::sessions`, `config::sessions`).
    let sessions = installed
        .session
        .sessions()
        .cloned()
        .unwrap_or_else(|| crate::sessions::Sessions::new(clock.clone()));
    crate::sessions::start(
        &sessions,
        &project,
        &config.section::<teapot_store::config::sessions::Sessions>()?,
        &capture,
    );

    // bn-2de1: start the site-map follower behind the writer (`crate::discovery`).
    let discovery = Arc::new(crate::discovery::Discovery::start(
        &project,
        control.lock(),
        capture.clone(),
        scope.clone(),
    ));

    // bn-175c: build the challenge matcher from the bundled table and `[challenge]`.
    // Built with the classify stage above; the replay client shares it.
    let challenges = installed.challenge.challenges().clone();
    let replay = replay.with_challenges(challenges.clone());

    // bn-ouw4: the listener mode from `--mode` or `proxy.mode` (`crate::modes`).
    let listener_mode = proxy.mode.clone();
    // M6 (notes/m6-layout.md): start-up before EngineCtx assembly.
    // bn-x7lj: Shared backend choice and native backend.
    // bn-1peh: Clearance store lifecycle.
    let clearances = crate::clearance::start(&project, capture.clone(), clock.clone());
    let transport_generation = crate::clearance::TransportGeneration::parse(&instance)
        .map_err(|error| EngineError::Instance(error.to_string()))?;
    clearances.bind_configured_egress(crate::clearance::ConfiguredEgress::new(
        transport_generation,
        upstream.as_ref(),
        Arc::clone(&backends),
    ));
    let clearance_capture = crate::clearance::capture::ManualCapture::for_mode(
        clearances.clone(),
        &challenge_section,
        &listener_mode,
    )
    .map_err(EngineError::ClearanceConfig)?;
    installed.session = installed.session.with_clearances(clearances.clone());
    // bn-2f58: WebSocket intercept queue lifecycle.
    // bn-rii2: SOCKS listener lifecycle.
    let socks_dispatch = SocksDispatch::for_listener(&listener_mode, proxy.socks);
    // bn-1nh4: Native upstream HTTP/2 pool lifecycle.
    // bn-1mm9: Optional backend lifecycle, pending the product decision.
    // M5 start-up steps (notes/m5-layout.md): one call per bone under its slot.
    // bn-2324: build the check registry from the loaded scripts and the built-ins.
    // Nothing to do here: `EngineCtx::checks` builds it from each script set
    // on first use (per generation).

    // bn-89xq: the findings recorder over `capture`.
    let findings = Arc::new(crate::findings::Recorder::new(
        capture.clone(),
        clock.clone(),
        bus.clone(),
    ));
    // The header's count; capture is not on yet when the engine starts
    // paused, and the first record refreshes it.
    let _ = findings.refresh_counts();

    // bn-2l53: the leads engine over `capture` and the recorder.
    let leads = Arc::new(crate::leads::Leads::new(
        capture.clone(),
        clock.clone(),
        bus.clone(),
        Arc::clone(&findings),
    ));

    // bn-hga0: start the passive follower behind the writer (after the
    // registry, the recorder and the leads engine; `[checks]`).
    // Made here, started after the first script load below. `[checks]` was
    // range-checked when the file was read.
    let passive = Arc::new(crate::checks::passive::Passive::new(
        config
            .section::<teapot_store::config::checks::Checks>()?
            .resolve()
            .unwrap_or_default(),
    ));

    // bn-1mm4: an originated first challenge may install one audited,
    // exact-host runtime backend override. The live scope and pass are read
    // again at that mutation boundary.
    let switch_gate = gate.clone();
    let challenge_switch = crate::challenge::ChallengeSwitcher::new(
        challenges.config(),
        Arc::clone(&backends),
        scope.clone(),
        Arc::new(crate::commands::projects::EngineAudit::new(capture.clone())),
        Arc::new(move || pass_in_force(&switch_gate)),
        clock.clone(),
    )
    .behind_upstream_proxy(matches!(
        listener_mode,
        teapot_core::mode::Mode::Upstream { .. }
    ));
    let clearance_cookie_names = challenge_section
        .clearance_cookie_names()
        .map_err(EngineError::ClearanceConfig)?;

    let (command_worker, mutations) =
        crate::commands::writer::Worker::start().map_err(EngineError::CommandWriter)?;
    // bn-2je8: exactly one registry for the engine. Commands hold it through
    // EngineCtx and listeners clone the same Arc-backed instance below.
    let websocket_inject = crate::websocket::inject::Registry::default();
    let engine_ctx = Arc::new_cyclic(|weak| EngineCtx {
        self_ref: weak.clone(),
        audited: InFlight::default(),
        mutations,
        decoded_body_cache: Arc::default(),
        instance: instance.clone(),
        started_by_tui: env.get(crate::commands::proxy::TUI_STARTED_ENV).is_some(),
        project_id,
        listener: bound.addr,
        runtime: rt.report(),
        stats: Arc::clone(&stats),
        shutdown: shutdown.clone(),
        clock: clock.clone(),
        started_at: clock.now_utc(),
        counters: Arc::clone(&counters),
        bus: bus.clone(),
        capture: capture.clone(),
        minter: Arc::clone(&minter),
        ca_store: ca_store.clone(),
        ca_subject,
        project: project.clone(),
        store: store.clone(),
        gc_gate,
        log,
        tasks: TaskSource(rt.runtime.handle()),
        policy: policy_lock,
        gate,
        playpen_last_drops: crate::enforce::report::last_drops(&project),
        interception: Arc::clone(&interception),
        control_socket: server.path().to_owned(),
        enforced: enforced.is_some(),
        control: Arc::downgrade(&control),
        browser: Arc::default(),
        // M2 fields (notes/m2-layout.md), as in the struct.
        // bn-1ih: the stop controller (`crate::stop`).
        stop,
        // bn-1xl: the scope snapshot (`gate::scope`).
        scope,
        // bn-ppz: the request allocator (`crate::allocator`).
        allocator: allocator.clone(),
        // bn-33l: the window self-stop (`gate::window`).
        window,
        // bn-2gv: the replay client (`crate::replay`).
        // bn-wef0: cloned, `SessionSend` below sends through the same client.
        replay: replay.clone(),
        // bn-1he: the intercept queue (`crate::intercept`).
        intercept,
        websocket_inject: websocket_inject.clone(),
        // bn-g4f: the rules and the installed stages (`crate::rules`, `pipeline::installed`).
        rules,
        // bn-1f9: the approval store (`crate::approval`).
        approvals,
        // bn-1nb: attached clients and `@sel`.
        clients: Arc::default(),
        // M3 fields (notes/m3-layout.md), as in the struct.
        // bn-3pqx: the Lua host.
        lua,
        // bn-1wd5: the scope suggestion.
        scope_suggest: Arc::default(),
        // bn-272e: the noise settings.
        // M4 fields (notes/m4-layout.md), as in the struct.
        // bn-1woy: the jobs.
        jobs,
        // bn-wef0: the sessions.
        sessions: crate::sessions::SessionSend::new(replay, sessions)
            .with_clearances(clearances.clone())
            .with_challenge_switch(challenge_switch),

        // bn-17hn: a waiting `sessions capture`.

        // bn-2de1: the site-map follower.
        discovery,
        // bn-175c: the challenge matcher.
        challenges,
        // bn-1752: the macro recording mark.
        macro_recorder: Arc::default(),

        // bn-ouw4: the listener mode.
        mode: listener_mode,
        // M6 (notes/m6-layout.md): initialize the engine context.
        // bn-x7lj: Shared backend choice and native backend.
        backends,
        // bn-1peh: Clearance store lifecycle.
        clearances,
        // bn-2f58: WebSocket intercept queue lifecycle.
        // bn-rii2: SOCKS listener lifecycle.
        socks: socks_dispatch,
        // bn-1nh4: Native upstream HTTP/2 pool lifecycle.
        // bn-1mm9: Optional backend lifecycle is held by relay and replay connectors.
        // bn-1wcr: the setup listener; refused under enforcement, asked for or in force.
        setup: Arc::new(crate::setup_listener::SetupListener::new(
            crate::setup_listener::SetupEnv {
                enforced: enforced.is_some() || policy_enforce,
                clock: clock.clone(),
                minter: Arc::clone(&minter),
                listeners: own_listeners.clone(),
                proxy: bound.addr,
            },
        )),
        // M5 fields (notes/m5-layout.md), as in the struct.
        // bn-2324: the check registry.
        checks: crate::checks::Checks::new(),
        // bn-hga0: the passive follower.
        passive,

        // bn-89xq: the findings recorder.
        findings,
        // bn-2l53: the leads engine.
        leads,
    });
    // The Lua threads run from here on: a failure now stops them (bn-2rim).
    let registry = match crate::commands::engine_registry(&engine_ctx) {
        Ok(registry) => Arc::new(registry),
        Err(e) => {
            engine_ctx.lua.stop();
            return Err(e.into());
        }
    };
    // M3 (notes/m3-layout.md): what needs the finished context or registry.
    // bn-1qnr: hand the check state's runner the context (`crate::lua::runner`).
    engine_ctx.lua.attach(&engine_ctx);
    // bn-125r: hand `t.cmd` the registry (`crate::lua::ops::cmd`).
    engine_ctx.lua.attach_registry(&registry);
    // M4 (notes/m4-layout.md): what needs the finished context or registry.
    // bn-3v8u: hand the macro runner the registry, for `compute` through a
    // Lua-defined command (`crate::macros::run`).

    // bn-k64x: the session sender runs a session's login macro on a
    // logged-out answer (`crate::sessions::login`).
    engine_ctx
        .sessions
        .attach_login(Arc::new(crate::sessions::login::EngineLogin::new(
            &engine_ctx,
        )));
    if crate::commands::browser::clearance_solver_available(&engine_ctx) {
        engine_ctx.sessions.attach_clearance_solver(Arc::new(
            crate::clearance::jobs::EngineSolver::new(
                Arc::downgrade(&engine_ctx),
                clearance_cookie_names,
            ),
        ));
    }

    // bn-1jao: the scripts' challenge signatures reach the matcher after
    // each load (`crate::challenge::signatures`).
    {
        let config_signatures = config
            .section::<teapot_store::config::challenge::Challenge>()
            .map_or_else(|_| Vec::new(), |section| section.core_signatures());
        if let Err(e) = engine_ctx
            .lua
            .bind_challenges(engine_ctx.challenges.clone(), config_signatures)
        {
            engine_ctx.lua.stop();
            return Err(EngineError::ChallengeSignatures(e.to_string()));
        }
    }
    // M6 (notes/m6-layout.md): start-up after context and registry assembly.
    // bn-x7lj: Shared backend choice and native backend.
    // bn-1peh: Clearance store lifecycle.
    // bn-2f58: WebSocket intercept queue lifecycle.
    // bn-rii2: SOCKS listener lifecycle.
    // bn-1nh4: Native upstream HTTP/2 pool lifecycle.
    // bn-1mm9: Optional backend lifecycle is held by relay and replay connectors.
    // M5 (notes/m5-layout.md): what needs the finished context or registry.
    // bn-2324: the check registry follows each script load (as bn-1jao's
    // signatures do above).
    // It needs no binding: `Checks::registry` rebuilds when the set's
    // generation changes.

    // bn-2hj1: hand the check runner the scan's context (`crate::lua::ops::check`).

    // bn-6keo: the script commands join the registry's dynamic layer (`crate::lua::commands`).
    // bn-3vtc: the first load of the scripts, once the above are in place (`crate::lua::loader`).
    {
        let dirs = crate::lua::loader::ScriptDirs::of(&env, &project);
        let lua_ctx = Arc::clone(&engine_ctx);
        let bus = bus.clone();
        let loaded = rt.runtime.block_on(async move {
            let cx = Cx::current()?;
            Some(lua_ctx.lua.load_scripts(&cx, dirs, Some(&bus)).await)
        });
        if let Some(Err(e)) = loaded {
            tracing::error!(error = %e, "the scripts did not load");
        }
    }
    // bn-gmw9: give the passive runner the check/lead-rule health, so it
    // asks it before each call and a check failing on every flow is
    // quarantined (skipped) instead of running forever.
    engine_ctx
        .passive
        .attach_health(engine_ctx.lua.check_health().clone());
    // bn-hga0: the passive follower starts once the first load is in, so
    // the first flows meet the loaded checks (`crate::checks::passive`).
    engine_ctx.passive.start(&engine_ctx);
    // bn-2g9: the connector admits through the loop guard and the gate.
    let relay_parts = RelayParts {
        tls: upstream_tls,
        // bn-wzw: under playpen a sandbox refusal is `egress-blocked`.
        connector: ConnectorSettings {
            enforced: enforced.is_some() || policy_enforce,
            demo_egress,
            ..ConnectorSettings::default()
        },
        // bn-6vy: `proxy start --insecure`.
        insecure: if insecure {
            crate::tls::verify::InsecurePolicy::everywhere()
        } else {
            crate::tls::verify::InsecurePolicy::strict()
        },
        shared: Some(own_listeners),
        // M4 (notes/m4-layout.md): relay parts, one slot per bone.
        // bn-24i0: the upstream proxy every upstream connection dials (`crate::upstream::proxy`).
        upstream,
        backends: Arc::clone(&engine_ctx.backends),
        #[cfg(feature = "impersonate")]
        impersonate: Some(Arc::clone(&impersonate)),
        ..RelayParts::new(Arc::clone(&conn_gate), vec![bound.addr])
    };
    let conn_ctx = Arc::new(
        ConnContext {
            minter,
            capture: Some(capture.clone()),
            clearance_capture,
            counters,
            bus: bus.clone(),
            relay: RelayTimeouts::from_settings(&proxy),
            interception,
            // bn-2f58: the same live handle commands/config reload mutate;
            // the WebSocket relay must not capture a start-up snapshot.
            intercept: engine_ctx.intercept.clone(),
            // bn-2je8: commands and relays must see the same live lanes.
            websocket_inject: engine_ctx.websocket_inject.clone(),
            // M2 (notes/m2-layout.md): the installed stages (`pipeline::installed`).
            // bn-g4f: stages, also carrying bn-1he's intercept stage.
            streaming: StreamSettings {
                stages: crate::pipeline::installed::stages(&installed),
                ..StreamSettings::from_proxy(&proxy)
            },
            allocator: engine_ctx.allocator.clone(),
            stop: Some(engine_ctx.stop.clone()),
            // M3 (notes/m3-layout.md): connection-context fields.
            // bn-272e: the noise classifier, if capture needs it here.
            // bn-2nel: websocket_message, tls_connect, flow_error (`crate::lua::events`).
            lua: engine_ctx
                .lua
                .events(engine_ctx.scope.clone())
                .with_noise(noise_events),
            // M4 (notes/m4-layout.md): connection-context fields.
            // bn-arg6: reverse mode on the main listener (`crate::modes::reverse`).
            reverse: reverse.map(Arc::new),
            // bn-rii2: auto-detect on a regular main listener; exclusive in
            // `socks5` mode; never on upstream/reverse or sibling listeners.
            socks: socks_dispatch,
            // bn-2umc: relayed requests counted on a held timing lane (`crate::jobs::lanes`).
            lanes: Some(engine_ctx.jobs.lanes().clone()),
            ..ConnContext::new(
                clock.clone(),
                resolver,
                Arc::new(TcpDialer),
                ConnSettings {
                    upstream_timeout: proxy.upstream_connect_timeout,
                    ..ConnSettings::new(proxy.header_timeout, proxy.idle_timeout)
                },
            )
        }
        .with_relay(relay_parts),
    );
    let watch_connector = Arc::clone(&conn_ctx.connector);
    let started = Started {
        instance,
        project_id,
        project_root: project.root().to_owned(),
        listener: bound.addr,
        port_moved: bound.port_moved,
        exposure: bound.exposure,
        control_socket: server.path().to_owned(),
        replaced_stale_socket: server.replaced_stale(),
        runtime: rt.report(),
        proxy: proxy.clone(),
        recovery,
        ca_dir: ca_store.dir().to_owned(),
        ca_created,
        log_file,
        shutdown: shutdown.clone(),
        engine: Arc::clone(&engine_ctx),
    };
    tracing::info!(listener = %started.listener, "engine started");
    on_started(&started);

    // 11. Serve until shutdown, then tear down in reverse.
    let serve_config = ServeConfig {
        max_connections: proxy.max_connections,
        // bn-wzw: under playpen, done before its SIGKILL 3 s after SIGTERM.
        shutdown_grace: enforced.as_ref().map_or(proxy.shutdown_grace, |e| {
            e.shutdown_grace(proxy.shutdown_grace)
        }),
        // notes/m1-region-overhead.md: a region per connection costs 54 %.
        regions: RegionMode::Shared,
    };
    let rows_within = if enforced.is_some() {
        ENFORCED_ROWS_WAIT
    } else {
        ROWS_WAIT
    };
    // bn-2bfz: `teapot browser` sessions open listeners like this one.
    engine_ctx.browser.install(
        Arc::clone(&conn_ctx),
        bound.addr,
        proxy.backlog,
        serve_config,
    );
    let stop_ctx = Arc::clone(&engine_ctx);
    // bn-3pqx: the Lua states stop after the connections, before capture drains.
    let lua_ctx = Arc::clone(&engine_ctx);
    let control_stop = EngineShutdown::new();
    let gate_stop = EngineShutdown::new();
    let capture_stop = EngineShutdown::new();
    let teardown = Arc::clone(&control);
    let now: UtcNow = {
        let clock = clock.clone();
        Arc::new(move || clock.now_utc())
    };
    let linger = linger_before_teardown;
    // bn-wzw, bn-33l: stop originated traffic before the window ends; under
    // playpen also stop the engine, before its window-end SIGTERM.
    let self_stop_shutdown = enforced.is_some().then(|| shutdown.clone());
    // bn-2025i: an engine without its store can no longer be found by a
    // command, so it cuts what it sends and ends.
    let store_shutdown = shutdown.clone();
    let watch = store.clone();
    {
        let (stop, shutdown) = (engine_ctx.stop.clone(), shutdown.clone());
        capture.watch_store(
            move || watch.look(),
            move |loss| {
                let why = store_gone_message(&project, loss);
                let _ = shutdown.0.store_gone.set(why.clone());
                stop.stop_then(crate::stop::StopReason::EngineStopping, why.clone(), || {
                    shutdown.request();
                    crate::end_watch::say(move || {
                        tracing::error!("{why}");
                        eprintln!("teapot: {why}");
                    });
                });
            },
        );
    }
    let listen_addr = bound.addr;
    bus.publish_engine(EngineEvent::ListenerUp(listen_addr));
    let watched_end = &end;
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
        // bn-1528: only with a window. Without a pass the gate stays unbound
        // for the engine's life and `self_stop` returns at its first poll;
        // spawned anyway, it was the one engine task that ended by itself
        // after `on_started`, so the live task count in health (`teapot
        // doctor`, `proxy status`) fell by one shortly after start.
        let self_stop = self_stop_window.self_stop_at().and_then(|_| {
            let stop = watcher_stop.receiver();
            cx.spawn(move |scx| async move {
                let then = move |until| {
                    self_stop_shutdown
                        .as_ref()
                        .and_then(|s| crate::gate::window::shut_down_before_playpen(s, until))
                };
                self_stop_window.self_stop(&scx, then, stop).await
            })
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
        // bn-2g9: recheck the pass file; an edit that narrows closes pooled
        // connections the pass no longer allows.
        let gate_watch = {
            let mut stop = gate_stop.receiver();
            let gate = Arc::clone(&conn_gate);
            // One flush for the timer and for the allocator's "judge now"
            // (bn-1pcz).
            let on_change = Arc::new({
                let gate = Arc::clone(&gate);
                let connector = watch_connector;
                move |recheck: &crate::gate::watch::Recheck| {
                    tracing::info!(?recheck, "the pass changed");
                    connector.flush_disallowed(&gate);
                }
            });
            {
                let on_change = Arc::clone(&on_change);
                allocator.on_pass_change(move |recheck| on_change(recheck));
            }
            cx.spawn(move |gcx| async move {
                let mut watch = pin!(crate::gate::watch::run(
                    &gcx,
                    &gate,
                    crate::gate::watch::RECHECK_PERIOD,
                    |recheck| {
                        on_change(recheck);
                        ControlFlow::Continue(())
                    },
                ));
                let mut stopped = pin!(async move { stop.wait().await });
                poll_fn(|task| {
                    if watch.as_mut().poll(task).is_ready() {
                        return Poll::Ready(());
                    }
                    stopped.as_mut().poll(task)
                })
                .await;
            })
        };
        // bn-6vy: `CaptureChanged` on the event bus.
        let capture_watch = {
            let stop = capture_stop.receiver();
            let capture = watched_capture;
            let bus = bus.clone();
            cx.spawn(move |wcx| async move {
                crate::commands::proxy::watch_capture(&wcx, capture, bus, stop).await;
            })
        };
        let mut wait = shutdown.receiver();
        let stop_ctx = Arc::clone(&stop_ctx);
        let answer_within = serve_config.shutdown_grace / 2;
        let proxy_report = listener::serve_with_drain(
            &cx,
            bound.listener,
            Arc::new(Dispatcher),
            conn_ctx,
            serve_config,
            stats,
            async move { wait.wait().await },
            async move {
                // bn-1rux: before the connections are cancelled, a paused
                // request's client gets its `502`.
                let drained = answer_paused(&stop_ctx, answer_within).await;
                // M4 (notes/m4-layout.md): teardown steps before the
                // connections are cancelled, one slot per bone.
                // bn-1woy: end every running job (`stopped`), close job
                // listeners, write their rows.
                let mut sessions = 0;
                let ended = stop_ctx
                    .jobs
                    .shutdown_then("the engine is stopping", || {
                        // bn-1bpsq: `teapot browser` runs as a command, which
                        // the teardown ends only after the capture drain.
                        sessions = stop_ctx.browser.close_all();
                    });
                // Logged only now: the log may be on a disk that does not
                // answer, and nothing is sent any more.
                drained.log();
                if sessions > 0 {
                    tracing::info!(sessions, "browser sessions were closed with the engine");
                }
                if ended > 0 {
                    tracing::info!(jobs = ended, "running jobs were stopped with the engine");
                }

                // M6 (notes/m6-layout.md): teardown before listener cancellation.
                // bn-x7lj: Shared backend choice and native backend.
                // bn-1peh: Clearance store lifecycle.
                // bn-2f58: WebSocket intercept queue lifecycle.
                // bn-rii2: SOCKS listener lifecycle.
                // bn-1nh4: Native upstream HTTP/2 pool lifecycle.
                // bn-1mm9: Optional backend lifecycle, pending the product decision.
                // M6.5 (notes/m6-5-layout.md): teardown before listener cancellation.
                // bn-1wcr: close the setup listener and its connections.
                if let Some(addr) = stop_ctx.setup.close().await {
                    tracing::info!(listener = %addr, "the setup listener was closed with the engine");
                }
                // M5 (notes/m5-layout.md): teardown steps, one slot per bone.
                // bn-hga0: stop the passive follower (it resumes from its watermark).
                stop_ctx.passive.shutdown();
            },
        )
        .await;
        // The listener may also end by itself.
        watched_end.starter().arm();
        watched_end.step();
        bus.publish_engine(EngineEvent::ListenerDown(listen_addr));
        // bn-2de1: stop the site-map follower (it resumes from its watermark).
        // bn-1bpsq: after the connections, since it may wait for the disk.
        lua_ctx.discovery.shutdown();
        watched_end.step();
        // M3 (notes/m3-layout.md): the Lua states stop here, after the
        // connections and before capture drains, so hook tags and `t.store`
        // writes still reach the store. Steps: `crate::lua::Lua::stop`.
        // bn-2k43: it joins threads (up to about 3 s), so it runs on its own
        // thread and this task waits for it without holding a worker; the
        // order is the same: it has returned before capture drains.
        {
            let ctx = Arc::clone(&lua_ctx);
            crate::lua::stop_off_worker(&cx, move || ctx.lua.stop()).await;
        }
        watched_end.step();
        if let Some(linger) = linger {
            asupersync::time::sleep(cx.now(), linger).await;
        }

        // The engine caller joins the last started command mutation before
        // closing the session registry and the capture writer it may use.
        drop(command_worker);
        watched_end.step();
        // bn-wef0: the sessions' last changes are written while the writer
        // still runs (`crate::sessions::Sessions::stop`; nothing sends now).
        lua_ctx.sessions.sessions().stop();
        watched_end.step();
        // bn-2b6i8: a command writes its audit row once its handler has
        // returned, and `proxy stop` returns only after it has asked for this
        // end. The jobs, sends and browser sessions that a command may wait
        // for ended above, and so did the drain of `proxy stop
        // --forward-paused`.
        let missing = rows_handed_in(&cx, &lua_ctx.audited, rows_within).await;
        if !missing.is_empty() {
            crate::end_watch::say(move || {
                tracing::error!(
                    commands = missing.join(", "),
                    "commands still ran when the audit log closed: their rows are missing"
                );
            });
        }
        watched_end.step();
        // Connections are gone: drain the store writer before the socket goes,
        // so a client that asks for status until the end sees capture stop.
        capture_stop.request();
        if let Ok(mut handle) = capture_watch {
            let _ = handle.join(&cx).await;
        }
        let capture_error = teardown.shutdown_capture();
        watched_end.step();
        // bn-32s: the writer has finished, so every held event is out; end
        // the subscriptions so streaming commands finish before the socket.
        bus.close();
        gate_stop.request();
        if let Ok(mut handle) = gate_watch {
            let _ = handle.join(&cx).await;
        }
        // bn-e4pn: the server drains: requests in flight (a tail ending on
        // the closed bus) write their reply before any connection closes.
        control_stop.request();
        let control_error = match control {
            Ok(mut handle) => match handle.join(&cx).await {
                Ok(Ok(report)) => {
                    if report.cut_off > 0 {
                        tracing::warn!(
                            cut_off = report.cut_off,
                            "control connections still open at the drain deadline were closed"
                        );
                    }
                    None
                }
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
        let self_stop = match self_stop {
            Some(mut task) => task.join(&cx).await.ok().flatten(),
            None => None,
        };
        Ok(Stopped {
            proxy: proxy_report?,
            control_error,
            capture_error,
            self_stop,
            store_gone: None,
        })
    });
    end.step();
    let store_gone = store_shutdown.store_gone().map(str::to_owned);
    // The held store may have another database in it by now. Looked at once
    // more: a stop may come before the second look.
    let lost = store_gone.is_some() || matches!(store.look(), Ok(Some(_)));
    let result = result.map(|stopped| Stopped {
        store_gone,
        ..stopped
    });
    tracing::info!("engine stopped");
    // bn-mnt4: a detached engine that stops cleanly counts its own files
    // among the dead engines' and removes the older ones past the bound. Not
    // where the log does not answer: its directory would not either.
    if log_end.flush() {
        crate::obs::log::prune_after_stop(&env);
    }
    end.step();
    // The runtime stops before the lock is released: nothing of this engine
    // runs once another may start.
    drop(rt);
    end.step();
    // bn-3akz: nothing reserves any more; what no request used stays spent
    // in hallpass's ledger (it has no refund), so the project notes it for
    // the next engine (bn-isq4). Still under the engine lock (`control`).
    if !lost && let (Some(start), Some(unused)) = (&start_pass, stopping_allocator.unused_at_stop())
    {
        if unused > 0 {
            tracing::info!(
                unused,
                "request units drawn from the pass and never used are noted for the next engine of this project (hallpass has no refund)"
            );
        }
        // Where the pass is now: the next engine looks for it there (bn-v362f).
        let pass = stopping_gate
            .pass_place()
            .map_or_else(|_| start.path.clone(), |place| place.shown);
        if let Err(error) = crate::allocator::stranded::write(&own, &pass, &start.pass.id, unused) {
            tracing::warn!(%error, "the unused request units were not noted; they are lost, and `pass show` counts them as spent");
        }
    }
    drop(policy_marker);
    drop(store);
    // Before the lock goes: the next engine may write the same file.
    drop(log_end);
    drop(control);
    drop(end);
    result
}

/// The longest wait of an ending engine for the audit rows of the commands in
/// flight (bn-2b6i8). Nothing in flight, nothing to wait for.
const ROWS_WAIT: Duration = Duration::from_secs(5);

/// [`ROWS_WAIT`] under playpen, whose SIGKILL comes 3 s after its SIGTERM: the
/// connections may take half of that, and the writer needs the rest.
const ENFORCED_ROWS_WAIT: Duration = Duration::from_millis(500);

/// Refuses every further audited command and waits, at most `limit`, until
/// those in flight have handed in their rows. Returns the ones that have not.
async fn rows_handed_in(cx: &Cx, audited: &InFlight, limit: Duration) -> Vec<&'static str> {
    audited.close();
    let waiting = async {
        while !audited.commands().is_empty() {
            asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
        }
    };
    match asupersync::time::timeout(cx.now(), limit, waiting).await {
        Ok(()) => Vec::new(),
        Err(_) => audited.commands(),
    }
}

/// At shutdown, answer every paused flow and wait for admitted exchanges to
/// end, so late holds and their answers are covered as well. By default a
/// request gets `502` and a response goes on unchanged; an explicit forwarding
/// stop passes both unchanged. The wait is bounded by `limit` on the runtime's
/// timer, so a client that does not read, or an upstream that does not answer,
/// cannot hold the shutdown. Nor can the log: the requests are not cut yet, so
/// what it did is logged later ([`Drained::log`]).
async fn answer_paused(ctx: &EngineCtx, limit: Duration) -> Drained {
    let forward = ctx
        .shutdown
        .0
        .forward_paused
        .load(std::sync::atomic::Ordering::Acquire);
    let released = ctx
        .intercept
        .queue()
        .release_for_stop_with_forwarding(forward);
    let Some(cx) = Cx::current() else {
        ctx.shutdown
            .0
            .drain_result
            .store(2, std::sync::atomic::Ordering::Release);
        return Drained::default();
    };
    let waiting = async {
        let mut last = None;
        let mut line: Option<std::sync::mpsc::Receiver<()>> = None;
        loop {
            let active = ctx.intercept.queue().active_flows();
            // One line at a time: a log that does not answer gets no more.
            let written = line.as_ref().is_none_or(|line| {
                line.try_recv() == Err(std::sync::mpsc::TryRecvError::Disconnected)
            });
            if last != Some(active) && written {
                line = crate::end_watch::say_aside(move || {
                    tracing::info!(active, "shutdown waiting for active flows");
                });
                last = Some(active);
            }
            if active == 0 {
                break;
            }
            asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
        }
    };
    let timed_out = asupersync::time::timeout(cx.now(), limit, waiting)
        .await
        .is_err();
    ctx.shutdown.0.drain_result.store(
        if timed_out { 2 } else { 1 },
        std::sync::atomic::Ordering::Release,
    );
    Drained {
        released,
        timed_out,
    }
}

/// What [`answer_paused`] did.
#[derive(Default)]
struct Drained {
    released: usize,
    timed_out: bool,
}

impl Drained {
    fn log(&self) {
        let released = self.released;
        if self.timed_out {
            tracing::warn!(
                released,
                "active flows did not finish before the drain deadline"
            );
        }
    }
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
            // Before the log, which may be on a disk that does not answer; and
            // that must not keep the second signal from being seen (bn-1bpsq).
            shutdown.request();
            // Through the log (and, in the foreground, standard error): a
            // detached engine has no standard error to speak of (bn-mnt4).
            crate::end_watch::say(move || {
                tracing::info!(
                    signal = name,
                    "{name} received, shutting down (send it again to exit at once)"
                );
            });
        } else {
            crate::end_watch::say_last(move || {
                tracing::warn!(signal = name, "second signal, exiting now");
            });
            std::process::exit(FORCED_EXIT_STATUS);
        }
    }
}

#[cfg(test)]
mod instance_tests {
    use super::{chosen_instance, instance_id};
    use teapot_core::child::{DETACHED_ENV, INSTANCE_ENV};
    use teapot_core::dirs::Env;

    /// bn-2dth0: a detached engine takes the ID its starter chose, as the
    /// generator writes it. Anything else, or an engine that is not
    /// detached, makes its own.
    #[test]
    fn only_a_detached_engine_takes_a_well_formed_chosen_instance() {
        let id = instance_id().expect("an ID");
        let detached = |id: &str| Env::new().with(DETACHED_ENV, "1").with(INSTANCE_ENV, id);
        assert_eq!(chosen_instance(&detached(&id)), Some(id.clone()));
        assert_eq!(chosen_instance(&Env::new().with(INSTANCE_ENV, &id)), None);
        assert_eq!(chosen_instance(&Env::new().with(DETACHED_ENV, "1")), None);
        for bad in [
            String::new(),
            id[1..].to_owned(),
            format!("{id}0"),
            format!("{id}\n"),
            format!(" {}", &id[1..]),
            format!("{}g", &id[1..]),
            format!("{}A", &id[1..]),
        ] {
            assert_eq!(chosen_instance(&detached(&bad)), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod shutdown_choice_tests {
    use super::EngineShutdown;
    use std::sync::atomic::Ordering;

    #[test]
    fn first_shutdown_request_fixes_the_paused_flow_policy() {
        let ordinary = EngineShutdown::new();
        ordinary.request();
        ordinary.request_with_forwarding(true);
        assert!(!ordinary.0.forward_paused.load(Ordering::Acquire));

        let forwarding = EngineShutdown::new();
        forwarding.request_with_forwarding(true);
        forwarding.request();
        assert!(forwarding.0.forward_paused.load(Ordering::Acquire));
    }
}

#[cfg(test)]
mod audit_rows_tests {
    use super::*;
    use teapot_api::registry::{Client, ClientKind, NoItems, Registry, Request};
    use teapot_api::registry::{Command, CommandSpec, Example, Handler, NoArgs, Reply};

    struct Never;

    const EX: &[Example] = &[Example::new("Never ends", "teapot test never")];

    impl Command for Never {
        type Args = NoArgs;
        type Output = bool;
        const SPEC: CommandSpec = CommandSpec::new("test.never", "Never ends", "never")
            .mutating()
            .examples(EX)
            .workflow(EX);
    }

    impl Handler<()> for Never {
        async fn run((): &(), _: NoArgs) -> Result<Reply<bool>, CommandError> {
            std::future::pending().await
        }
    }

    /// bn-2b6i8: a command that does not end holds the engine's end only for
    /// the limit, and is named.
    #[test]
    fn a_command_that_never_ends_is_named_at_the_limit() {
        let audited = InFlight::default();
        let mut registry = Registry::new();
        registry.register::<Never>().expect("test.never");
        registry.set_in_flight(audited.clone());
        let request = Request::new(
            "test.never",
            serde_json::json!({}),
            Client::new(ClientKind::Cli),
            SystemClock::shared().now_utc(),
        );
        let mut items = NoItems;
        let mut never = pin!(registry.invoke(&(), &request, &mut items));
        let mut task = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(never.as_mut().poll(&mut task).is_pending());
        let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(1)
            .build()
            .expect("runtime");
        let missing = runtime.block_on(async {
            let cx = Cx::current().expect("context");
            rows_handed_in(&cx, &audited, Duration::from_millis(20)).await
        });
        assert_eq!(missing, ["test.never"]);
    }
}
