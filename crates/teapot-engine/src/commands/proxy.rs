//! `proxy start|stop|status`, `proxy capture resume` and `version` handlers:
//! start is idempotent.
//!
//! Owner: bn-6vy.
//!
//! # Where each command runs
//!
//! | Command | Engine running | No engine |
//! |---|---|---|
//! | `proxy start` | [`ProxyStart`] handler: the running instance, or a refusal when it runs with other settings | [`start`], in the CLI's own process: the engine runs there (or under playpen) |
//! | `proxy stop` | asks for the graceful shutdown; the CLI then waits ([`wait_gone`]) | "not running", exit 0 |
//! | `proxy status` | the engine and [`EngineCtx::health`] | "not running", exit 0 |
//! | `proxy capture resume` | [`EngineControl::resume`] | needs an engine (exit 2) |
//! | `version` | the engine's build and instance | the CLI's build |
//!
//! # Engine-side pieces
//!
//! - [`EngineControl`] owns the engine lock, the capture supervisor and the
//!   indexer for the engine's life, so `proxy capture resume` can reach
//!   `CaptureSupervisor::resume` with the lock and status can read the
//!   index backlog. `engine::run` builds it right after it takes the
//!   project and drops it last.
//! - [`watch_capture`] publishes `EngineEvent::CaptureChanged` on the event
//!   bus whenever the capture state changes.
//!
//! # `proxy start` without an engine ([`start`])
//!
//! `--detach` re-runs this binary with the same arguments in the
//! background (marked by [`DETACHED_ENV`]) and returns once the engine
//! answers on its socket. Its standard error is a transient capture of the
//! start-up, read for a failure and removed; the engine's log is its own file,
//! `<state>/logs/engine-<pid>-<nonce>.log`, written only by the one logger
//! ([`detach_log`], bn-mnt4). `proxy status` shows the path.
//! Otherwise [`launcher::decide`] chooses: under playpen, the launcher runs
//! this binary's same command line inside the sandbox, and this process
//! never opens the store; else the engine runs in this process until it
//! stops. A run that ended by the pass window's end exits 4
//! ([`window_end_exit`]).

use std::ffi::OsString;
use std::fs::File;
use std::future::{Future, poll_fn, ready};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt as _, FileExt as _, OpenOptionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{Child, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::{Duration, Instant};
use teapot_api::registry::{ArgClass, CommandLine, clipped_for_record};

use asupersync::Cx;
use asupersync::signal::ShutdownReceiver;
use asupersync::time::sleep;
use serde_json::Value;
use teapot_api::commands::proxy::{
    CaptureResumed, EngineInfo, ProxyCaptureResume, ProxyStart, ProxyStartArgs, ProxyStarted,
    ProxyStatus, ProxyStatusCommand, ProxyStop, ProxyStopArgs, ProxyStopped, StartState,
    StopSummary,
};
use teapot_api::commands::version::{AnsweredBy, BuildFeatures, Version, VersionInfo};
use teapot_api::registry::{
    Advice, AdviceLevel, AuditRecord, AuditSink as _, Client, ClientKind, Command as _,
    CommandError, CommandInfo, Confirmation, Destructive, Envelope, ErrorClass, Exit, Handler,
    Items, NoArgs, NoItems, Reply, StreamHandler,
};
use teapot_api::socket::client::{
    ClientConfig, Connection, RelayedHello, deadline_after, remaining_until,
};
use teapot_api::socket::dir::{ProjectKey, SocketPaths};
use teapot_api::socket::discovery::{
    Discovered, DiscoveryConfig, LockHolder, answering, discover, discover_relayed, discover_until,
};
use teapot_api::socket::protocol::{BUILD_VERSION, DirectoryId, Hello, reason};
use teapot_core::dirs::{self, Env};
use teapot_core::mode::Mode;
use teapot_store::budget::{CaptureState, CaptureSupervisor, ResumeError, ResumeReport};
use teapot_store::config::Config;
use teapot_store::config::hosts::Hosts;
use teapot_store::config::pass::Pass as PassConfig;
use teapot_store::config::proxy::{PortChoice, Proxy, ProxySettings};
use teapot_store::index::{
    IndexBatch, IndexReply, IndexSink, IndexStartError, IndexStatus, Indexer, IndexerConfig,
    SubmitError, WriterLoad,
};
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open;
use teapot_store::project::{ProjectDir, ProjectError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::projects::{EngineAudit, located};
use crate::capture::bus::{EngineEvent, EventBus};
use crate::clock::SystemClock;
use crate::enforce::launcher::{
    self, Choice, Decision, Launch, LaunchSpec, SystemProbe, Unenforced,
};
use crate::enforce::shutdown::{Enforced, PASS_WINDOW_ENDED, window_end_exit};
use crate::engine::{self, EngineCtx, EngineError, EngineOptions, Started};
use crate::obs::engine_logs;
use crate::obs::log::LogOptions;
use crate::policy_lock::{StartPolicy, pass_in_force};

// `DETACHED_ENV`: set in the environment of the background process `--detach`
// starts, which runs the engine in the foreground of its own process group.
// `TUI_STARTED_ENV`: internal marker propagated by a TUI-started detached
// engine. Both are defined in `teapot_store::child` with the other markers a
// child of an engine must not inherit (bn-3mc2).
pub use teapot_core::child::DETACHED_ENV;
pub use teapot_core::child::TUI_STARTED_ENV;

/// How long `--detach` waits for the background engine to answer, or to get on.
///
/// A hang guard: start-up takes well under a second, but for the upgrade of a
/// large project store. While the engine says that it gets on
/// ([`crate::start_watch`]), the time starts again (bn-38jzk).
pub const DETACH_TIMEOUT: Duration = Duration::from_secs(60);

/// How often the capture state is looked at for `CaptureChanged`.
pub const CAPTURE_WATCH_PERIOD: Duration = Duration::from_millis(250);

/// How often a waiting CLI looks again (engine gone, engine up).
const POLL: Duration = Duration::from_millis(25);

use crate::start_watch::PREFIX as START_LINE;

/// Most bytes of a failed background start's standard error read, and most
/// bytes of it shown ([`startup_tail`]).
pub const STDERR_TAIL: u64 = 8 * 1024;

/// Most bytes of a failed start's own refusal, the end of its standard error.
///
/// See [`startup_refusal`]. This bound is separate from [`STDERR_TAIL`]: the
/// display cap decides what is shown, never the verdict (bn-3mc2, review
/// cr-35e7m7).
pub const REFUSAL_BOUND: u64 = 64 * 1024;

// ---------------------------------------------------------------------------
// Engine control: lock, capture supervisor, indexer.

/// What the engine owns for its whole life and commands need to reach: the
/// engine lock, the capture supervisor and the indexer.
///
/// `engine::run` holds the only strong reference; [`EngineCtx`] holds a
/// weak one, so a context kept by a test or a slow client never keeps the
/// project locked after the engine stopped.
pub struct EngineControl {
    project: ProjectDir,
    indexer: Mutex<Option<Indexer>>,
    supervisor: Mutex<Option<CaptureSupervisor>>,
    // Declared last: dropped after the indexer and the supervisor, whose
    // connections need it.
    lock: EngineLock,
}

impl std::fmt::Debug for EngineControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineControl")
            .field("project", &self.project.root())
            .finish_non_exhaustive()
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl EngineControl {
    /// Control of `project` under the held `lock`.
    #[must_use]
    pub const fn new(project: ProjectDir, lock: EngineLock) -> Self {
        Self {
            project,
            indexer: Mutex::new(None),
            supervisor: Mutex::new(None),
            lock,
        }
    }

    /// The engine lock, for start-up steps that need it.
    #[must_use]
    pub const fn lock(&self) -> &EngineLock {
        &self.lock
    }

    /// Takes ownership of the started supervisor.
    pub fn adopt_capture(&self, supervisor: CaptureSupervisor) {
        *locked(&self.supervisor) = Some(supervisor);
    }

    /// Starts the full-text indexer (bn-2r0) unless one runs. Its batches go
    /// to whichever store writer is current, so it survives a resume.
    ///
    /// # Errors
    ///
    /// [`IndexStartError`]; the engine runs on without search indexing.
    pub fn start_indexer(&self) -> Result<(), IndexStartError> {
        let Some(capture) = locked(&self.supervisor)
            .as_ref()
            .map(CaptureSupervisor::handle)
        else {
            return Ok(());
        };
        let mut slot = locked(&self.indexer);
        if slot.is_none() {
            *slot = Some(Indexer::start(
                &self.project,
                &self.lock,
                CurrentWriter(capture),
                IndexerConfig::default(),
            )?);
        }
        drop(slot);
        Ok(())
    }

    /// The indexer's numbers, while it runs.
    #[must_use]
    pub fn index_status(&self) -> Option<IndexStatus> {
        locked(&self.indexer).as_ref().map(Indexer::status)
    }

    /// `proxy capture resume`: `CaptureSupervisor::resume` under the lock.
    ///
    /// # Errors
    ///
    /// [`ResumeError`]; `NotFailed("stopped")` once the engine is shutting
    /// down.
    pub fn resume(&self) -> Result<ResumeReport, ResumeError> {
        locked(&self.supervisor)
            .as_ref()
            .map_or(Err(ResumeError::NotFailed("stopped")), |s| {
                s.resume(&self.lock)
            })
    }

    /// Stops the indexer, then drains and stops the store writer. Returns
    /// the writer's error, if it had failed.
    pub fn shutdown_capture(&self) -> Option<String> {
        let indexer = locked(&self.indexer).take();
        if let Some(indexer) = indexer {
            indexer.shutdown();
        }
        let supervisor = locked(&self.supervisor).take()?;
        match supervisor.shutdown() {
            Ok(_) => None,
            Err(e) => {
                tracing::error!(error = %e, "the store writer had failed");
                Some(e.to_string())
            }
        }
    }
}

/// The indexer's sink: the current store writer, looked up per batch.
struct CurrentWriter(teapot_store::budget::CaptureHandle);

impl IndexSink for CurrentWriter {
    fn submit(
        &self,
        batch: IndexBatch,
    ) -> Result<std::sync::mpsc::Receiver<IndexReply>, SubmitError> {
        self.0
            .audit_sender()
            .ok_or(SubmitError::WriterGone)?
            .submit(batch)
    }

    fn writer_load(&self) -> WriterLoad {
        self.0
            .audit_sender()
            .map_or(WriterLoad::Idle, |s| s.writer_load())
    }
}

/// The `CaptureChanged` event for a capture state.
fn capture_event(state: &CaptureState) -> EngineEvent {
    EngineEvent::CaptureChanged {
        capturing: matches!(state, CaptureState::Capturing),
        reason: state.failure().map(|f| f.reason.code().to_owned()),
    }
}

/// Publishes `EngineEvent::CaptureChanged` whenever the capture state seen
/// every [`CAPTURE_WATCH_PERIOD`] differs from the last one. Ends when `stop`
/// completes or the task is cancelled.
pub async fn watch_capture(
    cx: &Cx,
    capture: teapot_store::budget::CaptureHandle,
    bus: EventBus,
    mut stop: ShutdownReceiver,
) {
    // Capture is on at start, as far as subscribers know: a supervisor that
    // started failed is announced at the first look.
    let mut last = CaptureState::Capturing;
    let mut stopped = pin!(async move { stop.wait().await });
    loop {
        let mut tick = pin!(sleep(cx.now(), CAPTURE_WATCH_PERIOD));
        let done = poll_fn(|task| {
            if stopped.as_mut().poll(task).is_ready() {
                return Poll::Ready(true);
            }
            tick.as_mut().poll(task).map(|()| false)
        })
        .await;
        if done || cx.is_cancel_requested() {
            return;
        }
        let now = capture.state();
        // Same state and same reason: nothing to say.
        if now.as_str() != last.as_str()
            || now.failure().map(|f| f.reason.code()) != last.failure().map(|f| f.reason.code())
        {
            tracing::info!(state = now.as_str(), "capture state changed");
            bus.publish_engine(capture_event(&now));
            last = now;
        }
    }
}

/// Applies `--listen` to the `[proxy]` settings: the address and exactly
/// that port.
#[must_use]
pub const fn apply_listen(mut proxy: ProxySettings, listen: Option<SocketAddr>) -> ProxySettings {
    if let Some(addr) = listen {
        proxy.address = addr.ip();
        proxy.port = PortChoice::Exact(addr.port());
    }
    proxy
}

/// Applies `--mode` to the `[proxy]` settings: the flag, when given, over
/// `[proxy] mode` (bn-ouw4).
#[must_use]
pub fn apply_mode(mut proxy: ProxySettings, mode: Option<Mode>) -> ProxySettings {
    if let Some(mode) = mode {
        proxy.mode = mode;
    }
    proxy
}

/// `--mode` as a mode: a usage error that lists the valid forms.
fn parse_mode(text: &str) -> Result<Mode, CommandError> {
    text.parse::<Mode>().map_err(|e| {
        CommandError::usage("invalid-mode", format!("--mode: {e}"))
            .with_fix("teapot proxy start --mode regular")
    })
}

/// A valid mode that nothing serves yet, as a usage error with the fix.
fn mode_not_built(error: &crate::modes::ModeNotBuilt) -> CommandError {
    CommandError::usage("mode-not-built", error.to_string())
        .with_fix("teapot proxy start --mode regular")
}

/// Refuses a mode nothing serves yet before anything starts (and before
/// `--detach` forks), so the refusal is this command's own. The mode is
/// `--mode`, else `[proxy] mode`; a config that does not load is left to the
/// start itself to report.
fn refuse_unserved_mode(dir: &ProjectDir, flag: Option<Mode>) -> Result<Mode, CommandError> {
    // A config that does not load (a `[proxy]` value that is wrong included)
    // stops the start whichever way it is reached, so say so here, as the
    // usage error the foreground start gives, not as a background engine
    // that exited.
    let configured = match Config::load(&dir.config_path()) {
        Ok(config) => match config.section::<Proxy>() {
            Ok(proxy) => proxy.settings().map_err(config_error)?.mode,
            Err(_) => Mode::Regular,
        },
        Err(e) => return Err(config_error(e)),
    };
    let mode = flag.unwrap_or(configured);
    crate::modes::require_built(&mode).map_err(|e| mode_not_built(&e))?;
    Ok(mode)
}

/// bn-arg6: `--keep-host` means something only in reverse mode; anywhere
/// else it is refused rather than ignored.
fn refuse_stray_keep_host(keep_host: bool, mode: &Mode) -> Result<(), CommandError> {
    if keep_host && !matches!(mode, Mode::Reverse { .. }) {
        return Err(CommandError::usage(
            "keep-host-without-reverse",
            format!(
                "--keep-host applies only to reverse mode, and this engine would run in {} mode",
                mode.word()
            ),
        )
        .with_fix("teapot proxy start --mode reverse:https://app.example.test --keep-host"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Engine-side handlers.

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .unwrap_or_else(|_| at.unix_timestamp().to_string())
}

/// The running engine as commands show it.
#[must_use]
pub fn engine_info(ctx: &EngineCtx) -> EngineInfo {
    let lock = ctx.policy.status(pass_in_force(&ctx.gate));
    EngineInfo {
        instance: ctx.instance.clone(),
        pid: std::process::id(),
        project_id: ctx.project_id.to_string(),
        project: ctx.project.root().display().to_string(),
        listener: ctx.listener.to_string(),
        control_socket: ctx.control_socket.display().to_string(),
        started_at: rfc3339(ctx.started_at),
        policy_locked: lock.locked,
        enforced: ctx.enforced,
        pass: lock.pass_path,
        started_by: if ctx.started_by_tui { "tui" } else { "cli" }.to_owned(),
        build: BUILD_VERSION.to_owned(),
        mode: ctx.mode.to_string(),
        socks5: ctx.socks.url(ctx.listener),
    }
}

/// What a second `proxy start` asked for that the running engine does not
/// have, one phrase each.
fn conflicts(ctx: &EngineCtx, info: &EngineInfo, args: &ProxyStartArgs) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(listen) = &args.listen {
        match listen.parse::<SocketAddr>() {
            Ok(want)
                if want == ctx.listener || (want.port() == 0 && want.ip() == ctx.listener.ip()) => {
            }
            _ => out.push(format!(
                "--listen {listen} (it listens on {})",
                ctx.listener
            )),
        }
    }
    if let Some(text) = &args.mode {
        // A mode that does not parse cannot be the running one.
        if text.parse::<Mode>().map_or(true, |want| want != ctx.mode) {
            out.push(format!("--mode {text} (it runs in {} mode)", ctx.mode));
        }
    }
    if let Some(pass) = &args.pass {
        let same = info
            .pass
            .as_deref()
            .is_some_and(|p| Path::new(p) == Path::new(pass));
        if !same {
            out.push(format!(
                "--pass {pass} (it runs with {})",
                info.pass.as_deref().unwrap_or("no pass")
            ));
        }
    }
    match args.enforce {
        Some(true) if !info.enforced => out.push("--enforce (it is not under playpen)".to_owned()),
        Some(false) if info.enforced => {
            out.push("--no-enforce (it runs under playpen)".to_owned());
        }
        _ => {}
    }
    if args.lock_policy && !info.policy_locked {
        out.push("--lock-policy (its policy is not locked)".to_owned());
    }
    if args.allow_eval && !ctx.policy.status(None).allow_eval {
        out.push("--allow-eval (it was started without it)".to_owned());
    }
    out
}

impl StreamHandler<EngineCtx> for ProxyStart {
    fn run(
        ctx: &EngineCtx,
        args: ProxyStartArgs,
        _items: Items<'_, EngineInfo>,
    ) -> impl Future<Output = Result<Reply<ProxyStarted>, CommandError>> + Send {
        let info = engine_info(ctx);
        let differ = conflicts(ctx, &info, &args);
        ready(if differ.is_empty() {
            Ok(Reply::new(ProxyStarted {
                state: StartState::AlreadyRunning,
                engine: Some(info),
                stopped: None,
            })
            .next("teapot proxy status"))
        } else {
            Err(CommandError::system(
                "engine-running",
                format!(
                    "an engine (pid {}, instance {}) already runs for this project with other settings: {}",
                    info.pid,
                    info.instance,
                    differ.join("; ")
                ),
            )
            .with_fix("teapot proxy stop, then teapot proxy start with the settings wanted"))
        })
    }
}

impl Handler<EngineCtx> for ProxyStop {
    async fn run(
        ctx: &EngineCtx,
        args: ProxyStopArgs,
    ) -> Result<Reply<ProxyStopped>, CommandError> {
        ctx.shutdown.request_with_forwarding(args.forward_paused);
        // After it, and bounded: the log may be on a disk that does not
        // answer (bn-1bpsq).
        crate::end_watch::say(|| tracing::info!("shutdown asked for by proxy stop"));
        if args.forward_paused {
            let cx = Cx::current().ok_or_else(|| {
                CommandError::system(
                    "shutdown-drain-failed",
                    "no runtime context to wait for paused flows",
                )
            })?;
            if !ctx.shutdown.forwarding_drained(&cx).await {
                return Err(CommandError::system(
                    "shutdown-drain-failed",
                    "the engine could not finish forwarding all active flows before shutdown; see the engine log",
                ));
            }
        }
        Ok(Reply::new(ProxyStopped {
            was_running: true,
            instance: Some(ctx.instance.clone()),
            pid: Some(std::process::id()),
            stopped: false,
        }))
    }
}

impl Handler<EngineCtx> for ProxyStatusCommand {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<ProxyStatus>, CommandError>> + Send {
        let health = ctx.health();
        let mut reply = Reply::new(ProxyStatus {
            running: true,
            project: ctx.project.root().display().to_string(),
            engine: Some(engine_info(ctx)),
            // bn-3akz: never left out while the engine runs.
            health: Some(serde_json::to_value(&health).unwrap_or_else(|error| {
                tracing::warn!(%error, "the health snapshot did not serialize");
                serde_json::json!({ "unavailable": error.to_string() })
            })),
            // bn-1wcr: whether `proxy setup` serves, where and until when.
            setup: Some(super::proxy_setup::status(ctx)),
        });
        // bn-3k31k: no findings yet is not no findings.
        let passive = ctx.passive.status();
        for advice in [
            crate::checks::passive::waiting_advice(passive.waiting, true),
            crate::checks::passive::judged_open_advice(passive.judged_open),
        ]
        .into_iter()
        .flatten()
        {
            reply = reply.advise(advice);
        }
        if let Some(w) = health.capture.writer.as_ref().filter(|w| w.wal_over_cap()) {
            // bn-1ppn: only a reader holding an old snapshot keeps it there.
            reply = reply.advise(Advice::new(
                AdviceLevel::Warn,
                crate::obs::status::WAL_OVER_CAP,
                format!(
                    "the store's WAL is {} bytes, past its cap of {}: a reader of the \
                     project holds an old snapshot; it shrinks at the first commit after \
                     that reader ends",
                    w.wal_bytes, w.wal_cap_bytes
                ),
            ));
        }
        // bn-zir9: a host passed through by itself, or a host kept
        // intercepted though its client rejects the certificate (in scope, or
        // `proxy.auto-passthrough` off), is said in words, with its command.
        for advice in ctx.interception.passthrough().advice(&[
            crate::passthrough::SWITCHED_CODE,
            crate::passthrough::IN_SCOPE_CODE,
            crate::passthrough::AUTO_OFF_CODE,
        ]) {
            reply = reply.advise(advice);
        }
        if let Some(failure) = ctx.capture.state().failure() {
            reply = reply
                .advise(Advice::new(
                    AdviceLevel::Warn,
                    "capture-failed",
                    format!("capture has stopped: {}", failure.reason),
                ))
                .next("teapot proxy capture resume");
        }
        ready(Ok(reply))
    }
}

fn resume_error(error: &ResumeError) -> CommandError {
    let message = error.to_string();
    match error {
        ResumeError::NotFailed(_) => {
            CommandError::usage("capture-not-failed", message).with_fix("teapot proxy status")
        }
        ResumeError::Busy => {
            CommandError::system("resume-running", message).with_fix("teapot proxy status")
        }
        ResumeError::StillExhausted(_) => CommandError::system("capture-still-exhausted", message)
            .with_fix(
                "free space on the store's disk, or raise [budget] (teapot config set budget.max-store-mib N), then teapot proxy capture resume",
            ),
        ResumeError::Probe(_) => {
            CommandError::system("disk-probe-failed", message).with_fix("teapot doctor")
        }
        ResumeError::Recovery(_) | ResumeError::Start(_) => {
            CommandError::system("resume-failed", message).with_fix("teapot doctor")
        }
    }
}

impl Handler<EngineCtx> for ProxyCaptureResume {
    async fn run(ctx: &EngineCtx, _args: NoArgs) -> Result<Reply<CaptureResumed>, CommandError> {
        let report = ctx
            .run_mutation(|ctx| {
                let control = ctx
                    .control
                    .upgrade()
                    .ok_or_else(|| resume_error(&ResumeError::NotFailed("stopped")))?;
                let report = control.resume().map_err(|e| resume_error(&e))?;
                ctx.bus.publish_engine(capture_event(&ctx.capture.state()));
                Ok(report)
            })
            .await?;
        tracing::info!(cleared = report.cleared.reason.code(), "capture resumed");
        Ok(Reply::new(CaptureResumed {
            cleared: report.cleared.reason.code().to_owned(),
            cleared_text: report.cleared.reason.to_string(),
            since: rfc3339(report.cleared.since),
            store_bytes: report.usage.store_bytes,
            free_bytes: report.usage.free_bytes,
            last_flow_id: report.last_flow_id,
        })
        .next("teapot proxy status"))
    }
}

const BUILD_FEATURES: BuildFeatures = BuildFeatures {
    impersonate: cfg!(feature = "impersonate"),
};

impl Handler<EngineCtx> for Version {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<VersionInfo>, CommandError>> + Send {
        let mut info = VersionInfo::this_build(AnsweredBy::Engine, BUILD_FEATURES);
        info.engine = Some(engine_info(ctx));
        ready(Ok(Reply::new(info)))
    }
}

// ---------------------------------------------------------------------------
// Offline handlers: no engine runs.

impl Handler<Offline> for ProxyStatusCommand {
    fn run(
        ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<ProxyStatus>, CommandError>> + Send {
        ready(located(ctx).map(|found| {
            Reply::new(ProxyStatus {
                running: false,
                project: found.dir.root().display().to_string(),
                engine: None,
                health: None,
                setup: None,
            })
            .next("teapot proxy start")
        }))
    }
}

impl Handler<Offline> for ProxyStop {
    fn run(
        _ctx: &Offline,
        _args: ProxyStopArgs,
    ) -> impl Future<Output = Result<Reply<ProxyStopped>, CommandError>> + Send {
        ready(Ok(Reply::new(ProxyStopped {
            was_running: false,
            instance: None,
            pid: None,
            stopped: true,
        })
        .advise(Advice::new(
            AdviceLevel::Info,
            "not-running",
            "no engine runs for this project; nothing to stop",
        ))))
    }
}

impl Handler<Offline> for Version {
    fn run(
        _ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<VersionInfo>, CommandError>> + Send {
        ready(Ok(Reply::new(VersionInfo::this_build(
            AnsweredBy::Cli,
            BUILD_FEATURES,
        ))))
    }
}

// ---------------------------------------------------------------------------
// Finding a running engine (the CLI side).

/// A running engine, connected and checked.
#[derive(Debug)]
pub struct FoundEngine {
    /// The handshaken connection.
    pub connection: Connection,
    /// Who holds the engine lock.
    pub holder: LockHolder,
    /// The control socket.
    pub socket: PathBuf,
}

/// The engine lock cannot be read (exit 2); bn-3czy: also `engine pipe`'s.
#[must_use]
pub fn lock_unreadable(e: &LockError) -> CommandError {
    let error = CommandError::system(
        "lock-unreadable",
        format!("cannot tell whether an engine runs: {e}"),
    );
    match e {
        // `doctor` fails the same way there.
        LockError::Io { path, source } if source.kind() == std::io::ErrorKind::PermissionDenied => {
            error.with_fix(CommandLine::with_classed(
                "check the permissions of {}",
                &[(ArgClass::Filter, &path.display())],
            ))
        }
        _ => error.with_fix("teapot doctor"),
    }
}

/// The project ID of a project whose engine runs, read from its database.
/// While the engine is still creating or migrating it, the read fails;
/// `None` then.
fn project_key(dir: &ProjectDir, bounded: bool) -> Option<ProjectKey> {
    let conn = if bounded {
        open::open_read_now(dir)
    } else {
        open::open_read(dir)
    }
    .ok()?;
    let id = open::project_id(&conn).ok()?;
    ProjectKey::parse(&id.to_string()).ok()
}

/// Who holds the project `dir`; `None` when nobody does.
///
/// The one place that decides that no engine runs (bn-3n727). The lock file
/// can be deleted or replaced while its engine runs, so when it names nobody
/// the lock on the project directory is asked too. When that is held, the
/// engine that answers on the project's control socket and holds this very
/// directory (not a copy with the same ID) is the holder. A
/// project held only for a moment, or by an engine that is still starting,
/// gets `config.start_grace`.
///
/// # Errors
///
/// `lock-unreadable`; `project-held` when something holds the project and no
/// engine of it answers. That is never "not running".
pub fn project_holder(
    dir: &ProjectDir,
    env: &Env,
    config: &DiscoveryConfig,
    deadline: Option<Instant>,
) -> Result<Option<LockHolder>, CommandError> {
    let retry_until = deadline_after(config.start_grace);
    let retry_until = deadline.map_or(retry_until, |bound| bound.min(retry_until));
    loop {
        if let Some(holder) = holder_now(dir, None).map_err(|e| lock_unreadable(&e))? {
            return Ok(Some(holder));
        }
        if !dir.root_held().map_err(|e| lock_unreadable(&e))? {
            return Ok(None);
        }
        let until = deadline.unwrap_or_else(|| deadline_after(config.client.handshake_timeout));
        let why = match answering_engine(dir, env, config, until) {
            Ok(holder) => return Ok(Some(holder)),
            Err(why) => why,
        };
        let remaining = remaining_until(retry_until);
        if remaining.is_zero() {
            return Err(project_held(dir, &why));
        }
        std::thread::sleep(config.retry.min(remaining));
    }
}

/// Who holds `dir` now. `seen` is who [`project_holder`] found: it still
/// does while the project directory is locked and the lock file names nobody.
///
/// # Errors
///
/// A lock cannot be read.
pub fn holder_now(
    dir: &ProjectDir,
    seen: Option<&LockHolder>,
) -> Result<Option<LockHolder>, LockError> {
    if let Some(holder) = EngineLock::holder(&dir.lock_path())? {
        return Ok(Some(LockHolder {
            pid: holder.pid,
            instance: holder.instance,
        }));
    }
    match seen {
        Some(seen) if dir.root_held()? => Ok(Some(seen.clone())),
        _ => Ok(None),
    }
}

/// What to say when `holder` is a command at work on the project, not an
/// engine (bn-292ew).
pub(super) fn busy_with(dir: &ProjectDir, holder: &LockHolder) -> Option<CommandError> {
    let holder = teapot_store::lock::Holder {
        pid: holder.pid,
        instance: holder.instance.clone(),
    };
    holder.command()?;
    Some(super::projects::lock_error(&LockError::Held {
        path: dir.lock_path(),
        holder: Some(holder),
    }))
}

fn answering_engine(
    dir: &ProjectDir,
    env: &Env,
    config: &DiscoveryConfig,
    deadline: Instant,
) -> Result<LockHolder, CommandError> {
    let key = project_key(dir, true).ok_or_else(|| {
        CommandError::system(
            reason::ENGINE_UNREACHABLE,
            format!(
                "its project ID cannot be read from {}",
                dir.db_path().display()
            ),
        )
    })?;
    let root = std::fs::metadata(dir.root()).map_err(|e| {
        CommandError::system(
            reason::ENGINE_UNREACHABLE,
            format!("the directory cannot be read: {e}"),
        )
    })?;
    answering(
        &socket_paths(env, &key)?,
        &key,
        DirectoryId::from(&root),
        &config.client,
        deadline,
    )
}

fn socket_paths(env: &Env, key: &ProjectKey) -> Result<SocketPaths, CommandError> {
    let runtime = dirs::runtime_dir(env).map_err(|e| {
        CommandError::system("runtime-dir-unknown", e.to_string())
            .with_fix("set XDG_RUNTIME_DIR to your runtime directory")
    })?;
    Ok(SocketPaths::new(&runtime, key)?)
}

/// Something holds `dir`, and `why` no engine could be reached. The holder
/// need not be an engine: any program can lock a directory.
fn project_held(dir: &ProjectDir, why: &CommandError) -> CommandError {
    CommandError::system(
        "project-held",
        format!(
            "something holds this project and cannot be reached, so nothing was stopped or changed: the directory {} is locked, as a running engine locks it, but its lock file {} names no engine, and {}",
            dir.root().display(),
            dir.lock_path().display(),
            why.message(),
        ),
    )
    .with_note(
        "find the process that has the directory open, check what it is, and stop it if it is a teapot engine",
    )
    .with_fix(CommandLine::with_classed(
        "lsof {}",
        &[(ArgClass::Filter, &dir.root().display())],
    ))
}

/// Finds and connects to the engine running for `dir`; `None` when none
/// runs.
///
/// No engine holds the lock: `None` without opening anything. An engine
/// holds it: the project ID is read from the database (the engine has it
/// open already, so this creates no file), the socket path derived from
/// it, and the engine that answers checked against the lock
/// (`teapot_api::socket::discovery`). An engine that holds the lock but
/// cannot be reached within `config.start_grace` is an error (exit 2),
/// never `None`.
///
/// # Errors
///
/// Exit 2 when the lock cannot be read, the runtime directory is unknown, or
/// the engine is busy, unreachable or not the one the lock names.
pub fn find_engine(
    dir: &ProjectDir,
    env: &Env,
    config: &DiscoveryConfig,
) -> Result<Option<FoundEngine>, CommandError> {
    find_engine_inner(dir, env, config, Reach::Unbounded)
}

/// bn-3czy: [`find_engine`] for `teapot engine pipe`: the handshake sends
/// the piped client's own `hello` unchanged; the engine that answers is
/// checked against the project and its lock as for any client.
///
/// # Errors
/// As [`find_engine`].
pub fn find_engine_relayed(
    dir: &ProjectDir,
    env: &Env,
    config: &DiscoveryConfig,
    hello: &RelayedHello,
) -> Result<Option<FoundEngine>, CommandError> {
    find_engine_inner(dir, env, config, Reach::Relayed(hello))
}

/// Discover the engine without spending more than the remaining startup time.
///
/// # Errors
/// As [`find_engine`], including when the deadline elapsed.
pub fn find_engine_until(
    dir: &ProjectDir,
    env: &Env,
    config: &DiscoveryConfig,
    deadline: Instant,
) -> Result<Option<FoundEngine>, CommandError> {
    find_engine_inner(dir, env, config, Reach::Until(deadline))
}

/// How [`find_engine_inner`] connects.
#[derive(Clone, Copy)]
enum Reach<'a> {
    /// As this CLI, with the discovery configuration's own timeouts.
    Unbounded,
    /// As this CLI, within a deadline.
    Until(Instant),
    /// With a relayed client's hello (bn-3czy).
    Relayed(&'a RelayedHello),
}

fn find_engine_inner(
    dir: &ProjectDir,
    env: &Env,
    config: &DiscoveryConfig,
    reach: Reach<'_>,
) -> Result<Option<FoundEngine>, CommandError> {
    let deadline = match reach {
        Reach::Until(until) => Some(until),
        Reach::Unbounded | Reach::Relayed(_) => None,
    };
    let Some(seen) = project_holder(dir, env, config, deadline)? else {
        return Ok(None);
    };
    let probe = || holder_now(dir, Some(&seen));
    let retry_until = deadline_after(config.start_grace);
    let retry_until = deadline.map_or(retry_until, |bound| bound.min(retry_until));
    // bn-292ew: a command at work with no engine: there is no socket to find.
    while let Some(holder) = probe().map_err(|e| lock_unreadable(&e))? {
        let Some(busy) = busy_with(dir, &holder) else {
            break;
        };
        let remaining = remaining_until(retry_until);
        if remaining.is_zero() {
            return Err(busy);
        }
        std::thread::sleep(config.retry.min(remaining));
    }
    let key = loop {
        let Some(holder) = probe().map_err(|e| lock_unreadable(&e))? else {
            return Ok(None);
        };
        if let Some(key) = project_key(dir, deadline.is_some()) {
            break key;
        }
        let remaining = remaining_until(retry_until);
        if remaining.is_zero() {
            let pid = holder.pid;
            let message = match upgrading(dir) {
                Some((from, to)) => format!(
                    "an engine (pid {pid}) is starting: it upgrades the project store from schema {from} to {to}, which can take minutes for a large project, and answers when it is done"
                ),
                None => format!(
                    "an engine (pid {pid}, instance {}) holds this project, but its project ID cannot be read yet",
                    holder.instance
                ),
            };
            return Err(
                CommandError::system("engine-unreachable", message).with_fix("teapot proxy status")
            );
        }
        std::thread::sleep(config.retry.min(remaining));
    };
    let paths = socket_paths(env, &key)?;
    let discovered = match reach {
        Reach::Unbounded => discover(&paths, &key, ClientKind::Cli, probe, config),
        Reach::Until(until) => discover_until(&paths, &key, ClientKind::Cli, probe, config, until),
        Reach::Relayed(hello) => discover_relayed(&paths, &key, hello, probe, config),
    }?;
    match discovered {
        Discovered::NotRunning { .. } => Ok(None),
        Discovered::Running(connection) => {
            let welcome = connection.welcome();
            let holder = LockHolder {
                pid: welcome.pid,
                instance: welcome.instance.clone(),
            };
            Ok(Some(FoundEngine {
                connection: *connection,
                holder,
                socket: paths.socket().to_owned(),
            }))
        }
    }
}

/// Waits until the engine `instance` is gone from `dir`: it no longer holds
/// the engine lock, which its graceful shutdown releases last (after its
/// socket is removed).
///
/// Its lock file may be gone while it runs (bn-3n727), so the lock on the
/// project directory must be free too.
///
/// Only a probe that says the lock is free (`Ok(None)`), or held by another
/// instance, means gone. Any probe error (a record that cannot be read, an
/// I/O error) is "not known to be free": it keeps waiting (bn-3t691).
///
/// # Errors
///
/// `Err` when the engine was still there after `timeout`: the last probe
/// error as text, or an empty text when the lock was held by the engine.
pub fn wait_gone(dir: &ProjectDir, instance: &str, timeout: Duration) -> Result<(), String> {
    let seen = LockHolder {
        pid: 0,
        instance: instance.to_owned(),
    };
    wait_gone_by(|| holder_now(dir, Some(&seen)), instance, timeout)
}

/// [`wait_gone`] over `probe` (a test gives it errors).
fn wait_gone_by(
    mut probe: impl FnMut() -> Result<Option<LockHolder>, LockError>,
    instance: &str,
    timeout: Duration,
) -> Result<(), String> {
    let clock = SystemClock::shared();
    let began = clock.monotonic();
    loop {
        let why = match probe() {
            Ok(None) => return Ok(()),
            Ok(Some(h)) if h.instance != instance => return Ok(()),
            Ok(Some(_)) => String::new(),
            Err(e) => e.to_string(),
        };
        if clock.monotonic().saturating_sub(began) >= timeout {
            return Err(why);
        }
        std::thread::sleep(POLL);
    }
}

/// `proxy stop` after the engine accepted it: waits for the engine to be
/// gone and completes the result.
///
/// # Errors
///
/// Exit 2 (`engine-stop-timeout`) when it is still there after the
/// timeout, with the command that ends it.
pub fn finish_stop(
    dir: &ProjectDir,
    found: &FoundEngine,
    args: &Value,
    envelope: Envelope,
) -> Result<Envelope, CommandError> {
    let timeout = serde_json::from_value::<ProxyStopArgs>(args.clone()).map_or(
        teapot_api::commands::proxy::DEFAULT_STOP_TIMEOUT_SECS,
        |a| a.timeout,
    );
    finish_stop_until(dir, found, stop_deadline(timeout), timeout, envelope)
}

/// Absolute deadline shared by the control RPC and engine-exit wait.
#[must_use]
pub fn stop_deadline(timeout: u64) -> std::time::Instant {
    teapot_api::socket::client::deadline_after(Duration::from_secs(timeout))
}

/// The most of a stop's time kept for asking the engine whether it is ending.
const ENDING_ASK: Duration = Duration::from_secs(2);

/// Whether the engine itself says, by `deadline`, that it is ending and sends
/// nothing more (bn-1bpsq). No answer is a no.
fn says_it_is_ending(found: &FoundEngine, deadline: Instant) -> bool {
    let hello = Hello::new(ClientKind::Cli, None);
    let config = ClientConfig::default();
    Connection::connect_until(&found.socket, &hello, &config, deadline).is_ok_and(|mut engine| {
        engine.welcome().instance == found.holder.instance
            && engine
                .call_until(
                    "proxy.status",
                    &serde_json::json!({}),
                    Confirmation::None,
                    &mut NoItems,
                    deadline,
                )
                .is_ok_and(|status| {
                    status.value.pointer("/health/stop/ending") == Some(&Value::Bool(true))
                })
    })
}

/// The answer to `proxy stop`. An engine so far into its end that it takes no
/// command any more is stopping, which is what was asked for (bn-2b6i8): the
/// caller waits for it as after any other stop.
///
/// # Errors
///
/// Every other error of `answer`.
pub fn stop_answer(
    answer: Result<Envelope, CommandError>,
    instance: &str,
) -> Result<Envelope, CommandError> {
    match answer {
        Err(error) if error.reason() == reason::ENGINE_STOPPING => Ok(Envelope {
            key: ProxyStop::SPEC.collection.into(),
            value: serde_json::json!(ProxyStopped {
                was_running: true,
                instance: Some(instance.to_owned()),
                pid: None,
                stopped: false,
            }),
            advice: Vec::new(),
            exit: Exit::Success,
        }),
        answer => answer,
    }
}

/// Complete a stop against the same deadline used for its control RPC.
///
/// The last third of the time left, at most [`ENDING_ASK`], is kept for asking
/// an engine that is still there whether it is ending, so the answer is in the
/// error and the deadline holds.
///
/// # Errors
///
/// Returns `engine-stop-timeout` if the selected engine still holds its lock
/// when the shared deadline expires.
pub fn finish_stop_until(
    dir: &ProjectDir,
    found: &FoundEngine,
    deadline: std::time::Instant,
    timeout: u64,
    mut envelope: Envelope,
) -> Result<Envelope, CommandError> {
    let gone = |within| wait_gone(dir, &found.holder.instance, within);
    let left = remaining_until(deadline);
    let ask = (left / 3).min(ENDING_ASK);
    let mut ending = false;
    let waited = gone(left.saturating_sub(ask)).or_else(|why| {
        if ask.is_zero() {
            return Err(why);
        }
        ending = says_it_is_ending(found, deadline);
        gone(remaining_until(deadline))
    });
    if let Err(why) = waited {
        return Err(CommandError::system(
            "engine-stop-timeout",
            format!(
                "the engine (pid {}) accepted the stop but was still running after {timeout} s{}{}",
                found.holder.pid,
                if ending {
                    ". It is ending: it has cut the requests it was sending and starts no more"
                } else {
                    ""
                },
                if why.is_empty() {
                    String::new()
                } else {
                    format!(" (the lock cannot be shown free: {why})")
                }
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot proxy stop --timeout {}",
            &[(ArgClass::Filter, &timeout.saturating_mul(2).max(1))],
        )));
    }
    if let Value::Object(map) = &mut envelope.value {
        map.insert("stopped".to_owned(), Value::Bool(true));
    }
    Ok(envelope)
}

// ---------------------------------------------------------------------------
// `proxy start` with no engine running: the CLI's own process.

/// What [`start`] needs from the CLI.
#[derive(Debug, Clone)]
pub struct StartRequest {
    /// The parsed arguments (global flags applied).
    pub args: ProxyStartArgs,
    /// `--project`.
    pub project: Option<PathBuf>,
    /// This process's command line, for `--detach` and for playpen.
    pub argv: Vec<OsString>,
    /// This process's environment.
    pub env: Env,
}

fn cwd() -> Result<PathBuf, CommandError> {
    std::env::current_dir().map_err(|e| {
        CommandError::system(
            "no-working-directory",
            format!("cannot read the working directory: {e}"),
        )
    })
}

fn stderr_line(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

fn envelope(reply: Reply<ProxyStarted>) -> Result<Envelope, CommandError> {
    let value = serde_json::to_value(&reply.value)
        .map_err(|e| CommandError::system("internal", format!("cannot encode the result: {e}")))?;
    Ok(Envelope {
        key: std::borrow::Cow::Borrowed("proxy"),
        value,
        advice: reply.advice,
        exit: Exit::Success,
    })
}

/// Starts a background engine for the TUI and returns its reaper if owned.
/// It has until `deadline` to answer, and `stall` from each sign that it gets
/// on. `say` gets what it does while its start takes long.
///
/// # Errors
/// As [`start`].
pub fn start_for_tui(
    dir: &ProjectDir,
    argv: &[OsString],
    env: &Env,
    deadline: Instant,
    stall: Duration,
    cancelled: impl Fn() -> bool,
    say: &dyn Fn(&str),
) -> Result<(ProxyStarted, Option<DetachedEngine>), CommandError> {
    let (reply, reaper) = detach(dir, argv, env, (deadline, stall), &cancelled, say)?;
    Ok((reply.value, reaper))
}

/// Runs `proxy start` when no engine runs for the project (see the module
/// docs). `emit` receives the engine once it accepts (foreground only).
///
/// # Errors
///
/// Usage errors for bad arguments; exit 2 when the engine cannot start
/// (another engine took the project meanwhile: `engine-running`); exit 4
/// when the pass's window ended the run; the launcher's errors when
/// enforcement was asked for and cannot be established.
pub fn start(
    request: &StartRequest,
    emit: &mut dyn FnMut(&EngineInfo),
) -> Result<Envelope, CommandError> {
    let StartRequest {
        args,
        project,
        argv,
        env,
    } = request;
    let listen = args
        .listen
        .as_deref()
        .map(|l| {
            l.parse::<SocketAddr>().map_err(|_| {
                CommandError::usage(
                    "invalid-listen",
                    format!("--listen {l:?} is not an address and port such as 127.0.0.1:8080"),
                )
                .with_fix("teapot proxy start --listen 127.0.0.1:8080")
            })
        })
        .transpose()?;
    // bn-ouw4: a bad `--mode` is a usage error, and a mode nothing serves
    // yet is refused, before the project is touched or anything detaches.
    let mode = args.mode.as_deref().map(parse_mode).transpose()?;
    let here = cwd()?;
    let dir = teapot_store::project::locate(project.as_deref(), &here, env)
        .map_err(start_project_error)?
        .dir;
    let effective = refuse_unserved_mode(&dir, mode)?;
    refuse_stray_keep_host(args.keep_host, &effective)?;
    let detached_child = env.get(DETACHED_ENV).is_some();
    if args.detach && !detached_child {
        refuse_unenforceable(&dir, &here, request)?;
        let deadline = deadline_after(DETACH_TIMEOUT);
        let hinted = std::cell::Cell::new(false);
        let say = |line: &str| {
            stderr_line(line);
            if !hinted.replace(true) {
                stderr_line(
                    "teapot: this waits until the engine answers; Ctrl-C ends only the wait, \
                     and the engine goes on (teapot proxy status)",
                );
            }
        };
        let (reply, _) = detach(&dir, argv, env, (deadline, DETACH_TIMEOUT), &|| false, &say)?;
        return envelope(reply);
    }
    // Under playpen: the launcher prints the one final envelope. Opened now:
    // at the end another store may be at that path (bn-2025i).
    let result_dir = Enforced::marker(env)
        .and_then(|_| env.get(launcher::ENGINE_RESULT_ENV))
        .and_then(|path| inner_result_dir(&dir, Path::new(path)));
    let result = start_in(&dir, &here, listen, request, emit);
    if let Some(result_dir) = &result_dir {
        write_inner_result(result_dir, &result);
    }
    result
}

/// [`start`] once the project is found.
fn start_in(
    dir: &ProjectDir,
    here: &Path,
    listen: Option<SocketAddr>,
    request: &StartRequest,
    emit: &mut dyn FnMut(&EngineInfo),
) -> Result<Envelope, CommandError> {
    let StartRequest {
        args, argv, env, ..
    } = request;
    let config = Config::load(&dir.config_path()).map_err(config_error)?;
    let pass_config = config.section::<PassConfig>().map_err(config_error)?;
    let pass_flag = args.pass.as_deref().map(|p| here.join(p));
    let location = crate::gate::load::locate(pass_flag.as_deref(), env, &pass_config, dir.root());
    let decision = launcher::decide(
        Choice {
            flag: args.enforce,
            config: pass_config.enforce,
        },
        location.is_some(),
        env,
        &SystemProbe::new(env.clone()),
    )?;
    match decision {
        Decision::Enforce(playpen) => {
            let pass = location.map_or_default(|l| here.join(l.path));
            let hosts = config.section::<Hosts>().map_err(config_error)?;
            run_enforced(dir, &playpen, &pass, &hosts, argv, env)
        }
        Decision::AlreadyInside => {
            let pass = location.map(|l| here.join(l.path));
            let enforced = Enforced::inside(env, pass.as_deref()).map_err(|e| {
                CommandError::system("enforce-inside", e.to_string()).with_fix("playpen doctor")
            })?;
            let policy = StartPolicy {
                pass: pass_flag,
                enforce: true,
                lock_policy: args.lock_policy,
                allow_eval: args.allow_eval,
            };
            run_here(dir, args, listen, policy, enforced, env, emit).and_then(envelope)
        }
        Decision::Unenforced(why) => {
            if why != Unenforced::NoPass {
                stderr_line(&format!("teapot: {}", why.message()));
            }
            let policy = StartPolicy {
                pass: pass_flag,
                enforce: false,
                lock_policy: args.lock_policy,
                allow_eval: args.allow_eval,
            };
            run_here(dir, args, listen, policy, None, env, emit).and_then(envelope)
        }
    }
}

/// bn-2803: before `--detach` starts the background process, refuses a start
/// that would run under playpen with a pass playpen cannot enforce, so the
/// refusal is this command's (exit 4, `pass-not-enforceable`, the fix), not
/// an engine that "exited before it answered". The background start would
/// refuse the same way in [`Launch::prepare`]. Anything this check cannot
/// read (config, pass) is left to the start itself to report.
///
/// # Errors
///
/// [`launcher::EnforceError::NotEnforceable`], or the launcher's error when
/// `--enforce` was given and enforcement cannot be established.
fn refuse_unenforceable(
    dir: &ProjectDir,
    here: &Path,
    request: &StartRequest,
) -> Result<(), CommandError> {
    let StartRequest {
        args, argv, env, ..
    } = request;
    let Some(pass_config) = Config::load(&dir.config_path())
        .ok()
        .and_then(|c| c.section::<PassConfig>().ok())
    else {
        return Ok(());
    };
    let pass_flag = args.pass.as_deref().map(|p| here.join(p));
    let Some(location) =
        crate::gate::load::locate(pass_flag.as_deref(), env, &pass_config, dir.root())
    else {
        return Ok(());
    };
    let Ok(loaded) = hallpass::load(&here.join(&location.path)) else {
        return Ok(());
    };
    let destinations = launcher::not_enforceable(&loaded.pass, &[]);
    if destinations.is_empty() {
        return Ok(());
    }
    let decision = launcher::decide(
        Choice {
            flag: args.enforce,
            config: pass_config.enforce,
        },
        true,
        env,
        &SystemProbe::new(env.clone()),
    )?;
    if matches!(decision, Decision::Enforce(_)) {
        return Err(launcher::EnforceError::NotEnforceable {
            destinations,
            fix: launcher::no_enforce_command(argv, dir.root()),
        }
        .into());
    }
    Ok(())
}

fn config_error(e: impl std::fmt::Display) -> CommandError {
    CommandError::usage("config-invalid", e.to_string()).with_fix("teapot config list")
}

fn start_project_error(error: ProjectError) -> CommandError {
    match error {
        ProjectError::Lock(
            ref lock @ LockError::Held {
                holder: Some(ref holder),
                ..
            },
        ) if holder.command().is_some() => super::projects::lock_error(lock),
        ProjectError::Lock(LockError::Held { .. }) => CommandError::system(
            "engine-running",
            format!("{error}; it was started meanwhile"),
        )
        .with_fix("teapot proxy status"),
        ProjectError::NotOwned { .. } => {
            CommandError::refused("project-not-owned", error.to_string())
                .with_fix("teapot projects init --project <your own directory>")
        }
        other => CommandError::system("project-error", other.to_string()).with_fix("teapot doctor"),
    }
}

/// An engine start failure as a command error, with the fix (the TUI's
/// in-process start reports its failures the same way, bn-1cq).
#[must_use]
pub fn engine_error(error: EngineError) -> CommandError {
    let message = error.to_string();
    match error {
        EngineError::Project(e) => start_project_error(e),
        EngineError::Config(_)
        | EngineError::ProxyConfig(_)
        | EngineError::WriterConfig(_)
        | EngineError::BudgetConfig(_)
        | EngineError::LogConfig(_) => config_error(message),
        EngineError::Mode(e) => mode_not_built(&e),
        // bn-arg6: the reverse target is refused before anything binds.
        EngineError::Reverse(e) => CommandError::refused(e.code(), message).with_fix(e.fix()),
        // bn-24i0: the pass or the loop guard refused the upstream proxy
        // (exit 4), or it cannot be used as configured.
        EngineError::UpstreamProxy(e) => {
            let error = if e.is_refusal() {
                CommandError::refused(e.code(), message)
            } else if matches!(
                e,
                crate::upstream::proxy::ProxyStartError::Unresolved { .. }
            ) {
                CommandError::system(e.code(), message)
            } else {
                CommandError::usage(e.code(), message)
            };
            error.with_fix(e.fix())
        }
        EngineError::Pass(crate::gate::load::NotAttached::Moved { now, .. }) => {
            let error = CommandError::system(super::moved::PROJECT_MOVED, message);
            match now.as_deref().and_then(std::path::Path::to_str) {
                Some(now) => error.with_fix(CommandLine::with_classed(
                    "teapot proxy start --project {}",
                    &[(ArgClass::Filter, &now)],
                )),
                None => error,
            }
        }
        EngineError::Listen(_) => CommandError::system("listen-failed", message)
            .with_fix("teapot proxy start --listen 127.0.0.1:0"),
        EngineError::Enforce(_) => {
            CommandError::system("enforce-inside", message).with_fix("playpen doctor")
        }
        EngineError::Control(_) | EngineError::SocketDir(_) => {
            CommandError::system("control-socket", message).with_fix("teapot doctor")
        }
        _ => CommandError::system("engine-start-failed", message).with_fix("teapot doctor"),
    }
}

/// The audit row for this `proxy start`, written by the engine's own writer
/// once it runs (plan 13: every state-changing command is recorded).
///
/// `client` is who started it: the CLI, or the TUI for an engine it runs in
/// its own process (bn-x5q6).
pub fn audit_start(started: &Started, args: &ProxyStartArgs, client: ClientKind) {
    let ctx = &started.engine;
    let record = AuditRecord {
        at: ctx.clock.now_utc(),
        command: teapot_api::commands::proxy::START.to_owned(),
        client: Client::new(client),
        // bn-37b2: through the registry's redaction like every other row
        // (`--mode upstream:<url>` is recorded as a URL).
        args: CommandInfo::of_streaming::<ProxyStart>().map_or(Value::Null, |info| {
            info.for_record(&serde_json::to_value(args).unwrap_or(Value::Null))
        }),
        destructive: Destructive::Reversible,
        confirmation: Confirmation::None,
        pass: pass_in_force(&ctx.gate),
        exit: Exit::Success,
        reason: None,
    };
    if let Err(e) = EngineAudit::new(ctx.capture.clone()).write(&record) {
        tracing::warn!(error = %e, "proxy start was not recorded in the audit log");
    }
}

/// Runs the engine in this process until it stops.
fn run_here(
    dir: &ProjectDir,
    args: &ProxyStartArgs,
    listen: Option<SocketAddr>,
    policy: StartPolicy,
    enforced: Option<Enforced>,
    env: &Env,
    emit: &mut dyn FnMut(&EngineInfo),
) -> Result<Reply<ProxyStarted>, CommandError> {
    let mut options = EngineOptions::new(dir.clone(), env.clone());
    options.policy = policy;
    options.enforced = enforced;
    options.listen = listen;
    options.insecure = args.insecure;
    options.mode = args.mode.as_deref().map(parse_mode).transpose()?;
    options.keep_host = args.keep_host;
    // A detached engine has no terminal: its log file is enough.
    options.log = Some(LogOptions {
        level: None,
        stderr: env.get(DETACHED_ENV).is_none(),
    });
    let mut info = None;
    let stopped = engine::run(options, |started| {
        let from_tui = env.get(TUI_STARTED_ENV).is_some();
        let shown = engine_info(&started.engine);
        for line in started.summary() {
            stderr_line(&line);
        }
        audit_start(
            started,
            args,
            if from_tui {
                ClientKind::Tui
            } else {
                ClientKind::Cli
            },
        );
        emit(&shown);
        info = Some(shown);
        // Started: a detached engine's standard error was a capture of the
        // start-up (bn-mnt4). From here nothing it says may land anywhere
        // but through the log.
        if env.get(crate::obs::log::ENGINE_LOG_ENV).is_some()
            && let Err(error) = crate::obs::log::silence_stderr()
        {
            tracing::warn!(%error, "cannot point standard error at /dev/null");
        }
    })
    .map_err(engine_error)?;
    if let Some(why) = &stopped.store_gone {
        return Err(store_gone_error(why));
    }
    if let Some(exit) = window_end_exit(stopped.self_stop.as_ref()) {
        let why = stopped.self_stop.unwrap_or_default();
        return Err(
            CommandError::new(class_of(exit), PASS_WINDOW_ENDED, why).with_fix("teapot pass show")
        );
    }
    let mut reply = Reply::new(ProxyStarted {
        state: StartState::Stopped,
        engine: info,
        stopped: Some(StopSummary {
            quiescent: stopped.proxy.quiescent,
            control_error: stopped.control_error.clone(),
            capture_error: stopped.capture_error.clone(),
            self_stop: None,
            lines: Vec::new(),
        }),
    });
    if let Some(e) = &stopped.capture_error {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "capture-error",
            format!("the store writer had failed: {e}"),
        ));
    }
    Ok(reply)
}

/// The engine ended because its store is gone (bn-2025i): exit 2.
pub(crate) fn store_gone_error(why: &str) -> CommandError {
    CommandError::system(reason::STORE_GONE, why).with_fix("teapot proxy start")
}

/// The exit class a child's exit status stands for.
fn exit_of(status: ExitStatus) -> Option<Exit> {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .and_then(Exit::from_code)
        .filter(|exit| *exit != Exit::Success)
}

const fn class_of(exit: Exit) -> ErrorClass {
    match exit {
        Exit::Usage => ErrorClass::Usage,
        Exit::Refused => ErrorClass::Refused,
        _ => ErrorClass::System,
    }
}

/// This binary's command line, for playpen or the background process.
///
/// # Errors
///
/// A system error when this binary's path cannot be found.
pub fn own_command(argv: &[OsString]) -> Result<Vec<OsString>, CommandError> {
    let exe = std::env::current_exe().map_err(|e| {
        CommandError::system(
            "no-executable",
            format!("cannot find this teapot binary: {e}"),
        )
    })?;
    Ok(std::iter::once(exe.into_os_string())
        .chain(argv.iter().skip(1).cloned())
        .collect())
}

/// The largest inner result the launcher reads.
const MAX_INNER_RESULT: u64 = 1024 * 1024;

/// The launch directory in the store of `dir` that `path`, the launcher's
/// result file, is in.
fn inner_result_dir(dir: &ProjectDir, path: &Path) -> Option<File> {
    let parent = path.parent()?;
    let expected = parent.parent() == Some(dir.store())
        && parent
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"playpen-"))
        && path
            .file_name()
            .is_some_and(|name| name == launcher::RESULT_FILE);
    expected.then(|| File::open(parent).ok()).flatten()
}

/// The inner engine's result, as its envelope body, for the launcher.
fn write_inner_result(dir: &File, result: &Result<Envelope, CommandError>) {
    let parent = teapot_store::project::fd_path(dir);
    let body = match result {
        Ok(envelope) => envelope.to_value(),
        Err(e) => e.to_envelope().to_value(),
    };
    // bn-4u95v: the launcher prints this, and it is another process: the
    // secrets this engine registered are masked here, where they are known.
    let Ok(mut text) = serde_json::to_string(&body) else {
        return;
    };
    teapot_core::redact::literal::mask_string(&mut text);
    let write = || -> std::io::Result<()> {
        let mut staged = tempfile::NamedTempFile::new_in(&parent)?;
        staged.as_file_mut().write_all(text.as_bytes())?;
        staged.persist_noclobber(parent.join(launcher::RESULT_FILE))?;
        Ok(())
    };
    if let Err(e) = write() {
        stderr_line(&format!(
            "teapot: cannot leave the engine's result for the launcher: {e}"
        ));
    }
}

/// The inner engine's result, or `None` if it left no usable result.
fn read_inner_result(path: &Path) -> Option<Result<Envelope, CommandError>> {
    let mut text = String::new();
    crate::enforce::report::open_regular(path)
        .ok()??
        .take(MAX_INNER_RESULT + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_INNER_RESULT {
        return None;
    }
    // The inner engine masked it with its secrets; this is the launcher's
    // own second layer.
    teapot_core::redact::literal::mask_string(&mut text);
    let envelope = Envelope::from_value(serde_json::from_str(&text).ok()?).ok()?;
    Some(CommandError::from_envelope(&envelope).map_or(Ok(envelope), Err))
}

/// The inner engine's success envelope with the launcher's lines (the stop,
/// the drop list) and stop reason added to its stop summary.
fn with_launcher_lines(
    mut inner: Envelope,
    finished: &launcher::Finished,
) -> Result<Envelope, CommandError> {
    let mut started: ProxyStarted = serde_json::from_value(inner.value).map_err(|e| {
        CommandError::system(
            "engine-result-invalid",
            format!("the enforced engine's result does not parse: {e}"),
        )
    })?;
    let stopped = started.stopped.get_or_insert_with(|| StopSummary {
        quiescent: true,
        control_error: None,
        capture_error: None,
        self_stop: None,
        lines: Vec::new(),
    });
    stopped.lines.clone_from(&finished.lines);
    if stopped.self_stop.is_none() {
        stopped.self_stop.clone_from(&finished.stop_reason);
    }
    inner.value = serde_json::to_value(&started)
        .map_err(|e| CommandError::system("internal", format!("cannot encode the result: {e}")))?;
    Ok(inner)
}

/// Runs the engine under playpen: this binary's same command line inside
/// the sandbox, where it finds the marker and runs the engine itself. This
/// process does not open the store. The engine inside prints its stream
/// item and leaves its result in a private launch file; this process prints the
/// one final envelope, the engine's result with the launcher's lines.
fn run_enforced(
    dir: &ProjectDir,
    playpen: &launcher::Playpen,
    pass: &Path,
    hosts: &Hosts,
    argv: &[OsString],
    env: &Env,
) -> Result<Envelope, CommandError> {
    let command = own_command(argv)?;
    let spec = LaunchSpec {
        project: dir,
        pass,
        only: &[],
        hosts,
        display: false,
        command: &command,
        env,
    };
    let launch = Launch::prepare(playpen, &spec)?;
    stderr_line(&format!(
        "teapot: running the engine under playpen {} ({})",
        playpen.version,
        playpen.program.display()
    ));
    for note in launch.notes() {
        stderr_line(&format!("teapot: {note}"));
    }
    let (finished, inner) = launch.run_and_read(read_inner_result)?;
    for line in &finished.lines {
        stderr_line(&format!("teapot: {line}"));
    }
    if finished.reason == Some(reason::STORE_GONE) {
        return Err(store_gone_error(
            finished.stop_reason.as_deref().unwrap_or_default(),
        ));
    }
    if finished.exit != Exit::Success {
        // The owner's stop (from playpen's report) names the reason best;
        // otherwise the engine's own error does.
        if finished.reason.is_none()
            && let Some(Err(e)) = inner
        {
            return Err(e);
        }
        let message = finished
            .stop_reason
            .clone()
            .or_else(|| finished.lines.first().cloned())
            .unwrap_or_else(|| format!("the enforced engine exited with {}", finished.exit.code()));
        return Err(CommandError::new(
            class_of(finished.exit),
            finished.reason.unwrap_or("engine-failed"),
            message,
        )
        .with_fix("teapot pass show"));
    }
    match inner {
        Some(Ok(envelope)) => with_launcher_lines(envelope, &finished),
        Some(Err(e)) => Err(e),
        None => envelope(Reply::new(ProxyStarted {
            state: StartState::Stopped,
            engine: None,
            stopped: Some(StopSummary {
                quiescent: true,
                control_error: None,
                capture_error: None,
                self_stop: finished.stop_reason,
                lines: finished.lines,
            }),
        })),
    }
}

/// What the process that starts a background engine makes for it (bn-mnt4).
///
/// - `capture`: the engine's standard error while it starts
///   (`detach-<key>.stderr`, mode 0600). The starter reads a bounded tail to
///   show a failure and removes the file ([`DetachLog::remove_capture`]),
///   success or failure; the engine points its standard error at `/dev/null`
///   once it has started. No durable byte comes from it.
/// - `lock`: `engine-<key>.lock`, locked before the engine exists and given to
///   it as standard input; the lock tells [`engine_logs::prune_dead`] the
///   engine is alive. The starter lets go of its copy when it is dropped.
/// - the engine's log, `engine-<key>.log`, which the engine's logger makes and
///   alone writes; `proxy status` gives its path. Dead engines' files past
///   [`engine_logs::MAX_DEAD_ENGINE_SETS`] are removed when this is made,
///   when an engine stops, and when a start fails ([`DetachLog::finish`]).
#[derive(Debug)]
pub struct DetachLog {
    /// The engine's log (made by the engine, not by the starter).
    pub log_path: PathBuf,
    /// The startup capture.
    pub capture_path: PathBuf,
    name: String,
    capture: File,
    lock: engine_logs::EngineLock,
}

impl DetachLog {
    /// Gives the child its three things: the capture as standard error, the
    /// lock as standard input, and the log's name.
    ///
    /// # Errors
    ///
    /// A system error when a file cannot be duplicated.
    pub fn apply(&self, command: &mut std::process::Command) -> Result<(), CommandError> {
        let fail = |e: std::io::Error| {
            CommandError::system(
                "detach-failed",
                format!("cannot set up the background engine: {e}"),
            )
        };
        command
            .env(crate::obs::log::ENGINE_LOG_ENV, &self.name)
            .stdin(Stdio::from(self.lock.file.try_clone().map_err(fail)?))
            .stderr(Stdio::from(self.capture.try_clone().map_err(fail)?));
        Ok(())
    }

    /// A handle to read the capture with (the file may be removed already).
    ///
    /// # Errors
    ///
    /// A system error when the file cannot be duplicated.
    pub fn reader(&self) -> Result<File, CommandError> {
        self.capture.try_clone().map_err(|e| {
            CommandError::system(
                "detach-failed",
                format!("cannot read the startup capture: {e}"),
            )
        })
    }

    /// What the engine said while it started, bounded and masked
    /// ([`startup_tail`]); empty when the capture cannot be read.
    #[must_use]
    pub fn tail(&self) -> String {
        self.reader()
            .map_or_else(|_| String::new(), |capture| startup_tail(&capture))
    }

    /// The child's own refusal: all it said while it started, masked
    /// ([`startup_refusal`]); `None` past [`REFUSAL_BOUND`] or when unreadable.
    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        self.reader()
            .ok()
            .and_then(|capture| startup_refusal(&capture))
    }

    /// Removes the capture file; the handle from [`DetachLog::reader`] still
    /// reads it.
    pub fn remove_capture(&self) {
        let _ = std::fs::remove_file(&self.capture_path);
    }

    /// The start is over: removes the capture. When the engine is gone
    /// (`child_gone`: it failed to start, or exited before it answered, and
    /// has been waited for) it also
    ///
    /// - removes the lock, if the engine never made its log, so a start that
    ///   came to nothing leaves no set to count;
    /// - lets go of the starter's copy of the lock, so the failed set is
    ///   dead like any other; and
    /// - runs [`engine_logs::prune_dead`], the same function the start and
    ///   the clean stop run, so a failed start leaves at most
    ///   [`engine_logs::MAX_DEAD_ENGINE_SETS`] dead sets too.
    ///
    /// A child that still runs keeps its set whole and nothing is pruned for
    /// it: its lock stays held through the copy it has, and its end prunes.
    pub fn finish(self, child_gone: bool) {
        let Self {
            log_path,
            capture_path,
            lock,
            ..
        } = self;
        let _ = std::fs::remove_file(&capture_path);
        if !child_gone {
            return;
        }
        if !log_path.exists() {
            let _ = std::fs::remove_file(&lock.path);
        }
        let dir = lock.path.parent().map(Path::to_path_buf);
        // The child's copy died with it; this was the last one.
        drop(lock);
        if let Some(dir) = dir {
            let _ = engine_logs::prune_dead(&dir, engine_logs::MAX_DEAD_ENGINE_SETS, None);
        }
    }

    /// The engine's log as a phrase for a message: the path when the engine
    /// got as far as making it, else nothing.
    #[must_use]
    pub fn log_hint(&self) -> String {
        log_hint(&self.log_path)
    }
}

/// `; engine log: PATH` when `path` exists, else nothing.
#[must_use]
pub fn log_hint(path: &Path) -> String {
    if path.exists() {
        format!("; engine log: {}", path.display())
    } else {
        String::new()
    }
}

/// Makes what a background engine about to start needs; see [`DetachLog`].
///
/// # Errors
///
/// A system error when a file cannot be created.
pub fn detach_log(env: &Env) -> Result<DetachLog, CommandError> {
    let fail = |e: &dyn std::fmt::Display| {
        CommandError::system(
            "detach-failed",
            format!("cannot set up the background engine: {e}"),
        )
    };
    let logs = crate::obs::log::logs_dir(env).map_err(|e| fail(&e))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&logs)
        .map_err(|e| fail(&e))?;
    // Old files of dead engines go first, so the directory stays bounded.
    let _ = engine_logs::prune_dead(&logs, engine_logs::MAX_DEAD_ENGINE_SETS, None);
    let nonce = getrandom::u64().map_err(|e| fail(&e))?;
    let key = engine_logs::key(std::process::id(), nonce);
    // The lock first, so no file of this engine is ever seen unlocked.
    let lock = engine_logs::create_lock(&logs, &key).map_err(|e| fail(&e))?;
    let capture_path = logs.join(engine_logs::capture_name(&key));
    let capture = File::options()
        .read(true)
        .append(true)
        .create_new(true)
        .mode(0o600)
        .open(&capture_path)
        .map_err(|e| fail(&e))?;
    Ok(DetachLog {
        log_path: logs.join(engine_logs::log_name(&key)),
        capture_path,
        name: engine_logs::log_name(&key),
        capture,
        lock,
    })
}

/// The startup error the detached engine printed in JSON mode. TUI starts
/// request JSON; ordinary detached starts forward upstream-proxy errors.
fn startup_error(tail: &str, tui: bool) -> Option<CommandError> {
    let line = tail.lines().rev().find(|l| l.starts_with('{'))?;
    let envelope = Envelope::from_value(serde_json::from_str(line).ok()?).ok()?;
    CommandError::from_envelope(&envelope)
        .filter(|e| tui || e.reason().starts_with("upstream-proxy-"))
}

/// What a background engine said on standard error while it started, for
/// the person who started it (bn-3mc2): the last lines of the capture, at
/// most [`STDERR_TAIL`] bytes of them as shown.
///
/// - **Bounded.** Only the last [`STDERR_TAIL`] bytes of the file are read.
///   When that cuts a line, the cut line goes (it could hold half of a
///   secret). Each line is then made safe, which can make it longer (a
///   control character becomes six bytes), and whole lines are kept from the
///   end while they fit in [`STDERR_TAIL`] bytes: a line that does not fit
///   is not shown, and nothing before it.
/// - **Masked twice.** The engine wrote each line through
///   [`crate::obs::stderr_mask`], which masks the secrets *it* registered:
///   the registry is one per process, and this process does not know them
///   (bn-4u95v). Here every line passes again through
///   [`crate::obs::mask::sanitize_line`], the function the engine's log
///   writers use: control characters and bidirectional overrides are escaped
///   and every secret registered in this process is masked. A secret the
///   engine wrote before it registered it is masked by neither. The capture
///   was never in the log; this is its only way out.
///
/// An empty string when the file cannot be read.
#[must_use]
pub fn startup_tail(file: &File) -> String {
    let len = file.metadata().map_or(0, |m| m.len());
    let count = len.min(STDERR_TAIL);
    let mut bytes = vec![0; usize::try_from(count).unwrap_or_default()];
    if file.read_exact_at(&mut bytes, len - count).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    // A window that starts inside a line has lost the start of it.
    let text = if len > count {
        text.split_once('\n').map_or("", |(_, rest)| rest)
    } else {
        &text
    };
    let budget = usize::try_from(STDERR_TAIL).unwrap_or(usize::MAX);
    let mut kept: Vec<String> = Vec::new();
    let mut used = 0_usize;
    // What a start does is said while it runs, not when it failed (bn-38jzk).
    for line in (text.lines().rev()).filter(|l| !l.starts_with(START_LINE)) {
        let line =
            String::from_utf8_lossy(&crate::obs::mask::sanitize_line(line.as_bytes())).into_owned();
        // The newline the join adds.
        used = used.saturating_add(line.len() + 1);
        if used > budget {
            break;
        }
        kept.push(line);
    }
    kept.reverse();
    kept.join("\n").trim().to_owned()
}

/// Where the last byte that is not white space ends in the first `len` bytes
/// of `file` (`0` when there is none), read back from the end in small steps
/// and no further than [`REFUSAL_BOUND`] bytes of white space. `None` past
/// that, or when the file cannot be read.
fn last_content_end(file: &File, len: u64) -> Option<u64> {
    const STEP: u64 = 4096;
    let mut end = len;
    while end > 0 {
        if len - end > REFUSAL_BOUND {
            return None;
        }
        let from = end.saturating_sub(STEP);
        let mut chunk = vec![0; usize::try_from(end - from).ok()?];
        file.read_exact_at(&mut chunk, from).ok()?;
        if let Some(at) = chunk.iter().rposition(|b| !b.is_ascii_whitespace()) {
            return Some(from + at as u64 + 1);
        }
        end = from;
    }
    Some(0)
}

/// A failed background start's own refusal: the last thing it said on
/// standard error, read from the end of the capture.
///
/// For reading the structured refusal (bn-3mc2, review cr-35e7m7). The
/// refusal is the child's **final line**: in JSON mode (`--json`, and every
/// TUI start) the error envelope is one line and the last one. In text mode
/// the error is `Error: <message> (<reason>)` and, when the error has a fix,
/// one `Fix: ...` line after it (the message is escaped to one line). So
/// when the final line starts with `Fix: ` and the line before it starts
/// with `Error: `, the refusal is those two lines; otherwise it is the final
/// line alone.
///
/// [`REFUSAL_BOUND`] (64 KiB) applies to that refusal alone. The capture is
/// read from the end, no further back than the bound plus one byte: what the
/// child said earlier, however much, never counts against the bound and is
/// never read as the refusal. Each line is masked as [`startup_tail`] masks
/// it, and the text is never cut. It is not limited by the display cap
/// [`STDERR_TAIL`]: the parent's error class and exit code must not depend on
/// whether the text fits a display.
///
/// `Some("")` when the child said nothing. `None` when the refusal is longer
/// than the bound, or the capture cannot be read: the refusal is then
/// withheld whole, and the caller keeps the child's exit status and says so
/// ([`withheld_refusal`]).
#[must_use]
pub fn startup_refusal(file: &File) -> Option<String> {
    let len = file.metadata().ok()?.len();
    let end = last_content_end(file, len)?;
    let window = end.min(REFUSAL_BOUND + 1);
    let mut body = vec![0; usize::try_from(window).ok()?];
    file.read_exact_at(&mut body, end - window).ok()?;
    // True when the window starts at the first byte of the capture.
    let whole = window == end;
    let body = &body[..];
    if body.is_empty() {
        return Some(String::new());
    }
    // Where the line that ends at `before` starts; `None` when it starts
    // before the window.
    let line_start = |before: usize| -> Option<usize> {
        match body[..before].iter().rposition(|b| *b == b'\n') {
            Some(at) => Some(at + 1),
            None if whole => Some(0),
            None => None,
        }
    };
    let last = line_start(body.len())?;
    let mut start = last;
    // Text mode: `Error: <message> (<reason>)`, then at most one `Fix: ...`.
    // A final `Fix: ` line takes the line before it when that is the error;
    // when that line starts before the window the block is over the bound.
    if body[last..].starts_with(b"Fix: ") && last > 0 {
        let previous = line_start(last - 1)?;
        if body[previous..].starts_with(b"Error: ") {
            start = previous;
        }
    }
    let refusal = &body[start..];
    if refusal.len() as u64 > REFUSAL_BOUND {
        return None;
    }
    let text = String::from_utf8_lossy(refusal);
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            String::from_utf8_lossy(&crate::obs::mask::sanitize_line(line.as_bytes())).into_owned()
        })
        .collect();
    Some(lines.join("\n").trim().to_owned())
}

/// The error for a child that exited with `exit` and whose refusal is past
/// [`REFUSAL_BOUND`] ([`startup_refusal`] gave `None`): the child's error
/// class, a note that its message is withheld whole, and the `fix`.
#[must_use]
pub fn withheld_refusal(exit: Exit, what: &str, fix: &'static str) -> CommandError {
    CommandError::new(
        class_of(exit),
        "startup-refusal-withheld",
        format!(
            "{what} did not start (exit {}); what it said is over {} KiB and is not shown",
            exit.code(),
            REFUSAL_BOUND / 1024
        ),
    )
    .with_fix(fix)
}

/// One line for a failed launcher's message: the message of the child's
/// structured refusal, else the last line of what it said, else (past
/// [`REFUSAL_BOUND`]) a note that it is withheld.
fn refusal_detail(stderr: &File) -> Option<String> {
    startup_refusal(stderr).map_or_else(
        || {
            Some(format!(
                "what it said is over {} KiB and is not shown",
                REFUSAL_BOUND / 1024
            ))
        },
        |text| {
            startup_error(&text, true)
                .map(|error| error.message().to_owned())
                .or_else(|| text.lines().next_back().map(str::to_owned))
        },
    )
}

/// How a [`DetachedEngine`]'s exit is seen.
enum Reaper {
    /// A thread reaps it the moment it exits.
    Thread(Receiver<std::io::Result<ExitStatus>>),
    /// bn-2dth0: no thread could be made. It is reaped when it is waited
    /// for: an engine that is up is not stopped for want of a reaper.
    Here(std::sync::Arc<Mutex<Child>>),
}

impl Reaper {
    /// The exit, or `None` when it has not come by `deadline`.
    fn wait(&self, deadline: Instant) -> Option<std::io::Result<ExitStatus>> {
        match self {
            Self::Thread(exited) => exited.recv_timeout(remaining_until(deadline)).ok(),
            Self::Here(child) => loop {
                let seen = child
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .try_wait();
                if let Some(exit) = seen.transpose() {
                    return Some(exit);
                }
                let left = remaining_until(deadline);
                if left.is_zero() {
                    return None;
                }
                std::thread::sleep(POLL.min(left));
            },
        }
    }
}

/// The reaper for a TUI-owned background engine.
pub struct DetachedEngine {
    pid: u32,
    exited: Reaper,
    stderr: File,
    log_path: Option<String>,
}

impl DetachedEngine {
    /// Where the engine reported that it writes its own log.
    #[must_use]
    pub fn log_path(&self) -> Option<&str> {
        self.log_path.as_deref()
    }

    /// The launcher process, on this host. It is the engine itself, or passes
    /// SIGTERM on to it through playpen, where the engine's own PID may mean
    /// nothing here.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Wait for the launcher process to exit after the engine stops.
    ///
    /// # Errors
    /// The launcher exited unsuccessfully or was not reaped by the deadline.
    pub fn wait(&self, deadline: Instant) -> Result<(), CommandError> {
        self.ended(deadline).unwrap_or_else(|| {
            Err(CommandError::system(
                "engine-reap-failed",
                "the background engine launcher did not finish before the stop deadline",
            ))
        })
    }

    /// How the launcher process ended; `None` when it has not by `deadline`.
    #[must_use]
    pub fn ended(&self, deadline: Instant) -> Option<Result<(), CommandError>> {
        Some(match self.exited.wait(deadline)? {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => {
                let tail = startup_tail(&self.stderr);
                // The detail is the child's own refusal, never a line of what
                // it said before: a refusal past the bound is named as
                // withheld, not replaced by an earlier line of the tail.
                let detail = refusal_detail(&self.stderr);
                let mut message = format!("the background engine launcher exited with {status}");
                if let Some(detail) = detail {
                    message.push_str(": ");
                    message.push_str(&detail);
                }
                let class = status
                    .code()
                    .and_then(|code| u8::try_from(code).ok())
                    .and_then(Exit::from_code)
                    .map_or(ErrorClass::System, class_of);
                let error = CommandError::new(class, "engine-launcher-failed", message);
                if tail.is_empty() {
                    Err(error)
                } else {
                    Err(error.with_advice(Advice::new(AdviceLevel::Info, "launcher-stderr", tail)))
                }
            }
            Err(error) => Err(CommandError::system(
                "engine-reap-failed",
                error.to_string(),
            )),
        })
    }
}

/// `--detach`: starts this binary's same command line in the background and
/// waits until its engine answers.
fn detach(
    dir: &ProjectDir,
    argv: &[OsString],
    env: &Env,
    (deadline, stall): (Instant, Duration),
    cancelled: &dyn Fn() -> bool,
    say: &dyn Fn(&str),
) -> Result<(Reply<ProxyStarted>, Option<DetachedEngine>), CommandError> {
    let command = own_command(argv)?;
    let instance = engine::instance_id().map_err(engine_error)?;
    let log = detach_log(env)?;
    let diagnostics = match log.reader() {
        Ok(reader) => reader,
        Err(error) => {
            log.finish(true);
            return Err(error);
        }
    };
    // engine-child: this starts the background engine itself: `log.apply`
    // gives it the markers and the lock on purpose (bn-3mc2).
    let mut process = std::process::Command::new(&command[0]);
    // bn-rjsa0: the engine gets its lock and capture, as standard input
    // and error, and no descriptor this process inherited.
    teapot_core::child::no_inherited_fds(&mut process);
    let tui = env.get(TUI_STARTED_ENV).is_some();
    if tui {
        process.env(TUI_STARTED_ENV, "1");
    } else {
        process.env_remove(TUI_STARTED_ENV);
    }
    // bn-1zne: under the tests, the engine leaves this process group, so it
    // gets the test as a process id and ends with it (crate::test_owner).
    crate::test_owner::bind(&mut process, env);
    if let Err(error) = log.apply(&mut process) {
        log.finish(true);
        return Err(error);
    }
    let spawned = process
        .args(&command[1..])
        .env(DETACHED_ENV, "1")
        // bn-2dth0: the engine takes this ID, so it is known when it answers.
        .env(teapot_core::child::INSTANCE_ENV, &instance)
        .stdout(Stdio::null())
        // Its own process group: the terminal's ^C does not reach it.
        .process_group(0)
        .spawn();
    // The command holds copies of the capture and the lock; the engine has
    // its own now, and the lock must be free the moment the engine is gone.
    drop(process);
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            log.finish(true);
            return Err(CommandError::system(
                "detach-failed",
                format!("cannot start the background engine: {e}"),
            ));
        }
    };
    let result = wait_up_or_stop(
        &mut child,
        LaunchWatch {
            dir,
            env,
            instance: &instance,
            log_path: &log.log_path,
            stderr: &diagnostics,
            tui,
            deadline,
            stall,
            progress: &StartProgress::default(),
            say,
            cancelled,
        },
    );
    // The capture has said what it can; the engine's log is the record.
    log.remove_capture();
    if tui
        && result
            .as_ref()
            .is_ok_and(|ready| ready.reply.value.state == StartState::Running)
    {
        // The TUI can stay open after an external stop. Reap its child while
        // it is alive; process exit naturally reparents the engine on detach.
        let pid = child.id();
        let child = std::sync::Arc::new(Mutex::new(child));
        let reaper = std::sync::Arc::clone(&child);
        let (done, exited) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("teapot-engine-reaper".into())
            .spawn(move || {
                let waited = reaper.lock().unwrap_or_else(PoisonError::into_inner).wait();
                let _ = done.send(waited);
            });
        let exited = match thread {
            Ok(_) => Reaper::Thread(exited),
            Err(error) => {
                tracing::warn!(%error, "no thread to reap the background engine");
                Reaper::Here(child)
            }
        };
        return result.map(|ready| {
            (
                ready.reply,
                Some(DetachedEngine {
                    pid,
                    exited,
                    stderr: diagnostics,
                    log_path: ready.log_path,
                }),
            )
        });
    }
    // A child that is gone and never made its log leaves nothing to keep.
    log.finish(child.try_wait().ok().flatten().is_some());
    result.map(|ready| (ready.reply, None))
}

/// [`wait_up`]; when it fails, the engine it started is stopped and the
/// error says so (bn-2dth0). A start that failed leaves no engine of its own
/// behind, whatever the reason. An engine that still holds the project then
/// is another start's, as a rule: it is named, not stopped.
///
/// bn-38jzk: but an engine that was upgrading the project store is left
/// running, and named: a stop would undo what it has done, and the next start
/// would begin again.
fn wait_up_or_stop(child: &mut Child, watch: LaunchWatch<'_>) -> Result<Ready, CommandError> {
    wait_up(child, watch).map_err(|error| {
        let pid = child.id();
        if error.reason() == START_TIMEOUT
            && let Some(note) = left_upgrading(child, watch.dir, watch.progress)
        {
            return error.with_note(&note).with_fix("teapot proxy status");
        }
        if !stop_child(child) {
            // It had exited: the error is about that.
            return error;
        }
        let error = error.with_note(&format!(
            "the background engine this command started (pid {pid}) was stopped"
        ));
        match EngineLock::holder(&watch.dir.lock_path()) {
            Ok(Some(other)) => error
                .with_note(&format!(
                    "an engine (pid {}) still runs for this project",
                    other.pid
                ))
                .with_fix("teapot proxy status"),
            Ok(None) | Err(_) => error,
        }
    })
}

/// What to say of `child`, which the start waited for in vain, when it is to
/// be left running: it said that it works, and the store of `dir` is being
/// upgraded, which a stop would undo. `None`: stop it.
fn left_upgrading(child: &mut Child, dir: &ProjectDir, progress: &StartProgress) -> Option<String> {
    let leave = progress.last().is_some()
        && upgrading(dir).is_some()
        && matches!(child.try_wait(), Ok(None));
    leave.then(|| {
        format!(
            "the background engine (pid {}) was left running, since a stop would undo the upgrade; it answers when it is done",
            child.id()
        )
    })
}

/// [`left_upgrading`] for `teapot demo --detach`, which showed nothing for
/// `stall`: the whole error (cr-26tw9r, th-28wnm7).
pub fn demo_left_upgrading(
    child: &mut Child,
    dir: &ProjectDir,
    progress: &StartProgress,
    log: &DetachLog,
    stall: Duration,
) -> Option<CommandError> {
    let note = left_upgrading(child, dir, progress)?;
    let last = progress.last()?;
    let status = CommandLine::with_classed(
        "teapot proxy status --project {}",
        &[(ArgClass::Filter, &dir.root().display())],
    );
    Some(
        start_timeout(&log.log_path, Some((&last, stall)), None)
            .with_note(&note)
            .with_fix(status),
    )
}

/// Stops and reaps the background process, and says whether it still ran.
/// Give the wrapper time to forward SIGTERM to playpen and reap its child.
fn stop_child(child: &mut Child) -> bool {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group};

    // An error is `ECHILD`: it is gone and reaped, and its pid may be another
    // process's by now.
    if !matches!(child.try_wait(), Ok(None)) {
        return false;
    }
    if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
        // Signal the wrapper once. A group TERM would reach playpen again
        // when the wrapper forwards it.
        let _ = kill_process(pid, Signal::TERM);
        let reap_deadline = deadline_after(Duration::from_secs(3));
        while !remaining_until(reap_deadline).is_zero() {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                use rustix::process::{WaitId, WaitIdOptions, waitid};
                let options = WaitIdOptions::NOHANG | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
                match waitid(WaitId::Pid(pid), options) {
                    Ok(None) | Err(rustix::io::Errno::INTR) => {}
                    Err(rustix::io::Errno::CHILD) => return true,
                    Ok(Some(_)) | Err(_) => break,
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            if child.try_wait().ok().flatten().is_some() {
                return true;
            }
            std::thread::sleep(POLL);
        }
        // Keep the wrapper PID reserved until the group signal is sent.
        // This also kills probes if the wrapper exited before forwarding.
        let _ = kill_process_group(pid, Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
    true
}

#[derive(Clone, Copy)]
struct LaunchWatch<'a> {
    dir: &'a ProjectDir,
    env: &'a Env,
    /// The instance ID the launched engine was given.
    instance: &'a str,
    log_path: &'a Path,
    stderr: &'a File,
    tui: bool,
    deadline: Instant,
    /// The time the engine has from each sign that it gets on.
    stall: Duration,
    progress: &'a StartProgress,
    say: &'a dyn Fn(&str),
    cancelled: &'a dyn Fn() -> bool,
}

/// Time between two lines of an engine's start shown to the person.
const SAY_EVERY: Duration = Duration::from_secs(10);

/// What a background engine says it does while it starts, read from the
/// capture of its standard error (bn-38jzk, [`crate::start_watch`]).
#[derive(Debug, Default)]
pub struct StartProgress {
    last: std::cell::RefCell<Option<String>>,
    /// When the person gets the next line.
    next: std::cell::Cell<Option<Instant>>,
}

impl StartProgress {
    /// Looks at the capture: true when the engine got on since the last look.
    /// `say` gets the first line, and one every [`SAY_EVERY`].
    pub fn look(&self, stderr: &File, say: &dyn Fn(&str)) -> bool {
        const WINDOW: u64 = 4096;
        let len = stderr.metadata().map_or(0, |m| m.len());
        let count = len.min(WINDOW);
        let mut bytes = vec![0; usize::try_from(count).unwrap_or_default()];
        if stderr.read_exact_at(&mut bytes, len - count).is_err() {
            return false;
        }
        let text = String::from_utf8_lossy(&bytes);
        // A whole line only: the last may still be written.
        let whole = text.rsplit_once('\n').map_or("", |(whole, _)| whole);
        let Some(line) = (whole.lines().rev()).find(|l| l.starts_with(START_LINE)) else {
            return false;
        };
        if self.last.borrow().as_deref() == Some(line) {
            return false;
        }
        *self.last.borrow_mut() = Some(line.to_owned());
        if (self.next.get()).is_none_or(|next| remaining_until(next).is_zero()) {
            self.next.set(Some(deadline_after(SAY_EVERY)));
            let line = crate::obs::mask::sanitize_line(line.as_bytes());
            say(&String::from_utf8_lossy(&line));
        }
        true
    }

    /// The last thing the engine said it does.
    #[must_use]
    pub fn last(&self) -> Option<String> {
        let last = self.last.borrow();
        let line = crate::obs::mask::sanitize_line(last.as_ref()?.as_bytes());
        let line = String::from_utf8_lossy(&line);
        Some(line.trim_start_matches(START_LINE).to_owned())
    }
}

/// The schema versions of the project store and of this build, when the store
/// is older: an engine that holds it is upgrading it.
#[must_use]
pub fn upgrading(dir: &ProjectDir) -> Option<(u32, u32)> {
    let latest = teapot_store::schema::LATEST;
    let stored = open::stored_version(dir)?;
    (stored > 0 && stored < latest).then_some((stored, latest))
}

struct Ready {
    reply: Reply<ProxyStarted>,
    log_path: Option<String>,
}

const START_TIMEOUT: &str = "engine-start-timeout";

/// The start's deadline passed. bn-20lyp: `failed` is why the last lookup of
/// the engine failed, if it did: escaped as [`startup_tail`] is, and bounded.
/// `stuck`: what the engine did last, and for how long nothing moved.
fn start_timeout(
    log_path: &Path,
    stuck: Option<(&str, Duration)>,
    failed: Option<&CommandError>,
) -> CommandError {
    let what = stuck.map_or_else(
        || "did not answer before its startup deadline".to_owned(),
        |(last, stall)| {
            format!(
                "has not got on for {} s, and does not answer yet; it was {last}",
                stall.as_secs()
            )
        },
    );
    let error = CommandError::system(
        START_TIMEOUT,
        format!("the background engine {what}{}", log_hint(log_path)),
    )
    .with_fix("teapot proxy start (in the foreground, to see why)");
    let Some(failed) = failed else { return error };
    let why = crate::obs::mask::sanitize_line(failed.message().as_bytes());
    let why = clipped_for_record(&String::from_utf8_lossy(&why), 1024);
    error.with_note(&format!("the last lookup failed: {why}"))
}

fn wait_up(child: &mut Child, watch: LaunchWatch<'_>) -> Result<Ready, CommandError> {
    let LaunchWatch {
        dir,
        env,
        instance,
        log_path,
        stderr,
        tui,
        mut deadline,
        stall,
        progress,
        say,
        cancelled,
    } = watch;
    let config = DiscoveryConfig {
        start_grace: Duration::from_millis(500),
        ..DiscoveryConfig::default()
    };
    // bn-20lyp: why the last lookup failed, for a start that times out.
    let mut failed: Option<CommandError> = None;
    loop {
        if cancelled() {
            return Err(CommandError::system(
                "engine-start-cancelled",
                "engine startup was interrupted",
            ));
        }
        if progress.look(stderr, say) {
            deadline = deadline_after(stall);
        }
        if remaining_until(deadline).is_zero() {
            let last = progress.last();
            let stuck = last.as_deref().map(|last| (last, stall));
            return Err(start_timeout(log_path, stuck, failed.as_ref()));
        }
        let exited = exit_status(child)?;
        // Short attempts also let a terminating TUI cancel an unresponsive launch.
        let attempt = deadline.min(deadline_after(Duration::from_secs(1)));
        // An answer counts even if the process just exited: a racing start
        // may have found another engine.
        let looked = find_engine_until(dir, env, &config, attempt);
        // Unreachable or busy is an engine that is not up yet.
        failed = looked.as_ref().err().cloned().filter(|error| {
            !matches!(
                error.reason(),
                reason::ENGINE_UNREACHABLE | reason::ENGINE_BUSY
            )
        });
        if let Ok(Some(mut found)) = looked {
            // Only the engine this start launched is reported as running, and
            // it is known by the instance ID it was given. Any other is
            // another start's: while the child runs, look again.
            let own = found.holder.instance == instance;
            let state = start_state(own, exited.is_some(), tui);
            if let Some(state) = state {
                // bn-2dth0: this start's own engine is up, so its answer may
                // take what is left of the start's time: the short attempt
                // has been spent in part. The wait still ends when the child
                // exits or the TUI cancels. A child that is gone keeps the
                // short attempt: its own refusal is reported soon.
                let result = if exited.is_some() {
                    detached_reply(&mut found, state, tui, attempt, &mut || true)
                } else {
                    reply_while_running(child, &mut found, state, tui, deadline, cancelled)
                };
                // An exit during the call makes `state` and the result old,
                // and a cancel ends the call: the next round takes either as
                // one seen before the call.
                if exited.is_none()
                    && (exit_status(child)?.is_some() || (result.is_err() && cancelled()))
                {
                    continue;
                }
                match result {
                    // Slow, not failed: ask again until the start's deadline.
                    Err(error) if error.reason() == reason::ENGINE_BUSY => {}
                    result => return result,
                }
            }
        }
        if let Some(status) = exited {
            // The child's own refusal (its last line, or its `Error: ` and
            // `Fix: ` lines) is read apart from the display tail: its class never
            // depends on the display cap or on what it said before.
            let whole = startup_refusal(stderr);
            let tail = startup_tail(stderr);
            if let Some(refusal) = whole.as_deref().and_then(|text| startup_error(text, tui)) {
                return Err(if log_path.exists() {
                    refusal.with_advice(Advice::new(
                        AdviceLevel::Info,
                        "engine-log",
                        format!("engine log: {}", log_path.display()),
                    ))
                } else {
                    refusal
                });
            }
            let message = format!(
                "the background engine exited ({status}) before it answered{}{}",
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(": {tail}")
                },
                log_hint(log_path)
            );
            // A refusal past the bound keeps the engine's exit status and
            // its class; only the text is withheld.
            let error = match (whole, exit_of(status)) {
                (None, Some(exit)) => withheld_refusal(
                    exit,
                    "the background engine",
                    "teapot proxy start (in the foreground, to see why)",
                ),
                _ => CommandError::system("engine-start-failed", message)
                    .with_fix("teapot proxy start (in the foreground, to see why)"),
            };
            return Err(error);
        }
        std::thread::sleep(POLL.min(remaining_until(deadline)));
    }
}

fn exit_status(child: &mut Child) -> Result<Option<ExitStatus>, CommandError> {
    child
        .try_wait()
        .map_err(|error| CommandError::system("detach-failed", error.to_string()))
}

/// bn-2dth0: [`detached_reply`] while `child` runs: one request, and a look
/// at the child and at `cancelled` every [`POLL`] while its answer is
/// awaited. When the child exits, or the start is cancelled, the call ends at
/// once; the caller looks at both before it uses the result.
fn reply_while_running(
    child: &mut Child,
    found: &mut FoundEngine,
    state: StartState,
    tui: bool,
    until: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<Ready, CommandError> {
    detached_reply(found, state, tui, until, &mut || {
        matches!(child.try_wait(), Ok(None)) && !cancelled()
    })
}

/// What the engine that welcomed this start is to it: `own` when it has the
/// instance ID the start gave to its child. The child's pid says nothing: it
/// may be a sandbox's wrapper. `None`: another engine answers while the child
/// still runs, so it is not known yet how the child ends.
const fn start_state(own: bool, exited: bool, tui: bool) -> Option<StartState> {
    match (own, exited) {
        (true, false) => Some(StartState::Running),
        (true, true) if tui => Some(StartState::Running),
        (_, true) => Some(StartState::AlreadyRunning),
        (false, false) => None,
    }
}

fn detached_reply(
    found: &mut FoundEngine,
    state: StartState,
    tui: bool,
    deadline: Instant,
    go_on: &mut dyn FnMut() -> bool,
) -> Result<Ready, CommandError> {
    let envelope = found.connection.call_watched(
        "proxy.status",
        &serde_json::json!({}),
        deadline,
        POLL,
        go_on,
    )?;
    let engine = envelope
        .value
        .get("engine")
        .cloned()
        .and_then(|e| serde_json::from_value::<EngineInfo>(e).ok());
    if tui {
        let engine = engine.as_ref().ok_or_else(|| {
            CommandError::system("engine-start-failed", "the engine did not identify itself")
        })?;
        if engine.pid != found.holder.pid
            || engine.instance != found.holder.instance
            || engine.project_id != found.connection.welcome().project
            || Path::new(&engine.control_socket) != found.socket
        {
            return Err(CommandError::system(
                "wrong-engine",
                "the engine status does not match the project lock",
            ));
        }
    }
    Ok(Ready {
        reply: Reply::new(ProxyStarted {
            state,
            engine,
            stopped: None,
        })
        .next("teapot proxy status"),
        log_path: envelope
            .value
            .pointer("/health/log/file/path")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// bn-3n727: a project directory that is locked for a moment (or by a
    /// start that has no lock record yet) is waited for, not reported; one
    /// that stays locked is.
    #[test]
    fn a_project_held_for_a_moment_is_no_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let env = Env::new().with("XDG_RUNTIME_DIR", tmp.path());
        let root = File::open(tmp.path()).expect("root");
        root.lock().expect("held");
        let config = DiscoveryConfig {
            start_grace: Duration::from_millis(100),
            ..DiscoveryConfig::default()
        };
        let error = project_holder(&dir, &env, &config, None).expect_err("held");
        assert_eq!(error.reason(), "project-held", "{error}");
        assert_eq!(error.class(), ErrorClass::System);

        let config = DiscoveryConfig {
            start_grace: Duration::from_secs(30),
            ..DiscoveryConfig::default()
        };
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            root.unlock().expect("released");
        });
        assert_eq!(project_holder(&dir, &env, &config, None), Ok(None));
        release.join().expect("released");
    }

    /// bn-3t691 (review cr-kmiuv9): a probe error is not a released lock.
    #[test]
    fn a_probe_error_does_not_end_the_wait_for_a_stop() {
        let io = || LockError::Io {
            path: PathBuf::from("/lock"),
            source: std::io::Error::from_raw_os_error(5),
        };
        let clock = SystemClock::shared();
        let began = clock.monotonic();
        let why = wait_gone_by(|| Err(io()), "a", Duration::from_millis(300))
            .expect_err("the wait times out");
        assert!(why.contains("engine lock"), "{why}");
        assert!(clock.monotonic().saturating_sub(began) >= Duration::from_millis(300));
        let unknown = wait_gone_by(
            || {
                Err(LockError::HeldUnknown {
                    path: PathBuf::from("/lock"),
                })
            },
            "a",
            Duration::from_millis(100),
        );
        assert!(unknown.is_err());
        // Free, or another instance, ends it.
        assert_eq!(wait_gone_by(|| Ok(None), "a", Duration::ZERO), Ok(()));
        let other = LockHolder {
            pid: 1,
            instance: "b".to_owned(),
        };
        assert_eq!(
            wait_gone_by(|| Ok(Some(other.clone())), "a", Duration::ZERO),
            Ok(())
        );
        // An error that then clears ends it.
        let mut n = 0;
        let ok = wait_gone_by(
            || {
                n += 1;
                if n < 3 { Err(io()) } else { Ok(None) }
            },
            "a",
            Duration::from_secs(5),
        );
        assert_eq!(ok, Ok(()));
    }

    /// What a [`Slow`] engine does with a `proxy.status`.
    #[derive(Clone, Copy)]
    enum Status {
        /// Answers after this long.
        After(Duration),
        /// Never answers.
        Never,
        /// Closes the connection.
        Close,
    }

    /// bn-2dth0: a stand-in engine: it holds the project's lock, welcomes
    /// every client at once, and is slow only with `proxy.status`. The
    /// "background process" of the start is a separate `sleep`.
    struct Slow {
        progress: StartProgress,
        tmp: tempfile::TempDir,
        dir: ProjectDir,
        env: Env,
        _project: teapot_store::project::Acquired,
        child: Child,
        capture: File,
        /// The instance ID the start gave its child; the engine's is `slow`.
        instance: &'static str,
    }

    impl Slow {
        /// The engine is the one the start launched, and the background
        /// process keeps running.
        fn own(status: Status) -> Self {
            Self::start(status, "slow", "exec sleep 600")
        }

        /// The start gave its child the instance ID `instance`, and that
        /// background process runs the shell script `script`.
        fn start(status: Status, instance: &'static str, script: &str) -> Self {
            use std::os::unix::net::UnixListener;
            use teapot_api::socket::protocol::{
                FrameDecoder, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, PROTOCOL_VERSION, ServerFrame,
                Welcome, encode,
            };
            let tmp = tempfile::tempdir().expect("tempdir");
            let env = Env::new().with("XDG_RUNTIME_DIR", tmp.path());
            let dir = ProjectDir::new(tmp.path().join("p"));
            let project = dir.acquire("slow").expect("a held project");
            let key = project_key(&dir, true).expect("project key");
            let runtime = dirs::runtime_dir(&env).expect("runtime dir");
            let paths = SocketPaths::new(&runtime, &key).expect("paths");
            paths.prepare().expect("socket directory");
            let listener = UnixListener::bind(paths.socket()).expect("bind");
            std::fs::set_permissions(paths.socket(), std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            let welcome = ServerFrame::Welcome(Welcome {
                protocol: PROTOCOL_VERSION,
                build: BUILD_VERSION.to_owned(),
                project: key.to_string(),
                instance: "slow".to_owned(),
                pid: std::process::id(),
                directory: None,
            });
            let welcome = encode(&welcome, MAX_SERVER_FRAME).expect("welcome");
            let reply = ServerFrame::done(
                1,
                &Ok(Envelope {
                    key: "proxy".into(),
                    value: serde_json::json!({"running": true}),
                    advice: Vec::new(),
                    exit: Exit::Success,
                }),
            );
            let reply = encode(&reply, MAX_SERVER_FRAME).expect("reply");
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let stream = stream.expect("accept");
                    let (welcome, reply) = (welcome.clone(), reply.clone());
                    std::thread::spawn(move || {
                        use std::io::Read as _;
                        let mut stream = teapot_test_support::sock::bounded(stream);
                        stream.write_all(&welcome).expect("welcome");
                        let mut decoder = FrameDecoder::new(MAX_CLIENT_FRAME);
                        let mut buf = [0; 4096];
                        let mut frames = 0;
                        // The hello, then the request.
                        while frames < 2 {
                            match stream.read(&mut buf) {
                                Ok(n) if n > 0 => decoder.push(&buf[..n]).expect("push"),
                                _ => return,
                            }
                            while decoder.next_frame().expect("frame").is_some() {
                                frames += 1;
                            }
                        }
                        match status {
                            Status::After(wait) => {
                                std::thread::sleep(wait);
                                // The client may have given up.
                                let _ = stream.write_all(&reply);
                            }
                            Status::Never => {
                                let _ = stream.read(&mut buf);
                            }
                            Status::Close => {}
                        }
                    });
                }
            });
            let capture = File::options()
                .create_new(true)
                .read(true)
                .append(true)
                .open(tmp.path().join("capture"))
                .expect("capture");
            let child = std::process::Command::new("sh")
                .args(["-c", script])
                .stderr(capture.try_clone().expect("the child's stderr"))
                .process_group(0)
                .spawn()
                .expect("sh");
            Self {
                tmp,
                dir,
                env,
                _project: project,
                child,
                capture,
                instance,
                progress: StartProgress::default(),
            }
        }

        fn wait(&mut self, bound: Duration) -> Result<Ready, CommandError> {
            self.wait_as(false, bound, &|| false)
        }

        fn wait_as(
            &mut self,
            tui: bool,
            bound: Duration,
            cancelled: &dyn Fn() -> bool,
        ) -> Result<Ready, CommandError> {
            wait_up_or_stop(
                &mut self.child,
                LaunchWatch {
                    dir: &self.dir,
                    env: &self.env,
                    instance: self.instance,
                    log_path: &self.tmp.path().join("no.log"),
                    stderr: &self.capture,
                    tui,
                    deadline: deadline_after(bound),
                    stall: bound,
                    progress: &self.progress,
                    say: &|_| {},
                    cancelled,
                },
            )
        }

        fn running(&mut self) -> bool {
            self.child.try_wait().expect("the child's status").is_none()
        }
    }

    impl Drop for Slow {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// bn-2dth0: an engine that takes longer than one short attempt for
    /// every answer is up. The start waits for its answer, not for a faster
    /// one, and leaves it running.
    #[test]
    fn a_start_waits_for_an_engine_that_answers_slowly() {
        let mut engine = Slow::own(Status::After(Duration::from_millis(1500)));
        let ready = engine
            .wait(Duration::from_secs(20))
            .map_err(|e| e.to_string())
            .map(|ready| ready.reply.value.state);
        assert_eq!(ready, Ok(StartState::Running));
        assert!(engine.running(), "the engine was stopped");
    }

    /// bn-2dth0: an engine that never answers ends the start at its
    /// deadline, as a start that timed out; the process it started is
    /// stopped, and the error says so. An engine that still holds the
    /// project is named.
    #[test]
    fn a_start_that_gets_no_answer_stops_its_engine_and_says_so() {
        let mut engine = Slow::own(Status::Never);
        let pid = engine.child.id();
        let error = engine
            .wait(Duration::from_millis(1500))
            .err()
            .expect("no answer");
        assert_eq!(error.reason(), "engine-start-timeout", "{error}");
        assert!(!engine.running(), "left running: {error}");
        let text = error.message();
        assert!(text.contains(&format!("(pid {pid}) was stopped")), "{text}");
        assert!(
            text.contains(&format!(
                "an engine (pid {}) still runs for this project",
                std::process::id()
            )),
            "{text}"
        );
        assert_eq!(error.fix(), Some("teapot proxy status"));
    }

    /// bn-2dth0: any other failure after the welcome stops it too: before,
    /// only a timeout did, and the engine ran on unnoticed.
    #[test]
    fn a_start_whose_connection_is_lost_stops_its_engine_and_says_so() {
        let mut engine = Slow::own(Status::Close);
        let pid = engine.child.id();
        let error = engine
            .wait(Duration::from_secs(20))
            .err()
            .expect("the connection closed");
        assert_eq!(error.reason(), reason::CONNECTION_LOST, "{error}");
        assert!(!engine.running(), "left running: {error}");
        assert!(
            error
                .message()
                .contains(&format!("(pid {pid}) was stopped")),
            "{error}"
        );
    }

    /// bn-2dth0 (th-1d0xfv): what the start's capture holds says nothing
    /// about whose engine answers. Empty (the disk is full), or full of what
    /// was said after the engine came up: its own engine is running.
    #[test]
    fn a_start_knows_its_engine_whatever_the_capture_holds() {
        for said in ["", "a line of the engine's noise\n"] {
            let mut engine = Slow::own(Status::After(Duration::ZERO));
            let noise = said.repeat(1000);
            assert!(said.is_empty() || noise.len() as u64 > 2 * STDERR_TAIL);
            engine.capture.write_all(noise.as_bytes()).expect("noise");
            let state = engine
                .wait(teapot_test_support::HANG_GUARD)
                .map(|ready| ready.reply.value.state);
            assert_eq!(state, Ok(StartState::Running), "{said:?}");
            assert!(engine.running(), "{said:?}: the engine was stopped");
        }
    }

    /// bn-2dth0 (th-3umqis): the start watches its process during the call
    /// with what it has: with no descriptor left, the answer still counts.
    #[test]
    fn a_status_call_needs_no_new_descriptor() {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let mut engine = Slow::own(Status::After(Duration::from_millis(100)));
        let mut found = find_engine(&engine.dir, &engine.env, &DiscoveryConfig::default())
            .expect("discovery")
            .expect("an engine");
        let limit = getrlimit(Resource::Nofile);
        let none = Rlimit {
            current: Some(0),
            maximum: limit.maximum,
        };
        setrlimit(Resource::Nofile, none).expect("no descriptors left");
        let refused = File::open(engine.tmp.path()).is_err();
        let ready = reply_while_running(
            &mut engine.child,
            &mut found,
            StartState::Running,
            false,
            deadline_after(Duration::from_secs(20)),
            &|| false,
        );
        setrlimit(Resource::Nofile, limit).expect("the limit is back");
        assert!(refused, "the limit did not hold");
        let state = ready.map(|ready| ready.reply.value.state);
        assert_eq!(state, Ok(StartState::Running));
    }

    /// bn-20lyp: a start whose every lookup failed says why; the reason and
    /// the class stay.
    #[test]
    fn a_start_that_times_out_names_the_last_lookup_error() {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let mut engine = Slow::own(Status::After(Duration::ZERO));
        let limit = getrlimit(Resource::Nofile);
        let none = Rlimit {
            current: Some(0),
            maximum: limit.maximum,
        };
        setrlimit(Resource::Nofile, none).expect("no descriptors left");
        let result = engine.wait(Duration::from_millis(300));
        setrlimit(Resource::Nofile, limit).expect("the limit is back");
        let error = result.map(|_| ()).expect_err("no lookup worked");
        assert_eq!(error.reason(), "engine-start-timeout", "{error}");
        assert_eq!(error.class(), ErrorClass::System);
        assert!(error.message().contains("Too many open files"), "{error}");
    }

    /// bn-38jzk: each new line of the engine's start is seen once, a line still
    /// being written is not, and the person gets the first at once.
    #[test]
    fn the_lines_of_a_start_are_read_whole_and_once() {
        let mut capture = tempfile::tempfile().expect("capture");
        let progress = StartProgress::default();
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let mut look = |text: &str| {
            capture.write_all(text.as_bytes()).expect("write");
            progress.look(&capture, &say)
        };
        assert!(!look("a warning\n"));
        assert!(!look(&format!("{START_LINE}schema 26")));
        assert!(look(" of 27 (2 s)\n"));
        assert!(!look("another warning\n"));
        assert!(look(&format!("{START_LINE}schema 26 of 27 (4 s)\n")));
        assert!(!look(""));
        assert_eq!(progress.last().as_deref(), Some("schema 26 of 27 (4 s)"));
        assert_eq!(
            *said.borrow(),
            [format!("{START_LINE}schema 26 of 27 (2 s)")]
        );
        assert_eq!(startup_tail(&capture), "a warning\nanother warning");
    }

    /// bn-20lyp: a lookup error can hold a path or an engine's own words.
    #[test]
    fn a_lookup_error_in_the_timeout_is_escaped_and_bounded() {
        let failed = CommandError::system("x", format!("\u{1b}[2J{}", "long ".repeat(2000)));
        let error = start_timeout(Path::new("no.log"), None, Some(&failed));
        assert!(
            error.message().contains("lookup failed: \\u001b[2Jlong"),
            "{error}"
        );
        assert!(error.message().len() < 1300, "{}", error.message().len());
    }

    /// bn-20lyp: an engine that is not up yet is no failed lookup: nobody
    /// holds the lock, or its holder has no socket yet.
    #[test]
    fn an_engine_that_is_not_up_yet_is_no_lookup_error() {
        for held in [false, true] {
            let mut engine = Slow::own(Status::Never);
            let empty = ProjectDir::new(engine.tmp.path().join("empty"));
            if held {
                let key = project_key(&engine.dir, true).expect("project key");
                let runtime = dirs::runtime_dir(&engine.env).expect("runtime dir");
                let paths = SocketPaths::new(&runtime, &key).expect("paths");
                std::fs::remove_file(paths.socket()).expect("the socket");
            } else {
                engine.dir = empty;
            }
            let error = engine
                .wait(Duration::from_millis(800))
                .map(|_| ())
                .expect_err("no engine");
            assert_eq!(error.reason(), "engine-start-timeout", "{error}");
            assert!(!error.message().contains("lookup"), "{held}: {error}");
        }
    }

    /// bn-2dth0: the TUI's start waits for a slow answer too, not only for
    /// one that comes within a short attempt. This stand-in's answer names no
    /// engine, which the TUI refuses: the refusal shows the answer was read.
    #[test]
    fn a_tui_start_waits_for_an_engine_that_answers_slowly() {
        let mut engine = Slow::own(Status::After(Duration::from_millis(1500)));
        let error = engine
            .wait_as(true, Duration::from_secs(20), &|| false)
            .map(|ready| ready.reply.value.state)
            .expect_err("no engine named");
        assert!(
            error.message().contains("did not identify itself"),
            "{error}"
        );
    }

    /// bn-2dth0: a TUI's cancel ends the wait for an answer that does not
    /// come, and stops the engine it started.
    #[test]
    fn a_cancel_ends_the_wait_for_an_answer() {
        let mut engine = Slow::own(Status::Never);
        let clock = SystemClock::shared();
        let began = clock.monotonic();
        let took = || clock.monotonic().saturating_sub(began);
        let error = engine
            .wait_as(true, Duration::from_secs(60), &|| {
                took() > Duration::from_millis(500)
            })
            .map(|ready| ready.reply.value.state)
            .expect_err("cancelled");
        assert_eq!(error.reason(), "engine-start-cancelled", "{error}");
        assert!(took() < Duration::from_secs(20), "{:?}", took());
        assert!(!engine.running(), "left running: {error}");
    }

    /// bn-2dth0: a TUI's engine whose reaper thread could not be made is
    /// reaped when it is waited for.
    #[test]
    fn an_engine_without_a_reaper_thread_is_reaped_when_waited_for() {
        let child = std::process::Command::new("sh")
            .args(["-c", "sleep 0.2; exit 3"])
            .spawn()
            .expect("sh");
        let reaper = Reaper::Here(std::sync::Arc::new(Mutex::new(child)));
        assert!(reaper.wait(deadline_after(Duration::ZERO)).is_none());
        let exit = reaper
            .wait(deadline_after(Duration::from_secs(20)))
            .expect("it exits")
            .expect("reaped");
        assert_eq!(exit.code(), Some(3));
    }

    /// The background process refuses to start after 300 ms: the start has
    /// seen it run by then.
    const REFUSES: &str = "sleep 0.3; echo 'Error: no room (no-room)' >&2; exit 2";

    /// bn-2dth0 (th-254ozl): the background process exits while another
    /// engine's slow answer is on its way. The start reports the refusal of
    /// its own process, not a running engine.
    #[test]
    fn a_start_whose_process_exits_does_not_report_another_engines_answer() {
        let mut engine = Slow::start(Status::After(Duration::from_millis(1500)), "other", REFUSES);
        let error = engine
            .wait(Duration::from_secs(20))
            .map(|ready| ready.reply.value.state)
            .expect_err("the process refused");
        assert_eq!(error.reason(), "engine-start-failed", "{error}");
        assert!(error.message().contains("no room"), "{error}");
    }

    /// bn-2dth0 (th-254ozl): nobody answers and the background process
    /// exits: reported then, not at the start's deadline. Also when the call
    /// is already on its way to this start's own engine (its process may be
    /// a sandbox's).
    #[test]
    fn a_process_that_exits_ends_the_wait_for_an_answer() {
        for instance in ["other", "slow"] {
            let mut engine = Slow::start(Status::Never, instance, REFUSES);
            let clock = SystemClock::shared();
            let began = clock.monotonic();
            let error = engine
                .wait(Duration::from_secs(60))
                .map(|ready| ready.reply.value.state)
                .expect_err("the process refused");
            assert_eq!(
                error.reason(),
                "engine-start-failed",
                "{instance:?}: {error}"
            );
            assert!(error.message().contains("no room"), "{error}");
            let took = clock.monotonic().saturating_sub(began);
            assert!(took < Duration::from_secs(20), "{instance:?}: {took:?}");
        }
    }

    /// bn-2dth0: an engine that answers at once but is not the one this
    /// start launched is never reported as started: once the process has
    /// given way to it, it was already running.
    #[test]
    fn another_starts_engine_is_reported_as_already_running() {
        let mut engine = Slow::start(Status::After(Duration::ZERO), "other", REFUSES);
        let state = engine
            .wait(Duration::from_secs(20))
            .map(|ready| ready.reply.value.state);
        assert_eq!(state, Ok(StartState::AlreadyRunning));
    }

    use std::os::unix::fs::PermissionsExt as _;

    /// A real start-up capture (bn-3mc2): the state directory is the
    /// test's, and `said` is what the engine "wrote" on standard error.
    fn capture_with(said: &[u8]) -> (tempfile::TempDir, DetachLog) {
        use std::io::Write as _;
        let state = tempfile::tempdir().expect("state directory");
        let env = Env::new().with("XDG_STATE_HOME", state.path());
        let log = detach_log(&env).expect("a detach log");
        log.reader()
            .expect("a handle on the capture")
            .write_all(said)
            .expect("the engine's stderr");
        (state, log)
    }

    /// The tail shown after a failed start is bounded: 100 KiB of
    /// standard error gives the last lines that fit in [`STDERR_TAIL`]
    /// bytes, whole, and never a byte more.
    #[test]
    fn the_tail_of_an_oversized_stderr_is_bounded_and_ends_with_the_last_line() {
        let said = "line 00000 of the engine's noise\n".repeat(4000);
        let said = said
            .lines()
            .enumerate()
            .map(|(n, l)| l.replace("00000", &format!("{n:05}")) + "\n")
            .collect::<Vec<_>>()
            .concat();
        assert!(said.len() > 100_000);
        let (_state, log) = capture_with(said.as_bytes());
        let tail = startup_tail(&log.reader().expect("reader"));
        assert!(
            tail.len() as u64 <= STDERR_TAIL,
            "{} bytes shown",
            tail.len()
        );
        assert!(tail.len() as u64 > STDERR_TAIL / 2, "{} bytes", tail.len());
        assert!(tail.ends_with("line 03999 of the engine's noise"), "{tail}");
        // Whole lines only: the first one shown is a complete line.
        assert!(tail.starts_with("line "), "{tail}");
        assert!(tail.lines().all(|l| l.ends_with("of the engine's noise")));
    }

    /// Escaping can make a line longer (a control character is six
    /// bytes): the bound holds for what is shown, not for what was read.
    #[test]
    fn the_bound_holds_after_the_lines_are_made_safe() {
        let mut said = Vec::new();
        for _ in 0..40 {
            said.extend_from_slice(&[0x1b; 200]);
            said.push(b'\n');
        }
        said.extend_from_slice(b"last line\n");
        let (_state, log) = capture_with(&said);
        let tail = startup_tail(&log.reader().expect("reader"));
        assert!(tail.len() as u64 <= STDERR_TAIL, "{} bytes", tail.len());
        assert!(tail.ends_with("last line"), "{tail}");
        assert!(!tail.contains('\u{1b}'), "a raw escape was shown");
        assert!(tail.contains("\\u001b"), "the escapes are written out");
    }

    /// One line longer than the whole bound is not shown, and nothing
    /// before it: no half of a line is ever the tail.
    #[test]
    fn a_line_over_the_bound_is_withheld_whole() {
        let mut said = b"first\n".to_vec();
        said.extend(std::iter::repeat_n(b'x', 20_000));
        said.extend_from_slice(b"\nlast\n");
        let (_state, log) = capture_with(&said);
        assert_eq!(startup_tail(&log.reader().expect("reader")), "last");
    }

    /// A secret the engine registered is masked in the tail, wherever it is
    /// in the child's stderr, and so is a hostile byte.
    #[test]
    fn a_registered_secret_and_hostile_bytes_do_not_reach_the_tail() {
        let secret = "bn3mc2-tail-secret-0123456789abcdef";
        teapot_core::redact::literal::register(secret.as_bytes()).expect("register");
        let said = format!(
            "error: cannot start {secret}\nforged \u{1b}[2J\u{202e}line\nand {secret} again\n"
        );
        let (_state, log) = capture_with(said.as_bytes());
        let tail = startup_tail(&log.reader().expect("reader"));
        assert!(!tail.contains(secret), "{tail}");
        assert!(tail.contains("error: cannot start "), "{tail}");
        assert!(tail.contains("again"), "{tail}");
        assert!(
            !tail.contains('\u{1b}') && !tail.contains('\u{202e}'),
            "{tail:?}"
        );
    }

    /// The display cap decides only what is shown, never the verdict
    /// (review cr-35e7m7): a refusal that is one JSON line over
    /// [`STDERR_TAIL`] is withheld from the tail but read whole as the
    /// child's refusal, and its error class comes through.
    #[test]
    fn a_refusal_over_the_display_tail_is_still_read_whole() {
        let reason = "upstream-proxy-refused";
        let error = CommandError::refused(reason, "x".repeat(9000));
        let line = serde_json::to_string(&error.to_envelope().to_value()).expect("json");
        assert!(line.len() as u64 > STDERR_TAIL);
        let (_state, log) = capture_with(format!("{line}\n").as_bytes());
        let capture = log.reader().expect("reader");
        assert_eq!(startup_tail(&capture), "", "the display cap withholds it");
        let whole = startup_refusal(&capture).expect("within the refusal bound");
        let parsed = startup_error(&whole, false).expect("the child's refusal");
        assert_eq!(parsed.reason(), reason);
        assert_eq!(parsed.message().len(), 9000);
        assert_eq!(log.refusal().as_deref(), Some(whole.as_str()));
    }

    /// Past [`REFUSAL_BOUND`] the text is `None`, never cut, and the caller's
    /// error keeps the exit class and says the text is withheld.
    #[test]
    fn a_refusal_past_its_bound_is_withheld_whole_and_keeps_the_class() {
        let said = vec![b'x'; usize::try_from(REFUSAL_BOUND).expect("fits") + 1];
        let (_state, log) = capture_with(&said);
        assert_eq!(startup_refusal(&log.reader().expect("reader")), None);
        assert_eq!(log.refusal(), None);
        let error = withheld_refusal(Exit::Usage, "the background demo", "teapot demo");
        assert_eq!(error.class(), ErrorClass::Usage);
        assert_eq!(error.reason(), "startup-refusal-withheld");
        assert!(error.message().contains("not shown"), "{}", error.message());
        assert_eq!(
            withheld_refusal(Exit::Refused, "x", "y").class(),
            ErrorClass::Refused
        );
        // Exactly at the bound it is still read.
        let (_state, log) = capture_with(&said[1..]);
        assert!(log.refusal().is_some());
    }

    /// The refusal is masked like the tail: a registered secret and hostile
    /// bytes do not reach it.
    #[test]
    fn the_refusal_is_masked_like_the_tail() {
        let secret = "bn3mc2-refusal-secret-0123456789abcdef";
        teapot_core::redact::literal::register(secret.as_bytes()).expect("register");
        let said = format!("Error: {secret} (r)\nFix: forged \u{1b}[2J\u{202e}x\n");
        let (_state, log) = capture_with(said.as_bytes());
        let text = log.refusal().expect("within the bound");
        assert!(!text.contains(secret), "{text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        assert!(text.starts_with("Error: "), "{text}");
    }

    /// The reviewer's fixture (review cr-35e7m7, round 2): 32,768 lines of
    /// `n`, then one short refusal envelope.
    fn preamble_then(last: &str) -> Vec<u8> {
        let mut said = b"n\n".repeat(32_768);
        said.extend_from_slice(last.as_bytes());
        said.push(b'\n');
        said
    }

    fn envelope_line(message: &str) -> String {
        let error = CommandError::refused("upstream-proxy-refused", message);
        serde_json::to_string(&error.to_envelope().to_value()).expect("json")
    }

    /// The bound applies to the refusal, not to what came before it: a long
    /// preamble does not cost the final short refusal its reason.
    #[test]
    fn a_short_final_refusal_after_a_long_preamble_keeps_its_reason() {
        let line = envelope_line("port unavailable");
        let said = preamble_then(&line);
        assert!(said.len() as u64 > REFUSAL_BOUND, "the preamble is long");
        let (_state, log) = capture_with(&said);
        let text = log.refusal().expect("the refusal is short");
        assert_eq!(text, line, "only the final line, never the preamble");
        let error = startup_error(&text, false).expect("the child's refusal");
        assert_eq!(error.reason(), "upstream-proxy-refused");
        assert_eq!(error.message(), "port unavailable");
    }

    /// The bound is on the final line alone: exactly the bound is read, one
    /// byte more is withheld whole, whatever came before it.
    #[test]
    fn a_final_line_just_under_and_just_over_the_bound_after_a_preamble() {
        let bound = usize::try_from(REFUSAL_BOUND).expect("fits");
        for (len, read) in [(bound - 1, true), (bound, true), (bound + 1, false)] {
            let last = "x".repeat(len);
            let (_state, log) = capture_with(&preamble_then(&last));
            assert_eq!(log.refusal().is_some(), read, "a final line of {len} bytes");
            if read {
                assert_eq!(log.refusal().as_deref(), Some(last.as_str()));
            }
        }
        // The same for a JSON envelope: the message grows the line.
        let fixed = envelope_line("").len();
        let under = envelope_line(&"m".repeat(bound - fixed));
        let over = envelope_line(&"m".repeat(bound - fixed + 1));
        assert_eq!(under.len(), bound);
        let (_state, log) = capture_with(&preamble_then(&under));
        let text = log.refusal().expect("at the bound");
        assert_eq!(
            startup_error(&text, false).map(|e| e.message().len()),
            Some(bound - fixed)
        );
        let (_state, log) = capture_with(&preamble_then(&over));
        assert_eq!(log.refusal(), None);
    }

    /// What came before the final line is never read as the refusal: an
    /// earlier envelope followed by a plain final line is not a refusal.
    #[test]
    fn an_earlier_envelope_is_not_the_refusal_when_the_last_line_is_plain() {
        let said = format!("{}\nn\n", envelope_line("old news"));
        let (_state, log) = capture_with(said.as_bytes());
        let text = log.refusal().expect("short");
        assert_eq!(text, "n");
        assert!(startup_error(&text, true).is_none());
    }

    /// Text mode is two lines: the refusal is the `Error: ` line and the
    /// `Fix: ` line after it, and what came before them is left out.
    #[test]
    fn a_text_mode_refusal_is_its_error_line_and_what_follows_it() {
        let said = preamble_then("Error: no pass (pass-not-found)\nFix: teapot pass add");
        let (_state, log) = capture_with(&said);
        assert_eq!(
            log.refusal().as_deref(),
            Some("Error: no pass (pass-not-found)\nFix: teapot pass add")
        );
    }

    /// A text-mode error whose message is over the bound is withheld whole,
    /// though its `Fix: ` line is short: the reason is never half shown.
    #[test]
    fn a_text_mode_error_over_the_bound_is_withheld_though_its_fix_is_short() {
        let bound = usize::try_from(REFUSAL_BOUND).expect("fits");
        let error = format!("Error: {} (pass-not-found)", "x".repeat(bound));
        let (_state, log) = capture_with(&preamble_then(&format!("{error}\nFix: teapot")));
        assert_eq!(log.refusal(), None);
        // A `Fix: ` line after something else is the final line alone.
        let (_state, log) = capture_with(&preamble_then("Fix: teapot"));
        assert_eq!(log.refusal().as_deref(), Some("Fix: teapot"));
    }

    fn watch_start(
        dir: &tempfile::TempDir,
        capture: &File,
        exit: i32,
    ) -> Result<Ready, CommandError> {
        let runtime = dir.path().join("run");
        std::fs::create_dir_all(&runtime).expect("runtime");
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))
            .expect("private runtime");
        let env = Env::new()
            .with("XDG_STATE_HOME", dir.path().join("state"))
            .with("XDG_DATA_HOME", dir.path().join("data"))
            .with("XDG_CONFIG_HOME", dir.path().join("config"))
            .with("XDG_RUNTIME_DIR", &runtime);
        let project = ProjectDir::new(dir.path().join("project"));
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("exit {exit}"))
            .spawn()
            .expect("a child that exits");
        wait_up(
            &mut child,
            LaunchWatch {
                dir: &project,
                env: &env,
                instance: "none",
                log_path: &dir.path().join("none.log"),
                stderr: capture,
                tui: false,
                deadline: deadline_after(Duration::from_secs(20)),
                stall: Duration::from_secs(20),
                progress: &StartProgress::default(),
                say: &|_| {},
                cancelled: &|| false,
            },
        )
    }

    /// `proxy start --detach`'s path (`wait_up`): the reviewer's fixture
    /// keeps the child's reason and message.
    #[test]
    fn a_failed_proxy_start_after_a_long_preamble_keeps_the_childs_refusal() {
        let (state, log) = capture_with(&preamble_then(&envelope_line("port unavailable")));
        let Err(error) = watch_start(&state, &log.reader().expect("reader"), 4) else {
            panic!("the child exited");
        };
        assert_eq!(error.reason(), "upstream-proxy-refused");
        assert_eq!(error.message(), "port unavailable");
    }

    /// Past the bound, the final line alone is withheld whole with the
    /// child's exit class, whatever the preamble.
    #[test]
    fn a_failed_proxy_start_with_an_overlong_final_line_keeps_the_class() {
        let bound = usize::try_from(REFUSAL_BOUND).expect("fits");
        let (state, log) = capture_with(&preamble_then(&"x".repeat(bound + 1)));
        let Err(error) = watch_start(&state, &log.reader().expect("reader"), 4) else {
            panic!("the child exited");
        };
        assert_eq!(error.reason(), "startup-refusal-withheld");
        assert_eq!(error.class(), ErrorClass::Refused);
    }

    /// The capture of a start that came to nothing is removed, and its set
    /// goes with it when the engine never made its log (bn-3mc2, item 3's
    /// shared path: `proxy start --detach` and `demo --detach` end here).
    #[test]
    fn a_failed_start_that_made_no_log_leaves_no_file_behind() {
        let (state, log) = capture_with(b"error: refused\n");
        let logs = state.path().join("teapot/logs");
        let names = |dir: &Path| -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .expect("logs dir")
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        assert_eq!(names(&logs).len(), 2, "{:?}", names(&logs));
        log.finish(true);
        assert_eq!(names(&logs), Vec::<String>::new());
    }

    /// Only the engine that has the instance ID the start gave its child is
    /// that start's own.
    #[test]
    fn a_start_owns_only_the_engine_with_the_instance_it_chose() {
        for tui in [false, true] {
            assert_eq!(start_state(true, false, tui), Some(StartState::Running));
            assert_eq!(start_state(false, false, tui), None);
            assert_eq!(
                start_state(false, true, tui),
                Some(StartState::AlreadyRunning)
            );
        }
        assert_eq!(start_state(true, true, true), Some(StartState::Running));
        assert_eq!(
            start_state(true, true, false),
            Some(StartState::AlreadyRunning)
        );
    }

    #[test]
    fn the_inner_result_is_published_once_and_never_follows_a_symlink() {
        let dir = tempfile::tempdir().expect("scratch");
        let project = ProjectDir::new(dir.path());
        let launch = project.store().join("playpen-fixture");
        std::fs::create_dir_all(&launch).expect("launch");
        let result = launch.join("result.json");
        let held = inner_result_dir(&project, &result).expect("the launch directory");
        assert!(inner_result_dir(&project, &launch.join("other")).is_none());
        let first = Err(CommandError::system("fixture-first", "first result"));
        write_inner_result(&held, &first);
        let second = Err(CommandError::system("fixture-second", "second result"));
        write_inner_result(&held, &second);
        assert_eq!(
            read_inner_result(&result)
                .expect("result")
                .expect_err("first error")
                .reason(),
            "fixture-first"
        );

        let target = dir.path().join("target");
        std::fs::rename(&result, &target).expect("save result");
        std::os::unix::fs::symlink(&target, &result).expect("result link");
        write_inner_result(&held, &second);
        assert!(read_inner_result(&result).is_none());
        assert_eq!(
            read_inner_result(&target)
                .expect("target")
                .expect_err("unchanged error")
                .reason(),
            "fixture-first"
        );

        // bn-2025i: another store at its path gets nothing.
        let moved = dir.path().join("moved");
        std::fs::rename(project.store(), &moved).expect("take the store");
        std::fs::create_dir_all(&launch).expect("another");
        std::fs::remove_file(moved.join("playpen-fixture/result.json")).expect("the link");
        write_inner_result(&held, &second);
        assert!(!result.exists());
        assert!(moved.join("playpen-fixture/result.json").exists());
    }

    #[test]
    fn listen_overrides_address_and_port() {
        let base = teapot_store::config::proxy::Proxy::default()
            .settings()
            .expect("defaults");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9123);
        let set = apply_listen(base.clone(), Some(addr));
        assert_eq!(set.address, addr.ip());
        assert_eq!(set.port, PortChoice::Exact(9123));
        assert_eq!(apply_listen(base.clone(), None), base);
    }

    #[test]
    fn resume_errors_have_reasons_and_fixes() {
        let still = resume_error(&ResumeError::StillExhausted(
            teapot_store::budget::BudgetLimit::Store { used: 2, max: 1 },
        ));
        assert_eq!(still.exit(), Exit::System);
        assert_eq!(still.reason(), "capture-still-exhausted");
        assert!(still.fix().is_some_and(|f| f.contains("[budget]")));
        assert_eq!(
            resume_error(&ResumeError::NotFailed("capturing")).exit(),
            Exit::Usage
        );
    }

    #[test]
    fn capture_events_name_the_reason() {
        assert_eq!(
            capture_event(&CaptureState::Capturing),
            EngineEvent::CaptureChanged {
                capturing: true,
                reason: None
            }
        );
    }
}
