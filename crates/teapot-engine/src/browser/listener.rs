//! Each `teapot browser` session's own proxy listener (bn-2bfz, plan 6.3
//! "Listeners").
//!
//! The browser's `--proxy-server` names a loopback listener opened for its
//! session alone, on a free port, and closed with it. What arrives there is
//! relayed as on the main listener (provenance `relayed`, the same gate,
//! pool, capture and counters: the listener's connection context is a
//! [`ConnContext::sibling`] of the main one), with one difference: with
//! `[browser] refuse-own-traffic` on (the default), only what shows that a
//! page the person uses asked for it is relayed as browsing, and the
//! browser's own calls, those the table knows and any other, are refused
//! there ([`super::own_traffic`], bn-1hox). The main listener never refuses
//! them.
//!
//! Every browser listener (this one, and a crawl's or a clearance solve's
//! job listener) holds a closed [`SandboxGate`] (bn-3a3c): it closes each
//! connection unread until the browser's sandbox is verified
//! (`super::launch`, "The sandbox gate").
//!
//! The listener joins the engine's `relay::loop_guard::OwnListeners` set while it runs, so a
//! request on any listener to it (or from it to the main one) is refused as
//! a loop. `proxy status` lists it ([`BrowserListeners::status`]) with its
//! refusal count, and keeps the total of sessions that have ended.
//!
//! # Lifetime
//!
//! The engine installs a starter once its main connection context exists
//! ([`BrowserListeners::install`]). [`BrowserListeners::open`] binds and
//! returns a [`SessionListener`] whose accept loop the `browser` command
//! polls alongside the session, in the command's own task: nothing is
//! spawned outside it. [`SessionListener::close`] stops accepting, ends the
//! connections within the shutdown grace and waits for that. Dropping a
//! `SessionListener` (the command was cancelled) drops the accept loop,
//! which closes the listener and its connections' region, and leaves the
//! listener set and the status list.
//!
//! Owner: bn-2bfz.

use std::future::{Future, poll_fn};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use asupersync::Cx;
use asupersync::signal::ShutdownController;
use serde::Serialize;

use super::gate_listener::GatedListener;
use super::own_traffic::OwnTraffic;
use super::sandbox::SandboxGate;
use crate::dispatch::{ConnContext, Dispatcher};
use crate::jobs::listener::{JobListener, JobListenerError};
use crate::listener::{self, ListenError, ListenerStats, ServeConfig, StatsSnapshot};
use crate::relay::loop_guard::Joined;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The accept loop of a session listener, polled by the `browser` command.
type ServeFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Why no session listener could be opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The engine has no starter (a bug: [`BrowserListeners::install`] runs
    /// at start-up).
    #[error("the engine cannot open a listener for the browser yet")]
    NotReady,
    /// [`BrowserListeners::close_all`] ran.
    #[error("the engine is stopping")]
    Stopping,
    /// Binding failed.
    #[error(transparent)]
    Listen(#[from] ListenError),
    /// The operating system could not issue the listener's private browser
    /// capability.
    #[error(transparent)]
    Capability(#[from] crate::clearance::capture::CapabilityError),
}

/// Opens session listeners; the engine's one, generic over its resolver and
/// dialer, behind a trait object so [`crate::engine::EngineCtx`] is not.
trait Starter: Send + Sync {
    fn open(&self, own: Option<Arc<OwnTraffic>>, gate: SandboxGate) -> Result<Opened, OpenError>;

    /// bn-241n: a job's listener, bound like a session's and served in the
    /// job's region (`crate::jobs::listener`).
    fn open_job(
        &self,
        job: &crate::jobs::JobRef,
        origin: teapot_core::flow::Origin,
        sessions: Option<&crate::sessions::Sessions>,
    ) -> Result<JobListener, JobListenerError>;

    fn open_clearance_solve(
        &self,
        job: &crate::jobs::JobRef,
        capture: Arc<crate::clearance::jobs::JobCapture>,
    ) -> Result<JobListener, JobListenerError>;
}

struct Opened {
    addr: SocketAddr,
    serve: ServeFuture,
    stop: Arc<ShutdownController>,
    stats: Arc<ListenerStats>,
    joined: Joined,
    capture_capability: Option<crate::clearance::capture::CaptureCapability>,
}

struct Start<R, D: Dial> {
    ctx: Arc<ConnContext<R, D>>,
    address: IpAddr,
    backlog: u32,
    config: ServeConfig,
}

impl<R, D: Dial> Start<R, D> {
    /// bn-3a3c (th-1l6xsm): every browser listener (a session's, a browser
    /// crawl's, a clearance solve's) reserves its port here and listens
    /// only while `gate` is open (`browser::gate_listener`).
    fn reserve(&self, gate: &SandboxGate) -> Result<GatedListener, ListenError> {
        GatedListener::reserve(self.address, self.backlog, gate).map_err(|source| ListenError::Io {
            addr: SocketAddr::new(self.address, 0),
            source,
        })
    }
}

impl<R: Resolve + 'static, D: Dial> Starter for Start<R, D> {
    fn open(&self, own: Option<Arc<OwnTraffic>>, gate: SandboxGate) -> Result<Opened, OpenError> {
        let bound = self.reserve(&gate)?;
        let addr = bound.addr();
        let (clearance_capture, capture_capability) = self
            .ctx
            .clearance_capture
            .as_ref()
            .map(|capture| capture.arm(self.ctx.clock.monotonic()))
            .transpose()?
            .map_or((None, None), |(capture, capability)| {
                (Some(capture), Some(capability))
            });
        let mut ctx = self.ctx.sibling(own);
        ctx.clearance_capture = clearance_capture;
        ctx.sandbox_gate = Some(gate);
        let ctx = Arc::new(ctx);
        let joined = ctx.listeners.join(addr);
        let stats = Arc::new(ListenerStats::default());
        let stop = Arc::new(ShutdownController::new());
        let mut wait = stop.subscribe();
        let config = self.config;
        let serve_stats = Arc::clone(&stats);
        let serve = Box::pin(async move {
            let Some(cx) = Cx::current() else {
                tracing::warn!("the browser listener has no runtime context");
                return;
            };
            let report = listener::serve(
                &cx,
                bound,
                Arc::new(Dispatcher),
                ctx,
                config,
                serve_stats,
                async move { wait.wait().await },
            )
            .await;
            tracing::debug!(listener = %addr, ?report, "browser listener stopped");
        });
        Ok(Opened {
            addr,
            serve,
            stop,
            stats,
            joined,
            capture_capability,
        })
    }

    fn open_job(
        &self,
        job: &crate::jobs::JobRef,
        origin: teapot_core::flow::Origin,
        sessions: Option<&crate::sessions::Sessions>,
    ) -> Result<JobListener, JobListenerError> {
        // A job listener opened here is a browser's: gated (bn-3a3c).
        let gate = SandboxGate::new();
        let bound = self.reserve(&gate)?;
        JobListener::serve_on(
            job,
            origin,
            &self.ctx,
            bound,
            self.config,
            sessions,
            Some(gate),
        )
    }

    fn open_clearance_solve(
        &self,
        job: &crate::jobs::JobRef,
        capture: Arc<crate::clearance::jobs::JobCapture>,
    ) -> Result<JobListener, JobListenerError> {
        let gate = SandboxGate::new();
        let bound = self.reserve(&gate)?;
        JobListener::serve_clearance_solve_on(
            job,
            &self.ctx,
            bound,
            self.config,
            capture,
            Some(gate),
        )
    }
}

/// One live session listener, as status shows it.
#[derive(Debug)]
struct Live {
    addr: SocketAddr,
    stop: Arc<ShutdownController>,
    own: Option<Arc<OwnTraffic>>,
    stats: Arc<ListenerStats>,
}

/// The engine's session listeners: the starter, the live ones, the total
/// refused by sessions that ended.
#[derive(Default)]
pub struct BrowserListeners {
    starter: OnceLock<Box<dyn Starter>>,
    live: Mutex<Vec<Arc<Live>>>,
    refused_ended: AtomicU64,
    /// The engine stops: no session opens any more. Set and read under the
    /// lock of `live`.
    closed: AtomicBool,
}

impl std::fmt::Debug for BrowserListeners {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserListeners")
            .field("ready", &self.starter.get().is_some())
            .field("live", &self.lock().len())
            .field("refused_ended", &self.refused_ended)
            .field("closed", &self.closed)
            .finish()
    }
}

/// `proxy status`: the session listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrowserListenersStatus {
    /// The listeners of the `teapot browser` sessions running now.
    pub listeners: Vec<SessionListenerStatus>,
    /// Requests of the browser's own refused, by every session since the
    /// engine started.
    pub refused_own_traffic: u64,
}

/// One session listener in `proxy status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionListenerStatus {
    /// Its address.
    pub listener: SocketAddr,
    /// Whether it refuses the browser's own service calls
    /// (`[browser] refuse-own-traffic`).
    pub refuse_own_traffic: bool,
    /// How many it refused.
    pub refused_own_traffic: u64,
    /// Its connection counters.
    pub connections: StatsSnapshot,
}

impl BrowserListeners {
    /// None open, no starter yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Live>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets [`BrowserListeners::open`] open listeners like the main one: a
    /// sibling of `ctx`, on `main`'s address when it is loopback (else
    /// `127.0.0.1`), with `backlog` and `config`. The first call wins.
    pub fn install<R: Resolve + 'static, D: Dial>(
        &self,
        ctx: Arc<ConnContext<R, D>>,
        main: SocketAddr,
        backlog: u32,
        config: ServeConfig,
    ) {
        let address = if main.ip().is_loopback() {
            main.ip()
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let _ = self.starter.set(Box::new(Start {
            ctx,
            address,
            backlog,
            config,
        }));
    }

    /// Opens a session listener; `refuse_own_traffic` turns its table on.
    ///
    /// # Errors
    ///
    /// [`OpenError`].
    pub fn open(self: &Arc<Self>, refuse_own_traffic: bool) -> Result<SessionListener, OpenError> {
        let starter = self.starter.get().ok_or(OpenError::NotReady)?;
        let own = refuse_own_traffic.then(|| Arc::new(OwnTraffic::new()));
        let gate = SandboxGate::new();
        let opened = starter.open(own.clone(), gate.clone())?;
        let live = Arc::new(Live {
            addr: opened.addr,
            stop: opened.stop,
            own,
            stats: Arc::clone(&opened.stats),
        });
        {
            let mut all = self.lock();
            if self.closed.load(Ordering::Acquire) {
                return Err(OpenError::Stopping);
            }
            all.push(Arc::clone(&live));
        }
        tracing::info!(listener = %opened.addr, refuse_own_traffic, "browser listener open");
        Ok(SessionListener {
            addr: opened.addr,
            serve: Some(opened.serve),
            live,
            registry: Arc::clone(self),
            _joined: opened.joined,
            capture_capability: opened.capture_capability,
            gate,
        })
    }

    /// bn-241n: opens a job's own listener (`crate::jobs::listener`) on the
    /// main listener's loopback address, with flows of `origin`. Use
    /// `JobListener::open`.
    ///
    /// # Errors
    ///
    /// [`JobListenerError`].
    pub fn open_job(
        &self,
        job: &crate::jobs::JobRef,
        origin: teapot_core::flow::Origin,
        sessions: Option<&crate::sessions::Sessions>,
    ) -> Result<JobListener, JobListenerError> {
        let starter = self.starter.get().ok_or(JobListenerError::NotReady)?;
        starter.open_job(job, origin, sessions)
    }

    /// Opens the private, session-free listener used by a contained
    /// clearance solve.
    ///
    /// # Errors
    ///
    /// [`JobListenerError`] when the starter is not installed, binding
    /// fails or the job has ended.
    pub fn open_clearance_solve(
        &self,
        job: &crate::jobs::JobRef,
        capture: Arc<crate::clearance::jobs::JobCapture>,
    ) -> Result<JobListener, JobListenerError> {
        let starter = self.starter.get().ok_or(JobListenerError::NotReady)?;
        starter.open_clearance_solve(job, capture)
    }

    /// The live listeners and the total refused.
    #[must_use]
    pub fn status(&self) -> BrowserListenersStatus {
        let live: Vec<Arc<Live>> = self.lock().clone();
        let listeners: Vec<SessionListenerStatus> = live
            .iter()
            .map(|l| SessionListenerStatus {
                listener: l.addr,
                refuse_own_traffic: l.own.is_some(),
                refused_own_traffic: l.own.as_ref().map_or(0, |o| o.refused()),
                connections: l.stats.snapshot(),
            })
            .collect();
        let live_refused: u64 = listeners.iter().map(|l| l.refused_own_traffic).sum();
        BrowserListenersStatus {
            refused_own_traffic: self.refused_ended.load(Ordering::Relaxed) + live_refused,
            listeners,
        }
    }

    /// The engine stops (bn-1bpsq): tells every session's listener to close
    /// and opens none any more. It waits for nothing: the session's own task
    /// closes the listener and its connections, and ends the browser. Returns
    /// how many sessions there were.
    pub fn close_all(&self) -> usize {
        let all = self.lock();
        self.closed.store(true, Ordering::Release);
        for live in all.iter() {
            live.stop.shutdown();
        }
        all.len()
    }

    fn leave(&self, live: &Arc<Live>) {
        let removed = {
            let mut all = self.lock();
            all.iter()
                .position(|l| Arc::ptr_eq(l, live))
                .map(|i| all.remove(i))
        };
        if removed.is_some() {
            let refused = live.own.as_ref().map_or(0, |o| o.refused());
            self.refused_ended.fetch_add(refused, Ordering::Relaxed);
        }
    }
}

/// A session's listener (module docs, "Lifetime").
pub struct SessionListener {
    addr: SocketAddr,
    serve: Option<ServeFuture>,
    live: Arc<Live>,
    registry: Arc<BrowserListeners>,
    _joined: Joined,
    capture_capability: Option<crate::clearance::capture::CaptureCapability>,
    gate: SandboxGate,
}

impl std::fmt::Debug for SessionListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionListener")
            .field("addr", &self.addr)
            .field("serving", &self.serve.is_some())
            .finish_non_exhaustive()
    }
}

impl SessionListener {
    /// Its address: the browser's `--proxy-server`.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Private capability injected by the built-in browser driver. It is
    /// absent when manual clearance capture is not configured.
    #[must_use]
    pub const fn capture_capability(
        &self,
    ) -> Option<&crate::clearance::capture::CaptureCapability> {
        self.capture_capability.as_ref()
    }

    /// Its sandbox gate (bn-3a3c), closed until the session's browser
    /// passes it: give it to the session.
    #[must_use]
    pub fn sandbox_gate(&self) -> SandboxGate {
        self.gate.clone()
    }

    /// The browser's own requests refused so far.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.live.own.as_ref().map_or(0, |o| o.refused())
    }

    /// bn-1hox: the distinct hosts of the unknown calls refused so far.
    #[must_use]
    pub fn unknown_hosts(&self) -> Vec<String> {
        self.live
            .own
            .as_ref()
            .map_or_else(Vec::new, |o| o.unknown_hosts())
    }

    /// Whether it was told to close: the engine stops, and the session has to
    /// end ([`BrowserListeners::close_all`]).
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.live.stop.is_shutting_down()
    }

    /// Runs the accept loop until `other` completes, and returns its
    /// output. The accept loop is polled first; once it has ended (it ends
    /// only when closed, or when its listener fails) only `other` is.
    pub async fn serve_while<F: Future>(&mut self, other: F) -> F::Output {
        let mut other = std::pin::pin!(other);
        poll_fn(|task| {
            if let Some(serve) = self.serve.as_mut()
                && serve.as_mut().poll(task).is_ready()
            {
                if !self.stopping() {
                    tracing::warn!(listener = %self.addr, "the browser listener stopped early");
                }
                self.serve = None;
            }
            other.as_mut().poll(task)
        })
        .await
    }

    /// Stops accepting, ends the connections within the shutdown grace and
    /// waits for that; then the listener is gone from the set and from
    /// status.
    pub async fn close(mut self) {
        self.live.stop.shutdown();
        if let Some(serve) = self.serve.take() {
            serve.await;
        }
    }
}

impl Drop for SessionListener {
    fn drop(&mut self) {
        self.live.stop.shutdown();
        self.registry.leave(&self.live);
    }
}
