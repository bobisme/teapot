//! Contained clearance acquisition for jobs.
//!
//! A solve is subordinate to the paused job: its private listener uses a
//! nested [`crate::jobs::JobRef`], so it cannot deadlock behind the paused
//! request's host lane, while every browser request still consumes the
//! parent's request/pass budgets and stop authority. The listener applies no
//! job session. Its flows have origin `clearance-solve`, name the challenged
//! flow as parent and carry [`CLEARANCE_SOLVE_TAG`].
//!
//! This module deliberately knows only JavaScript/browser clearance cookies.
//! It does not recognize or claim to solve image CAPTCHAs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::{Future, poll_fn};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::pin::Pin;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::sync::Notify;
use asupersync::time::sleep;
use teapot_core::challenge::Challenge;
use teapot_core::flow::{Destination, FlowId};
use teapot_core::session::Secret;

use crate::findings::clean::Cleaner;

use super::{CapturedClearance, Clearances, RecordError, Recorded};

/// Tag on every browser flow made for a solve.
pub const CLEARANCE_SOLVE_TAG: &str = "clearance-solve";
/// Tag on the one resumed request after a solve.
pub const CLEARANCE_RETRY_TAG: &str = "retry:clearance";
/// Stable refusal when the solve-specific request budget is exhausted.
pub const SOLVE_REQUEST_BUDGET: &str = "clearance-solve-request-budget";
/// Stable refusal when the solve-specific time budget is exhausted.
pub const SOLVE_TIME_BUDGET: &str = "clearance-solve-time-budget";

/// A solve may cause at most this many browser requests (documents and
/// subresources together). The paused job's smaller remaining budget wins.
pub const MAX_REQUESTS: u64 = 64;
/// Engine-clock budget of one browser solve.
pub const MAX_TIME: Duration = Duration::from_secs(90);
/// Poll interval for a browser process and the capture seam.
const POLL: Duration = Duration::from_millis(50);

/// Everything a browser driver receives for one contained solve.
#[derive(Debug, Clone)]
pub struct SolveRequest {
    /// The paused job. The driver opens its listener with `nested()`.
    pub job: crate::jobs::JobRef,
    /// URL to load: the challenged URL for GET, otherwise its origin.
    pub url: String,
    /// Exact challenged destination.
    pub destination: Destination,
    /// Challenged flow to which every solve flow is linked.
    pub parent: Option<FlowId>,
    /// Challenge vendor, used only to select configured cookie names and tag
    /// the solve flows.
    pub vendor: String,
    /// Show the browser window for operator interaction.
    pub headed: bool,
}

/// Non-secret result of a successful solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Solved {
    /// Canonical exact host whose clearance was recorded.
    pub host: String,
    /// Non-secret identity of the exact record this solve emitted.
    pub record_id: teapot_core::session::ClearanceRecordId,
}

/// Why one contained solve did not produce a clearance.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SolveError {
    /// The job/config disabled solving.
    #[error("clearance solving is disabled for this job")]
    Disabled,
    /// No supported Chromium executable is installed. The caller preserves
    /// ordinary challenge handling and does not stop the host for this.
    #[error("no Chromium is available for a contained clearance solve")]
    Unavailable,
    /// The engine is ending.
    #[error("the engine stopped while solving the clearance")]
    EngineStopped,
    /// This job already consumed its one solve generation for the exact
    /// canonical host.
    #[error("this job already used its one clearance solve for this host")]
    AlreadyAttempted,
    /// Another destination on this host is currently being solved. Its
    /// clearance result cannot safely be reused for this request context.
    #[error("another clearance solve for this host is active with incompatible parameters")]
    IncompatibleActive,
    /// This compatible caller shared the solve, but another paused send owns
    /// the generation's single retry.
    #[error("another paused request owns this host's one clearance retry")]
    SharedRetryClaimed,
    /// The browser/listener could not be prepared or started.
    #[error("the clearance browser could not start: {0}")]
    Browser(String),
    /// The job or solve budget ended the browser.
    #[error("the clearance solve ended without a clearance: {0}")]
    Budget(String),
    /// Browser completed without a configured clearance cookie.
    #[error("the browser completed without a usable clearance (image CAPTCHAs are not solved)")]
    NoClearance,
    /// bn-dmw5: an earlier solve for this canonical host failed in this
    /// job, so no browser is started again. It carries that failure.
    #[error(
        "an earlier clearance solve for this host failed in this job, so no browser was started ({0})"
    )]
    FailedEarlier(String),
    /// bn-3a87: the destination is plain HTTP. [`Clearances::record`] refuses
    /// it, so no solve could ever store a clearance. The solve is refused
    /// before a browser starts and before the job's solve ledger is touched.
    #[error("plain HTTP: a clearance cannot be stored")]
    PlainHttp,
}

impl SolveError {
    /// bn-dmw5: whether a browser solve ran for the host and failed: it
    /// timed out or hit its request budget ([`Self::Budget`]), the browser
    /// failed ([`Self::Browser`]), or it ended with no clearance
    /// ([`Self::NoClearance`]). The sender adds the fourth case, a retry
    /// that is still challenged after a solve. [`Self::Unavailable`] and
    /// [`Self::Disabled`] are not, and neither is [`Self::PlainHttp`]: no
    /// browser ran and nothing was tried against the host. They cost
    /// nothing to repeat, and the ordinary blocked-host stop still bounds
    /// the host. An engine stop and a cancelled solve are the job's end, not
    /// the host's answer.
    #[must_use]
    pub const fn is_failed_solve(&self) -> bool {
        matches!(self, Self::Budget(_) | Self::Browser(_) | Self::NoClearance)
    }
}

/// bn-dmw5: the hosts one job saw challenged and did not clear, and why.
///
/// It is the job's failed-solve memory: once a solve for a canonical host
/// failed ([`SolveError::is_failed_solve`], or a retry still challenged
/// after a solve), every later solve for that host in the job is skipped at
/// once with [`SolveError::FailedEarlier`] and this reason. It also keeps
/// the reason for a challenged host that no solve ran for (no Chromium,
/// solving off), so the scan summary says the same thing on every machine.
/// A solve failure replaces such a reason; otherwise the first reason wins.
/// Keys are the job's canonical host keys.
#[derive(Debug, Default)]
pub struct NotCleared {
    state: Mutex<NotClearedState>,
}

#[derive(Debug, Default)]
struct NotClearedState {
    hosts: BTreeMap<String, NotClearedHost>,
    /// Bytes of host names and reasons in `hosts`.
    bytes: usize,
    /// Hashes of the distinct hosts not kept, at most
    /// [`NotCleared::MAX_OMITTED_TRACKED`].
    omitted: BTreeSet<u64>,
}

/// bn-1atnd: a failure's words as a job keeps them.
///
/// Masked whole by the project redactor, then cut to
/// [`NotCleared::MAX_REASON`] (one over four times that is withheld). A
/// browser error can carry a page's or a peer's text, so every reason a job
/// retains goes through this at insertion.
#[must_use]
pub fn reason_text(reason: &str) -> String {
    static CLEANER: std::sync::OnceLock<Cleaner> = std::sync::OnceLock::new();
    CLEANER
        .get_or_init(Cleaner::standard)
        .text(reason, NotCleared::MAX_REASON)
        .0
}

/// One host a job saw challenged and did not clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotClearedHost {
    /// Canonical host.
    pub host: String,
    /// Why it was not cleared, in words; masked and at most
    /// [`NotCleared::MAX_REASON`] bytes.
    pub reason: String,
    /// A solve ran for it and failed: later solves are skipped.
    pub failed_solve: bool,
}

impl NotCleared {
    /// Hosts kept; past this many, hosts are counted only.
    pub const MAX_HOSTS: usize = 4096;
    /// Longest reason kept, in bytes (bn-1atnd). A reason is masked whole,
    /// then cut to this; one over four times this is withheld.
    pub const MAX_REASON: usize = 512;
    /// Most bytes the table holds in all (bn-1atnd): every host name twice
    /// and every reason, a reason not yet replaced by a failed solve counted
    /// at [`Self::MAX_REASON`]. A host that would pass it is counted as
    /// omitted instead.
    pub const MAX_BYTES: usize = 3 * 1024 * 1024;
    /// Distinct omitted hosts told apart (bn-1atnd). Past this the count of
    /// omitted hosts stops at this many: it is a lower bound.
    pub const MAX_OMITTED_TRACKED: usize = 4096;

    /// A solve ran for `host` and failed. Later solves for it are skipped.
    pub fn failed_solve(&self, host: &str, reason: &str) {
        self.note(host, reason, true);
    }

    /// `host` was challenged and no solve ran for it.
    pub fn not_attempted(&self, host: &str, reason: &str) {
        self.note(host, reason, false);
    }

    /// What a row is charged against [`Self::MAX_BYTES`]: its host name
    /// twice (the map key and the row), and its reason. A row no solve has
    /// failed for is charged [`Self::MAX_REASON`] for the reason, whatever
    /// its length: a failed solve may replace it, and the replacement
    /// always fits (bn-1atnd, reviews th-1nqn52 and th-1uz6zk).
    const fn cost(host: &str, reason: &str, failed_solve: bool) -> usize {
        let reason = if failed_solve {
            reason.len()
        } else {
            Self::MAX_REASON
        };
        host.len() * 2 + reason
    }

    fn note(&self, host: &str, reason: &str, failed_solve: bool) {
        // Mask, then cut (`Redactor::text`, `clean::kept`), before the lock.
        let reason = reason_text(reason);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        if let Some(seen) = state.hosts.get_mut(host) {
            if failed_solve && !seen.failed_solve {
                // Its charge held room for a reason of any length.
                state.bytes = state.bytes - Self::cost(host, &seen.reason, false)
                    + Self::cost(host, &reason, true);
                seen.reason = reason;
                seen.failed_solve = true;
            }
            return;
        }
        let cost = Self::cost(host, &reason, failed_solve);
        if state.hosts.len() >= Self::MAX_HOSTS || state.bytes + cost > Self::MAX_BYTES {
            if state.omitted.len() < Self::MAX_OMITTED_TRACKED {
                let mut hasher = DefaultHasher::new();
                host.hash(&mut hasher);
                state.omitted.insert(hasher.finish());
            }
            return;
        }
        state.bytes += cost;
        state.hosts.insert(
            host.to_owned(),
            NotClearedHost {
                host: host.to_owned(),
                reason,
                failed_solve,
            },
        );
        drop(guard);
    }

    /// The failure of an earlier solve for `host`, when one failed.
    #[must_use]
    pub fn solve_failure(&self, host: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hosts
            .get(host)
            .filter(|seen| seen.failed_solve)
            .map(|seen| seen.reason.clone())
    }

    /// Every kept host in host order, and how many more were not kept.
    #[must_use]
    pub fn list(&self) -> (Vec<NotClearedHost>, u64) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (
            state.hosts.values().cloned().collect(),
            state.omitted.len() as u64,
        )
    }
}

/// Browser boundary used by the session sender. Deterministic tests install a
/// fake; production installs [`EngineSolver`] after `EngineCtx` is assembled.
pub trait Solver: Send + Sync {
    /// Run one solve and return only after the browser and private listener
    /// have been cleaned up.
    fn solve<'a>(
        &'a self,
        cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>>;
}

/// Serializes overlapping solves for one canonical host.
///
/// Compatible callers already paused on the same solve parameters share the
/// browser generation, but only its owner receives the clearance for the
/// host's single retry. Other destinations, URLs, vendors, or interaction
/// modes do not start a second browser and do not consume an incompatible
/// result. Each job separately retains its one-generation-per-canonical-host
/// lifetime ledger. An owner cancelled mid-solve publishes a failure to its
/// compatible waiters.
pub struct CoalescingSolver {
    inner: Arc<dyn Solver>,
    active: Arc<Mutex<HashMap<String, Weak<SharedSolve>>>>,
}

impl std::fmt::Debug for CoalescingSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoalescingSolver").finish_non_exhaustive()
    }
}

impl CoalescingSolver {
    /// Wrap one engine or test solver.
    #[must_use]
    pub fn new(inner: Arc<dyn Solver>) -> Self {
        Self {
            inner,
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn flight(
        &self,
        request: &SolveRequest,
        host: &str,
        compatibility: &SolveCompatibility,
    ) -> Result<SolveRole, SolveError> {
        loop {
            let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = active.get(host)
                && existing.strong_count() > 0
            {
                let existing = existing.clone();
                drop(active);
                let Some(shared) = existing.upgrade() else {
                    continue;
                };
                if shared.compatibility != *compatibility {
                    return Err(SolveError::IncompatibleActive);
                }
                // bn-14ag: a caller of another job joins too, on purpose.
                // Its answer was counted toward its own job's `host-limit`
                // before it came here (`CoalescingSolver::attach` attaches
                // only the owner job's sends), and that is right: this
                // solve sends no retry for it (`SharedRetryClaimed`), so
                // nothing else settles that blocked answer. It still waits,
                // so one host gets one solve browser at a time for the same
                // parameters, and the clearance the solve records is the
                // engine's, which that job's later sends present. Joining
                // uses the job's one generation for the host, as a solve of
                // its own would. It runs no browser, so its traffic never
                // carries the owner's solve identity (`JobRef::in_clearance_solve`).
                let permit = request
                    .job
                    .join_clearance_solve(host)
                    .ok_or_else(|| Self::used(request, host))?;
                return Ok(SolveRole::Waiter(shared, permit));
            }
            let Some(permit) = request.job.start_clearance_solve(host) else {
                drop(active);
                return Err(Self::used(request, host));
            };
            let shared = Arc::new(SharedSolve::new(
                host.to_owned(),
                compatibility.clone(),
                request.job.id(),
                Arc::downgrade(&self.active),
            ));
            active.insert(host.to_owned(), Arc::downgrade(&shared));
            drop(active);
            return Ok(SolveRole::Owner(shared, permit));
        }
    }

    /// bn-cke4: attach a challenged send to the solve already running for
    /// its canonical host, or `None`. Only a send that solve will settle is
    /// attached: one of the owner's own job, with the same solve parameters
    /// (the same scheme, host and port, so the same host slot; the same
    /// URL, vendor and headed mode), that joins the job's solve generation
    /// as a waiter. Its outcome is the owner's: the cleared retry, or the
    /// failed-solve rule. "Running" is this solver's own state: a live entry
    /// in the active map whose result is not yet published. The caller does
    /// not count an attached answer toward `host-limit`, and
    /// [`Attached::wait`] holds it (and its host slot) until the solve ends.
    /// Every other send, of another job, with other parameters, to a plain
    /// HTTP destination, or whose job's generation is closed, is not
    /// attached: its answer is counted as any blocked answer.
    #[must_use]
    pub fn attach(&self, request: &SolveRequest) -> Option<Attached> {
        if !super::transport_allows_clearance(&request.destination) {
            return None;
        }
        let host = teapot_store::clearances::canonical_host(&request.destination.host).ok()?;
        let compatibility = SolveCompatibility::of(request);
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let shared = active.get(&host)?.upgrade()?;
        let settles = shared.owner == request.job.id()
            && shared.compatibility == compatibility
            && shared
                .result
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none();
        let permit = if settles {
            request.job.join_clearance_solve(&host)
        } else {
            None
        };
        drop(active);
        let Some(permit) = permit else {
            // `shared` drops after the active-map lock: its Drop may relock it.
            drop(shared);
            return None;
        };
        Some(Attached {
            request: request.clone(),
            host,
            shared,
            permit,
        })
    }

    /// A compatible waiter's part of a shared solve: the owner's result,
    /// with the failure kept in the job and the waiter's permit settled.
    /// Only the owner receives the clearance for the host's one retry.
    async fn wait_as_waiter(
        request: &SolveRequest,
        host: &str,
        shared: &SharedSolve,
        permit: crate::jobs::ClearanceSolvePermit,
    ) -> Result<Solved, SolveError> {
        let result = Self::wait_for_shared(request, shared).await;
        if let Err(error) = &result
            && error.is_failed_solve()
        {
            request
                .job
                .record_clearance_solve_failure(host, &error.to_string());
        }
        if matches!(&result, Err(SolveError::Unavailable)) {
            permit.unavailable();
        } else {
            permit.complete();
        }
        match result {
            Ok(_) => Err(SolveError::SharedRetryClaimed),
            Err(error) => Err(error),
        }
    }

    /// The job already used its one solve for `host`: why, for the caller.
    fn used(request: &SolveRequest, host: &str) -> SolveError {
        request
            .job
            .clearance_solve_failure(host)
            .map_or(SolveError::AlreadyAttempted, SolveError::FailedEarlier)
    }

    async fn wait_for_shared(
        request: &SolveRequest,
        shared: &SharedSolve,
    ) -> Result<Solved, SolveError> {
        loop {
            let mut solved = pin!(shared.notify.notified());
            solved.as_mut().enable();
            let mut ended = pin!(request.job.ending_notified());
            ended.as_mut().enable();
            let result = shared
                .result
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(result) = result {
                return result;
            }
            if request.job.ending().is_some() {
                return Err(SolveError::EngineStopped);
            }
            poll_fn(|cx| {
                if solved.as_mut().poll(cx).is_ready() || ended.as_mut().poll(cx).is_ready() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }
    }

    async fn run(&self, cx: &Cx, request: SolveRequest) -> Result<Solved, SolveError> {
        // bn-3a87: the one gate every caller passes (the sender attaches
        // every solver inside this wrapper). It asks the predicate
        // `Clearances::record` asks, so a solve that could never store its
        // clearance is refused before a browser starts, and before the
        // job's one-solve ledger: nothing was tried against the host.
        if !super::transport_allows_clearance(&request.destination) {
            return Err(SolveError::PlainHttp);
        }
        let host = teapot_store::clearances::canonical_host(&request.destination.host)
            .map_err(|_| SolveError::Browser("the challenged host is invalid".to_owned()))?;
        let compatibility = SolveCompatibility::of(&request);
        match self.flight(&request, &host, &compatibility)? {
            SolveRole::Waiter(shared, permit) => {
                Self::wait_as_waiter(&request, &host, &shared, permit).await
            }
            SolveRole::Owner(shared, permit) => {
                let owner = SolveOwner::new(shared);
                let job = request.job.clone();
                // bn-14ag: the browser's requests are admitted as this
                // generation's, so a count stop that came while it runs
                // does not skip them (`JobRef::in_clearance_solve`).
                let request = SolveRequest {
                    job: request.job.in_clearance_solve(permit.generation()),
                    ..request
                };
                let result = self.inner.solve(cx, request).await;
                // bn-dmw5: remembered before the permit closes the host, so
                // a later caller that finds it closed also finds why.
                if let Err(error) = &result
                    && error.is_failed_solve()
                {
                    job.record_clearance_solve_failure(&host, &error.to_string());
                }
                if matches!(&result, Err(SolveError::Unavailable)) {
                    permit.unavailable();
                } else {
                    permit.complete();
                }
                owner.finish(result)
            }
        }
    }
}

/// Parameters that can change what browser work a solve performs or which
/// cookie family its result represents. Only an exact match may share a
/// generation; provenance (`parent`) intentionally remains owner-specific.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SolveCompatibility {
    destination: crate::jobs::HostKey,
    url: String,
    vendor: String,
    headed: bool,
}

impl SolveCompatibility {
    fn of(request: &SolveRequest) -> Self {
        Self {
            destination: crate::jobs::HostKey::new(
                request.destination.scheme.as_str(),
                &request.destination.host,
                request.destination.port,
            ),
            url: request.url.clone(),
            vendor: request.vendor.clone(),
            headed: request.headed,
        }
    }
}

impl Solver for CoalescingSolver {
    fn solve<'a>(
        &'a self,
        cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(self.run(cx, request))
    }
}

/// Per-listener capture and solve-budget state.
#[derive(Debug)]
pub struct JobCapture {
    clearances: Clearances,
    cookie_names: Arc<BTreeMap<String, BTreeSet<String>>>,
    destination: Destination,
    parent: Option<FlowId>,
    vendor: String,
    began: Duration,
    requests: AtomicU64,
    exhausted: AtomicBool,
    capability: super::capture::CaptureCapability,
    flights: Arc<Mutex<BTreeSet<crate::jobs::HostKey>>>,
    capture: Mutex<CaptureState>,
}

#[derive(Debug, Default)]
struct CaptureState {
    /// Monotonic identity of the last capability-authenticated request head.
    authorized: u64,
    /// Only a request authenticated after this challenge-arm watermark may
    /// supply the clearance. This excludes cookies sent on the challenged
    /// exchange itself and requests already in flight before its response.
    pending_after: Option<u64>,
    recorded: Option<Solved>,
}

impl JobCapture {
    /// A capture owned by one exact challenged destination and browser.
    #[must_use]
    pub fn new(
        clearances: Clearances,
        cookie_names: Arc<BTreeMap<String, BTreeSet<String>>>,
        destination: Destination,
        parent: Option<FlowId>,
        vendor: String,
        began: Duration,
        capability: super::capture::CaptureCapability,
    ) -> Self {
        Self {
            clearances,
            cookie_names,
            destination,
            parent,
            vendor,
            began,
            requests: AtomicU64::new(0),
            exhausted: AtomicBool::new(false),
            capability,
            flights: Arc::new(Mutex::new(BTreeSet::new())),
            capture: Mutex::new(CaptureState::default()),
        }
    }

    /// The challenged flow to use as every solve flow's parent.
    #[must_use]
    pub const fn parent(&self) -> Option<FlowId> {
        self.parent
    }

    /// Exact scheme/host/port lane whose already-held turn this solve may
    /// borrow.
    #[must_use]
    pub fn challenged_key(&self) -> crate::jobs::HostKey {
        crate::jobs::HostKey::new(
            self.destination.scheme.as_str(),
            &self.destination.host,
            self.destination.port,
        )
    }

    /// The tags applied to every solve flow. Neither contains credentials.
    #[must_use]
    pub fn tags(&self) -> [String; 2] {
        [
            CLEARANCE_SOLVE_TAG.to_owned(),
            format!("clearance-solve:{}", self.vendor),
        ]
    }

    /// Refuse before admission when the solve's own budget is exhausted.
    ///
    /// # Errors
    ///
    /// [`SOLVE_TIME_BUDGET`] or [`SOLVE_REQUEST_BUDGET`] when its contained
    /// solve budget has been exhausted.
    pub fn admit(&self, now: Duration) -> Result<(), &'static str> {
        if now.saturating_sub(self.began) >= MAX_TIME {
            return Err(SOLVE_TIME_BUDGET);
        }
        let n = self.requests.fetch_add(1, Ordering::AcqRel);
        if n >= MAX_REQUESTS {
            self.exhausted.store(true, Ordering::Release);
            return Err(SOLVE_REQUEST_BUDGET);
        }
        Ok(())
    }

    /// Whether one attempt past the 64-request ceiling has ended this solve.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.exhausted.load(Ordering::Acquire)
    }

    /// Consume the private driver header before capture and return the exact
    /// authentic request head for this relay flight.
    pub(crate) fn authorize_event(
        &self,
        facts: &teapot_core::flow::ConnectionFacts,
        event: &mut teapot_core::codec::event::Event,
    ) -> Option<AuthenticBrowserRequest> {
        if !self.capability.consume(event)
            || super::capture::CaptureSession::for_operator(facts).is_none()
        {
            return None;
        }
        let (Some(_connection), teapot_core::codec::event::Event::Head(head)) = (facts.id, event)
        else {
            return None;
        };
        let mut capture = self.capture.lock().unwrap_or_else(PoisonError::into_inner);
        capture.authorized = capture.authorized.saturating_add(1);
        Some(AuthenticBrowserRequest {
            sequence: capture.authorized,
            headers: head.headers.clone(),
        })
    }

    /// Reserve one in-flight request for a solve destination. This local
    /// serialization prevents concurrent browser fetches from all borrowing
    /// the challenged request's one already-held lane.
    pub fn enter(&self, destination: &Destination) -> Option<SolveFlight> {
        teapot_store::clearances::canonical_host(&destination.host).ok()?;
        let key = crate::jobs::HostKey::new(
            destination.scheme.as_str(),
            &destination.host,
            destination.port,
        );
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        if !flights.insert(key.clone()) {
            return None;
        }
        drop(flights);
        Some(SolveFlight {
            key,
            flights: Arc::clone(&self.flights),
        })
    }

    /// Mark the exact host after its response was classified as the expected
    /// vendor's challenge.
    pub(crate) fn note_challenge(
        &self,
        destination: &Destination,
        challenge: &Challenge,
        request: Option<&AuthenticBrowserRequest>,
    ) {
        if !super::transport_allows_clearance(destination)
            || !same_host(destination, &self.destination)
            || challenge.vendor != self.vendor
            || !self.cookie_names.contains_key(&challenge.vendor)
            || request.is_none()
        {
            return;
        }
        let mut capture = self.capture.lock().unwrap_or_else(PoisonError::into_inner);
        if capture.recorded.is_some() {
            return;
        }
        // Arm after the response was classified. A capability-authenticated
        // request that was already parsed (including the challenged request)
        // cannot satisfy this challenge with a preexisting cookie.
        capture.pending_after = Some(capture.authorized);
    }

    /// Observe a credential-bearing request after it reached the upstream
    /// socket. The browser's own User-Agent and client hints are retained;
    /// the driver never supplies or overrides them. `alpn` is the TLS ALPN
    /// offer of the upstream connection that carried the request (bn-inr9).
    ///
    /// # Errors
    ///
    /// [`super::capture::ObserveError`] when the candidate cookies or
    /// browser identity headers are malformed, or storage fails.
    pub(crate) fn observe_request(
        &self,
        destination: &Destination,
        request: Option<&AuthenticBrowserRequest>,
        earned_at: time::OffsetDateTime,
        alpn: super::AlpnOffer,
    ) -> Result<Option<Solved>, super::capture::ObserveError> {
        let Some(request) = request else {
            return Ok(None);
        };
        if !super::transport_allows_clearance(destination)
            || !same_host(destination, &self.destination)
        {
            return Ok(None);
        }
        // Keep the pending transition held through durable persistence and
        // publication. Two credential-bearing requests cannot replace one
        // another and leave the solver holding the older identity.
        let mut capture = self.capture.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(pending_after) = capture.pending_after else {
            return Ok(None);
        };
        if capture.recorded.is_some() || request.sequence <= pending_after {
            return Ok(None);
        }
        let Some(selected) = self.cookie_names.get(&self.vendor) else {
            return Ok(None);
        };
        let cookies = super::capture::selected_cookies(&request.headers, selected)?;
        if cookies.is_empty() {
            return Ok(None);
        }
        let user_agent = super::capture::one_header(&request.headers, b"user-agent")
            .ok_or(super::capture::ObserveError::UserAgent)?;
        let client_hints = super::capture::client_hints(&request.headers)?;
        let recorded = record(
            &self.clearances,
            destination,
            CapturedClearance {
                cookies,
                user_agent: Secret::new(user_agent),
                client_hints,
                earned_at,
                expires_at: None,
                alpn,
            },
        )?;
        let solved = Solved {
            host: recorded.host().to_owned(),
            record_id: recorded.record_id(),
        };
        capture.recorded = Some(solved.clone());
        capture.pending_after = None;
        drop(capture);
        Ok(Some(solved))
    }

    /// A clearance recorded by this exact listener.
    #[must_use]
    pub fn recorded(&self) -> Option<Solved> {
        self.capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recorded
            .clone()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AuthenticBrowserRequest {
    sequence: u64,
    headers: teapot_core::flow::Headers,
}

/// One locally serialized solve-browser request.
#[derive(Debug)]
pub struct SolveFlight {
    key: crate::jobs::HostKey,
    flights: Arc<Mutex<BTreeSet<crate::jobs::HostKey>>>,
}

impl Drop for SolveFlight {
    fn drop(&mut self) {
        self.flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

fn same_host(a: &Destination, b: &Destination) -> bool {
    a.port == b.port
        && a.scheme == b.scheme
        && teapot_store::clearances::canonical_host(&a.host).ok()
            == teapot_store::clearances::canonical_host(&b.host).ok()
}

/// Production solver using the engine's one Chromium launch path.
pub struct EngineSolver {
    engine: Weak<crate::engine::EngineCtx>,
    cookie_names: Arc<BTreeMap<String, BTreeSet<String>>>,
}

#[derive(Debug)]
struct SharedSolve {
    result: Mutex<Option<Result<Solved, SolveError>>>,
    notify: Notify,
    host: String,
    compatibility: SolveCompatibility,
    /// bn-cke4: the job whose send started the solve. Only its own sends
    /// attach uncounted ([`CoalescingSolver::attach`]).
    owner: crate::stop::JobId,
    active: Weak<Mutex<HashMap<String, Weak<Self>>>>,
}

impl SharedSolve {
    fn new(
        host: String,
        compatibility: SolveCompatibility,
        owner: crate::stop::JobId,
        active: Weak<Mutex<HashMap<String, Weak<Self>>>>,
    ) -> Self {
        Self {
            result: Mutex::new(None),
            notify: Notify::new(),
            host,
            compatibility,
            owner,
            active,
        }
    }
}

impl Drop for SharedSolve {
    fn drop(&mut self) {
        if let Some(active) = self.active.upgrade() {
            let mut active = active.lock().unwrap_or_else(PoisonError::into_inner);
            if active
                .get(&self.host)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
            {
                active.remove(&self.host);
            }
        }
    }
}

enum SolveRole {
    Owner(Arc<SharedSolve>, crate::jobs::ClearanceSolvePermit),
    Waiter(Arc<SharedSolve>, crate::jobs::ClearanceSolvePermit),
}

/// bn-cke4: a challenged send attached, as a waiter, to the solve of its
/// own job that was running for its host when its answer came
/// ([`CoalescingSolver::attach`]).
pub struct Attached {
    request: SolveRequest,
    host: String,
    shared: Arc<SharedSolve>,
    permit: crate::jobs::ClearanceSolvePermit,
}

impl std::fmt::Debug for Attached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attached")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl Attached {
    /// Wait for the solve to end, or for the job to end, as a waiter of
    /// [`Solver::solve`] does: [`SolveError::SharedRetryClaimed`] when the
    /// solve recorded a clearance (the owner sends the one retry), else the
    /// solve's error.
    ///
    /// # Errors
    ///
    /// Always: only the owner of a solve gets its clearance.
    pub async fn wait(self) -> Result<Solved, SolveError> {
        CoalescingSolver::wait_as_waiter(&self.request, &self.host, &self.shared, self.permit).await
    }
}

struct SolveOwner {
    shared: Arc<SharedSolve>,
    finished: bool,
}

impl SolveOwner {
    const fn new(shared: Arc<SharedSolve>) -> Self {
        Self {
            shared,
            finished: false,
        }
    }

    fn finish(mut self, result: Result<Solved, SolveError>) -> Result<Solved, SolveError> {
        *self
            .shared
            .result
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(result.clone());
        self.shared.notify.notify_waiters();
        self.finished = true;
        result
    }
}

impl Drop for SolveOwner {
    fn drop(&mut self) {
        if !self.finished {
            *self
                .shared
                .result
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Err(SolveError::EngineStopped));
            self.shared.notify.notify_waiters();
        }
    }
}

trait PrivateShutdown {
    fn shutdown_private(&self);
}

impl PrivateShutdown for crate::jobs::listener::JobListener {
    fn shutdown_private(&self) {
        self.shutdown();
    }
}

struct PrivateListener<T: PrivateShutdown = crate::jobs::listener::JobListener>(Option<T>);

impl PrivateListener<crate::jobs::listener::JobListener> {
    const fn new(listener: crate::jobs::listener::JobListener) -> Self {
        Self(Some(listener))
    }

    const fn addr(&self) -> std::net::SocketAddr {
        self.0.as_ref().expect("private listener is open").addr()
    }

    async fn close(mut self, cx: &Cx) {
        if let Some(listener) = self.0.take() {
            listener.close(cx).await;
        }
    }
}

impl<T: PrivateShutdown> Drop for PrivateListener<T> {
    fn drop(&mut self) {
        if let Some(listener) = &self.0 {
            listener.shutdown_private();
        }
    }
}

impl std::fmt::Debug for EngineSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineSolver").finish_non_exhaustive()
    }
}

impl EngineSolver {
    /// Build the engine-owned solver. The weak reference prevents a session
    /// sender from extending engine lifetime during shutdown.
    #[must_use]
    pub fn new(
        engine: Weak<crate::engine::EngineCtx>,
        cookie_names: BTreeMap<String, BTreeSet<String>>,
    ) -> Self {
        Self {
            engine,
            cookie_names: Arc::new(cookie_names),
        }
    }

    async fn run(&self, cx: &Cx, request: SolveRequest) -> Result<Solved, SolveError> {
        if !request.job.challenge_solve_enabled() {
            return Err(SolveError::Disabled);
        }
        let engine = self.engine.upgrade().ok_or(SolveError::EngineStopped)?;
        let setup = match crate::commands::browser::crawl_browser(&engine, !request.headed) {
            Ok(setup) => setup,
            Err(error) if error.reason() == "browser-not-found" => {
                return Err(SolveError::Unavailable);
            }
            Err(error) => return Err(SolveError::Browser(error.to_string())),
        };
        // Profile creation precedes binding the private port. Any failure
        // therefore leaves no listener to leak.
        let profile = crate::browser::profile::Profile::create(&setup.cache).map_err(|error| {
            SolveError::Browser(format!("cannot make browser profile: {error}"))
        })?;
        let began = engine.clock.monotonic();
        let capability = super::capture::CaptureCapability::issue()
            .map_err(|error| SolveError::Browser(error.to_string()))?;
        let capture = Arc::new(JobCapture::new(
            engine.clearances.clone(),
            Arc::clone(&self.cookie_names),
            request.destination.clone(),
            request.parent,
            request.vendor,
            began,
            capability.clone(),
        ));
        let opened = crate::jobs::listener::JobListener::open_clearance_solve(
            &engine,
            &request.job,
            Arc::clone(&capture),
        )
        .map_err(|error| SolveError::Browser(error.to_string()))?;
        // bn-3a3c: the solve's listener lets nothing through until the
        // browser's sandbox is verified.
        let Some(gate) = opened.sandbox_gate().cloned() else {
            opened.shutdown();
            return Err(SolveError::Browser(
                "the listener has no sandbox gate".to_owned(),
            ));
        };
        let listener = PrivateListener::new(opened);
        let mut browser =
            crate::browser::launch::Session::start(crate::browser::launch::SessionSpec {
                launch: crate::browser::launch::LaunchSpec {
                    executable: setup.found.executable,
                    found_by: setup.found.found_by,
                    profile,
                    proxy: listener.addr(),
                    spki_pin: setup.spki_pin,
                    headless: !request.headed,
                    config_args: setup.config_args,
                    start_url: None,
                    purpose: crate::browser::launch::Purpose::Crawl,
                    extra_env: setup.extra_env,
                    clock: engine.clock.clone(),
                },
                url: Some(request.url),
                timeout: MAX_TIME,
                capture_capability: Some(Secret::new(capability.header_value())),
                keep_open: true,
                gate,
                watch: crate::browser::launch::SandboxWatch::default(),
            });
        let result = loop {
            if let Some(solved) = capture.recorded() {
                break Ok(solved);
            }
            if let Some(ending) = request.job.ending() {
                break Err(SolveError::Budget(format!("job ended as {ending}")));
            }
            if engine.clock.monotonic().saturating_sub(began) >= MAX_TIME {
                break Err(SolveError::Budget(format!(
                    "time budget of {} seconds was exhausted",
                    MAX_TIME.as_secs()
                )));
            }
            if capture.exhausted() {
                break Err(SolveError::Budget(format!(
                    "request budget of {MAX_REQUESTS} attempts was exhausted"
                )));
            }
            match browser.try_next() {
                Some(crate::browser::launch::SessionEvent::Done(done)) => {
                    break match *done {
                        Ok(_) => capture.recorded().ok_or(SolveError::NoClearance),
                        Err((error, _)) => Err(SolveError::Browser(error.to_string())),
                    };
                }
                None if browser.vanished() => {
                    break Err(SolveError::Browser(
                        "the browser worker ended without a result".to_owned(),
                    ));
                }
                Some(crate::browser::launch::SessionEvent::Launched(_)) | None => {}
            }
            sleep(cx.now(), POLL).await;
        };
        browser.terminate_and_wait();
        listener.close(cx).await;
        result
    }
}

impl Solver for EngineSolver {
    fn solve<'a>(
        &'a self,
        cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(self.run(cx, request))
    }
}

/// Record credentials observed on a clearance-solving job listener.
///
/// # Errors
///
/// [`RecordError`] when the HTTPS destination, current provider or store is
/// unusable.
pub fn record(
    clearances: &Clearances,
    destination: &Destination,
    captured: CapturedClearance,
) -> Result<Recorded, RecordError> {
    clearances.record(destination, captured)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use teapot_core::challenge::Challenge;
    use teapot_core::codec::event::Event;
    use teapot_core::codec::limits::Limits;
    use teapot_core::codec::reader::{MessageReader, Step as ReadStep};
    use teapot_core::flow::connection::UpstreamBackend;
    use teapot_core::flow::{ConnectionFacts, ConnectionId, Destination, Scheme};
    use teapot_core::session::{EgressIdentity, TransportGeneration};

    use super::{PrivateListener, PrivateShutdown, SharedSolve, SolveCompatibility};
    use crate::clearance::FixedEgress;
    use crate::clock::Clock as _;

    struct Shared(std::sync::Arc<AtomicBool>);

    impl PrivateShutdown for Shared {
        fn shutdown_private(&self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[test]
    fn cancelling_a_solve_drops_and_shuts_down_its_private_listener() {
        let stopped = std::sync::Arc::new(AtomicBool::new(false));
        drop(PrivateListener(Some(Shared(std::sync::Arc::clone(
            &stopped,
        )))));
        assert!(stopped.load(Ordering::Acquire));
    }

    #[test]
    fn completed_singleflight_removes_its_host_key() {
        let active = Arc::new(Mutex::new(HashMap::new()));
        let host = "app.example".to_owned();
        let compatibility = SolveCompatibility {
            destination: crate::jobs::HostKey::new("https", &host, 443),
            url: "https://app.example/".to_owned(),
            vendor: "cloudflare".to_owned(),
            headed: false,
        };
        let shared = Arc::new(SharedSolve::new(
            host.clone(),
            compatibility,
            crate::stop::JobId(1),
            Arc::downgrade(&active),
        ));
        active
            .lock()
            .expect("active map")
            .insert(host, Arc::downgrade(&shared));

        drop(shared);

        assert!(active.lock().expect("active map").is_empty());
    }

    #[test]
    fn solve_flights_serialize_one_destination_without_blocking_another_host() {
        let capture = super::JobCapture::new(
            super::Clearances::memory(crate::clock::SystemClock::shared()),
            Arc::new(BTreeMap::default()),
            destination("challenged.example"),
            None,
            "cloudflare".to_owned(),
            std::time::Duration::ZERO,
            super::super::capture::CaptureCapability::issue().expect("capability"),
        );
        let challenged = destination("challenged.example");
        let subresource = destination("static.example");
        let mut other_port = challenged.clone();
        other_port.port = 8443;

        let held = capture.enter(&challenged).expect("first challenged flight");
        assert!(
            capture.enter(&challenged).is_none(),
            "same host is serialized"
        );
        let other = capture
            .enter(&subresource)
            .expect("another host has an independent lane");
        let port = capture
            .enter(&other_port)
            .expect("the same hostname on another port has an independent lane");
        drop(held);
        assert!(
            capture.enter(&challenged).is_some(),
            "release reopens the lane"
        );
        drop(other);
        drop(port);
    }

    #[test]
    fn job_capture_rejects_forged_loopback_credentials_and_accepts_its_exact_capability() {
        let clock = crate::clock::SystemClock::shared();
        let clearances = super::Clearances::memory(clock.clone());
        let generation =
            TransportGeneration::parse("00000000000000000000000000000033").expect("generation");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
            generation,
            UpstreamBackend::Native,
        ))));
        let capability = super::super::capture::CaptureCapability::issue().expect("capability");
        let capture = super::JobCapture::new(
            clearances.clone(),
            Arc::new(BTreeMap::from([(
                "cloudflare".to_owned(),
                ["cf_clearance".to_owned()].into(),
            )])),
            destination("challenged.example"),
            None,
            "cloudflare".to_owned(),
            std::time::Duration::ZERO,
            capability.clone(),
        );
        let authorized = facts(7);
        let mut event = request_event(capability.header_value(), "preceded-challenge");
        let authentic = capture
            .authorize_event(&authorized, &mut event)
            .expect("exact request is authorized");
        let Event::Head(head) = event else {
            panic!("request head")
        };
        assert!(
            !head.headers.contains(b"x-teapot-capture"),
            "private capability is consumed before capture"
        );
        capture.note_challenge(
            &destination("challenged.example"),
            &Challenge {
                vendor: "cloudflare".to_owned(),
                signature_id: "fixture".to_owned(),
            },
            Some(&authentic),
        );
        let now = clock.now_utc();
        let observe = |request| {
            capture.observe_request(
                &destination("challenged.example"),
                request,
                now,
                crate::clearance::AlpnOffer::Http1,
            )
        };
        let mut edited = head.headers;
        edited.set(b"user-agent", b"Edited-Working-Request/1".to_vec());
        edited.set(b"cookie", b"cf_clearance=edited".to_vec());
        assert_eq!(
            edited.get(b"user-agent"),
            Some(&b"Edited-Working-Request/1"[..])
        );

        assert_eq!(observe(None).expect("forged observation"), None);
        assert_eq!(clearances.count(), 0);
        assert_eq!(
            observe(Some(&authentic)).expect("challenged request observation"),
            None,
            "the challenged request's preexisting cookie cannot satisfy its own challenge"
        );
        let mut later_event = request_event(capability.header_value(), "marker");
        let later = capture
            .authorize_event(&authorized, &mut later_event)
            .expect("subsequent request is authorized");
        assert!(
            observe(Some(&later))
                .expect("subsequent authorized observation")
                .is_some()
        );
        assert_eq!(clearances.count(), 1);
        let mut applied = teapot_core::flow::Headers::new();
        clearances
            .apply(&destination("challenged.example"), &mut applied)
            .expect("apply captured clearance")
            .expect("captured record");
        assert_eq!(applied.get(b"user-agent"), Some(&b"Fixture/1"[..]));
        assert_eq!(applied.get(b"cookie"), Some(&b"cf_clearance=marker"[..]));
        capture.note_challenge(
            &destination("challenged.example"),
            &Challenge {
                vendor: "cloudflare".to_owned(),
                signature_id: "again".to_owned(),
            },
            Some(&authentic),
        );
        assert_eq!(
            observe(Some(&authentic)).expect("terminal capture stays terminal"),
            None
        );
        assert_eq!(clearances.count(), 1, "recording prevents re-arm");
    }

    fn facts(id: u64) -> ConnectionFacts {
        ConnectionFacts {
            id: Some(ConnectionId(id)),
            client_addr: Some("127.0.0.1:50000".parse().expect("client")),
            listener_addr: Some("127.0.0.1:8080".parse().expect("listener")),
            ..ConnectionFacts::default()
        }
    }

    fn request_event(capability: &str, cookie: &str) -> Event {
        let raw = format!(
            "GET https://challenged.example/ HTTP/1.1\r\nHost: challenged.example\r\nX-Teapot-Capture: {capability}\r\nUser-Agent: Fixture/1\r\nCookie: cf_clearance={cookie}\r\n\r\n"
        );
        let mut reader = MessageReader::requests(Limits::default());
        match reader.feed(raw.as_bytes()) {
            ReadStep::Event { event, .. } => event,
            other => panic!("request head: {other:?}"),
        }
    }

    fn destination(host: &str) -> Destination {
        Destination {
            scheme: Scheme::Https,
            host: host.to_owned(),
            port: 443,
        }
    }
}

#[cfg(test)]
mod not_cleared_tests {
    use super::NotCleared;

    #[test]
    fn a_huge_reason_is_bounded_at_insertion() {
        let table = NotCleared::default();
        table.failed_solve("a.example", &"x".repeat(1024 * 1024));
        table.not_attempted("b.example", &"y".repeat(NotCleared::MAX_REASON * 3));
        let (rows, omitted) = table.list();
        assert_eq!(omitted, 0);
        for row in &rows {
            assert!(
                row.reason.len() <= NotCleared::MAX_REASON,
                "{}",
                row.reason.len()
            );
        }
        let solved = table.solve_failure("a.example").expect("failure kept");
        assert!(solved.len() <= NotCleared::MAX_REASON);
    }

    #[test]
    fn a_secret_in_a_reason_never_reaches_the_table() {
        let table = NotCleared::default();
        table.not_attempted(
            "a.example",
            "browser failed: https://alice:TopSecret123@host/ AKIAIOSFODNN7EXAMPLE",
        );
        table.failed_solve(
            "b.example",
            "Authorization: Bearer Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5",
        );
        let (rows, _) = table.list();
        for row in rows {
            for secret in [
                "TopSecret123",
                "AKIAIOSFODNN7EXAMPLE",
                "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5",
            ] {
                assert!(!row.reason.contains(secret), "{}", row.reason);
            }
        }
    }

    #[test]
    fn a_repeated_omitted_host_counts_once() {
        let table = NotCleared::default();
        for i in 0..NotCleared::MAX_HOSTS {
            table.not_attempted(&format!("h{i}.example"), "no browser");
        }
        for _ in 0..3 {
            table.not_attempted("extra.example", "no browser");
        }
        table.failed_solve("extra.example", "failed");
        assert_eq!(table.list().1, 1);
        table.not_attempted("more.example", "no browser");
        assert_eq!(table.list().1, 2);
        assert_eq!(table.list().0.len(), NotCleared::MAX_HOSTS);
    }

    /// Bytes the table holds: each host twice, and each reason.
    fn held(table: &NotCleared) -> usize {
        let (rows, _) = table.list();
        rows.iter().map(|r| r.host.len() * 2 + r.reason.len()).sum()
    }

    #[test]
    fn the_byte_budget_counts_what_is_retained() {
        let table = NotCleared::default();
        let reason = "z".repeat(NotCleared::MAX_REASON);
        // 200-byte host names: both copies count.
        for i in 0..NotCleared::MAX_HOSTS {
            let host = format!("h{i:04}.{}.{}.example", "a".repeat(100), "b".repeat(90));
            table.not_attempted(&host, &reason);
            table.not_attempted(&host, &reason);
        }
        let (rows, omitted) = table.list();
        assert!(held(&table) <= NotCleared::MAX_BYTES, "{}", held(&table));
        assert!(omitted > 0);
        assert_eq!(rows.len() as u64 + omitted, NotCleared::MAX_HOSTS as u64);
    }

    #[test]
    fn a_failed_solve_replaces_the_reason_in_a_full_table() {
        let table = NotCleared::default();
        table.not_attempted("a.example", "x");
        let long = "z".repeat(NotCleared::MAX_REASON);
        let mut i = 0;
        while table.list().1 == 0 {
            table.not_attempted(&format!("h{i}.example"), &long);
            i += 1;
        }
        table.failed_solve("a.example", &"n".repeat(NotCleared::MAX_REASON));
        let (rows, _) = table.list();
        let a = rows.iter().find(|r| r.host == "a.example").expect("row");
        assert!(a.failed_solve);
        assert_eq!(a.reason, "n".repeat(NotCleared::MAX_REASON));
        assert_eq!(table.solve_failure("a.example"), Some(a.reason.clone()));
        assert!(held(&table) <= NotCleared::MAX_BYTES);
    }

    /// Spellings of `password=TopSecret123` a browser error can carry.
    const ENCODED: &[&str] = &[
        "Page.navigate failed: password%3DTopSecret123",
        "Page.navigate failed: password%253DTopSecret123",
        "Page.navigate failed: %70assword=TopSecret123",
        "Page.navigate failed: password\\u003dTopSecret123",
        "Page.navigate failed: password&#61;TopSecret123",
        "Page.navigate failed: password&#x3d;TopSecret123",
        "Page.navigate failed: {\"password\":\"TopSecret123\"}",
        "Page.navigate failed: https://h/?a=1&password%3dTopSecret123",
        "Page.navigate failed: password&amp;#61;TopSecret123",
        "Page.navigate failed: password%3D%22%21%40%23%22",
        "TopSecret123 Page.navigate failed: password%3DTopSecret123",
    ];

    #[test]
    fn an_encoded_credential_never_reaches_the_table_or_a_solve_error() {
        for (n, text) in ENCODED.iter().enumerate() {
            let table = NotCleared::default();
            table.failed_solve("a.example", text);
            table.not_attempted("b.example", text);
            let (rows, _) = table.list();
            for row in rows {
                assert!(!row.reason.contains("TopSecret123"), "{n}: {}", row.reason);
                assert!(!row.reason.contains("password%3D"), "{n}: {}", row.reason);
            }
            let kept = super::reason_text(text);
            assert!(!kept.contains("TopSecret123"), "{n}: {kept}");
        }
    }

    #[test]
    fn an_ordinary_reason_is_kept_as_written() {
        let text = "browser failed: Page.navigate failed: net::ERR_CONNECTION_RESET";
        assert_eq!(super::reason_text(text), text);
    }

    #[test]
    fn the_omitted_count_stops_at_its_tracking_bound() {
        let table = NotCleared::default();
        let total = NotCleared::MAX_HOSTS + NotCleared::MAX_OMITTED_TRACKED + 50;
        for i in 0..total {
            table.not_attempted(&format!("h{i}.example"), "no browser");
        }
        assert_eq!(table.list().1, NotCleared::MAX_OMITTED_TRACKED as u64);
    }
}
