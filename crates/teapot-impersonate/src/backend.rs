//! Browser-profile HTTP transport isolated on a private Tokio thread.
//!
//! The public boundary intentionally contains only standard-library types. Tokio and
//! every `wreq` type stay below the worker thread entry point.

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    fmt,
    future::{Future, poll_fn},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, Instant},
};

use futures_util::StreamExt;

// bn-10k0i, bn-26unk: no limit on a whole exchange. Up to the response head
// each phase has its own limit (`PhaseLimits`): the wait for a turn, the
// connect, then the response head. The body then streams for as long as the
// consumer reads it: the engine reads it as it reads a native upstream,
// under the native idle timeout between reads and the native body limits,
// and drops the stream when one of them ends it, which cancels the request
// here. The dispatch deadline cuts every phase up to the head; revocation,
// the client's stop and the request's cancel end a body still streaming too.
const RESPONSE_CHUNKS: usize = 4;
const MAX_CHUNK_BYTES: usize = 64 * 1024;
/// bn-8og9q: transport clients kept for reuse, one per exact transport
/// identity. Past this an arbitrary one is dropped; its requests in flight
/// keep their own handle.
const MAX_CACHED_CLIENTS: usize = 64;
static NEXT_GATE_ID: AtomicU64 = AtomicU64::new(1);

tokio::task_local! {
    /// bn-8og9q: how many times the checked resolver ran inside one
    /// request's task, so that each request's address evidence is its own
    /// even while other requests dial through the same client.
    static REQUEST_DIALS: Cell<usize>;
    /// bn-26unk: when the connection one request waits on was open.
    static REQUEST_CONNECT: Arc<ConnectClock>;
}

/// bn-26unk: how long each phase of a request may last, each from the end of
/// the one before.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhaseLimits {
    /// The wait for a turn on the host.
    pub turn: Duration,
    /// The TCP connect and the TLS handshake. A request on a connection
    /// that is open already has no such phase.
    pub connect: Duration,
    /// From the open connection to the response head. The transport does not
    /// say when the request's last byte left, so sending it counts too.
    pub head: Duration,
    /// Not a phase: from the hand-over, how long the request may take in all
    /// once [`RequestCancellation::give_way`] was called.
    pub give_way: Duration,
}

/// bn-26unk: a phase of a request that ran out of its own time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// The wait for a turn: nothing was sent.
    Turn,
    /// The connect: no connection opened, so nothing of the request was sent.
    Connect,
    /// The wait for the response head: the request may have been sent.
    Head,
}

/// bn-26unk: one request's connect, as [`WatchConnect`] sees it.
struct ConnectClock {
    limit: Duration,
    state: Mutex<ConnectState>,
    changed: tokio::sync::Notify,
}

#[derive(Clone, Copy)]
enum ConnectState {
    /// Not handed to the HTTP client yet.
    Idle,
    /// It waits for a connection being opened for it.
    Connecting,
    /// It has had a connection since then.
    Open(Instant),
    /// The connect ran out of time.
    TimedOut,
}

impl ConnectClock {
    fn new(limit: Duration) -> Self {
        Self {
            limit,
            state: Mutex::new(ConnectState::Idle),
            changed: tokio::sync::Notify::new(),
        }
    }

    fn state(&self) -> ConnectState {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, state: ConnectState) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = state;
        self.changed.notify_waiters();
    }

    /// The connect ended, or the request no longer waits for it.
    fn opened(&self) {
        if matches!(self.state(), ConnectState::Connecting) {
            self.set(ConnectState::Open(Instant::now()));
        }
    }

    /// Whether the task polling now is this clock's request.
    fn is_current(self: &Arc<Self>) -> bool {
        REQUEST_CONNECT
            .try_with(|current| Arc::ptr_eq(current, self))
            .unwrap_or(false)
    }

    /// Ends once the request has had a connection for `limit`.
    async fn head_overdue(&self, limit: Duration) {
        loop {
            let mut changed = std::pin::pin!(self.changed.notified());
            changed.as_mut().enable();
            if let ConnectState::Open(since) = self.state() {
                tokio::select! {
                    () = tokio::time::sleep(limit.saturating_sub(since.elapsed())) => return,
                    () = changed => {}
                }
            } else {
                changed.await;
            }
        }
    }
}

/// bn-26unk: a layer around wreq's connector, the one place that sees a
/// connect (TCP and TLS) begin and end. It bounds the connect by the limit
/// of the request that began it.
///
/// wreq races a connect against its pool. When a pooled connection comes
/// first, the request goes on there and wreq finishes the connect in a task
/// of its own: a poll outside the request's task says so.
#[derive(Clone)]
struct WatchConnect;

impl<S> tower::Layer<S> for WatchConnect {
    type Service = WatchedConnect<S>;

    fn layer(&self, inner: S) -> Self::Service {
        WatchedConnect(inner)
    }
}

#[derive(Clone)]
struct WatchedConnect<S>(S);

impl<S, R> tower::Service<R> for WatchedConnect<S>
where
    S: tower::Service<R, Error = Box<dyn std::error::Error + Send + Sync>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, target: R) -> Self::Future {
        let connect = self.0.call(target);
        // wreq starts a connect inside the poll of the request that needs it.
        let Ok(clock) = REQUEST_CONNECT.try_with(Arc::clone) else {
            return Box::pin(async { Err("a connect began outside every request".into()) });
        };
        clock.set(ConnectState::Connecting);
        Box::pin(async move {
            let mut connect = Box::pin(connect);
            let mut limit = std::pin::pin!(tokio::time::sleep(clock.limit));
            poll_fn(move |cx| {
                let waited_for = clock.is_current();
                if !waited_for {
                    clock.opened();
                }
                if let Poll::Ready(result) = connect.as_mut().poll(cx) {
                    clock.opened();
                    return Poll::Ready(result);
                }
                if limit.as_mut().poll(cx).is_ready() {
                    if waited_for {
                        clock.set(ConnectState::TimedOut);
                    }
                    return Poll::Ready(Err("the connect timed out".into()));
                }
                Poll::Pending
            })
            .await
        })
    }
}

/// bn-8og9q: the default requests in flight at once to one host, as
/// `[jobs] concurrency`.
pub const DEFAULT_PER_HOST: usize = 4;
/// bn-8og9q: the default requests that may wait for a turn, all hosts
/// together.
pub const DEFAULT_QUEUE: usize = 64;

/// bn-8og9q: how many requests the transport runs at once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Concurrency {
    /// Requests in flight at once to one host (scheme, TLS name and port).
    /// At least one.
    pub per_host: usize,
    /// Requests that may wait for a turn, all hosts together. A request
    /// past this is refused when it is reserved, before anything is sent.
    pub queue: usize,
}

impl Default for Concurrency {
    fn default() -> Self {
        Self {
            per_host: DEFAULT_PER_HOST,
            queue: DEFAULT_QUEUE,
        }
    }
}

/// The host a request counts against: scheme, TLS name and port.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct HostKey {
    scheme: String,
    name: String,
    port: u16,
}

impl From<&RequestScope> for HostKey {
    fn from(scope: &RequestScope) -> Self {
        Self {
            scheme: scope.scheme.clone(),
            name: scope.tls_server_name.clone(),
            port: scope.checked_addr.port(),
        }
    }
}

struct HostSlots {
    /// Reservations held for this host: in flight, waiting for a turn, or
    /// not yet handed to the worker.
    reserved: usize,
    /// The host's turns, `per_host` of them, taken first come first served.
    turns: Arc<tokio::sync::Semaphore>,
}

#[derive(Default)]
struct AdmissionState {
    hosts: HashMap<HostKey, HostSlots>,
    /// Reservations past their host's `per_host`, all hosts together.
    waiting: usize,
    /// Requests in the worker waiting for a turn now.
    turn_waits: usize,
}

/// bn-8og9q: the per-host limit and the bounded queue, shared by the
/// callers (who reserve) and the worker (which takes a turn).
struct Admission {
    limits: Concurrency,
    state: Mutex<AdmissionState>,
    /// Signalled when `turn_waits` changes.
    turn_waits_changed: std::sync::Condvar,
}

impl Admission {
    fn new(limits: Concurrency) -> Self {
        Self {
            limits: Concurrency {
                per_host: limits.per_host.max(1),
                queue: limits.queue,
            },
            state: Mutex::new(AdmissionState::default()),
            turn_waits_changed: std::sync::Condvar::new(),
        }
    }

    fn add_turn_waits(&self, delta: isize) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.turn_waits = state.turn_waits.saturating_add_signed(delta);
        drop(state);
        self.turn_waits_changed.notify_all();
    }

    fn reserve(self: &Arc<Self>, key: HostKey) -> Result<Reservation, String> {
        let Concurrency { per_host, queue } = self.limits;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let AdmissionState { hosts, waiting, .. } = &mut *state;
        let reserved = hosts.get(&key).map_or(0, |host| host.reserved);
        let queued = reserved >= per_host;
        if queued && *waiting >= queue {
            return Err(format!(
                "the impersonate backend's queue is full: {waiting} requests already wait for a turn ({per_host} at once to one host, at most {queue} waiting); retry when one ends"
            ));
        }
        let host = hosts.entry(key.clone()).or_insert_with(|| HostSlots {
            reserved: 0,
            turns: Arc::new(tokio::sync::Semaphore::new(per_host)),
        });
        host.reserved += 1;
        let turns = Arc::clone(&host.turns);
        if queued {
            *waiting += 1;
        }
        drop(state);
        Ok(Reservation {
            admission: Arc::clone(self),
            turns,
            key,
        })
    }

    fn release(&self, key: &HostKey) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let AdmissionState { hosts, waiting, .. } = &mut *state;
        if let Some(host) = hosts.get_mut(key) {
            if host.reserved > self.limits.per_host {
                *waiting -= 1;
            }
            host.reserved -= 1;
            if host.reserved == 0 {
                hosts.remove(key);
            }
        }
        drop(state);
    }
}

/// bn-8og9q: one request's place in the backend, from its reservation to
/// the end of its response body. Dropping it frees the place.
struct Reservation {
    admission: Arc<Admission>,
    turns: Arc<tokio::sync::Semaphore>,
    key: HostKey,
}

impl fmt::Debug for Reservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reservation").finish_non_exhaustive()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.admission.release(&self.key);
    }
}

/// bn-8og9q (review cr-1roen9): wakers of the futures that wait on one
/// signal. A wait registers through a [`WaitSlot`], and the slot removes its
/// waker when the wait ends, however it ends: ready, or its future dropped
/// by a `select!`, a cancel, a deadline or a panic of its task. So a signal
/// that lives as long as the worker (stop, revocation) holds one waker per
/// wait in progress, never one per request that ever waited.
#[derive(Debug, Default)]
struct Waiters {
    inner: Mutex<WaiterMap>,
}

#[derive(Debug, Default)]
struct WaiterMap {
    next: u64,
    wakers: HashMap<u64, Waker>,
}

impl Waiters {
    fn lock(&self) -> std::sync::MutexGuard<'_, WaiterMap> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes every wait in progress. Each stays registered until it ends or
    /// polls again, so a wait woken for nothing waits on.
    fn wake_all(&self) {
        let wakers: Vec<Waker> = self.lock().wakers.values().cloned().collect();
        for waker in wakers {
            waker.wake();
        }
    }

    /// Waits in progress.
    fn len(&self) -> usize {
        self.lock().wakers.len()
    }
}

/// One wait's place in [`Waiters`], removed on drop.
struct WaitSlot<'a> {
    waiters: &'a Waiters,
    id: Option<u64>,
}

impl<'a> WaitSlot<'a> {
    const fn new(waiters: &'a Waiters) -> Self {
        Self { waiters, id: None }
    }

    /// Ready once `ready` holds. `ready` is checked under the set's lock,
    /// and a signal changes its state before it takes that lock to wake, so
    /// a change between the check and the registration is not missed.
    fn poll(&mut self, cx: &Context<'_>, ready: impl Fn() -> bool) -> Poll<()> {
        if ready() {
            return Poll::Ready(());
        }
        let mut map = self.waiters.lock();
        if ready() {
            return Poll::Ready(());
        }
        let id = *self.id.get_or_insert_with(|| {
            let id = map.next;
            map.next = map.next.wrapping_add(1);
            id
        });
        match map.wakers.get_mut(&id) {
            Some(waker) => waker.clone_from(cx.waker()),
            None => {
                map.wakers.insert(id, cx.waker().clone());
            }
        }
        Poll::Pending
    }
}

impl Drop for WaitSlot<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.waiters.lock().wakers.remove(&id);
        }
    }
}

#[derive(Debug, Default)]
struct WakeFlag {
    set: AtomicBool,
    waiters: Waiters,
}

impl WakeFlag {
    fn set(&self) {
        self.set.store(true, Ordering::SeqCst);
        self.waiters.wake_all();
    }

    fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }

    async fn wait(self: Arc<Self>) {
        let mut slot = WaitSlot::new(&self.waiters);
        poll_fn(|cx| slot.poll(cx, || self.is_set())).await;
    }
}

#[derive(Debug, Default)]
struct RevisionSignal {
    value: AtomicU64,
    waiters: Waiters,
}

impl RevisionSignal {
    fn current(&self) -> u64 {
        self.value.load(Ordering::SeqCst)
    }

    fn advance(&self) {
        self.value.fetch_add(1, Ordering::SeqCst);
        self.waiters.wake_all();
    }

    async fn changed_from(self: Arc<Self>, observed: u64) {
        let mut slot = WaitSlot::new(&self.waiters);
        poll_fn(|cx| slot.poll(cx, || self.current() != observed)).await;
    }
}

/// A browser family and major version chosen to agree with a client User-Agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BrowserProfile {
    Chrome(u16),
    Firefox(u16),
    Safari(u16),
    SafariIos(u16),
}

impl BrowserProfile {
    /// Parses a configured `chrome-N`, `firefox-N` or `safari-N` profile.
    ///
    /// # Errors
    ///
    /// The name is malformed or the pinned wreq release has no such profile.
    pub fn parse_configured(value: &str) -> Result<Self, String> {
        let (family, major) = value.split_once('-').ok_or_else(profile_name_error)?;
        let major = major.parse::<u16>().map_err(|_| profile_name_error())?;
        let profile = match family {
            "chrome" => Self::Chrome(major),
            "firefox" => Self::Firefox(major),
            "safari" => Self::Safari(major),
            _ => return Err(profile_name_error()),
        };
        wreq_profile(profile)?;
        Ok(profile)
    }

    /// Stable profile label stored with connection facts.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Chrome(major) => format!("chrome-{major}"),
            Self::Firefox(major) => format!("firefox-{major}"),
            Self::Safari(major) => format!("safari-{major}"),
            Self::SafariIos(major) => format!("safari-ios-{major}"),
        }
    }

    /// The browser as a person names it: `Chrome 149`.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Chrome(major) => format!("Chrome {major}"),
            Self::Firefox(major) => format!("Firefox {major}"),
            Self::Safari(major) => format!("Safari {major}"),
            Self::SafariIos(major) => format!("Safari on iOS {major}"),
        }
    }
}

fn profile_name_error() -> String {
    "profile must name a version compiled into this build as chrome-N, firefox-N or safari-N"
        .to_owned()
}

/// A generation-bound authorization lease carried to the worker's dial boundary.
/// Its [`fmt::Debug`] output uses the redacted form of the approved scope.
#[derive(Clone)]
pub struct Authorization {
    /// Until when the request may be handed to the transport. From then on
    /// the request's [`PhaseLimits`] and the live controls bound it.
    valid_until: Instant,
    dispatch_deadline: Option<DispatchDeadline>,
    generation: u64,
    gate_id: u64,
    decision_id: u64,
    approved: RequestScope,
    claimed: Arc<AtomicBool>,
    /// bn-ykgl9: [`Self::body_arrived`] was called.
    body_arrived: bool,
}

#[derive(Clone)]
struct DispatchDeadline {
    valid_until: Instant,
}

impl fmt::Debug for DispatchDeadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchDeadline")
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization")
            .field("valid_until", &self.valid_until)
            .field("dispatch_deadline", &self.dispatch_deadline)
            .field("generation", &self.generation)
            .field("gate_id", &self.gate_id)
            .field("decision_id", &self.decision_id)
            .field("approved", &self.approved)
            .field("claimed", &self.claimed.load(Ordering::Acquire))
            .field("body_arrived", &self.body_arrived)
            .finish()
    }
}

impl Authorization {
    /// bn-ykgl9: the caller has the whole request body, which its client may
    /// have taken long to send: from now the request has `hand_over` to
    /// reach the transport, in place of what is left of its first bound.
    ///
    /// Only that bound starts anew. The authorization stays the one decision
    /// it was, for the same scope, and one the gate revoked since stays
    /// revoked.
    ///
    /// # Errors
    ///
    /// It was called before, or the authorization was used.
    pub fn body_arrived(&mut self, hand_over: Duration) -> Result<(), String> {
        if self.body_arrived || self.claimed.load(Ordering::Acquire) {
            return Err("the request authorization's hand-over has already begun".to_owned());
        }
        self.body_arrived = true;
        self.valid_until = Instant::now()
            .checked_add(hand_over)
            .ok_or_else(|| "authorization deadline overflow".to_owned())?;
        Ok(())
    }

    /// Adds a deadline from the caller's monotonic clock that remains live
    /// through resolution, connect, TLS, request emission, and response head.
    ///
    /// `valid_until` and the duration returned by `now` must use the same
    /// monotonic origin. Their remaining duration is conservatively translated
    /// to the worker's wakeable monotonic timer before transport begins.
    ///
    /// # Errors
    ///
    /// Returns an error if a caller attempts to replace an installed deadline.
    pub fn limit_dispatch_until(
        &mut self,
        valid_until: Duration,
        now: impl FnOnce() -> Duration,
    ) -> Result<(), String> {
        if self.dispatch_deadline.is_some() {
            return Err("request authorization already has a dispatch deadline".to_owned());
        }
        let remaining = valid_until.saturating_sub(now());
        let valid_until = Instant::now()
            .checked_add(remaining)
            // The ordinary single-request authorization expires first when
            // this translated credential deadline is beyond Instant's range.
            .unwrap_or(self.valid_until);
        self.dispatch_deadline = Some(DispatchDeadline { valid_until });
        Ok(())
    }
}

/// Gate-owned authorization state, kept separate from backend capacity.
#[derive(Clone, Debug)]
pub struct AuthorizationGate {
    gate_id: u64,
    generation: Arc<RevisionSignal>,
    next_decision: Arc<AtomicU64>,
}

impl AuthorizationGate {
    /// Creates a gate with an independent revocation generation.
    #[must_use]
    pub fn new() -> Self {
        Self {
            gate_id: NEXT_GATE_ID.fetch_add(1, Ordering::SeqCst),
            generation: Arc::new(RevisionSignal::default()),
            next_decision: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Creates a single-use authorization bound to the complete request scope.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid scope or an overflowing deadline.
    pub fn authorize_for(
        &self,
        valid_for: Duration,
        approved: &RequestScope,
    ) -> Result<Authorization, String> {
        validate_request_scope(approved)?;
        let valid_until = Instant::now()
            .checked_add(valid_for)
            .ok_or_else(|| "authorization deadline overflow".to_owned())?;
        Ok(Authorization {
            valid_until,
            dispatch_deadline: None,
            generation: self.generation.current(),
            gate_id: self.gate_id,
            decision_id: self.next_decision.fetch_add(1, Ordering::SeqCst),
            approved: approved.clone(),
            claimed: Arc::new(AtomicBool::new(false)),
            body_arrived: false,
        })
    }

    /// Invalidates every outstanding authorization from this gate.
    pub fn revoke(&self) {
        self.generation.advance();
    }
}

impl Default for AuthorizationGate {
    fn default() -> Self {
        Self::new()
    }
}

/// bn-z11rw: a browser version that a request names and that no compiled
/// profile can present.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MissingProfile {
    /// The browser the request names.
    pub named: BrowserProfile,
    /// The newest profile of its family.
    pub newest: BrowserProfile,
}

/// Why a request's headers select no profile ([`named_profile`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NotSelected {
    /// The browser version they name has no profile.
    Missing(MissingProfile),
    /// They are malformed or ambiguous, or contradict each other: a fixed
    /// text that says how, with nothing of the headers in it.
    Unusable(&'static str),
}

impl fmt::Display for NotSelected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(missing) => write!(
                f,
                "{} has no compiled profile (the newest is {})",
                missing.named.name(),
                missing.newest.name()
            ),
            Self::Unusable(why) => f.write_str(why),
        }
    }
}

/// The profile of the browser that a request's headers name: the User-Agent,
/// or else the Chromium client hint. `None` when they name none, and the
/// request gets the configured default.
///
/// The one place that decides this. What sends a request and what only asks
/// whether it could be sent both come here, so they cannot disagree.
///
/// # Errors
///
/// [`NotSelected`]: such a request is never sent.
pub fn named_profile(
    user_agent: &str,
    headers: &[(String, String)],
) -> Result<Option<BrowserProfile>, NotSelected> {
    let hinted = hinted_chromium_major(headers).map_err(NotSelected::Unusable)?;
    let named = named_browser(user_agent)
        .map_err(NotSelected::Unusable)?
        .or_else(|| hinted.map(BrowserProfile::Chrome));
    let Some(named) = named else {
        return Ok(None);
    };
    if wreq_profile(named).is_err() {
        let newest = newest_profiles()
            .into_iter()
            .find(|newest| std::mem::discriminant(newest) == std::mem::discriminant(&named))
            .ok_or(NotSelected::Unusable("the browser family has no profile"))?;
        return Err(NotSelected::Missing(MissingProfile { named, newest }));
    }
    match (hinted, named) {
        (None, _) => Ok(Some(named)),
        (Some(hinted), BrowserProfile::Chrome(major)) if hinted == major => Ok(Some(named)),
        (Some(_), BrowserProfile::Chrome(_)) => Err(NotSelected::Unusable(
            "Sec-CH-UA does not match the selected Chromium major",
        )),
        (Some(_), _) => Err(NotSelected::Unusable(
            "Sec-CH-UA is inconsistent with a non-Chromium profile",
        )),
    }
}

/// The newest compiled profile of each browser family.
#[must_use]
pub fn newest_profiles() -> Vec<BrowserProfile> {
    let families: [fn(u16) -> BrowserProfile; 4] = [
        BrowserProfile::Chrome,
        BrowserProfile::Firefox,
        BrowserProfile::Safari,
        BrowserProfile::SafariIos,
    ];
    families
        .into_iter()
        .filter_map(|family| {
            (0..=999)
                .rev()
                .map(family)
                .find(|&profile| wreq_profile(profile).is_ok())
        })
        .collect()
}

/// The family and major a User-Agent names, with a profile or not. `None`
/// when it names no known browser.
fn named_browser(user_agent: &str) -> Result<Option<BrowserProfile>, &'static str> {
    const NO_MAJOR: &str = "the User-Agent's browser major version is out of range";
    type Family = fn(u16) -> BrowserProfile;
    let families: [(&str, Family); 3] = [
        ("Firefox/", BrowserProfile::Firefox),
        ("CriOS/", BrowserProfile::Chrome),
        ("Chrome/", BrowserProfile::Chrome),
    ];
    for (token, family) in families {
        if let Some(major) = token_major(user_agent, token) {
            return major.map(family).map(Some).ok_or(NO_MAJOR);
        }
    }
    if !user_agent.contains("Safari/") {
        return Ok(None);
    }
    let major = token_major(user_agent, "Version/")
        .ok_or("unsupported User-Agent: Safari has no Version major")?
        .ok_or(NO_MAJOR)?;
    Ok(Some(
        if user_agent.contains("iPhone") || user_agent.contains("iPad") {
            BrowserProfile::SafariIos(major)
        } else {
            BrowserProfile::Safari(major)
        },
    ))
}

/// Select the exact supported family and major version named by a User-Agent.
///
/// # Errors
///
/// Returns an error when the User-Agent is not a supported browser family.
pub fn profile_for_user_agent(user_agent: &str) -> Result<BrowserProfile, String> {
    named_profile(user_agent, &[])
        .map_err(|why| why.to_string())?
        .ok_or_else(|| {
            "unsupported User-Agent: no matching Chrome, Firefox or Safari family".to_owned()
        })
}

/// Selects an exact profile from a recognizable browser UA, otherwise the
/// configured default. A recognizable but unavailable major is refused rather
/// than silently impersonated as a different version.
///
/// # Errors
///
/// The UA names a known family whose major is not compiled into this build.
pub fn profile_for_user_agent_or(
    user_agent: &str,
    fallback: BrowserProfile,
) -> Result<BrowserProfile, String> {
    profile_for_request(user_agent, &[], fallback)
}

/// Selects a profile from a recognizable UA, then Chromium client hints, then
/// the configured default. Any supplied `Sec-CH-UA` must be unambiguous and
/// agree with the selected family and major.
///
/// # Errors
///
/// A known browser major is unavailable, or client hints are malformed,
/// duplicated, or inconsistent.
pub fn profile_for_request(
    user_agent: &str,
    headers: &[(String, String)],
    fallback: BrowserProfile,
) -> Result<BrowserProfile, String> {
    if let Some(profile) = named_profile(user_agent, headers).map_err(|why| why.to_string())? {
        return Ok(profile);
    }
    wreq_profile(fallback)?;
    Ok(fallback)
}

fn hinted_chromium_major(headers: &[(String, String)]) -> Result<Option<u16>, &'static str> {
    let hints: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("sec-ch-ua"))
        .map(|(_, value)| value.as_str())
        .collect();
    if hints.len() > 1 {
        return Err("duplicate Sec-CH-UA is ambiguous");
    }
    let Some(hint) = hints.first() else {
        return Ok(None);
    };
    parse_chromium_hint(hint).map(Some)
}

fn parse_chromium_hint(hint: &str) -> Result<u16, &'static str> {
    let mut selected = None;
    for member in hint.split(',') {
        let member = member.trim();
        let Some(quoted) = member.strip_prefix('"') else {
            return Err("Sec-CH-UA is malformed");
        };
        let Some((brand, parameters)) = quoted.split_once('"') else {
            return Err("Sec-CH-UA is malformed");
        };
        if brand.is_empty() || !parameters.trim_start().starts_with(';') {
            return Err("Sec-CH-UA is malformed");
        }
        let mut version = None;
        for parameter in parameters.split(';').skip(1) {
            let Some((name, value)) = parameter.trim().split_once('=') else {
                return Err("Sec-CH-UA is malformed");
            };
            if name.trim() != "v" {
                continue;
            }
            if version.is_some() {
                return Err("Sec-CH-UA has duplicate version parameters");
            }
            let value = value.trim();
            let Some(value) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
                return Err("Sec-CH-UA version is malformed");
            };
            let mut components = value.split('.');
            let major = components.next().unwrap_or_default();
            if major.is_empty()
                || !major.bytes().all(|byte| byte.is_ascii_digit())
                || components.any(|component| {
                    component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit())
                })
            {
                return Err("Sec-CH-UA Chromium major is invalid");
            }
            version = Some(
                major
                    .parse::<u16>()
                    .map_err(|_| "Sec-CH-UA Chromium major is invalid")?,
            );
        }
        let Some(version) = version else {
            return Err("Sec-CH-UA member has no version");
        };
        if matches!(brand, "Chromium" | "Google Chrome" | "Chrome") {
            if selected.is_some_and(|selected| selected != version) {
                return Err("Sec-CH-UA Chromium brands disagree");
            }
            selected = Some(version);
        }
    }
    selected.ok_or("Sec-CH-UA has no recognizable Chromium major")
}

/// The number after `token`: `None` without one, `Some(None)` when it is
/// larger than any version.
#[allow(
    clippy::option_option,
    reason = "no version and one out of range are different answers"
)]
fn token_major(value: &str, token: &str) -> Option<Option<u16>> {
    let rest = value.split_once(token)?.1;
    let digits = rest
        .as_bytes()
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    (digits > 0).then(|| rest[..digits].parse().ok())
}

/// The request methods this transport sends (bn-1x3zm).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl Method {
    /// The method named exactly by `name` (methods are case-sensitive), or
    /// `None` when this transport does not send it.
    #[must_use]
    pub const fn parse(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"GET" => Self::Get,
            b"HEAD" => Self::Head,
            b"POST" => Self::Post,
            b"PUT" => Self::Put,
            b"PATCH" => Self::Patch,
            b"DELETE" => Self::Delete,
            b"OPTIONS" => Self::Options,
            _ => return None,
        })
    }

    /// The method's wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
        }
    }
}

/// How the request body is framed on the wire (bn-1x3zm). The framing
/// header itself stays in [`RequestScope::headers`], at its own place.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BodyFraming {
    /// No body and no framing header.
    #[default]
    None,
    /// `Content-Length: n`, and exactly `n` body bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`; the body is sent chunked.
    Chunked,
}

/// The complete, ordered request and TLS policy approved by an authorization gate.
///
/// The body bytes travel beside the scope, in [`Request::body`]; the scope
/// pins their framing, and the worker refuses bytes that do not match it.
/// Debug output redacts every target and header value.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestScope {
    /// Browser profile used for the TLS, HTTP/1 and HTTP/2 fingerprint.
    pub profile: BrowserProfile,
    /// The request method.
    pub method: Method,
    /// The body's framing, matching the framing header in `headers`.
    pub framing: BodyFraming,
    pub scheme: String,
    pub tls_server_name: String,
    pub checked_addr: SocketAddr,
    pub host_header: String,
    pub path_and_query: String,
    /// The request's fields but Host, in the order they are sent. Of the
    /// connection's own fields only `Connection: keep-alive` may be here
    /// (bn-2nl0c): HTTP/1.1 sends it in its place, HTTP/2 never does.
    pub headers: Vec<(String, String)>,
    /// Test support only. Production must leave certificate verification on.
    pub accept_invalid_certificate: bool,
}

impl RequestScope {
    /// The value of the request's `User-Agent`; empty without one.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        self.headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            .map_or("", |(_, value)| value)
    }
}

impl fmt::Debug for RequestScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestScope")
            .field("profile", &self.profile)
            .field("method", &self.method)
            .field("framing", &self.framing)
            .field("scheme", &self.scheme)
            .field("tls_server_name", &"<redacted>")
            .field("checked_addr", &self.checked_addr)
            .field("host_header", &"<redacted>")
            .field("path_and_query", &"<redacted>")
            .field("headers", &RedactedHeaders(self.headers.len()))
            .field(
                "accept_invalid_certificate",
                &self.accept_invalid_certificate,
            )
            .finish()
    }
}

struct RedactedHeaders(usize);

impl fmt::Debug for RedactedHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} redacted header values>", self.0)
    }
}

/// One request handed across the standard-library channel boundary.
/// Debug output nests only the redacted authorization and scope forms.
#[derive(Clone)]
pub struct Request {
    pub authorization: Authorization,
    pub scope: RequestScope,
    /// The whole body, de-chunked; empty without one. Its length must match
    /// `scope.framing` (bn-1x3zm).
    pub body: Vec<u8>,
    /// bn-2xtfq: the ALPN list the TLS hello may offer. Outside the approved
    /// scope: it can only narrow what the transport offers, never what is
    /// sent or where.
    pub alpn: AlpnPolicy,
    /// bn-10k0i: the longest the response body may go without a byte from
    /// the peer. Past it the body ends with an error and the request is
    /// cut, so no read of the body waits longer than this for the peer.
    /// Required and above zero: the engine passes its native idle timeout.
    pub body_idle: Duration,
    /// bn-26unk: how long each phase up to the response head may last.
    pub limits: PhaseLimits,
}

impl Request {
    /// Whether this request's TLS hello offers `h2` (then `http/1.1`), as the
    /// browser profile does.
    ///
    /// Only over https, only under [`AlpnPolicy::Profile`], and only when the
    /// Host field is exactly the authority the transport derives from the TLS
    /// name and port (the name alone on 443). wreq sends HTTP/2 `:authority`
    /// from that same authority, so the approved Host field stays the one
    /// routing authority. Any other request offers `http/1.1` only.
    #[must_use]
    pub fn offers_http2(&self) -> bool {
        self.alpn == AlpnPolicy::Profile && http2_authority(&self.scope).is_some()
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("authorization", &self.authorization)
            .field("scope", &self.scope)
            .field(
                "body",
                &format_args!("<{} redacted bytes>", self.body.len()),
            )
            .field("alpn", &self.alpn)
            .field("body_idle", &self.body_idle)
            .field("limits", &self.limits)
            .finish()
    }
}

/// bn-2xtfq: which ALPN list a request's TLS hello may offer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AlpnPolicy {
    /// The browser profile's list, `h2` then `http/1.1`, where the request
    /// can go over HTTP/2 ([`Request::offers_http2`]).
    #[default]
    Profile,
    /// `http/1.1` only: the request carries a clearance earned under that
    /// offer.
    Http1Only,
}

/// bn-2xtfq: the application protocol a response came over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// HTTP/1.1 (or 1.0).
    Http1,
    /// HTTP/2, negotiated by ALPN.
    Http2,
}

impl Protocol {
    /// The protocol's ALPN identifier.
    #[must_use]
    pub const fn alpn_id(self) -> &'static [u8] {
        match self {
            Self::Http1 => b"http/1.1",
            Self::Http2 => b"h2",
        }
    }
}

/// The HTTP/2 `:authority` of `scope`: its Host field, when that is exactly
/// the authority wreq derives from the TLS name and the checked port.
fn http2_authority(scope: &RequestScope) -> Option<&str> {
    if scope.scheme != "https" {
        return None;
    }
    let port = scope.checked_addr.port();
    let matches = if port == 443 {
        scope.host_header == scope.tls_server_name
    } else {
        scope
            .host_header
            .strip_prefix(scope.tls_server_name.as_str())
            .and_then(|rest| rest.strip_prefix(':'))
            .is_some_and(|rest| rest == port.to_string())
    };
    matches.then_some(scope.host_header.as_str())
}

/// A response head plus a bounded, backpressured body stream.
/// Debug output redacts every header value and the body stream.
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Response headers as names and uninterpreted bytes.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Encoded response chunks. Automatic decompression is disabled.
    pub body: ResponseBody,
    /// How this transaction stayed bound to its exact checked transport.
    pub address_evidence: AddressEvidence,
    /// Name of the private worker thread, for diagnostics.
    pub worker_thread: String,
    /// The protocol the response came over.
    pub protocol: Protocol,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("headers", &RedactedHeaders(self.headers.len()))
            .field("body", &"<encoded body stream>")
            .field("address_evidence", &self.address_evidence)
            .field("worker_thread", &self.worker_thread)
            .field("protocol", &self.protocol)
            .finish()
    }
}

/// Evidence that a transaction used only its exact gate-checked transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressEvidence {
    /// The private resolver ran exactly once and returned only the checked address.
    FreshCheckedDial,
    /// An already-open connection from the same complete transport identity was reused.
    ReusedExactTransport,
}

/// Receiver for encoded response chunks from the bounded worker channel.
///
/// bn-10k0i: the body has no total time limit, but no read of it waits
/// for the peer longer than the request's [`Request::body_idle`]: past
/// that the worker ends the body with an error. Dropping the body cancels
/// the rest of the request. Read it with the `_async` methods inside an
/// async runtime; the blocking ones block their thread (never panic) and
/// are for threads that may block.
#[derive(Debug)]
pub struct ResponseBody {
    /// The worker awaits room here, so a slow reader holds the worker's
    /// reads (and so the peer) back without the worker polling.
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    terminal: Arc<Mutex<Option<String>>>,
}

impl ResponseBody {
    /// Blocks this thread until the next chunk, clean end of body, or
    /// terminal error; at most the request's idle bound while the peer is
    /// silent. Safe from any thread: inside an async runtime it blocks
    /// that runtime thread (as a blocking read does) without panicking.
    /// Prefer [`Self::recv_async`] there.
    ///
    /// # Errors
    ///
    /// Returns an idle, worker, transport, revocation, stop, or
    /// cancellation error after all already-delivered chunks have been
    /// consumed.
    pub fn recv(&mut self) -> Result<Option<Vec<u8>>, String> {
        let next = block_on_unconstrained(self.rx.recv());
        self.after(next)
    }

    /// [`Self::recv`] without blocking: for a task in any async runtime.
    ///
    /// # Errors
    ///
    /// As [`Self::recv`].
    pub async fn recv_async(&mut self) -> Result<Option<Vec<u8>>, String> {
        let next = self.rx.recv().await;
        self.after(next)
    }

    fn after(&self, next: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, String> {
        next.map_or_else(
            || {
                self.terminal
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .map_or(Ok(None), Err)
            },
            |chunk| Ok(Some(chunk)),
        )
    }

    /// Collects at most `max_bytes` of the encoded body, blocking this
    /// thread as [`Self::recv`] does.
    ///
    /// The limit is enforced incrementally and does not trust `Content-Length`.
    /// Dropping the receiver after a limit or allocation error cancels the worker's
    /// body delivery while preserving the bounded streaming path for other callers.
    ///
    /// # Errors
    ///
    /// Returns the same terminal error as [`Self::recv`], or an error before
    /// allocating or appending bytes that would exceed `max_bytes`.
    pub fn collect_limited(mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut body = Vec::new();
        while let Some(chunk) = self.recv()? {
            append_limited(&mut body, &chunk, max_bytes)?;
        }
        Ok(body)
    }

    /// [`Self::collect_limited`] without blocking: for a task in any async
    /// runtime.
    ///
    /// # Errors
    ///
    /// As [`Self::collect_limited`].
    pub async fn collect_limited_async(mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut body = Vec::new();
        while let Some(chunk) = self.recv_async().await? {
            append_limited(&mut body, &chunk, max_bytes)?;
        }
        Ok(body)
    }
}

fn append_limited(body: &mut Vec<u8>, chunk: &[u8], max_bytes: usize) -> Result<(), String> {
    let observed = body
        .len()
        .checked_add(chunk.len())
        .ok_or_else(|| "response body length overflowed usize".to_owned())?;
    if observed > max_bytes {
        return Err(format!(
            "response body exceeds {max_bytes}-byte collection limit (observed at least {observed} bytes)"
        ));
    }
    body.try_reserve_exact(chunk.len()).map_err(|error| {
        format!(
            "cannot reserve {observed} bytes within the {max_bytes}-byte response body limit: {error}"
        )
    })?;
    body.extend_from_slice(chunk);
    Ok(())
}

/// Runs `future` to its end on this thread, parking it while the future
/// waits. Unlike Tokio's `blocking_recv` it does not panic inside a
/// runtime, and it runs the future outside Tokio's cooperative budget, so
/// a task that has spent its budget cannot make it spin.
fn block_on_unconstrained<F: std::future::Future>(future: F) -> F::Output {
    struct Unpark(thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(tokio::task::unconstrained(future));
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        thread::park();
    }
}

struct ResponseHead {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    address_evidence: AddressEvidence,
    worker_thread: String,
    protocol: Protocol,
}

struct SendCommand {
    request: Box<Request>,
    cancellation: RequestCancellation,
    /// Held by the request's task until it ends; its turn is taken there.
    reservation: Reservation,
    head: mpsc::SyncSender<Result<ResponseHead, String>>,
    body: tokio::sync::mpsc::Sender<Vec<u8>>,
    terminal: Arc<Mutex<Option<String>>>,
}

enum Command {
    Send(Box<SendCommand>),
    Shutdown,
}

/// Synchronous facade over `wreq` clients owned by one private Tokio thread.
///
/// bn-8og9q: the worker runs every request as its own task, at most
/// [`Concurrency::per_host`] at once to one host; the others wait for a
/// turn, and at most [`Concurrency::queue`] wait in all.
pub struct ImpersonateClient {
    tx: tokio::sync::mpsc::UnboundedSender<Command>,
    gate_id: u64,
    generation: Arc<RevisionSignal>,
    admission: Arc<Admission>,
    stop: Arc<WakeFlag>,
    worker: Option<thread::JoinHandle<()>>,
}

/// Waits registered on a client's long-lived signals: see
/// [`ImpersonateClient::control_waiters`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ControlWaiters {
    /// On the gate's revocation generation.
    pub revocation: usize,
    /// On the client's stop.
    pub stop: usize,
}

/// A request's place in the backend, reserved before the caller's final
/// authorization and spend: one in flight to its host, or one waiting for a
/// turn. Dropping it unused frees the place.
pub struct SendPermit<'a> {
    client: PermitClient<'a>,
    reservation: Reservation,
}

enum PermitClient<'a> {
    Borrowed(&'a ImpersonateClient),
    Owned(Arc<ImpersonateClient>),
}

impl PermitClient<'_> {
    fn get(&self) -> &ImpersonateClient {
        match self {
            Self::Borrowed(client) => client,
            Self::Owned(client) => client,
        }
    }
}

/// What the alternate transport has proved about one transaction.
///
/// The state is monotonic. `Started` is the synchronized physical-send
/// winner: after it is published, a concurrent cancellation can no longer
/// truthfully claim that the target saw nothing. `ResponseHead` proves that
/// the target acted on the request, even if the synthetic consumer is then
/// stopped before it observes the head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransactionEvidence {
    /// Cancellation may still win with no peer-visible action.
    Dormant,
    /// The worker won the physical-send decision; the outcome is unknown.
    Started,
    /// The target returned a response head, proving request action.
    ResponseHead,
}

impl TransactionEvidence {
    /// Whether the physical transport may already have emitted the request.
    #[must_use]
    pub const fn may_have_emitted(self) -> bool {
        !matches!(self, Self::Dormant)
    }

    /// Whether a response head proves the target acted on the request.
    #[must_use]
    pub const fn response_head(self) -> bool {
        matches!(self, Self::ResponseHead)
    }
}

#[derive(Debug)]
struct TransactionState {
    cancelled: bool,
    evidence: TransactionEvidence,
    /// bn-26unk: the phase that ran out of time and ended the request.
    timed_out: Option<Phase>,
}

/// Per-transaction cancellation shared with the private transport worker.
#[derive(Clone, Debug)]
pub struct RequestCancellation {
    control: Arc<WakeFlag>,
    /// bn-26unk: something waits for the request to end.
    waited_for: Arc<WakeFlag>,
    state: Arc<Mutex<TransactionState>>,
}

impl Default for RequestCancellation {
    fn default() -> Self {
        Self {
            control: Arc::new(WakeFlag::default()),
            waited_for: Arc::new(WakeFlag::default()),
            state: Arc::new(Mutex::new(TransactionState {
                cancelled: false,
                evidence: TransactionEvidence::Dormant,
                timed_out: None,
            })),
        }
    }
}

impl RequestCancellation {
    /// Creates a live transaction cancellation handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels the request and any response wait owned by the worker.
    #[allow(
        clippy::must_use_candidate,
        reason = "most callers only want the cancellation"
    )]
    pub fn cancel(&self) -> TransactionEvidence {
        let evidence = self.decide_cancel();
        self.wake_cancelled();
        evidence
    }

    /// The first half of [`Self::cancel`]: from now on the request never
    /// starts, but the worker is not told yet, so a request in flight still
    /// holds its host's turn. Follow it with [`Self::wake_cancelled`].
    ///
    /// bn-1ek8s: a control that cancels several requests decides all of them
    /// before it wakes any. The first one woken gives its turn to the next in
    /// line, which must be cancelled by then or it is sent.
    pub fn decide_cancel(&self) -> TransactionEvidence {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.cancelled = true;
        state.evidence
    }

    /// The second half of [`Self::cancel`]: the worker ends the request.
    pub fn wake_cancelled(&self) {
        self.control.set();
    }

    /// The strongest physical/action evidence published by the worker.
    #[must_use]
    pub fn evidence(&self) -> TransactionEvidence {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evidence
    }

    /// bn-26unk: something waits for this request to end (a clearance or
    /// backend change). Up to its response head it is cut once it has taken
    /// [`PhaseLimits::give_way`]; until then it goes on.
    pub fn give_way(&self) {
        self.waited_for.set();
    }

    /// Ends once the request must give way.
    async fn gives_way(&self, handed_over: tokio::time::Instant, after: Duration) {
        Arc::clone(&self.waited_for).wait().await;
        tokio::time::sleep_until(handed_over + after).await;
    }

    /// bn-26unk: the phase whose own limit ended the request, if one did.
    #[must_use]
    pub fn timed_out(&self) -> Option<Phase> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .timed_out
    }

    fn time_out(&self, phase: Phase) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .timed_out = Some(phase);
    }

    /// Whether a control has cancelled this transaction.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cancelled
    }

    async fn cancelled(self) {
        Arc::clone(&self.control).wait().await;
    }

    fn authorize_transport_start(
        &self,
        validate: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        // This mutex is the single cancellation-vs-physical-send decision.
        // A cancellation that acquires it first leaves the transaction
        // dormant. A worker that acquires it first publishes Started before
        // wreq can be polled, so later cuts must report an unknown outcome.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.cancelled {
            return Err("impersonate request was cancelled before dispatch".to_owned());
        }
        validate()?;
        state.evidence = TransactionEvidence::Started;
        drop(state);
        Ok(())
    }

    fn mark_response_head(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evidence = TransactionEvidence::ResponseHead;
    }
}

#[cfg(feature = "test-hooks")]
#[derive(Debug, Default)]
struct WirePauseState {
    arrived: bool,
    released: bool,
}

/// One-shot test barrier at a named worker dispatch seam.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct WireDispatchPause {
    shared: Arc<(std::sync::Condvar, Mutex<WirePauseState>, Waiters)>,
}

#[cfg(feature = "test-hooks")]
impl WireDispatchPause {
    async fn arrive_and_wait(&self) {
        let (changed, state, waiters) = &*self.shared;
        state.lock().unwrap_or_else(PoisonError::into_inner).arrived = true;
        changed.notify_all();
        let mut slot = WaitSlot::new(waiters);
        poll_fn(|cx| {
            slot.poll(cx, || {
                state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .released
            })
        })
        .await;
    }

    /// Waits until the worker reaches the configured dispatch seam.
    pub fn wait_until_arrived(&self) {
        let (changed, state, _) = &*self.shared;
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        while !state.arrived {
            state = changed.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        drop(state);
    }

    /// Releases the worker from the configured dispatch seam.
    pub fn release(&self) {
        let (changed, state, waiters) = &*self.shared;
        state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .released = true;
        changed.notify_all();
        waiters.wake_all();
    }
}

#[cfg(feature = "test-hooks")]
#[derive(Clone, Default)]
struct WorkerPauses {
    before_start: Option<WireDispatchPause>,
    before_connect: Option<WireDispatchPause>,
    after_response_head: Option<WireDispatchPause>,
}

impl ImpersonateClient {
    /// Starts the named private current-thread Tokio worker with the exact DER
    /// trust anchors accepted by the engine's native TLS verifier at startup.
    /// An empty snapshot is an explicit deny-all verified-TLS policy.
    ///
    /// # Errors
    ///
    /// Returns an error when an anchor cannot be used or the OS thread or
    /// Tokio runtime cannot start.
    pub fn spawn(gate: AuthorizationGate, trust_anchors: &[Vec<u8>]) -> Result<Self, String> {
        Self::spawn_with(gate, trust_anchors, Concurrency::default())
    }

    /// [`Self::spawn`] with the requests it runs at once (bn-8og9q).
    ///
    /// # Errors
    ///
    /// Returns an error when an anchor cannot be used or the OS thread or
    /// Tokio runtime cannot start.
    pub fn spawn_with(
        gate: AuthorizationGate,
        trust_anchors: &[Vec<u8>],
        concurrency: Concurrency,
    ) -> Result<Self, String> {
        let trust = explicit_cert_store(trust_anchors)?;
        Self::spawn_inner(
            gate,
            trust,
            concurrency,
            #[cfg(feature = "test-hooks")]
            WorkerPauses::default(),
        )
    }

    /// Starts a worker paused after transport start and before peer connect.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spawn_wire_paused_for_test(
        gate: AuthorizationGate,
    ) -> Result<(Self, WireDispatchPause), String> {
        let pause = WireDispatchPause::default();
        let client = Self::spawn_inner(
            gate,
            explicit_cert_store(&[])?,
            Concurrency::default(),
            WorkerPauses {
                before_connect: Some(pause.clone()),
                ..WorkerPauses::default()
            },
        )?;
        Ok((client, pause))
    }

    /// Starts a worker paused after final validation but before the
    /// cancellation-vs-physical-send decision.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spawn_start_decision_paused_for_test(
        gate: AuthorizationGate,
    ) -> Result<(Self, WireDispatchPause), String> {
        let pause = WireDispatchPause::default();
        let client = Self::spawn_inner(
            gate,
            explicit_cert_store(&[])?,
            Concurrency::default(),
            WorkerPauses {
                before_start: Some(pause.clone()),
                ..WorkerPauses::default()
            },
        )?;
        Ok((client, pause))
    }

    /// Starts a worker paused after publishing response-head evidence and
    /// before delivering that head to the synthetic stream.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spawn_response_head_paused_for_test(
        gate: AuthorizationGate,
    ) -> Result<(Self, WireDispatchPause), String> {
        let pause = WireDispatchPause::default();
        let client = Self::spawn_inner(
            gate,
            explicit_cert_store(&[])?,
            Concurrency::default(),
            WorkerPauses {
                after_response_head: Some(pause.clone()),
                ..WorkerPauses::default()
            },
        )?;
        Ok((client, pause))
    }

    fn spawn_inner(
        gate: AuthorizationGate,
        trust: wreq::tls::trust::CertStore,
        concurrency: Concurrency,
        #[cfg(feature = "test-hooks")] pauses: WorkerPauses,
    ) -> Result<Self, String> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let gate_id = gate.gate_id;
        let generation = gate.generation;
        let worker_generation = generation.clone();
        let stop = Arc::new(WakeFlag::default());
        let worker_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("teapot-impersonate-tokio".to_owned())
            .spawn(move || {
                worker_main(
                    rx,
                    ready_tx,
                    worker_generation,
                    gate_id,
                    worker_stop,
                    trust,
                    #[cfg(feature = "test-hooks")]
                    pauses,
                );
            })
            .map_err(|error| format!("spawn impersonate worker: {error}"))?;

        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|error| format!("start impersonate worker: {error}"))??;
        Ok(Self {
            tx,
            gate_id,
            generation,
            admission: Arc::new(Admission::new(concurrency)),
            stop,
            worker: Some(worker),
        })
    }

    /// The requests this transport runs at once.
    #[must_use]
    pub fn concurrency(&self) -> Concurrency {
        self.admission.limits
    }

    /// bn-8og9q (review cr-1roen9): the waits registered now on the
    /// revocation signal and on the client's stop, both of which live as
    /// long as the client. One per request in the worker at most, so 0 at
    /// rest.
    #[must_use]
    pub fn control_waiters(&self) -> ControlWaiters {
        ControlWaiters {
            revocation: self.generation.waiters.len(),
            stop: self.stop.waiters.len(),
        }
    }

    /// bn-10k0i: whether no request is left in the transport: no place
    /// reserved on any host (in flight, streaming its body, or waiting) and
    /// no wait on the long-lived signals ([`Self::control_waiters`]).
    #[must_use]
    pub fn is_idle(&self) -> bool {
        let reserved = self
            .admission
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hosts
            .is_empty();
        reserved && self.control_waiters() == ControlWaiters::default()
    }

    /// Waits at most `bound` until [`Self::is_idle`] holds, and says
    /// whether it does. For tests: a request's task may still be ending
    /// when its reader has the answer.
    #[doc(hidden)]
    #[must_use]
    pub fn wait_until_idle(&self, bound: Duration) -> bool {
        let deadline = Instant::now() + bound;
        while !self.is_idle() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// Requests in the worker waiting for a turn on their host now.
    #[must_use]
    pub fn waiting_for_turn(&self) -> usize {
        self.admission
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .turn_waits
    }

    /// Waits at most `bound` until `count` requests wait for a turn, and
    /// says whether they do. For tests that act on a waiting request.
    #[doc(hidden)]
    #[must_use]
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the guard moves into the condition wait"
    )]
    pub fn wait_until_waiting_for_turn(&self, count: usize, bound: Duration) -> bool {
        let state = self
            .admission
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (state, _) = self
            .admission
            .turn_waits_changed
            .wait_timeout_while(state, bound, |state| state.turn_waits != count)
            .unwrap_or_else(PoisonError::into_inner);
        let waiting = state.turn_waits;
        drop(state);
        waiting == count
    }

    /// Reserves a place for a request with `scope` before the caller
    /// performs its final spend: in flight to its host, or waiting for a
    /// turn. It never waits.
    ///
    /// # Errors
    ///
    /// The queue is full: [`Concurrency::queue`] requests already wait.
    pub fn reserve(&self, scope: &RequestScope) -> Result<SendPermit<'_>, String> {
        Ok(SendPermit {
            reservation: self.admission.reserve(HostKey::from(scope))?,
            client: PermitClient::Borrowed(self),
        })
    }

    /// [`Self::reserve`], owned, so that a dormant transaction can carry it
    /// to its final accounting spends.
    ///
    /// # Errors
    ///
    /// The queue is full: [`Concurrency::queue`] requests already wait.
    pub fn reserve_owned(
        self: &Arc<Self>,
        scope: &RequestScope,
    ) -> Result<SendPermit<'static>, String> {
        Ok(SendPermit {
            reservation: self.admission.reserve(HostKey::from(scope))?,
            client: PermitClient::Owned(Arc::clone(self)),
        })
    }
}

/// Builds the only certificate store the private worker may use.
///
/// Every anchor is checked on its own before the combined store is built so
/// wreq cannot silently drop one anchor while accepting another. An empty
/// snapshot is still explicit and therefore rejects every verified HTTPS
/// peer instead of falling back to wreq's default roots.
fn explicit_cert_store(trust_anchors: &[Vec<u8>]) -> Result<wreq::tls::trust::CertStore, String> {
    let mut distinct = HashSet::new();
    let mut store = wreq::tls::trust::CertStore::builder();
    for (index, anchor) in trust_anchors.iter().enumerate() {
        wreq::tls::trust::CertStore::builder()
            .add_der_cert(anchor.as_slice())
            .build()
            .map_err(|_| {
                format!("build impersonate trust store: trust anchor {index} is unusable")
            })?;
        if distinct.insert(anchor.as_slice()) {
            store = store.add_der_cert(anchor.as_slice());
        }
    }
    store
        .build()
        .map_err(|_| "build impersonate trust store from the startup snapshot".to_owned())
}

impl SendPermit<'_> {
    /// Sends one fully authorized request and returns after its head arrives.
    ///
    /// # Errors
    ///
    /// Returns an authorization, worker, connection, TLS, or response-head error.
    pub fn send(self, request: Request) -> Result<Response, String> {
        self.send_controlled(request, &RequestCancellation::new())
    }

    /// Dispatches one fully authorized request with per-transaction
    /// cancellation. Cancellation and every authorization deadline remain
    /// live through the wait for a turn on the request's host (bn-8og9q),
    /// the complete transport send and the response-head wait. A request
    /// cut while it waits for a turn never started: its evidence stays
    /// [`TransactionEvidence::Dormant`].
    ///
    /// # Errors
    ///
    /// Returns an authorization, worker, connection, TLS, response-head, or
    /// cancellation error.
    pub fn send_controlled(
        self,
        request: Request,
        cancellation: &RequestCancellation,
    ) -> Result<Response, String> {
        let Self {
            client,
            reservation,
        } = self;
        let client = client.get();
        if reservation.key != HostKey::from(&request.scope) {
            return Err("the request is not for the host its place was reserved for".to_owned());
        }
        validate_body(&request)?;
        validate_authorization(&request, &client.generation, client.gate_id, true)?;
        let (head_tx, head_rx) = mpsc::sync_channel(1);
        let (body_tx, body_rx) = tokio::sync::mpsc::channel(RESPONSE_CHUNKS);
        let terminal = Arc::new(Mutex::new(None));
        if cancellation.is_cancelled() {
            return Err("impersonate request was cancelled before dispatch".to_owned());
        }
        client
            .tx
            .send(Command::Send(Box::new(SendCommand {
                request: Box::new(request),
                cancellation: cancellation.clone(),
                reservation,
                head: head_tx,
                body: body_tx,
                terminal: terminal.clone(),
            })))
            .map_err(|_| "impersonate worker stopped".to_owned())?;
        let head = head_rx
            .recv()
            .map_err(|error| format!("impersonate worker dropped response head: {error}"))??;
        Ok(Response {
            status: head.status,
            headers: head.headers,
            body: ResponseBody {
                rx: body_rx,
                terminal,
            },
            address_evidence: head.address_evidence,
            worker_thread: head.worker_thread,
            protocol: head.protocol,
        })
    }
}

impl Drop for ImpersonateClient {
    fn drop(&mut self) {
        self.stop.set();
        let _ = self.tx.send(Command::Shutdown);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// What the private worker thread owns: the controls every request watches
/// and the transport clients requests share.
struct Worker {
    generation: Arc<RevisionSignal>,
    gate_id: u64,
    stop: Arc<WakeFlag>,
    trust: wreq::tls::trust::CertStore,
    clients: RefCell<ClientCache>,
    #[cfg(feature = "test-hooks")]
    pauses: WorkerPauses,
}

#[allow(clippy::needless_pass_by_value)]
fn worker_main(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<Command>,
    ready_tx: mpsc::SyncSender<Result<(), String>>,
    generation: Arc<RevisionSignal>,
    gate_id: u64,
    stop: Arc<WakeFlag>,
    trust: wreq::tls::trust::CertStore,
    #[cfg(feature = "test-hooks")] pauses: WorkerPauses,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("build private Tokio runtime: {error}"));
    let Ok(runtime) = runtime else {
        let _ = ready_tx.send(runtime.map(|_| ()));
        return;
    };
    let _ = ready_tx.send(Ok(()));
    let worker = Rc::new(Worker {
        generation,
        gate_id,
        stop,
        trust,
        clients: RefCell::new(ClientCache::default()),
        #[cfg(feature = "test-hooks")]
        pauses,
    });

    // bn-8og9q: every request is its own task, so requests run at once;
    // each waits for a turn on its host inside its task.
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async {
        while let Some(command) = rx.recv().await {
            match command {
                Command::Send(send) => {
                    tokio::task::spawn_local(deliver_one(Rc::clone(&worker), *send));
                }
                Command::Shutdown => break,
            }
        }
    });
    // The stop flag is set before Shutdown: every request still running
    // ends promptly with an error its caller sees, never with a body cut
    // short that would read as complete.
    runtime.block_on(local);
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct TransportIdentity {
    profile: BrowserProfile,
    scheme: String,
    tls_server_name: String,
    checked_addr: SocketAddr,
    host_header: String,
    accept_invalid_certificate: bool,
    /// The hello offers `h2`: a client built for one offer never serves the
    /// other.
    http2: bool,
}

impl From<&RequestScope> for TransportIdentity {
    fn from(scope: &RequestScope) -> Self {
        Self {
            profile: scope.profile,
            scheme: scope.scheme.clone(),
            tls_server_name: scope.tls_server_name.clone(),
            checked_addr: scope.checked_addr,
            host_header: scope.host_header.clone(),
            accept_invalid_certificate: scope.accept_invalid_certificate,
            http2: false,
        }
    }
}

/// bn-8og9q: one transport client per exact transport identity, shared by
/// the requests that run at once.
#[derive(Default)]
struct ClientCache {
    next_id: u64,
    /// Counts the uses, for [`CachedClient::used`].
    uses: u64,
    clients: HashMap<TransportIdentity, CachedClient>,
}

impl ClientCache {
    /// The client of `identity`, now the most recently used.
    fn get(&mut self, identity: &TransportIdentity) -> Option<&CachedClient> {
        let cached = self.clients.get_mut(identity)?;
        self.uses += 1;
        cached.used = self.uses;
        Some(cached)
    }

    /// Keeps a new client and returns its id. Past [`MAX_CACHED_CLIENTS`]
    /// the least recently used one goes (bn-16w2u); a request on it keeps
    /// its own handle.
    fn insert(
        &mut self,
        identity: TransportIdentity,
        client: wreq::Client,
        resolver_calls: Arc<AtomicUsize>,
    ) -> u64 {
        if self.clients.len() >= MAX_CACHED_CLIENTS
            && let Some(oldest) = self
                .clients
                .iter()
                .min_by_key(|(_, cached)| cached.used)
                .map(|(identity, _)| identity.clone())
        {
            self.clients.remove(&oldest);
        }
        self.next_id += 1;
        self.uses += 1;
        self.clients.insert(
            identity,
            CachedClient {
                id: self.next_id,
                used: self.uses,
                client,
                resolver_calls,
            },
        );
        self.next_id
    }
}

struct CachedClient {
    /// Which client this is, so that a request forgets only the client it
    /// used, never a newer one built for the same identity.
    id: u64,
    /// [`ClientCache::uses`] at its last use.
    used: u64,
    client: wreq::Client,
    /// Every checked-resolver call of this client, all requests together.
    resolver_calls: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct CheckedResolver {
    expected_name: String,
    checked_addr: SocketAddr,
    calls: Arc<AtomicUsize>,
    #[cfg(feature = "test-hooks")]
    wire_pause: Option<WireDispatchPause>,
}

impl wreq::dns::Resolve for CheckedResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // bn-8og9q: also the calling request's own count. wreq starts a
        // dial inside the poll of the request that needs it, so the call
        // lands in that request's task; one made outside any request (a
        // dial wreq finishes in the background) counts for the client only.
        let _ = REQUEST_DIALS.try_with(|dials| dials.set(dials.get() + 1));
        if name.as_str() == self.expected_name {
            let checked_addr = self.checked_addr;
            #[cfg(feature = "test-hooks")]
            let wire_pause = self.wire_pause.clone();
            Box::pin(async move {
                #[cfg(feature = "test-hooks")]
                if let Some(pause) = wire_pause {
                    pause.arrive_and_wait().await;
                }
                let addrs: wreq::dns::Addrs = Box::new(std::iter::once(checked_addr));
                Ok(addrs)
            })
        } else {
            let error = io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refused resolver fallback for {name}; only {} is checked",
                    self.expected_name
                ),
            );
            Box::pin(std::future::ready(Err(Box::new(error).into())))
        }
    }
}

#[allow(
    clippy::future_not_send,
    reason = "a request's task runs on the worker's LocalSet and shares its Rc state"
)]
async fn deliver_one(worker: Rc<Worker>, command: SendCommand) {
    let SendCommand {
        request,
        cancellation,
        reservation,
        head,
        body,
        terminal,
    } = command;
    let mut head = Some(head);
    let clock = Arc::new(ConnectClock::new(request.limits.connect));
    let exchange = send_one(
        &worker,
        *request,
        cancellation,
        &reservation,
        &clock,
        &mut head,
        &body,
    );
    let result = REQUEST_DIALS
        .scope(
            Cell::new(0),
            REQUEST_CONNECT.scope(Arc::clone(&clock), exchange),
        )
        .await;
    if let Err(error) = result {
        if let Some(head) = head.take() {
            let _ = head.send(Err(error));
        } else {
            *terminal.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
        }
    }
    // The request's place is free once its exchange ended.
    drop(reservation);
}

/// bn-8og9q: counts one request as waiting for a turn while it lives.
struct TurnWait<'a>(&'a Admission);

impl<'a> TurnWait<'a> {
    fn new(admission: &'a Admission) -> Self {
        admission.add_turn_waits(1);
        Self(admission)
    }
}

impl Drop for TurnWait<'_> {
    fn drop(&mut self) {
        self.0.add_turn_waits(-1);
    }
}

/// Why a request that gave way ended ([`RequestCancellation::give_way`]).
const GAVE_WAY: &str = "teapot cut it for a clearance or backend change, which waits for a request with a clearance no longer than the connect timeout";

/// How an exchange that started ended early.
enum Ended {
    /// This request alone was cut (its cancellation or a deadline): wreq
    /// drops its response future, which resets its HTTP/2 stream
    /// (`RST_STREAM`, `CANCEL`) or closes its HTTP/1 connection. The
    /// client and every other request on it go on.
    Cut(String),
    /// Revocation, the client's stop or a transport error: the client this
    /// request used is not reused.
    Failed(String),
}

/// bn-8og9q: the wait for a turn on the host. Every control cuts it,
/// and a request cut here never reached the start decision, so its
/// evidence stays dormant: nothing was sent.
///
/// # Errors
///
/// What ended the wait.
#[allow(
    clippy::future_not_send,
    reason = "a request's task runs on the worker's LocalSet and shares its Rc state"
)]
async fn wait_for_turn(
    worker: &Worker,
    dispatch_deadline: Option<DispatchDeadline>,
    approved_generation: u64,
    (limits, handed_over): (PhaseLimits, tokio::time::Instant),
    reservation: &Reservation,
    cancellation: &RequestCancellation,
) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    let waiting = TurnWait::new(&reservation.admission);
    let turn = tokio::select! {
        biased;
        () = watch_dispatch_deadline(dispatch_deadline) => {
            return Err(
                "request authorization dispatch deadline expired while it waited for a turn"
                    .to_owned(),
            );
        }
        () = Arc::clone(&worker.generation).changed_from(approved_generation) => {
            return Err("request authorization was revoked while it waited for a turn".to_owned());
        }
        () = Arc::clone(&worker.stop).wait() => {
            return Err("impersonate client stopped while the request waited for a turn".to_owned());
        }
        () = cancellation.clone().cancelled() => {
            return Err("impersonate request was cancelled while it waited for a turn".to_owned());
        }
        turn = Arc::clone(&reservation.turns).acquire_owned() => {
            turn.map_err(|_| "the host's turns were closed".to_owned())?
        }
        () = cancellation.gives_way(handed_over, limits.give_way) => {
            return Err(GAVE_WAY.to_owned());
        }
        () = tokio::time::sleep(limits.turn) => {
            cancellation.time_out(Phase::Turn);
            return Err(format!("no turn on the host within {}", duration_text(limits.turn)));
        }
    };

    drop(waiting);
    // bn-1ek8s: a turn freed by a control that is still cancelling others
    // ([`RequestCancellation::decide_cancel`]) starts nothing it decided.
    if cancellation.is_cancelled() {
        return Err("impersonate request was cancelled while it waited for a turn".to_owned());
    }
    Ok(turn)
}

#[allow(
    clippy::future_not_send,
    reason = "a request's task runs on the worker's LocalSet and shares its Rc state"
)]
async fn send_one(
    worker: &Worker,
    request: Request,
    cancellation: RequestCancellation,
    reservation: &Reservation,
    clock: &ConnectClock,
    head: &mut Option<mpsc::SyncSender<Result<ResponseHead, String>>>,
    body: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<(), String> {
    validate_authorization(&request, &worker.generation, worker.gate_id, false)?;
    let limits = request.limits;
    let handed_over = tokio::time::Instant::now();
    let dispatch_deadline = request.authorization.dispatch_deadline.clone();
    let approved_generation = request.authorization.generation;
    let body_idle = request.body_idle;

    let _turn = wait_for_turn(
        worker,
        dispatch_deadline.clone(),
        approved_generation,
        (limits, handed_over),
        reservation,
        &cancellation,
    )
    .await?;
    clock.set(ConnectState::Open(Instant::now()));
    // bn-26unk: the connect ends by its own limit, in [`WatchConnect`]; the
    // response head has its limit from the open connection.
    let mut used = None;
    let head_result = tokio::select! {
        biased;
        () = watch_dispatch_deadline(dispatch_deadline) => Err(Ended::Cut(
            "request authorization dispatch deadline expired during transport".to_owned(),
        )),
        () = Arc::clone(&worker.generation).changed_from(approved_generation) => Err(
            Ended::Failed("request authorization was revoked during execution".to_owned()),
        ),
        () = Arc::clone(&worker.stop).wait() => Err(Ended::Failed(
            "impersonate client stopped during execution".to_owned(),
        )),
        () = cancellation.clone().cancelled() => Err(Ended::Cut(
            "impersonate request was cancelled during execution".to_owned(),
        )),
        result = send_one_inner(request, cancellation.clone(), worker, clock, &mut used, head) => {
            result.map_err(|error| {
                if matches!(clock.state(), ConnectState::TimedOut) {
                    cancellation.time_out(Phase::Connect);
                    Ended::Cut(format!(
                        "the connection was not open within {}",
                        duration_text(limits.connect)
                    ))
                } else {
                    Ended::Failed(error)
                }
            })
        }
        () = cancellation.gives_way(handed_over, limits.give_way) => {
            Err(Ended::Cut(GAVE_WAY.to_owned()))
        }
        () = clock.head_overdue(limits.head) => {
            cancellation.time_out(Phase::Head);
            Err(Ended::Cut(format!(
                "no response head within {} of the open connection",
                duration_text(limits.head)
            )))
        }
    };
    // bn-10k0i: then the body streams with no limit of its own on time.
    // The reader bounds each wait (module docs, `ResponseBody`); revocation,
    // the client's stop and the cancel the reader's drop sends end it.
    // Every watcher deregisters when this select ends, however it ends.
    let result = match head_result {
        Ok(response) => tokio::select! {
            biased;
            () = Arc::clone(&worker.generation).changed_from(approved_generation) => Err(
                Ended::Failed("request authorization was revoked during the response body".to_owned()),
            ),
            () = Arc::clone(&worker.stop).wait() => Err(Ended::Failed(
                "impersonate client stopped during the response body".to_owned(),
            )),
            () = cancellation.cancelled() => Err(Ended::Cut(
                "impersonate request was cancelled during the response body".to_owned(),
            )),
            // The reader dropped the body: nobody reads the rest, so the
            // request ends as cancelled, even while the peer sends nothing.
            () = body.closed() => Err(Ended::Cut(
                "the response body's reader went away".to_owned(),
            )),
            result = stream_body(response, body, body_idle) => result,
        },
        Err(ended) => Err(ended),
    };
    match result {
        Ok(()) => Ok(()),
        Err(Ended::Cut(why)) => Err(why),
        Err(Ended::Failed(why)) => {
            if let Some((identity, id)) = used {
                worker.forget(&identity, id);
            }
            Err(why)
        }
    }
}

/// bn-10k0i: copies the response body to `body` as it arrives, at most
/// [`MAX_CHUNK_BYTES`] a chunk, waiting for room so that the reader's pace
/// holds the peer back. Each wait for the peer is at most `idle`: a peer
/// silent that long cuts this request alone (its HTTP/2 stream is reset,
/// its HTTP/1 connection closed). A wait for room is the reader's own pace
/// and has no bound here; the reader's drop ends it.
async fn stream_body(
    response: wreq::Response,
    body: &tokio::sync::mpsc::Sender<Vec<u8>>,
    idle: Duration,
) -> Result<(), Ended> {
    let mut stream = response.bytes_stream();
    loop {
        let Ok(next) = tokio::time::timeout(idle, stream.next()).await else {
            return Err(Ended::Cut(format!(
                "the response body stopped for {}",
                duration_text(idle)
            )));
        };
        let Some(chunk) = next else {
            return Ok(());
        };
        let chunk = chunk.map_err(|error| {
            Ended::Failed(format!("read wreq response: {}", wreq_error_kind(&error)))
        })?;
        for bounded in chunk.chunks(MAX_CHUNK_BYTES) {
            body.send(bounded.to_vec())
                .await
                .map_err(|_| Ended::Failed("response body receiver dropped".to_owned()))?;
        }
    }
}

/// A time in words: whole seconds, or milliseconds below a second.
fn duration_text(limit: Duration) -> String {
    if limit.subsec_nanos() == 0 {
        format!("{} s", limit.as_secs())
    } else {
        format!("{} ms", limit.as_millis())
    }
}

async fn watch_dispatch_deadline(deadline: Option<DispatchDeadline>) {
    let Some(deadline) = deadline else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline.valid_until)).await;
}

/// The wreq request for `request`: method, URI, body under its framing, and
/// the headers in their wire order. Takes the body out of `request`.
fn wreq_request(
    client: &wreq::Client,
    request: &mut Request,
    url: wreq::Uri,
    http2: bool,
) -> Result<(wreq::RequestBuilder, wreq::header::OrigHeaderMap), String> {
    let mut order = wreq::header::OrigHeaderMap::new();
    let method = wreq::Method::from_bytes(request.scope.method.as_str().as_bytes())
        .map_err(|_| "the request method is not valid".to_owned())?;
    let builder = client.request(method, url);
    // bn-1x3zm: the framing header is in `headers` at its own place, so the
    // HTTP/1 encoder frames the body by it: an explicit Content-Length (the
    // body must match it) or chunked. A chunked body is a stream, so that an
    // empty one is still sent as its last chunk.
    let content = std::mem::take(&mut request.body);
    let builder = match request.scope.framing {
        BodyFraming::None => builder,
        BodyFraming::Length(_) => builder.body(content),
        BodyFraming::Chunked => builder.body(wreq::Body::wrap_stream(futures_util::stream::iter(
            (!content.is_empty()).then_some(Ok::<_, io::Error>(content)),
        ))),
    };
    let mut builder = builder.default_headers(false);
    // bn-2xtfq: with h2 offered the URI authority is the Host field
    // (`http2_authority`). HTTP/2 sends it as `:authority` and no Host field,
    // as a browser does; HTTP/1 writes the same bytes as Host from the URI.
    if !http2 {
        builder = builder.header("Host", request.scope.host_header.as_str());
    }
    order.insert("Host");
    for (name, value) in &request.scope.headers {
        let parsed_name = wreq::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("header name {name:?} is not valid ({error})"))?;
        let parsed_value = wreq::header::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|error| format!("the value of header {name:?} is not valid ({error})"))?;
        order.insert(name.clone());
        builder = builder.header(parsed_name, parsed_value);
    }
    Ok((builder, order))
}

#[allow(
    clippy::future_not_send,
    reason = "a request's task runs on the worker's LocalSet and shares its Rc state"
)]
async fn send_one_inner(
    mut request: Request,
    cancellation: RequestCancellation,
    worker: &Worker,
    clock: &ConnectClock,
    used: &mut Option<(TransportIdentity, u64)>,
    head: &mut Option<mpsc::SyncSender<Result<ResponseHead, String>>>,
) -> Result<wreq::Response, String> {
    validate_request_scope(&request.scope)?;
    validate_body(&request)?;
    validate_authorization(&request, &worker.generation, worker.gate_id, false)?;
    let http2 = request.offers_http2();
    let (client, client_dials, identity, id) = worker.client_for(&request.scope, http2)?;
    *used = Some((identity, id));

    // Pass the exact URI validated before authorization. Passing a String lets
    // wreq fall back to url::Url and silently rewrite invalid raw paths.
    let url = checked_wire_uri(&request.scope, http2)?;

    let (builder, order) = wreq_request(&client, &mut request, url, http2)?;

    #[cfg(feature = "test-hooks")]
    if let Some(pause) = &worker.pauses.before_start {
        pause.arrive_and_wait().await;
    }
    cancellation.authorize_transport_start(|| {
        // bn-6rnb: every control decides here, not only at the next poll of
        // the watchers around this future. A client stop that lands while
        // this poll is already past them must still leave the request
        // dormant.
        if worker.stop.is_set() {
            return Err("impersonate client stopped before dispatch".to_owned());
        }
        validate_authorization(&request, &worker.generation, worker.gate_id, false)
    })?;

    // On a pooled connection the head's limit counts from here; a connect
    // that begins in the first poll below stops this count until it ends.
    clock.set(ConnectState::Open(Instant::now()));
    let response = builder
        .orig_headers(order)
        .send()
        .await
        .map_err(|error| format!("send wreq request: {}", wreq_error_kind(&error)))?;
    cancellation.mark_response_head();
    #[cfg(feature = "test-hooks")]
    if let Some(pause) = &worker.pauses.after_response_head {
        pause.arrive_and_wait().await;
    }
    let protocol = match response.version() {
        wreq::Version::HTTP_2 if http2 => Protocol::Http2,
        wreq::Version::HTTP_11 | wreq::Version::HTTP_10 => Protocol::Http1,
        _ => return Err("the response came over a protocol that was not offered".to_owned()),
    };
    let status = response.status().as_u16();
    let headers = filtered_response_headers(response.headers())?;
    let address_evidence = request_evidence(&client_dials)?;
    let response_head = ResponseHead {
        status,
        headers,
        address_evidence,
        worker_thread: thread::current().name().unwrap_or("unnamed").to_owned(),
        protocol,
    };
    head.take()
        .ok_or_else(|| "response head was already delivered".to_owned())?
        .send(Ok(response_head))
        .map_err(|_| "response head receiver dropped".to_owned())?;
    Ok(response)
}

/// bn-8og9q: this request's address evidence, from the checked-resolver
/// calls made in its own task. Exactly one: it dialled, and the resolver
/// gave only the checked address. None: it rode a connection of its exact
/// transport identity, which some earlier call of the same client dialled
/// the same way. Any other count is refused.
fn request_evidence(client_dials: &AtomicUsize) -> Result<AddressEvidence, String> {
    let dials = REQUEST_DIALS
        .try_with(Cell::get)
        .map_err(|_| "the request's checked-resolver count is missing".to_owned())?;
    match dials {
        1 => Ok(AddressEvidence::FreshCheckedDial),
        0 if client_dials.load(Ordering::SeqCst) > 0 => Ok(AddressEvidence::ReusedExactTransport),
        0 => Err("the impersonate client did not use the checked resolver".to_owned()),
        calls => Err(format!(
            "checked resolver was called {calls} times for one request"
        )),
    }
}

impl Worker {
    /// The transport client for `scope`'s exact transport identity, built
    /// on first use: the client, its resolver-call counter, the identity
    /// and the client's id.
    fn client_for(
        &self,
        scope: &RequestScope,
        http2: bool,
    ) -> Result<(wreq::Client, Arc<AtomicUsize>, TransportIdentity, u64), String> {
        let identity = TransportIdentity {
            http2,
            ..TransportIdentity::from(scope)
        };
        let mut cache = self.clients.borrow_mut();
        if let Some(cached) = cache.get(&identity) {
            return Ok((
                cached.client.clone(),
                Arc::clone(&cached.resolver_calls),
                identity,
                cached.id,
            ));
        }
        // A client owns its connection pool, and clients are kept per exact
        // transport identity: wreq keys a pool by URI authority, not by
        // teapot's separately checked address and Host-field policy, so two
        // identities never share one.
        let resolver_calls = Arc::new(AtomicUsize::new(0));
        let resolver = CheckedResolver {
            expected_name: scope.tls_server_name.clone(),
            checked_addr: scope.checked_addr,
            calls: Arc::clone(&resolver_calls),
            #[cfg(feature = "test-hooks")]
            wire_pause: self.pauses.before_connect.clone(),
        };
        let builder = wreq::Client::builder().emulation(emulation(scope.profile, http2)?);
        // wreq 6.0.0-rc.31 cannot decouple HTTP/2 :authority from the URI
        // authority used for TLS SNI. HTTP/2 (the profile's ALPN, SETTINGS,
        // window and pseudo-header order) is offered only when that authority
        // is the approved Host field (`http2_authority`); otherwise the hello
        // offers http/1.1 only and the Host field is the one routing authority.
        let builder = if http2 { builder } else { builder.http1_only() };
        let client = builder
            .dns_resolver(resolver)
            .no_proxy()
            .retry(wreq::retry::Policy::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .redirect(wreq::redirect::Policy::none())
            .tls_cert_store(self.trust.clone())
            .tls_cert_verification(!scope.accept_invalid_certificate)
            .connector_layer(WatchConnect)
            .build()
            .map_err(|error| format!("build wreq client: {}", wreq_error_kind(&error)))?;
        let id = cache.insert(
            identity.clone(),
            client.clone(),
            Arc::clone(&resolver_calls),
        );
        Ok((client, resolver_calls, identity, id))
    }

    /// Stops reusing client `id` of `identity`. Requests in flight on it
    /// keep their own handle; the next request builds a fresh client.
    fn forget(&self, identity: &TransportIdentity, id: u64) {
        let mut cache = self.clients.borrow_mut();
        if cache
            .clients
            .get(identity)
            .is_some_and(|cached| cached.id == id)
        {
            cache.clients.remove(identity);
        }
    }
}

/// Removes every response field scoped to the wreq-to-origin connection.
///
/// `Connection` can nominate arbitrary additional field names. Parse every
/// line before copying any field so malformed nomination cannot degrade into
/// forwarding a secret hop-by-hop field as end-to-end data.
fn filtered_response_headers(
    headers: &wreq::header::HeaderMap,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut nominated = HashSet::new();
    for value in headers.get_all(wreq::header::CONNECTION) {
        for member in value.as_bytes().split(|byte| *byte == b',') {
            let token = trim_ows(member);
            if token.is_empty() {
                return Err(
                    "malformed Connection response header; rebuilt response was refused".to_owned(),
                );
            }
            let name = wreq::header::HeaderName::from_bytes(token).map_err(|_| {
                "malformed Connection response header; rebuilt response was refused".to_owned()
            })?;
            nominated.insert(name);
        }
    }

    Ok(headers
        .iter()
        .filter(|(name, _)| !fixed_hop_response_header(name) && !nominated.contains(*name))
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect())
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[..value.len() - 1];
    }
    value
}

fn fixed_hop_response_header(name: &wreq::header::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "transfer-encoding"
            | "trailer"
            | "upgrade"
            | "content-length"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "proxy-authentication-info"
    )
}

// Display can include the request URI and source text. Use only typed error
// predicates when returning transport failures to callers.
fn wreq_error_kind(error: &wreq::Error) -> &'static str {
    match error {
        error if error.is_timeout() => "transport timed out",
        error if error.is_dns() => "name resolution failed",
        error if error.is_connection_reset() => "connection reset",
        error if error.is_tls() => "TLS setup failed",
        error if error.is_connect() => "connection failed",
        error if error.is_body() || error.is_decode() => "body stream failed",
        error if error.is_builder() => "configuration failed",
        _ => "transport failed",
    }
}

fn validate_authorization(
    request: &Request,
    generation: &RevisionSignal,
    gate_id: u64,
    claim: bool,
) -> Result<(), String> {
    let authorization = &request.authorization;
    if authorization.gate_id != gate_id {
        return Err("request authorization belongs to a different gate".to_owned());
    }
    if generation.current() != authorization.generation {
        return Err("request authorization generation is stale or revoked".to_owned());
    }
    // bn-26unk: checked once, when the request is handed over; its phases
    // then have their own limits.
    if claim && Instant::now() >= authorization.valid_until {
        return Err("request authorization deadline has expired".to_owned());
    }
    if authorization
        .dispatch_deadline
        .as_ref()
        .is_some_and(|deadline| Instant::now() >= deadline.valid_until)
    {
        return Err("request authorization dispatch deadline has expired".to_owned());
    }
    if authorization.approved != request.scope {
        return Err(format!(
            "request scope does not match authorization decision {}",
            authorization.decision_id
        ));
    }
    if claim
        && authorization
            .claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return Err(format!(
            "authorization decision {} was already used",
            authorization.decision_id
        ));
    }
    Ok(())
}

/// The fields [`RequestScope::headers`] may not hold, in lower case.
///
/// Host has its own field; the others belong to one connection or a proxy.
/// `Connection` alone has an exception, `keep-alive`. The engine tests that
/// every hop-by-hop field its own serializer removes is here (th-xl1jzq).
pub const RESERVED_HEADERS: &[&str] = &[
    "host",
    "connection",
    "proxy-connection",
    "keep-alive",
    "trailer",
    "upgrade",
    "te",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-authentication-info",
];

fn validate_request_scope(request: &RequestScope) -> Result<(), String> {
    if !matches!(request.scheme.as_str(), "http" | "https") {
        return Err("scheme must be http or https".to_owned());
    }
    if request.checked_addr.port() == 0 {
        return Err("checked address must have a non-zero port".to_owned());
    }
    validate_dns_name(&request.tls_server_name)?;
    checked_wire_uri(request, false)?;
    if http2_authority(request).is_some() {
        checked_wire_uri(request, true)?;
    }
    let selected = profile_for_request(request.user_agent(), &request.headers, request.profile)?;
    if selected != request.profile {
        return Err("browser profile does not match the User-Agent family and major".to_owned());
    }
    if request.accept_invalid_certificate && !request.checked_addr.ip().is_loopback() {
        return Err("invalid certificates may be accepted only for loopback tests".to_owned());
    }
    validate_host_header(&request.host_header)?;
    validate_headers(&request.headers)?;
    validate_framing(request)
}

/// Whether [`RequestScope::headers`] may be `headers`: every name and value
/// is one the transport can send, none is reserved ([`RESERVED_HEADERS`]),
/// and User-Agent and Connection come once.
///
/// # Errors
///
/// Which header is not, and why.
pub fn validate_headers(headers: &[(String, String)]) -> Result<(), String> {
    let (mut agents, mut connections) = (0, 0);
    for (name, value) in headers {
        wreq::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("header name {name:?} is not valid ({error})"))?;
        agents += usize::from(name.eq_ignore_ascii_case("user-agent"));
        let connection = name.eq_ignore_ascii_case("connection");
        connections += usize::from(connection);
        // Any other Connection value would change how the transport uses the
        // connection, or name fields that end here.
        let keep_alive = connection && value.eq_ignore_ascii_case("keep-alive");
        if !keep_alive
            && RESERVED_HEADERS
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            return Err(format!(
                "header {name:?} is reserved by the checked impersonate boundary"
            ));
        }
        wreq::header::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|error| format!("the value of header {name:?} is not valid ({error})"))?;
    }
    if agents > 1 || connections > 1 {
        return Err("a repeated User-Agent or Connection header is ambiguous".to_owned());
    }
    Ok(())
}

/// bn-1x3zm: the framing header in `headers` is exactly the one
/// `framing` names, so the encoder frames the body as approved.
fn validate_framing(request: &RequestScope) -> Result<(), String> {
    let values = |field: &str| -> Vec<&str> {
        request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(field))
            .map(|(_, value)| value.as_str())
            .collect()
    };
    let lengths = values("content-length");
    let codings = values("transfer-encoding");
    let matches = match (request.framing, lengths.as_slice(), codings.as_slice()) {
        (BodyFraming::None, [], []) => true,
        (BodyFraming::Length(length), [value], []) => {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u64>() == Ok(length)
        }
        (BodyFraming::Chunked, [], [value]) => value.eq_ignore_ascii_case("chunked"),
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err("the framing header does not match the approved body framing".to_owned())
    }
}

/// bn-1x3zm: the body is the one its approved framing says.
fn validate_body(request: &Request) -> Result<(), String> {
    if request.body_idle.is_zero() {
        return Err("the response body's idle bound must be above zero".to_owned());
    }
    let matches = match request.scope.framing {
        BodyFraming::None => request.body.is_empty(),
        BodyFraming::Length(length) => {
            u64::try_from(request.body.len()).is_ok_and(|len| len == length)
        }
        BodyFraming::Chunked => true,
    };
    if matches {
        Ok(())
    } else {
        Err("the request body does not match its approved framing".to_owned())
    }
}

/// Parse the complete absolute request URI with the exact parser wreq accepts
/// without its `url::Url` fallback, and reject any textual reinterpretation.
///
/// With `http2` the authority is the scope's [`http2_authority`] (the TLS
/// name, and the port unless it is 443), the `:authority` HTTP/2 sends; else
/// the TLS name and the explicit checked port.
fn checked_wire_uri(request: &RequestScope, http2: bool) -> Result<wreq::Uri, String> {
    // bn-11lrl: `OPTIONS *` asks about the server, not about a path.
    let server_wide = request.method == Method::Options && request.path_and_query == "*";
    if !server_wide && !request.path_and_query.starts_with('/') {
        return Err("path and query must start with '/'".to_owned());
    }
    if request.path_and_query.contains('#') {
        return Err("path and query must not contain a URI fragment".to_owned());
    }
    if request.path_and_query.contains('\\') {
        return Err("path and query must not contain a backslash".to_owned());
    }

    let exact = if http2 {
        let authority = http2_authority(request)
            .ok_or_else(|| "the Host field is not the HTTP/2 authority".to_owned())?;
        format!("{}://{authority}{}", request.scheme, request.path_and_query)
    } else {
        format!(
            "{}://{}:{}{}",
            request.scheme,
            request.tls_server_name,
            request.checked_addr.port(),
            request.path_and_query
        )
    };
    let uri = if server_wide {
        // No URL says this target, so the URI is put together from its parts.
        let authority = exact
            .strip_prefix(&format!("{}://", request.scheme))
            .and_then(|rest| rest.strip_suffix('*'))
            .unwrap_or_default();
        wreq::Uri::builder()
            .scheme(request.scheme.as_str())
            .authority(authority)
            .path_and_query("*")
            .build()
            .map_err(|error| error.to_string())
    } else {
        wreq::Uri::try_from(exact.as_str()).map_err(|error| error.to_string())
    }
    .map_err(|error| format!("path and query is not an exact HTTP wire target: {error}"))?;
    if uri.to_string() != exact {
        return Err("path and query is not already in its exact HTTP wire form".to_owned());
    }
    Ok(uri)
}

fn validate_host_header(host: &str) -> Result<(), String> {
    if host.is_empty()
        || !host.is_ascii()
        || host
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || host.contains(['@', '%', '/', '\\', '?', '#'])
    {
        return Err("Host must be an unambiguous RFC Host-field authority".to_owned());
    }

    if let Some(bracketed) = host.strip_prefix('[') {
        let (literal, remainder) = bracketed
            .split_once(']')
            .ok_or_else(|| "Host has an unterminated IP literal".to_owned())?;
        literal
            .parse::<Ipv6Addr>()
            .map_err(|_| "Host bracketed literal must be IPv6".to_owned())?;
        match remainder {
            "" => return Ok(()),
            suffix if suffix.starts_with(':') => validate_host_port(&suffix[1..])?,
            _ => return Err("Host has bytes after its bracketed literal".to_owned()),
        }
        return Ok(());
    }

    if host.contains(['[', ']']) {
        return Err("Host contains malformed IP-literal brackets".to_owned());
    }

    let host_name = match host.rsplit_once(':') {
        Some((name, port)) => {
            if name.contains(':') {
                return Err("Host IPv6 literals must be bracketed".to_owned());
            }
            validate_host_port(port)?;
            name
        }
        None => host,
    };
    if host_name.is_empty() {
        return Err("Host name must not be empty".to_owned());
    }
    if let Ok(ipv4) = host_name.parse::<Ipv4Addr>() {
        if ipv4.to_string() != host_name {
            return Err("Host IPv4 literal must be canonical".to_owned());
        }
        return Ok(());
    }
    validate_dns_name(host_name).map_err(|_| "Host name must be one canonical DNS name".to_owned())
}

fn validate_host_port(port: &str) -> Result<(), String> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("Host port must be a non-empty decimal number".to_owned());
    }
    port.parse::<u16>()
        .map(|_| ())
        .map_err(|_| "Host port must fit in u16".to_owned())
}

fn validate_dns_name(name: &str) -> Result<(), String> {
    validate_dns_labels(name)?;
    let is_canonical_domain =
        matches!(url::Host::parse(name), Ok(url::Host::Domain(domain)) if domain == name);
    if !is_canonical_domain {
        return Err(
            "DNS name must not be an IP literal or alternate numeric IP spelling".to_owned(),
        );
    }
    Ok(())
}

fn validate_dns_labels(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 253 {
        return Err("DNS name must contain 1 to 253 ASCII bytes".to_owned());
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err("DNS name must not contain an empty label".to_owned());
        }
        if label.len() > 63 {
            return Err("DNS labels must not exceed 63 bytes".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS labels must not start or end with '-'".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(
                "DNS labels must contain only lowercase ASCII letters, digits, and '-'".to_owned(),
            );
        }
    }
    Ok(())
}

/// What wreq presents for `profile`, on a hello that offers `h2` or not.
///
/// ALPS carries HTTP/2 settings. Chrome sends it only where it offers `h2`:
/// its hello for a new `wss://` connection, which offers `http/1.1` alone, has
/// none (captured from Chrome 147, 159 and 160). wreq adds the profile's ALPS
/// whatever the ALPN list is, so it is taken out here (bn-3ezv6).
fn emulation(profile: BrowserProfile, http2: bool) -> Result<wreq::Emulation, String> {
    let mut emulation = wreq::IntoEmulation::into_emulation(wreq_profile(profile)?);
    if !http2 && let Some(tls) = &mut emulation.tls_options {
        tls.alps_protocols = None;
    }
    Ok(emulation)
}

fn wreq_profile(profile: BrowserProfile) -> Result<wreq_util::Profile, String> {
    use wreq_util::Profile;
    let selected = match profile {
        BrowserProfile::Chrome(100) => Profile::Chrome100,
        BrowserProfile::Chrome(101) => Profile::Chrome101,
        BrowserProfile::Chrome(104) => Profile::Chrome104,
        BrowserProfile::Chrome(105) => Profile::Chrome105,
        BrowserProfile::Chrome(106) => Profile::Chrome106,
        BrowserProfile::Chrome(107) => Profile::Chrome107,
        BrowserProfile::Chrome(108) => Profile::Chrome108,
        BrowserProfile::Chrome(109) => Profile::Chrome109,
        BrowserProfile::Chrome(110) => Profile::Chrome110,
        BrowserProfile::Chrome(114) => Profile::Chrome114,
        BrowserProfile::Chrome(116) => Profile::Chrome116,
        BrowserProfile::Chrome(117) => Profile::Chrome117,
        BrowserProfile::Chrome(118) => Profile::Chrome118,
        BrowserProfile::Chrome(119) => Profile::Chrome119,
        BrowserProfile::Chrome(120) => Profile::Chrome120,
        BrowserProfile::Chrome(123) => Profile::Chrome123,
        BrowserProfile::Chrome(124) => Profile::Chrome124,
        BrowserProfile::Chrome(126) => Profile::Chrome126,
        BrowserProfile::Chrome(127) => Profile::Chrome127,
        BrowserProfile::Chrome(128) => Profile::Chrome128,
        BrowserProfile::Chrome(129) => Profile::Chrome129,
        BrowserProfile::Chrome(130) => Profile::Chrome130,
        BrowserProfile::Chrome(131) => Profile::Chrome131,
        BrowserProfile::Chrome(132) => Profile::Chrome132,
        BrowserProfile::Chrome(133) => Profile::Chrome133,
        BrowserProfile::Chrome(134) => Profile::Chrome134,
        BrowserProfile::Chrome(135) => Profile::Chrome135,
        BrowserProfile::Chrome(136) => Profile::Chrome136,
        BrowserProfile::Chrome(137) => Profile::Chrome137,
        BrowserProfile::Chrome(138) => Profile::Chrome138,
        BrowserProfile::Chrome(139) => Profile::Chrome139,
        BrowserProfile::Chrome(140) => Profile::Chrome140,
        BrowserProfile::Chrome(141) => Profile::Chrome141,
        BrowserProfile::Chrome(142) => Profile::Chrome142,
        BrowserProfile::Chrome(143) => Profile::Chrome143,
        BrowserProfile::Chrome(144) => Profile::Chrome144,
        BrowserProfile::Chrome(145) => Profile::Chrome145,
        BrowserProfile::Chrome(146) => Profile::Chrome146,
        BrowserProfile::Chrome(147) => Profile::Chrome147,
        BrowserProfile::Chrome(148) => Profile::Chrome148,
        BrowserProfile::Chrome(149) => Profile::Chrome149,
        BrowserProfile::Firefox(109) => Profile::Firefox109,
        BrowserProfile::Firefox(117) => Profile::Firefox117,
        BrowserProfile::Firefox(128) => Profile::Firefox128,
        BrowserProfile::Firefox(133) => Profile::Firefox133,
        BrowserProfile::Firefox(135) => Profile::Firefox135,
        BrowserProfile::Firefox(136) => Profile::Firefox136,
        BrowserProfile::Firefox(139) => Profile::Firefox139,
        BrowserProfile::Firefox(142) => Profile::Firefox142,
        BrowserProfile::Firefox(143) => Profile::Firefox143,
        BrowserProfile::Firefox(144) => Profile::Firefox144,
        BrowserProfile::Firefox(145) => Profile::Firefox145,
        BrowserProfile::Firefox(146) => Profile::Firefox146,
        BrowserProfile::Firefox(147) => Profile::Firefox147,
        BrowserProfile::Firefox(148) => Profile::Firefox148,
        BrowserProfile::Firefox(149) => Profile::Firefox149,
        BrowserProfile::Firefox(150) => Profile::Firefox150,
        BrowserProfile::Firefox(151) => Profile::Firefox151,
        BrowserProfile::Safari(15) => Profile::Safari15_6_1,
        BrowserProfile::Safari(16) => Profile::Safari16_5,
        BrowserProfile::Safari(17) => Profile::Safari17_6,
        BrowserProfile::Safari(18) => Profile::Safari18_5,
        BrowserProfile::Safari(26) => Profile::Safari26_4,
        BrowserProfile::SafariIos(16) => Profile::SafariIos16_5,
        BrowserProfile::SafariIos(17) => Profile::SafariIos17_4_1,
        BrowserProfile::SafariIos(18) => Profile::SafariIos18_1_1,
        BrowserProfile::SafariIos(26) => Profile::SafariIos26_2,
        _ => {
            return Err(format!(
                "no TLS profile for browser family and major {}",
                profile.label()
            ));
        }
    };
    Ok(selected)
}

/// Every profile compiled into the pinned `wreq-util` release candidate.
#[must_use]
pub fn available_profiles() -> Vec<String> {
    wreq_util::Profile::VARIANTS
        .iter()
        .map(|profile| format!("{profile:?}"))
        .collect()
}

#[cfg(test)]
mod tests {
    /// bn-16w2u: the cache drops the client used longest ago, not any one.
    #[test]
    fn a_full_client_cache_drops_the_least_recently_used() {
        let identity = |n: usize| TransportIdentity {
            profile: BrowserProfile::Chrome(149),
            scheme: "https".to_owned(),
            tls_server_name: format!("h{n}.example.test"),
            checked_addr: SocketAddr::from(([127, 0, 0, 1], 443)),
            host_header: format!("h{n}.example.test"),
            accept_invalid_certificate: false,
            http2: true,
        };
        let client = wreq::Client::builder().build().expect("client");
        let mut cache = ClientCache::default();
        for n in 0..MAX_CACHED_CLIENTS {
            cache.insert(identity(n), client.clone(), Arc::default());
        }
        for n in (0..MAX_CACHED_CLIENTS).filter(|n| *n != 40) {
            assert!(cache.get(&identity(n)).is_some());
        }
        for (new, dropped) in [(100, 40), (101, 0), (102, 1)] {
            cache.insert(identity(new), client.clone(), Arc::default());
            assert_eq!(cache.clients.len(), MAX_CACHED_CLIENTS);
            assert!(!cache.clients.contains_key(&identity(dropped)), "{dropped}");
            assert!(cache.clients.contains_key(&identity(new)), "{new}");
        }
    }

    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::mpsc,
    };
    use teapot_test_support::sock::{bounded, bounded_within};

    use flate2::{Compression, write::GzEncoder};

    use super::*;

    const FIREFOX_UA: &str =
        "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";
    /// bn-1nnn: how long a test waits for a result its controls have already
    /// decided (a control won, a deadline passed, the pause was released): a
    /// hang guard, not a performance bound. It was 2 s, which a worker thread
    /// stalled under machine load (swap full, load 190) can outlast while the
    /// outcome is already fixed.
    #[cfg(feature = "test-hooks")]
    const HANG_GUARD: Duration = Duration::from_secs(30);
    const PATH_MARKER: &str = "path-error-marker-4581";
    const QUERY_MARKER: &str = "query-error-marker-20fc";
    const HEADER_MARKER: &str = "header-error-marker-5fdc";

    #[test]
    fn explicit_trust_store_never_silently_drops_an_anchor() {
        explicit_cert_store(&[]).expect("an explicit empty store is a deny-all policy");
        let Err(error) = explicit_cert_store(&[b"private-anchor-marker-not-der".to_vec()]) else {
            panic!("invalid anchor was accepted");
        };
        assert_eq!(
            error,
            "build impersonate trust store: trust anchor 0 is unusable"
        );
        assert!(!error.contains("private-anchor-marker"));
    }

    fn test_client() -> (AuthorizationGate, ImpersonateClient) {
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone(), &[]).expect("start worker");
        (gate, client)
    }

    fn send(client: &ImpersonateClient, request: Request) -> Result<Response, String> {
        client.reserve(&request.scope)?.send(request)
    }

    fn authorization(gate: &AuthorizationGate, scope: &RequestScope) -> Authorization {
        gate.authorize_for(Duration::from_secs(30), scope)
            .expect("authorize request")
    }

    fn request(gate: &AuthorizationGate, scope: RequestScope) -> Request {
        Request {
            authorization: authorization(gate, &scope),
            scope,
            body: Vec::new(),
            alpn: AlpnPolicy::Profile,
            body_idle: TEST_IDLE,
            limits: TEST_LIMITS,
        }
    }

    fn ordinary_scope(address: SocketAddr) -> RequestScope {
        RequestScope {
            profile: BrowserProfile::Firefox(151),
            method: Method::Get,
            framing: BodyFraming::None,
            scheme: "http".to_owned(),
            tls_server_name: "does-not-exist.invalid".to_owned(),
            checked_addr: address,
            host_header: "host-is-separate.example".to_owned(),
            path_and_query: "/".to_owned(),
            headers: vec![("User-Agent".to_owned(), FIREFOX_UA.to_owned())],
            accept_invalid_certificate: false,
        }
    }

    fn ordinary_request(gate: &AuthorizationGate, address: SocketAddr) -> Request {
        request(gate, ordinary_scope(address))
    }

    fn credential_scope(address: SocketAddr) -> RequestScope {
        let mut scope = ordinary_scope(address);
        scope.path_and_query = format!("/{PATH_MARKER}?token={QUERY_MARKER}");
        scope.headers = vec![(
            "Authorization".to_owned(),
            format!("Bearer {HEADER_MARKER}"),
        )];
        scope
    }

    fn assert_no_request_credentials(error: &str) {
        for marker in [PATH_MARKER, QUERY_MARKER, HEADER_MARKER] {
            assert!(
                !error.contains(marker),
                "transport error exposed request data"
            );
        }
    }

    /// How long a stand-in server waits for a request head (a hang guard).
    const HEAD_BOUND: Duration = Duration::from_secs(30);
    /// A body's idle bound: long, so only a test that means it is cut by it.
    const TEST_IDLE: Duration = HEAD_BOUND;
    const TEST_LIMITS: PhaseLimits = PhaseLimits {
        turn: Duration::from_secs(30),
        connect: Duration::from_secs(30),
        give_way: Duration::from_secs(30),
        head: Duration::from_secs(30),
    };

    fn serve_one_response(wire_response: Vec<u8>) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let mut stream = bounded(listener.accept().expect("accept client").0);
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read request");
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..count]);
            }
            let _ = stream.write_all(&wire_response);
        });
        (address, server)
    }

    /// Reads one request head from `stream`, for at most `bound` in all.
    fn read_request_head(stream: &TcpStream, bound: Duration) -> io::Result<()> {
        let mut stream = bounded_within(stream.try_clone()?, bound);
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = stream.read(&mut chunk)?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed before request head",
                ));
            }
            request.extend_from_slice(&chunk[..count]);
        }
        Ok(())
    }

    fn serve_two_keep_alive_requests() -> (SocketAddr, thread::JoinHandle<usize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind keep-alive server");
        let address = listener.local_addr().expect("keep-alive server address");
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("accept first connection");
            read_request_head(&first, HEAD_BOUND).expect("read first request");
            first
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("write first response");

            // The wait for a second request on this connection is 500 ms.
            match read_request_head(&first, Duration::from_millis(500)) {
                Ok(()) => {
                    first
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .expect("write second response");
                    1
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    let (mut second, _) = listener.accept().expect("accept changed transport");
                    read_request_head(&second, HEAD_BOUND).expect("read second request");
                    second
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .expect("write second response");
                    2
                }
                Err(error) => panic!("read second keep-alive request: {error}"),
            }
        });
        (address, server)
    }

    #[derive(Clone, Copy)]
    enum InvalidationResponse {
        Stall,
        Truncate,
        Flood,
    }

    fn accept_within(listener: &TcpListener, duration: Duration) -> TcpStream {
        listener
            .set_nonblocking(true)
            .expect("make invalidation listener nonblocking");
        let deadline = Instant::now() + duration;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "fresh connection did not arrive");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("accept fresh connection: {error}"),
            }
        }
    }

    fn serve_invalidation_sequence(
        second: InvalidationResponse,
    ) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind invalidation server");
        let address = listener.local_addr().expect("invalidation server address");
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("accept cached connection");
            read_request_head(&first, HEAD_BOUND).expect("read cache-populating request");
            first
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("write cache-populating response");
            read_request_head(&first, HEAD_BOUND).expect("read invalidating request");

            match second {
                InvalidationResponse::Stall => {
                    first
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
                        .expect("write stalled response head");
                    // Holds the connection for up to 2 s while the client waits.
                    let mut held =
                        bounded_within(first.try_clone().expect("clone"), Duration::from_secs(2));
                    let mut byte = [0_u8; 1];
                    let _ = held.read(&mut byte);
                }
                InvalidationResponse::Truncate => {
                    first
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nxy")
                        .expect("write truncated response");
                }
                InvalidationResponse::Flood => {
                    first
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                        .expect("write flooding response head");
                    let payload = vec![b'x'; 64 * 1024];
                    for _ in 0..16 {
                        if first.write_all(&payload).is_err() {
                            break;
                        }
                    }
                }
            }
            drop(first);

            let mut fresh = accept_within(&listener, Duration::from_secs(2));
            read_request_head(&fresh, HEAD_BOUND).expect("read request after invalidation");
            fresh
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("write response after invalidation");
        });
        (address, server)
    }

    #[test]
    fn transport_identity_contains_every_connection_policy_field_only() {
        let address = "127.0.0.1:41001".parse().expect("base address");
        let base = ordinary_scope(address);
        let identity = TransportIdentity::from(&base);

        let key_changes = [
            RequestScope {
                profile: BrowserProfile::Chrome(149),
                ..base.clone()
            },
            RequestScope {
                scheme: "https".to_owned(),
                ..base.clone()
            },
            RequestScope {
                tls_server_name: "other.invalid".to_owned(),
                ..base.clone()
            },
            RequestScope {
                checked_addr: "127.0.0.1:41002".parse().expect("alternate address"),
                ..base.clone()
            },
            RequestScope {
                host_header: "other.example".to_owned(),
                ..base.clone()
            },
            RequestScope {
                accept_invalid_certificate: true,
                ..base.clone()
            },
        ];
        for changed in key_changes {
            assert_ne!(identity, TransportIdentity::from(&changed));
        }

        let request_only_changes = RequestScope {
            method: Method::Head,
            framing: BodyFraming::None,
            path_and_query: "/different?query=yes".to_owned(),
            headers: vec![
                ("User-Agent".to_owned(), "different user agent".to_owned()),
                ("X-Request-Only".to_owned(), "yes".to_owned()),
            ],
            ..base
        };
        assert_eq!(identity, TransportIdentity::from(&request_only_changes));
    }

    #[test]
    fn exact_transport_identity_reuses_one_checked_connection() {
        let (address, server) = serve_two_keep_alive_requests();
        let (gate, client) = test_client();

        let first = send(&client, ordinary_request(&gate, address)).expect("first response");
        assert_eq!(first.address_evidence, AddressEvidence::FreshCheckedDial);
        assert_eq!(first.body.collect_limited(2).expect("first body"), b"ok");

        let second = send(&client, ordinary_request(&gate, address)).expect("second response");
        assert_eq!(
            second.address_evidence,
            AddressEvidence::ReusedExactTransport
        );
        assert_eq!(second.body.collect_limited(2).expect("second body"), b"ok");
        assert_eq!(server.join().expect("join keep-alive server"), 1);
    }

    #[test]
    fn transport_key_change_drops_the_old_pool_before_dial() {
        let (address, server) = serve_two_keep_alive_requests();
        let (gate, client) = test_client();

        let first = send(&client, ordinary_request(&gate, address)).expect("first response");
        assert_eq!(first.address_evidence, AddressEvidence::FreshCheckedDial);
        assert_eq!(first.body.collect_limited(2).expect("first body"), b"ok");

        let mut changed = ordinary_scope(address);
        changed.host_header = "changed-host.example".to_owned();
        let second = send(&client, request(&gate, changed)).expect("changed-key response");
        assert_eq!(second.address_evidence, AddressEvidence::FreshCheckedDial);
        assert_eq!(second.body.collect_limited(2).expect("second body"), b"ok");
        assert_eq!(server.join().expect("join changed-key server"), 2);
    }

    fn populate_exact_transport(
        gate: &AuthorizationGate,
        client: &ImpersonateClient,
        address: SocketAddr,
    ) {
        let first = send(client, ordinary_request(gate, address)).expect("populate cache");
        assert_eq!(first.address_evidence, AddressEvidence::FreshCheckedDial);
        assert_eq!(first.body.collect_limited(2).expect("populate body"), b"ok");
    }

    fn assert_fresh_transport_after_invalidation(
        gate: &AuthorizationGate,
        client: &ImpersonateClient,
        address: SocketAddr,
    ) {
        let fresh =
            send(client, ordinary_request(gate, address)).expect("request after invalidation");
        assert_eq!(fresh.address_evidence, AddressEvidence::FreshCheckedDial);
        assert_eq!(fresh.body.collect_limited(2).expect("fresh body"), b"ok");
    }

    /// bn-10k0i: a deadline no longer cuts a body (it bounds the exchange
    /// up to the head); a reader that goes away does, as a cancel does.
    #[test]
    fn cancellation_revocation_and_a_dropped_reader_drop_the_cached_transport() {
        for control in ["cancellation", "revocation", "reader-drop"] {
            let (address, server) = serve_invalidation_sequence(InvalidationResponse::Stall);
            let (gate, client) = test_client();
            populate_exact_transport(&gate, &client, address);

            let request = ordinary_request(&gate, address);
            let cancellation = RequestCancellation::new();
            let response = client
                .reserve(&request.scope)
                .expect("reserve invalidating request")
                .send_controlled(request, &cancellation)
                .expect("receive invalidating response head");
            assert_eq!(
                response.address_evidence,
                AddressEvidence::ReusedExactTransport,
                "{control}"
            );

            match control {
                "cancellation" => {
                    cancellation.cancel();
                }
                "revocation" => gate.revoke(),
                _ => {}
            }
            if control == "reader-drop" {
                drop(response);
                // The worker sees the reader gone with nothing to send: the
                // request's place and its waits end without a byte read.
                assert!(
                    client.wait_until_idle(HEAD_BOUND),
                    "the dropped reader ends the request"
                );
            } else {
                let error = response
                    .body
                    .collect_limited(4)
                    .expect_err("control must stop stalled body");
                let expected = match control {
                    "cancellation" => "cancelled",
                    "revocation" => "revoked",
                    _ => unreachable!(),
                };
                assert!(error.contains(expected), "{control}: {error}");
            }

            assert_fresh_transport_after_invalidation(&gate, &client, address);
            server.join().expect("join invalidation server");
        }
    }

    #[test]
    fn transport_error_drops_the_cached_transport() {
        let (address, server) = serve_invalidation_sequence(InvalidationResponse::Truncate);
        let (gate, client) = test_client();
        populate_exact_transport(&gate, &client, address);

        let response = send(&client, ordinary_request(&gate, address)).expect("truncated head");
        assert_eq!(
            response.address_evidence,
            AddressEvidence::ReusedExactTransport
        );
        let error = response
            .body
            .collect_limited(4)
            .expect_err("truncated body must fail");
        assert!(error.contains("read wreq response"), "{error}");

        assert_fresh_transport_after_invalidation(&gate, &client, address);
        server.join().expect("join transport-error server");
    }

    #[test]
    fn partial_body_drain_drops_the_cached_transport() {
        let (address, server) = serve_invalidation_sequence(InvalidationResponse::Flood);
        let (gate, client) = test_client();
        populate_exact_transport(&gate, &client, address);

        let response =
            send(&client, ordinary_request(&gate, address)).expect("flood response head");
        assert_eq!(
            response.address_evidence,
            AddressEvidence::ReusedExactTransport
        );
        drop(response.body);

        assert_fresh_transport_after_invalidation(&gate, &client, address);
        server.join().expect("join partial-drain server");
    }

    #[derive(Clone, Copy, Debug)]
    enum OversizedFraming {
        FixedLength,
        Chunked,
        UntilClose,
    }

    fn serve_oversized_response(
        framing: OversizedFraming,
    ) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
        const PAYLOAD: [u8; 8 * 1024] = [b'x'; 8 * 1024];
        const WRITES: usize = 16 * 1024;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind oversized response");
        let address = listener.local_addr().expect("oversized response address");
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server = thread::spawn(move || {
            let mut stream = bounded(listener.accept().expect("accept oversized response").0);
            stream
                .set_write_timeout(Some(Duration::from_millis(500)))
                .expect("set oversized response write timeout");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read oversized request");
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..count]);
            }

            let head = match framing {
                OversizedFraming::FixedLength => format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    PAYLOAD.len() * WRITES
                ),
                OversizedFraming::Chunked => {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        .to_owned()
                }
                OversizedFraming::UntilClose => {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned()
                }
            };
            if stream.write_all(head.as_bytes()).is_err() {
                return;
            }

            for _ in 0..WRITES {
                if server_stop.load(Ordering::Acquire) {
                    return;
                }
                let result = match framing {
                    OversizedFraming::Chunked => stream
                        .write_all(b"2000\r\n")
                        .and_then(|()| stream.write_all(&PAYLOAD))
                        .and_then(|()| stream.write_all(b"\r\n")),
                    OversizedFraming::FixedLength | OversizedFraming::UntilClose => {
                        stream.write_all(&PAYLOAD)
                    }
                };
                if result.is_err() {
                    return;
                }
            }
        });
        (address, stop, server)
    }

    fn assert_collection_limit_cancels(framing: OversizedFraming) {
        const LIMIT: usize = 1024;

        let (address, stop, server) = serve_oversized_response(framing);
        let (gate, client) = test_client();
        let response = send(&client, ordinary_request(&gate, address)).expect("response head");
        let error = response
            .body
            .collect_limited(LIMIT)
            .expect_err("oversized response must be refused");
        assert!(
            error.contains("exceeds 1024-byte collection limit"),
            "{framing:?}: {error}"
        );
        let (next_address, next_server) = serve_one_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
        );
        let next_client = Arc::new(client);
        let next_gate = gate;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let next = thread::spawn(move || {
            let result = send(&next_client, ordinary_request(&next_gate, next_address))
                .and_then(|response| response.body.collect_limited(2));
            done_tx.send(result).expect("return next request");
        });
        assert_eq!(
            done_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or_else(|error| {
                    panic!("{framing:?}: worker did not cancel limited response: {error}")
                })
                .expect("request after limit refusal"),
            b"ok",
            "{framing:?}: worker must accept a request after cancellation"
        );

        stop.store(true, Ordering::Release);
        next.join().expect("join request after limit refusal");
        next_server.join().expect("join next response server");
        server.join().expect("join oversized response server");
    }

    #[test]
    fn selects_profile_from_user_agent_family_and_major_or_configured_default() {
        assert_eq!(
            profile_for_user_agent(FIREFOX_UA),
            Ok(BrowserProfile::Firefox(151))
        );
        assert!(profile_for_user_agent("curl/9").is_err());
        assert_eq!(
            profile_for_user_agent("Mozilla/5.0 AppleWebKit/537.36 Chrome/148.0.0.0 Safari/537.36"),
            Ok(BrowserProfile::Chrome(148))
        );
        assert_eq!(
            profile_for_user_agent_or("curl/9", BrowserProfile::Safari(18)),
            Ok(BrowserProfile::Safari(18))
        );
        assert_eq!(
            profile_for_request(
                "",
                &[(
                    "Sec-CH-UA".to_owned(),
                    r#""Chromium";v="149", "Not A(Brand";v="99""#.to_owned(),
                )],
                BrowserProfile::Firefox(151),
            ),
            Ok(BrowserProfile::Chrome(149))
        );
        assert!(
            profile_for_user_agent_or(
                "Mozilla/5.0 AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
                BrowserProfile::Firefox(151),
            )
            .is_err(),
            "a known family must not silently change major or use the default"
        );
    }

    /// bn-z11rw: the docs name the newest profiles. An upgrade that adds one
    /// fails here until they say so.
    #[test]
    fn the_docs_name_the_newest_profiles() {
        let names: Vec<String> = newest_profiles().iter().map(|p| p.name()).collect();
        let (last, rest) = names.split_last().expect("profiles");
        let sentence = format!("The newest profiles are {} and {last}.", rest.join(", "));
        let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        for page in ["bot-protection.md", "limits.md"] {
            let text = std::fs::read_to_string(docs.join(page)).expect("read the page");
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(text.contains(&sentence), "docs/{page} must say: {sentence}");
        }
    }

    #[test]
    fn a_browser_version_without_a_profile_is_named_with_the_newest_one() {
        let named = |ua: &str, hint: Option<&str>| {
            let headers: Vec<(String, String)> = hint
                .map(|hint| ("sec-ch-ua".to_owned(), hint.to_owned()))
                .into_iter()
                .collect();
            match named_profile(ua, &headers) {
                Err(NotSelected::Missing(missing)) => {
                    Some((missing.named.name(), missing.newest.name()))
                }
                _ => None,
            }
        };
        let pair = |a: &str, b: &str| Some((a.to_owned(), b.to_owned()));
        let newest: Vec<String> = newest_profiles().iter().map(|p| p.name()).collect();
        let [chrome, firefox, safari, ios] = newest.as_slice() else {
            panic!("one newest profile per family: {newest:?}");
        };
        assert_eq!(
            named("Mozilla/5.0 Chrome/999.0.0.0 Safari/537.36", None),
            pair("Chrome 999", chrome)
        );
        // A gap in the table, older than the newest.
        assert_eq!(
            named("Mozilla/5.0 Chrome/122.0.0.0 Safari/537.36", None),
            pair("Chrome 122", chrome)
        );
        assert_eq!(
            named(
                "Mozilla/5.0 (X11; rv:999.0) Gecko/20100101 Firefox/999.0",
                None
            ),
            pair("Firefox 999", firefox)
        );
        assert_eq!(
            named("Mozilla/5.0 (Macintosh) Version/99.0 Safari/605.1.15", None),
            pair("Safari 99", safari)
        );
        assert_eq!(
            named("Mozilla/5.0 (iPhone) Version/99.0 Safari/604.1", None),
            pair("Safari on iOS 99", ios)
        );
        assert_eq!(
            named("app/1", Some(r#""Chromium";v="999""#)),
            pair("Chrome 999", chrome)
        );
        for (ua, hint) in [
            ("Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36", None),
            ("curl/8", None),
            ("", None),
            ("Mozilla/5.0 Safari/605.1.15", None),
            ("app/1", Some("not a hint")),
        ] {
            assert_eq!(named(ua, hint), None, "{ua}");
        }
    }

    #[test]
    fn chromium_client_hint_must_agree_with_the_selected_major() {
        let address = "127.0.0.1:80".parse().expect("address");
        let mut scope = ordinary_scope(address);
        scope.profile = BrowserProfile::Chrome(149);
        scope.headers = vec![
            (
                "Sec-CH-UA".to_owned(),
                r#""Chromium";v="149", "Google Chrome";v="149""#.to_owned(),
            ),
            (
                "User-Agent".to_owned(),
                "Mozilla/5.0 AppleWebKit/537.36 Chrome/149.0.0.0 Safari/537.36".to_owned(),
            ),
        ];
        assert_eq!(validate_request_scope(&scope), Ok(()));
        scope.headers[0].1 = r#""Chromium";v="148""#.to_owned();
        assert_eq!(
            validate_request_scope(&scope),
            Err("Sec-CH-UA does not match the selected Chromium major".to_owned())
        );
        scope.headers[0].1 = r#""Chromium";v="149", "Google Chrome";v="148""#.to_owned();
        assert_eq!(
            validate_request_scope(&scope),
            Err("Sec-CH-UA Chromium brands disagree".to_owned())
        );
        scope.headers[0].1 = r#""Chromium";v=149"#.to_owned();
        assert_eq!(
            validate_request_scope(&scope),
            Err("Sec-CH-UA version is malformed".to_owned())
        );
    }

    #[test]
    fn credential_bearing_debug_output_redacts_nested_values() {
        const COOKIE: &str = "cookie-debug-marker-2afc2a";
        const AUTHORIZATION: &str = "authorization-debug-marker-d52751";
        const QUERY: &str = "query-debug-marker-da6500";
        const USER_AGENT: &str = "user-agent-debug-marker-09baa1";
        const CLIENT_HINT: &str = "client-hint-debug-marker-9460ce";
        const API_KEY: &str = "api-key-debug-marker-87dfc9";
        const SET_COOKIE: &str = "set-cookie-debug-marker-d34bf6";
        const CLIENT_DATA: &str = "client-data-debug-marker-f4af9b";

        let gate = AuthorizationGate::new();
        let mut scope = ordinary_scope("127.0.0.1:443".parse().expect("test address"));
        scope.path_and_query = format!("/?token={QUERY}");
        scope.headers = vec![
            (
                "User-Agent".to_owned(),
                format!("{FIREFOX_UA} {USER_AGENT}"),
            ),
            ("Cookie".to_owned(), format!("session={COOKIE}")),
            (
                "Authorization".to_owned(),
                format!("Bearer {AUTHORIZATION}"),
            ),
            ("Sec-CH-UA-Platform".to_owned(), CLIENT_HINT.to_owned()),
            ("X-Api-Key".to_owned(), API_KEY.to_owned()),
        ];
        let authorization = authorization(&gate, &scope);
        let request = Request {
            authorization: authorization.clone(),
            scope: scope.clone(),
            body: Vec::new(),
            alpn: AlpnPolicy::Profile,
            body_idle: TEST_IDLE,
            limits: TEST_LIMITS,
        };

        let request_debug =
            format!("scope={scope:?} authorization={authorization:?} request={request:?}");
        assert!(request_debug.contains("RequestScope"), "{request_debug}");
        assert!(request_debug.contains("Authorization"), "{request_debug}");
        assert!(request_debug.contains("Request"), "{request_debug}");
        assert!(
            request_debug.contains("<5 redacted header values>"),
            "{request_debug}"
        );

        let (body_tx, body_rx) = tokio::sync::mpsc::channel(1);
        drop(body_tx);
        let response = Response {
            status: 200,
            headers: vec![
                ("Set-Cookie".to_owned(), SET_COOKIE.as_bytes().to_vec()),
                ("X-Client-Data".to_owned(), CLIENT_DATA.as_bytes().to_vec()),
            ],
            body: ResponseBody {
                rx: body_rx,
                terminal: Arc::new(Mutex::new(None)),
            },
            address_evidence: AddressEvidence::FreshCheckedDial,
            worker_thread: "teapot-impersonate-tokio".to_owned(),
            protocol: Protocol::Http1,
        };
        let response_debug = format!("response={response:?}");
        assert!(response_debug.contains("Response"), "{response_debug}");
        assert!(
            response_debug.contains("<2 redacted header values>"),
            "{response_debug}"
        );

        let nested_debug = format!("{request_debug} {response_debug}");
        for marker in [
            COOKIE,
            AUTHORIZATION,
            QUERY,
            USER_AGENT,
            CLIENT_HINT,
            API_KEY,
            SET_COOKIE,
            CLIENT_DATA,
        ] {
            assert!(
                !nested_debug.contains(marker),
                "credential marker leaked through Debug: {marker} in {nested_debug}"
            );
        }
    }

    #[test]
    fn pinned_http_dial_preserves_header_order_and_case() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("listener address");
        let (capture_tx, capture_rx) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let (stream, peer) = listener.accept().expect("accept client");
            let mut stream = bounded(stream);
            assert!(peer.ip().is_loopback());
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                let count = stream.read(&mut chunk).expect("read request");
                if count == 0 {
                    break;
                }
                bytes.extend_from_slice(&chunk[..count]);
                if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("write response");
            capture_tx.send(bytes).expect("return capture");
        });

        let (gate, client) = test_client();
        let response = send(
            &client,
            request(
                &gate,
                RequestScope {
                    profile: BrowserProfile::Firefox(151),
                    method: Method::Get,
                    framing: BodyFraming::None,
                    scheme: "http".to_owned(),
                    tls_server_name: "does-not-exist.invalid".to_owned(),
                    checked_addr: address,
                    host_header: "host-is-separate.example:8443".to_owned(),
                    path_and_query: "/order".to_owned(),
                    headers: vec![
                        ("X-Zed".to_owned(), "one".to_owned()),
                        ("user-AGENT".to_owned(), FIREFOX_UA.to_owned()),
                        ("CONNECTION".to_owned(), "keep-alive".to_owned()),
                        ("x-Second".to_owned(), "two".to_owned()),
                    ],
                    accept_invalid_certificate: false,
                },
            ),
        )
        .expect("send request");
        assert_eq!(response.status, 200);
        assert_eq!(response.address_evidence, AddressEvidence::FreshCheckedDial);
        assert_eq!(response.worker_thread, "teapot-impersonate-tokio");
        assert_eq!(
            response.body.collect_limited(2).expect("collect body"),
            b"ok"
        );

        let capture = String::from_utf8(capture_rx.recv().expect("captured request"))
            .expect("HTTP request is ASCII");
        assert_eq!(
            capture,
            format!(
                "GET /order HTTP/1.1\r\nHost: host-is-separate.example:8443\r\n\
                 X-Zed: one\r\nuser-AGENT: {FIREFOX_UA}\r\n\
                 CONNECTION: keep-alive\r\nx-Second: two\r\n\r\n"
            )
        );
        server.join().expect("server thread");
    }

    #[test]
    fn authorized_http1_target_is_the_exact_emitted_target() {
        let (gate, client) = test_client();
        for path_and_query in [
            "/",
            "/?query=one%20two",
            "/literal/../dot-segment",
            "/encoded/%2e%2e/dot-segment?keep=%2F",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let address = listener.local_addr().expect("listener address");
            let server = thread::spawn(move || {
                let mut stream = bounded(listener.accept().expect("accept request").0);
                let mut bytes = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = stream.read(&mut chunk).expect("read request");
                    bytes.extend_from_slice(&chunk[..count]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .expect("write response");
                String::from_utf8(bytes)
                    .expect("HTTP request is ASCII")
                    .lines()
                    .next()
                    .expect("request line")
                    .to_owned()
            });

            let mut scope = ordinary_scope(address);
            scope.path_and_query = path_and_query.to_owned();
            let response = send(&client, request(&gate, scope)).expect("send exact target");
            assert_eq!(
                response.body.collect_limited(2).expect("collect body"),
                b"ok"
            );
            assert_eq!(
                server.join().expect("server thread"),
                format!("GET {path_and_query} HTTP/1.1")
            );
        }
    }

    #[test]
    fn non_exact_or_ambiguous_targets_are_refused_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();

        for path_and_query in [
            "/allowed path/../admin",
            "/allowed\u{0001}/../admin",
            "/allowed/../admin#fragment",
            "/allowed\\../admin",
            "",
            "?query-only",
            // Only OPTIONS may ask for the whole server.
            "*",
        ] {
            let mut scope = ordinary_scope(address);
            scope.path_and_query = path_and_query.to_owned();
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("ambiguous target must not be authorized");
            assert!(
                error.contains("wire target")
                    || error.contains("fragment")
                    || error.contains("backslash")
                    || error.contains("must start"),
                "{path_and_query:?}: {error}"
            );
        }

        assert_eq!(
            listener
                .accept()
                .expect_err("refused targets must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn malformed_header_is_refused_before_connect() {
        let gate = AuthorizationGate::new();
        let address = "127.0.0.1:9".parse().expect("literal address");
        let scope = RequestScope {
            profile: BrowserProfile::Firefox(151),
            method: Method::Get,
            framing: BodyFraming::None,
            scheme: "http".to_owned(),
            tls_server_name: "bad.invalid".to_owned(),
            checked_addr: address,
            host_header: "example.test".to_owned(),
            path_and_query: "/".to_owned(),
            headers: vec![
                ("User-Agent".to_owned(), FIREFOX_UA.to_owned()),
                ("X-Bad".to_owned(), "one\r\ntwo".to_owned()),
            ],
            accept_invalid_certificate: false,
        };
        let error = gate
            .authorize_for(Duration::from_secs(30), &scope)
            .expect_err("newline-bearing header must not be authorized");
        assert!(
            error.contains(r#"the value of header "X-Bad" is not valid"#),
            "{error}"
        );
    }

    #[test]
    fn userinfo_is_refused_without_echoing_credentials() {
        const USERINFO_MARKER: &str = "userinfo-error-marker-5e48";
        let gate = AuthorizationGate::new();
        let address = "127.0.0.1:9".parse().expect("literal address");
        let base = ordinary_scope(address);
        let authority = format!("user:{USERINFO_MARKER}@example.test");
        for (scope, diagnosis) in [
            (
                RequestScope {
                    tls_server_name: authority.clone(),
                    ..base.clone()
                },
                "DNS",
            ),
            (
                RequestScope {
                    path_and_query: format!("http://{authority}/"),
                    ..base.clone()
                },
                "must start",
            ),
            (
                RequestScope {
                    host_header: authority,
                    ..base
                },
                "Host",
            ),
        ] {
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("userinfo must be refused");
            assert!(
                !error.contains(USERINFO_MARKER),
                "userinfo appeared in error"
            );
            assert!(error.contains(diagnosis), "missing {diagnosis} diagnostic");
        }
    }

    #[test]
    fn connection_refusal_reports_only_the_failure_kind() {
        let socket = tokio::net::TcpSocket::new_v4().expect("create unlistening socket");
        socket
            .bind("127.0.0.1:0".parse().expect("loopback address"))
            .expect("bind unlistening socket");
        let address = socket.local_addr().expect("socket address");
        let (gate, client) = test_client();
        let error = send(&client, request(&gate, credential_scope(address)))
            .expect_err("a socket without a listener must refuse the connection");
        assert_no_request_credentials(&error);
        assert_eq!(error, "send wreq request: connection failed");
    }

    #[test]
    fn truncated_response_body_reports_only_the_failure_kind() {
        let (address, server) = serve_one_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nok".to_vec(),
        );
        let (gate, client) = test_client();
        let response = send(&client, request(&gate, credential_scope(address)))
            .expect("response head arrives before truncation");
        let error = response
            .body
            .collect_limited(5)
            .expect_err("truncated body must fail during collection");
        assert_no_request_credentials(&error);
        assert_eq!(error, "read wreq response: body stream failed");
        server.join().expect("join truncated response server");
    }

    #[test]
    fn connection_nominated_response_headers_are_removed_across_all_lines() {
        let mut headers = wreq::header::HeaderMap::new();
        headers.append(
            wreq::header::CONNECTION,
            wreq::header::HeaderValue::from_static(" X-Internal , x-Other\t"),
        );
        headers.append(
            wreq::header::CONNECTION,
            wreq::header::HeaderValue::from_static("X-Third"),
        );
        headers.append(
            "x-internal",
            wreq::header::HeaderValue::from_static("secret-one"),
        );
        headers.append(
            "X-OTHER",
            wreq::header::HeaderValue::from_static("secret-two"),
        );
        headers.append(
            "x-third",
            wreq::header::HeaderValue::from_static("secret-three"),
        );
        headers.append(
            "content-length",
            wreq::header::HeaderValue::from_static("2"),
        );
        headers.append(
            "x-end-to-end",
            wreq::header::HeaderValue::from_static("visible"),
        );

        let filtered = filtered_response_headers(&headers).expect("valid Connection tokens");
        assert_eq!(
            filtered,
            vec![("x-end-to-end".to_owned(), b"visible".to_vec())]
        );
    }

    #[test]
    fn malformed_connection_response_tokens_fail_closed() {
        for malformed in [",x-good", "x-good,", "x-good,,x-other", "x good", "\"x\""] {
            let mut headers = wreq::header::HeaderMap::new();
            headers.insert(
                wreq::header::CONNECTION,
                wreq::header::HeaderValue::from_str(malformed).expect("fixture header value"),
            );
            headers.insert(
                "x-good",
                wreq::header::HeaderValue::from_static("must-not-leak"),
            );
            assert_eq!(
                filtered_response_headers(&headers),
                Err(
                    "malformed Connection response header; rebuilt response was refused".to_owned()
                ),
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn nominated_response_header_never_crosses_the_worker_boundary() {
        let (address, server) = serve_one_response(
            b"HTTP/1.1 200 OK\r\n\
              Connection: X-Internal, X-Other\r\n\
              Connection: X-Third\r\n\
              X-Internal: secret-one\r\n\
              x-other: secret-two\r\n\
              X-Third: secret-three\r\n\
              X-End-To-End: visible\r\n\
              Content-Length: 2\r\n\r\nok"
                .to_vec(),
        );
        let (gate, client) = test_client();
        let response = send(&client, ordinary_request(&gate, address)).expect("response head");
        assert_eq!(
            response.headers,
            vec![("x-end-to-end".to_owned(), b"visible".to_vec())]
        );
        assert_eq!(
            response.body.collect_limited(2).expect("response body"),
            b"ok"
        );
        server.join().expect("join nominated response server");
    }

    #[test]
    fn malformed_connection_response_is_not_delivered() {
        let (address, server) = serve_one_response(
            b"HTTP/1.1 200 OK\r\n\
              Connection: X-Internal,,X-Other\r\n\
              X-Internal: must-not-leak\r\n\
              Content-Length: 2\r\n\r\nok"
                .to_vec(),
        );
        let (gate, client) = test_client();
        assert_eq!(
            send(&client, ordinary_request(&gate, address)).expect_err("malformed response"),
            "malformed Connection response header; rebuilt response was refused"
        );
        server.join().expect("join malformed response server");
    }

    /// bn-3ih89: an invalid header name or value is refused with no colon
    /// after the name the user typed: a recorded message reads a sensitive
    /// name before a colon (`"X-Api-Key": `) as one that gives a value and
    /// withholds the reason after it.
    #[test]
    fn an_invalid_header_is_refused_with_no_colon_after_its_name() {
        let address = "127.0.0.1:9".parse().expect("address");
        let gate = AuthorizationGate::new();
        for (name, value, said) in [
            (
                "X-Api-Key",
                "a\nb",
                r#"the value of header "X-Api-Key" is not valid ("#,
            ),
            (
                "X Api Key",
                "v",
                r#"header name "X Api Key" is not valid ("#,
            ),
        ] {
            let scope = RequestScope {
                profile: BrowserProfile::Firefox(151),
                method: Method::Get,
                framing: BodyFraming::None,
                scheme: "http".to_owned(),
                tls_server_name: "approved.invalid".to_owned(),
                checked_addr: address,
                host_header: "approved.example".to_owned(),
                path_and_query: "/".to_owned(),
                headers: vec![
                    ("User-Agent".to_owned(), FIREFOX_UA.to_owned()),
                    (name.to_owned(), value.to_owned()),
                ],
                accept_invalid_certificate: false,
            };
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("an invalid header must not be authorized");
            assert!(error.starts_with(said), "{name}: {error}");
            assert!(!error.contains(&format!("{name:?}:")), "{error}");
        }
    }

    #[test]
    fn reserved_wire_headers_are_refused_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();

        for name in [
            "hOsT",
            "Connection",
            "Proxy-Connection",
            "Keep-Alive",
            // bn-1x3zm: Content-Length and Transfer-Encoding are checked
            // against the approved framing instead (see
            // a_body_or_framing_header_that_does_not_match_the_framing_..).
            "Trailer",
            "Upgrade",
            "TE",
            "Proxy-Authorization",
            "Proxy-Authenticate",
            "Proxy-Authentication-Info",
        ] {
            let scope = RequestScope {
                profile: BrowserProfile::Firefox(151),
                method: Method::Get,
                framing: BodyFraming::None,
                scheme: "http".to_owned(),
                tls_server_name: "reserved.invalid".to_owned(),
                checked_addr: address,
                host_header: "approved.example".to_owned(),
                path_and_query: "/".to_owned(),
                headers: vec![
                    ("User-Agent".to_owned(), FIREFOX_UA.to_owned()),
                    (name.to_owned(), "unchecked".to_owned()),
                ],
                accept_invalid_certificate: false,
            };
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("reserved header must not be authorized");
            assert!(error.contains("is reserved"), "{name}: {error}");
        }

        let error = listener.accept().expect_err("no request may connect");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn host_field_authority_is_strictly_validated_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();

        let label_63 = "a".repeat(63);
        let max_name = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(61));
        let valid_hosts = vec![
            "example.test".to_owned(),
            "example.test:443".to_owned(),
            "127.0.0.1:80".to_owned(),
            "[::1]".to_owned(),
            "[::1]:443".to_owned(),
            format!("{label_63}.test"),
            max_name,
        ];
        for host in &valid_hosts {
            let mut scope = ordinary_scope(address);
            scope.host_header = host.clone();
            gate.authorize_for(Duration::from_secs(30), &scope)
                .unwrap_or_else(|error| panic!("valid Host {host:?}: {error}"));
        }

        let invalid_hosts = vec![
            String::new(),
            ":80".to_owned(),
            "user@example.test".to_owned(),
            "user%40example.test".to_owned(),
            "a%2f:b%2f@example.test".to_owned(),
            "example.test:".to_owned(),
            "example.test:not-a-port".to_owned(),
            "example.test:65536".to_owned(),
            "example.test:80:90".to_owned(),
            "[::1".to_owned(),
            "::1".to_owned(),
            "[]".to_owned(),
            "[not-ip]".to_owned(),
            "[::1]junk".to_owned(),
            "[::1]:".to_owned(),
            "[::1]:not-a-port".to_owned(),
            "[::1]:65536".to_owned(),
            ".org".to_owned(),
            ".".to_owned(),
            "..".to_owned(),
            "example..test".to_owned(),
            "example.test.".to_owned(),
            "-leading.example".to_owned(),
            "trailing-.example".to_owned(),
            "under_score.example".to_owned(),
            "Uppercase.example".to_owned(),
            format!("{}.test", "a".repeat(64)),
            format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(62)),
        ];
        for host in &invalid_hosts {
            let mut scope = ordinary_scope(address);
            scope.host_header = host.clone();
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("ambiguous Host must not be authorized");
            assert!(error.starts_with("Host"), "{host:?}: {error}");
        }

        assert_eq!(
            listener
                .accept()
                .expect_err("invalid Host values must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// bn-8og9q: what a [`Lab`] server saw.
    #[derive(Default)]
    struct LabCounts {
        /// Request heads read.
        seen: usize,
        /// Requests read but not yet answered.
        in_flight: usize,
        /// The most in flight at once.
        most: usize,
        /// Responses written.
        answered: usize,
        /// Held requests may be answered.
        open: bool,
        /// A held request waited past [`HEAD_BOUND`] for the server to open.
        stuck: bool,
    }

    /// bn-8og9q: a keep-alive HTTP/1 lab server, one thread per connection,
    /// that holds every request until it opens: on its own once `gate`
    /// requests are in flight at once, or when the test calls
    /// [`Lab::open`]. It answers `ok` with a length, so connections stay.
    struct Lab {
        address: SocketAddr,
        state: Arc<(Mutex<LabCounts>, std::sync::Condvar)>,
    }

    #[allow(
        clippy::significant_drop_tightening,
        reason = "a lab server holds its counts across each condition wait"
    )]
    impl Lab {
        fn start(gate: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind lab server");
            let address = listener.local_addr().expect("lab address");
            let state = Arc::new((Mutex::new(LabCounts::default()), std::sync::Condvar::new()));
            let shared = Arc::clone(&state);
            // The acceptor and its handlers end with the test process; each
            // handler's reads are bounded, and every fact the test needs is
            // in the shared counts.
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    let shared = Arc::clone(&shared);
                    thread::spawn(move || Self::serve(&stream, gate, &shared));
                }
            });
            Self { address, state }
        }

        fn serve(stream: &TcpStream, gate: usize, shared: &(Mutex<LabCounts>, std::sync::Condvar)) {
            let (counts, changed) = shared;
            while read_request_head(stream, HEAD_BOUND).is_ok() {
                let mut seen = counts.lock().unwrap_or_else(PoisonError::into_inner);
                seen.seen += 1;
                seen.in_flight += 1;
                seen.most = seen.most.max(seen.in_flight);
                if seen.in_flight >= gate {
                    seen.open = true;
                }
                changed.notify_all();
                let (mut seen, waited) = changed
                    .wait_timeout_while(seen, HEAD_BOUND, |seen| !seen.open)
                    .unwrap_or_else(PoisonError::into_inner);
                if waited.timed_out() {
                    seen.stuck = true;
                }
                drop(seen);
                let written = (&*stream)
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .is_ok();
                let mut seen = counts.lock().unwrap_or_else(PoisonError::into_inner);
                seen.in_flight -= 1;
                seen.answered += usize::from(written);
                changed.notify_all();
                if !written {
                    return;
                }
            }
        }

        fn open(&self) {
            let (counts, changed) = &*self.state;
            counts.lock().unwrap_or_else(PoisonError::into_inner).open = true;
            changed.notify_all();
        }

        /// Waits, at most [`HEAD_BOUND`], until `done` holds of the counts.
        fn wait_for(&self, what: &str, done: impl Fn(&LabCounts) -> bool) {
            let (counts, changed) = &*self.state;
            let counts = counts.lock().unwrap_or_else(PoisonError::into_inner);
            let (_counts, waited) = changed
                .wait_timeout_while(counts, HEAD_BOUND, |counts| !done(counts))
                .unwrap_or_else(PoisonError::into_inner);
            assert!(!waited.timed_out(), "the lab server never saw {what}");
        }

        /// The counts once every request read is answered and counted. A
        /// client can have its whole answer before the server's thread,
        /// back from the write, counts it (bn-10k0i: seen once the body
        /// stopped waiting 1 ms for room).
        fn counts(&self) -> (usize, usize, usize, bool) {
            self.wait_for("every request answered", |counts| counts.in_flight == 0);
            let counts = self.state.0.lock().unwrap_or_else(PoisonError::into_inner);
            (counts.seen, counts.most, counts.answered, counts.stuck)
        }
    }

    fn limited_client(
        per_host: usize,
        queue: usize,
    ) -> (AuthorizationGate, Arc<ImpersonateClient>) {
        let gate = AuthorizationGate::new();
        let client =
            ImpersonateClient::spawn_with(gate.clone(), &[], Concurrency { per_host, queue })
                .expect("start worker");
        (gate, Arc::new(client))
    }

    /// bn-8og9q: eight GETs at once to one host all succeed, and the host
    /// never has more than the per-host limit in flight. The lab holds each
    /// request until the limit is in flight, so a backend that ran fewer at
    /// once fails here too.
    #[test]
    fn concurrent_gets_to_one_host_run_up_to_the_per_host_limit_and_all_succeed() {
        let lab = Lab::start(DEFAULT_PER_HOST);
        let (gate, client) = limited_client(DEFAULT_PER_HOST, DEFAULT_QUEUE);
        let senders: Vec<_> = (0..8)
            .map(|_| {
                let (client, request) = (Arc::clone(&client), ordinary_request(&gate, lab.address));
                thread::spawn(move || {
                    send(&client, request).and_then(|response| response.body.collect_limited(2))
                })
            })
            .collect();
        for sender in senders {
            assert_eq!(sender.join().expect("sender").expect("a GET"), b"ok");
        }
        let (seen, most, answered, stuck) = lab.counts();
        assert!(!stuck, "the lab never had the per-host limit in flight");
        assert_eq!((seen, answered), (8, 8));
        assert_eq!(most, DEFAULT_PER_HOST, "in flight at once to one host");
    }

    /// bn-8og9q: a full queue refuses when the place is reserved, before
    /// anything is sent; another host has its own turns; a freed place can
    /// be reserved again.
    #[test]
    fn a_full_queue_refuses_with_its_reason_and_other_hosts_keep_their_turns() {
        let (_gate, client) = limited_client(1, 1);
        let address: SocketAddr = "127.0.0.1:41001".parse().expect("address");
        let scope = ordinary_scope(address);
        let first = client.reserve(&scope).expect("in flight");
        let _second = client.reserve(&scope).expect("waits for a turn");
        let Err(error) = client.reserve(&scope) else {
            panic!("a full queue must refuse");
        };
        assert!(error.contains("queue is full"), "{error}");
        assert!(error.contains("1 at once to one host"), "{error}");
        let mut other = ordinary_scope("127.0.0.1:41002".parse().expect("address"));
        other.tls_server_name = "other.invalid".to_owned();
        let _other = client.reserve(&other).expect("another host's first turn");
        drop(first);
        let _third = client.reserve(&scope).expect("a freed place");
        assert!(client.reserve(&scope).is_err(), "the queue is full again");
    }

    /// bn-8og9q: a request that waits for a turn is cut by each control
    /// and by its own deadline. It never reaches the host, its evidence
    /// stays dormant, and the request in flight is untouched by a cut of
    /// the waiting one alone.
    #[test]
    fn controls_and_deadlines_end_a_request_waiting_for_a_turn_with_nothing_sent() {
        for control in ["cancellation", "deadline", "revocation", "client-stop"] {
            let lab = Lab::start(usize::MAX);
            let (gate, client) = limited_client(1, 4);
            let first = {
                let (client, request) = (Arc::clone(&client), ordinary_request(&gate, lab.address));
                thread::spawn(move || {
                    send(&client, request).and_then(|response| response.body.collect_limited(2))
                })
            };
            lab.wait_for("the first request", |counts| counts.seen == 1);

            let scope = ordinary_scope(lab.address);
            let mut limits = TEST_LIMITS;
            if control == "deadline" {
                limits.turn = Duration::from_millis(300);
            }
            let waiting = Request {
                authorization: authorization(&gate, &scope),
                scope,
                body: Vec::new(),
                alpn: AlpnPolicy::Profile,
                body_idle: TEST_IDLE,
                limits,
            };
            let cancellation = RequestCancellation::new();
            let second = {
                let (client, cancellation) = (Arc::clone(&client), cancellation.clone());
                thread::spawn(move || {
                    client
                        .reserve_owned(&waiting.scope)
                        .and_then(|permit| permit.send_controlled(waiting, &cancellation))
                        .map(|_| ())
                })
            };
            match control {
                "cancellation" => {
                    cancellation.cancel();
                }
                "revocation" => gate.revoke(),
                "client-stop" => client.stop.set(),
                _ => {}
            }
            let error = second
                .join()
                .expect("waiting sender")
                .expect_err("the waiting request is cut");
            let expected = match control {
                "cancellation" => "cancelled",
                "deadline" => "no turn on the host",
                "revocation" => "revoked",
                _ => "stopped",
            };
            assert!(error.contains(expected), "{control}: {error}");
            assert_eq!(
                cancellation.evidence(),
                TransactionEvidence::Dormant,
                "{control}: nothing was sent"
            );
            lab.open();
            let first = first.join().expect("first sender");
            if matches!(control, "cancellation" | "deadline") {
                assert_eq!(first.expect("the request in flight goes on"), b"ok");
            }
            let (seen, most, _, _) = lab.counts();
            assert_eq!(
                (seen, most),
                (1, 1),
                "{control}: only the first reached the host"
            );
        }
    }

    /// bn-8og9q (review cr-1roen9): waits, at most [`HEAD_BOUND`], until
    /// the client's long-lived signals hold `expected` waits. A request's
    /// task may still be ending when its caller has the answer.
    fn assert_control_waiters(client: &ImpersonateClient, expected: ControlWaiters, what: &str) {
        let deadline = Instant::now() + HEAD_BOUND;
        while client.control_waiters() != expected && Instant::now() < deadline {
            thread::yield_now();
        }
        assert_eq!(client.control_waiters(), expected, "{what}");
    }

    /// bn-8og9q (review cr-1roen9): a finished request leaves no waker on
    /// the revocation signal or the client's stop, which live as long as
    /// the client. Before the fix each of 2,000 sequential GETs left one on
    /// each, and every later wait scanned them all.
    #[test]
    fn completed_requests_leave_no_waiter_on_the_long_lived_signals() {
        let lab = Lab::start(1);
        let (gate, client) = limited_client(1, 0);
        for _ in 0..2_000 {
            let response = send(&client, ordinary_request(&gate, lab.address)).expect("a GET");
            assert_eq!(response.body.collect_limited(2).expect("body"), b"ok");
        }
        assert_control_waiters(&client, ControlWaiters::default(), "at rest");
        assert_eq!(lab.counts().2, 2_000);
    }

    /// One request held at the lab and one waiting for its turn behind it,
    /// each on its own thread with its own cancellation.
    fn held_and_waiting(
        gate: &AuthorizationGate,
        client: &Arc<ImpersonateClient>,
        lab: &Lab,
        seen_before: usize,
    ) -> [(RequestCancellation, thread::JoinHandle<Result<(), String>>); 2] {
        let start = |request: Request| {
            let (client, cancellation) = (Arc::clone(client), RequestCancellation::new());
            let control = cancellation.clone();
            let sender = thread::spawn(move || {
                let response = client
                    .reserve_owned(&request.scope)
                    .and_then(|permit| permit.send_controlled(request, &control))?;
                response.body.collect_limited(2).map(|_| ())
            });
            (cancellation, sender)
        };
        let held = start(ordinary_request(gate, lab.address));
        lab.wait_for("the held request", |counts| counts.seen == seen_before + 1);
        let waiting = start(ordinary_request(gate, lab.address));
        assert!(
            client.wait_until_waiting_for_turn(1, HEAD_BOUND),
            "the second request waits for a turn"
        );
        // One wait on each signal per request in the worker.
        assert_control_waiters(
            client,
            ControlWaiters {
                revocation: 2,
                stop: 2,
            },
            "two requests in the worker",
        );
        [held, waiting]
    }

    /// bn-8og9q (review cr-1roen9): requests cut by a cancel, in flight or
    /// waiting for a turn, by a revocation and by the client's stop leave
    /// no waker behind either. Before the fix each cut request left its
    /// waker on the signal that did not fire.
    #[test]
    fn cut_requests_leave_no_waiter_on_the_long_lived_signals() {
        let lab = Lab::start(usize::MAX);
        let (gate, client) = limited_client(1, 64);
        let mut seen = 0;
        for _ in 0..50 {
            let [held, waiting] = held_and_waiting(&gate, &client, &lab, seen);
            seen += 1;
            for (cancellation, sender) in [waiting, held] {
                cancellation.cancel();
                let error = sender.join().expect("sender").expect_err("cancelled");
                assert!(error.contains("cancelled"), "{error}");
            }
            assert_control_waiters(&client, ControlWaiters::default(), "after cancels");
        }

        for _ in 0..20 {
            let requests = held_and_waiting(&gate, &client, &lab, seen);
            seen += 1;
            gate.revoke();
            for (_, sender) in requests {
                let error = sender.join().expect("sender").expect_err("revoked");
                assert!(error.contains("revoked"), "{error}");
            }
            assert_control_waiters(&client, ControlWaiters::default(), "after a revocation");
        }

        let requests = held_and_waiting(&gate, &client, &lab, seen);
        client.stop.set();
        for (_, sender) in requests {
            let error = sender.join().expect("sender").expect_err("stopped");
            assert!(error.contains("stopped"), "{error}");
        }
        assert_control_waiters(&client, ControlWaiters::default(), "after the stop");
        lab.open();
    }

    /// bn-8og9q: a request waiting for a turn runs once the request ahead
    /// of it ends, and the host never sees more than the limit.
    #[test]
    fn a_request_waiting_for_a_turn_runs_when_the_one_ahead_ends() {
        let lab = Lab::start(usize::MAX);
        let (gate, client) = limited_client(1, 4);
        let senders: Vec<_> = (0..3)
            .map(|_| {
                let (client, request) = (Arc::clone(&client), ordinary_request(&gate, lab.address));
                thread::spawn(move || {
                    send(&client, request).and_then(|response| response.body.collect_limited(2))
                })
            })
            .collect();
        lab.wait_for("the first request", |counts| counts.seen == 1);
        lab.open();
        for sender in senders {
            assert_eq!(sender.join().expect("sender").expect("a GET"), b"ok");
        }
        let (seen, most, answered, _) = lab.counts();
        assert_eq!((seen, answered, most), (3, 3, 1));
    }

    /// A host that takes connections and never answers one.
    fn silent_host() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind silent host");
        let address = listener.local_addr().expect("silent host address");
        (listener, address)
    }

    /// Sends `request` and says how it ended, with its phase that ran out.
    fn ended(client: &ImpersonateClient, request: Request) -> (String, Option<Phase>) {
        let cancellation = RequestCancellation::new();
        let error = client
            .reserve(&request.scope)
            .and_then(|permit| permit.send_controlled(request, &cancellation))
            .expect_err("the request ends without a head");
        (error, cancellation.timed_out())
    }

    /// bn-26unk: the head has its own limit from the open connection, on a
    /// fresh connection and on one that is reused, which has no connect.
    #[test]
    fn the_response_head_has_its_own_limit_past_the_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind slow host");
        let address = listener.local_addr().expect("slow host address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("one connection");
            for _ in 0..2 {
                read_request_head(&stream, HEAD_BOUND).expect("read request");
                thread::sleep(Duration::from_millis(700));
                (&stream)
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .expect("answer");
            }
            // The third request is never answered.
            read_request_head(&stream, HEAD_BOUND).expect("read request");
            stream
        });
        let (gate, client) = test_client();
        let mut limits = TEST_LIMITS;
        limits.connect = Duration::from_millis(200);
        for evidence in [
            AddressEvidence::FreshCheckedDial,
            AddressEvidence::ReusedExactTransport,
        ] {
            let mut request = ordinary_request(&gate, address);
            request.limits = limits;
            let response = send(&client, request).expect("a slow head is a head");
            assert_eq!(response.address_evidence, evidence);
            assert_eq!(response.body.collect_limited(2).expect("body"), b"ok");
        }
        let mut request = ordinary_request(&gate, address);
        request.limits = PhaseLimits {
            head: Duration::from_millis(300),
            ..limits
        };
        let (error, phase) = ended(&client, request);
        assert_eq!(phase, Some(Phase::Head), "{error}");
        assert!(error.contains("no response head within 300 ms"), "{error}");
        server.join().expect("join slow host");
        assert!(client.wait_until_idle(HEAD_BOUND), "nothing is left");
    }

    /// bn-26unk: a TLS handshake that gets no answer ends by the connect's
    /// limit, long before the head's.
    #[test]
    fn a_connect_ends_by_its_own_limit() {
        let (_listener, address) = silent_host();
        let (gate, client) = test_client();
        let mut scope = ordinary_scope(address);
        scope.scheme = "https".to_owned();
        let mut request = request(&gate, scope);
        request.limits.connect = Duration::from_millis(300);
        let (error, phase) = ended(&client, request);
        assert_eq!(phase, Some(Phase::Connect), "{error}");
        assert!(error.contains("not open within 300 ms"), "{error}");
        assert_control_waiters(&client, ControlWaiters::default(), "after the connect");
    }

    /// bn-26unk: past the connect's limit every control still ends the wait
    /// for the head at once.
    #[test]
    fn controls_end_the_wait_for_a_head_past_the_connect_limit() {
        for control in [
            "dispatch-deadline",
            "cancellation",
            "revocation",
            "client-stop",
        ] {
            let (listener, address) = silent_host();
            let (gate, client) = test_client();
            let mut request = ordinary_request(&gate, address);
            request.limits.connect = Duration::from_millis(200);
            if control == "dispatch-deadline" {
                let origin = Instant::now();
                request
                    .authorization
                    .limit_dispatch_until(Duration::from_millis(600), move || origin.elapsed())
                    .expect("dispatch deadline");
            }
            let cancellation = RequestCancellation::new();
            let started = Instant::now();
            let error = thread::scope(|scope| {
                let sending = scope.spawn(|| {
                    client
                        .reserve(&request.scope)
                        .and_then(|permit| permit.send_controlled(request.clone(), &cancellation))
                        .map(|_| ())
                });
                let (stream, _) = listener.accept().expect("the request's connection");
                read_request_head(&stream, HEAD_BOUND).expect("the request");
                thread::sleep(Duration::from_millis(500).saturating_sub(started.elapsed()));
                match control {
                    "cancellation" => {
                        cancellation.cancel();
                    }
                    "revocation" => gate.revoke(),
                    "client-stop" => client.stop.set(),
                    _ => {}
                }
                sending.join().expect("sender").expect_err("cut")
            });
            let expected = match control {
                "dispatch-deadline" => "dispatch deadline expired",
                "cancellation" => "cancelled",
                "revocation" => "revoked",
                _ => "stopped",
            };
            assert!(error.contains(expected), "{control}: {error}");
            assert_eq!(cancellation.timed_out(), None, "{control}");
            assert!(started.elapsed() < Duration::from_secs(20), "{control}");
        }
    }

    /// A connector whose connect never ends.
    #[derive(Clone)]
    struct NeverConnects;

    impl tower::Service<()> for NeverConnects {
        type Response = ();
        type Error = Box<dyn std::error::Error + Send + Sync>;
        type Future = std::future::Pending<Result<(), Self::Error>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, (): ()) -> Self::Future {
            std::future::pending()
        }
    }

    /// bn-26unk: when a pooled connection beats a connect, wreq finishes the
    /// connect in its own task. The request then has its connection: its
    /// head's limit runs, and the connect's end is not the request's.
    #[test]
    fn a_connect_left_to_the_background_starts_the_heads_limit() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let clock = Arc::new(ConnectClock::new(Duration::from_millis(200)));
            let mut service = tower::Layer::layer(&WatchConnect, NeverConnects);
            let mut connect = None;
            REQUEST_CONNECT
                .scope(Arc::clone(&clock), async {
                    let connect = connect.insert(tower::Service::call(&mut service, ()));
                    let first = poll_fn(|cx| Poll::Ready(connect.as_mut().poll(cx))).await;
                    assert!(first.is_pending());
                })
                .await;
            let connect = connect.expect("the connect");
            assert!(matches!(clock.state(), ConnectState::Connecting));
            let background = tokio::spawn(connect);
            tokio::time::timeout(HEAD_BOUND, clock.head_overdue(Duration::ZERO))
                .await
                .expect("the head's limit runs");
            let ended = background.await.expect("the background connect ends");
            ended.expect_err("by its own limit");
            assert!(matches!(clock.state(), ConnectState::Open(_)));
        });
    }

    /// bn-ykgl9: a body that took longer than the first bound is handed over
    /// under one fresh bound, which undoes no revocation and comes once.
    #[test]
    fn a_body_that_arrived_starts_the_hand_over_bound_once_and_undoes_no_revocation() {
        let gate = AuthorizationGate::new();
        let scope = ordinary_scope(SocketAddr::from(([127, 0, 0, 1], 9)));
        let expired = || {
            let mut request = request(&gate, scope.clone());
            request.authorization = gate
                .authorize_for(Duration::ZERO, &scope)
                .expect("authorization");
            request
        };
        let check = |request: &Request, claim| {
            validate_authorization(request, &gate.generation, gate.gate_id, claim)
        };
        let mut request = expired();
        assert!(
            check(&request, true)
                .expect_err("expired")
                .contains("expired")
        );
        request.authorization.body_arrived(TEST_IDLE).expect("once");
        assert_eq!(check(&request, true), Ok(()));
        assert!(request.authorization.body_arrived(TEST_IDLE).is_err());
        assert!(
            check(&request, true)
                .expect_err("used")
                .contains("already used")
        );

        let mut late = expired();
        late.authorization
            .body_arrived(Duration::ZERO)
            .expect("once");
        assert!(check(&late, true).expect_err("late").contains("expired"));

        let mut revoked = expired();
        gate.revoke();
        revoked.authorization.body_arrived(TEST_IDLE).expect("once");
        assert!(
            check(&revoked, true)
                .expect_err("revoked")
                .contains("revoked")
        );
    }

    #[test]
    fn expired_and_revoked_authorizations_are_refused_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        let address = listener.local_addr().expect("listener address");
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone(), &[]).expect("start worker");

        let mut expired = ordinary_request(&gate, address);
        expired.authorization.valid_until = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("one millisecond before now");
        let error = send(&client, expired).expect_err("expired lease must fail");
        assert!(error.contains("expired"), "{error}");

        let revoked = ordinary_request(&gate, address);
        gate.revoke();
        let error = send(&client, revoked).expect_err("revoked lease must fail");
        assert!(error.contains("stale or revoked"), "{error}");
        assert_eq!(
            listener
                .accept()
                .expect_err("no request may connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn authorization_is_gate_bound_to_full_request_scope_and_single_use() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
        let (approved_address, server) = serve_one_response(response);
        let alternate = TcpListener::bind("127.0.0.1:0").expect("bind alternate listener");
        alternate
            .set_nonblocking(true)
            .expect("make alternate listener nonblocking");
        let alternate_address = alternate.local_addr().expect("alternate address");

        let (gate, client) = test_client();
        let mut approved = ordinary_request(&gate, approved_address);
        approved.scope.headers = vec![
            ("X-First".to_owned(), "one".to_owned()),
            ("X-Second".to_owned(), "two".to_owned()),
        ];
        approved.authorization = authorization(&gate, &approved.scope);

        let foreign_gate = AuthorizationGate::new();
        let mut foreign = approved.clone();
        foreign.authorization = authorization(&foreign_gate, &approved.scope);
        let error = send(&client, foreign).expect_err("foreign gate must fail");
        assert!(error.contains("different gate"), "{error}");

        let mut changed_address = approved.clone();
        changed_address.scope.checked_addr = alternate_address;
        let error = send(&client, changed_address).expect_err("changed address must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_scheme = approved.clone();
        changed_scheme.scope.scheme = "https".to_owned();
        let error = send(&client, changed_scheme).expect_err("changed scheme must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_tls_name = approved.clone();
        changed_tls_name.scope.tls_server_name = "other.invalid".to_owned();
        let error = send(&client, changed_tls_name).expect_err("changed TLS name must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_host = approved.clone();
        changed_host.scope.host_header = "other.example".to_owned();
        let error = send(&client, changed_host).expect_err("changed Host must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_path = approved.clone();
        changed_path.scope.path_and_query = "/different?scope=yes".to_owned();
        let error = send(&client, changed_path).expect_err("changed path/query must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_user_agent = approved.clone();
        changed_user_agent.scope.headers.push((
            "User-Agent".to_owned(),
            "Mozilla/5.0 Chrome/149.0".to_owned(),
        ));
        let error = send(&client, changed_user_agent).expect_err("changed User-Agent must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_profile = approved.clone();
        changed_profile.scope.profile = BrowserProfile::Chrome(149);
        let error = send(&client, changed_profile).expect_err("changed profile must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_header_value = approved.clone();
        changed_header_value.scope.headers[0].1 = "changed".to_owned();
        let error = send(&client, changed_header_value).expect_err("changed header must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_header_name = approved.clone();
        changed_header_name.scope.headers[0].0 = "x-first".to_owned();
        let error = send(&client, changed_header_name).expect_err("changed header name must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_header_order = approved.clone();
        changed_header_order.scope.headers.swap(0, 1);
        let error = send(&client, changed_header_order).expect_err("reordered headers must fail");
        assert!(error.contains("scope does not match"), "{error}");

        let mut changed_tls_verification = approved.clone();
        changed_tls_verification.scope.accept_invalid_certificate = true;
        let error = send(&client, changed_tls_verification)
            .expect_err("changed TLS verification mode must fail");
        assert!(error.contains("scope does not match"), "{error}");

        assert_eq!(
            send(&client, approved.clone())
                .expect("approved request")
                .body
                .collect_limited(2)
                .expect("collect approved body"),
            b"ok"
        );
        server.join().expect("join approved server");
        let error = send(&client, approved).expect_err("authorization replay must fail");
        assert!(error.contains("already used"), "{error}");
        assert_eq!(
            alternate
                .accept()
                .expect_err("alternate target must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn revocation_watch_cancels_an_in_flight_request() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let mut stream = bounded(listener.accept().expect("accept request").0);
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).expect("read request");
                bytes.extend_from_slice(&chunk[..count]);
            }
            started_tx.send(()).expect("signal request");
            release_rx.recv().expect("release server");
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });

        let gate = AuthorizationGate::new();
        let client = Arc::new(ImpersonateClient::spawn(gate.clone(), &[]).expect("start worker"));
        let caller = client;
        let caller_gate = gate.clone();
        let pending = thread::spawn(move || {
            let request = ordinary_request(&caller_gate, address);
            let permit = caller.reserve(&request.scope)?;
            permit.send(request)
        });
        started_rx.recv().expect("request started");
        gate.revoke();
        let error = pending
            .join()
            .expect("join caller")
            .expect_err("revocation must cancel request");
        assert!(error.contains("revoked during execution"), "{error}");
        release_tx.send(()).expect("release server");
        server.join().expect("join server");
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn wakeable_controls_beat_a_transport_parked_before_peer_connect() {
        for control in ["revocation", "cancellation", "client-stop"] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind checked peer");
            listener
                .set_nonblocking(true)
                .expect("make checked peer nonblocking");
            let address = listener.local_addr().expect("checked peer address");
            let gate = AuthorizationGate::new();
            let (client, pause) =
                ImpersonateClient::spawn_wire_paused_for_test(gate.clone()).expect("start worker");
            let client = Arc::new(client);
            let cancellation = RequestCancellation::new();
            let caller = Arc::clone(&client);
            let caller_cancellation = cancellation.clone();
            let request = ordinary_request(&gate, address);
            let (result_tx, result_rx) = mpsc::sync_channel(1);
            let sending = thread::spawn(move || {
                let result = caller
                    .reserve_owned(&request.scope)
                    .and_then(|permit| permit.send_controlled(request, &caller_cancellation));
                result_tx.send(result).expect("send controlled result");
            });

            pause.wait_until_arrived();
            match control {
                "revocation" => gate.revoke(),
                "cancellation" => {
                    cancellation.cancel();
                }
                "client-stop" => client.stop.set(),
                _ => unreachable!(),
            }
            let error = result_rx
                .recv_timeout(HANG_GUARD)
                .unwrap_or_else(|error| panic!("{control} did not wake the parked worker: {error}"))
                .expect_err("control must cancel before peer connect");
            let expected = match control {
                "revocation" => "revoked",
                "cancellation" => "cancelled",
                "client-stop" => "client stopped",
                _ => unreachable!(),
            };
            assert!(error.contains(expected), "{control}: {error}");
            assert_eq!(
                cancellation.evidence(),
                TransactionEvidence::Started,
                "the dispatch winner makes a later control outcome unknown"
            );
            assert_eq!(
                listener
                    .accept()
                    .expect_err("control must win before peer connect")
                    .kind(),
                io::ErrorKind::WouldBlock,
                "{control}"
            );
            pause.release();
            sending.join().expect("join controlled sender");
        }
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn ready_control_wins_the_final_dispatch_decision_with_dormant_evidence() {
        for control in ["revocation", "cancellation", "client-stop"] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind checked peer");
            listener
                .set_nonblocking(true)
                .expect("make checked peer nonblocking");
            let address = listener.local_addr().expect("checked peer address");
            let gate = AuthorizationGate::new();
            let (client, pause) =
                ImpersonateClient::spawn_start_decision_paused_for_test(gate.clone())
                    .expect("start worker");
            let client = Arc::new(client);
            let cancellation = RequestCancellation::new();
            let caller = Arc::clone(&client);
            let caller_cancellation = cancellation.clone();
            let request = ordinary_request(&gate, address);
            let (result_tx, result_rx) = mpsc::sync_channel(1);
            let sending = thread::spawn(move || {
                let result = caller
                    .reserve_owned(&request.scope)
                    .and_then(|permit| permit.send_controlled(request, &caller_cancellation));
                result_tx.send(result).expect("send controlled result");
            });

            pause.wait_until_arrived();
            match control {
                "revocation" => gate.revoke(),
                "cancellation" => {
                    assert_eq!(
                        cancellation.cancel(),
                        TransactionEvidence::Dormant,
                        "cancellation wins the synchronized start decision"
                    );
                }
                "client-stop" => client.stop.set(),
                _ => unreachable!(),
            }
            pause.release();
            let error = result_rx
                .recv_timeout(HANG_GUARD)
                .unwrap_or_else(|error| panic!("{control} did not win ready dispatch: {error}"))
                .expect_err("control must cancel before physical send");
            let expected = match control {
                "revocation" => "revoked",
                "cancellation" => "cancelled",
                "client-stop" => "client stopped",
                _ => unreachable!(),
            };
            assert!(error.contains(expected), "{control}: {error}");
            assert_eq!(cancellation.evidence(), TransactionEvidence::Dormant);
            assert_eq!(
                listener
                    .accept()
                    .expect_err("control winner must not connect")
                    .kind(),
                io::ErrorKind::WouldBlock,
                "{control}"
            );
            sending.join().expect("join controlled sender");
        }
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn translated_dispatch_deadline_wakes_while_transport_is_parked() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind checked peer");
        listener
            .set_nonblocking(true)
            .expect("make checked peer nonblocking");
        let address = listener.local_addr().expect("checked peer address");
        let gate = AuthorizationGate::new();
        let (client, pause) =
            ImpersonateClient::spawn_wire_paused_for_test(gate.clone()).expect("start worker");
        let client = Arc::new(client);
        let mut request = ordinary_request(&gate, address);
        let origin = Instant::now();
        request
            .authorization
            .limit_dispatch_until(Duration::from_millis(150), move || origin.elapsed())
            .expect("install finite dispatch deadline");
        let caller = Arc::clone(&client);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let sending = thread::spawn(move || {
            let result = caller
                .reserve_owned(&request.scope)
                .and_then(|permit| permit.send(request));
            result_tx.send(result).expect("send deadline result");
        });

        pause.wait_until_arrived();
        let error = result_rx
            .recv_timeout(HANG_GUARD)
            .expect("exact deadline must wake without releasing transport")
            .expect_err("deadline must cancel before peer connect");
        assert!(error.contains("dispatch deadline expired"), "{error}");
        assert_eq!(
            listener
                .accept()
                .expect_err("expired request must not connect")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        pause.release();
        sending.join().expect("join deadline sender");
    }

    /// Accepts one connection, reads its request head, writes `head`, then
    /// each of `pieces` `gap` apart; then holds the connection open until
    /// `release` says so (or [`HEAD_BOUND`] passes).
    fn serve_trickle(
        head: &'static [u8],
        pieces: Vec<&'static [u8]>,
        gap: Duration,
    ) -> (SocketAddr, mpsc::SyncSender<()>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let (release, released) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept request");
            read_request_head(&stream, HEAD_BOUND).expect("read request");
            let mut stream = bounded(stream);
            stream.write_all(head).expect("write head");
            for piece in pieces {
                thread::sleep(gap);
                if stream.write_all(piece).is_err() {
                    return;
                }
            }
            let _ = released.recv_timeout(HEAD_BOUND);
        });
        (address, release, server)
    }

    /// bn-10k0i: the authorization's deadline bounds the exchange up to the
    /// response head, not the body. The body trickles in for twice as long
    /// as the authorization lived (the old whole-exchange cap was the
    /// smaller of that deadline and 10 s), and arrives whole.
    #[test]
    fn a_body_streams_past_the_authorization_deadline_and_arrives_whole() {
        let pieces: Vec<&'static [u8]> = vec![b"ab"; 8];
        let (address, release, server) = serve_trickle(
            b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n",
            pieces,
            Duration::from_millis(250),
        );
        let (gate, client) = test_client();
        let scope = credential_scope(address);
        let request = Request {
            authorization: gate
                .authorize_for(Duration::from_secs(1), &scope)
                .expect("authorize request"),
            scope,
            body: Vec::new(),
            alpn: AlpnPolicy::Profile,
            body_idle: TEST_IDLE,
            limits: TEST_LIMITS,
        };
        let started = Instant::now();
        let response = send(&client, request).expect("the head comes before the deadline");
        let body = response
            .body
            .collect_limited(16)
            .expect("the body outlives the authorization deadline");
        assert!(
            started.elapsed() > Duration::from_secs(1),
            "the body arrived after the deadline"
        );
        assert_eq!(body, b"abababababababab");
        let _ = release.send(());
        server.join().expect("join server");
        assert_control_waiters(&client, ControlWaiters::default(), "after the body");
    }

    /// bn-10k0i (review th-31nv3n): a direct reader of a body whose peer
    /// goes silent mid-body is not left waiting: the read ends by the
    /// request's idle bound with that reason, and the request's place and
    /// waits are freed. Over a fixed length, chunked and until-close body.
    #[test]
    fn a_stalled_body_read_ends_by_its_idle_bound() {
        let heads: [&'static [u8]; 3] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npart",
        ];
        for head in heads {
            let (address, release, server) = serve_trickle(head, Vec::new(), Duration::ZERO);
            let (gate, client) = test_client();
            let mut request = ordinary_request(&gate, address);
            request.body_idle = Duration::from_millis(500);
            let response = send(&client, request).expect("response head");
            let (done, read) = mpsc::sync_channel(1);
            thread::spawn(move || {
                let _ = done.send(response.body.collect_limited(100));
            });
            let error = read
                .recv_timeout(HEAD_BOUND)
                .expect("the read ends by its idle bound, not never")
                .expect_err("a stalled body is an error");
            assert!(
                error.contains("the response body stopped for 500 ms"),
                "{error}"
            );
            assert!(
                client.wait_until_idle(HEAD_BOUND),
                "the stalled request is gone"
            );
            let _ = release.send(());
            server.join().expect("join server");
        }
    }

    /// A zero idle bound is refused before anything is sent.
    #[test]
    fn a_zero_body_idle_is_refused_before_dispatch() {
        let (gate, client) = test_client();
        let mut request = ordinary_request(&gate, "127.0.0.1:9".parse().expect("address"));
        request.body_idle = Duration::ZERO;
        let Err(error) = send(&client, request) else {
            panic!("a zero idle bound must be refused");
        };
        assert!(error.contains("idle bound"), "{error}");
    }

    /// bn-10k0i (review th-31nv3n): a body read inside a Tokio task, on a
    /// multi-thread and on a current-thread runtime, neither panics nor
    /// hangs: the blocking read blocks only its thread, and the async read
    /// does not block at all.
    #[test]
    fn a_body_read_inside_a_tokio_task_does_not_panic() {
        let runtimes = [
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("multi-thread runtime"),
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime"),
        ];
        for runtime in runtimes {
            for blocking in [true, false] {
                let (address, server) =
                    serve_one_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
                let (gate, client) = test_client();
                let request = ordinary_request(&gate, address);
                let task = runtime.spawn(async move {
                    let response = send(&client, request)?;
                    if blocking {
                        response.body.collect_limited(2)
                    } else {
                        response.body.collect_limited_async(2).await
                    }
                });
                let body = runtime
                    .block_on(task)
                    .expect("the task does not panic")
                    .expect("the body");
                assert_eq!(body, b"ok", "blocking {blocking}");
                server.join().expect("join server");
            }
        }
    }

    /// bn-10k0i: a cancel, a revocation or the client's stop ends a body
    /// that is still streaming: the reader gets the reason, the request's
    /// place is freed, and nothing is left waiting on the long-lived
    /// signals.
    #[test]
    fn controls_end_a_streaming_body_and_leave_nothing_registered() {
        for control in ["cancellation", "revocation", "client-stop"] {
            let (address, release, server) = serve_trickle(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart",
                Vec::new(),
                Duration::ZERO,
            );
            let (gate, client) = test_client();
            let request = ordinary_request(&gate, address);
            let cancellation = RequestCancellation::new();
            let mut response = client
                .reserve(&request.scope)
                .and_then(|permit| permit.send_controlled(request, &cancellation))
                .expect("response head");
            assert_eq!(
                response.body.recv().expect("first chunk"),
                Some(b"part".to_vec()),
                "{control}"
            );
            assert!(!client.is_idle(), "{control}: the body is streaming");
            match control {
                "cancellation" => {
                    cancellation.cancel();
                }
                "revocation" => gate.revoke(),
                _ => client.stop.set(),
            }
            let error = response.body.recv().expect_err("the control ends the body");
            let expected = match control {
                "cancellation" => "cancelled during the response body",
                "revocation" => "revoked during the response body",
                _ => "stopped during the response body",
            };
            assert!(error.contains(expected), "{control}: {error}");
            assert!(
                client.wait_until_idle(HEAD_BOUND),
                "{control}: nothing is left registered"
            );
            let _ = release.send(());
            server.join().expect("join server");
        }
    }

    #[test]
    fn bounded_collection_refuses_and_cancels_oversized_fixed_length_body() {
        assert_collection_limit_cancels(OversizedFraming::FixedLength);
    }

    #[test]
    fn bounded_collection_refuses_and_cancels_oversized_chunked_body() {
        assert_collection_limit_cancels(OversizedFraming::Chunked);
    }

    #[test]
    fn bounded_collection_refuses_and_cancels_oversized_until_close_body() {
        assert_collection_limit_cancels(OversizedFraming::UntilClose);
    }

    #[test]
    fn response_body_is_chunk_bounded() {
        let body = vec![b'x'; 1024 * 1024 + 1];
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let (address, server) = serve_one_response(response);

        let (gate, client) = test_client();
        let mut response = send(&client, ordinary_request(&gate, address)).expect("response head");
        let mut actual = Vec::new();
        while let Some(chunk) = response.body.recv().expect("stream body") {
            assert!(
                chunk.len() <= MAX_CHUNK_BYTES,
                "chunk was {} bytes",
                chunk.len()
            );
            actual.extend_from_slice(&chunk);
        }
        assert_eq!(actual, body);
        server.join().expect("join server");
    }

    #[test]
    fn dropping_an_owned_dormant_permit_releases_its_place() {
        let (_gate, client) = limited_client(1, 0);
        let scope = ordinary_scope("127.0.0.1:41003".parse().expect("address"));
        let permit = client
            .reserve_owned(&scope)
            .expect("reserve dormant transaction");
        assert!(
            client.reserve(&scope).is_err(),
            "an owned dormant transaction holds its place"
        );
        drop(permit);
        assert!(
            client.reserve(&scope).is_ok(),
            "dropping before dispatch frees the place"
        );
    }

    #[test]
    fn gzip_bomb_stays_encoded() {
        let decoded = vec![0_u8; 1024 * 1024 + 1];
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&decoded).expect("compress body");
        let encoded_body = encoder.finish().expect("finish gzip stream");
        assert!(encoded_body.len() < 1024 * 1024 / 100);

        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            encoded_body.len()
        )
        .into_bytes();
        response.extend_from_slice(&encoded_body);
        let (address, server) = serve_one_response(response);

        let (gate, client) = test_client();
        let actual = send(&client, ordinary_request(&gate, address)).expect("read encoded body");
        assert_eq!(
            actual
                .body
                .collect_limited(encoded_body.len())
                .expect("collect encoded body"),
            encoded_body,
            "automatic decompression must stay off"
        );
        server.join().expect("join server");
    }

    #[test]
    fn every_url_ip_literal_spelling_is_refused_before_it_can_bypass_the_resolver() {
        let gate = AuthorizationGate::new();
        let checked_addr = "203.0.113.10:8080".parse().expect("literal address");
        for name in [
            "127.0.0.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "127.1",
            "127.0.1",
            "[::1]",
            "user@example.test",
            "example.test:443",
        ] {
            let scope = RequestScope {
                profile: BrowserProfile::Firefox(151),
                method: Method::Get,
                framing: BodyFraming::None,
                scheme: "http".to_owned(),
                tls_server_name: name.to_owned(),
                checked_addr,
                host_header: "example.test".to_owned(),
                path_and_query: "/".to_owned(),
                headers: vec![("User-Agent".to_owned(), FIREFOX_UA.to_owned())],
                accept_invalid_certificate: false,
            };
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("an IP-literal or authority URI host must not be authorized");
            assert!(error.contains("DNS"), "{name}: {error}");
        }
    }

    /// bn-1x3zm: one request read whole (its head, then the body its own
    /// framing header names), answered with a bodyless 204.
    fn serve_one_body_request() -> (SocketAddr, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let mut stream = bounded(listener.accept().expect("accept client").0);
            let mut request = Vec::new();
            let mut chunk = vec![0_u8; 64 * 1024];
            let complete = |request: &[u8]| -> bool {
                let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return false;
                };
                let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                let body = &request[end + 4..];
                if head.contains("\r\ntransfer-encoding: chunked") {
                    return body.ends_with(b"0\r\n\r\n");
                }
                let length = head
                    .split("\r\n")
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |value| value.parse::<usize>().expect("length"));
                body.len() >= length
            };
            while !complete(&request) {
                let count = stream.read(&mut chunk).expect("read request");
                assert_ne!(count, 0, "the request ended early");
                request.extend_from_slice(&chunk[..count]);
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("answer");
            request
        });
        (address, server)
    }

    fn body_request(
        gate: &AuthorizationGate,
        address: SocketAddr,
        method: Method,
        framing: (BodyFraming, &str, &str),
        body: &[u8],
    ) -> Request {
        let (framing, name, value) = framing;
        let mut scope = ordinary_scope(address);
        scope.method = method;
        scope.framing = framing;
        scope.headers = vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            (name.to_owned(), value.to_owned()),
            ("Accept".to_owned(), "*/*".to_owned()),
        ];
        Request {
            authorization: authorization(gate, &scope),
            scope,
            body: body.to_vec(),
            alpn: AlpnPolicy::Profile,
            body_idle: TEST_IDLE,
            limits: TEST_LIMITS,
        }
    }

    #[test]
    fn a_body_is_sent_exactly_under_its_own_framing_header_in_place() {
        let (gate, client) = test_client();
        for (method, framing, body, wire_body) in [
            (
                Method::Post,
                (BodyFraming::Length(13), "Content-Length", "13"),
                br#"{"tea":"hot"}"#.as_slice(),
                br#"{"tea":"hot"}"#.to_vec(),
            ),
            (
                Method::Put,
                (BodyFraming::Length(0), "Content-Length", "0"),
                b"".as_slice(),
                Vec::new(),
            ),
            (
                Method::Patch,
                (BodyFraming::Chunked, "Transfer-Encoding", "chunked"),
                b"steep".as_slice(),
                b"5\r\nsteep\r\n0\r\n\r\n".to_vec(),
            ),
            (
                Method::Delete,
                (BodyFraming::Chunked, "Transfer-Encoding", "chunked"),
                b"".as_slice(),
                b"0\r\n\r\n".to_vec(),
            ),
            (
                Method::Options,
                (BodyFraming::Length(5), "Content-Length", "5"),
                b"steep".as_slice(),
                b"steep".to_vec(),
            ),
            (
                Method::Options,
                (BodyFraming::Chunked, "Transfer-Encoding", "chunked"),
                b"steep".as_slice(),
                b"5\r\nsteep\r\n0\r\n\r\n".to_vec(),
            ),
        ] {
            let (address, server) = serve_one_body_request();
            let (_, name, value) = framing;
            let response = send(&client, body_request(&gate, address, method, framing, body))
                .unwrap_or_else(|error| panic!("{method:?}: {error}"));
            assert_eq!(response.status, 204);
            let wire = server.join().expect("server");
            let end = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("head")
                + 4;
            let head = String::from_utf8(wire[..end].to_vec()).expect("ASCII head");
            assert!(
                head.starts_with(&format!("{} / HTTP/1.1\r\n", method.as_str())),
                "{head}"
            );
            assert!(
                head.contains(&format!(
                    "\r\nContent-Type: application/json\r\n{name}: {value}\r\nAccept: */*\r\n"
                )),
                "the framing header keeps its place and spelling: {head}"
            );
            assert_eq!(
                head.to_ascii_lowercase().matches("content-length").count()
                    + head
                        .to_ascii_lowercase()
                        .matches("transfer-encoding")
                        .count(),
                1,
                "exactly one framing header: {head}"
            );
            assert_eq!(wire[end..], wire_body, "{method:?} body");
        }
    }

    #[test]
    fn a_body_or_framing_header_that_does_not_match_the_framing_is_refused_before_connect() {
        let (gate, client) = test_client();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("listener address");
        // A body of the wrong length is refused by the worker.
        let short = body_request(
            &gate,
            address,
            Method::Post,
            (BodyFraming::Length(5), "Content-Length", "5"),
            b"four",
        );
        let error = send(&client, short).expect_err("a short body");
        assert!(
            error.contains("does not match its approved framing"),
            "{error}"
        );
        let mut bodyless = ordinary_request(&gate, address);
        bodyless.body = b"x".to_vec();
        let error = send(&client, bodyless).expect_err("a body without framing");
        assert!(
            error.contains("does not match its approved framing"),
            "{error}"
        );
        // A framing header that is not the approved framing is never approved.
        for (framing, name, value) in [
            (BodyFraming::Length(5), "Content-Length", "6"),
            (BodyFraming::Length(5), "Content-Length", "+5"),
            (BodyFraming::Length(5), "Transfer-Encoding", "chunked"),
            (BodyFraming::Chunked, "Transfer-Encoding", "gzip, chunked"),
            (BodyFraming::None, "content-length", "0"),
            (BodyFraming::None, "Transfer-Encoding", "chunked"),
        ] {
            let mut scope = ordinary_scope(address);
            scope.method = Method::Post;
            scope.framing = framing;
            scope.headers = vec![(name.to_owned(), value.to_owned())];
            let error = gate
                .authorize_for(Duration::from_secs(30), &scope)
                .expect_err("a mismatched framing header");
            assert!(
                error.contains("does not match the approved body framing"),
                "{name}: {value}: {error}"
            );
        }
        let mut twice = ordinary_scope(address);
        twice.method = Method::Post;
        twice.framing = BodyFraming::Length(1);
        twice.headers = vec![
            ("Content-Length".to_owned(), "1".to_owned()),
            ("Content-Length".to_owned(), "1".to_owned()),
        ];
        let error = gate
            .authorize_for(Duration::from_secs(30), &twice)
            .expect_err("two Content-Length fields");
        assert!(
            error.contains("does not match the approved body framing"),
            "{error}"
        );
        // bn-11fnb lets other names repeat; a repeated framing header never.
        twice.framing = BodyFraming::Chunked;
        twice.headers = vec![
            ("Cookie".to_owned(), "a=1".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
            ("Cookie".to_owned(), "b=2".to_owned()),
            ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
        ];
        let error = gate
            .authorize_for(Duration::from_secs(30), &twice)
            .expect_err("two Transfer-Encoding fields");
        assert!(
            error.contains("does not match the approved body framing"),
            "{error}"
        );
        twice.headers.pop();
        gate.authorize_for(Duration::from_secs(30), &twice)
            .expect("repeated Cookie with one framing header");
        assert_eq!(
            listener.accept().expect_err("nothing connected").kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
