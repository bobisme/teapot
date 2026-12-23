//! Per-host clearance ownership and application.
//!
//! A clearance is usable only for its exact canonical host, before its expiry,
//! and while the engine's explicit egress provider reports the same binding
//! evidence on which it was earned. The current configured-route fallback is
//! deliberately process-local: its non-restartable transport generation,
//! checked proxy addresses and backend choice must all match. It does not
//! claim to prove public egress. The provider is
//! deliberately a seam: this module neither infers a public address nor
//! discovers one by making traffic of its own. Until the runtime binds its
//! configured provider, stored clearances fail closed with a stable,
//! credential-free refusal.
//!
//! The manager is shared by every session and job-listener send path. It owns
//! one in-memory snapshot and writes replacements/revocations through the
//! capture writer, so concurrent session use sees the same per-host record.
//! A restart reloads the durable row but gives the fallback provider a new
//! generation, making that row unusable until credentials are earned again.
//!
//! bn-inr9: a site that fingerprints TLS binds a clearance to the `ClientHello`
//! that earned it, ALPN offer included. The record keeps that offer
//! ([`AlpnOffer`], in the `egress-v3` identity). Every send that carries the
//! clearance makes the same offer: a replay hop adopts it, and the relay
//! plans upstream HTTP/2 only when the clearance was earned with `h2`. A
//! send that cannot make the offer refuses with
//! [`ApplyError::AlpnUnavailable`]; a record stored before the offer was
//! recorded is never applied ([`ApplyError::AlpnUnrecorded`]).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};

use teapot_core::flow::{Destination, Headers, Scheme};
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_core::session::{Clearance, ClearanceRecordId, Secret};
use teapot_store::budget::CaptureHandle;
use teapot_store::project::ProjectDir;

use crate::clock::SharedClock;
use crate::upstream::backend::BackendChoice;
use crate::upstream::proxy::UpstreamProxy;

pub use teapot_core::session::{AlpnOffer, EgressIdentity, EgressRoute, TransportGeneration};

pub mod capture;
pub mod jobs;

/// bn-3a87: whether clearance credentials may be earned, kept or sent for
/// this destination. Only HTTPS may.
///
/// Plaintext traffic is never recorded and never carries a clearance.
/// [`Clearances::record`], [`Clearances::apply`], the capture seams and the
/// contained solver all ask this one predicate, so a solve that could not
/// record is refused before its browser starts.
#[must_use]
pub fn transport_allows_clearance(destination: &Destination) -> bool {
    destination.scheme == Scheme::Https
}

/// Supplies effective-egress binding evidence for a destination.
///
/// Implementations either use a fact proved by the selected transport/backend
/// or an honestly opaque, non-restartable transport-instance witness. They
/// must not probe an external IP-reflector service.
pub trait EgressProvider: Send + Sync {
    /// Return the binding identity that an originated request to `host` would
    /// use, or `None` when the backend cannot establish it.
    fn for_host(&self, host: &str) -> Option<EgressIdentity>;
}

/// A deterministic provider used by focused tests and fixed integrations.
#[derive(Debug, Clone)]
pub struct FixedEgress(EgressIdentity);

impl FixedEgress {
    /// Binds explicit effective-egress evidence or an opaque test witness.
    #[must_use]
    pub const fn new(identity: EgressIdentity) -> Self {
        Self(identity)
    }
}

impl EgressProvider for FixedEgress {
    fn for_host(&self, _host: &str) -> Option<EgressIdentity> {
        Some(self.0.clone())
    }
}

#[derive(Debug, Clone)]
enum ConfiguredRoute {
    Direct,
    HttpProxy {
        host: WireHost,
        port: u16,
        addrs: Vec<std::net::SocketAddr>,
    },
}

/// The engine's single source of opaque fallback route identity.
///
/// Every browser capture, job listener and originated replay reaches the same
/// [`Clearances`] manager, which consults this provider for both acquisition
/// and application. The configured proxy comes from the checked start-up
/// object, never from a request, and backend selection comes from the same
/// [`BackendChoice`] used immediately before connection dispatch.
#[derive(Debug)]
pub struct ConfiguredEgress {
    generation: TransportGeneration,
    route: ConfiguredRoute,
    backends: Arc<BackendChoice>,
}

impl ConfiguredEgress {
    /// Builds the provider from the engine's checked route and live backend
    /// selector. `None` means direct egress.
    #[must_use]
    pub fn new(
        generation: TransportGeneration,
        proxy: Option<&UpstreamProxy>,
        backends: Arc<BackendChoice>,
    ) -> Self {
        let route = proxy.map_or(ConfiguredRoute::Direct, |proxy| {
            ConfiguredRoute::HttpProxy {
                host: proxy.host().clone(),
                port: proxy.port(),
                addrs: proxy.addrs().to_vec(),
            }
        });
        Self {
            generation,
            route,
            backends,
        }
    }
}

impl EgressProvider for ConfiguredEgress {
    fn for_host(&self, host: &str) -> Option<EgressIdentity> {
        let host = canonicalize_server_name(host.as_bytes()).ok()?;
        let backend = self.backends.for_host(&host);
        match &self.route {
            ConfiguredRoute::Direct => Some(EgressIdentity::direct(self.generation, backend)),
            ConfiguredRoute::HttpProxy { host, port, addrs } => EgressIdentity::http_proxy_host(
                self.generation,
                host.clone(),
                *port,
                addrs,
                backend,
            )
            .ok(),
        }
    }
}

/// Why an existing clearance could not safely be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// The destination is not a canonicalizable host.
    #[error("the clearance destination is not a valid host")]
    InvalidHost,
    /// Clearance credentials must never be sent without transport security.
    #[error("clearance credentials require an HTTPS destination")]
    InsecureTransport,
    /// No backend has supplied binding evidence for this destination.
    #[error("the request backend did not supply egress binding evidence")]
    EgressUnavailable,
    /// The route would use a different egress from the earning route.
    #[error("the clearance was earned with different egress provenance")]
    EgressMismatch,
    /// A previously applied clearance is no longer active.
    #[error("the previously applied clearance is no longer active")]
    NoLongerActive,
    /// A bound listener's final destination differs from the one for which
    /// an active clearance exists.
    #[error("the request destination changed after clearance eligibility was established")]
    DestinationChanged,
    /// bn-inr9: the record was stored before teapot recorded the TLS ALPN
    /// offer it was earned with. The offer cannot be inferred, so the record
    /// is never applied.
    #[error(
        "the clearance was stored before teapot recorded the TLS ALPN offer it was earned with; drop it and earn it again"
    )]
    AlpnUnrecorded,
    /// bn-inr9: this send cannot make the TLS ALPN offer the clearance was
    /// earned with. A site that binds the clearance to the `ClientHello` would
    /// reject it, so the request is refused before anything is sent.
    #[error(
        "the clearance was earned with the TLS ALPN offer {earned}, but {reason}; the request was not sent"
    )]
    AlpnUnavailable {
        /// The recorded offer.
        earned: AlpnOffer,
        /// Why this send path cannot make it; fixed text, never a value.
        reason: &'static str,
    },
}

impl ApplyError {
    /// Stable refusal code for structured command errors.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidHost => "clearance-host",
            Self::InsecureTransport => "clearance-insecure-transport",
            Self::EgressUnavailable => "clearance-egress-unavailable",
            Self::EgressMismatch => "clearance-egress-mismatch",
            Self::NoLongerActive => "clearance-no-longer-active",
            Self::DestinationChanged => "clearance-destination-changed",
            Self::AlpnUnrecorded => "clearance-alpn-unrecorded",
            Self::AlpnUnavailable { .. } => "clearance-alpn-unavailable",
        }
    }
}

/// Credential material observed on an earning browser or job-listener flow.
///
/// There is intentionally no host or route field: those come from the
/// admitted destination and the engine's provider, so request input cannot
/// spoof durable clearance provenance. The ALPN offer is a fact of the
/// earning upstream connection, supplied by the relay, never by the request.
#[derive(Clone, PartialEq, Eq)]
pub struct CapturedClearance {
    /// Clearance cookies keyed by name.
    pub cookies: BTreeMap<String, Secret>,
    /// Browser User-Agent that earned the cookies.
    pub user_agent: Secret,
    /// Matching `Sec-CH-UA` fields.
    pub client_hints: BTreeMap<String, Secret>,
    /// Acquisition time.
    pub earned_at: time::OffsetDateTime,
    /// Earliest known credential expiry.
    pub expires_at: Option<time::OffsetDateTime>,
    /// bn-inr9: the TLS ALPN offer of the upstream connection that carried
    /// the earning request. Every later send of the clearance makes it.
    pub alpn: AlpnOffer,
}

impl fmt::Debug for CapturedClearance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedClearance")
            .field("cookies", &self.cookies.len())
            .field("client_hints", &self.client_hints.len())
            .field("earned_at", &self.earned_at)
            .field("expires_at", &self.expires_at)
            .field("alpn", &self.alpn)
            .finish_non_exhaustive()
    }
}

/// Why newly observed credentials could not be bound and recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// The observed destination is not a canonicalizable host.
    #[error("the clearance destination is not a valid host")]
    InvalidHost,
    /// Credentials observed on plaintext traffic are not retained.
    #[error("clearance credentials require an HTTPS destination")]
    InsecureTransport,
    /// The active route/backend has no binding identity.
    #[error("the request backend did not supply egress binding evidence")]
    EgressUnavailable,
    /// The operating system could not create a new record identity.
    #[error("a fresh clearance record identity could not be created")]
    Random,
    /// The durable record could not be replaced.
    #[error(transparent)]
    Mutation(#[from] MutationError),
}

impl RecordError {
    /// Stable refusal code for capture and job-solver diagnostics.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidHost => "clearance-host",
            Self::InsecureTransport => "clearance-insecure-transport",
            Self::EgressUnavailable => "clearance-egress-unavailable",
            Self::Random => "clearance-random",
            Self::Mutation(error) => match error {
                MutationError::Unavailable => "clearance-writer-unavailable",
                MutationError::Store => "clearance-store",
            },
        }
    }
}

/// Non-secret evidence returned after acquisition is durably recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    record_id: ClearanceRecordId,
    host: String,
    egress: EgressIdentity,
}

impl Recorded {
    /// Non-secret identity of the exact durable credential record.
    #[must_use]
    pub const fn record_id(&self) -> ClearanceRecordId {
        self.record_id
    }

    /// Canonical exact host whose credentials were recorded.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Canonical, non-secret binding evidence suitable for an
    /// audit record.
    #[must_use]
    pub const fn egress(&self) -> &EgressIdentity {
        &self.egress
    }
}

/// A successful application. It contains only the non-secret exact record,
/// canonical host and verified egress identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    record_id: ClearanceRecordId,
    host: String,
    egress: EgressIdentity,
    alpn: AlpnOffer,
    expires_at: Option<time::OffsetDateTime>,
}

/// A complete non-secret authorization for credentials already serialized
/// into one prepared request. The manager is retained so the wire owner can
/// validate the exact record, host and provider at the emission boundary.
#[doc(hidden)]
#[derive(Clone)]
pub struct EmissionAuthorization {
    manager: Clearances,
    destination: Destination,
    applied: Applied,
}

impl fmt::Debug for EmissionAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmissionAuthorization")
            .field("applied", &self.applied)
            .finish_non_exhaustive()
    }
}

impl PartialEq for EmissionAuthorization {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.manager.inner, &other.manager.inner)
            && self.destination == other.destination
            && self.applied == other.applied
    }
}

impl Eq for EmissionAuthorization {}

impl EmissionAuthorization {
    /// Bind one application to the manager that supplied its credential
    /// bytes and to the exact destination those bytes name.
    #[must_use]
    pub(crate) const fn new(
        manager: Clearances,
        destination: Destination,
        applied: Applied,
    ) -> Self {
        Self {
            manager,
            destination,
            applied,
        }
    }

    /// Egress evidence used to constrain connector selection before a lease
    /// is needed.
    #[must_use]
    pub(crate) const fn egress(&self) -> &EgressIdentity {
        self.applied.egress()
    }

    /// bn-inr9: the TLS ALPN offer the wire owner must make.
    #[must_use]
    pub(crate) const fn alpn(&self) -> AlpnOffer {
        self.applied.alpn()
    }

    /// Acquire an exact-record lease at the actual wire boundary, for a
    /// connection whose `ClientHello` made the ALPN offer `wire`
    /// ([`Clearances::acquire_emission`]).
    pub(crate) fn acquire(&self, wire: Option<AlpnOffer>) -> Result<EmissionLease, ApplyError> {
        self.manager
            .acquire_emission(&self.destination, &self.applied, wire)
    }
}

#[derive(Debug, Default)]
struct EmissionState {
    readers: usize,
    writer: bool,
    waiting_writers: usize,
    #[cfg_attr(
        not(feature = "impersonate"),
        allow(dead_code, reason = "only an impersonated request is told")
    )]
    next_id: u64,
    /// bn-26unk: the readers to tell that a writer waits for them.
    told: Vec<(u64, GiveWay)>,
}

/// bn-26unk: tells the holder of a lease that a change waits for it. Must
/// not block.
#[derive(Clone)]
pub(crate) struct GiveWay(pub(crate) Arc<dyn Fn() + Send + Sync>);

impl fmt::Debug for GiveWay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GiveWay")
    }
}

/// Writer-preferring lifecycle barrier shared by clearance records, their
/// provider and live backend selection. Readers never wait: a queued mutation
/// wins and the request fails closed before emitting credentials.
#[derive(Debug, Default)]
pub(crate) struct EmissionBarrier {
    state: Mutex<EmissionState>,
    changed: Condvar,
}

impl EmissionBarrier {
    fn try_read(self: &Arc<Self>) -> Option<EmissionRead> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.writer || state.waiting_writers != 0 {
            return None;
        }
        state.readers += 1;
        drop(state);
        Some(EmissionRead {
            barrier: Arc::clone(self),
            told: None,
        })
    }

    pub(crate) fn write(self: &Arc<Self>) -> EmissionWrite {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.waiting_writers += 1;
        let told: Vec<_> = state.told.iter().map(|(_, tell)| tell.clone()).collect();
        if !told.is_empty() {
            // Outside the lock: a request that ends drops its lease.
            drop(state);
            for GiveWay(tell) in told {
                tell();
            }
            state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        }
        while state.writer || state.readers != 0 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.waiting_writers -= 1;
        state.writer = true;
        drop(state);
        EmissionWrite {
            barrier: Arc::clone(self),
        }
    }
}

struct EmissionRead {
    barrier: Arc<EmissionBarrier>,
    told: Option<u64>,
}

#[cfg(feature = "impersonate")]
impl EmissionRead {
    fn give_way(&mut self, tell: &GiveWay) {
        if self.told.is_some() {
            return;
        }
        let mut state = self
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let id = state.next_id;
        state.next_id += 1;
        state.told.push((id, tell.clone()));
        let waits = state.waiting_writers != 0;
        drop(state);
        self.told = Some(id);
        if waits {
            (tell.0)();
        }
    }
}

impl Drop for EmissionRead {
    fn drop(&mut self) {
        let mut state = self
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.readers = state.readers.saturating_sub(1);
        if let Some(id) = self.told {
            state.told.retain(|(told, _)| *told != id);
        }
        let drained = state.readers == 0;
        drop(state);
        if drained {
            self.barrier.changed.notify_all();
        }
    }
}

pub(crate) struct EmissionWrite {
    barrier: Arc<EmissionBarrier>,
}

impl Drop for EmissionWrite {
    fn drop(&mut self) {
        let mut state = self
            .barrier
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.writer = false;
        drop(state);
        self.barrier.changed.notify_all();
    }
}

/// A validated exact clearance held only while credential-bearing request
/// bytes cross their protocol's emission boundary. Cancellation drops it.
pub struct EmissionLease {
    #[cfg_attr(
        not(feature = "impersonate"),
        allow(dead_code, reason = "held for its Drop")
    )]
    read: EmissionRead,
    manager: Clearances,
    destination: Destination,
    applied: Applied,
}

impl fmt::Debug for EmissionLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmissionLease").finish_non_exhaustive()
    }
}

impl EmissionLease {
    /// Revalidate the exact row/provider/backend snapshot and its clock-based
    /// expiry while the mutation-excluding read side is still held.
    pub(crate) fn revalidate(&self) -> Result<(), ApplyError> {
        self.manager
            .validate_applied(&self.destination, &self.applied)
            .map(|_| ())
    }

    /// [`Self::revalidate`], for bytes about to go out on a connection whose
    /// hello made the ALPN offer `wire` (bn-inr9).
    pub(crate) fn revalidate_on(&self, wire: Option<AlpnOffer>) -> Result<(), ApplyError> {
        self.applied.check_wire(wire)?;
        self.revalidate()
    }

    /// bn-26unk: calls `tell` once a change waits for this lease. Only the
    /// first call counts.
    #[cfg(feature = "impersonate")]
    pub(crate) fn give_way(&mut self, tell: &GiveWay) {
        self.read.give_way(tell);
    }

    /// Deadline carried by the exact record. A held race gives every member's
    /// deadline to the rendezvous for one atomic all-or-none release check.
    pub(crate) const fn expires_at(&self) -> Option<time::OffsetDateTime> {
        self.applied.expires_at
    }
}

impl Applied {
    /// Non-secret identity of the exact credential record serialized into
    /// this request.
    #[must_use]
    pub const fn record_id(&self) -> ClearanceRecordId {
        self.record_id
    }

    /// Canonical exact host whose clearance was applied.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Verified provenance that matched the durable record, with the ALPN
    /// offer the record was earned with.
    #[must_use]
    pub const fn egress(&self) -> &EgressIdentity {
        &self.egress
    }

    /// bn-inr9: the TLS ALPN offer the clearance was earned with. A send
    /// that carries the clearance must make exactly this offer, or refuse
    /// with [`ApplyError::AlpnUnavailable`].
    #[must_use]
    pub const fn alpn(&self) -> AlpnOffer {
        self.alpn
    }

    /// bn-inr9: `wire`, the offer the connection's hello actually made, is
    /// the recorded one.
    ///
    /// # Errors
    ///
    /// [`ApplyError::AlpnUnavailable`] when it is not, or when the
    /// connection made no offer (no TLS).
    pub fn check_wire(&self, wire: Option<AlpnOffer>) -> Result<(), ApplyError> {
        match wire {
            Some(wire) if wire == self.alpn => Ok(()),
            Some(_) => Err(ApplyError::AlpnUnavailable {
                earned: self.alpn,
                reason: "the connection's TLS hello made another ALPN offer",
            }),
            None => Err(ApplyError::AlpnUnavailable {
                earned: self.alpn,
                reason: "the connection made no TLS ALPN offer",
            }),
        }
    }
}

#[derive(Clone)]
struct Persistence {
    capture: CaptureHandle,
}

impl Persistence {
    fn replace(&self, clearance: Clearance) -> Result<Clearance, MutationError> {
        self.capture
            .run_on_writer_to_completion(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::clearances::replace(conn, clearance),
                )
            })
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Store)
    }

    fn revoke(&self, host: String) -> Result<bool, MutationError> {
        self.capture
            .run_on_writer_to_completion(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::clearances::revoke(conn, &host),
                )
            })
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Store)
    }

    fn revoke_record(
        &self,
        host: String,
        record_id: ClearanceRecordId,
    ) -> Result<bool, MutationError> {
        self.capture
            .run_on_writer_to_completion(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::clearances::revoke_record(conn, &host, record_id),
                )
            })
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Store)
    }
}

/// A replacement or revocation could not be committed.
///
/// Messages intentionally omit the underlying row and SQLite text. Callers
/// can report these without risking credential disclosure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MutationError {
    /// The capture writer is not running.
    #[error("the clearance writer is unavailable")]
    Unavailable,
    /// The record was invalid or SQLite refused the operation.
    #[error("the clearance store refused the operation")]
    Store,
}

struct Inner {
    records: RwLock<BTreeMap<String, Clearance>>,
    provider: RwLock<Option<Arc<dyn EgressProvider>>>,
    mutation: Mutex<()>,
    emission: Arc<EmissionBarrier>,
    persistence: Option<Persistence>,
    clock: SharedClock,
}

/// Project-wide clearance manager shared by all originated send paths.
#[derive(Clone)]
pub struct Clearances {
    inner: Arc<Inner>,
}

impl fmt::Debug for Clearances {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Clearances")
            .field("active", &self.count())
            .field("egress_provider", &self.has_egress_provider())
            .finish_non_exhaustive()
    }
}

impl Clearances {
    fn from_records(
        records: impl IntoIterator<Item = Clearance>,
        persistence: Option<Persistence>,
        clock: SharedClock,
    ) -> Self {
        let records = records
            .into_iter()
            .map(|record| (record.host.clone(), record))
            .collect();
        Self {
            inner: Arc::new(Inner {
                records: RwLock::new(records),
                provider: RwLock::new(None),
                mutation: Mutex::new(()),
                emission: Arc::new(EmissionBarrier::default()),
                persistence,
                clock,
            }),
        }
    }

    /// Empty in-memory manager, chiefly for deterministic engine tests.
    #[must_use]
    pub fn memory(clock: SharedClock) -> Self {
        Self::from_records([], None, clock)
    }

    /// Replace the provider with a backend's explicit egress source.
    pub fn bind_egress_provider(&self, provider: Arc<dyn EgressProvider>) {
        let _emission = self.inner.emission.write();
        let _mutation = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *self
            .inner
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(provider);
    }

    /// Bind the runtime's configured provider and link its mutable backend
    /// selector to the same emission barrier. Runtime backend overrides then
    /// serialize with credential-bearing writes instead of changing between
    /// exact validation and emission.
    pub fn bind_configured_egress(&self, provider: ConfiguredEgress) {
        provider
            .backends
            .bind_clearance_barrier(&self.inner.emission);
        self.bind_egress_provider(Arc::new(provider));
    }

    /// Remove the provider. Existing credentials remain stored but fail
    /// closed until another backend establishes an egress source.
    pub fn unbind_egress_provider(&self) {
        let _emission = self.inner.emission.write();
        let _mutation = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *self
            .inner
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Whether a transport/backend has supplied an egress source.
    #[must_use]
    pub fn has_egress_provider(&self) -> bool {
        self.inner
            .provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Binds observed browser/job credentials to the active provider and
    /// atomically persists and publishes the replacement.
    ///
    /// The exact destination supplies the host and the manager supplies the
    /// egress identity. Neither is accepted from a cookie, header or command
    /// argument. Failed validation or persistence leaves the old in-memory
    /// record intact.
    ///
    /// # Errors
    ///
    /// [`RecordError`] when the destination/provider is unusable or durable
    /// replacement fails.
    pub fn record(
        &self,
        destination: &Destination,
        captured: CapturedClearance,
    ) -> Result<Recorded, RecordError> {
        let host = teapot_store::clearances::canonical_host(&destination.host)
            .map_err(|_| RecordError::InvalidHost)?;
        if !transport_allows_clearance(destination) {
            return Err(RecordError::InsecureTransport);
        }
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| RecordError::Random)?;
        let record_id = ClearanceRecordId::from_bytes(nonce);
        let _emission = self.inner.emission.write();
        let _mutation = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let provider = self
            .inner
            .provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(RecordError::EgressUnavailable)?;
        let egress = provider
            .for_host(&host)
            .ok_or(RecordError::EgressUnavailable)?
            .with_alpn(captured.alpn);
        self.publish_bound(Clearance {
            record_id,
            host: host.clone(),
            cookies: captured.cookies,
            user_agent: captured.user_agent,
            client_hints: captured.client_hints,
            earned_at: captured.earned_at,
            expires_at: captured.expires_at,
            egress: egress.clone(),
        })?;
        Ok(Recorded {
            record_id,
            host,
            egress,
        })
    }

    #[cfg(test)]
    fn replace_bound(&self, clearance: Clearance) -> Result<(), MutationError> {
        let _emission = self.inner.emission.write();
        let _guard = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.publish_bound(clearance)
    }

    /// Persist and publish while the caller owns both mutation barriers.
    fn publish_bound(&self, clearance: Clearance) -> Result<(), MutationError> {
        let clearance = match &self.inner.persistence {
            Some(persistence) => persistence.replace(clearance)?,
            None => {
                teapot_store::clearances::normalize(clearance).map_err(|_| MutationError::Store)?
            }
        };
        self.inner
            .records
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(clearance.host.clone(), clearance);
        Ok(())
    }

    /// Atomically revoke an exact host from durable and in-memory state.
    ///
    /// # Errors
    ///
    /// [`MutationError`] when the host is invalid or durable revocation fails.
    pub fn revoke(&self, host: &str) -> Result<bool, MutationError> {
        let host =
            teapot_store::clearances::canonical_host(host).map_err(|_| MutationError::Store)?;
        let _emission = self.inner.emission.write();
        let _guard = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(persistence) = &self.inner.persistence {
            persistence.revoke(host.clone())?;
        }
        Ok(self
            .inner
            .records
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&host)
            .is_some())
    }

    /// Revoke only the exact record emitted by a solve. Replacement and
    /// revocation share the manager's mutation barrier, so a newer operator
    /// or concurrent credential can never be deleted by an older retry.
    ///
    /// # Errors
    ///
    /// [`MutationError`] when the host is invalid or durable mutation fails.
    pub fn revoke_record(
        &self,
        host: &str,
        record_id: ClearanceRecordId,
    ) -> Result<bool, MutationError> {
        let host =
            teapot_store::clearances::canonical_host(host).map_err(|_| MutationError::Store)?;
        let _emission = self.inner.emission.write();
        let _guard = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let is_current = self
            .inner
            .records
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&host)
            .is_some_and(|record| record.record_id == record_id);
        if !is_current {
            return Ok(false);
        }
        if let Some(persistence) = &self.inner.persistence
            && !persistence.revoke_record(host.clone(), record_id)?
        {
            return Ok(false);
        }
        let mut records = self
            .inner
            .records
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let removed = if records
            .get(&host)
            .is_some_and(|record| record.record_id == record_id)
        {
            records.remove(&host);
            true
        } else {
            false
        };
        drop(records);
        Ok(removed)
    }

    /// Non-secret, non-expired exact hosts, for `sessions show`.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        let now = self.inner.clock.now_utc();
        self.inner
            .records
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|record| record.expires_at.is_none_or(|expires| expires > now))
            .map(|record| record.host.clone())
            .collect()
    }

    /// Number of non-expired records. Credentials are not read.
    #[must_use]
    pub fn count(&self) -> u64 {
        u64::try_from(self.hosts().len()).unwrap_or(u64::MAX)
    }

    /// Whether a non-expired record exists for this exact destination host.
    ///
    /// This reads no credential values and does not consult egress. The
    /// bound-listener finalizer uses it only to make a route edit fail closed
    /// instead of silently converting a clearance-bearing job request into a
    /// send to another host.
    #[must_use]
    pub fn is_candidate(&self, destination: &Destination) -> bool {
        let Ok(host) = teapot_store::clearances::canonical_host(&destination.host) else {
            return false;
        };
        self.inner
            .records
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&host)
            .is_some_and(|record| {
                record
                    .expires_at
                    .is_none_or(|expires| expires > self.inner.clock.now_utc())
            })
    }

    /// Applies a record to headers when HTTPS, exact host, time and egress
    /// match.
    ///
    /// `Ok(None)` means no non-expired record exists for this exact host.
    /// Egress absence/mismatch is an explicit refusal and does not mutate the
    /// headers. Stored identity headers override earlier session edits.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when the destination or current egress identity is
    /// unusable.
    pub fn apply(
        &self,
        destination: &Destination,
        headers: &mut Headers,
    ) -> Result<Option<Applied>, ApplyError> {
        let Some((record, applied)) = self.matching(destination)? else {
            return Ok(None);
        };

        Self::apply_matched(headers, &record);
        Ok(Some(applied))
    }

    /// Apply only `record_id`; replacement refuses rather than substituting
    /// another operator or concurrent credential into a bounded retry.
    pub(crate) fn apply_record(
        &self,
        destination: &Destination,
        record_id: ClearanceRecordId,
        headers: &mut Headers,
    ) -> Result<Option<Applied>, ApplyError> {
        let Some((record, applied)) = self.matching(destination)? else {
            return Err(ApplyError::NoLongerActive);
        };
        if applied.record_id != record_id {
            return Err(ApplyError::NoLongerActive);
        }
        Self::apply_matched(headers, &record);
        Ok(Some(applied))
    }

    fn apply_matched(headers: &mut Headers, record: &Clearance) {
        apply_cookie_header(headers, &record.cookies);
        headers.set(
            b"user-agent",
            record.user_agent.expose_secret().as_bytes().to_vec(),
        );
        for (name, value) in &record.client_hints {
            headers.set(name.as_bytes(), value.expose_secret().as_bytes().to_vec());
        }
    }

    /// Revalidates a clearance that was already placed on a prepared request.
    ///
    /// This is called again at the dispatch seam so `send_prepared`, races,
    /// redirects and delayed jobs cannot carry credentials after a backend,
    /// route, generation, expiry or revocation change.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when the record is gone or the current binding evidence
    /// no longer matches.
    pub fn validate_applied(
        &self,
        destination: &Destination,
        expected: &Applied,
    ) -> Result<Applied, ApplyError> {
        let current = self
            .matching(destination)?
            .map(|(_, applied)| applied)
            .ok_or(ApplyError::NoLongerActive)?;
        if &current != expected {
            return Err(ApplyError::NoLongerActive);
        }
        Ok(current)
    }

    /// Validate the exact applied record while entering a writer-excluding
    /// request-emission interval. A queued mutation wins: acquisition refuses
    /// rather than blocking an async wire owner. Once returned, replacement,
    /// revocation, provider rebinding and linked backend changes wait until
    /// this lease is dropped. Time does not: callers revalidate the lease at
    /// their irreversible write seam, and held groups additionally submit the
    /// carried expiry deadline to their atomic release decision.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when a mutation already owns or is waiting for the
    /// boundary, or the exact record/provider binding is no longer active.
    pub fn acquire_emission(
        &self,
        destination: &Destination,
        expected: &Applied,
        wire: Option<AlpnOffer>,
    ) -> Result<EmissionLease, ApplyError> {
        // bn-inr9: the final guard. Every wire owner (relay, replay, job,
        // retry, HTTP/2) holds this lease while credential-bearing bytes go
        // out, so no path emits them on a connection whose hello made
        // another ALPN offer than the one the clearance was earned with.
        expected.check_wire(wire)?;
        let read = self
            .inner
            .emission
            .try_read()
            .ok_or(ApplyError::NoLongerActive)?;
        self.validate_applied(destination, expected)?;
        Ok(EmissionLease {
            read,
            manager: self.clone(),
            destination: destination.clone(),
            applied: expected.clone(),
        })
    }

    /// Test-only synchronization witness for deterministic wire-race labs.
    /// It reveals only whether a mutation has queued, never record contents.
    #[doc(hidden)]
    #[must_use]
    pub fn emission_writer_waiting_for_test(&self) -> bool {
        self.inner
            .emission
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiting_writers
            != 0
    }

    fn matching(
        &self,
        destination: &Destination,
    ) -> Result<Option<(Clearance, Applied)>, ApplyError> {
        let host = teapot_store::clearances::canonical_host(&destination.host)
            .map_err(|_| ApplyError::InvalidHost)?;
        // Keep the row and provider bindings stable while constructing the
        // application snapshot. Replacement/revocation and provider rebinding
        // cannot interleave this comparison into a mixed A-row/B-provider
        // result. The wire owner later acquires an emission lease and checks
        // this exact snapshot under the same mutation barrier, covering
        // changes that happen during resolution or dialing.
        let mutation_guard = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let provider_guard = self
            .inner
            .provider
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let records_guard = self
            .inner
            .records
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(record) = records_guard.get(&host) else {
            return Ok(None);
        };
        if record
            .expires_at
            .is_some_and(|expires| expires <= self.inner.clock.now_utc())
        {
            return Ok(None);
        }
        if !transport_allows_clearance(destination) {
            return Err(ApplyError::InsecureTransport);
        }
        // bn-inr9: an old record has no offer. It never matches any send:
        // a guessed offer could burn the clearance on a fingerprinting site.
        let alpn = record.egress.alpn().ok_or(ApplyError::AlpnUnrecorded)?;
        let provider = provider_guard
            .as_ref()
            .ok_or(ApplyError::EgressUnavailable)?;
        let actual = provider
            .for_host(&host)
            .ok_or(ApplyError::EgressUnavailable)?;
        if !actual.same_route(&record.egress) {
            return Err(ApplyError::EgressMismatch);
        }

        let record_id = record.record_id;
        let record = record.clone();
        let expires_at = record.expires_at;
        drop(records_guard);
        drop(provider_guard);
        drop(mutation_guard);
        let egress = record.egress.clone();
        Ok(Some((
            record,
            Applied {
                record_id,
                host,
                egress,
                alpn,
                expires_at,
            },
        )))
    }
}

fn apply_cookie_header(headers: &mut Headers, clearance: &BTreeMap<String, Secret>) {
    let mut cookies = Vec::<(String, String)>::new();
    for value in headers.get_all(b"cookie") {
        for part in value.split(|byte| *byte == b';') {
            let part = part
                .iter()
                .copied()
                .skip_while(u8::is_ascii_whitespace)
                .collect::<Vec<_>>();
            let Some(split) = part.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(&part[..split]) else {
                continue;
            };
            let Ok(value) = std::str::from_utf8(&part[split + 1..]) else {
                continue;
            };
            if !name.is_empty() && !clearance.contains_key(name) {
                cookies.push((name.to_owned(), value.to_owned()));
            }
        }
    }
    cookies.extend(
        clearance
            .iter()
            .map(|(name, value)| (name.clone(), value.expose_secret().to_owned())),
    );
    let value = cookies
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    headers.set(b"cookie", value.into_bytes());
}

/// Loads, garbage-collects and owns the project's clearance records.
///
/// No egress provider is guessed here. The selected backend must call
/// [`Clearances::bind_egress_provider`]; until then matching records refuse.
#[must_use]
pub fn start(project: &ProjectDir, capture: CaptureHandle, clock: SharedClock) -> Clearances {
    let now = clock.now_utc();
    match capture.run_on_writer_to_completion(move |conn, _, _, _| {
        teapot_store::writer::WriterJobOutcome::no_flow_change(
            teapot_store::clearances::gc_expired(conn, now),
        )
    }) {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "expired clearances could not be collected");
        }
        Err(error) => {
            tracing::warn!(error = %error, "clearance expiry collection could not reach the writer");
        }
    }
    let records = match teapot_store::open::open_read(project)
        .map_err(|error| error.to_string())
        .and_then(|conn| {
            teapot_store::clearances::load_all(&conn).map_err(|error| error.to_string())
        }) {
        Ok(records) => records,
        Err(error) => {
            tracing::warn!(error = %error, "clearances could not be loaded; applying none");
            Vec::new()
        }
    };
    if !records.is_empty() {
        tracing::warn!(
            count = records.len(),
            "stored clearances are fail-closed until a backend supplies egress binding evidence"
        );
    }
    Clearances::from_records(records, Some(Persistence { capture }), clock)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use teapot_core::flow::Headers;
    use teapot_core::flow::connection::UpstreamBackend;
    use teapot_core::session::{Secret, strip_clearance_identity};

    use super::*;
    use crate::clock::{Clock, SharedClock};

    #[derive(Debug)]
    struct FixedClock(time::OffsetDateTime);

    impl Clock for FixedClock {
        fn now_utc(&self) -> time::OffsetDateTime {
            self.0
        }

        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }

    fn clock(seconds: i64) -> SharedClock {
        Arc::new(FixedClock(
            time::OffsetDateTime::from_unix_timestamp(seconds).expect("time"),
        ))
    }

    #[derive(Debug, Clone)]
    struct MovingClock(Arc<Mutex<time::OffsetDateTime>>);

    impl Clock for MovingClock {
        fn now_utc(&self) -> time::OffsetDateTime {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }

    fn generation(marker: u8) -> TransportGeneration {
        TransportGeneration::parse(&format!("{marker:032x}")).expect("generation")
    }

    fn identity(backend: UpstreamBackend) -> EgressIdentity {
        EgressIdentity::direct(generation(1), backend)
    }

    fn record(host: &str, egress: EgressIdentity, expires: Option<i64>) -> Clearance {
        Clearance {
            record_id: ClearanceRecordId::from_bytes(
                [host.as_bytes().first().copied().unwrap_or_default(); 16],
            ),
            host: host.to_owned(),
            cookies: BTreeMap::from([(
                "cf_clearance".to_owned(),
                Secret::new("credential-marker"),
            )]),
            user_agent: Secret::new("Clearance-Agent/1"),
            client_hints: BTreeMap::from([(
                "Sec-CH-UA".to_owned(),
                Secret::new("\"Browser\";v=\"1\""),
            )]),
            earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("earned"),
            expires_at: expires
                .map(|at| time::OffsetDateTime::from_unix_timestamp(at).expect("expires")),
            egress: egress.with_alpn(AlpnOffer::Http1),
        }
    }

    fn destination(scheme: Scheme, host: &str) -> Destination {
        Destination {
            scheme,
            host: host.to_owned(),
            port: if scheme == Scheme::Https { 443 } else { 80 },
        }
    }

    fn https(host: &str) -> Destination {
        destination(Scheme::Https, host)
    }

    fn captured(marker: &str, expires: Option<i64>) -> CapturedClearance {
        CapturedClearance {
            cookies: BTreeMap::from([(
                "cf_clearance".to_owned(),
                Secret::new(format!("cookie-{marker}")),
            )]),
            user_agent: Secret::new(format!("Agent/{marker}")),
            client_hints: BTreeMap::from([(
                "Sec-CH-UA".to_owned(),
                Secret::new(format!("\"Browser\";v=\"{marker}\"")),
            )]),
            earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("earned"),
            expires_at: expires
                .map(|at| time::OffsetDateTime::from_unix_timestamp(at).expect("expires")),
            alpn: AlpnOffer::Http1,
        }
    }

    #[test]
    fn conditional_revoke_preserves_a_newer_record() {
        let clearances = Clearances::memory(clock(20));
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        let older = clearances
            .record(&https("app.test"), captured("older", None))
            .expect("older record");
        let newer = clearances
            .record(&https("app.test"), captured("newer", None))
            .expect("newer record");

        let mut retry_headers = Headers::new();
        assert_eq!(
            clearances.apply_record(&https("app.test"), older.record_id(), &mut retry_headers,),
            Err(ApplyError::NoLongerActive),
            "a bounded retry never substitutes a newer credential"
        );
        assert!(retry_headers.is_empty());
        assert!(
            !clearances
                .revoke_record(older.host(), older.record_id())
                .expect("conditional revoke")
        );
        let mut headers = Headers::new();
        let applied = clearances
            .apply(&https("app.test"), &mut headers)
            .expect("apply")
            .expect("newer survives");
        assert_eq!(applied.record_id(), newer.record_id());
    }

    #[test]
    fn exact_host_and_expiry_are_enforced() {
        let clearances = Clearances::memory(clock(20));
        clearances
            .replace_bound(record(
                "APP.Example.Test.",
                identity(UpstreamBackend::Native),
                Some(30),
            ))
            .expect("record");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));

        let mut subdomain = Headers::new();
        assert_eq!(
            clearances.apply(&https("sub.app.example.test"), &mut subdomain),
            Ok(None)
        );
        assert!(subdomain.is_empty());

        let mut headers = Headers::new();
        headers.push(b"cookie", b"session=one; cf_clearance=stale");
        headers.push(b"user-agent", b"Old-Agent");
        let applied = clearances
            .apply(&https("app.example.test"), &mut headers)
            .expect("safe")
            .expect("applied");
        assert_eq!(applied.host(), "app.example.test");
        assert_eq!(
            headers.get(b"cookie"),
            Some(&b"session=one; cf_clearance=credential-marker"[..])
        );
        assert_eq!(headers.get(b"user-agent"), Some(&b"Clearance-Agent/1"[..]));

        let expired = Clearances::memory(clock(30));
        expired
            .replace_bound(record(
                "app.example.test",
                identity(UpstreamBackend::Native),
                Some(30),
            ))
            .expect("record");
        expired.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        let mut headers = Headers::new();
        assert_eq!(
            expired.apply(&https("app.example.test"), &mut headers),
            Ok(None)
        );
        assert!(headers.is_empty());
    }

    #[test]
    fn plaintext_refuses_before_any_identity_mutation() {
        let clearances = Clearances::memory(clock(20));
        clearances
            .replace_bound(record(
                "app.example.test",
                identity(UpstreamBackend::Native),
                None,
            ))
            .expect("record");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        let mut headers = Headers::new();
        headers.push("Cookie", "sid=old");
        headers.push("User-Agent", "ordinary-agent");
        let before = headers.clone();

        assert_eq!(
            clearances.apply(&destination(Scheme::Http, "app.example.test"), &mut headers),
            Err(ApplyError::InsecureTransport)
        );
        assert_eq!(headers, before);
    }

    #[test]
    fn revoked_expired_and_restarted_state_cannot_restore_stale_replay_identity() {
        let revoked = Clearances::memory(clock(20));
        revoked
            .replace_bound(record(
                "app.example.test",
                identity(UpstreamBackend::Native),
                None,
            ))
            .expect("record");
        revoked.revoke("app.example.test").expect("revoke");

        let expired = Clearances::memory(clock(30));
        expired
            .replace_bound(record(
                "app.example.test",
                identity(UpstreamBackend::Native),
                Some(30),
            ))
            .expect("record");

        // A restarted engine after GC/revocation has no in-memory record.
        let restarted = Clearances::memory(clock(30));
        for clearances in [&revoked, &expired, &restarted] {
            let mut headers = Headers::new();
            headers.push("Cookie", "cf_clearance=stale-cookie");
            headers.push("User-Agent", "stale-agent");
            headers.push("Sec-CH-UA", "stale-hint");
            headers.push("Accept", "text/plain");
            strip_clearance_identity(&mut headers);

            assert_eq!(
                clearances.apply(&https("app.example.test"), &mut headers),
                Ok(None)
            );
            assert_eq!(headers.get(b"accept"), Some(&b"text/plain"[..]));
            for marker in [b"cookie".as_slice(), b"user-agent", b"sec-ch-ua"] {
                assert!(!headers.contains(marker));
            }
        }
    }

    #[test]
    fn private_suffix_siblings_cannot_receive_clearance_cookies() {
        let clearances = Clearances::memory(clock(20));
        clearances
            .replace_bound(record(
                "alice.github.io",
                identity(UpstreamBackend::Native),
                None,
            ))
            .expect("record");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));

        for host in ["bob.github.io", "github.io", "child.alice.github.io"] {
            let mut headers = Headers::new();
            assert_eq!(
                clearances.apply(&https(host), &mut headers),
                Ok(None),
                "{host}"
            );
            assert!(headers.is_empty(), "{host}");
        }
        let mut exact = Headers::new();
        clearances
            .apply(&https("alice.github.io"), &mut exact)
            .expect("safe")
            .expect("exact record");
        assert_eq!(
            exact.get(b"cookie"),
            Some(&b"cf_clearance=credential-marker"[..])
        );
    }

    #[test]
    fn egress_absence_and_mismatch_refuse_before_mutation_and_redact() {
        let clearances = Clearances::memory(clock(20));
        clearances
            .replace_bound(record("app.test", identity(UpstreamBackend::Native), None))
            .expect("record");
        let mut headers = Headers::new();
        headers.push(b"x-before", b"unchanged");
        let before = headers.clone();
        assert_eq!(
            clearances.apply(&https("app.test"), &mut headers),
            Err(ApplyError::EgressUnavailable)
        );
        assert_eq!(headers, before);

        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Impersonate,
        ))));
        let error = clearances
            .apply(&https("app.test"), &mut headers)
            .expect_err("mismatch");
        assert_eq!(error, ApplyError::EgressMismatch);
        let shown = format!("{error:?} {error}");
        assert!(!shown.contains("egress-v"));
        assert!(!shown.contains("credential-marker"));
        assert_eq!(headers, before);
    }

    /// bn-inr9: a record stored before teapot recorded the ALPN offer
    /// (`egress-v2`) is refused by name on every apply, even where its route
    /// matches, and the request is left as it was. It is not migrated: the
    /// offer it was earned with cannot be known.
    #[test]
    fn a_record_without_an_alpn_offer_is_refused_and_never_guessed() {
        let clearances = Clearances::memory(clock(20));
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        let mut old = record("app.test", identity(UpstreamBackend::Native), None);
        old.egress = format!("egress-v2|{}|direct|native", generation(1))
            .parse()
            .expect("an egress-v2 record still reads");
        assert_eq!(old.egress.alpn(), None);
        let record_id = old.record_id;
        clearances.replace_bound(old).expect("record");

        let mut headers = Headers::new();
        headers.push(b"x-before", b"unchanged");
        let before = headers.clone();
        let error = clearances
            .apply(&https("app.test"), &mut headers)
            .expect_err("no offer, no apply");
        assert_eq!(error, ApplyError::AlpnUnrecorded);
        assert_eq!(error.code(), "clearance-alpn-unrecorded");
        assert!(error.to_string().contains("earn it again"), "{error}");
        assert_eq!(headers, before);
        assert_eq!(
            clearances.apply_record(&https("app.test"), record_id, &mut headers),
            Err(ApplyError::AlpnUnrecorded)
        );
        assert_eq!(headers, before);

        // Earned again, the record carries its offer and applies.
        let recorded = clearances
            .record(&https("app.test"), captured("again", None))
            .expect("earned again");
        assert_eq!(recorded.egress().alpn(), Some(AlpnOffer::Http1));
        let applied = clearances
            .apply(&https("app.test"), &mut headers)
            .expect("apply")
            .expect("record");
        assert_eq!(applied.alpn(), AlpnOffer::Http1);
    }

    #[test]
    fn configured_provider_tracks_direct_proxy_and_live_backend_selection() {
        use crate::upstream::gate_hook::CandidateSource;

        let backends = Arc::new(BackendChoice::default());
        let direct = ConfiguredEgress::new(generation(1), None, Arc::clone(&backends));
        assert_eq!(
            direct.for_host("App.Example.Test."),
            Some(EgressIdentity::direct(
                generation(1),
                UpstreamBackend::Native
            ))
        );

        let app = canonicalize_server_name(b"app.example.test").expect("host");
        backends.set_override(app, Some(UpstreamBackend::Impersonate));
        assert_eq!(
            direct.for_host("app.example.test"),
            Some(EgressIdentity::direct(
                generation(1),
                UpstreamBackend::Impersonate
            ))
        );

        let proxy = UpstreamProxy::new(
            "Proxy.Example.Test",
            3128,
            &["192.0.2.44".parse().expect("address")],
            CandidateSource::System,
            None,
        )
        .expect("checked proxy fixture");
        let proxied = ConfiguredEgress::new(generation(1), Some(&proxy), Arc::clone(&backends));
        assert_eq!(
            proxied.for_host("app.example.test"),
            Some(
                EgressIdentity::http_proxy(
                    generation(1),
                    "proxy.example.test",
                    3128,
                    proxy.addrs(),
                    UpstreamBackend::Impersonate,
                )
                .expect("identity")
            )
        );
        assert_eq!(
            proxied.for_host("other.example.test"),
            Some(
                EgressIdentity::http_proxy(
                    generation(1),
                    "proxy.example.test",
                    3128,
                    proxy.addrs(),
                    UpstreamBackend::Native,
                )
                .expect("identity")
            )
        );

        let changed_addresses = UpstreamProxy::new(
            "proxy.example.test",
            3128,
            &["192.0.2.45".parse().expect("address")],
            CandidateSource::System,
            None,
        )
        .expect("changed checked proxy fixture");
        let changed = ConfiguredEgress::new(
            generation(1),
            Some(&changed_addresses),
            Arc::clone(&backends),
        );
        assert_ne!(
            proxied.for_host("app.example.test"),
            changed.for_host("app.example.test"),
            "checked proxy address configuration is part of the opaque identity"
        );
        let next_generation =
            ConfiguredEgress::new(generation(2), Some(&proxy), Arc::clone(&backends));
        assert_ne!(
            proxied.for_host("app.example.test"),
            next_generation.for_host("app.example.test"),
            "network/transport generation rollover invalidates the identity"
        );
    }

    /// bn-inr9, the final guard: the emission lease every wire owner must
    /// hold before credential-bearing bytes go out is refused for a
    /// connection whose hello made another ALPN offer (or none), and a lease
    /// already held refuses a write on such a connection. A writer that
    /// emits only under the lease therefore writes zero bytes.
    #[test]
    fn the_emission_lease_refuses_a_connection_with_another_alpn_offer() {
        let clearances = Clearances::memory(clock(20));
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        let mut earned = captured("h2", None);
        earned.alpn = AlpnOffer::H2Http1;
        clearances
            .record(&https("app.test"), earned)
            .expect("record");
        let mut headers = Headers::new();
        let applied = clearances
            .apply(&https("app.test"), &mut headers)
            .expect("apply")
            .expect("record");
        let authorization =
            EmissionAuthorization::new(clearances.clone(), https("app.test"), applied);

        // A wire owner: the request bytes go out only under the lease.
        let emit = |wire: Option<AlpnOffer>, out: &mut Vec<u8>| {
            let lease = authorization.acquire(wire)?;
            lease.revalidate_on(wire)?;
            out.extend_from_slice(b"GET / HTTP/1.1\r\nCookie: cf_clearance=cookie-h2\r\n\r\n");
            Ok::<_, ApplyError>(())
        };
        for wire in [Some(AlpnOffer::Http1), None] {
            let mut out = Vec::new();
            let error = emit(wire, &mut out).expect_err("another offer");
            assert_eq!(error.code(), "clearance-alpn-unavailable");
            assert!(error.to_string().contains("h2,http/1.1"), "{error}");
            assert!(out.is_empty(), "zero bytes written");
        }
        // A refusal holds nothing: a mutation goes ahead at once.
        assert!(clearances.revoke("app.test").expect("revoke"));
        clearances
            .record(&https("app.test"), {
                let mut again = captured("h2", None);
                again.alpn = AlpnOffer::H2Http1;
                again
            })
            .expect("record again");
        let applied = clearances
            .apply(&https("app.test"), &mut headers)
            .expect("apply")
            .expect("record");
        let authorization =
            EmissionAuthorization::new(clearances.clone(), https("app.test"), applied);
        let lease = authorization
            .acquire(Some(AlpnOffer::H2Http1))
            .expect("the earned offer");
        assert!(lease.revalidate_on(Some(AlpnOffer::H2Http1)).is_ok());
        assert_eq!(
            lease.revalidate_on(Some(AlpnOffer::Http1)),
            Err(ApplyError::AlpnUnavailable {
                earned: AlpnOffer::H2Http1,
                reason: "the connection's TLS hello made another ALPN offer",
            }),
            "a lease does not carry over to another connection's offer"
        );
    }

    #[test]
    fn emission_lease_serializes_replacement_and_queued_writer_wins_next_boundary() {
        let clearances = Clearances::memory(clock(20));
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        let row_a = clearances
            .record(&https("app.test"), captured("a", None))
            .expect("record A");
        let mut headers = Headers::new();
        let applied_a = clearances
            .apply(&https("app.test"), &mut headers)
            .expect("apply A")
            .expect("A");
        assert_eq!(applied_a.record_id(), row_a.record_id());
        let lease = clearances
            .acquire_emission(&https("app.test"), &applied_a, Some(AlpnOffer::Http1))
            .expect("A emission linearizes first");

        let replace = clearances.clone();
        let writer = std::thread::spawn(move || {
            replace
                .record(&https("app.test"), captured("b", None))
                .expect("record B")
        });
        while clearances
            .inner
            .emission
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiting_writers
            == 0
        {
            std::thread::yield_now();
        }
        assert!(
            matches!(
                clearances.acquire_emission(&https("app.test"), &applied_a, Some(AlpnOffer::Http1)),
                Err(ApplyError::NoLongerActive)
            ),
            "a queued mutation excludes later emission acquisitions"
        );
        assert!(!writer.is_finished(), "replacement waits for A's emission");
        drop(lease);
        let row_b = writer.join().expect("replacement thread");
        assert_ne!(row_a.record_id(), row_b.record_id());
        assert!(
            matches!(
                clearances.acquire_emission(&https("app.test"), &applied_a, Some(AlpnOffer::Http1)),
                Err(ApplyError::NoLongerActive)
            ),
            "committed B cannot authorize A bytes"
        );
        let mut headers = Headers::new();
        let applied_b = clearances
            .apply(&https("app.test"), &mut headers)
            .expect("apply B")
            .expect("B");
        clearances
            .acquire_emission(&https("app.test"), &applied_b, Some(AlpnOffer::Http1))
            .expect("fresh B emits");
    }

    #[test]
    fn emission_lease_revalidation_observes_clock_expiry() {
        let now = Arc::new(Mutex::new(
            time::OffsetDateTime::from_unix_timestamp(20).expect("time"),
        ));
        let clearances = Clearances::memory(Arc::new(MovingClock(Arc::clone(&now))));
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        clearances
            .record(&https("app.test"), captured("a", Some(21)))
            .expect("record A");
        let mut headers = Headers::new();
        let applied = clearances
            .apply(&https("app.test"), &mut headers)
            .expect("apply A")
            .expect("A");
        let lease = clearances
            .acquire_emission(&https("app.test"), &applied, Some(AlpnOffer::Http1))
            .expect("acquire before expiry");
        *now.lock().unwrap_or_else(PoisonError::into_inner) =
            time::OffsetDateTime::from_unix_timestamp(21).expect("expiry");
        assert!(matches!(
            lease.revalidate(),
            Err(ApplyError::NoLongerActive)
        ));
    }

    #[test]
    fn browser_job_and_replay_share_provider_and_request_input_cannot_spoof_it() {
        let clearances = Clearances::memory(clock(20));
        let identity = EgressIdentity::direct(generation(1), UpstreamBackend::Native);
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity.clone())));

        let browser = capture::record(
            &clearances,
            &https("APP.Example.Test."),
            captured("one", None),
        )
        .expect("manual browser capture");
        assert_eq!(browser.host(), "app.example.test");
        assert_eq!(
            browser.egress(),
            &identity.with_alpn(AlpnOffer::Http1),
            "the provider's route and the earning connection's offer"
        );

        let job = jobs::record(
            &clearances,
            &https("app.example.test"),
            captured("two", None),
        )
        .expect("job listener capture");
        assert_eq!(job.egress(), browser.egress());

        let mut replay = Headers::new();
        replay.push("X-Teapot-Egress", "egress-v1|direct|impersonate");
        let applied = clearances
            .apply(&https("app.example.test"), &mut replay)
            .expect("provider decision")
            .expect("current record");
        assert_eq!(applied.egress(), browser.egress());
        assert_eq!(
            replay.get(b"x-teapot-egress"),
            Some(&b"egress-v1|direct|impersonate"[..]),
            "request input is ordinary data, not provider state"
        );
        assert_eq!(replay.get(b"user-agent"), Some(&b"Agent/two"[..]));

        let shown = format!("{browser:?} {:?}", captured("secret-marker", None));
        assert!(shown.contains("Direct"));
        assert!(!shown.contains("cookie-secret-marker"));
        assert!(!shown.contains("Agent/secret-marker"));
    }

    #[test]
    fn route_change_invalidates_persisted_identity_before_headers_change() {
        use crate::upstream::gate_hook::CandidateSource;

        let clearances = Clearances::memory(clock(20));
        let backends = Arc::new(BackendChoice::default());
        clearances.bind_configured_egress(ConfiguredEgress::new(
            generation(1),
            None,
            Arc::clone(&backends),
        ));
        clearances
            .record(&https("app.test"), captured("route", None))
            .expect("direct acquisition");

        let proxy = UpstreamProxy::new(
            "proxy.test",
            3128,
            &["192.0.2.45".parse().expect("address")],
            CandidateSource::Pinned,
            None,
        )
        .expect("proxy");
        clearances.bind_configured_egress(ConfiguredEgress::new(
            generation(1),
            Some(&proxy),
            backends,
        ));
        let mut headers = Headers::new();
        headers.push("Accept", "text/plain");
        let before = headers.clone();
        assert_eq!(
            clearances.apply(&https("app.test"), &mut headers),
            Err(ApplyError::EgressMismatch)
        );
        assert_eq!(headers, before);
    }

    #[test]
    fn concurrent_sessions_share_atomic_replacements() {
        let clearances = Clearances::memory(clock(20));
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
            UpstreamBackend::Native,
        ))));
        let mut threads = Vec::new();
        for marker in 0..4 {
            let clearances = clearances.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let mut value = record("app.test", identity(UpstreamBackend::Native), None);
                    value.user_agent = Secret::new(format!("Agent/{marker}"));
                    clearances.replace_bound(value).expect("replace");
                    let mut headers = Headers::new();
                    clearances
                        .apply(&https("app.test"), &mut headers)
                        .expect("safe")
                        .expect("present");
                    assert!(headers.get(b"user-agent").is_some());
                }
            }));
        }
        for thread in threads {
            thread.join().expect("thread");
        }
        assert_eq!(clearances.count(), 1);
    }
}
