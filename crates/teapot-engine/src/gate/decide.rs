//! Ask `Pass::permits_named` once per distinct canonical wire name; IPv4-mapped
//! addresses asked as IPv4; every answer must allow.
//!
//! Implements `upstream::gate_hook`.
//!
//! # Two check points
//!
//! 1. **Request** ([`Gate::check_request`]), before anything is resolved or
//!    dialled. The request's wire names come from
//!    `teapot_core::names::extract::extract_names`. Any name that cannot be
//!    read, any conflict between names (two `Host` headers that disagree, a
//!    `Host` that differs from the target, the `CONNECT` authority or the
//!    client's server name) and an unreadable request line refuse the request,
//!    whatever the pass says (lead decision on bn-24k/bn-2mk: conflicting
//!    `Host` headers are never forwarded). Then the pass state: no pass with
//!    `pass.required`, a latched stop, and the window at `clock.now_utc()`.
//!    The result is a [`Permit`]: the distinct canonical names, whether an IP
//!    literal is among the sources, the first name written other than in
//!    canonical form (see "Spelling"), and the request's [`Provenance`].
//! 2. **Address** ([`Gate`] as the connector's [`Admit`]): for every candidate
//!    socket address (already canonical: IPv4-mapped IPv6 is IPv4) the gate
//!    asks `Pass::permits_named(&Target { ip, port, protocol: Tcp }, name, now,
//!    Duration::ZERO)` once per distinct wire name (the permit's names plus
//!    the name the target was resolved from), and once with no name when a
//!    source is an IP literal. Every answer must allow; the first refusal is
//!    the answer, with hallpass's code and message verbatim. The allowing
//!    destination's label goes into [`Admission::Allow`], which the pool keys
//!    on.
//!
//! # Spelling (bn-nto, lead decision)
//!
//! The gate judges the canonical form of each name, but teapot never
//! rewrites relayed bytes: the server sees the name as the client wrote it.
//! A server may route `app.example.test.`, `app．example.test` or a Unicode
//! spelling to another virtual host than `app.example.test`. So at the
//! address check, once every question allowed, an address that a
//! destination listing names holds ([`Gate::names_restricted`]) is refused
//! with `name-not-canonical` when any wire name of the request (`Host`, the
//! absolute-form or `CONNECT` authority, either TLS server name) differs from
//! its canonical form by more than ASCII letter case
//! (`teapot_core::names::canonical::spelled_canonically`). The fix names the
//! canonical spelling. Elsewhere (no pass, a destination with no names, an
//! address relayed off-pass) nothing changes. hallpass's own refusals come
//! first: an unlisted name is `name-not-listed` however it is spelled.
//!
//! A TLS server name is ASCII by protocol (RFC 6066) but a client can still
//! send a trailing dot; it is the same rule (refused at the first request
//! inside the tunnel, as every SNI refusal is).
//!
//! An IPv4 address and its IPv4-mapped IPv6 spelling (`192.0.2.20`,
//! `[::ffff:192.0.2.20]`) in two places of one request stay a
//! `host-disagrees` conflict (decided on bn-nto: the safe direction, since a
//! server may read the two spellings differently), although each is asked
//! about as the one IPv4 address.
//!
//! # Two passes (decided 2026-11-19)
//!
//! Every question goes to the pass loaded at start *and* to the latest valid
//! pass the watch read ([`decide`]); both must allow. A narrowing edit
//! therefore applies at the next request and a widening one has no effect
//! until the next start. Until the file changes the two are the same pass and
//! it is asked once.
//!
//! # No pass
//!
//! Plan 1.5 point 3 (recommendation, recorded as the M1 default in 9.5 and
//! the bone): "Running with no pass. [...] allowed, shown as `unbound` [...];
//! `pass.required = true` in the user config makes every traffic-sending
//! command refuse without one." So with no pass every address is admitted
//! (relayed and originated alike, destination `None`), and with
//! `pass.required` every request and every address is refused with
//! `pass-required`. A pass that was named but cannot be loaded at start
//! "permits nothing" (bone approach): everything is refused, relayed traffic
//! included, since without a start pass the gate cannot tell a listed
//! address from an unlisted one.
//!
//! # Relay
//!
//! See `super::relay`. Under `pass.relay = "allow"`, a relayed request to an
//! address that no destination of either pass contains is admitted with
//! destination `None` and counted as `off-pass`; with a pass attached,
//! `Allow { destination: None }` therefore means off-pass. Everything else is
//! checked in full.
//!
//! # Seams
//!
//! - bn-3ad (flow pipeline, unmerged) defines a request-level gate trait of
//!   its own. Whichever of the two lands second adapts it with a one-line impl
//!   over [`Gate::check_request`]; the [`Permit`] it returns is what
//!   `Connector::connect_for` takes.
//! - M2 (bn-ppz): spending for originated traffic goes after a successful
//!   [`Gate::check_request`] with [`Provenance::Originated`]; nothing here
//!   spends.
//! - Every refusal (request or address) increments the engine's
//!   `gate_refusals` health counter (`obs::counters`, bn-1du) once the
//!   engine hands the gate its counters ([`Gate::attach_counters`]), and the
//!   gate's own count by code (`super::status::GateStatus`).
//!
//! Owner: bn-3e1.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use hallpass::time::{Duration, OffsetDateTime};
use hallpass::{Decision, Digest, HostName, LoadedPass, Pass, Protocol, Target, WindowState};
use serde::Serialize;
use teapot_core::names::canonical::{CanonicalName, WireHost};
use teapot_core::names::extract::{Extraction, Finding, NameSource};
use teapot_store::config::pass::Pass as PassConfig;

use super::refusal::{Refusal, RefusalCode};
use super::relay::{Provenance, RelayPolicy};
use crate::clock::SharedClock;
use crate::obs::counters::Counters;
use crate::text::stamp;
use crate::upstream::gate_hook::{Admission, Admit, Candidate};
use crate::upstream::pool::PoolKey;

/// How the gate applies a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GateSettings {
    /// The relay policy in force (already forced to block under
    /// `--enforce`).
    pub relay: RelayPolicy,
    /// `pass.required`: refuse everything when no pass is attached.
    pub required: bool,
}

impl GateSettings {
    /// The settings from `[pass]`, with `enforced` for `--enforce`.
    #[must_use]
    pub fn from_config(config: &PassConfig, enforced: bool) -> Self {
        Self {
            relay: RelayPolicy::effective(config.relay(), enforced),
            required: config.required(),
        }
    }
}

impl Default for GateSettings {
    fn default() -> Self {
        Self {
            relay: RelayPolicy::Allow,
            required: false,
        }
    }
}

/// A request that passed the request-level check. Holding one means
/// [`Gate::check_request`] ran: there is no other constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permit {
    h2_authority: Option<Vec<u8>>,
    names: Vec<CanonicalName>,
    has_address: bool,
    /// The first name written other than in canonical form, with its
    /// source (module docs, "Spelling").
    noncanonical: Option<(NameSource, CanonicalName)>,
    provenance: Provenance,
    /// bn-1wv04: what the scope check passed; `None` for relayed traffic.
    scoped: super::scope::Kept,
}

impl Permit {
    pub(super) fn bind_scope(&mut self, scoped: Option<super::scope::Scoped>) {
        self.scoped = super::scope::Kept(scoped);
    }

    pub(super) const fn scoped(&self) -> Option<&super::scope::Scoped> {
        self.scoped.0.as_ref()
    }

    pub(super) fn bind_h2_authority(&mut self, authority: &[u8]) {
        self.h2_authority = Some(authority.to_vec());
    }

    pub(crate) fn covers_h2_authority(&self, authority: &[u8]) -> bool {
        self.h2_authority.as_deref() == Some(authority)
    }

    /// The distinct canonical wire names, sorted.
    #[must_use]
    pub fn names(&self) -> &[CanonicalName] {
        &self.names
    }

    /// True when some source is an IP literal.
    #[must_use]
    pub const fn has_address(&self) -> bool {
        self.has_address
    }

    /// Relayed or originated.
    #[must_use]
    pub const fn provenance(&self) -> Provenance {
        self.provenance
    }

    /// The first wire name written other than in canonical form by more
    /// than ASCII letter case, as its canonical name: refused on a
    /// destination that lists names (module docs, "Spelling").
    #[must_use]
    pub fn noncanonical(&self) -> Option<&CanonicalName> {
        self.noncanonical.as_ref().map(|(_, name)| name)
    }

    /// The questions the gate asks hallpass for one candidate address of a
    /// target resolved from `target_name` (`None` for an IP literal): each
    /// distinct name once, then "no name" when a source was an IP literal.
    ///
    /// # Errors
    ///
    /// `name-unreadable` when a name does not parse as a hallpass
    /// `HostName` (canonical names always do; this is a defence).
    pub fn questions(
        &self,
        target_name: Option<&CanonicalName>,
    ) -> Result<Vec<Option<HostName>>, Refusal> {
        questions(Some(self), target_name)
    }
}

fn questions(
    permit: Option<&Permit>,
    target_name: Option<&CanonicalName>,
) -> Result<Vec<Option<HostName>>, Refusal> {
    let mut names: Vec<&CanonicalName> = permit.map_or_else(Vec::new, |p| p.names.iter().collect());
    names.extend(target_name);
    names.sort();
    names.dedup();
    let mut out = names
        .into_iter()
        .map(|n| host_name(n).map(Some))
        .collect::<Result<Vec<_>, _>>()?;
    let ask_none = target_name.is_none() || permit.is_some_and(|p| p.has_address) || out.is_empty();
    if ask_none {
        out.push(None);
    }
    Ok(out)
}

fn host_name(name: &CanonicalName) -> Result<HostName, Refusal> {
    name.as_str().parse::<HostName>().map_err(|e| {
        Refusal::new(
            RefusalCode::NameUnreadable,
            format!("the name {name} cannot be asked about: {e}"),
        )
    })
}

/// A latched pass stop (plan 9.5, "Stop and resume").
///
/// Revocation, the end of the window, a pass that became unreadable or
/// invalid, or another approval in the file. Holds until the pass is valid again and `teapot resume`
/// ([`Gate::resume`]) is run; a stop at the end of the window needs a new
/// start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Stop {
    /// Why, as the refusal every bound request now gets.
    pub refusal: Refusal,
    /// When it latched (`2030-01-01T00:00:00Z`).
    pub at: String,
    /// Whether `teapot resume` can lift it.
    pub resumable: bool,
}

/// A newer pass on disk that would widen what the engine allows: ignored
/// until the next start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Waiting {
    /// Its digest.
    pub digest: String,
    /// What would change at the next start.
    pub changes: Vec<String>,
}

pub(super) enum State {
    Unbound,
    /// A pass was named but could not be loaded at start: permits nothing.
    Failed {
        path: PathBuf,
        refusal: Refusal,
    },
    Bound(Bound),
}

pub(super) struct Bound {
    pub(super) start: Arc<super::load::PassSnapshot>,
    pub(super) current: Arc<super::load::PassSnapshot>,
    /// The digest of the file as last read (valid or not).
    pub(super) seen: Digest,
    pub(super) waiting: Option<Waiting>,
    pub(super) stop: Option<Stop>,
    /// What the pass watch has done so far (bn-5kc).
    pub(super) watch: Box<super::watch::WatchLog>,
    /// Log lines, written once the gate's lock is free ([`StateGuard`]).
    pub(super) unsaid: Vec<Line>,
}

/// A log call.
pub(super) type Line = Box<dyn FnOnce() + Send>;

/// The gate's lock. What was decided under it is logged after it is let go,
/// and without waiting for long: a log on a disk that does not answer must
/// not keep the gate, which every request and the engine's end ask.
pub(super) struct StateGuard<'a>(Option<MutexGuard<'a, State>>);

impl std::ops::Deref for StateGuard<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        self.0.as_deref().expect("held until the drop")
    }
}

impl std::ops::DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.0.as_deref_mut().expect("held until the drop")
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        let lines = match self.0.as_deref_mut() {
            Some(State::Bound(bound)) => std::mem::take(&mut bound.unsaid),
            _ => Vec::new(),
        };
        self.0 = None;
        if !lines.is_empty() {
            crate::end_watch::say(move || lines.into_iter().for_each(|line| line()));
        }
    }
}

impl Bound {
    /// Logs `line` once the gate's lock is free.
    pub(super) fn say(&mut self, line: impl FnOnce() + Send + 'static) {
        self.unsaid.push(Box::new(line));
    }

    /// The second pass to ask, when it differs from the start pass.
    fn second(&self) -> Option<&Pass> {
        (self.current.digest != self.start.digest).then_some(&self.current.pass)
    }

    /// Latches `refusal` as a stop unless one is latched already. Returns the
    /// new stop.
    pub(super) fn latch(
        &mut self,
        refusal: Refusal,
        resumable: bool,
        now: OffsetDateTime,
    ) -> Option<Stop> {
        if self.stop.is_some() {
            return None;
        }
        let (code, message) = (refusal.code(), refusal.message.clone());
        self.say(move || tracing::warn!(code, "pass stop: {message}"));
        let stop = Stop {
            refusal,
            at: stamp(now),
            resumable,
        };
        self.stop = Some(stop.clone());
        Some(stop)
    }

    /// Latches revocation or the end of the window of either pass.
    pub(super) fn observe_window(&mut self, now: OffsetDateTime) -> Option<Stop> {
        if self.stop.is_some() {
            return None;
        }
        let found = [&self.start.pass, &self.current.pass]
            .into_iter()
            .find_map(|pass| window_stop(pass, now));
        found.and_then(|(refusal, resumable)| self.latch(refusal, resumable, now))
    }

    /// True when a destination of either pass that holds `addr` (TCP, its
    /// port) lists names.
    fn names_listed(&self, addr: SocketAddr) -> bool {
        let ip = addr.ip().to_canonical();
        [&self.start.pass, &self.current.pass]
            .into_iter()
            .flat_map(|p| p.destinations.iter())
            .any(|d| {
                !d.names.is_empty()
                    && d.protocol == Protocol::Tcp
                    && d.ports.contains(addr.port())
                    && d.network.contains(ip)
            })
    }

    /// True when no destination of either pass contains `ip` and it is not an
    /// IPv6 form carrying IPv4: what `pass.relay = "allow"` may relay
    /// off-pass.
    fn unlisted(&self, ip: IpAddr) -> bool {
        if let IpAddr::V6(v6) = ip
            && carries_ipv4(v6)
        {
            return false;
        }
        ![&self.start.pass, &self.current.pass]
            .into_iter()
            .any(|p| p.destinations.iter().any(|d| d.network.contains(ip)))
    }
}

/// The stop a pass's window calls for at `now`: revocation (resumable once
/// the owner lifts it) or the end of the window (not resumable: a later
/// `valid_until` is ignored until restart).
pub(super) fn window_stop(pass: &Pass, now: OffsetDateTime) -> Option<(Refusal, bool)> {
    let resumable = match pass.window_at(now) {
        WindowState::Revoked { .. } => true,
        WindowState::Expired { .. } => false,
        _ => return None,
    };
    pass.check_window(now, Duration::ZERO)
        .err()
        .map(|r| (Refusal::from_hallpass(&r, None, None), resumable))
}

/// The decision for `target` asked with `name`: allowed only when `start`
/// and `current` both allow, with `start`'s label.
#[must_use]
pub fn decide(
    start: &Pass,
    current: &Pass,
    target: &Target,
    name: Option<&HostName>,
    now: OffsetDateTime,
) -> Decision {
    match decide_both(start, Some(current), target, name, now) {
        Ok(label) => Decision::Allowed { label },
        Err(refusal) => Decision::Refused(refusal),
    }
}

fn decide_both(
    start: &Pass,
    current: Option<&Pass>,
    target: &Target,
    name: Option<&HostName>,
    now: OffsetDateTime,
) -> Result<String, hallpass::Refusal> {
    let label = match start.permits_named(target, name, now, Duration::ZERO) {
        Decision::Allowed { label } => label,
        Decision::Refused(refusal) => return Err(refusal),
    };
    if let Some(current) = current
        && let Decision::Refused(refusal) = current.permits_named(target, name, now, Duration::ZERO)
    {
        return Err(refusal);
    }
    Ok(label)
}

pub(super) struct Inner {
    pub(super) clock: SharedClock,
    pub(super) broker: Option<crate::enforce::broker::Broker>,
    /// A pass inside the project, by the directory the engine holds
    /// ([`Gate::read_through`], bn-1922t).
    pub(super) held: OnceLock<super::load::HeldPass>,
    pub(super) settings: GateSettings,
    pub(super) state: Mutex<State>,
    pub(super) refusals: Mutex<BTreeMap<&'static str, u64>>,
    pub(super) off_pass: AtomicU64,
    pub(super) questions: AtomicU64,
    pub(super) counters: OnceLock<Arc<Counters>>,
    /// Long-lived connections the gate can end (bn-2iq, `super::lease`).
    pub(super) leases: super::lease::LeaseTable,
    /// The scope originated traffic is checked against (bn-1xl,
    /// `super::scope`); empty until the engine loads `[[scope]]`.
    pub(super) scope: super::scope::ScopeSnapshot,
}

/// The hallpass gate. Clone it freely; clones share state.
#[derive(Clone)]
pub struct Gate {
    pub(super) inner: Arc<Inner>,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate")
            .field("settings", &self.inner.settings)
            .finish_non_exhaustive()
    }
}

impl Gate {
    fn with_state(
        state: State,
        settings: GateSettings,
        clock: SharedClock,
        broker: Option<crate::enforce::broker::Broker>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                clock,
                broker,
                held: OnceLock::new(),
                settings,
                state: Mutex::new(state),
                refusals: Mutex::new(BTreeMap::new()),
                off_pass: AtomicU64::new(0),
                questions: AtomicU64::new(0),
                counters: OnceLock::new(),
                leases: super::lease::LeaseTable::default(),
                scope: super::scope::ScopeSnapshot::default(),
            }),
        }
    }

    /// A gate with no pass: `unbound`.
    #[must_use]
    pub fn unbound(settings: GateSettings, clock: SharedClock) -> Self {
        Self::with_state(State::Unbound, settings, clock, None)
    }

    /// A gate bound to `loaded`, the pass read at start.
    #[must_use]
    pub fn bound(loaded: LoadedPass, settings: GateSettings, clock: SharedClock) -> Self {
        Self::bound_snapshot(loaded.into(), settings, clock, None)
    }

    pub(crate) fn bound_snapshot(
        loaded: super::load::PassSnapshot,
        settings: GateSettings,
        clock: SharedClock,
        broker: Option<crate::enforce::broker::Broker>,
    ) -> Self {
        let seen = loaded.digest;
        let start = Arc::new(loaded);
        Self::with_state(
            State::Bound(Bound {
                current: Arc::clone(&start),
                start,
                seen,
                waiting: None,
                stop: None,
                watch: Box::default(),
                unsaid: Vec::new(),
            }),
            settings,
            clock,
            broker,
        )
    }

    /// A gate whose pass at `path` could not be loaded: it permits nothing,
    /// and every refusal is `refusal`.
    #[must_use]
    pub fn failed(
        path: PathBuf,
        refusal: Refusal,
        settings: GateSettings,
        clock: SharedClock,
    ) -> Self {
        Self::with_state(State::Failed { path, refusal }, settings, clock, None)
    }

    /// Counts every refusal in the engine's health counters too. The first
    /// call wins.
    pub fn attach_counters(&self, counters: Arc<Counters>) {
        let _ = self.inner.counters.set(counters);
    }

    pub(crate) fn broker(&self) -> Option<&crate::enforce::broker::Broker> {
        self.inner.broker.as_ref()
    }

    /// The settings.
    #[must_use]
    pub fn settings(&self) -> GateSettings {
        self.inner.settings
    }

    /// True when a pass is attached (loaded or not).
    #[must_use]
    pub fn is_bound(&self) -> bool {
        !matches!(*self.lock(), State::Unbound)
    }

    pub(super) fn lock(&self) -> StateGuard<'_> {
        let state = self.inner.state.lock();
        StateGuard(Some(state.unwrap_or_else(PoisonError::into_inner)))
    }

    pub(super) fn now(&self) -> OffsetDateTime {
        self.inner.clock.now_utc()
    }

    /// Counts a refusal decided outside the gate's own checks: an
    /// intercept edit the scope refused at `intercept queue resume`
    /// (bn-3akz), so `health.gate.refusals` has every refused send.
    #[must_use]
    pub fn count_refusal(&self, refusal: Refusal) -> Refusal {
        self.refuse(refusal)
    }

    /// Counts `refusal` by code and returns it.
    pub(super) fn refuse(&self, refusal: Refusal) -> Refusal {
        if let Some(counters) = self.inner.counters.get() {
            counters.gate_refused();
        }
        *self
            .inner
            .refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(refusal.code())
            .or_insert(0) += 1;
        refusal
    }

    /// Check point 1: the request, before anything is resolved or dialled.
    /// See the module docs.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] the proxy loop answers with a local 403 (or a job
    /// stops with).
    pub fn check_request(
        &self,
        extraction: &Extraction,
        provenance: Provenance,
    ) -> Result<Permit, Refusal> {
        self.request_check(extraction, provenance)
            .map_err(|r| self.refuse(r))
    }

    fn request_check(
        &self,
        extraction: &Extraction,
        provenance: Provenance,
    ) -> Result<Permit, Refusal> {
        let names = names_check(extraction)?;
        let permit = Permit {
            h2_authority: None,
            names,
            has_address: extraction.has_address(),
            noncanonical: extraction
                .noncanonical()
                .next()
                .map(|(source, name)| (source, name.clone())),
            provenance,
            scoped: super::scope::Kept::default(),
        };
        self.state_check(permit, provenance)
    }
}

/// Check point 1 on the request's names alone, without the pass.
///
/// A name that cannot be read, an unreadable request line, names that
/// disagree. Returns the distinct names. A dry run (`flows replay
/// --dry-run`) runs it too, so it reports the refusal the send would give
/// (bn-19hu).
///
/// # Errors
///
/// `name-unreadable`, `request-unreadable` or a `names-conflict` code.
pub fn names_check(extraction: &Extraction) -> Result<Vec<CanonicalName>, Refusal> {
    if let Some((source, error)) = extraction.errors().next() {
        return Err(Refusal::new(
            RefusalCode::NameUnreadable,
            format!(
                "the {} cannot be read ({error}), so it cannot be checked against the pass",
                source.describe()
            ),
        ));
    }
    for finding in &extraction.findings {
        match finding {
            Finding::RequestLineUnreadable => {
                return Err(Refusal::new(
                    RefusalCode::RequestUnreadable,
                    "the request line cannot be read, so its target is unknown",
                ));
            }
            f if f.is_conflict() => {
                return Err(Refusal::new(
                    RefusalCode::NamesConflict(f.code()),
                    conflict_message(f),
                ));
            }
            _ => {}
        }
    }
    let names: Vec<CanonicalName> = extraction.distinct_names().into_iter().cloned().collect();
    for name in &names {
        host_name(name)?;
    }
    Ok(names)
}

impl Gate {
    /// The pass-state half of [`Gate::request_check`].
    fn state_check(&self, permit: Permit, provenance: Provenance) -> Result<Permit, Refusal> {
        let now = self.now();
        let off_pass_possible = self.inner.settings.relay.lets_off_pass(provenance);
        let mut state = self.lock();
        match &mut *state {
            State::Unbound if self.inner.settings.required => Err(pass_required()),
            State::Unbound => Ok(permit),
            State::Failed { refusal, .. } => Err(refusal.clone()),
            State::Bound(bound) => {
                bound.observe_window(now);
                if off_pass_possible {
                    // An unlisted address may still be relayed; the address
                    // check decides.
                    return Ok(permit);
                }
                if let Some(stop) = &bound.stop {
                    return Err(stop.refusal.clone());
                }
                for pass in [Some(&bound.start.pass), bound.second()]
                    .into_iter()
                    .flatten()
                {
                    pass.check_window(now, Duration::ZERO)
                        .map_err(|r| Refusal::from_hallpass(&r, None, None))?;
                }
                Ok(permit)
            }
        }
    }

    /// Check point 2 for one socket address: the destination label that
    /// allows it (`None`: unbound, or relayed off-pass).
    ///
    /// `permit` is the request's (from [`Gate::check_request`]); `None` is
    /// treated as originated traffic carrying only `target_name`.
    ///
    /// # Errors
    ///
    /// The first refusal.
    pub fn check_address(
        &self,
        addr: SocketAddr,
        permit: Option<&Permit>,
        target_name: Option<&CanonicalName>,
    ) -> Result<Option<String>, Refusal> {
        self.address_check(addr, permit, target_name, true)
            .map_err(|r| self.refuse(r))
    }

    /// The same decision as [`Gate::check_address`], on the live state (both
    /// passes, a latched stop), but counted nowhere: no refusal, question or
    /// off-pass count changes. For `teapot pass check` (bn-2sh), which asks
    /// "would this be allowed" and must not show up as traffic.
    ///
    /// # Errors
    ///
    /// The first refusal.
    pub fn probe_address(
        &self,
        addr: SocketAddr,
        permit: Option<&Permit>,
        target_name: Option<&CanonicalName>,
    ) -> Result<Option<String>, Refusal> {
        self.address_check(addr, permit, target_name, false)
    }

    fn address_check(
        &self,
        addr: SocketAddr,
        permit: Option<&Permit>,
        target_name: Option<&CanonicalName>,
        counted: bool,
    ) -> Result<Option<String>, Refusal> {
        self.address_check_then(addr, permit, target_name, counted, std::convert::identity)
    }

    /// Keep the pass fixed from the address decision through one synchronous
    /// action. The action must not wait for I/O or call back into the gate.
    pub(super) fn address_check_then<T>(
        &self,
        addr: SocketAddr,
        permit: Option<&Permit>,
        target_name: Option<&CanonicalName>,
        counted: bool,
        apply: impl FnOnce(Option<String>) -> T,
    ) -> Result<T, Refusal> {
        let provenance = permit.map_or(Provenance::Originated, |p| p.provenance);
        let asks = questions(permit, target_name).map_err(|r| r.at(addr))?;
        let ip = addr.ip().to_canonical();
        let addr = SocketAddr::new(ip, addr.port());
        let now = self.now();
        let mut state = self.lock();
        let admitted = match &mut *state {
            State::Unbound if self.inner.settings.required => Err(pass_required().at(addr)),
            State::Unbound => Ok(None),
            State::Failed { refusal, .. } => Err(refusal.clone().at(addr)),
            State::Bound(bound) => {
                bound.observe_window(now);
                if self.inner.settings.relay.lets_off_pass(provenance) && bound.unlisted(ip) {
                    if counted {
                        self.inner.off_pass.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(apply(None));
                }
                if let Some(stop) = &bound.stop {
                    return Err(stop.refusal.clone().at(addr));
                }
                let target = Target::new(ip, addr.port(), Protocol::Tcp).map_err(|message| {
                    // Port 0 names no service, and no pass lists it.
                    Refusal::from_hallpass(
                        &hallpass::Refusal {
                            code: hallpass::RefusalCode::PortNotListed,
                            message,
                        },
                        Some(addr),
                        None,
                    )
                })?;
                let mut label = None;
                for name in &asks {
                    if counted {
                        self.inner.questions.fetch_add(1, Ordering::Relaxed);
                    }
                    match decide_both(
                        &bound.start.pass,
                        bound.second(),
                        &target,
                        name.as_ref(),
                        now,
                    ) {
                        Ok(l) => {
                            label.get_or_insert(l);
                        }
                        Err(refusal) => {
                            return Err(Refusal::from_hallpass(
                                &refusal,
                                Some(addr),
                                name.as_ref().map(HostName::as_str),
                            ));
                        }
                    }
                }
                if let Some((source, name)) = permit.and_then(|p| p.noncanonical.as_ref())
                    && bound.names_listed(addr)
                {
                    return Err(Refusal::not_canonical(&source.describe(), name.as_str()).at(addr));
                }
                Ok(label)
            }
        };
        let result = admitted.map(apply);
        drop(state);
        result
    }

    /// True when a destination of the start or the current pass that holds
    /// `addr` (TCP, its port) lists names. Pass-through ends the name checks
    /// (plan 4, "Pinned clients"), so bn-1v0 never passes such an address
    /// through. Unbound and failed gates restrict no names.
    #[must_use]
    pub fn names_restricted(&self, addr: SocketAddr) -> bool {
        match &*self.lock() {
            State::Bound(bound) => bound.names_listed(addr),
            State::Unbound | State::Failed { .. } => false,
        }
    }

    /// True when a destination of the start or the current pass that covers
    /// `host` at `port` lists names (bn-3vn4: the scan planner skips checks
    /// that send a foreign `Host` there). No name lookup is made: an IP
    /// literal is asked as [`Gate::names_restricted`] asks, a host name is
    /// asked against the destinations' own names. Unbound and failed gates
    /// restrict no names.
    #[must_use]
    pub fn host_names_restricted(&self, host: &str, port: u16) -> bool {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return self.names_restricted(SocketAddr::new(ip, port));
        }
        let State::Bound(bound) = &*self.lock() else {
            return false;
        };
        let bare = bare.trim_end_matches('.');
        [&bound.start.pass, &bound.current.pass]
            .into_iter()
            .flat_map(|p| p.destinations.iter())
            .any(|d| {
                !d.names.is_empty()
                    && d.protocol == Protocol::Tcp
                    && d.ports.contains(port)
                    && d.names
                        .iter()
                        .any(|n| n.as_str().eq_ignore_ascii_case(bare))
            })
    }

    /// True when the start or the current pass lists the host: a
    /// destination names `name` (its `names` or its `hostname`), or contains
    /// one of `ips` (any protocol or port). Unbound and failed gates list
    /// nothing. For `teapot browser`'s own-traffic table (bn-2bfz): a host
    /// the pass lists is a target and never refused as the browser's own.
    /// Counted nowhere.
    #[must_use]
    pub fn lists_host(&self, name: Option<&CanonicalName>, ips: &[IpAddr]) -> bool {
        let State::Bound(bound) = &*self.lock() else {
            return false;
        };
        [&bound.start.pass, &bound.current.pass]
            .into_iter()
            .flat_map(|p| p.destinations.iter())
            .any(|d| {
                let named = name.is_some_and(|n| {
                    d.names.iter().any(|h| h.as_str() == n.as_str())
                        || d.hostname
                            .as_deref()
                            .is_some_and(|h| h.eq_ignore_ascii_case(n.as_str()))
                });
                named || ips.iter().any(|ip| d.network.contains(ip.to_canonical()))
            })
    }

    /// True when a pooled connection filed under `key` would still be
    /// admitted for its own target: used to drop pooled connections after a
    /// narrowing edit or a stop (`super::watch`).
    ///
    /// bn-24i0: a tunnel through an upstream proxy is allowed only while the
    /// proxy's address is permitted too, whatever its target: judged by
    /// [`Gate::probe_address`] as originated traffic with the proxy's name,
    /// the same decision as the start check (`crate::upstream::proxy::check`)
    /// and the connector's re-admission at every connect (`Admit`, which is
    /// [`Gate::check_address`]: the same decision, counted).
    #[must_use]
    pub fn pool_key_allowed(&self, key: &PoolKey) -> bool {
        if let Some(hop) = &key.proxy {
            // Before `self.lock()` below: the probe takes the lock itself.
            if self
                .probe_address(hop.addr, None, hop.name.as_ref())
                .is_err()
            {
                return false;
            }
        }
        let now = self.now();
        let state = self.lock();
        match &*state {
            State::Unbound => !self.inner.settings.required,
            State::Failed { .. } => false,
            State::Bound(bound) => {
                let ip = key.addr.ip().to_canonical();
                if key.destination.is_none() {
                    // An off-pass connection stays only while its address
                    // is unlisted and the policy still allows off-pass.
                    return self.inner.settings.relay == RelayPolicy::Allow && bound.unlisted(ip);
                }
                if bound.stop.is_some() {
                    return false;
                }
                let name = match &key.host {
                    WireHost::Name(n) => match host_name(n) {
                        Ok(n) => Some(n),
                        Err(_) => return false,
                    },
                    WireHost::Address(_) => None,
                    _ => return false,
                };
                let Ok(target) = Target::new(ip, key.addr.port(), Protocol::Tcp) else {
                    return false;
                };
                decide_both(
                    &bound.start.pass,
                    bound.second(),
                    &target,
                    name.as_ref(),
                    now,
                )
                .is_ok_and(|label| key.destination.as_deref() == Some(label.as_str()))
            }
        }
    }
}

fn pass_required() -> Refusal {
    Refusal::new(
        RefusalCode::PassRequired,
        "pass.required is set and no pass is attached, so no traffic is sent",
    )
}

fn conflict_message(finding: &Finding) -> String {
    match finding {
        Finding::HostHeadersDisagree { first, second } => format!(
            "Host header {} and Host header {} name different hosts; a server may read either, so the request is not sent",
            first + 1,
            second + 1
        ),
        Finding::HostDisagrees { host, with } => format!(
            "the {} names a different host from the {}; a server may read either, so the request is not sent",
            NameSource::HostHeader(*host).describe(),
            with.describe()
        ),
        other => format!(
            "the names the request carries disagree ({}); the request is not sent",
            other.code()
        ),
    }
}

impl Admit for Gate {
    fn admit(&self, candidate: &Candidate<'_>) -> Admission {
        match self.check_address(candidate.addr, candidate.request, candidate.name) {
            Ok(destination) => Admission::Allow { destination },
            Err(refusal) => refusal.to_admission(),
        }
    }
}

/// True for an IPv6 address whose traffic reaches an IPv4 address, which
/// hallpass refuses as `embedded-ipv4` in a pass and in a query: IPv4-mapped
/// and IPv4-compatible forms, the NAT64 prefixes `64:ff9b::/96` and
/// `64:ff9b:1::/48`, 6to4 (`2002::/16`), Teredo (`2001::/32`), SIIT
/// (`::ffff:0:0:0/96`) and ISATAP interface identifiers. hallpass 0.2.0
/// keeps its own test private; this is the same rule (its `src/address.rs`).
fn carries_ipv4(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.to_ipv4_mapped().is_some()
        || (s[..6] == [0; 6] && u128::from(ip) > 1)
        || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
        || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
        || s[0] == 0x2002
        || (s[0] == 0x2001 && s[1] == 0)
        || s[..6] == [0, 0, 0, 0, 0xffff, 0]
        || (s[4] & !0x0300 == 0 && s[5] == 0x5efe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::names::canonical::canonicalize_authority;

    fn name(s: &str) -> CanonicalName {
        match canonicalize_authority(s.as_bytes()) {
            Ok(WireHost::Name(n)) => n,
            other => panic!("{s}: {other:?}"),
        }
    }

    fn permit(names: &[&str], has_address: bool) -> Permit {
        let mut names: Vec<CanonicalName> = names.iter().map(|n| name(n)).collect();
        names.sort();
        names.dedup();
        Permit {
            h2_authority: None,
            names,
            has_address,
            noncanonical: None,
            provenance: Provenance::Originated,
            scoped: crate::gate::scope::Kept::default(),
        }
    }

    fn texts(q: &[Option<HostName>]) -> Vec<Option<&str>> {
        q.iter().map(|n| n.as_ref().map(HostName::as_str)).collect()
    }

    #[test]
    fn one_name_three_spellings_is_one_question() {
        // The permit holds the canonical names, deduplicated by extraction.
        let p = permit(
            &[
                "App.Example.test",
                "app.example.test.",
                "app.example.test:443",
            ],
            false,
        );
        let q = p.questions(Some(&name("app.example.test"))).expect("q");
        assert_eq!(texts(&q), [Some("app.example.test")]);
    }

    #[test]
    fn three_names_are_three_questions() {
        let p = permit(&["a.test", "b.test", "c.test"], false);
        let q = p.questions(Some(&name("a.test"))).expect("q");
        assert_eq!(texts(&q), [Some("a.test"), Some("b.test"), Some("c.test")]);
    }

    #[test]
    fn an_ip_literal_adds_the_nameless_question() {
        let p = permit(&["app.test"], true);
        let q = p.questions(None).expect("q");
        assert_eq!(texts(&q), [Some("app.test"), None]);
        let q = questions(None, None).expect("q");
        assert_eq!(texts(&q), [None]);
    }

    /// A clock that always reads 2030-01-01 12:00 UTC.
    #[derive(Debug)]
    struct Noon;

    impl crate::clock::Clock for Noon {
        fn now_utc(&self) -> OffsetDateTime {
            OffsetDateTime::from_unix_timestamp(1_893_499_200).expect("time")
        }

        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }

    /// A gate over a pass listing the app (192.0.2.10:80, by name) and, when
    /// `with_proxy`, the proxy (192.0.2.80:3128, address only).
    fn gate_listing(dir: &std::path::Path, with_proxy: bool) -> Gate {
        use std::os::unix::fs::PermissionsExt as _;
        let mut text = "format = 1\nid = \"pool-key\"\nname = \"pool key\"\n\n[approval]\n\
             owner = \"Owner\"\nreference = \"unit\"\noperator = \"tester\"\n\
             valid_from = \"2030-01-01T00:00:00Z\"\nvalid_until = \"2030-01-02T00:00:00Z\"\n\
             revoked = false\n\n[[destination]]\nlabel = \"app\"\naddress = \"192.0.2.10\"\n\
             protocol = \"tcp\"\nports = 80\nnames = [\"app.example.test\"]\n"
            .to_owned();
        if with_proxy {
            text.push_str(
                "\n[[destination]]\nlabel = \"corp-proxy\"\naddress = \"192.0.2.80\"\n\
                 protocol = \"tcp\"\nports = 3128\n",
            );
        }
        let path = dir.join(format!("p{with_proxy}.pass.toml"));
        std::fs::write(&path, text).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        Gate::bound(
            hallpass::load(&path).expect("load"),
            super::super::GateSettings::default(),
            Arc::new(Noon),
        )
    }

    /// bn-24i0: a pooled tunnel through an upstream proxy is kept only while
    /// the proxy's own address is permitted, whatever its target.
    #[test]
    fn a_proxied_pool_key_needs_the_proxy_permitted_too() {
        use crate::upstream::pool::ProxyHop;
        use teapot_core::flow::connection::Scheme;
        let tmp = tempfile::tempdir().expect("tempdir");
        let key = |proxy: Option<(&str, Option<&str>)>| PoolKey {
            scheme: Scheme::Http,
            host: canonicalize_authority(b"app.example.test").expect("host"),
            port: 80,
            addr: "192.0.2.10:80".parse().expect("addr"),
            destination: Some("app".to_owned()),
            tls: None,
            h2_authority: None,
            proxy: proxy.map(|(addr, n)| ProxyHop {
                addr: addr.parse().expect("proxy addr"),
                name: n.map(name),
            }),
            lane: crate::browser::gate::Lane::Ungated,
        };
        let listed = gate_listing(tmp.path(), true);
        let unlisted = gate_listing(tmp.path(), false);
        // A direct connection: the target alone decides.
        assert!(listed.pool_key_allowed(&key(None)));
        assert!(unlisted.pool_key_allowed(&key(None)));
        // Through the proxy: its address must be on the pass too.
        let through = key(Some(("192.0.2.80:3128", Some("corp-proxy.example.test"))));
        assert!(listed.pool_key_allowed(&through));
        assert!(!unlisted.pool_key_allowed(&through));
        // The proxy's port is judged as well, and an address given alone.
        assert!(!listed.pool_key_allowed(&key(Some(("192.0.2.80:8080", None)))));
        assert!(listed.pool_key_allowed(&key(Some(("192.0.2.80:3128", None)))));
        // The same decision as the start check and the per-connect one.
        let proxy = "192.0.2.80:3128".parse().expect("addr");
        let proxy_name = name("corp-proxy.example.test");
        assert!(listed.probe_address(proxy, None, Some(&proxy_name)).is_ok());
        assert!(
            unlisted
                .probe_address(proxy, None, Some(&proxy_name))
                .is_err()
        );
    }
}
