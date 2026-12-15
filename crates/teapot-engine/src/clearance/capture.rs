//! Manual-browser acquisition boundary.
//!
//! Capture is deliberately capability-bound: a challenge response marks one
//! admitted exact host only on an explicitly opened built-in browser listener,
//! and a later request on that authorized connection may contribute only
//! configured cookie names plus its browser identity headers. Nothing here
//! refuses relay traffic. The admitted destination supplies the host and the
//! shared clearance manager supplies the egress binding.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use teapot_core::challenge::Challenge;
use teapot_core::codec::body::Interrupted;
use teapot_core::codec::event::Event;
use teapot_core::codec::head::{Head, StartLine};
use teapot_core::flow::{ConnectionFacts, ConnectionId, Destination, Request, Scheme};
use teapot_core::session::Secret;

use crate::pipeline::provenance::FlowProvenance;

use super::{CapturedClearance, Clearances, RecordError, Recorded};

/// Most exact hosts awaiting a subsequent clearance-bearing request.
const MAX_PENDING_HOSTS: usize = 4096;

#[derive(Debug)]
struct Inner {
    clearances: Clearances,
    cookie_names: BTreeMap<String, BTreeSet<String>>,
    pending: Mutex<BTreeMap<PendingKey, Pending>>,
    authorized: Mutex<BTreeMap<AuthorizedKey, Duration>>,
}

const PENDING_FOR: Duration = Duration::from_mins(5);
const AUTHORIZED_FOR: Duration = Duration::from_mins(5);
pub(crate) const CAPABILITY_HEADER: &[u8] = b"x-teapot-capture";
const HEX: &[u8; 16] = b"0123456789abcdef";

/// Absolute lifetime of one built-in browser's manual-capture capability.
pub const CAPABILITY_LIFETIME: Duration = AUTHORIZED_FOR;

/// Operator action that creates a fresh capability after expiry.
pub const REARM_INSTRUCTION: &str =
    "close this browser and run `teapot browser` again before retrying the challenge";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Route {
    scheme: u8,
    host: String,
    port: u16,
}

impl Route {
    fn of(destination: &Destination) -> Option<Self> {
        let scheme = match destination.scheme {
            Scheme::Http => 0,
            Scheme::Https => 1,
            _ => return None,
        };
        Some(Self {
            scheme,
            host: teapot_store::clearances::canonical_host(&destination.host).ok()?,
            port: destination.port,
        })
    }
}

/// Identity of one connection that presented an operator-issued capability.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CaptureSession {
    connection: ConnectionId,
    client: std::net::SocketAddr,
    listener: std::net::SocketAddr,
}

impl CaptureSession {
    /// Derives the non-secret connection identity from trusted connection facts.
    #[must_use]
    pub fn for_operator(facts: &ConnectionFacts) -> Option<Self> {
        let connection = facts.id?;
        let client = facts.client_addr?;
        let listener = facts.listener_addr?;
        (client.ip().is_loopback() && listener.ip().is_loopback()).then_some(Self {
            connection,
            client,
            listener,
        })
    }
}

/// Unforgeable, short-lived capability issued for one built-in browser.
///
/// Its `Debug` representation redacts the random value. The only wire form is
/// the private `X-Teapot-Capture` browser-driver header, which the relay
/// consumes before creating the flow.
#[derive(Clone)]
pub struct CaptureCapability {
    value: Secret,
}

impl std::fmt::Debug for CaptureCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureCapability").finish_non_exhaustive()
    }
}

impl CaptureCapability {
    /// Issue a fresh unforgeable browser-driver capability.
    ///
    /// # Errors
    ///
    /// [`CapabilityError`] when the operating system random source fails.
    pub fn issue() -> Result<Self, CapabilityError> {
        let mut random = [0_u8; 32];
        getrandom::fill(&mut random).map_err(|_| CapabilityError)?;
        let mut encoded = String::with_capacity(random.len() * 2);
        for byte in random {
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(Self {
            value: Secret::new(encoded),
        })
    }

    /// Header value injected by the browser driver.
    #[must_use]
    pub fn header_value(&self) -> &str {
        self.value.expose_secret()
    }

    /// Consume this capability from a request before it enters the flow
    /// model. The raw head is discarded whenever the private name appears.
    pub(crate) fn consume(&self, event: &mut Event) -> bool {
        match event {
            Event::Head(head) => {
                let supplied: Vec<Vec<u8>> = head
                    .headers
                    .get_all(CAPABILITY_HEADER)
                    .map(<[u8]>::to_vec)
                    .collect();
                if supplied.is_empty() {
                    self.scrub_raw(&mut head.raw);
                    return false;
                }
                head.headers.retain(|header| !header.is(CAPABILITY_HEADER));
                head.raw.clear();
                supplied.len() == 1
                    && supplied[0].as_slice() == self.header_value().as_bytes()
                    && matches!(head.start, StartLine::Request { .. })
            }
            Event::HeadOverLimit(over) => {
                let had_header = over.headers.contains(CAPABILITY_HEADER);
                over.headers.retain(|header| !header.is(CAPABILITY_HEADER));
                if had_header {
                    over.raw.clear();
                } else {
                    self.scrub_raw(&mut over.raw);
                }
                false
            }
            Event::Interrupted(interrupted) => {
                if let Interrupted::Head { raw } = interrupted.as_mut() {
                    self.scrub_raw(raw);
                }
                false
            }
            _ => false,
        }
    }

    fn scrub_raw(&self, raw: &mut Vec<u8>) {
        if contains_ascii_case_insensitive(raw, CAPABILITY_HEADER)
            || raw
                .windows(self.header_value().len())
                .any(|window| window == self.header_value().as_bytes())
        {
            raw.clear();
        }
    }
}

#[derive(Debug, Clone)]
struct Authorization {
    arm: ArmId,
    capability: CaptureCapability,
    expires_at: Duration,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ArmId([u8; 16]);

impl std::fmt::Debug for ArmId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ArmId(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AuthorizedKey {
    arm: ArmId,
    session: CaptureSession,
}

/// Failure to obtain random bytes for a browser capture capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the operating system could not create a browser capture capability")]
pub struct CapabilityError;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PendingKey {
    arm: ArmId,
    session: CaptureSession,
    route: Route,
}

#[derive(Debug, Clone)]
struct Pending {
    vendor: String,
    expires_at: Duration,
}

/// Shared observer. The engine's main listener holds an unarmed instance;
/// each explicitly opened built-in browser listener receives its own armed
/// wrapper.
#[derive(Debug, Clone)]
pub struct ManualCapture {
    inner: Arc<Inner>,
    authorization: Option<Authorization>,
}

/// A successful capture notice. It contains no credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    host: String,
}

impl Notice {
    /// A notice for `host`, for the tests of what it prints.
    #[cfg(test)]
    pub(crate) fn for_host(host: &str) -> Self {
        Self {
            host: host.to_owned(),
        }
    }

    /// Exact canonical host whose clearance was stored.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Operator-facing notice, including the exact revocation command.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "Stored browser clearance for {}. Drop it with: teapot clearances drop {}",
            self.host,
            teapot_api::shell::word(&self.host)
        )
    }
}

/// Why a candidate browser request could not be captured.
///
/// Variants and messages intentionally contain no observed header or cookie
/// values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ObserveError {
    /// The User-Agent was absent, repeated or not bounded UTF-8.
    #[error("the clearance request has no single bounded User-Agent")]
    UserAgent,
    /// A selected cookie was malformed, repeated or outside its bound.
    #[error("the clearance request has an invalid configured cookie")]
    Cookie,
    /// A browser client-hint header was repeated or not bounded UTF-8.
    #[error("the clearance request has invalid client hints")]
    ClientHints,
    /// The shared manager refused or could not persist the observed record.
    #[error(transparent)]
    Record(#[from] RecordError),
}

impl ManualCapture {
    /// Whether this wrapper belongs to an explicitly armed browser listener.
    ///
    /// The shared main-listener observer is deliberately unarmed. This is a
    /// wrapper property, not a check of the capability deadline: while the
    /// browser still installs the private header, opaque forwarding must stay
    /// disabled even after the capability itself can no longer authorize a
    /// request.
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.authorization.is_some()
    }

    /// Builds an observer only for operator-local forward-proxy modes.
    /// Reverse and SOCKS listeners do not establish browser ownership.
    ///
    /// # Errors
    ///
    /// Returns the same configuration errors as [`Self::new`] when capture
    /// is enabled for the mode.
    pub fn for_mode(
        clearances: Clearances,
        challenge: &teapot_store::config::challenge::Challenge,
        mode: &teapot_core::mode::Mode,
    ) -> Result<Option<Self>, String> {
        match mode {
            teapot_core::mode::Mode::Regular | teapot_core::mode::Mode::Upstream { .. } => {
                Self::new(clearances, challenge).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Builds an unarmed observer from the checked challenge config.
    ///
    /// # Errors
    ///
    /// Returns an error when the configured clearance-cookie mapping is
    /// malformed or exceeds its bounds.
    pub fn new(
        clearances: Clearances,
        challenge: &teapot_store::config::challenge::Challenge,
    ) -> Result<Self, String> {
        Ok(Self {
            inner: Arc::new(Inner {
                clearances,
                cookie_names: challenge.clearance_cookie_names()?,
                pending: Mutex::new(BTreeMap::new()),
                authorized: Mutex::new(BTreeMap::new()),
            }),
            authorization: None,
        })
    }

    /// Issues one short-lived capability for an explicitly opened built-in
    /// browser listener. The returned observer shares clearance state with
    /// this unarmed observer but accepts only the returned random value.
    ///
    /// # Errors
    ///
    /// [`CapabilityError`] when the operating system random source fails.
    pub fn arm(&self, now: Duration) -> Result<(Self, CaptureCapability), CapabilityError> {
        let capability = CaptureCapability::issue()?;
        let mut arm = [0_u8; 16];
        getrandom::fill(&mut arm).map_err(|_| CapabilityError)?;
        Ok((
            Self {
                inner: Arc::clone(&self.inner),
                authorization: Some(Authorization {
                    arm: ArmId(arm),
                    capability: capability.clone(),
                    expires_at: now + AUTHORIZED_FOR,
                }),
            },
            capability,
        ))
    }

    /// Consumes this observer's capability header before the request enters
    /// the flow model and authorizes only its exact connection for a bounded
    /// interval.
    ///
    /// The raw head is discarded whenever the private header is present so
    /// the capability cannot be captured even when it is repeated, expired,
    /// or wrong.
    pub fn authorize_head(&self, facts: &ConnectionFacts, head: &mut Head, now: Duration) {
        let mut supplied = Vec::new();
        for value in head.headers.get_all(CAPABILITY_HEADER) {
            supplied.push(value.to_vec());
        }
        if supplied.is_empty() {
            self.scrub_raw(&mut head.raw);
            return;
        }
        head.headers.retain(|header| !header.is(CAPABILITY_HEADER));
        head.raw.clear();
        let Some(expected) = &self.authorization else {
            return;
        };
        if supplied.len() != 1
            || now >= expected.expires_at
            || supplied[0].as_slice() != expected.capability.header_value().as_bytes()
            || !matches!(head.start, StartLine::Request { .. })
        {
            return;
        }
        let Some(session) = CaptureSession::for_operator(facts) else {
            return;
        };
        let mut authorized = self
            .inner
            .authorized
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        authorized.retain(|_, expires_at| *expires_at > now);
        authorized.insert(
            AuthorizedKey {
                arm: expected.arm.clone(),
                session,
            },
            (now + AUTHORIZED_FOR).min(expected.expires_at),
        );
    }

    /// Removes the private capability from every request-head event before
    /// it can be logged or persisted. Only a complete, otherwise valid head
    /// may also authorize the exact browser connection.
    pub(crate) fn authorize_event(
        &self,
        facts: &ConnectionFacts,
        event: &mut Event,
        now: Duration,
    ) {
        match event {
            Event::Head(head) => self.authorize_head(facts, head, now),
            Event::HeadOverLimit(over) => {
                self.scrub_incomplete(&mut over.headers, &mut over.raw);
            }
            Event::Interrupted(interrupted) => {
                if let Interrupted::Head { raw } = interrupted.as_mut() {
                    self.scrub_raw(raw);
                }
            }
            _ => {}
        }
    }

    fn scrub_incomplete(&self, headers: &mut teapot_core::flow::Headers, raw: &mut Vec<u8>) {
        let had_header = headers.contains(CAPABILITY_HEADER);
        headers.retain(|header| !header.is(CAPABILITY_HEADER));
        if had_header {
            raw.clear();
        } else {
            self.scrub_raw(raw);
        }
    }

    fn scrub_raw(&self, raw: &mut Vec<u8>) {
        let has_name = contains_ascii_case_insensitive(raw, CAPABILITY_HEADER);
        let has_value = self.authorization.as_ref().is_some_and(|authorization| {
            let value = authorization.capability.header_value().as_bytes();
            raw.windows(value.len()).any(|window| window == value)
        });
        if has_name || has_value {
            raw.clear();
        }
    }

    fn is_authorized(&self, session: &CaptureSession, now: Duration) -> bool {
        let Some(authorization) = &self.authorization else {
            return false;
        };
        let mut authorized = self
            .inner
            .authorized
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        authorized.retain(|_, expires_at| *expires_at > now);
        authorized.contains_key(&AuthorizedKey {
            arm: authorization.arm.clone(),
            session: session.clone(),
        })
    }

    /// Marks an exact admitted HTTPS host after its response was classified.
    ///
    /// Only an unedited relay on the same authorized browser connection is
    /// eligible. A vendor without a configured cookie mapping is ignored.
    pub fn note_challenge(
        &self,
        destination: &Destination,
        provenance: &FlowProvenance,
        challenge: &Challenge,
        session: &CaptureSession,
        now: Duration,
    ) {
        if !super::transport_allows_clearance(destination)
            || !provenance.is_relayed()
            || !self.inner.cookie_names.contains_key(&challenge.vendor)
            || !self.is_authorized(session, now)
        {
            return;
        }
        let Some(route) = Route::of(destination) else {
            return;
        };
        let Some(authorization) = &self.authorization else {
            return;
        };
        let key = PendingKey {
            arm: authorization.arm.clone(),
            session: session.clone(),
            route,
        };
        let mut pending = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, marker| marker.expires_at > now);
        if pending.contains_key(&key) || pending.len() < MAX_PENDING_HOSTS {
            pending.insert(
                key,
                Pending {
                    vendor: challenge.vendor.clone(),
                    expires_at: now + PENDING_FOR,
                },
            );
        }
    }

    /// Observes a subsequent request without changing it.
    ///
    /// `Ok(None)` means the request is not the configured-cookie seam. A
    /// successful record consumes the pending challenge marker; any failure
    /// leaves it so a later valid browser request can still earn clearance.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed configured cookies or client hints, or
    /// when the shared clearance manager cannot persist the observation.
    #[allow(
        clippy::too_many_arguments,
        reason = "the earning connection's ALPN offer joins the existing capture facts (bn-inr9)"
    )]
    pub fn observe_request(
        &self,
        destination: &Destination,
        provenance: &FlowProvenance,
        request: &Request,
        session: &CaptureSession,
        now: Duration,
        earned_at: time::OffsetDateTime,
        alpn: super::AlpnOffer,
    ) -> Result<Option<Notice>, ObserveError> {
        if !super::transport_allows_clearance(destination) || !provenance.is_relayed() {
            return Ok(None);
        }
        let Some(route) = Route::of(destination) else {
            return Ok(None);
        };
        let Some(authorization) = &self.authorization else {
            return Ok(None);
        };
        let host = route.host.clone();
        let key = PendingKey {
            arm: authorization.arm.clone(),
            session: session.clone(),
            route,
        };
        let vendor = {
            let mut pending = self
                .inner
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            pending.retain(|_, marker| marker.expires_at > now);
            pending.get(&key).map(|marker| marker.vendor.clone())
        };
        let Some(vendor) = vendor else {
            return Ok(None);
        };
        if !self.is_authorized(session, now) {
            return Ok(None);
        }
        let Some(selected) = self.inner.cookie_names.get(&vendor) else {
            return Ok(None);
        };
        let cookies = selected_cookies(&request.headers, selected)?;
        if cookies.is_empty() {
            return Ok(None);
        }
        let user_agent =
            one_header(&request.headers, b"user-agent").ok_or(ObserveError::UserAgent)?;
        let client_hints = client_hints(&request.headers)?;
        // Only one request in the exact browser session and route may consume
        // the marker. Parsing happens first so an unrelated asset request
        // without a configured cookie does not consume it.
        let claimed = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)
            .is_some_and(|marker| marker.vendor == vendor && marker.expires_at > now);
        if !claimed {
            return Ok(None);
        }
        record(
            &self.inner.clearances,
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
        Ok(Some(Notice { host }))
    }
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

pub(crate) fn one_header(headers: &teapot_core::flow::Headers, name: &[u8]) -> Option<String> {
    let mut values = headers.get_all(name);
    let value = values.next()?;
    if values.next().is_some() || value.is_empty() || value.len() > 8 * 1024 {
        return None;
    }
    let value = std::str::from_utf8(value).ok()?;
    (!value.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n'))).then(|| value.to_owned())
}

pub(crate) fn selected_cookies(
    headers: &teapot_core::flow::Headers,
    selected: &BTreeSet<String>,
) -> Result<BTreeMap<String, Secret>, ObserveError> {
    let mut found = BTreeMap::new();
    for line in headers.get_all(b"cookie") {
        let line = std::str::from_utf8(line).map_err(|_| ObserveError::Cookie)?;
        if line.len() > 1024 * 1024 || line.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
            return Err(ObserveError::Cookie);
        }
        for pair in line.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if !selected.contains(name) {
                continue;
            }
            if value.len() > 64 * 1024
                || value
                    .bytes()
                    .any(|byte| byte == b';' || byte.is_ascii_control())
                || found.insert(name.to_owned(), Secret::new(value)).is_some()
            {
                return Err(ObserveError::Cookie);
            }
        }
    }
    Ok(found)
}

pub(crate) fn client_hints(
    headers: &teapot_core::flow::Headers,
) -> Result<BTreeMap<String, Secret>, ObserveError> {
    let mut hints = BTreeMap::new();
    for header in headers {
        let lower = header.name().to_ascii_lowercase();
        if lower != b"sec-ch-ua" && !lower.starts_with(b"sec-ch-ua-") {
            continue;
        }
        let name = std::str::from_utf8(&lower).map_err(|_| ObserveError::ClientHints)?;
        let value = std::str::from_utf8(header.value()).map_err(|_| ObserveError::ClientHints)?;
        if value.len() > 8 * 1024
            || value.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
            || hints.insert(name.to_owned(), Secret::new(value)).is_some()
            || hints.len() > 16
        {
            return Err(ObserveError::ClientHints);
        }
    }
    Ok(hints)
}

/// Record credentials observed from a browser routed through teapot.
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
    use super::*;
    use teapot_core::codec::limits::Limits;
    use teapot_core::codec::reader::{MessageReader, Step as ReadStep};
    use time::macros::datetime;

    use crate::clock::Clock;
    use crate::pipeline::provenance::ListenerRole;

    #[derive(Debug)]
    struct FixtureClock;

    impl Clock for FixtureClock {
        fn now_utc(&self) -> time::OffsetDateTime {
            datetime!(2030-01-01 00:00:00 UTC)
        }

        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
    }

    fn capture() -> ManualCapture {
        capture_with_clock().0
    }

    fn capture_with_clock() -> (ManualCapture, Arc<FixtureClock>) {
        let config = teapot_store::config::challenge::Challenge {
            clearance_cookies: Some(BTreeMap::from([(
                "cloudflare".to_owned(),
                vec!["teapot_clearance".to_owned()],
            )])),
            ..teapot_store::config::challenge::Challenge::default()
        };
        let clock = Arc::new(FixtureClock);
        let capture =
            ManualCapture::new(Clearances::memory(clock.clone()), &config).expect("capture");
        (capture, clock)
    }

    fn facts() -> ConnectionFacts {
        ConnectionFacts {
            id: Some(ConnectionId(7)),
            client_addr: Some("127.0.0.1:50000".parse().expect("client")),
            listener_addr: Some("127.0.0.1:8080".parse().expect("listener")),
            ..ConnectionFacts::default()
        }
    }

    fn head(values: &[&str]) -> Head {
        let mut raw =
            "GET https://app.example.test/ HTTP/1.1\r\nHost: app.example.test\r\n".to_owned();
        for value in values {
            raw.push_str("X-Teapot-Capture: ");
            raw.push_str(value);
            raw.push_str("\r\n");
        }
        raw.push_str("User-Agent: Fixture/1\r\nCookie: teapot_clearance=marker\r\n\r\n");
        let mut reader = MessageReader::requests(Limits::default());
        match reader.feed(raw.as_bytes()) {
            ReadStep::Event {
                event: Event::Head(head),
                ..
            } => *head,
            other => panic!("request head: {other:?}"),
        }
    }

    #[test]
    fn a_forwarded_client_is_not_an_operator_browser_session() {
        let facts = ConnectionFacts {
            id: Some(ConnectionId(7)),
            client_addr: Some("192.0.2.44:50000".parse().expect("client")),
            listener_addr: Some("127.0.0.1:8080".parse().expect("listener")),
            ..ConnectionFacts::default()
        };
        assert!(CaptureSession::for_operator(&facts).is_none());
    }

    #[test]
    fn capability_debug_never_contains_the_value() {
        let capability = CaptureCapability {
            value: Secret::new("capability-marker-that-must-not-be-logged"),
        };
        let debug = format!("{capability:?}");
        assert!(!debug.contains(capability.header_value()));
        assert_eq!(debug, "CaptureCapability { .. }");
    }

    #[test]
    fn solve_capability_scrubs_over_limit_and_interrupted_heads() {
        let capability = CaptureCapability {
            value: Secret::new("private-solve-capability-marker"),
        };
        let raw = format!(
            "GET / HTTP/1.1\r\nHost: app.test\r\nX-Teapot-Capture: {}\r\nX-Fill: {}",
            capability.header_value(),
            "a".repeat(128)
        );
        let mut reader = MessageReader::requests(Limits::default().with_max_head_bytes(96));
        let mut over = match reader.feed(raw.as_bytes()) {
            ReadStep::Event { event, .. } => event,
            other => panic!("over-limit request head: {other:?}"),
        };
        assert!(!capability.consume(&mut over));
        let Event::HeadOverLimit(over) = over else {
            panic!("expected over-limit head")
        };
        assert!(!over.headers.contains(CAPABILITY_HEADER));
        assert_eq!(over.raw, Vec::<u8>::new());

        let mut interrupted = Event::Interrupted(Box::new(Interrupted::Head {
            raw: format!("X-Teapot-Capture: {}", capability.header_value()).into_bytes(),
        }));
        assert!(!capability.consume(&mut interrupted));
        let Event::Interrupted(interrupted) = interrupted else {
            unreachable!()
        };
        assert!(matches!(*interrupted, Interrupted::Head { ref raw } if raw.is_empty()));
    }

    #[test]
    fn wrong_duplicate_and_expired_capabilities_never_authorize() {
        for case in ["wrong", "duplicate", "expired"] {
            let base = capture();
            let (armed, capability) = base.arm(Duration::ZERO).expect("arm");
            assert!(!base.is_armed(), "shared main-listener observer");
            assert!(armed.is_armed(), "browser-listener wrapper");
            let value = capability.header_value();
            let values: Vec<&str> = match case {
                "wrong" => vec!["wrong-capability"],
                "duplicate" => vec![value, value],
                "expired" => vec![value],
                _ => unreachable!(),
            };
            let mut request = head(&values);
            let now = if case == "expired" {
                AUTHORIZED_FOR
            } else {
                Duration::ZERO
            };
            armed.authorize_head(&facts(), &mut request, now);
            assert!(
                armed.inner.authorized.lock().expect("lock").is_empty(),
                "{case}"
            );
            assert!(!request.headers.contains(CAPABILITY_HEADER), "{case}");
            assert!(request.raw.is_empty(), "{case}");
        }
    }

    #[test]
    fn an_authorized_challenge_cannot_be_consumed_after_authorization_expires() {
        let (base, clock) = capture_with_clock();
        let (armed, capability) = base.arm(Duration::ZERO).expect("arm");
        let facts = facts();
        let session = CaptureSession::for_operator(&facts).expect("loopback session");
        let mut request = head(&[capability.header_value()]);
        let authorized_at = AUTHORIZED_FOR
            .checked_sub(Duration::from_secs(1))
            .expect("capture lifetime exceeds one second");
        armed.authorize_head(&facts, &mut request, authorized_at);
        let destination = Destination {
            scheme: Scheme::Https,
            host: "app.example.test".to_owned(),
            port: 443,
        };
        let provenance = FlowProvenance::from_listener(ListenerRole::Main);
        armed.note_challenge(
            &destination,
            &provenance,
            &Challenge {
                vendor: "cloudflare".to_owned(),
                signature_id: "fixture".to_owned(),
            },
            &session,
            authorized_at,
        );
        let earned_at = clock.now_utc();
        let request = request.into_request(teapot_core::flow::Timing::starting(earned_at));

        assert_eq!(
            armed
                .observe_request(
                    &destination,
                    &provenance,
                    &request,
                    &session,
                    AUTHORIZED_FOR,
                    earned_at,
                    crate::clearance::AlpnOffer::Http1,
                )
                .expect("observe"),
            None
        );
        assert_eq!(armed.inner.pending.lock().expect("lock").len(), 1);
        assert!(armed.inner.authorized.lock().expect("lock").is_empty());
        assert_eq!(armed.inner.clearances.hosts(), Vec::<String>::new());
    }

    #[test]
    fn one_arm_cannot_consume_another_arms_marker_on_a_reused_connection_tuple() {
        let (base, clock) = capture_with_clock();
        let (arm_a, capability_a) = base.arm(Duration::ZERO).expect("arm A");
        let (arm_b, capability_b) = base.arm(Duration::ZERO).expect("arm B");
        let facts = facts();
        let session = CaptureSession::for_operator(&facts).expect("loopback session");
        let mut request_a = head(&[capability_a.header_value()]);
        arm_a.authorize_head(&facts, &mut request_a, Duration::ZERO);
        let destination = Destination {
            scheme: Scheme::Https,
            host: "app.example.test".to_owned(),
            port: 443,
        };
        let provenance = FlowProvenance::from_listener(ListenerRole::Main);
        let challenge = Challenge {
            vendor: "cloudflare".to_owned(),
            signature_id: "fixture".to_owned(),
        };
        arm_a.note_challenge(
            &destination,
            &provenance,
            &challenge,
            &session,
            Duration::ZERO,
        );
        let mut request_b = head(&[capability_b.header_value()]);
        arm_b.authorize_head(&facts, &mut request_b, Duration::ZERO);
        let earned_at = clock.now_utc();
        let request_b = request_b.into_request(teapot_core::flow::Timing::starting(earned_at));
        assert_eq!(
            arm_b
                .observe_request(
                    &destination,
                    &provenance,
                    &request_b,
                    &session,
                    Duration::ZERO,
                    earned_at,
                    crate::clearance::AlpnOffer::Http1,
                )
                .expect("observe"),
            None
        );
        assert_eq!(arm_a.inner.pending.lock().expect("lock").len(), 1);
    }
}
