//! Per-host clearance ownership and application.
//!
//! A clearance is usable only for its exact canonical host, before its expiry,
//! and while the engine's explicit egress provider reports the same public IP
//! on which it was earned. The provider is deliberately a seam: this module
//! does not discover public egress by making traffic of its own. Until a
//! backend binds a provider, stored clearances fail closed with a stable,
//! value-free refusal.
//!
//! The manager is shared by every session and job-listener send path. It owns
//! one in-memory snapshot and writes replacements/revocations through the
//! capture writer, so a process restart and concurrent session use see the
//! same per-host record.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use teapot_core::flow::{Destination, Headers, Scheme};
use teapot_core::session::{Clearance, Secret};
use teapot_store::budget::CaptureHandle;
use teapot_store::project::ProjectDir;

use crate::clock::SharedClock;

pub mod capture;
pub mod jobs;

/// Public-egress identity used at the acquisition and application boundary.
///
/// Its `Debug` representation is deliberately redacted: an egress address is
/// identity material and does not belong in ordinary logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EgressIdentity(IpAddr);

impl EgressIdentity {
    /// A typed identity obtained by the active transport/backend.
    #[must_use]
    pub const fn new(address: IpAddr) -> Self {
        Self(address)
    }

    /// The address for binding a newly earned record. Do not print it.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.0
    }
}

impl fmt::Debug for EgressIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EgressIdentity(<redacted>)")
    }
}

/// Supplies the effective public egress for a destination.
///
/// Implementations must use a fact already established by the selected
/// transport/backend. They must not probe an external IP-reflector service.
pub trait EgressProvider: Send + Sync {
    /// Return the egress identity that an originated request to `host` would
    /// use, or `None` when the backend cannot establish it.
    fn for_host(&self, host: &str) -> Option<EgressIdentity>;
}

/// A provider for a route whose public egress is already known and fixed.
#[derive(Debug, Clone, Copy)]
pub struct FixedEgress(EgressIdentity);

impl FixedEgress {
    /// Binds an explicitly supplied, already-known egress address.
    #[must_use]
    pub const fn new(address: IpAddr) -> Self {
        Self(EgressIdentity::new(address))
    }
}

impl EgressProvider for FixedEgress {
    fn for_host(&self, _host: &str) -> Option<EgressIdentity> {
        Some(self.0)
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
    /// No backend has supplied a public-egress fact for this destination.
    #[error("the request backend did not supply a public-egress identity")]
    EgressUnavailable,
    /// The route would use a different egress from the earning route.
    #[error("the clearance was earned on a different public-egress identity")]
    EgressMismatch,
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
        }
    }
}

/// A successful application. It contains only the non-secret canonical host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    host: String,
}

impl Applied {
    /// Canonical exact host whose clearance was applied.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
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
                teapot_store::clearances::replace(conn, clearance)
            })
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Store)
    }

    fn revoke(&self, host: String) -> Result<bool, MutationError> {
        self.capture
            .run_on_writer_to_completion(move |conn, _, _, _| {
                teapot_store::clearances::revoke(conn, &host)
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
        *self
            .inner
            .provider
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(provider);
    }

    /// Remove the provider. Existing credentials remain stored but fail
    /// closed until another backend establishes an egress source.
    pub fn unbind_egress_provider(&self) {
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

    /// Atomically persist and publish a full replacement.
    ///
    /// The caller must bind `clearance.egress` from the same provider used by
    /// the earning traffic. Failed persistence leaves the old in-memory
    /// record intact.
    ///
    /// # Errors
    ///
    /// [`MutationError`] when validation or durable replacement fails.
    pub fn replace(&self, clearance: Clearance) -> Result<(), MutationError> {
        let _guard = self
            .inner
            .mutation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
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
        let host = teapot_store::clearances::canonical_host(&destination.host)
            .map_err(|_| ApplyError::InvalidHost)?;
        let record = {
            let records = self
                .inner
                .records
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            records.get(&host).cloned()
        };
        let Some(record) = record else {
            return Ok(None);
        };
        if record
            .expires_at
            .is_some_and(|expires| expires <= self.inner.clock.now_utc())
        {
            return Ok(None);
        }
        if destination.scheme != Scheme::Https {
            return Err(ApplyError::InsecureTransport);
        }
        let provider = self
            .inner
            .provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(ApplyError::EgressUnavailable)?;
        let actual = provider
            .for_host(&host)
            .ok_or(ApplyError::EgressUnavailable)?;
        if actual.address().to_canonical() != record.egress.to_canonical() {
            return Err(ApplyError::EgressMismatch);
        }

        apply_cookie_header(headers, &record.cookies);
        headers.set(
            b"user-agent",
            record.user_agent.expose_secret().as_bytes().to_vec(),
        );
        for (name, value) in &record.client_hints {
            headers.set(name.as_bytes(), value.expose_secret().as_bytes().to_vec());
        }
        Ok(Some(Applied { host }))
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
        teapot_store::clearances::gc_expired(conn, now)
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
            "stored clearances are fail-closed until a backend supplies public egress identity"
        );
    }
    Clearances::from_records(records, Some(Persistence { capture }), clock)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use teapot_core::flow::Headers;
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

    fn record(host: &str, egress: &str, expires: Option<i64>) -> Clearance {
        Clearance {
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
            egress: egress.parse().expect("egress"),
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

    #[test]
    fn exact_host_and_expiry_are_enforced() {
        let clearances = Clearances::memory(clock(20));
        clearances
            .replace(record("APP.Example.Test.", "192.0.2.10", Some(30)))
            .expect("record");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(
            "192.0.2.10".parse().expect("ip"),
        )));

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
            .replace(record("app.example.test", "192.0.2.10", Some(30)))
            .expect("record");
        expired.bind_egress_provider(Arc::new(FixedEgress::new(
            "192.0.2.10".parse().expect("ip"),
        )));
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
            .replace(record("app.example.test", "192.0.2.10", None))
            .expect("record");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(
            "192.0.2.10".parse().expect("ip"),
        )));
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
            .replace(record("app.example.test", "192.0.2.10", None))
            .expect("record");
        revoked.revoke("app.example.test").expect("revoke");

        let expired = Clearances::memory(clock(30));
        expired
            .replace(record("app.example.test", "192.0.2.10", Some(30)))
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
            .replace(record("alice.github.io", "192.0.2.10", None))
            .expect("record");
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(
            "192.0.2.10".parse().expect("ip"),
        )));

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
            .replace(record("app.test", "192.0.2.10", None))
            .expect("record");
        let mut headers = Headers::new();
        headers.push(b"x-before", b"unchanged");
        let before = headers.clone();
        assert_eq!(
            clearances.apply(&https("app.test"), &mut headers),
            Err(ApplyError::EgressUnavailable)
        );
        assert_eq!(headers, before);

        clearances.bind_egress_provider(Arc::new(FixedEgress::new(
            "192.0.2.11".parse().expect("ip"),
        )));
        let error = clearances
            .apply(&https("app.test"), &mut headers)
            .expect_err("mismatch");
        assert_eq!(error, ApplyError::EgressMismatch);
        let shown = format!("{error:?} {error}");
        assert!(!shown.contains("192.0.2"));
        assert!(!shown.contains("credential-marker"));
        assert_eq!(headers, before);
    }

    #[test]
    fn concurrent_sessions_share_atomic_replacements() {
        let clearances = Clearances::memory(clock(20));
        clearances.bind_egress_provider(Arc::new(FixedEgress::new(
            "192.0.2.10".parse().expect("ip"),
        )));
        let mut threads = Vec::new();
        for marker in 0..4 {
            let clearances = clearances.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let mut value = record("app.test", "192.0.2.10", None);
                    value.user_agent = Secret::new(format!("Agent/{marker}"));
                    clearances.replace(value).expect("replace");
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
