//! Client-side interception.
//!
//! Per-connection clone of the base `ServerConfig` with a resolver that knows the
//! CONNECT host, ALPN `http/1.1`, client TLS facts recorded on the flow.
//!
//! # Shape
//!
//! asupersync's `TlsAcceptor` has no `ClientHello` hook (spike 1, friction
//! item 3), so every intercepted connection gets its own `ServerConfig`: a
//! clone of the base config of the current [`Minter`] (built once per minter
//! and cached here, so a `ca regenerate` that swaps the minter gets a new
//! base on the next handshake) with
//!
//! - a certificate resolver that mints (or takes from the leaf cache) the leaf
//!   for the client's server name, else for the `CONNECT` authority (always
//!   so for a bare-IP target: TLS carries no address as SNI), and records
//!   what the `ClientHello` asked for;
//! - ALPN `http/1.1` only: M1 is HTTP/1 (plan 1.3). A client that offers ALPN
//!   without `http/1.1` gets rustls's `no_application_protocol` alert; one
//!   that offers none gets no ALPN.
//!
//! The base config takes its time from the engine's clock
//! (`Minter::base_server_config` uses `builder_with_details`), so the lab's
//! virtual dates apply. The handshake runs under the handshake timeout on the
//! `Cx` timer (virtual in the lab).
//!
//! # Failures
//!
//! A failed handshake is a [`HandshakeFailure`] with a [`FailureKind`]: the
//! client rejected the certificate (an alert such as `unknown_ca`: it does
//! not trust the teapot CA, or it pins), no certificate could be served (a
//! refused server name, a root that expired), a protocol mismatch, a client
//! that closed or reset mid-handshake, the timeout, or cancellation. Nothing
//! a peer sent reaches the failure's text except a name from a fixed list
//! (the alert) and canonical host names. The caller counts it
//! (`obs::counters`), notes it per host ([`ClientFailures`]) and records it
//! on a flow (`crate::connect`).
//!
//! Owner: bn-3cn.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::tls::{TlsAcceptor, TlsError, TlsStream};
use asupersync::types::Time;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{AlertDescription, ServerConfig};
use teapot_core::flow::TlsFacts;
use time::OffsetDateTime;

use super::client_failures::ClientFailures;
use crate::ca::mint::{LeafName, MintError};
use crate::ca::resolver::{ConnectionResolver, Minter};
use crate::passthrough::Passthrough;
use crate::stream::ConnStream;
use crate::text::stamp;

/// The one ALPN protocol teapot offers to clients in M1.
pub const HTTP_1_1: &[u8] = b"http/1.1";
/// ALPN selected for an intercepted HTTP/2 connection.
pub const HTTP_2: &[u8] = b"h2";

/// Default handshake timeout: from the first byte of the `ClientHello` to
/// the end of the handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Most ALPN protocols of one hello that are kept for the record.
const MAX_ALPN_KEPT: usize = 16;

/// Alerts that mean "the client rejected the certificate".
///
/// `DecryptError` (bn-1mko) is what a client sends when the leaf's signature
/// does not verify: it trusts another CA with teapot's CA name, the one from
/// before `teapot ca regenerate` (rustls and OpenSSL both send it). It can
/// also mean a key mismatch in `Finished`, which no working client causes,
/// so it counts as a rejection.
const CERTIFICATE_ALERTS: [AlertDescription; 7] = [
    AlertDescription::UnknownCA,
    AlertDescription::BadCertificate,
    AlertDescription::CertificateUnknown,
    AlertDescription::UnsupportedCertificate,
    AlertDescription::CertificateExpired,
    AlertDescription::CertificateRevoked,
    AlertDescription::DecryptError,
];

/// Why a client handshake failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    /// The client rejected teapot's certificate: it does not trust the
    /// teapot CA (or pins the real server's key).
    CertificateRejected,
    /// teapot had no certificate to serve: the server name was refused, or
    /// minting failed (the root expired, the clock is wrong).
    NoCertificate,
    /// No common protocol version, cipher suite or ALPN protocol, or the
    /// client broke the protocol.
    Protocol,
    /// The client closed or reset the connection mid-handshake.
    Closed,
    /// The handshake did not finish within the handshake timeout.
    TimedOut,
    /// The connection's task was cancelled (shutdown).
    Cancelled,
}

impl FailureKind {
    /// Stable code for logs, flow errors and JSON.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CertificateRejected => "client-rejected-certificate",
            Self::NoCertificate => "no-certificate",
            Self::Protocol => "client-tls-protocol",
            Self::Closed => "client-closed-handshake",
            Self::TimedOut => "client-handshake-timeout",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// A failed client handshake.
#[derive(Debug, Clone, PartialEq)]
pub struct HandshakeFailure {
    /// Why.
    pub kind: FailureKind,
    /// The name the leaf was (or would have been) minted for.
    pub name: Option<LeafName>,
    /// The alert the client sent, when it is one of the known names.
    pub alert: Option<&'static str>,
    /// Why no certificate was served, for [`FailureKind::NoCertificate`].
    /// Boxed, as is the next: the error stays small.
    pub mint_error: Option<Box<MintError>>,
    /// When the certificate that was served ends.
    pub ends: Option<Box<CertificateEnd>>,
}

/// The end of a certificate teapot served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateEnd {
    /// Its `not_after`.
    pub at: OffsetDateTime,
    /// Whether the teapot CA ends then too.
    pub with_ca: bool,
}

impl HandshakeFailure {
    const fn new(kind: FailureKind) -> Self {
        Self {
            kind,
            name: None,
            alert: None,
            mint_error: None,
            ends: None,
        }
    }

    /// One line for people: what happened and what to do. Carries no byte
    /// a peer chose except canonical host names and a known alert name.
    #[must_use]
    pub fn message(&self) -> String {
        let host = self
            .name
            .as_ref()
            .map_or_else(String::new, |n| format!(" for {n}"));
        let alert = self
            .alert
            .map_or_else(String::new, |a| format!(" (alert {a})"));
        match self.kind {
            FailureKind::CertificateRejected
                if self.alert == AlertDescription::DecryptError.as_str() =>
            {
                format!(
                    "the client rejected teapot's certificate{host}{alert}: its signature did not \
                     verify, so the client most likely trusts an older teapot CA (from before \
                     `teapot ca regenerate`); install the current CA with `teapot ca install`"
                )
            }
            // The cache serves only a leaf that is valid by teapot's clock, so
            // the two clocks disagree; the alert does not say which is wrong.
            FailureKind::CertificateRejected
                if self.alert == AlertDescription::CertificateExpired.as_str() =>
            {
                let ends = self.ends.as_ref().map_or_else(String::new, |end| {
                    let what = if end.with_ca {
                        "the certificate and the teapot CA end"
                    } else {
                        "the certificate ends"
                    };
                    format!(" ({what} at {})", stamp(end.at))
                });
                let renew = if self.ends.as_ref().is_some_and(|end| end.with_ca) {
                    "; if the CA is at its end, make a new one with `teapot ca regenerate`"
                } else {
                    ""
                };
                format!(
                    "the client rejected teapot's certificate{host}{alert}: it is not valid now \
                     by the client's clock, but it is by this machine's{ends}, so the two clocks \
                     disagree; check the date and time on both{renew}"
                )
            }
            FailureKind::CertificateRejected => format!(
                "the client rejected teapot's certificate{host}{alert}: it does not trust the \
                 teapot CA, its clock or this machine's is days off, or it pins the server's \
                 own certificate; install the CA with `teapot ca install`, check the date on \
                 both, or let the host pass through"
            ),
            FailureKind::NoCertificate => {
                let why = self.mint_error.as_ref().map_or_else(
                    || "the server name was refused".to_owned(),
                    ToString::to_string,
                );
                format!("teapot had no certificate to serve{host}: {why}")
            }
            FailureKind::Protocol => format!(
                "the client and teapot found no common TLS protocol{host}{alert} (teapot offers \
                 TLS 1.2 and 1.3, ALPN http/1.1 only)"
            ),
            FailureKind::Closed => {
                format!("the client closed the connection during the TLS handshake{host}")
            }
            FailureKind::TimedOut => {
                format!("the client did not finish the TLS handshake in time{host}")
            }
            FailureKind::Cancelled => format!("the TLS handshake was cancelled{host}"),
        }
    }
}

impl fmt::Display for HandshakeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "client TLS handshake failed ({}); {}",
            self.kind,
            self.message()
        )
    }
}

impl std::error::Error for HandshakeFailure {}

/// An intercepted client connection, after the handshake.
pub struct Intercepted<S> {
    /// The decrypted stream.
    pub stream: TlsStream<S>,
    /// What was negotiated, for `ConnectionFacts::client_tls`.
    pub facts: TlsFacts,
    /// The name the leaf was minted for.
    pub name: LeafName,
    /// The ALPN protocols the client offered, raw, at most 16.
    pub offered_alpn: Vec<Vec<u8>>,
}

impl<S> fmt::Debug for Intercepted<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Intercepted")
            .field("facts", &self.facts)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Settings of the client side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterceptSettings {
    /// From the start of the handshake to its end.
    pub handshake_timeout: Duration,
}

impl Default for InterceptSettings {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

/// The base config of one minter.
struct Base {
    minter: Arc<Minter>,
    config: Arc<ServerConfig>,
}

/// Shared by every connection of an engine: the cached base config, the
/// per-host failure counts, the settings, and what is never intercepted
/// (`crate::passthrough`, bn-1v0).
pub struct Interception {
    base: Mutex<Option<Base>>,
    failures: ClientFailures,
    settings: InterceptSettings,
    passthrough: Passthrough,
    http2: Option<crate::h2::driver::Limits>,
}

impl Default for Interception {
    fn default() -> Self {
        Self::new(InterceptSettings::default())
    }
}

impl fmt::Debug for Interception {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Interception")
            .field("settings", &self.settings)
            .field("failures", &self.failures)
            .field("passthrough", &self.passthrough)
            .finish_non_exhaustive()
    }
}

/// What the resolver saw of one `ClientHello`.
#[derive(Debug, Default)]
struct Hello {
    asked: bool,
    name: Option<LeafName>,
    mint_error: Option<MintError>,
    ends: Option<CertificateEnd>,
    offered_alpn: Vec<Vec<u8>>,
}

/// The per-connection resolver: the minter's, plus a record of the hello.
struct RecordingResolver {
    minter: Arc<Minter>,
    names: Arc<ConnectionResolver>,
    hello: Arc<Mutex<Hello>>,
}

impl fmt::Debug for RecordingResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordingResolver")
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Each guarded value is replaced whole: a poisoned lock is still usable.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ResolvesServerCert for RecordingResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let offered: Vec<Vec<u8>> = hello.alpn().map_or_else(Vec::new, |protocols| {
            protocols.take(MAX_ALPN_KEPT).map(<[u8]>::to_vec).collect()
        });
        let outcome = self
            .names
            .name_for(hello.server_name())
            .and_then(|name| self.minter.leaf(&name).map(|leaf| (name, leaf)));
        let mut seen = lock(&self.hello);
        seen.asked = true;
        seen.offered_alpn = offered;
        match outcome {
            Ok((name, leaf)) => {
                seen.name = Some(name);
                seen.ends = Some(CertificateEnd {
                    at: leaf.not_after(),
                    with_ca: leaf.not_after() >= self.minter.authority().not_after(),
                });
                Some(leaf.certified_key())
            }
            Err(error) => {
                // The name is hostile: only the reason is logged.
                tracing::debug!(error = %error, "no leaf certificate for this client handshake");
                seen.mint_error = Some(error);
                None
            }
        }
    }
}

impl Interception {
    /// With `settings`, no cached base config and no failures counted.
    #[must_use]
    pub fn new(settings: InterceptSettings) -> Self {
        Self {
            base: Mutex::new(None),
            failures: ClientFailures::default(),
            settings,
            passthrough: Passthrough::default(),
            http2: None,
        }
    }

    /// With `passthrough` (built from `[ignore-hosts]`) in place of the
    /// empty default.
    #[must_use]
    pub fn with_passthrough(mut self, passthrough: Passthrough) -> Self {
        self.passthrough = passthrough;
        self
    }

    /// Enables native HTTP/2 on intercepted TLS when limits are supplied.
    #[must_use]
    pub const fn with_http2(mut self, http2: Option<crate::h2::driver::Limits>) -> Self {
        self.http2 = http2;
        self
    }

    /// The limits used after HTTP/2 is negotiated.
    #[must_use]
    pub const fn http2(&self) -> Option<crate::h2::driver::Limits> {
        self.http2
    }

    /// What is never intercepted (bn-1v0).
    #[must_use]
    pub const fn passthrough(&self) -> &Passthrough {
        &self.passthrough
    }

    /// The settings.
    #[must_use]
    pub const fn settings(&self) -> InterceptSettings {
        self.settings
    }

    /// Client TLS failures per host (bn-1v0 reads them).
    #[must_use]
    pub const fn failures(&self) -> &ClientFailures {
        &self.failures
    }

    /// The base config of `minter`, built once per minter.
    fn base_for(&self, minter: &Arc<Minter>) -> Result<Arc<ServerConfig>, rustls::Error> {
        let mut base = lock(&self.base);
        if let Some(b) = base.as_ref().filter(|b| Arc::ptr_eq(&b.minter, minter)) {
            return Ok(Arc::clone(&b.config));
        }
        let config = Arc::new(minter.base_server_config()?);
        *base = Some(Base {
            minter: Arc::clone(minter),
            config: Arc::clone(&config),
        });
        drop(base);
        Ok(config)
    }

    /// The `ServerConfig` for one connection whose `CONNECT` authority gave
    /// `fallback`, and the record its resolver fills.
    fn config_for(
        &self,
        minter: &Arc<Minter>,
        fallback: Option<LeafName>,
    ) -> Result<(ServerConfig, Arc<Mutex<Hello>>), rustls::Error> {
        let base = self.base_for(minter)?;
        let hello = Arc::new(Mutex::new(Hello::default()));
        let mut config = ServerConfig::clone(&base);
        config.cert_resolver = Arc::new(RecordingResolver {
            minter: Arc::clone(minter),
            names: minter.resolver(fallback),
            hello: Arc::clone(&hello),
        });
        // M6 (notes/m6-layout.md): native ALPN selection.
        // bn-ksw5: HTTP/2 and HTTP/1.1 offer on the eligible path.
        config.alpn_protocols = if self.http2.is_some() {
            vec![HTTP_2.to_vec(), HTTP_1_1.to_vec()]
        } else {
            vec![HTTP_1_1.to_vec()]
        };
        Ok((config, hello))
    }

    /// Terminates the client's TLS on `stream` with a leaf from `minter`
    /// for the client's server name, else `fallback` (the `CONNECT`
    /// authority). Runs under the handshake timeout. Notes the outcome in
    /// [`Interception::failures`]; counting and recording are the caller's.
    ///
    /// # Errors
    ///
    /// The [`HandshakeFailure`].
    pub async fn accept<S: ConnStream>(
        &self,
        cx: &Cx,
        stream: S,
        minter: &Arc<Minter>,
        fallback: Option<LeafName>,
    ) -> Result<Intercepted<S>, HandshakeFailure> {
        let host = fallback.clone();
        let (config, hello) = match self.config_for(minter, fallback) {
            Ok(parts) => parts,
            Err(error) => {
                tracing::warn!(error = %error, "no TLS server configuration for interception");
                return Err(HandshakeFailure {
                    name: host,
                    ..HandshakeFailure::new(FailureKind::NoCertificate)
                });
            }
        };
        let acceptor = TlsAcceptor::new(config);
        let result = asupersync::time::timeout(
            cx.now(),
            self.settings.handshake_timeout,
            acceptor.accept(stream),
        )
        .await;
        let seen = std::mem::take(&mut *lock(&hello));
        let name = seen.name.clone().or(host);
        let outcome = match result {
            Ok(Ok(stream)) => {
                let facts = TlsFacts {
                    version: stream
                        .protocol_version()
                        .map_or_else(String::new, |v| format!("{v:?}")),
                    cipher: stream
                        .negotiated_cipher_suite()
                        .map_or_else(String::new, |c| format!("{c:?}")),
                    sni: stream.sni_hostname().map(str::to_owned),
                    alpn: stream.alpn_protocol().map(Into::into),
                };
                match seen.name {
                    Some(name) => Ok(Intercepted {
                        stream,
                        facts,
                        name,
                        offered_alpn: seen.offered_alpn,
                    }),
                    // A finished handshake always asked the resolver.
                    None => Err(HandshakeFailure::new(FailureKind::NoCertificate)),
                }
            }
            Ok(Err(error)) => Err(classify(&error, &seen)),
            Err(elapsed) => Err(HandshakeFailure::new(elapsed_kind(
                cx.now(),
                elapsed.deadline(),
                cx.is_cancel_requested(),
            ))),
        };
        match outcome {
            Ok(done) => {
                self.failures.record_success(&done.name);
                Ok(done)
            }
            Err(mut failure) => {
                failure.name.clone_from(&name);
                failure.ends = seen.ends.map(Box::new);
                if failure.kind == FailureKind::NoCertificate {
                    failure.mint_error = seen.mint_error.map(Box::new);
                }
                if let Some(name) = &name
                    && failure.kind != FailureKind::Cancelled
                {
                    self.failures.record_failure(name, failure.kind);
                }
                Err(failure)
            }
        }
    }
}

/// What an elapsed handshake timeout means (bn-309o). A timeout that ended
/// before its deadline was cut short by cancellation. One that reached its
/// deadline is a timeout even when a cancellation is pending by the time it
/// is looked at: the timeout dropped the stream, so the client already saw
/// the connection close and may have stopped the engine because of it (a
/// shutdown right after). Calling that `Cancelled` left the flow and its
/// server name unrecorded.
fn elapsed_kind(now: Time, deadline: Time, cancel_requested: bool) -> FailureKind {
    if cancel_requested && now < deadline {
        FailureKind::Cancelled
    } else {
        FailureKind::TimedOut
    }
}

/// The failure for a handshake error.
fn classify(error: &TlsError, seen: &Hello) -> HandshakeFailure {
    if seen.asked && seen.name.is_none() {
        return HandshakeFailure::new(FailureKind::NoCertificate);
    }
    match error {
        TlsError::Io(e) if e.kind() == std::io::ErrorKind::Interrupted => {
            HandshakeFailure::new(FailureKind::Cancelled)
        }
        TlsError::Io(_) => HandshakeFailure::new(FailureKind::Closed),
        TlsError::Timeout(_) => HandshakeFailure::new(FailureKind::TimedOut),
        TlsError::Handshake(text) => classify_text(text),
        _ => HandshakeFailure::new(FailureKind::Protocol),
    }
}

/// asupersync reports a rustls handshake error only as its text
/// (`TlsError::Handshake(error.to_string())`), so the typed alert is
/// recovered first ([`received_alert`]) and the failure classified from it.
fn classify_text(text: &str) -> HandshakeFailure {
    if text.contains("closed during handshake") {
        return HandshakeFailure::new(FailureKind::Closed);
    }
    let Some(alert) = received_alert(text) else {
        return HandshakeFailure::new(FailureKind::Protocol);
    };
    let kind = if CERTIFICATE_ALERTS.contains(&alert) {
        FailureKind::CertificateRejected
    } else {
        FailureKind::Protocol
    };
    HandshakeFailure {
        // rustls's own name for a known alert: a fixed string.
        alert: alert.as_str(),
        ..HandshakeFailure::new(kind)
    }
}

/// The alert of a `rustls::Error::AlertReceived` from its text: the known
/// alert whose error renders exactly as `text`. No peer byte is parsed (an
/// unknown alert code is `None`).
fn received_alert(text: &str) -> Option<AlertDescription> {
    (0..=u8::MAX)
        .map(AlertDescription::from)
        .filter(|alert| alert.as_str().is_some())
        .find(|alert| rustls::Error::AlertReceived(*alert).to_string() == text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How asupersync reports a rustls handshake error.
    fn reported(error: &rustls::Error) -> String {
        error.to_string()
    }

    /// bn-309o: a timeout that reached its deadline stays a timeout when a
    /// cancellation arrived after it (the client saw the close and stopped
    /// the engine); one cut short before its deadline is a cancellation.
    #[test]
    fn a_timeout_at_its_deadline_is_a_timeout_even_with_a_later_cancel() {
        let deadline = Time::from_secs(10);
        let before = Time::from_secs(3);
        let after = Time::from_nanos(10_000_000_001);
        assert_eq!(
            elapsed_kind(deadline, deadline, true),
            FailureKind::TimedOut
        );
        assert_eq!(elapsed_kind(after, deadline, true), FailureKind::TimedOut);
        assert_eq!(elapsed_kind(after, deadline, false), FailureKind::TimedOut);
        assert_eq!(elapsed_kind(before, deadline, true), FailureKind::Cancelled);
        assert_eq!(elapsed_kind(before, deadline, false), FailureKind::TimedOut);
    }

    #[test]
    fn alerts_are_classified_from_a_fixed_list() {
        let f = classify_text(&reported(&rustls::Error::AlertReceived(
            AlertDescription::UnknownCA,
        )));
        assert_eq!(f.kind, FailureKind::CertificateRejected);
        assert_eq!(f.alert, Some("UnknownCA"));
        let f = classify_text("received fatal alert: NoApplicationProtocol");
        assert_eq!(f.kind, FailureKind::Protocol);
        assert_eq!(f.alert, Some("NoApplicationProtocol"));
        let f = classify_text("received fatal alert: \x1b[31mEvil\n");
        assert_eq!((f.kind, f.alert), (FailureKind::Protocol, None));
        let unknown = reported(&rustls::Error::AlertReceived(AlertDescription::from(0xee)));
        let f = classify_text(&unknown);
        assert_eq!((f.kind, f.alert), (FailureKind::Protocol, None));
        let f = classify_text("received fatal alert: UnknownCA and more");
        assert_eq!((f.kind, f.alert), (FailureKind::Protocol, None));
        assert_eq!(
            classify_text("connection closed during handshake").kind,
            FailureKind::Closed
        );
    }

    /// bn-1mko: a client that trusts a stale teapot CA fails the leaf's
    /// signature; it is told to install the current CA, and the pinned-client
    /// count takes it as a rejection like `unknown_ca`.
    #[test]
    fn a_failed_signature_is_a_certificate_rejection_counted_as_one() {
        for alert in [
            AlertDescription::DecryptError,
            AlertDescription::BadCertificate,
            AlertDescription::UnknownCA,
        ] {
            let f = classify_text(&reported(&rustls::Error::AlertReceived(alert)));
            assert_eq!(f.kind, FailureKind::CertificateRejected, "{alert:?}");
            assert_eq!(f.alert, alert.as_str());
            assert!(f.message().contains("teapot ca install"), "{}", f.message());
            let failures = ClientFailures::default();
            let host = LeafName::from_server_name(b"app.example.test").expect("name");
            failures.record_failure(&host, f.kind);
            failures.record_failure(&host, f.kind);
            assert_eq!(
                failures.get(&host).map(|h| h.rejected_in_a_row),
                Some(2),
                "{alert:?}"
            );
        }
        let stale = classify_text(&reported(&rustls::Error::AlertReceived(
            AlertDescription::DecryptError,
        )));
        assert!(
            stale.message().contains("teapot ca regenerate"),
            "{}",
            stale.message()
        );
    }

    /// bn-1l8l9, bn-376nf: leaves last a week, so clocks that are days apart
    /// make a client refuse them. The alert does not say which one is wrong,
    /// and more trust would not help.
    #[test]
    fn an_expired_certificate_is_put_down_to_two_clocks_that_disagree() {
        let mut f = classify_text(&reported(&rustls::Error::AlertReceived(
            AlertDescription::CertificateExpired,
        )));
        assert_eq!(f.kind, FailureKind::CertificateRejected);
        for (ends, named, renew) in [
            (None, "", false),
            (
                Some(false),
                "(the certificate ends at 2030-03-10T05:06:07Z)",
                false,
            ),
            (
                Some(true),
                "(the certificate and the teapot CA end at 2030-03-10T05:06:07Z)",
                true,
            ),
        ] {
            f.ends = ends.map(|with_ca| {
                Box::new(CertificateEnd {
                    at: time::macros::datetime!(2030-03-10 05:06:07 UTC),
                    with_ca,
                })
            });
            let text = f.message();
            assert!(text.contains("check the date and time on both"), "{text}");
            assert!(text.contains(named), "{text}");
            assert_eq!(text.contains("teapot ca regenerate"), renew, "{text}");
            assert!(!text.contains("teapot ca install"), "{text}");
        }
    }

    #[test]
    fn messages_carry_no_peer_text() {
        let f = HandshakeFailure {
            name: LeafName::from_server_name(b"app.example.test").ok(),
            alert: Some("UnknownCA"),
            ..HandshakeFailure::new(FailureKind::CertificateRejected)
        };
        let text = f.to_string();
        assert!(text.contains("client-rejected-certificate"), "{text}");
        assert!(
            text.contains("for app.example.test (alert UnknownCA)"),
            "{text}"
        );
        assert!(text.contains("teapot ca install"), "{text}");
        for kind in [
            FailureKind::NoCertificate,
            FailureKind::Protocol,
            FailureKind::Closed,
            FailureKind::TimedOut,
            FailureKind::Cancelled,
        ] {
            assert_ne!(HandshakeFailure::new(kind).message(), "");
        }
    }
}
