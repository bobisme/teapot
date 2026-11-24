//! Upstream `rustls::ClientConfig`: native roots plus the recording verifier,
//! passed to `TlsConnector::new` (not `TlsConnectorBuilder`).
//!
//! A non-CA extra trust anchor is used or refused with an error, never dropped.
//!
//! [`UpstreamTls`] is built once at start-up from [`TrustSettings`]: the
//! system roots (`rustls-native-certs`, which honours `SSL_CERT_FILE` and
//! `SSL_CERT_DIR`) and any extra anchors. asupersync's `TlsConnectorBuilder`
//! is not used: it silently drops an added root without `CA:TRUE`, fails when
//! none are left, and ignores the environment variables (spike 1). Here an
//! extra anchor goes to rustls's `RootCertStore::add`, which takes any
//! well-formed certificate, CA or not, as an anchor; one it cannot parse is
//! [`ClientConfigError::BadAnchor`]. Nothing is filtered.
//!
//! The config:
//!
//! - built with `builder_with_details` and the engine's [`ClockTimeProvider`],
//!   so certificate expiry follows the engine's clock (virtual in the lab);
//! - ALPN `http/1.1` by default, with an explicit HTTP/2-capable offer;
//! - session resumption off. A resumed session skips certificate
//!   verification, so nothing would be recorded, and a ticket from one
//!   checked address must not carry over to another;
//! - SNI on: the connector passes the canonical name, or the IP literal, for
//!   which rustls sends no SNI and verifies an IP subject alternative name.
//!
//! [`UpstreamTls::for_connection`] clones it per connection with a fresh
//! [`RecordingVerifier`] and its [`VerifySlot`]; the clone is a few `Arc`
//! copies.
//!
//! Client certificates per host (plan 6.3) are not in M1.
//!
//! Owner: bn-3as.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustls::client::Resumption;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};

use super::verify::{RecordingVerifier, VerifySlot};
use crate::clock::{ClockTimeProvider, SharedClock};

/// HTTP/2 ALPN protocol identifier.
pub const ALPN_HTTP2: &[u8] = b"h2";

/// HTTP/1.1 ALPN protocol identifier.
pub const ALPN_HTTP1: &[u8] = b"http/1.1";

/// Where trust comes from.
#[derive(Debug, Clone, Default)]
pub struct TrustSettings {
    /// Load the system roots. Off in the lab, where the test's own CA is the
    /// only anchor.
    pub native_roots: bool,
    /// Extra anchors, DER. Each one is used as given, CA or not.
    pub extra_anchors: Vec<Vec<u8>>,
}

impl TrustSettings {
    /// The system roots and nothing else.
    #[must_use]
    pub const fn system() -> Self {
        Self {
            native_roots: true,
            extra_anchors: Vec::new(),
        }
    }

    /// Only `anchors` (DER).
    #[must_use]
    pub const fn only(anchors: Vec<Vec<u8>>) -> Self {
        Self {
            native_roots: false,
            extra_anchors: anchors,
        }
    }
}

/// How many anchors went into the store, for `doctor` and the start-up log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RootsReport {
    /// System roots added.
    pub native_added: usize,
    /// System root files or certificates that could not be read or parsed.
    pub native_unusable: usize,
    /// Extra anchors added.
    pub extra_added: usize,
}

/// The upstream TLS configuration could not be built.
#[derive(Debug, thiserror::Error)]
pub enum ClientConfigError {
    /// An extra anchor is not a certificate rustls can use as an anchor.
    #[error("extra trust anchor {index} cannot be used: {reason}")]
    BadAnchor {
        /// Its position in [`TrustSettings::extra_anchors`].
        index: usize,
        /// rustls's reason.
        reason: String,
    },
    /// No anchor at all: nothing could ever verify.
    #[error("no trust anchors: no usable system roots and no extra anchors")]
    NoRoots,
    /// rustls refused the verifier or the protocol versions.
    #[error("cannot build the upstream TLS config: {0}")]
    Build(String),
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The upstream TLS configuration (see the module docs).
#[derive(Debug, Clone)]
pub struct UpstreamTls {
    base: Arc<ClientConfig>,
    verifier: Arc<dyn ServerCertVerifier>,
    roots: RootsReport,
    id: u64,
}

impl UpstreamTls {
    /// Builds the configuration, reading the system roots when asked.
    ///
    /// # Errors
    ///
    /// [`ClientConfigError::BadAnchor`] for an extra anchor rustls cannot
    /// use, [`ClientConfigError::NoRoots`] when there is no anchor at all.
    pub fn new(clock: SharedClock, trust: &TrustSettings) -> Result<Self, ClientConfigError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Self::with_provider(clock, trust, provider)
    }

    /// As [`UpstreamTls::new`] with a given crypto provider.
    ///
    /// # Errors
    ///
    /// As [`UpstreamTls::new`].
    pub fn with_provider(
        clock: SharedClock,
        trust: &TrustSettings,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, ClientConfigError> {
        let mut store = RootCertStore::empty();
        let mut roots = RootsReport::default();
        if trust.native_roots {
            let native = rustls_native_certs::load_native_certs();
            let (added, ignored) = store.add_parsable_certificates(native.certs);
            roots.native_added = added;
            roots.native_unusable = ignored + native.errors.len();
        }
        for (index, der) in trust.extra_anchors.iter().enumerate() {
            store.add(CertificateDer::from(der.clone())).map_err(|e| {
                ClientConfigError::BadAnchor {
                    index,
                    reason: e.to_string(),
                }
            })?;
            roots.extra_added += 1;
        }
        if store.is_empty() {
            return Err(ClientConfigError::NoRoots);
        }
        let verifier: Arc<dyn ServerCertVerifier> =
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider))
                .build()
                .map_err(|e| ClientConfigError::Build(e.to_string()))?;
        let time = ClockTimeProvider::new(clock).into_provider();
        let mut base = ClientConfig::builder_with_details(provider, time)
            .with_safe_default_protocol_versions()
            .map_err(|e| ClientConfigError::Build(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier))
            .with_no_client_auth();
        // M6 (notes/m6-layout.md): native ALPN selection.
        // bn-1nh4: HTTP/2 and HTTP/1.1 offer on the eligible path.
        base.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
        base.resumption = Resumption::disabled();
        base.enable_sni = true;
        Ok(Self {
            base: Arc::new(base),
            verifier,
            roots,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// What went into the root store.
    #[must_use]
    pub const fn roots(&self) -> RootsReport {
        self.roots
    }

    /// An identity for this configuration, part of the pool key: a pooled
    /// connection made under another configuration is never reused.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// The config for one connection, with a recording verifier writing to
    /// the returned slot. `insecure` lets a failed verification through
    /// (recorded as overridden).
    #[must_use]
    pub fn for_connection(&self, insecure: bool) -> (ClientConfig, VerifySlot) {
        self.for_connection_with_http2(insecure, false)
    }

    /// Builds a per-connection configuration with an explicit protocol offer.
    /// Callers must only enable HTTP/2 when they can handle the negotiated protocol,
    /// and must keep pooled connections with different offers separate.
    #[must_use]
    pub fn for_connection_with_http2(
        &self,
        insecure: bool,
        http2: bool,
    ) -> (ClientConfig, VerifySlot) {
        let slot = VerifySlot::new();
        let mut config = (*self.base).clone();
        if http2 {
            config.alpn_protocols = vec![ALPN_HTTP2.to_vec(), ALPN_HTTP1.to_vec()];
        }
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(RecordingVerifier::new(
                Arc::clone(&self.verifier),
                slot.clone(),
                insecure,
            )));
        (config, slot)
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, IsCa, KeyPair};

    use super::*;
    use crate::clock::SystemClock;

    fn self_signed(is_ca: bool) -> Vec<u8> {
        let mut params = CertificateParams::new(vec!["leaf.test".to_owned()]).expect("params");
        params.is_ca = if is_ca {
            IsCa::Ca(rcgen::BasicConstraints::Unconstrained)
        } else {
            IsCa::ExplicitNoCa
        };
        let key = KeyPair::generate().expect("key");
        params.self_signed(&key).expect("cert").der().to_vec()
    }

    #[test]
    fn a_non_ca_anchor_is_used_not_dropped() {
        let tls = UpstreamTls::new(
            SystemClock::shared(),
            &TrustSettings::only(vec![self_signed(false), self_signed(true)]),
        )
        .expect("config");
        assert_eq!(tls.roots().extra_added, 2);
        assert_eq!(tls.roots().native_added, 0);
    }

    #[test]
    fn an_unusable_anchor_is_an_error_naming_it() {
        let err = UpstreamTls::new(
            SystemClock::shared(),
            &TrustSettings::only(vec![self_signed(true), b"not a certificate".to_vec()]),
        )
        .expect_err("garbage anchor");
        assert!(
            matches!(&err, ClientConfigError::BadAnchor { index: 1, .. }),
            "{err}"
        );
    }

    #[test]
    fn no_anchor_at_all_is_an_error() {
        let err = UpstreamTls::new(SystemClock::shared(), &TrustSettings::only(Vec::new()))
            .expect_err("empty");
        assert!(matches!(err, ClientConfigError::NoRoots));
    }

    #[test]
    fn per_connection_configs_offer_http1_and_never_resume() {
        let tls = UpstreamTls::new(
            SystemClock::shared(),
            &TrustSettings::only(vec![self_signed(true)]),
        )
        .expect("config");
        let (config, slot) = tls.for_connection(false);
        // M6 (notes/m6-layout.md): native ALPN coverage.
        // bn-1nh4: Keep coverage for the HTTP/1-only default path.
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(config.enable_sni);
        assert!(slot.take().is_none());
        let (h2_config, h2_slot) = tls.for_connection_with_http2(false, true);
        assert_eq!(
            h2_config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert!(h2_config.enable_sni);
        assert!(h2_slot.take().is_none());
        assert_eq!(
            tls.for_connection(false).0.alpn_protocols,
            vec![b"http/1.1".to_vec()]
        );
        let other = UpstreamTls::new(
            SystemClock::shared(),
            &TrustSettings::only(vec![self_signed(true)]),
        )
        .expect("config");
        assert_ne!(tls.id(), other.id());
    }
}
