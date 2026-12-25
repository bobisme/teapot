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
//! - only the key exchange group a site took is remembered ([`super::kx_hints`]),
//!   apart for connections that let a failed verification through;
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

use super::kx_hints::KxHints;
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
    trust_anchors: Arc<[Vec<u8>]>,
    roots: RootsReport,
    id: u64,
    hints: Arc<KxHints>,
    /// Of connections that let a failed verification through.
    insecure_hints: Arc<KxHints>,
}

impl UpstreamTls {
    /// Builds the configuration, reading the system roots when asked.
    ///
    /// # Errors
    ///
    /// [`ClientConfigError::BadAnchor`] for an extra anchor rustls cannot
    /// use, [`ClientConfigError::NoRoots`] when there is no anchor at all.
    pub fn new(clock: SharedClock, trust: &TrustSettings) -> Result<Self, ClientConfigError> {
        let provider = teapot_tls::provider();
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
        let mut trust_anchors = Vec::new();
        let mut roots = RootsReport::default();
        if trust.native_roots {
            let native = rustls_native_certs::load_native_certs();
            roots.native_unusable = native.errors.len();
            for certificate in native.certs {
                match store.add(certificate.clone()) {
                    Ok(()) => {
                        roots.native_added += 1;
                        trust_anchors.push(certificate.as_ref().to_vec());
                    }
                    Err(_) => roots.native_unusable += 1,
                }
            }
        }
        for (index, der) in trust.extra_anchors.iter().enumerate() {
            store.add(CertificateDer::from(der.clone())).map_err(|e| {
                ClientConfigError::BadAnchor {
                    index,
                    reason: e.to_string(),
                }
            })?;
            roots.extra_added += 1;
            trust_anchors.push(der.clone());
        }
        if store.is_empty() {
            return Err(ClientConfigError::NoRoots);
        }
        let verifier: Arc<dyn ServerCertVerifier> =
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider))
                .build()
                .map_err(|e| ClientConfigError::Build(e.to_string()))?;
        let hints = || Arc::new(KxHints::new(&provider.kx_groups));
        let (hints, insecure_hints) = (hints(), hints());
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
            trust_anchors: trust_anchors.into(),
            roots,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            hints,
            insecure_hints,
        })
    }

    /// What went into the root store.
    #[must_use]
    pub const fn roots(&self) -> RootsReport {
        self.roots
    }

    /// The exact DER anchors accepted into the native verifier at startup.
    ///
    /// Alternate TLS implementations must build their verifier from this
    /// snapshot rather than rereading system paths or selecting their own
    /// root bundle.
    #[must_use]
    pub fn trust_anchors(&self) -> &[Vec<u8>] {
        &self.trust_anchors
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
        let hints = if insecure {
            &self.insecure_hints
        } else {
            &self.hints
        };
        hints.install(&mut config);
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
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::client::{ClientHelloShape, KeyShareSelection, KeyShareSelector, Tls12Resumption};
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
    use rustls::{
        ClientConnection, HandshakeKind, NamedGroup, ServerConfig, ServerConnection,
        SupportedProtocolVersion,
    };
    use teapot_core::flow::connection::Verification;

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

    struct TestChain {
        root: Vec<u8>,
        leaf: CertificateDer<'static>,
        key: Vec<u8>,
    }

    fn test_chain(name: &str) -> TestChain {
        let ca_key = KeyPair::generate().expect("CA key");
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root = ca.self_signed(&ca_key).expect("CA certificate");
        let issuer = Issuer::new(ca, ca_key);

        let leaf_key = KeyPair::generate().expect("leaf key");
        let mut leaf = CertificateParams::new(vec![name.to_owned()]).expect("leaf params");
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = leaf
            .signed_by(&leaf_key, &issuer)
            .expect("leaf certificate");
        TestChain {
            root: root.der().to_vec(),
            leaf: leaf.der().clone(),
            key: leaf_key.serialize_der(),
        }
    }

    fn verifies(tls: &UpstreamTls, leaf: &CertificateDer<'static>, name: &str) -> bool {
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_hours(500_000));
        tls.verifier
            .verify_server_cert(
                leaf,
                &[],
                &ServerName::try_from(name.to_owned()).expect("server name"),
                &[],
                now,
            )
            .is_ok()
    }

    /// The next `length` bytes, where the length is `size` bytes before them.
    fn vector<'a>(bytes: &mut &'a [u8], size: usize) -> &'a [u8] {
        let (length, rest) = bytes.split_at(size);
        let length = length
            .iter()
            .fold(0, |length, byte| (length << 8) | usize::from(*byte));
        let (body, rest) = rest.split_at(length);
        *bytes = rest;
        body
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
    }

    /// The hello that `tls` sends, one line for each part. Left out is what differs
    /// each time: the random, the session id, the keys and the order of extensions.
    fn hello(tls: &UpstreamTls, http2: bool) -> Vec<String> {
        hello_of(tls.for_connection_with_http2(false, http2).0)
    }

    fn hello_of(config: ClientConfig) -> Vec<String> {
        let name = ServerName::try_from("leaf.test").expect("server name");
        let mut connection = ClientConnection::new(Arc::new(config), name).expect("connection");
        let mut sent = Vec::new();
        while connection.wants_write() {
            connection.write_tls(&mut sent).expect("write");
        }
        let (record, mut rest) = sent.split_at(3);
        let mut message = vector(&mut rest, 2);
        assert!(rest.is_empty(), "more than one record");
        assert_eq!(message[0], 1, "not a ClientHello");
        message = &message[1..];
        let mut hello = vector(&mut message, 3);
        let mut lines = vec![
            format!("record {}", hex(record)),
            format!("version {}", hex(&hello[..2])),
        ];
        hello = &hello[2 + 32..];
        lines.push(format!("session id of {}", vector(&mut hello, 1).len()));
        lines.push(format!("cipher suites {}", hex(vector(&mut hello, 2))));
        lines.push(format!("compression {}", hex(vector(&mut hello, 1))));
        let mut extensions = vector(&mut hello, 2);
        assert_eq!(hello, b"");
        let mut found = Vec::new();
        while !extensions.is_empty() {
            let kind = u16::from_be_bytes([extensions[0], extensions[1]]);
            extensions = &extensions[2..];
            let mut body = vector(&mut extensions, 2);
            if kind == 51 {
                let mut shares = vector(&mut body, 2);
                while !shares.is_empty() {
                    let group = hex(&shares[..2]);
                    shares = &shares[2..];
                    let length = vector(&mut shares, 2).len();
                    found.push((kind, format!("key share {group} of {length}")));
                }
            } else {
                found.push((kind, format!("extension {kind} {}", hex(body))));
            }
        }
        found.sort_by_key(|(kind, _)| *kind);
        lines.extend(found.into_iter().map(|(_, line)| line));
        lines
    }

    /// The hello of rustls 0.23.49 from crates.io, recorded before the pin to our
    /// fork (notes/rustls-fork.md): the fork must not change what teapot sends when
    /// it asks for no shape. A new rustls may change it; then look at how.
    #[test]
    fn the_hello_is_the_one_of_the_published_rustls() {
        let tls = UpstreamTls::new(
            SystemClock::shared(),
            &TrustSettings::only(vec![self_signed(true)]),
        )
        .expect("config");
        for (http2, protocols) in [
            (false, "0009 08687474702f312e31"),
            (true, "000c 026832 08687474702f312e31"),
        ] {
            let protocols = format!("extension 16 {}", protocols.replace(' ', ""));
            let expected = [
                "record 160301",
                "version 0303",
                "session id of 32",
                "cipher suites 130213011303c02cc02bcca9c030c02fcca800ff",
                "compression 00",
                "extension 0 000c0000096c6561662e74657374",
                "extension 5 0100000000",
                "extension 10 000811ec0018001d0017",
                "extension 11 0100",
                "extension 13 001a0503040306030807080608050804060105010401090409050906",
                &protocols,
                "extension 23 ",
                "extension 43 0403040303",
                "extension 45 0101",
                "key share 11ec of 1216",
                "key share 0018 of 97",
            ];
            assert_eq!(hello(&tls, http2), expected);
        }
    }

    const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
    const P384: NamedGroup = NamedGroup::secp384r1;
    const P256: NamedGroup = NamedGroup::secp256r1;
    const X25519: NamedGroup = NamedGroup::X25519;
    const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

    use HandshakeKind::{Full, FullWithHelloRetryRequest as Retried, Resumed};

    impl TestChain {
        fn upstream(&self) -> UpstreamTls {
            let trust = TrustSettings::only(vec![self.root.clone()]);
            UpstreamTls::new(SystemClock::shared(), &trust).expect("config")
        }

        /// A site with only `groups`. As rustls has it by default, it gives TLS 1.3
        /// tickets and TLS 1.2 session ids and resumes both.
        fn site(
            &self,
            groups: &[NamedGroup],
            versions: &[&'static SupportedProtocolVersion],
        ) -> Arc<ServerConfig> {
            let mut provider = (*teapot_tls::provider()).clone();
            provider
                .kx_groups
                .retain(|group| groups.contains(&group.name()));
            assert_eq!(provider.kx_groups.len(), groups.len(), "every group exists");
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()));
            let config = ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(vec![self.leaf.clone()], key)
                .expect("certificate");
            Arc::new(config)
        }
    }

    /// A whole connection to `site`, with what it sends after the handshake: how the
    /// handshake went for both, and the group. An error is the client's.
    fn connect(
        config: ClientConfig,
        site: &Arc<ServerConfig>,
    ) -> Result<(HandshakeKind, NamedGroup), rustls::Error> {
        let name = ServerName::try_from("leaf.test").expect("server name");
        let mut client = ClientConnection::new(Arc::new(config), name).expect("client");
        let mut server = ServerConnection::new(Arc::clone(site)).expect("server");
        while client.wants_write() || server.wants_write() {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).expect("client writes");
            }
            let mut wire = &wire[..];
            while !wire.is_empty() {
                server.read_tls(&mut wire).expect("server reads");
                server.process_new_packets().expect("server accepts");
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).expect("server writes");
            }
            let mut wire = &wire[..];
            while !wire.is_empty() {
                client.read_tls(&mut wire).expect("client reads");
                client.process_new_packets()?;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let kind = client.handshake_kind().expect("a handshake");
        assert_eq!(server.handshake_kind(), Some(kind));
        let group = client.negotiated_key_exchange_group();
        Ok((
            kind,
            group.map_or(NamedGroup::Unknown(0), SupportedKxGroup::name),
        ))
    }

    /// A connection as the connector makes it. The certificate is always checked.
    fn visit(tls: &UpstreamTls, site: &Arc<ServerConfig>) -> (HandshakeKind, NamedGroup) {
        let (config, slot) = tls.for_connection(false);
        let seen = connect(config, site).expect("a handshake");
        let record = slot.take().expect("a checked certificate");
        assert_eq!(record.verification, Verification::Verified);
        seen
    }

    #[test]
    fn a_site_with_one_classical_group_costs_the_second_round_trip_once() {
        let chain = test_chain("leaf.test");
        for (group, first) in [
            (X25519, Retried),
            (P256, Retried),
            (P384, Full),
            (HYBRID, Full),
        ] {
            let (tls, site) = (
                chain.upstream(),
                chain.site(&[group], rustls::DEFAULT_VERSIONS),
            );
            let kinds = [first, Full, Full];
            assert_eq!(
                kinds.map(|_| visit(&tls, &site)),
                kinds.map(|kind| (kind, group))
            );
        }
    }

    /// The only change is another classical share. The post-quantum one stays, so a
    /// site that has it, on another server or later, still gets it.
    #[test]
    fn a_hint_changes_one_key_share_and_nothing_else() {
        let chain = test_chain("leaf.test");
        for (group, share) in [
            (X25519, "key share 001d of 32"),
            (P256, "key share 0017 of 65"),
        ] {
            let tls = chain.upstream();
            let before = [false, true].map(|http2| hello(&tls, http2));
            visit(&tls, &chain.site(&[group], rustls::DEFAULT_VERSIONS));
            for (http2, before) in [false, true].into_iter().zip(before) {
                let mut expected = before;
                let last = expected.pop();
                assert_eq!(last.as_deref(), Some("key share 0018 of 97"));
                expected.push(share.to_owned());
                assert_eq!(hello(&tls, http2), expected);
            }

            let all = chain.site(&[HYBRID, P384, X25519, P256], rustls::DEFAULT_VERSIONS);
            assert_eq!(visit(&tls, &all), (Full, HYBRID));
        }
    }

    #[test]
    fn a_wrong_hint_costs_one_round_trip_and_is_replaced() {
        let chain = test_chain("leaf.test");
        let tls = chain.upstream();
        let first = hello(&tls, false);
        for (group, kind) in [
            (X25519, Retried),
            (P256, Retried),
            (X25519, Retried),
            (P384, Retried),
        ] {
            let site = chain.site(&[group], rustls::DEFAULT_VERSIONS);
            assert_eq!(visit(&tls, &site), (kind, group));
            assert_eq!(visit(&tls, &site), (Full, group));
        }
        assert_eq!(hello(&tls, false), first, "P-384 is in the first hello");
    }

    /// The site offers TLS 1.3 tickets and TLS 1.2 session ids. A client that keeps
    /// them resumes, with a configuration that differs in nothing else. It is one for
    /// all connections: rustls does not resume with another verifier, and
    /// [`UpstreamTls::for_connection`] makes one each time.
    #[test]
    fn no_session_is_ever_resumed() {
        let chain = test_chain("leaf.test");
        for versions in [rustls::DEFAULT_VERSIONS, TLS12] {
            let site = chain.site(&[X25519], versions);
            let first = if versions == TLS12 { Full } else { Retried };
            let (ours, slot) = chain.upstream().for_connection(false);
            let mut keeps = ours.clone();
            keeps.resumption = Resumption::in_memory_sessions(8);

            for (config, then) in [(keeps, Resumed), (ours, Full)] {
                for kind in [first, then, then] {
                    let seen = connect(config.clone(), &site).expect("a handshake").0;
                    assert_eq!(seen, kind, "{versions:?}");
                    let checked = slot.take().map(|record| record.verification);
                    let full = (kind != Resumed).then_some(Verification::Verified);
                    assert_eq!(checked, full, "{versions:?}");
                    let hello = hello_of(config.clone());
                    let resumes = ["extension 35 ", "extension 41 "]
                        .iter()
                        .any(|asks| hello.iter().any(|line| line.starts_with(asks)));
                    assert_eq!(resumes, then == Resumed, "{hello:?}");
                }
            }
        }
    }

    #[test]
    fn hints_are_kept_apart_where_the_settings_differ() {
        let chain = test_chain("leaf.test");
        let site = chain.site(&[X25519], rustls::DEFAULT_VERSIONS);
        let (tls, other) = (chain.upstream(), chain.upstream());
        let insecure = || connect(tls.for_connection(true).0, &site).expect("a handshake");

        assert_eq!(insecure(), (Retried, X25519));
        assert_eq!(insecure(), (Full, X25519));
        assert_eq!(visit(&tls, &site), (Retried, X25519));
        assert_eq!(visit(&tls, &site), (Full, X25519));
        assert_eq!(visit(&tls.clone(), &site), (Full, X25519));
        assert_eq!(visit(&other, &site), (Retried, X25519));
    }

    #[test]
    fn a_site_whose_certificate_is_refused_leaves_no_hint() {
        let (chain, stranger) = (test_chain("leaf.test"), test_chain("leaf.test"));
        let tls = chain.upstream();
        let first = hello(&tls, false);
        let site = stranger.site(&[X25519], rustls::DEFAULT_VERSIONS);
        connect(tls.for_connection(false).0, &site).expect_err("another root");
        assert_eq!(hello(&tls, false), first);
    }

    /// The shares of X25519MLKEM768 and X25519, as Chrome sends them, whatever the hint.
    #[derive(Debug)]
    struct AsChrome;

    impl KeyShareSelector for AsChrome {
        fn select_key_shares(
            &self,
            _hint: Option<usize>,
            supported: &[&'static dyn SupportedKxGroup],
        ) -> KeyShareSelection {
            (0..supported.len())
                .filter(|at| [HYBRID, X25519].contains(&supported[*at].name()))
                .fold(KeyShareSelection::new(), KeyShareSelection::with)
        }
    }

    /// A shape leaves the key shares to the configuration's selector, so what sends a
    /// browser's hello has to bring its own. Then no hint shows in it.
    #[test]
    fn a_hello_of_a_given_shape_does_not_depend_on_the_hint() {
        let shaped = |tls: &UpstreamTls| {
            let (mut config, _) = tls.for_connection(false);
            // A shape may ask for tickets, as browsers do.
            config.resumption = config
                .resumption
                .tls12_resumption(Tls12Resumption::SessionIdOrTickets);
            config.client_hello_shape = Some(Arc::new(ClientHelloShape {
                cipher_suites: vec![0x1301, 0x1302, 0xc02b],
                extensions: [0, 10, 11, 13, 16, 23, 35, 43, 45, 51, 41]
                    .map(|kind| (kind, None))
                    .to_vec(),
                ..ClientHelloShape::default()
            }));
            config
        };
        let chosen = |tls: &UpstreamTls| {
            let mut config = shaped(tls);
            config.kx_selector = &AsChrome;
            config
        };

        let chain = test_chain("leaf.test");
        let tls = chain.upstream();
        let (left, first) = (hello_of(shaped(&tls)), hello_of(chosen(&tls)));
        assert!(first.contains(&"extension 35 ".to_owned()), "{first:?}");
        let site = chain.site(&[P256], rustls::DEFAULT_VERSIONS);
        visit(&tls, &site);

        assert_eq!(hello_of(chosen(&tls)), first);
        assert_ne!(hello_of(shaped(&tls)), left, "there is a hint");
        for _ in 0..2 {
            let seen = connect(chosen(&tls), &site).expect("a handshake");
            assert_eq!(seen, (Retried, P256), "no ticket and no hint is used");
            assert_eq!(hello_of(chosen(&tls)), first);
        }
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
        assert_eq!(tls.trust_anchors().len(), 2);
    }

    #[test]
    fn startup_snapshot_and_native_verifier_share_the_exact_selected_roots() {
        let trusted = test_chain("parity.test");
        let omitted = test_chain("parity.test");
        let tls = UpstreamTls::new(
            SystemClock::shared(),
            &TrustSettings::only(vec![trusted.root.clone()]),
        )
        .expect("config");

        assert_eq!(tls.trust_anchors(), [trusted.root]);
        assert!(verifies(&tls, &trusted.leaf, "parity.test"));
        assert!(!verifies(&tls, &omitted.leaf, "parity.test"));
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
