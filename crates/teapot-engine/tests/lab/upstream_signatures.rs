//! Which signatures teapot accepts from a site (bn-3mmjy).
//!
//! The production `Connector` with the production [`UpstreamTls`] connects to
//! a TLS server that presents one of `teapot_test_support::tls_signatures`.
//! aws-lc-rs verifies algorithms ring did not (ECDSA with SHA-512, P-521,
//! ML-DSA). They are kept, and these tests hold what must stay true with
//! them: a wrong signature, an unknown CA and a wrong name are refused, and
//! so are SHA-1 and RSA keys under 2048 bits. "Refused" is always: no
//! connection for the caller, and no byte of a request at the server.

use std::sync::Arc;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use num_bigint::BigUint;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::version::{TLS12, TLS13};
use rustls::{ServerConfig, SignatureAlgorithm, SignatureScheme, SupportedProtocolVersion};
use sha2::Digest as _;
use teapot_core::flow::connection::Verification;
use teapot_engine::clock::ClockTimeProvider;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_test_support::tls_signatures::{
    ML_DSA_65, NAME, NEW_WITH_AWS_LC, P256_SHA1, P256_SHA512, RSA1024_CA, RSA1024_LEAF,
    RSA2048_SHA1, RSA2048_SHA256, Signed,
};

use crate::connector::{Gate, Parts, Peer, TestDial, ca, https, ip, tls_seen};

const REQUEST: &[u8] = b"GET /secret HTTP/1.1\r\nHost: app.test\r\n\r\n";

type Version = &'static SupportedProtocolVersion;

/// One server and the client that meets it.
struct Meeting {
    leaf: Vec<u8>,
    root: &'static [u8],
    key: Arc<dyn SigningKey>,
    version: Version,
    /// The one root the client trusts.
    trusted: Vec<u8>,
    /// The name the client asks for.
    name: &'static str,
}

impl Meeting {
    /// Nothing wrong with it: `signed` as made, its own CA trusted, its name.
    fn of(signed: &Signed, version: Version) -> Self {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signed.key));
        // rustls signs with no 1024-bit key; those tests bring their own.
        let key = teapot_tls::provider()
            .key_provider
            .load_private_key(key)
            .unwrap_or_else(|_| Arc::new(RawRsa::new(signed.key, SignatureScheme::RSA_PSS_SHA256)));
        Self {
            leaf: signed.leaf.to_vec(),
            root: signed.root,
            key,
            version,
            trusted: signed.root.to_vec(),
            name: NAME,
        }
    }
}

/// How a meeting ended.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    /// Connected; the server read this.
    Sent(Vec<u8>),
    /// Refused.
    Refused {
        /// The certificate's own fault, or `None` when it verified and the
        /// handshake was refused after it.
        certificate: Option<String>,
        /// The error the caller sees.
        error: String,
        /// What the server read of a request.
        sent: Vec<u8>,
    },
}

fn meet(seed: u64, meeting: Meeting) -> Ended {
    let run = Lab::new("upstream signatures").run(seed, move |cx| async move {
        let clock = LabClock::default().shared();
        let provider: Arc<CryptoProvider> = teapot_tls::provider();
        let time = ClockTimeProvider::new(clock.clone()).into_provider();
        let chain = vec![
            CertificateDer::from(meeting.leaf),
            CertificateDer::from(meeting.root),
        ];
        // A resolver: rustls does not compare its key with the certificate.
        let presented = SingleCertAndKey::from(CertifiedKey::new(chain, meeting.key));
        let mut server = ServerConfig::builder_with_details(provider, time)
            .with_protocol_versions(&[meeting.version])
            .expect("version")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(presented));
        server.alpn_protocols = vec![b"http/1.1".to_vec()];

        let dial = TestDial::with(&[("192.0.2.80:443", Peer::Tls(Arc::new(server)))]);
        let gate = Gate::allowing(&["192.0.2.80"]);
        let resolver =
            ScriptedResolver::new().script(meeting.name, [Step::answer([ip("192.0.2.80")])]);
        let mut parts = Parts::new(resolver, &dial, &gate);
        parts.tls = Some(
            UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![meeting.trusted]))
                .expect("tls"),
        );
        let connector = parts.build(clock);
        let result = connector.connect(&cx, &https(meeting.name)).await;
        let recorded = tls_seen(&result);
        let refused = match result {
            Ok(mut connected) => {
                assert_eq!(recorded.verification, Verification::Verified);
                let stream = &mut connected.stream;
                stream.write_all(REQUEST).await.expect("send");
                stream.shutdown().await.expect("shut down");
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
                None
            }
            Err(error) => {
                let certificate = match recorded.verification {
                    Verification::Failed { reason, overridden } => {
                        assert!(!overridden);
                        Some(reason)
                    }
                    Verification::Verified => None,
                    Verification::Skipped => panic!("never verified"),
                };
                Some((certificate, error.to_string()))
            }
        };
        drop(connector);
        dial.finish(&cx).await;
        let sent = dial.received();
        match refused {
            None => Ended::Sent(sent),
            Some((certificate, error)) => Ended::Refused {
                certificate,
                error,
                sent,
            },
        }
    });
    run.output
}

/// Fails unless `meeting` is refused with nothing sent, for `reason`: the
/// certificate's fault, or the handshake's after a certificate that verified.
fn assert_refused(seed: u64, meeting: Meeting, by_certificate: bool, reason: &str, what: &str) {
    match meet(seed, meeting) {
        Ended::Refused {
            certificate,
            error,
            sent,
        } => {
            assert_eq!(sent, b"", "{what}: nothing reached the server");
            assert_eq!(
                certificate.is_some(),
                by_certificate,
                "{what}: {certificate:?}, {error}"
            );
            let said = certificate.unwrap_or(error);
            assert!(said.contains(reason), "{what}: {said}");
        }
        accepted @ Ended::Sent(_) => panic!("{what} was accepted: {accepted:?}"),
    }
}

fn assert_accepted(seed: u64, meeting: Meeting, what: &str) {
    assert_eq!(meet(seed, meeting), Ended::Sent(REQUEST.to_vec()), "{what}");
}

/// `signature` or a certificate that ends in one, with one bit changed where
/// it stays well formed: in the second number of an ECDSA signature, or in
/// the response of an ML-DSA one (its last bytes are hints, with a format).
fn one_bit_off(mut bytes: Vec<u8>, what: &str) -> Vec<u8> {
    let from_end = if what.starts_with("mldsa") { 1000 } else { 10 };
    let at = bytes.len() - from_end;
    bytes[at] ^= 1;
    bytes
}

/// A key whose every signature has one bit wrong.
#[derive(Debug)]
struct OneBitOff(Arc<dyn SigningKey>, &'static str);

impl SigningKey for OneBitOff {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.0.choose_scheme(offered)?;
        Some(Box::new(OneBitOffSigner(signer, self.1)))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

#[derive(Debug)]
struct OneBitOffSigner(Box<dyn Signer>, &'static str);

impl Signer for OneBitOffSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(one_bit_off(self.0.sign(message)?, self.1))
    }

    fn scheme(&self) -> SignatureScheme {
        self.0.scheme()
    }
}

// ---- the algorithms aws-lc-rs added -----------------------------------------

/// The review's reproducer (th-3licxl) and the rest of its class: a chain
/// signed with an algorithm ring did not verify, whose root the user trusts,
/// is a valid chain.
#[test]
fn a_trusted_chain_with_an_algorithm_ring_did_not_verify_is_accepted() {
    for (seed, signed) in (0..).zip(&NEW_WITH_AWS_LC) {
        assert_accepted(seed, Meeting::of(signed, &TLS13), signed.what);
        // ML-DSA is for TLS 1.3 only.
        if !signed.what.starts_with("mldsa") {
            let what = format!("{} over TLS 1.2", signed.what);
            assert_accepted(seed, Meeting::of(signed, &TLS12), &what);
        }
    }
}

#[test]
fn a_certificate_with_one_bit_of_its_signature_changed_is_refused() {
    for (seed, signed) in (0..).zip(&NEW_WITH_AWS_LC) {
        let mut meeting = Meeting::of(signed, &TLS13);
        meeting.leaf = one_bit_off(meeting.leaf, signed.what);
        assert_refused(seed, meeting, true, "BadSignature", signed.what);
    }
}

/// The certificate is right, but the server does not prove that it has its
/// key.
#[test]
fn a_handshake_with_one_bit_of_its_signature_changed_is_refused() {
    for (seed, signed) in (0..).zip(&NEW_WITH_AWS_LC) {
        for version in [&TLS13, &TLS12] {
            if signed.what.starts_with("mldsa") && version.version == TLS12.version {
                continue;
            }
            let mut meeting = Meeting::of(signed, version);
            meeting.key = Arc::new(OneBitOff(meeting.key, signed.what));
            let what = format!("{} over {:?}", signed.what, version.version);
            assert_refused(seed, meeting, false, "BadSignature", &what);
        }
    }
}

/// The server sends its CA along; that does not make it trusted.
#[test]
fn a_chain_from_a_ca_the_user_does_not_trust_is_refused() {
    for (seed, signed) in (0..).zip(&NEW_WITH_AWS_LC) {
        // One with the same algorithm, where there is one, and one without.
        for trusted in [ca("another ca").der, other_root(signed).to_vec()] {
            let mut meeting = Meeting::of(signed, &TLS13);
            meeting.trusted = trusted;
            assert_refused(seed, meeting, true, "UnknownIssuer", signed.what);
        }
    }
}

/// A root of the fixtures that did not sign `signed`.
fn other_root(signed: &Signed) -> &'static [u8] {
    if signed.root == ML_DSA_65.root {
        P256_SHA512.root
    } else {
        ML_DSA_65.root
    }
}

#[test]
fn a_trusted_chain_for_another_name_is_refused() {
    for (seed, signed) in (0..).zip(&NEW_WITH_AWS_LC) {
        let mut meeting = Meeting::of(signed, &TLS13);
        meeting.name = "other.test";
        assert_refused(seed, meeting, true, "not valid for name", signed.what);
    }
}

// ---- weak ones ---------------------------------------------------------------

/// A weak signature in the chain is refused although the user trusts the CA.
#[test]
fn a_chain_signed_with_sha1_or_a_short_rsa_key_is_refused() {
    let control = Meeting::of(&RSA2048_SHA256, &TLS13);
    assert_accepted(0, control, "RSA 2048 with SHA-256");
    for (signed, reason) in [
        (RSA2048_SHA1, "UnsupportedSignatureAlgorithm"),
        (P256_SHA1, "UnsupportedSignatureAlgorithm"),
        (RSA1024_CA, "BadSignature"),
    ] {
        for version in [&TLS13, &TLS12] {
            assert_refused(1, Meeting::of(&signed, version), true, reason, signed.what);
        }
    }
}

/// The server signs the handshake with a 1024-bit key, or with SHA-1. Its
/// certificate verifies (a good CA signed it), so only the check of the
/// handshake's signature is left to refuse it.
#[test]
fn a_handshake_signed_with_sha1_or_a_short_rsa_key_is_refused() {
    use SignatureScheme as S;
    let meeting = |signed: &Signed, scheme, version| {
        let mut meeting = Meeting::of(signed, version);
        meeting.key = Arc::new(RawRsa::new(signed.key, scheme));
        meeting
    };
    // The test's own signer is right: with a 2048-bit key and SHA-256 its
    // signatures are accepted.
    for (scheme, version) in [(S::RSA_PSS_SHA256, &TLS13), (S::RSA_PKCS1_SHA256, &TLS12)] {
        assert_accepted(
            0,
            meeting(&RSA2048_SHA256, scheme, version),
            &format!("{scheme:?}"),
        );
        assert_refused(
            1,
            meeting(&RSA1024_LEAF, scheme, version),
            false,
            "BadSignature",
            &format!("a 1024-bit key, {scheme:?}"),
        );
    }
    assert_refused(
        2,
        meeting(&RSA2048_SHA256, S::RSA_PKCS1_SHA1, &TLS12),
        false,
        "SignedHandshakeWithUnadvertisedSigScheme",
        "SHA-1",
    );
}

/// An RSA key that signs what no library here signs: with 1024 bits, or with
/// SHA-1, whatever the client offered. A test signer only: not constant time.
#[derive(Debug, Clone)]
struct RawRsa {
    n: BigUint,
    d: BigUint,
    scheme: SignatureScheme,
}

impl RawRsa {
    /// From a PKCS #8 key of 1024 bits or more.
    fn new(pkcs8: &[u8], scheme: SignatureScheme) -> Self {
        // After the 26 bytes of PKCS #8 for RSA: the RSAPrivateKey, a
        // sequence of integers (version, n, e, d, ...).
        let mut rest = &pkcs8[26..];
        assert_eq!(rest[..2], [0x30, 0x82], "an RSA key");
        rest = &rest[4..];
        let mut integer = || {
            assert_eq!(rest[0], 2, "an integer");
            let (len, head) = match rest[1] {
                0x82 => (usize::from(u16::from_be_bytes([rest[2], rest[3]])), 4),
                0x81 => (usize::from(rest[2]), 3),
                len => (usize::from(len), 2),
            };
            let value = BigUint::from_bytes_be(&rest[head..head + len]);
            rest = &rest[head + len..];
            value
        };
        let [_version, n, _e, d] = [integer(), integer(), integer(), integer()];
        Self { n, d, scheme }
    }

    /// RFC 8017, 9.2: PKCS #1 v1.5 with the hash's `DigestInfo` prefix.
    fn pkcs1(prefix: &[u8], hash: &[u8], len: usize) -> Vec<u8> {
        let mut em = vec![0xff; len - prefix.len() - hash.len()];
        em[0] = 0;
        em[1] = 1;
        *em.last_mut().expect("padding") = 0;
        em.extend_from_slice(prefix);
        em.extend_from_slice(hash);
        em
    }

    /// RFC 8017, 9.1.1: PSS with SHA-256 and a salt of 32 zero bytes, for a
    /// modulus of `8 * len` bits.
    fn pss(message: &[u8], len: usize) -> Vec<u8> {
        const SALT: [u8; 32] = [0; 32];
        let mut hashed = sha2::Sha256::new_with_prefix([0_u8; 8]);
        hashed.update(sha2::Sha256::digest(message));
        hashed.update(SALT);
        let h = hashed.finalize();
        let mut db = vec![0_u8; len - h.len() - 1];
        let salt_at = db.len() - SALT.len();
        db[salt_at - 1] = 1;
        db[salt_at..].copy_from_slice(&SALT);
        for (counter, block) in (0_u32..).zip(db.chunks_mut(32)) {
            let mut mask = sha2::Sha256::new_with_prefix(h);
            mask.update(counter.to_be_bytes());
            for (byte, mask) in block.iter_mut().zip(mask.finalize()) {
                *byte ^= mask;
            }
        }
        db[0] &= 0x7f;
        db.extend_from_slice(&h);
        db.push(0xbc);
        db
    }
}

impl SigningKey for RawRsa {
    fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(self.clone()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

impl Signer for RawRsa {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        const SHA256: &[u8] =
            b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
        const SHA1: &[u8] = b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14";
        let len = usize::try_from(self.n.bits().div_ceil(8)).expect("a key length");
        let em = match self.scheme {
            SignatureScheme::RSA_PSS_SHA256 => Self::pss(message, len),
            SignatureScheme::RSA_PKCS1_SHA256 => {
                Self::pkcs1(SHA256, &sha2::Sha256::digest(message), len)
            }
            SignatureScheme::RSA_PKCS1_SHA1 => Self::pkcs1(SHA1, &sha1::Sha1::digest(message), len),
            other => unreachable!("no test signs with {other:?}"),
        };
        let signature = BigUint::from_bytes_be(&em)
            .modpow(&self.d, &self.n)
            .to_bytes_be();
        let mut padded = vec![0; len - signature.len()];
        padded.extend_from_slice(&signature);
        Ok(padded)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}
