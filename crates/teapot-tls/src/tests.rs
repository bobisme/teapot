//! What the provider offers, and what real handshakes with it agree on.
//!
//! Both ends are rustls, in memory, with [`provider`] or a cut-down copy of
//! it standing in for a peer that has fewer groups.

use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
    SignatureVerificationAlgorithm, alg_id,
};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, SupportedProtocolVersion,
};

use super::provider;

const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
const P256: NamedGroup = NamedGroup::secp256r1;
const P384: NamedGroup = NamedGroup::secp384r1;
const X25519: NamedGroup = NamedGroup::X25519;

const BOTH: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// The provider with only `groups`, in that order.
fn only(groups: &[NamedGroup]) -> Arc<CryptoProvider> {
    let mut cut = (*provider()).clone();
    cut.kx_groups = groups
        .iter()
        .map(|name| {
            *provider()
                .kx_groups
                .iter()
                .find(|group| group.name() == *name)
                .expect("a group the provider has")
        })
        .collect();
    Arc::new(cut)
}

/// What one handshake agreed on.
#[derive(Debug, PartialEq, Eq)]
struct Agreed {
    version: ProtocolVersion,
    group: NamedGroup,
    /// The server asked for another key share.
    retried: bool,
}

/// A handshake between `client` and `server`, whose ends must agree.
fn handshake(
    client: Arc<CryptoProvider>,
    server: Arc<CryptoProvider>,
    server_versions: &[&'static SupportedProtocolVersion],
) -> Agreed {
    let key = KeyPair::generate().expect("key");
    let certificate = CertificateParams::new(vec!["peer.test".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    let certificate: CertificateDer<'static> = certificate.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).expect("root");
    let client = ClientConfig::builder_with_provider(client)
        .with_protocol_versions(BOTH)
        .expect("client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(server)
        .with_protocol_versions(server_versions)
        .expect("server versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("server certificate");
    let name = ServerName::try_from("peer.test").expect("name");
    let mut client = ClientConnection::new(Arc::new(client), name).expect("client");
    let mut server = ServerConnection::new(Arc::new(server)).expect("server");
    let mut turns = 0;
    while client.is_handshaking() || server.is_handshaking() {
        turns += 1;
        assert!(turns < 10, "the handshake does not end");
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).expect("client writes");
        }
        let mut rd: &[u8] = &wire;
        while !rd.is_empty() {
            server.read_tls(&mut rd).expect("server reads");
            server.process_new_packets().expect("server accepts");
        }
        wire.clear();
        while server.wants_write() {
            server.write_tls(&mut wire).expect("server writes");
        }
        let mut rd: &[u8] = &wire;
        while !rd.is_empty() {
            client.read_tls(&mut rd).expect("client reads");
            client.process_new_packets().expect("client accepts");
        }
    }
    let agreed = |version, group: Option<&dyn rustls::crypto::SupportedKxGroup>, kind| Agreed {
        version: Option::expect(version, "version"),
        group: group.expect("group").name(),
        retried: kind == Some(HandshakeKind::FullWithHelloRetryRequest),
    };
    let seen = agreed(
        client.protocol_version(),
        client.negotiated_key_exchange_group(),
        client.handshake_kind(),
    );
    assert_eq!(
        seen,
        agreed(
            server.protocol_version(),
            server.negotiated_key_exchange_group(),
            server.handshake_kind(),
        ),
        "both ends agree"
    );
    seen
}

fn tls13(group: NamedGroup, retried: bool) -> Agreed {
    Agreed {
        version: ProtocolVersion::TLSv1_3,
        group,
        retried,
    }
}

#[test]
fn the_post_quantum_group_comes_first_and_every_classical_group_stays() {
    let groups: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(groups, [HYBRID, P384, X25519, P256]);
}

/// The suites ring offered before bn-3mmjy, in ring's order: a server that
/// was reached with one of them still is.
#[test]
fn the_cipher_suites_are_the_ones_teapot_always_offered() {
    let suites: Vec<_> = provider()
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite)
        .collect();
    assert_eq!(
        suites,
        [
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]
    );
}

/// The name of a signature algorithm, from the two identifiers a certificate
/// carries. (Not the smallest RSA key: the engine's `upstream_signatures`
/// tests refuse 1024 bits.)
fn name(algorithm: &dyn SignatureVerificationAlgorithm) -> String {
    // `RSA_PKCS1_*` with the parameters left out, which some CAs do.
    let absent = |id: AlgorithmIdentifier| id.as_ref().strip_suffix(&[5, 0]).map(<[u8]>::to_vec);
    let known = [
        (alg_id::ECDSA_P256, "P256"),
        (alg_id::ECDSA_P384, "P384"),
        (alg_id::ECDSA_P521, "P521"),
        (alg_id::ED25519, "ED25519"),
        (alg_id::RSA_ENCRYPTION, "RSA"),
        (alg_id::ECDSA_SHA256, "SHA256"),
        (alg_id::ECDSA_SHA384, "SHA384"),
        (alg_id::ECDSA_SHA512, "SHA512"),
        (alg_id::RSA_PKCS1_SHA256, "PKCS1_SHA256"),
        (alg_id::RSA_PKCS1_SHA384, "PKCS1_SHA384"),
        (alg_id::RSA_PKCS1_SHA512, "PKCS1_SHA512"),
        (alg_id::RSA_PSS_SHA256, "PSS_SHA256"),
        (alg_id::RSA_PSS_SHA384, "PSS_SHA384"),
        (alg_id::RSA_PSS_SHA512, "PSS_SHA512"),
        (alg_id::ML_DSA_44, "ML_DSA_44"),
        (alg_id::ML_DSA_65, "ML_DSA_65"),
        (alg_id::ML_DSA_87, "ML_DSA_87"),
    ];
    let named = |id: AlgorithmIdentifier| {
        known
            .iter()
            .find_map(|(known, name)| {
                if *known == id {
                    Some((*name).to_owned())
                } else if absent(*known).is_some_and(|known| known == id.as_ref()) {
                    Some(format!("{name}_NO_PARAMS"))
                } else {
                    None
                }
            })
            .unwrap_or_else(|| format!("unknown {:02x?}", id.as_ref()))
    };
    let (key, signature) = (
        named(algorithm.public_key_alg_id()),
        named(algorithm.signature_alg_id()),
    );
    if key == signature {
        key
    } else {
        format!("{key}_{signature}")
    }
}

/// Every signature algorithm a certificate chain may use, exactly: a rustls
/// update that adds or drops one fails here and is a decision (the crate docs
/// say why these are accepted).
#[test]
fn the_certificate_signatures_accepted_are_exactly_these() {
    // What ring verified too.
    let mut accepted = vec![
        "P256_SHA256",
        "P256_SHA384",
        "P384_SHA256",
        "P384_SHA384",
        "ED25519",
        "RSA_PSS_SHA256",
        "RSA_PSS_SHA384",
        "RSA_PSS_SHA512",
        "RSA_PKCS1_SHA256",
        "RSA_PKCS1_SHA384",
        "RSA_PKCS1_SHA512",
        "RSA_PKCS1_SHA256_NO_PARAMS",
        "RSA_PKCS1_SHA384_NO_PARAMS",
        "RSA_PKCS1_SHA512_NO_PARAMS",
    ];
    // New with aws-lc-rs.
    accepted.extend([
        "P256_SHA512",
        "P384_SHA512",
        "P521_SHA256",
        "P521_SHA384",
        "P521_SHA512",
        "ML_DSA_44",
        "ML_DSA_65",
        "ML_DSA_87",
    ]);
    accepted.sort_unstable();
    let mut all: Vec<_> = provider()
        .signature_verification_algorithms
        .all
        .iter()
        .map(|algorithm| name(*algorithm))
        .collect();
    all.sort_unstable();
    assert_eq!(all, accepted);
}

/// The schemes offered for the handshake's signature, exactly and in order,
/// each with the algorithms it stands for. TLS 1.3 takes only the first of
/// them; in TLS 1.2 a scheme names a hash and not a curve.
#[test]
fn the_handshake_signatures_offered_are_exactly_these() {
    use SignatureScheme as S;
    let provider = provider();
    let mapping: Vec<(SignatureScheme, Vec<String>)> = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .map(|(scheme, algorithms)| (*scheme, algorithms.iter().map(|a| name(*a)).collect()))
        .collect();
    let expected: [(SignatureScheme, &[&str]); 13] = [
        (
            S::ECDSA_NISTP384_SHA384,
            &["P384_SHA384", "P256_SHA384", "P521_SHA384"],
        ),
        (
            S::ECDSA_NISTP256_SHA256,
            &["P256_SHA256", "P384_SHA256", "P521_SHA256"],
        ),
        // New with aws-lc-rs, as are the P-521 entries above and ML-DSA.
        (
            S::ECDSA_NISTP521_SHA512,
            &["P521_SHA512", "P384_SHA512", "P256_SHA512"],
        ),
        (S::ED25519, &["ED25519"]),
        (S::RSA_PSS_SHA512, &["RSA_PSS_SHA512"]),
        (S::RSA_PSS_SHA384, &["RSA_PSS_SHA384"]),
        (S::RSA_PSS_SHA256, &["RSA_PSS_SHA256"]),
        (S::RSA_PKCS1_SHA512, &["RSA_PKCS1_SHA512"]),
        (S::RSA_PKCS1_SHA384, &["RSA_PKCS1_SHA384"]),
        (S::RSA_PKCS1_SHA256, &["RSA_PKCS1_SHA256"]),
        (S::ML_DSA_44, &["ML_DSA_44"]),
        (S::ML_DSA_65, &["ML_DSA_65"]),
        (S::ML_DSA_87, &["ML_DSA_87"]),
    ];
    let expected = expected.map(|(scheme, names)| {
        let names = names.iter().map(|&n| n.to_owned()).collect::<Vec<_>>();
        (scheme, names)
    });
    assert_eq!(mapping, expected);
}

#[test]
fn two_ends_with_the_provider_agree_on_the_post_quantum_group_at_once() {
    assert_eq!(
        handshake(provider(), provider(), BOTH),
        tls13(HYBRID, false)
    );
}

/// The round trips of the crate docs: the first hello has shares for the
/// hybrid group and P-384 only.
#[test]
fn a_server_with_one_classical_group_is_reached() {
    for (group, retried) in [(P384, false), (X25519, true), (P256, true)] {
        assert_eq!(
            handshake(provider(), only(&[group]), BOTH),
            tls13(group, retried),
            "a server with only {group:?}"
        );
    }
}

#[test]
fn a_client_with_one_group_is_served_without_a_retry() {
    for group in [HYBRID, P384, X25519, P256] {
        assert_eq!(
            handshake(only(&[group]), provider(), BOTH),
            tls13(group, false),
            "a client with only {group:?}"
        );
    }
}

/// The server takes the strongest group the client has, not the client's
/// first, and asks again when the client sent no share for it.
#[test]
fn the_server_prefers_p384_to_the_share_the_client_sent() {
    assert_eq!(
        handshake(only(&[X25519, P256, P384]), provider(), BOTH),
        tls13(P384, true)
    );
}

#[test]
fn a_tls12_server_is_reached_with_a_classical_group() {
    for (groups, agreed) in [
        (vec![HYBRID, P384, X25519, P256], P384),
        (vec![P384], P384),
        (vec![X25519], X25519),
        (vec![P256], P256),
    ] {
        assert_eq!(
            handshake(provider(), only(&groups), TLS12),
            Agreed {
                version: ProtocolVersion::TLSv1_2,
                group: agreed,
                retried: false,
            },
            "a TLS 1.2 server with {groups:?}"
        );
    }
}

#[test]
fn the_provider_is_one_value_and_never_the_process_default() {
    assert!(Arc::ptr_eq(&provider(), &provider()));
    assert!(
        CryptoProvider::get_default().is_none(),
        "nothing installs a process default"
    );
}
