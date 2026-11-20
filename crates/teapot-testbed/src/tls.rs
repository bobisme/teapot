//! TLS endpoint configuration: a CA and a leaf certificate minted at start with
//! rcgen, so no key or certificate is stored in git.
//!
//! The leaf covers `localhost`, `other.testbed.test` (the second virtual host), `127.0.0.1` and `::1`. The CA is returned too, so a
//! client can trust it (`--ca-out` on the binary writes it as PEM). The key algorithm
//! is selectable: Ed25519 has fixed-length signatures and, with the fixed-length
//! serials and fixed validity dates used here, gives the same certificate sizes and
//! so the same handshake sizes in every run, which lab determinism needs (plan 14,
//! spike 4). ECDSA P-256 is the default for loopback runs because browsers do not
//! accept Ed25519 server certificates.
//!
//! The validity window is fixed (2025-01-01 to 2049-12-31) rather than read from
//! the wall clock, so it covers both real time and the lab clock's 2030 base date.

use std::sync::Arc;

use asupersync::tls::TlsAcceptor;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber, SignatureAlgorithm,
};
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;
use time::macros::datetime;

/// Key algorithm for the CA and the leaf.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyAlg {
    /// ECDSA P-256 with SHA-256.
    #[default]
    EcdsaP256,
    /// Ed25519.
    Ed25519,
}

impl KeyAlg {
    fn rcgen(self) -> &'static SignatureAlgorithm {
        match self {
            Self::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Self::Ed25519 => &rcgen::PKCS_ED25519,
        }
    }

    /// Parse the spelling used on the command line.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ecdsa-p256" => Some(Self::EcdsaP256),
            "ed25519" => Some(Self::Ed25519),
            _ => None,
        }
    }
}

/// Why minting failed.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Certificate generation failed.
    #[error("certificate generation failed: {0}")]
    Cert(#[from] rcgen::Error),
    /// The TLS server configuration was refused.
    #[error("tls configuration failed: {0}")]
    Config(#[from] rustls::Error),
}

/// What [`mint`] produces.
pub struct TestbedTls {
    /// Accepts TLS on a socket, serving the leaf.
    pub acceptor: TlsAcceptor,
    /// The CA certificate clients must trust.
    pub ca_der: CertificateDer<'static>,
    /// The CA certificate as PEM.
    pub ca_pem: String,
    /// The leaf certificate the acceptor serves.
    pub leaf_der: CertificateDer<'static>,
}

/// Start of every testbed certificate's validity.
pub const NOT_BEFORE: OffsetDateTime = datetime!(2025-01-01 00:00:00 UTC);
/// End of every testbed certificate's validity (still a `UTCTime`).
pub const NOT_AFTER: OffsetDateTime = datetime!(2049-12-31 23:59:59 UTC);

/// A 20-byte serial that always encodes to the same length (rcgen's default drops
/// leading zero bytes, which changes certificate sizes by a byte now and then).
fn fixed_len_serial(key: &KeyPair) -> SerialNumber {
    let raw = key.public_key_raw();
    let mut serial = vec![0x40];
    serial.extend(raw.iter().rev().take(19));
    SerialNumber::from(serial)
}

/// Mint a CA and a leaf for loopback names and build the acceptor, which
/// offers `http/1.1` only.
///
/// # Errors
/// Fails if rcgen or rustls refuses the material.
pub fn mint(alg: KeyAlg) -> Result<TestbedTls, TlsError> {
    mint_offering(alg, &[HTTP1])
}

/// ALPN `http/1.1`.
pub const HTTP1: &[u8] = b"http/1.1";

/// ALPN `h2`.
pub const H2: &[u8] = b"h2";

/// As [`mint`], with the acceptor offering `alpn` in that order of preference.
///
/// rustls picks the server's first protocol the client also offered. The
/// testbed speaks HTTP/1 only, so offering `h2` is for checking that a client
/// does not choose it (bn-3mn: teapot negotiates `http/1.1` upstream in M1).
///
/// # Errors
/// Fails if rcgen or rustls refuses the material.
pub fn mint_offering(alg: KeyAlg, alpn: &[&[u8]]) -> Result<TestbedTls, TlsError> {
    let ca_key = KeyPair::generate_for(alg.rcgen())?;
    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    ca.distinguished_name
        .push(DnType::CommonName, "teapot testbed CA");
    ca.serial_number = Some(fixed_len_serial(&ca_key));
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.not_before = NOT_BEFORE;
    ca.not_after = NOT_AFTER;
    let ca_cert = ca.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key);

    let leaf_key = KeyPair::generate_for(alg.rcgen())?;
    let mut leaf = CertificateParams::new(vec![
        "localhost".to_string(),
        crate::endpoints::orders::OTHER_HOST.to_string(),
    ])?;
    leaf.subject_alt_names.push(SanType::IpAddress(
        "127.0.0.1"
            .parse()
            .map_err(|_| rcgen::Error::CouldNotParseCertificate)?,
    ));
    leaf.subject_alt_names.push(SanType::IpAddress(
        "::1"
            .parse()
            .map_err(|_| rcgen::Error::CouldNotParseCertificate)?,
    ));
    leaf.distinguished_name
        .push(DnType::CommonName, "teapot testbed");
    leaf.serial_number = Some(fixed_len_serial(&leaf_key));
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.not_before = NOT_BEFORE;
    leaf.not_after = NOT_AFTER;
    let leaf_cert = leaf.signed_by(&leaf_key, &issuer)?;

    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(TestbedTls {
        acceptor: TlsAcceptor::new(config),
        ca_der: ca_cert.der().clone(),
        ca_pem: ca_cert.pem(),
        leaf_der: leaf_cert.der().clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mints_for_both_algorithms() {
        for alg in [KeyAlg::EcdsaP256, KeyAlg::Ed25519] {
            let t = mint(alg).expect("mint");
            assert!(t.ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));
            assert!(!t.ca_der.is_empty());
        }
    }

    #[test]
    fn ed25519_certificate_sizes_are_fixed() {
        let a = mint(KeyAlg::Ed25519).expect("mint");
        let b = mint(KeyAlg::Ed25519).expect("mint");
        assert_eq!(a.ca_der.len(), b.ca_der.len());
        assert_eq!(a.leaf_der.len(), b.leaf_der.len());
    }

    #[test]
    fn algorithm_names() {
        assert_eq!(KeyAlg::from_name("ed25519"), Some(KeyAlg::Ed25519));
        assert_eq!(KeyAlg::from_name("ecdsa-p256"), Some(KeyAlg::EcdsaP256));
        assert_eq!(KeyAlg::from_name("rsa"), None);
    }
}
