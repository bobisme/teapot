//! What kind of key a certificate holds (bn-1it7i).
//!
//! `ca show` and `doctor` name the root's key, so a user can see whether a root
//! is one of the P-256 roots teapot made before new roots moved to P-384. It is
//! read from the certificate, never from the private key, so a root whose key
//! file cannot be used is still named.

use std::fmt;

use x509_parser::certificate::X509Certificate;
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_NIST_EC_P521, OID_SIG_ED25519,
};
use x509_parser::public_key::PublicKey;

/// The kind of a certificate's public key.
///
/// [`fmt::Display`] is for people (`ECDSA P-384`); [`KeyType::name`] is the
/// stable form in JSON (`ecdsa-p384`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// ECDSA P-256: every root teapot made before bn-1it7i.
    EcdsaP256,
    /// ECDSA P-384: new roots.
    EcdsaP384,
    /// ECDSA P-521: only in a root the user put there.
    EcdsaP521,
    /// Ed25519: lab roots.
    Ed25519,
    /// RSA with a modulus of this many bits: only in a root the user put there.
    Rsa(usize),
    /// Anything else.
    Other,
}

impl KeyType {
    /// The key type of `cert`.
    #[must_use]
    pub fn of(cert: &X509Certificate<'_>) -> Self {
        let spki = cert.public_key();
        let algorithm = &spki.algorithm.algorithm;
        if *algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok());
            return match curve {
                Some(oid) if oid == OID_EC_P256 => Self::EcdsaP256,
                Some(oid) if oid == OID_NIST_EC_P384 => Self::EcdsaP384,
                Some(oid) if oid == OID_NIST_EC_P521 => Self::EcdsaP521,
                _ => Self::Other,
            };
        }
        if *algorithm == OID_SIG_ED25519 {
            return Self::Ed25519;
        }
        match spki.parsed() {
            Ok(PublicKey::RSA(key)) => Self::Rsa(bit_length(key.modulus)),
            _ => Self::Other,
        }
    }

    /// The stable name: `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519`,
    /// `rsa-<bits>` or `other`.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::EcdsaP256 => "ecdsa-p256".to_owned(),
            Self::EcdsaP384 => "ecdsa-p384".to_owned(),
            Self::EcdsaP521 => "ecdsa-p521".to_owned(),
            Self::Ed25519 => "ed25519".to_owned(),
            Self::Rsa(bits) => format!("rsa-{bits}"),
            Self::Other => "other".to_owned(),
        }
    }
}

/// The length in bits of a big-endian number. (x509-parser's own `key_size` is
/// wrong for a modulus whose first byte is below 0x80.)
fn bit_length(number: &[u8]) -> usize {
    let first = number.iter().position(|b| *b != 0).unwrap_or(number.len());
    let digits = &number[first..];
    digits
        .first()
        .map_or(0, |top| digits.len() * 8 - top.leading_zeros() as usize)
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EcdsaP256 => f.write_str("ECDSA P-256"),
            Self::EcdsaP384 => f.write_str("ECDSA P-384"),
            Self::EcdsaP521 => f.write_str("ECDSA P-521"),
            Self::Ed25519 => f.write_str("Ed25519"),
            Self::Rsa(bits) => write!(f, "RSA {bits}"),
            Self::Other => f.write_str("of a type teapot does not know"),
        }
    }
}
