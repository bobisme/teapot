//! The root's private key as the issuer of leaves (bn-1it7i).
//!
//! rcgen makes and reads every key here with `ring`. A P-384 signature takes `ring`
//! about 0.3 ms, and each new name costs one. The aws-lc-rs provider teapot's TLS
//! already uses takes about 0.06 ms, so a P-384 root signs through it. The
//! signature is the same kind either way (ECDSA, DER), and the key file is written
//! and read as before.
//!
//! rcgen could use aws-lc-rs itself (its `aws_lc_rs` feature), but together with
//! its `x509-parser` feature, which loading a stored root needs, that brings a
//! second copy of `untrusted` into the build.

use rcgen::{KeyPair, PublicKeyData, SignatureAlgorithm, SigningKey};
use rustls::SignatureScheme;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::Signer;

/// A root's key pair. `Debug` prints no key: rcgen elides it.
#[derive(Debug)]
pub struct RootKey {
    pair: KeyPair,
    /// For a P-384 key: the provider's signer over the same key.
    p384: Option<Box<dyn Signer>>,
}

impl RootKey {
    /// `pair`, with the faster signer where there is one.
    pub fn new(pair: KeyPair) -> Self {
        let p384 = (pair.algorithm() == &rcgen::PKCS_ECDSA_P384_SHA384)
            .then(|| p384_signer(&pair))
            .flatten();
        Self { pair, p384 }
    }

    /// The key pair itself, for export.
    pub const fn pair(&self) -> &KeyPair {
        &self.pair
    }

    /// Whether signatures go through teapot's TLS provider.
    #[cfg(test)]
    pub const fn signs_with_provider(&self) -> bool {
        self.p384.is_some()
    }
}

/// `None` if the provider does not take the key; `pair` signs then.
fn p384_signer(pair: &KeyPair) -> Option<Box<dyn Signer>> {
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.serialize_der()));
    teapot_tls::provider()
        .key_provider
        .load_private_key(der)
        .ok()?
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
}

impl PublicKeyData for RootKey {
    fn der_bytes(&self) -> &[u8] {
        self.pair.der_bytes()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.pair.algorithm()
    }
}

impl SigningKey for RootKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.p384.as_ref().map_or_else(
            || self.pair.sign(message),
            |signer| {
                signer
                    .sign(message)
                    .map_err(|_| rcgen::Error::RemoteKeyError)
            },
        )
    }
}
