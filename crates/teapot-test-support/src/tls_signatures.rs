//! Server certificates and keys for tests of the signatures TLS accepts
//! (bn-3mmjy): the files of `tls-signatures/`, whose `README.md` says what
//! each one is and how it was made. All are for the name [`NAME`].

/// The one name in every certificate.
pub const NAME: &str = "app.test";

/// A server's certificate with its CA and its key, all DER.
#[derive(Clone, Copy)]
pub struct Signed {
    /// The key and the signature, as in the file name.
    pub what: &'static str,
    /// The server's certificate.
    pub leaf: &'static [u8],
    /// The self-signed root that signed it.
    pub root: &'static [u8],
    /// The server's private key, PKCS #8.
    pub key: &'static [u8],
}

macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!("../tls-signatures/", $name, ".der"))
    };
}

macro_rules! signed {
    ($leaf:literal, $ca:literal, $key:literal) => {
        Signed {
            what: $leaf,
            leaf: file!($leaf),
            root: file!($ca),
            key: file!($key),
        }
    };
}

/// ECDSA P-256 with SHA-512.
pub const P256_SHA512: Signed = signed!("p256-sha512", "ca-p256", "key-p256");
/// ECDSA P-384 with SHA-512.
pub const P384_SHA512: Signed = signed!("p384-sha512", "ca-p384", "key-p384");
/// ECDSA P-521 with SHA-256.
pub const P521_SHA256: Signed = signed!("p521-sha256", "ca-p521", "key-p521");
/// ECDSA P-521 with SHA-384.
pub const P521_SHA384: Signed = signed!("p521-sha384", "ca-p521", "key-p521");
/// ECDSA P-521 with SHA-512.
pub const P521_SHA512: Signed = signed!("p521-sha512", "ca-p521", "key-p521");
/// ML-DSA-44.
pub const ML_DSA_44: Signed = signed!("mldsa44", "ca-mldsa44", "key-mldsa44");
/// ML-DSA-65.
pub const ML_DSA_65: Signed = signed!("mldsa65", "ca-mldsa65", "key-mldsa65");
/// ML-DSA-87.
pub const ML_DSA_87: Signed = signed!("mldsa87", "ca-mldsa87", "key-mldsa87");

/// The certificates ring refused and aws-lc-rs accepts, one per algorithm.
pub const NEW_WITH_AWS_LC: [Signed; 8] = [
    P256_SHA512,
    P384_SHA512,
    P521_SHA256,
    P521_SHA384,
    P521_SHA512,
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
];

/// RSA 2048 with SHA-256: accepted by both.
pub const RSA2048_SHA256: Signed = signed!("rsa2048-sha256", "ca-rsa2048", "key-rsa2048");

/// Weak: RSA 2048 with SHA-1.
pub const RSA2048_SHA1: Signed = signed!("rsa2048-sha1", "ca-rsa2048", "key-rsa2048");
/// Weak: ECDSA P-256 with SHA-1.
pub const P256_SHA1: Signed = signed!("p256-sha1", "ca-p256", "key-p256");
/// Weak: signed by a 1024-bit RSA CA.
pub const RSA1024_CA: Signed = signed!("rsa1024-ca", "ca-rsa1024", "key-rsa2048");
/// Weak: well signed, but the server's own key is 1024-bit RSA.
pub const RSA1024_LEAF: Signed = signed!("rsa1024-leaf", "ca-rsa2048", "key-rsa1024");

/// A P-521 key that belongs to no certificate here, PKCS #8.
pub const P521_OTHER_KEY: &[u8] = file!("key-p521-other");
