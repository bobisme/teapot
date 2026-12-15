//! The API's certificate and its pin (notes/oob-layout.md, section 4).
//!
//! The server makes one self-signed ECDSA P-256 certificate with rcgen (the
//! crate the CA module uses) when the data directory is made, and keeps it
//! there. Clients pin it: the pin is `sha256:<hex>` of the certificate's DER.
//! There is no public CA and no trust on first use.
//!
//! [`PinnedVerifier`] is the client side: it accepts exactly the certificate
//! with the pinned digest and still checks the handshake signature against
//! it. Name and dates are not checked: the pin is the identity.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};

/// The name in the certificate. Clients connect with it as the server
/// name; it is never resolved.
pub const SERVER_NAME: &str = "teapot-oob.invalid";

/// The certificate and its key, as stored.
#[derive(Clone)]
pub struct ApiCert {
    /// The certificate, DER.
    pub cert_der: Vec<u8>,
    /// The key, PKCS#8 DER.
    pub key_der: Vec<u8>,
}

impl fmt::Debug for ApiCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the key.
        f.debug_struct("ApiCert")
            .field("pin", &self.pin())
            .finish_non_exhaustive()
    }
}

impl ApiCert {
    /// A new certificate and key.
    ///
    /// # Errors
    ///
    /// rcgen's error.
    pub fn generate() -> Result<Self, rcgen::Error> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, "teapot oob API");
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(365 * 30);
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_der: cert.der().to_vec(),
            key_der: key.serialize_der(),
        })
    }

    /// The pin clients use.
    #[must_use]
    pub fn pin(&self) -> Pin {
        Pin::of(&self.cert_der)
    }

    /// The API's TLS server configuration: ring, the safe default versions,
    /// no client certificates, `http/1.1` only.
    ///
    /// # Errors
    ///
    /// rustls's refusal of the stored certificate or key.
    pub fn server_config(&self) -> Result<ServerConfig, rustls::Error> {
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(self.cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone())),
                )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// A certificate pin: the SHA-256 of its DER.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pin(pub [u8; 32]);

impl Pin {
    /// The pin of a certificate.
    #[must_use]
    pub fn of(cert_der: &[u8]) -> Self {
        Self(Sha256::digest(cert_der).into())
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", crate::hex(&self.0))
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A pin that is not `sha256:` and 64 hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a pin is sha256: and 64 hex digits")]
pub struct BadPin;

impl FromStr for Pin {
    type Err = BadPin;

    fn from_str(text: &str) -> Result<Self, BadPin> {
        let hex = text.strip_prefix("sha256:").ok_or(BadPin)?;
        if hex.len() != 64 {
            return Err(BadPin);
        }
        let mut out = [0_u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let pair = hex.get(2 * i..2 * i + 2).ok_or(BadPin)?;
            *slot = u8::from_str_radix(pair, 16).map_err(|_| BadPin)?;
        }
        Ok(Self(out))
    }
}

/// A client verifier that accepts only the pinned certificate.
#[derive(Debug)]
pub struct PinnedVerifier {
    pin: Pin,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedVerifier {
    /// A verifier for `pin`, checking signatures with `provider`'s
    /// algorithms.
    #[must_use]
    pub const fn new(pin: Pin, provider: &CryptoProvider) -> Self {
        Self {
            pin,
            algorithms: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen = Pin::of(end_entity.as_ref());
        if crate::secret::ct_eq(&seen.0, &self.pin.0) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A rustls client configuration that trusts only `pin` (ring, the safe
/// default versions, `http/1.1`).
///
/// # Errors
///
/// rustls's refusal of the provider's versions.
pub fn pinned_client_config(pin: Pin) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedVerifier::new(pin, &provider));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Most bytes read from a supplied certificate or key file.
pub const MAX_PEM: u64 = 1024 * 1024;

/// Why the supplied HTTPS certificate cannot be served (bn-bze7). Each one
/// names the file, and [`SuppliedError::fix`] says what to do.
#[derive(Debug, thiserror::Error)]
pub enum SuppliedError {
    /// The file cannot be read.
    #[error("{path}: {source}")]
    Read {
        /// The file.
        path: std::path::PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Not a regular file, or longer than [`MAX_PEM`].
    #[error("{0} is not a regular file of at most 1 MiB")]
    NotAFile(std::path::PathBuf),
    /// The key belongs to another user.
    #[error("the --https-key file {path} belongs to user {owner}, not to the server's user {me}")]
    KeyOwner {
        /// The file.
        path: std::path::PathBuf,
        /// Its owner.
        owner: u32,
        /// This process's user.
        me: u32,
    },
    /// The key is readable by its group or by everyone.
    #[error(
        "the --https-key file {path} has mode {mode:04o}: its group or other users can read it"
    )]
    KeyMode {
        /// The file.
        path: std::path::PathBuf,
        /// Its mode bits.
        mode: u32,
    },
    /// No certificate in the chain file.
    #[error("{0} holds no PEM certificate")]
    NoCertificate(std::path::PathBuf),
    /// No key, or a PEM block that cannot be read.
    #[error("{path}: {why}")]
    Pem {
        /// The file.
        path: std::path::PathBuf,
        /// Why.
        why: String,
    },
    /// rustls refused the pair (the key does not match the certificate, for
    /// one).
    #[error("the --https-cert and --https-key pair: {0}")]
    Tls(#[from] rustls::Error),
}

impl SuppliedError {
    /// What the operator should do.
    #[must_use]
    pub fn fix(&self) -> String {
        match self {
            Self::KeyMode { path, .. } => format!("chmod 600 {}", path.display()),
            Self::KeyOwner { path, me, .. } => format!(
                "chown {me} {} (or run serve as the key's owner), then chmod 600 it",
                path.display()
            ),
            Self::Read { .. } | Self::NotAFile(_) => {
                "give --https-cert and --https-key the paths of readable PEM files".to_owned()
            }
            Self::NoCertificate(_) | Self::Pem { .. } => {
                "give --https-cert the PEM certificate chain \
                 (leaf first) and --https-key its PEM private key"
                    .to_owned()
            }
            Self::Tls(_) => "give the key that belongs to the --https-cert certificate".to_owned(),
        }
    }
}

/// Reads at most [`MAX_PEM`] bytes of the regular file `path`; for a key,
/// first checks it is this user's and not group- or world-readable.
fn read_pem(path: &std::path::Path, key: bool) -> Result<Vec<u8>, SuppliedError> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let read = |source| SuppliedError::Read {
        path: path.to_owned(),
        source,
    };
    let file = std::fs::File::open(path).map_err(read)?;
    // The opened file's own metadata: what is checked is what is read.
    let meta = file.metadata().map_err(read)?;
    if !meta.file_type().is_file() || meta.len() > MAX_PEM {
        return Err(SuppliedError::NotAFile(path.to_owned()));
    }
    if key {
        let me = rustix::process::getuid().as_raw();
        if meta.uid() != me {
            return Err(SuppliedError::KeyOwner {
                path: path.to_owned(),
                owner: meta.uid(),
                me,
            });
        }
        if meta.mode() & 0o077 != 0 {
            return Err(SuppliedError::KeyMode {
                path: path.to_owned(),
                mode: meta.mode() & 0o7777,
            });
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_PEM).read_to_end(&mut bytes).map_err(read)?;
    Ok(bytes)
}

/// The TLS configuration of the HTTPS interaction listener (bn-bze7).
///
/// The operator's PEM certificate chain and key, ring, the safe default
/// versions, no client certificates, `http/1.1` only. Nothing is made or
/// fetched: there are no automatic certificates.
///
/// # Errors
///
/// [`SuppliedError`], with its fix.
pub fn supplied_server_config(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<ServerConfig, SuppliedError> {
    use rustls_pki_types::pem::PemObject as _;
    let key_pem = read_pem(key, true)?;
    let cert_pem = read_pem(cert, false)?;
    let pem = |path: &std::path::Path| {
        let path = path.to_owned();
        move |e: rustls_pki_types::pem::Error| SuppliedError::Pem {
            path: path.clone(),
            why: e.to_string(),
        }
    };
    let chain = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(pem(cert))?;
    if chain.is_empty() {
        return Err(SuppliedError::NoCertificate(cert.to_owned()));
    }
    let key_der = PrivateKeyDer::from_pem_slice(&key_pem).map_err(pem(key))?;
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key_der)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pin_reads_back_and_names_the_der() {
        let cert = ApiCert::generate().expect("cert");
        let pin = cert.pin();
        let text = pin.to_string();
        assert!(text.starts_with("sha256:"));
        assert_eq!(text.len(), 7 + 64);
        assert_eq!(text.parse::<Pin>(), Ok(pin));
        assert_eq!(pin, Pin(Sha256::digest(&cert.cert_der).into()));
        for bad in [
            "",
            "sha256:",
            "sha1:00",
            &text[..70],
            &format!("{text}0"),
            &text.replace("sha256:", "sha256:zz")[..71],
        ] {
            assert!(bad.parse::<Pin>().is_err(), "{bad}");
        }
        assert!(!format!("{cert:?}").contains("key_der"));
        cert.server_config().expect("config");
    }
}
