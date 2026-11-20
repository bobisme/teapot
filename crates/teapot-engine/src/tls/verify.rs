//! Wrapping `ServerCertVerifier` that records the presented chain and the result,
//! permissive only under `--insecure`.
//!
//! [`RecordingVerifier`] wraps rustls's `WebPkiServerVerifier`. It always asks
//! the real verifier, and writes what the server presented (leaf first, DER)
//! and the verdict into a per-connection [`VerifySlot`], whether the
//! connection then goes ahead or not (plan 6.3, "Upstream"). Only when the
//! connection's [`InsecurePolicy`] covers the host does a failed verification
//! let the handshake continue, and the record then says
//! `failed { reason, overridden: true }`. Handshake signatures are always
//! checked by the real verifier, insecure or not: the server must hold the key
//! of the certificate it presented.
//!
//! Owner: bn-3as.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use teapot_core::flow::connection::{CertificateDer as FlowCert, Verification};
use teapot_core::names::canonical::WireHost;

/// Which hosts may connect despite a failed verification.
///
/// Verification is on by default ([`InsecurePolicy::strict`]). `--insecure`
/// is [`InsecurePolicy::everywhere`], a per-host rule adds a host with
/// [`InsecurePolicy::allow_host`]. Either way the failure is recorded on the
/// flow as overridden.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InsecurePolicy {
    everywhere: bool,
    hosts: BTreeSet<WireHost>,
}

impl InsecurePolicy {
    /// Verification failures stop the connection (the default).
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }

    /// `--insecure`: a failed verification is let through for every host.
    #[must_use]
    pub const fn everywhere() -> Self {
        Self {
            everywhere: true,
            hosts: BTreeSet::new(),
        }
    }

    /// Lets a failed verification through for `host` only.
    #[must_use]
    pub fn allow_host(mut self, host: WireHost) -> Self {
        self.hosts.insert(host);
        self
    }

    /// True when a failed verification for `host` is let through.
    #[must_use]
    pub fn covers(&self, host: &WireHost) -> bool {
        self.everywhere || self.hosts.contains(host)
    }
}

/// What the verifier saw for one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyRecord {
    /// The certificates the server presented, leaf first.
    pub chain: Vec<FlowCert>,
    /// The verdict, recorded even when it was overridden.
    pub verification: Verification,
}

/// Where one connection's [`RecordingVerifier`] writes its record.
#[derive(Debug, Clone, Default)]
pub struct VerifySlot(Arc<Mutex<Option<VerifyRecord>>>);

impl VerifySlot {
    /// An empty slot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The record, if the verifier ran.
    #[must_use]
    pub fn take(&self) -> Option<VerifyRecord> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    fn put(&self, record: VerifyRecord) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(record);
    }
}

/// The wrapping verifier (see the module docs).
pub struct RecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    slot: VerifySlot,
    insecure: bool,
}

impl RecordingVerifier {
    /// Wraps `inner`, recording into `slot`. With `insecure`, a failed
    /// certificate verification is recorded as overridden and let through.
    #[must_use]
    pub fn new(inner: Arc<dyn ServerCertVerifier>, slot: VerifySlot, insecure: bool) -> Self {
        Self {
            inner,
            slot,
            insecure,
        }
    }
}

impl fmt::Debug for RecordingVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordingVerifier")
            .field("insecure", &self.insecure)
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| FlowCert(c.as_ref().to_vec()))
            .collect();
        let verdict = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        match verdict {
            Ok(verified) => {
                self.slot.put(VerifyRecord {
                    chain,
                    verification: Verification::Verified,
                });
                Ok(verified)
            }
            Err(error) => {
                self.slot.put(VerifyRecord {
                    chain,
                    verification: Verification::Failed {
                        reason: error.to_string(),
                        overridden: self.insecure,
                    },
                });
                if self.insecure {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(error)
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use teapot_core::names::canonical::canonicalize_server_name;

    use super::*;

    fn host(s: &str) -> WireHost {
        canonicalize_server_name(s.as_bytes()).expect("host")
    }

    #[test]
    fn strict_by_default_and_per_host_or_everywhere_when_asked() {
        let a = host("a.test");
        let ip = WireHost::Address("192.0.2.1".parse::<IpAddr>().expect("ip"));
        assert!(!InsecurePolicy::strict().covers(&a));
        let one = InsecurePolicy::strict().allow_host(a.clone());
        assert!(one.covers(&a));
        assert!(!one.covers(&host("b.test")));
        assert!(!one.covers(&ip));
        assert!(InsecurePolicy::everywhere().covers(&ip));
    }
}
