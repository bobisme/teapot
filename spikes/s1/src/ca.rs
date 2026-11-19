//! Spike CA and on-the-fly leaf minting through a rustls `ResolvesServerCert`.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use time::{Duration, OffsetDateTime};

/// Bound on the leaf cache, as in plan 6.3 ("about 2,000 entries").
const CACHE_LIMIT: usize = 2_000;

/// A CA that can sign leaves. Generated fresh at start-up (spike only).
pub struct SpikeCa {
    issuer: Issuer<'static, KeyPair>,
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    /// Key algorithm of the CA and of every leaf it mints.
    alg: &'static SignatureAlgorithm,
}

impl SpikeCa {
    /// Generate a new ECDSA P-256 CA.
    pub fn generate(common_name: &str) -> Result<Self, rcgen::Error> {
        Self::generate_with_alg(common_name, &rcgen::PKCS_ECDSA_P256_SHA256)
    }

    /// Generate a CA whose key, and the keys of the leaves it mints, use `alg`. Spike 4
    /// uses Ed25519: its signatures have a fixed length, so TLS message sizes do not
    /// depend on OS randomness (ECDSA DER signatures vary by a byte or two).
    pub fn generate_with_alg(
        common_name: &str,
        alg: &'static SignatureAlgorithm,
    ) -> Result<Self, rcgen::Error> {
        let key = KeyPair::generate_for(alg)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, common_name);
        params.serial_number = Some(fixed_len_serial(&key));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(365);
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_der: cert.der().clone(),
            cert_pem: cert.pem(),
            issuer: Issuer::new(params, key),
            alg,
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// Mint a leaf for `name` (DNS name or IP literal). Returns the chain (leaf, CA) and key.
    pub fn mint(
        &self,
        name: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), rcgen::Error> {
        let key = KeyPair::generate_for(self.alg)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.subject_alt_names = vec![match name.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(name.try_into()?),
        }];
        params.distinguished_name.push(DnType::CommonName, name);
        params.serial_number = Some(fixed_len_serial(&key));
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(397);
        let cert = params.signed_by(&key, &self.issuer)?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok((vec![cert.der().clone(), self.cert_der.clone()], key_der))
    }
}

/// A 20-byte serial that always encodes to the same length: a fixed first byte, then 19
/// bytes of the (random) public key. rcgen's default (a key hash with leading zero bytes
/// stripped) is a byte shorter about 1 time in 128, which made certificate, and so TLS
/// message, sizes vary between runs; spike 4 found that this perturbs lab-runtime
/// schedules under short reads.
fn fixed_len_serial(key: &KeyPair) -> rcgen::SerialNumber {
    let raw = key.public_key_raw();
    let mut serial = vec![0x40];
    serial.extend(raw.iter().rev().take(19));
    rcgen::SerialNumber::from(serial)
}

/// Counters the load test reads back.
#[derive(Default)]
pub struct MintStats {
    pub minted: AtomicU64,
    pub cache_hits: AtomicU64,
    pub mint_nanos: AtomicU64,
}

/// Shared minting state: CA, provider, bounded cache.
pub struct Minter {
    ca: SpikeCa,
    provider: Arc<CryptoProvider>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    use_cache: bool,
    pub stats: MintStats,
}

impl Minter {
    pub fn new(ca: SpikeCa, provider: Arc<CryptoProvider>, use_cache: bool) -> Self {
        Self {
            ca,
            provider,
            cache: Mutex::new(HashMap::new()),
            use_cache,
            stats: MintStats::default(),
        }
    }

    pub fn ca(&self) -> &SpikeCa {
        &self.ca
    }

    /// Get or mint a certified key for `name`.
    pub fn certified_key(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let name = name.to_ascii_lowercase();
        if self.use_cache {
            if let Some(hit) = self.cache.lock().unwrap().get(&name) {
                self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(Arc::clone(hit));
            }
        }
        let started = std::time::Instant::now();
        let (chain, key) = self.ca.mint(&name).ok()?;
        let signing_key = self.provider.key_provider.load_private_key(key).ok()?;
        let ck = Arc::new(CertifiedKey::new(chain, signing_key));
        self.stats
            .mint_nanos
            .fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.stats.minted.fetch_add(1, Ordering::Relaxed);
        if self.use_cache {
            let mut cache = self.cache.lock().unwrap();
            if cache.len() >= CACHE_LIMIT {
                // Spike: crude bound instead of a real LRU.
                cache.clear();
            }
            cache.insert(name, Arc::clone(&ck));
        }
        Some(ck)
    }
}

/// Per-connection resolver: SNI name if the client sent one, otherwise the CONNECT authority
/// (always the case for IP targets, since SNI cannot carry an IP address).
pub struct ConnResolver {
    pub minter: Arc<Minter>,
    pub fallback_name: String,
}

impl fmt::Debug for ConnResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnResolver")
            .field("fallback_name", &self.fallback_name)
            .finish()
    }
}

impl ResolvesServerCert for ConnResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().unwrap_or(&self.fallback_name);
        self.minter.certified_key(name)
    }
}
