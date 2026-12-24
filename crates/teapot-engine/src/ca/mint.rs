//! Leaf minting with rcgen.
//!
//! A leaf is what current browsers accept (plan 6.3): one subject alternative
//! name (DNS for a name, IP for an address literal), not a CA, digital
//! signature key usage, server-authentication extended usage, an authority key
//! identifier, a [`SERIAL_LEN`](super::serial::SERIAL_LEN)-byte serial, a
//! start [`LEAF_BACKDATE`] before "now" for client clock skew, and a validity
//! period of [`LEAF_VALIDITY`], cut short so it never outlives the root.
//!
//! Everything that varies is a parameter: the key algorithm (a [`KeySource`];
//! production [`RingKeys::production_leaf`], lab Ed25519 for fixed-length
//! signatures, bn-1gh), the
//! randomness for the serial ([`Randomness`]) and "now" (read by the caller from
//! the engine's [`Clock`](crate::clock::Clock)). This file never reads the wall
//! clock.
//!
//! # Decision: a new key per leaf
//!
//! Each leaf gets its own key, as in spike 1. Generating a P-256 key takes 15 µs
//! of the 0.1 ms per mint, and the cache means a name is minted once per
//! run, so a shared leaf key would save microseconds per new name and nothing
//! per handshake. Per-leaf keys keep every leaf independent (a leaf key handed
//! to a script or seen in a dump speaks for one name only) and let bn-1gh make
//! each key from a seed.
//!
//! # Decision: a P-384 root and P-256 leaves (bn-1it7i)
//!
//! The root is P-384 because of what its key can do and for how long: whoever
//! has it can speak for every site to every device that trusts the root, for
//! three years, and its public half lies in every trust store.
//!
//! A leaf key speaks for one name. It exists only in the engine's memory, and a
//! new run makes a new one. One that got out is good for that name for less than
//! a week more ([`LEAF_VALIDITY`], bn-1l8l9), and nobody breaks a P-256 key in
//! that time.
//!
//! The cost of each choice, in µs of CPU time (2026-12-24, Threadripper 9970X; the
//! handshake is a full TLS 1.3 one with X25519MLKEM768). Each figure is the lowest
//! median of at least 10 runs of 3,000, because the machine was busy; most runs
//! were up to 1.5 times as slow, in the same proportions.
//!
//! | root, leaf | mint a leaf | handshake, teapot | handshake, client |
//! |---|---|---|---|
//! | P-256, P-256 (before) | 38 | 69 | 160 |
//! | P-384, P-256 | 78 | 69 | 240 |
//! | P-384, P-384 | 198 | 109 | 325 |
//!
//! The last row has aws-lc-rs make the leaf key too; `ring`, which makes it now,
//! would need 590 µs for that mint. With `ring` also signing for the root, the
//! second row's mint is 327 µs, which is why it does not (`root_key.rs`).
//!
//! A mint happens once per name and run, but every new connection pays for the
//! handshake. That is too much for a key that speaks for one name for a week, so
//! leaves stay P-256.
//!
//! Owner: bn-2t4. Read by bn-1gh.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use teapot_core::names::canonical::{
    CanonicalName, NameError, WireHost, canonicalize_authority, canonicalize_server_name,
};
use time::{Duration, OffsetDateTime};

use super::authority::CertificateAuthority;
use super::serial::{RandomError, Randomness, fixed_len_serial};

/// How far before "now" a leaf's validity starts, for clients whose clock is
/// behind.
///
/// A day covers a wrong time zone. A client that is further behind also refuses
/// a root made today, which starts a day early as well.
pub const LEAF_BACKDATE: Duration = Duration::days(1);

/// Length of a leaf's validity period (`not_after - not_before`). It counts from
/// the backdated start, so a new leaf is good for 6 days from "now". The cache
/// renews it well before ([`REFRESH_MARGIN`](super::cache::REFRESH_MARGIN)).
pub const LEAF_VALIDITY: Duration = Duration::days(7);

/// Longest common name written into a leaf (the X.509 upper bound). A longer
/// name is still in the subject alternative name, which is what clients check.
const MAX_COMMON_NAME: usize = 64;

/// Organization written into every leaf, so a user who inspects a certificate
/// sees where it came from.
const LEAF_ORGANIZATION: &str = "teapot local interception";

/// Makes key pairs for certificates.
///
/// Production uses [`RingKeys::production_root`] and
/// [`RingKeys::production_leaf`]. Lab tests use
/// [`RingKeys::ed25519`], or a source of their own that derives each key from a
/// seed (bn-1gh).
pub trait KeySource: fmt::Debug + Send + Sync {
    /// A new key pair.
    ///
    /// # Errors
    ///
    /// The rcgen error when the key cannot be made.
    fn generate(&self) -> Result<KeyPair, rcgen::Error>;
}

/// A shared key source. Clone it freely.
pub type SharedKeySource = Arc<dyn KeySource>;

/// Fresh keys from `ring` for one signature algorithm.
#[derive(Clone, Copy)]
pub struct RingKeys {
    alg: &'static SignatureAlgorithm,
}

impl RingKeys {
    /// The key of every new production root: ECDSA P-384. The first start and
    /// `ca regenerate` both take it from here.
    #[must_use]
    pub fn production_root() -> Self {
        Self::ecdsa_p384()
    }

    /// The key of every production leaf: ECDSA P-256 (the module docs say why).
    #[must_use]
    pub fn production_leaf() -> Self {
        Self::ecdsa_p256()
    }

    /// ECDSA P-256 with SHA-256.
    #[must_use]
    pub fn ecdsa_p256() -> Self {
        Self {
            alg: &rcgen::PKCS_ECDSA_P256_SHA256,
        }
    }

    /// ECDSA P-384 with SHA-384.
    #[must_use]
    pub fn ecdsa_p384() -> Self {
        Self {
            alg: &rcgen::PKCS_ECDSA_P384_SHA384,
        }
    }

    /// Ed25519: fixed 64-byte signatures, for deterministic lab runs (spike 4).
    #[must_use]
    pub fn ed25519() -> Self {
        Self {
            alg: &rcgen::PKCS_ED25519,
        }
    }

    /// This source as a [`SharedKeySource`].
    #[must_use]
    pub fn shared(self) -> SharedKeySource {
        Arc::new(self)
    }
}

impl fmt::Debug for RingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingKeys")
            .field("alg", &format_args!("{:?}", self.alg))
            .finish()
    }
}

impl KeySource for RingKeys {
    fn generate(&self) -> Result<KeyPair, rcgen::Error> {
        KeyPair::generate_for(self.alg)
    }
}

/// The name a leaf is minted for: the cache key.
///
/// Built only from [`teapot_core::names::canonical`], so two spellings of one
/// host (`Example.COM.`, `example.com`) are one leaf and anything that module
/// refuses never reaches rcgen.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LeafName {
    /// A DNS name: the leaf gets a DNS subject alternative name.
    Dns(CanonicalName),
    /// An IP literal: the leaf gets an IP subject alternative name (TLS does not
    /// allow an address as SNI, so this comes from the `CONNECT` authority).
    Ip(IpAddr),
}

impl LeafName {
    /// From a TLS server name (SNI) as sent by the client: hostile input.
    ///
    /// # Errors
    ///
    /// The [`NameError`] from [`canonicalize_server_name`].
    pub fn from_server_name(raw: &[u8]) -> Result<Self, NameError> {
        canonicalize_server_name(raw).and_then(Self::from_wire)
    }

    /// From a `CONNECT` authority (`host:port`, `[v6]:port`): hostile input.
    ///
    /// # Errors
    ///
    /// The [`NameError`] from [`canonicalize_authority`].
    pub fn from_authority(raw: &[u8]) -> Result<Self, NameError> {
        canonicalize_authority(raw).and_then(Self::from_wire)
    }

    /// From a host that is already canonical.
    ///
    /// # Errors
    ///
    /// [`NameError::TargetForm`] for a [`WireHost`] kind this version does not
    /// know (the enum is non-exhaustive).
    pub fn from_wire(host: WireHost) -> Result<Self, NameError> {
        match host {
            WireHost::Name(name) => Ok(Self::Dns(name)),
            WireHost::Address(ip) => Ok(Self::Ip(ip)),
            _ => Err(NameError::TargetForm),
        }
    }
}

impl fmt::Display for LeafName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => fmt::Display::fmt(name, f),
            Self::Ip(ip) => fmt::Display::fmt(ip, f),
        }
    }
}

/// A minted leaf, ready for rustls.
pub struct MintedLeaf {
    name: LeafName,
    certified: Arc<CertifiedKey>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

impl MintedLeaf {
    /// The name the leaf is for.
    #[must_use]
    pub const fn name(&self) -> &LeafName {
        &self.name
    }

    /// The chain (leaf, then root) and signing key, as rustls serves them.
    #[must_use]
    pub fn certified_key(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.certified)
    }

    /// The leaf certificate alone.
    #[must_use]
    pub fn leaf_der(&self) -> &CertificateDer<'static> {
        // `mint` always builds a chain of two.
        &self.certified.cert[0]
    }

    /// Start of validity.
    #[must_use]
    pub const fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    /// End of validity.
    #[must_use]
    pub const fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }
}

impl fmt::Debug for MintedLeaf {
    /// Leaves out the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedLeaf")
            .field("name", &self.name)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Why a leaf could not be minted.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum MintError {
    /// The requested name is not a host teapot will mint for.
    #[error("cannot mint a certificate for this name: {0}")]
    Name(#[from] NameError),
    /// The root has expired, so no leaf it signs would be accepted.
    #[error(
        "the teapot CA expired at {not_after}; run `teapot ca regenerate` and trust the new root"
    )]
    CaExpired {
        /// The root's end of validity.
        not_after: OffsetDateTime,
    },
    /// The clock reads a time before the root's start of validity.
    #[error(
        "the clock reads a time before the teapot CA became valid ({not_before}); check the system clock"
    )]
    CaNotYetValid {
        /// The root's start of validity.
        not_before: OffsetDateTime,
    },
    /// No random bytes for the serial.
    #[error(transparent)]
    Random(#[from] RandomError),
    /// rcgen could not make the key or the certificate.
    #[error("certificate generation failed: {0}")]
    Certificate(#[from] rcgen::Error),
    /// rustls could not load the leaf key.
    #[error("the TLS library refused the leaf key: {0}")]
    Signing(#[from] rustls::Error),
}

/// `now` with its sub-second part dropped: X.509 times have whole seconds, and
/// a leaf's recorded dates should equal the ones in its DER.
pub(super) fn whole_seconds(now: OffsetDateTime) -> OffsetDateTime {
    now.replace_nanosecond(0).unwrap_or(now)
}

/// Mint a leaf for `name`, signed by `ca`, valid from `now - LEAF_BACKDATE`.
///
/// # Errors
///
/// [`MintError`] when the root is not valid at `now`, or generation fails.
pub fn mint_leaf(
    ca: &CertificateAuthority,
    name: &LeafName,
    keys: &dyn KeySource,
    rng: &dyn Randomness,
    provider: &CryptoProvider,
    now: OffsetDateTime,
) -> Result<MintedLeaf, MintError> {
    let now = whole_seconds(now);
    if now >= ca.not_after() {
        return Err(MintError::CaExpired {
            not_after: ca.not_after(),
        });
    }
    if now < ca.not_before() {
        return Err(MintError::CaNotYetValid {
            not_before: ca.not_before(),
        });
    }
    let not_before = (now - LEAF_BACKDATE).max(ca.not_before());
    let not_after = (not_before + LEAF_VALIDITY).min(ca.not_after());

    let key = keys.generate()?;
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![match name {
        LeafName::Dns(dns) => SanType::DnsName(dns.as_str().try_into()?),
        LeafName::Ip(ip) => SanType::IpAddress(*ip),
    }];
    let mut subject = DistinguishedName::new();
    subject.push(DnType::OrganizationName, LEAF_ORGANIZATION);
    let common = name.to_string();
    if common.len() <= MAX_COMMON_NAME {
        subject.push(DnType::CommonName, common);
    }
    params.distinguished_name = subject;
    params.serial_number = Some(fixed_len_serial(rng)?);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = not_before;
    params.not_after = not_after;

    let cert = params.signed_by(&key, ca.issuer())?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let signing = provider.key_provider.load_private_key(key_der)?;
    let chain = vec![cert.der().clone(), ca.cert_der().clone()];
    Ok(MintedLeaf {
        name: name.clone(),
        certified: Arc::new(CertifiedKey::new(chain, signing)),
        not_before,
        not_after,
    })
}
