//! Ed25519 test PKI with fixed 20-byte serials, through the engine's minter, for
//! the teapot CA and the origins' CAs.
//!
//! Under short I/O the lab schedule depends on TLS byte lengths (spike 4). ECDSA
//! signatures are DER with a random nonce (70 to 72 bytes), and rcgen's default
//! serial is a key hash with leading zeros stripped, so certificate sizes differ
//! from run to run and same-seed runs diverge. This PKI removes both causes:
//!
//! - **Ed25519**: every signature is 64 bytes, and signing is deterministic.
//! - **Fixed serials**: the engine's 20-byte serial ([`teapot_engine::ca::serial::SERIAL_LEN`]).
//! - **Seeded keys**: each key is made from a 32-byte seed drawn from the
//!   scenario seed and the certificate's role and name, then wrapped as a
//!   PKCS #8 v1 document that rcgen and the rustls ring provider both load
//!   (`Ed25519KeyPair::from_pkcs8_maybe_unchecked`). No OS randomness is read.
//!   So for one seed the certificate *bytes* repeat, not only their lengths,
//!   and different seeds give different keys.
//! - **Validity from the lab clock**: every date comes from the engine's
//!   [`Clock`] (virtual time in a lab task), and the rustls configs built here
//!   take their time from the same clock, so advancing virtual time past a
//!   leaf's end makes verification fail.
//!
//! What this does not make deterministic: rustls and ring still draw OS
//! randomness for the handshake (ephemeral key shares, hello randoms, nonces),
//! so *ciphertext bytes* differ per run. Compare HTTP traces, schedules and byte
//! counts, never byte traces. Nothing seeds a rustls `CryptoProvider`.
//!
//! # Contents
//!
//! [`LabPki`] holds a root, a second unrelated root (for "untrusted root"), and
//! mints leaves for DNS names and IP literals in five [`Variant`]s: valid,
//! expired, not yet valid, wrong name, and signed by the untrusted root. It
//! builds rustls [`ServerConfig`]s and [`ClientConfig`]s (with
//! `builder_with_details` and the clock's time provider), a
//! [`TlsAcceptor`] and an HTTPS [`Peer`] for a [`VirtualNet`](crate::vnet::VirtualNet),
//! and an engine [`Minter`] with seeded keys for tests of the proxy's own CA.
//! There are no intermediates: the engine's minter signs leaves from the root
//! directly, and the lab matches it.
//!
//! The lab PKI is in memory and separate from the production CA files.
//!
//! Owner: bn-1gh. Read by bn-1fe and bn-1jg.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use asupersync::tls::TlsAcceptor;
use rcgen::{KeyPair, PKCS_ED25519};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use teapot_core::names::canonical::NameError;
use teapot_engine::ca::authority::{CaError, CaSubject, CertificateAuthority};
use teapot_engine::ca::cache::DEFAULT_CAPACITY;
use teapot_engine::ca::mint::{KeySource, LeafName, MintError, MintedLeaf, mint_leaf};
use teapot_engine::ca::resolver::{Minter, MinterParts};
use teapot_engine::ca::serial::{RandomError, Randomness};
use teapot_engine::clock::{ClockTimeProvider, SharedClock};
use time::Duration;

use crate::peer::{HttpPeer, Peer};
use crate::split::SplitMix64;

/// How long before the lab clock's "now" both roots were made. It leaves room
/// to mint a leaf in the past (the expired variant) under a root that was
/// already valid then.
pub const ROOT_AGE: Duration = Duration::days(500);

/// How far back the expired variant is minted. The leaf then ended about three
/// days before "now" (leaf validity is 397 days, starting a day early).
const EXPIRED_AGE: Duration = Duration::days(399);

/// How far ahead the not-yet-valid variant is minted: it starts 29 days after
/// "now".
const FUTURE_START: Duration = Duration::days(30);

/// The name the wrong-name variant is issued for, when the real name is a DNS
/// name.
pub const WRONG_DNS_NAME: &str = "wrong-name.lab.invalid";

/// The address the wrong-name variant is issued for, when the real name is an
/// IP literal (TEST-NET-2).
pub const WRONG_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 254));

/// Mixes a seed with a role and a label into a 64-bit generator seed
/// (FNV-1a over the bytes, then one `SplitMix64` step). Stable across runs,
/// processes and platforms.
#[must_use]
pub fn derive_seed(seed: u64, role: &str, label: &str) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    let bytes = seed
        .to_le_bytes()
        .into_iter()
        .chain(role.bytes())
        .chain(std::iter::once(0))
        .chain(label.bytes());
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    SplitMix64::new(hash).next_u64()
}

/// An Ed25519 key pair made from a 32-byte seed.
///
/// # Errors
///
/// The rcgen error if the key is refused (does not happen for a 32-byte seed).
pub fn ed25519_from_seed(seed: &[u8; 32]) -> Result<KeyPair, rcgen::Error> {
    // PKCS #8 v1 for Ed25519 (RFC 8410): version 0, algorithm id-Ed25519, and
    // the seed in an OCTET STRING inside an OCTET STRING.
    const PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut der = Vec::with_capacity(PREFIX.len() + seed.len());
    der.extend_from_slice(&PREFIX);
    der.extend_from_slice(seed);
    KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(der), &PKCS_ED25519)
}

/// Ed25519 keys from a seeded generator: the lab's [`KeySource`].
///
/// The first key is fixed by the seed; later keys follow, so a run is
/// repeatable as long as keys are made in a repeatable order.
#[derive(Debug)]
pub struct SeededKeys {
    rng: Mutex<SplitMix64>,
}

impl SeededKeys {
    /// Keys from `SplitMix64::new(seed)`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            rng: Mutex::new(SplitMix64::new(seed)),
        }
    }
}

impl KeySource for SeededKeys {
    fn generate(&self) -> Result<KeyPair, rcgen::Error> {
        let mut seed = [0_u8; 32];
        let mut rng = self.rng.lock().unwrap_or_else(PoisonError::into_inner);
        for chunk in seed.as_chunks_mut::<8>().0 {
            *chunk = rng.next_u64().to_le_bytes();
        }
        drop(rng);
        ed25519_from_seed(&seed)
    }
}

/// Serial-number bytes drawn from a seeded generator: the lab's [`Randomness`].
#[derive(Debug)]
pub struct SeededRandom {
    rng: Mutex<SplitMix64>,
}

impl SeededRandom {
    /// Bytes from `SplitMix64::new(seed)`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            rng: Mutex::new(SplitMix64::new(seed)),
        }
    }
}

impl Randomness for SeededRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        let mut rng = self.rng.lock().unwrap_or_else(PoisonError::into_inner);
        for chunk in buf.chunks_mut(8) {
            let word = rng.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        drop(rng);
        Ok(())
    }
}

/// What is wrong with a leaf, for a negative test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Variant {
    /// Valid now, for the name asked, signed by the trusted root.
    Valid,
    /// Ended a few days before "now". rustls: `CertificateError::Expired`.
    Expired,
    /// Starts a month after "now". rustls: `CertificateError::NotValidYet`.
    NotYetValid,
    /// Valid now, but issued for [`WRONG_DNS_NAME`] or [`WRONG_IP`], not the
    /// name asked. rustls: `CertificateError::NotValidForName`.
    WrongName,
    /// Valid now, for the right name, signed by a root no client trusts.
    /// rustls: `CertificateError::UnknownIssuer`.
    UntrustedRoot,
}

impl Variant {
    /// Every variant.
    pub const ALL: [Self; 5] = [
        Self::Valid,
        Self::Expired,
        Self::NotYetValid,
        Self::WrongName,
        Self::UntrustedRoot,
    ];
}

/// Why the lab PKI could not make something.
#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    /// The host is neither an IP literal nor a name the engine mints for.
    #[error("not a name the lab PKI can issue for: {0}")]
    Name(#[from] NameError),
    /// A root could not be made.
    #[error("lab root: {0}")]
    Root(#[from] CaError),
    /// A leaf could not be minted.
    #[error("lab leaf: {0}")]
    Mint(#[from] MintError),
    /// rustls refused a config or a root.
    #[error("rustls: {0}")]
    Tls(#[from] rustls::Error),
}

/// The test PKI for one seed and one clock. See the module docs.
#[derive(Debug, Clone)]
pub struct LabPki {
    seed: u64,
    clock: SharedClock,
    provider: Arc<CryptoProvider>,
    root: Arc<CertificateAuthority>,
    rogue: Arc<CertificateAuthority>,
}

impl LabPki {
    /// A PKI whose keys and serials come from `seed` and whose dates come from
    /// `clock`. The roots start [`ROOT_AGE`] before the clock's "now" and last
    /// three years from then.
    ///
    /// # Errors
    ///
    /// [`PkiError::Root`] if a root cannot be made.
    pub fn new(seed: u64, clock: SharedClock) -> Result<Self, PkiError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let made_at = clock.now_utc() - ROOT_AGE;
        let make = |role: &str, owner: &str| {
            CertificateAuthority::generate(
                &CaSubject::new(owner),
                &SeededKeys::new(derive_seed(seed, role, "key")),
                &SeededRandom::new(derive_seed(seed, role, "serial")),
                made_at,
            )
            .map(Arc::new)
        };
        Ok(Self {
            seed,
            root: make("root", "lab")?,
            rogue: make("rogue", "lab untrusted")?,
            provider,
            clock,
        })
    }

    /// The scenario seed.
    #[must_use]
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// The clock dates and verification follow.
    #[must_use]
    pub fn clock(&self) -> SharedClock {
        Arc::clone(&self.clock)
    }

    /// The trusted root: the lab's "teapot CA" or an origin's CA.
    #[must_use]
    pub const fn root(&self) -> &Arc<CertificateAuthority> {
        &self.root
    }

    /// The root no client config here trusts, which signs
    /// [`Variant::UntrustedRoot`] leaves.
    #[must_use]
    pub const fn untrusted_root(&self) -> &Arc<CertificateAuthority> {
        &self.rogue
    }

    /// The rustls crypto provider the PKI uses (ring).
    #[must_use]
    pub const fn provider(&self) -> &Arc<CryptoProvider> {
        &self.provider
    }

    /// A leaf for `host` (an IP literal or a DNS name) in `variant`, minted
    /// by the engine's `mint_leaf` with keys and serial from the seed, the
    /// variant and the name. The same arguments always give the same bytes.
    ///
    /// # Errors
    ///
    /// [`PkiError::Name`] for a host the engine refuses, [`PkiError::Mint`]
    /// if minting fails.
    pub fn leaf(&self, host: &str, variant: Variant) -> Result<MintedLeaf, PkiError> {
        let name = leaf_name(host)?;
        let issued_for = if variant == Variant::WrongName {
            match name {
                LeafName::Ip(_) => LeafName::Ip(WRONG_IP),
                LeafName::Dns(_) => leaf_name(WRONG_DNS_NAME)?,
            }
        } else {
            name
        };
        let now = self.clock.now_utc();
        let minted_at = match variant {
            Variant::Expired => now - EXPIRED_AGE,
            Variant::NotYetValid => now + FUTURE_START,
            _ => now,
        };
        let signer = if variant == Variant::UntrustedRoot {
            &self.rogue
        } else {
            &self.root
        };
        let label = format!("{variant:?}/{issued_for}");
        let keys = SeededKeys::new(derive_seed(self.seed, "leaf-key", &label));
        let rng = SeededRandom::new(derive_seed(self.seed, "leaf-serial", &label));
        Ok(mint_leaf(
            signer,
            &issued_for,
            &keys,
            &rng,
            &self.provider,
            minted_at,
        )?)
    }

    /// The valid leaf for `host`: shorthand for [`Self::leaf`] with
    /// [`Variant::Valid`].
    ///
    /// # Errors
    ///
    /// As [`Self::leaf`].
    pub fn valid_leaf(&self, host: &str) -> Result<MintedLeaf, PkiError> {
        self.leaf(host, Variant::Valid)
    }

    /// A rustls server config serving the leaf for `host` in `variant`, to
    /// every client whatever it asks for. Built with `builder_with_details`
    /// and the clock's time provider. No ALPN, no client authentication.
    ///
    /// # Errors
    ///
    /// As [`Self::leaf`], or [`PkiError::Tls`].
    pub fn server_config(&self, host: &str, variant: Variant) -> Result<ServerConfig, PkiError> {
        let leaf = self.leaf(host, variant)?;
        self.server_config_for(leaf.certified_key())
    }

    /// A rustls server config serving `key` (for example from [`Self::leaf`]).
    ///
    /// # Errors
    ///
    /// [`PkiError::Tls`] if the provider supports no safe protocol version.
    pub fn server_config_for(&self, key: Arc<CertifiedKey>) -> Result<ServerConfig, PkiError> {
        Ok(
            ServerConfig::builder_with_details(Arc::clone(&self.provider), self.time())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Fixed(key))),
        )
    }

    /// A rustls client config that trusts the trusted root only, with the
    /// clock's time provider.
    ///
    /// # Errors
    ///
    /// [`PkiError::Tls`] if rustls refuses a root or the versions.
    pub fn client_config(&self) -> Result<ClientConfig, PkiError> {
        self.client_config_trusting(&[self.root.cert_der().clone()])
    }

    /// A client config that trusts exactly `roots` (DER), for example the
    /// untrusted root to show the contrast.
    ///
    /// # Errors
    ///
    /// [`PkiError::Tls`] if rustls refuses a root or the versions.
    pub fn client_config_trusting(
        &self,
        roots: &[CertificateDer<'static>],
    ) -> Result<ClientConfig, PkiError> {
        let mut store = RootCertStore::empty();
        for root in roots {
            store.add(root.clone())?;
        }
        Ok(
            ClientConfig::builder_with_details(Arc::clone(&self.provider), self.time())
                .with_safe_default_protocol_versions()?
                .with_root_certificates(store)
                .with_no_client_auth(),
        )
    }

    /// A [`TlsAcceptor`] for the leaf for `host` in `variant`.
    ///
    /// # Errors
    ///
    /// As [`Self::server_config`].
    pub fn acceptor(&self, host: &str, variant: Variant) -> Result<TlsAcceptor, PkiError> {
        self.server_config(host, variant).map(TlsAcceptor::new)
    }

    /// An HTTPS origin for a [`VirtualNet`](crate::vnet::VirtualNet): the
    /// [`HttpPeer`] default answers behind TLS with the leaf for `host` in
    /// `variant`.
    ///
    /// # Errors
    ///
    /// As [`Self::server_config`].
    pub fn https_peer(&self, host: &str, variant: Variant) -> Result<Peer, PkiError> {
        Ok(Peer::http(
            HttpPeer::new().tls(self.acceptor(host, variant)?),
        ))
    }

    /// An engine [`Minter`] over the trusted root with seeded keys and serials,
    /// for tests of the proxy's own certificates. Leaves are minted on demand,
    /// so which key a name gets depends on the order names are first seen:
    /// repeatable when the run is, but not independent of order (use
    /// [`Self::leaf`] for that).
    #[must_use]
    pub fn minter(&self) -> Arc<Minter> {
        Arc::new(Minter::new(
            Arc::clone(&self.root),
            MinterParts {
                keys: Arc::new(SeededKeys::new(derive_seed(self.seed, "minter-key", ""))),
                rng: Arc::new(SeededRandom::new(derive_seed(
                    self.seed,
                    "minter-serial",
                    "",
                ))),
                clock: Arc::clone(&self.clock),
                provider: Arc::clone(&self.provider),
                capacity: DEFAULT_CAPACITY,
            },
        ))
    }

    fn time(&self) -> Arc<dyn rustls::time_provider::TimeProvider> {
        ClockTimeProvider::new(Arc::clone(&self.clock)).into_provider()
    }
}

/// The leaf name for a host given as text: an IP literal, else a DNS name.
fn leaf_name(host: &str) -> Result<LeafName, NameError> {
    host.parse::<IpAddr>().map_or_else(
        |_| LeafName::from_server_name(host.as_bytes()),
        |ip| Ok(LeafName::Ip(ip)),
    )
}

/// Serves one certificate to every client.
struct Fixed(Arc<CertifiedKey>);

impl fmt::Debug for Fixed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fixed")
    }
}

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[cfg(test)]
mod tests;
