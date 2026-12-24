//! The minter and the rustls `ResolvesServerCert` that serves its leaves.
//!
//! [`Minter`] holds the root, the key and randomness sources, the clock, the
//! crypto provider and the [`LeafCache`]. It is shared (`Arc`) by every
//! connection. [`ConnectionResolver`] is what a connection's `ServerConfig`
//! carries: the name is the SNI, else the `CONNECT` authority the resolver was
//! built with (always so for a bare-IP target, as TLS does not allow an address
//! as SNI).
//!
//! # For bn-3cn
//!
//! asupersync's `TlsAcceptor` has no `ClientHello` hook, so per connection:
//!
//! ```text
//! let base = minter.base_server_config()?;          // once, at start-up
//! // per CONNECT:
//! let mut config = base.clone();
//! config.cert_resolver = minter.resolver(LeafName::from_authority(authority).ok());
//! config.alpn_protocols = vec![b"http/1.1".to_vec()]; // bn-3cn (intercept.rs)
//! ```
//!
//! [`Minter::base_server_config`] uses the engine's clock as rustls' time
//! provider (`builder_with_details`), as every teapot rustls config must.
//!
//! A server name that `teapot_core::names` refuses gets no certificate: the
//! resolver returns `None` and rustls fails the handshake. An SNI that is
//! present but refused does not fall back to the `CONNECT` authority, because
//! the client would then check our leaf against a name it did not ask for.
//!
//! Owner: bn-2t4. bn-3cn builds one resolver per connection.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::authority::CertificateAuthority;
use super::cache::{DEFAULT_CAPACITY, LeafCache};
use super::mint::{LeafName, MintError, MintedLeaf, RingKeys, SharedKeySource, mint_leaf};
use super::serial::{OsRandom, SharedRandomness};
use crate::clock::{ClockTimeProvider, SharedClock};

/// What a [`Minter`] is built from besides its root.
#[derive(Debug, Clone)]
pub struct MinterParts {
    /// Key algorithm of the leaves.
    pub keys: SharedKeySource,
    /// Randomness for serials.
    pub rng: SharedRandomness,
    /// Source of "now" for validity dates and cache freshness.
    pub clock: SharedClock,
    /// rustls crypto provider (loads leaf keys, and for the server config).
    pub provider: Arc<CryptoProvider>,
    /// Cache bound.
    pub capacity: NonZeroUsize,
}

impl MinterParts {
    /// Production parts: P-256 leaves, OS randomness, teapot's crypto provider
    /// ([`teapot_tls::provider`]), 2,000 entries.
    #[must_use]
    pub fn production(clock: SharedClock) -> Self {
        Self {
            keys: RingKeys::production_leaf().shared(),
            rng: OsRandom::shared(),
            clock,
            provider: teapot_tls::provider(),
            capacity: DEFAULT_CAPACITY,
        }
    }
}

/// Mints and caches leaves signed by one root.
pub struct Minter {
    ca: Arc<CertificateAuthority>,
    parts: MinterParts,
    cache: LeafCache,
    minted: AtomicU64,
}

impl Minter {
    /// A minter for `ca`.
    #[must_use]
    pub fn new(ca: Arc<CertificateAuthority>, parts: MinterParts) -> Self {
        Self {
            ca,
            cache: LeafCache::new(parts.capacity),
            parts,
            minted: AtomicU64::new(0),
        }
    }

    /// The root.
    #[must_use]
    pub fn authority(&self) -> &CertificateAuthority {
        &self.ca
    }

    /// The fresh leaf for `name`, from the cache or newly minted.
    ///
    /// # Errors
    ///
    /// [`MintError`] when minting fails (for example, the root has expired).
    pub fn leaf(&self, name: &LeafName) -> Result<Arc<MintedLeaf>, MintError> {
        let now = self.parts.clock.now_utc();
        self.cache.get_or_mint(name, now, || {
            self.minted.fetch_add(1, Ordering::Relaxed);
            mint_leaf(
                &self.ca,
                name,
                self.parts.keys.as_ref(),
                self.parts.rng.as_ref(),
                &self.parts.provider,
                now,
            )
        })
    }

    /// The chain and key to serve for `name`.
    ///
    /// # Errors
    ///
    /// As [`Minter::leaf`].
    pub fn certified_key(&self, name: &LeafName) -> Result<Arc<CertifiedKey>, MintError> {
        self.leaf(name).map(|leaf| leaf.certified_key())
    }

    /// The chain and key for a raw server name (hostile input: SNI bytes).
    ///
    /// # Errors
    ///
    /// [`MintError::Name`] when `teapot_core::names` refuses it, else as
    /// [`Minter::leaf`].
    pub fn certified_key_for_server_name(
        &self,
        raw: &[u8],
    ) -> Result<Arc<CertifiedKey>, MintError> {
        let name = LeafName::from_server_name(raw)?;
        self.certified_key(&name)
    }

    /// A resolver for one connection; `fallback` is the name from its
    /// `CONNECT` authority, used when the client sends no SNI.
    #[must_use]
    pub fn resolver(self: &Arc<Self>, fallback: Option<LeafName>) -> Arc<ConnectionResolver> {
        Arc::new(ConnectionResolver {
            minter: Arc::clone(self),
            fallback,
        })
    }

    /// The base `ServerConfig`: this minter's provider, the engine's clock as
    /// time provider, no client authentication, a resolver with no fallback
    /// and no ALPN. bn-3cn clones it per connection and sets both.
    ///
    /// # Errors
    ///
    /// The rustls error when the provider supports no safe protocol version.
    pub fn base_server_config(self: &Arc<Self>) -> Result<ServerConfig, rustls::Error> {
        let time = ClockTimeProvider::new(Arc::clone(&self.parts.clock)).into_provider();
        Ok(
            ServerConfig::builder_with_details(Arc::clone(&self.parts.provider), time)
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(self.resolver(None)),
        )
    }

    /// How many leaves have been minted (cache misses).
    #[must_use]
    pub fn minted(&self) -> u64 {
        self.minted.load(Ordering::Relaxed)
    }

    /// The leaf cache.
    #[must_use]
    pub const fn cache(&self) -> &LeafCache {
        &self.cache
    }
}

impl fmt::Debug for Minter {
    /// Leaves out the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Minter")
            .field("ca", &self.ca)
            .field("cache", &self.cache)
            .field("minted", &self.minted())
            .finish_non_exhaustive()
    }
}

/// The certificate resolver for one intercepted connection.
pub struct ConnectionResolver {
    minter: Arc<Minter>,
    fallback: Option<LeafName>,
}

impl ConnectionResolver {
    /// The name this resolver would mint for, given the client's SNI.
    ///
    /// # Errors
    ///
    /// [`MintError::Name`] for a refused SNI, or for no SNI and no fallback
    /// ([`teapot_core::names::canonical::NameError::Empty`]).
    pub fn name_for(&self, sni: Option<&str>) -> Result<LeafName, MintError> {
        match sni {
            Some(sni) => Ok(LeafName::from_server_name(sni.as_bytes())?),
            None => self.fallback.clone().ok_or(MintError::Name(
                teapot_core::names::canonical::NameError::Empty,
            )),
        }
    }
}

impl fmt::Debug for ConnectionResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionResolver")
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for ConnectionResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // The name is attacker-influenced: log only why it was refused, never
        // the name itself. bn-3cn records the failure on the flow.
        match self
            .name_for(hello.server_name())
            .and_then(|name| self.minter.certified_key(&name))
        {
            Ok(key) => Some(key),
            Err(err) => {
                tracing::debug!(error = %err, "no leaf certificate for this handshake");
                None
            }
        }
    }
}
