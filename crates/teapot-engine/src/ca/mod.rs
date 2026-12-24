//! Certificate authority and leaf minting (plan 6.3, 13).
//!
//! * [`authority`]: the per-install root, stored in `<data>/ca/` with the key
//!   mode 0600 in a 0700 directory; load, create and regenerate.
//! * [`mint`]: one leaf per server name (DNS or IP subject alternative name),
//!   with the key algorithm ([`mint::KeySource`]) and "now" as parameters. It
//!   also says which keys new roots (P-384) and leaves (P-256) get, and why.
//! * [`key_type`]: the name of a root's key type, for `ca show` and `doctor`.
//! * [`serial`]: fixed-length 20-byte serials from an injected
//!   [`serial::Randomness`].
//! * [`cache`]: the bounded LRU of leaves, one mint per name at a time.
//! * [`resolver`]: [`resolver::Minter`] (root, sources, clock, cache) and the
//!   per-connection rustls `ResolvesServerCert`.
//!
//! Production: `CaStore::default_location(env)?.load_or_create(..)` with
//! [`mint::RingKeys::production_root`] and [`serial::OsRandom`], then
//! `Minter::new(ca, MinterParts::production(clock))`. The lab (bn-1gh) passes
//! [`mint::RingKeys::ed25519`] (or its own seeded [`mint::KeySource`]) and a
//! seeded [`serial::Randomness`] instead.
//!
//! Owner: bn-2t4. Read by bn-3cn, bn-1gh, bn-p77, bn-ra2, bn-1a5 (SPKI pin) and
//! bn-2sw.

pub mod authority;
pub mod cache;
pub mod key_type;
pub mod mint;
pub mod resolver;
mod root_key;
pub mod serial;

#[cfg(test)]
pub(crate) mod old_root;
#[cfg(test)]
mod tests;
