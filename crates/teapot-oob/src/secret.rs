//! Client secrets (notes/oob-layout.md, section 4).
//!
//! A secret is 256 random bits, written as 43 base64url characters with no
//! padding. Only its SHA-256 is stored: a secret that random needs no slow
//! hash. A presented secret is hashed and compared with every client's hash
//! in constant time, and the loop never stops early, so neither the time
//! nor the answer says which client came close.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
pub use teapot_core::session::Secret;

/// Random bytes in a secret.
pub const BYTES: usize = 32;

/// A stored secret hash.
pub type Hash = [u8; 32];

/// A new secret and its hash; `None` when the operating system gave no
/// random bytes.
///
/// bn-gg3q: the secret is a [`Secret`]: no `Serialize`, no `Display`, a
/// redacting `Debug`. `teapot oob client add` shows it once, through
/// [`Secret::issue_to_reply`].
#[must_use]
pub fn generate() -> Option<(Secret, Hash)> {
    let mut bytes = [0_u8; BYTES];
    getrandom::fill(&mut bytes).ok()?;
    let secret = Secret::new(URL_SAFE_NO_PAD.encode(bytes));
    let hash = hash(secret.expose_secret().as_bytes());
    Some((secret, hash))
}

/// The stored form of a presented secret.
#[must_use]
pub fn hash(secret: &[u8]) -> Hash {
    Sha256::digest(secret).into()
}

/// `a == b`, in time that depends only on the length.
#[must_use]
pub fn ct_eq(a: &Hash, b: &Hash) -> bool {
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// The id of the one client in `clients` whose hash is `presented`,
/// comparing with every entry.
#[must_use]
pub fn find<I>(clients: I, presented: &Hash) -> Option<i64>
where
    I: IntoIterator<Item = (i64, Hash)>,
{
    let mut found = None;
    for (id, stored) in clients {
        if ct_eq(&stored, presented) {
            found = Some(id);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_256_bits_and_matches_only_its_hash() {
        let (a, ha) = generate().expect("random");
        let (b, hb) = generate().expect("random");
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert_eq!(format!("{a:?}"), "Secret(<redacted>)");
        assert_eq!(hash(a.expose_secret().as_bytes()), ha);
        assert!(ct_eq(&ha, &ha));
        assert!(!ct_eq(&ha, &hb));
        assert_eq!(find([(1, ha), (2, hb)], &hb), Some(2));
        assert_eq!(find([(1, ha)], &hash(b"wrong")), None);
        drop(b);
    }
}
