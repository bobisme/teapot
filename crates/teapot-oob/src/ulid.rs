//! Interaction ids: ULIDs.
//!
//! An id is 48 bits of milliseconds and 80 random bits, written as 26
//! Crockford base32 characters. The one store that hands them out makes
//! them monotonic, so the id order is the arrival order and `after=ID`
//! pages without a lookup.

use std::fmt;

/// The characters of an id.
pub const LEN: usize = 26;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// One id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ulid(pub u128);

impl Ulid {
    /// The id for `millis` (milliseconds since the Unix epoch) with random
    /// low bits; `None` when the operating system gave no random bytes.
    #[must_use]
    pub fn new(millis: u64) -> Option<Self> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes[6..]).ok()?;
        bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
        Some(Self(u128::from_be_bytes(bytes)))
    }

    /// An id read from its 26 characters (either case; Crockford's `I`, `L`
    /// and `O` are not taken); `None` otherwise.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != LEN || bytes[0] > b'7' {
            return None;
        }
        let mut value: u128 = 0;
        for &c in bytes {
            let upper = c.to_ascii_uppercase();
            let digit = CROCKFORD.iter().position(|&d| d == upper)?;
            value = (value << 5) | u128::try_from(digit).ok()?;
        }
        Some(Self(value))
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = [0_u8; LEN];
        for (i, slot) in out.iter_mut().enumerate() {
            let shift = 5 * (LEN - 1 - i);
            let digit = (self.0 >> shift) & 0x1f;
            *slot = CROCKFORD[usize::try_from(digit).unwrap_or(0)];
        }
        f.write_str(std::str::from_utf8(&out).unwrap_or_default())
    }
}

/// Hands out ids in increasing order, even when the clock steps back: an id
/// is never at or below the last one (or the largest one stored when the
/// store was opened).
#[derive(Debug, Clone, Copy, Default)]
pub struct Monotonic {
    last: u128,
}

impl Monotonic {
    /// A generator whose ids are all above `floor`.
    #[must_use]
    pub const fn above(floor: Option<Ulid>) -> Self {
        Self {
            last: match floor {
                Some(Ulid(v)) => v,
                None => 0,
            },
        }
    }

    /// The next id at `millis`; `None` without randomness.
    pub fn next(&mut self, millis: u64) -> Option<Ulid> {
        let fresh = Ulid::new(millis)?.0;
        let id = if fresh > self.last {
            fresh
        } else {
            self.last.checked_add(1)?
        };
        self.last = id;
        Some(Ulid(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_sort_as_text() {
        let mut ids = Monotonic::default();
        let mut last = String::new();
        for millis in [5, 5, 5, 4, 1_700_000_000_000, 1_700_000_000_000] {
            let id = ids.next(millis).expect("random");
            let text = id.to_string();
            assert_eq!(Ulid::parse(&text), Some(id));
            assert_eq!(Ulid::parse(&text.to_ascii_lowercase()), Some(id));
            assert!(text > last, "{text} after {last}");
            last = text;
        }
    }

    #[test]
    fn the_floor_holds_across_a_restart() {
        let floor = Ulid::new(2_000_000_000_000).expect("random");
        let mut ids = Monotonic::above(Some(floor));
        assert!(ids.next(1).expect("random") > floor);
    }

    #[test]
    fn a_non_id_is_refused() {
        for bad in [
            "",
            "0",
            "8ZZZZZZZZZZZZZZZZZZZZZZZZZ",
            "0000000000000000000000000I",
            "00000000000000000000000000x",
        ] {
            assert_eq!(Ulid::parse(bad), None, "{bad}");
        }
    }
}
