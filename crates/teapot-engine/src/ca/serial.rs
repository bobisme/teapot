//! Fixed-length 20-byte serial numbers, from an injected source of randomness.
//!
//! Every certificate teapot makes (the root and every leaf) has a serial of
//! exactly [`SERIAL_LEN`] bytes. The first byte has its high bit clear (a DER
//! `INTEGER` is signed, and RFC 5280 wants a positive serial) and its next bit
//! set (so the byte is never zero and DER never shortens the encoding). That
//! leaves 158 random bits, well over the 64 the CA/Browser Forum asks for.
//!
//! Why fixed: rcgen's default serial is a key hash with leading zero bytes
//! stripped, one byte shorter about 1 time in 128, and spike 4 found that a
//! certificate whose length varies between runs perturbs lab schedules under
//! short reads. The randomness comes from a [`Randomness`] so the lab can make
//! serials repeatable (bn-1gh); production uses [`OsRandom`].
//!
//! Owner: bn-2t4. Read by bn-1gh.

use std::fmt;
use std::sync::Arc;

/// Length of every serial number teapot writes, in bytes.
pub const SERIAL_LEN: usize = 20;

/// A source of random bytes for serial numbers.
///
/// Implementations must be cheap and must not block for long. Production uses
/// [`OsRandom`]; a lab implementation returns bytes from a seed so a run can be
/// repeated exactly.
pub trait Randomness: fmt::Debug + Send + Sync {
    /// Fill `buf` with random bytes.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the source cannot supply bytes.
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError>;
}

/// A shared randomness source. Clone it freely.
pub type SharedRandomness = Arc<dyn Randomness>;

/// The operating system's random number generator (`getrandom`).
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl OsRandom {
    /// This source as a [`SharedRandomness`].
    #[must_use]
    pub fn shared() -> SharedRandomness {
        Arc::new(Self)
    }
}

impl Randomness for OsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(buf).map_err(|_| RandomError)
    }
}

/// The randomness source failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the system random number generator failed")]
pub struct RandomError;

/// A new 20-byte serial: first byte in `0x40..=0x7F`, then 19 random bytes.
///
/// # Errors
///
/// [`RandomError`] when `rng` fails.
pub fn fixed_len_serial(rng: &dyn Randomness) -> Result<rcgen::SerialNumber, RandomError> {
    let mut bytes = [0_u8; SERIAL_LEN];
    rng.fill(&mut bytes)?;
    bytes[0] = (bytes[0] & 0x3F) | 0x40;
    Ok(rcgen::SerialNumber::from_slice(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Fixed(u8);

    impl Randomness for Fixed {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            buf.fill(self.0);
            Ok(())
        }
    }

    #[test]
    fn first_byte_is_positive_and_never_zero() {
        for byte in [0x00, 0x3F, 0x40, 0x7F, 0x80, 0xFF] {
            let serial = fixed_len_serial(&Fixed(byte)).expect("serial").to_bytes();
            assert_eq!(serial.len(), SERIAL_LEN);
            assert!((0x40..=0x7F).contains(&serial[0]), "{:#x}", serial[0]);
            assert!(serial[1..].iter().all(|b| *b == byte));
        }
    }

    #[test]
    fn os_random_gives_distinct_serials() {
        let a = fixed_len_serial(&OsRandom).expect("a").to_bytes();
        let b = fixed_len_serial(&OsRandom).expect("b").to_bytes();
        assert_ne!(a, b);
    }
}
