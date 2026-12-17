//! The work meter of one redaction (bn-2k90, review th-1qvux3).
//!
//! Every public entry of [`super::Redactor`] that reads untrusted text
//! ([`super::Redactor::scrub`], [`super::Redactor::url`],
//! [`super::Redactor::header_value`], [`super::Redactor::body_bytes`] and
//! the ones built on them) runs under one meter ([`metered`]), sized by its
//! input: [`WORK_PER_BYTE`] units a byte and [`WORK_BASE`]. Every inner loop
//! charges it before its work ([`charge`]): each URL pipeline
//! ([`super::Redactor::url_at`]) and nested value, each path segment, `;`
//! parameter and query pair, each scan of the name rule
//! ([`super::Redactor::named_values`]) and secret formats, and each field
//! mask. A unit is about the cost of one byte of a linear scrub: a scan
//! costs [`SCAN`] units and its bytes, a URL pipeline [`PIPELINE`]. Once
//! the meter runs out every charge fails, the inner work stops at once with
//! a mask, and the entry gives the whole value masked.
//!
//! The meter is the outermost entry's: an entry called inside another
//! (the scrub a URL pipeline runs, the markup readers' scrub and URL
//! calls) charges the outer meter, so one body is one budget, both reads
//! of [`super::Redactor::markup`] included.

use std::cell::Cell;

/// Units a byte of input buys.
pub const WORK_PER_BYTE: u64 = 32;
/// Units every metered call has, whatever its size.
pub const WORK_BASE: u64 = 1 << 20;
/// The fixed cost of one URL pipeline or nested value.
pub const PIPELINE: usize = 128;
/// The fixed cost of one scan (the name rule, the secret formats).
pub const SCAN: usize = 8;
/// The fixed cost of one part (a segment, a parameter, a pair).
pub const PART: usize = 4;

thread_local! {
    /// The units left to the meter of this thread's outermost entry; `None`
    /// outside one.
    static LEFT: Cell<Option<u64>> = const { Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// The units the last outermost entry of this thread used.
    static USED: Cell<u64> = const { Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// The charges made on this thread since the last [`take_charges`].
    static CHARGES: Cell<u64> = const { Cell::new(0) };
}

/// The charges made on this thread since the last call: how many pieces of
/// inner work a call began.
#[cfg(test)]
#[must_use]
pub fn take_charges() -> u64 {
    CHARGES.with(|c| c.replace(0))
}

/// The units the last metered entry of this thread used (its limit when it
/// ran out).
#[cfg(test)]
#[must_use]
pub fn take_used() -> u64 {
    USED.with(|u| u.replace(0))
}

/// Runs `f` under a meter for `len` bytes of input.
///
/// Inside another entry's meter, `f` runs under that one and the result is
/// `Some`: that entry decides. Otherwise `None` when this call's own meter
/// ran out, and the caller masks the whole value.
pub fn metered<T>(len: usize, f: impl FnOnce() -> T) -> Option<T> {
    /// Ends the meter, even when `f` unwinds.
    struct End;
    impl Drop for End {
        fn drop(&mut self) {
            LEFT.with(|l| l.set(None));
        }
    }
    if LEFT.with(Cell::get).is_some() {
        return Some(f());
    }
    let limit = u64::try_from(len)
        .unwrap_or(u64::MAX)
        .saturating_mul(WORK_PER_BYTE)
        .saturating_add(WORK_BASE);
    LEFT.with(|l| l.set(Some(limit)));
    let end = End;
    let out = f();
    let left = LEFT.with(Cell::get).unwrap_or(0);
    drop(end);
    #[cfg(test)]
    USED.with(|u| u.set(limit - left));
    (left > 0).then_some(out)
}

/// The units left to this thread's meter; `None` outside one.
#[must_use]
pub fn left() -> Option<u64> {
    LEFT.with(Cell::get)
}

/// Charges `n` units before the work they pay for: `false` once the meter
/// has run out (and from then on), so the caller stops with a mask. Always
/// `true` outside a meter.
#[must_use]
pub fn charge(n: usize) -> bool {
    #[cfg(test)]
    CHARGES.with(|c| c.set(c.get() + 1));
    LEFT.with(|l| {
        l.get().is_none_or(|left| {
            let n = u64::try_from(n).unwrap_or(u64::MAX);
            let ok = n < left;
            l.set(Some(if ok { left - n } else { 0 }));
            ok
        })
    })
}
