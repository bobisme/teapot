//! Many-pattern search over response text in one pass (module doc,
//! "Algorithm").
//!
//! Every pattern is at least [`WINDOW`] bytes long and is indexed by its
//! first [`WINDOW`] bytes read as a `u64`. The text is walked once; at each
//! position its next [`WINDOW`] bytes are tested against a bit filter and,
//! on a hit, looked up; only a lookup hit compares a whole pattern. Work is
//! the text length plus the comparisons, and comparisons are counted
//! against a budget that stops the search when spent.

use std::collections::HashMap;

/// Bytes of a pattern that index it; every pattern is at least this long.
pub const WINDOW: usize = 8;

/// Bits in the filter (a power of two).
const FILTER_BITS: usize = 1 << 20;

/// What a pattern stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    /// The candidate value.
    pub candidate: usize,
    /// In which form it is written.
    pub form: Form,
}

/// The form of a value a pattern holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Form {
    /// As it is.
    Raw,
    /// Percent-encoded.
    UrlEncoded,
    /// Standard base64.
    Base64,
    /// Escaped as in a JSON string (`\/`, `\u00xx`).
    JsonEscaped,
}

/// The patterns, indexed.
pub struct Patterns {
    list: Vec<(Vec<u8>, Tag)>,
    index: HashMap<u64, Vec<usize>>,
    filter: Vec<u64>,
}

/// What a search may spend, shared by every search of one correlation.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Pattern comparisons left.
    pub comparisons: u64,
    /// Comparisons made.
    pub used: u64,
    /// The budget ran out.
    pub spent: bool,
}

fn key(window: &[u8]) -> Option<u64> {
    let bytes: [u8; WINDOW] = window.get(..WINDOW)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[allow(clippy::cast_possible_truncation)] // The shift leaves 20 bits.
const fn slot(key: u64) -> usize {
    (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - 20)) as usize
}

impl Patterns {
    /// No patterns.
    pub fn new() -> Self {
        Self {
            list: Vec::new(),
            index: HashMap::new(),
            filter: vec![0; FILTER_BITS / 64],
        }
    }

    /// Adds a pattern; one shorter than [`WINDOW`] is ignored.
    pub fn add(&mut self, bytes: Vec<u8>, tag: Tag) {
        let Some(k) = key(&bytes) else {
            return;
        };
        let s = slot(k);
        self.filter[s / 64] |= 1 << (s % 64);
        self.index.entry(k).or_default().push(self.list.len());
        self.list.push((bytes, tag));
    }

    /// Patterns added.
    pub const fn len(&self) -> usize {
        self.list.len()
    }

    /// No pattern was added.
    pub const fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Calls `hit(tag, position)` for the first occurrence in `text` of each
    /// pattern that `wanted(tag)` accepts and that `bounded` accepts at
    /// that position, in text order. Stops when the budget is spent.
    pub fn search(
        &self,
        text: &[u8],
        budget: &mut Budget,
        wanted: impl Fn(Tag) -> bool,
        bounded: impl Fn(Tag, usize, usize) -> bool,
        mut hit: impl FnMut(Tag, usize),
    ) {
        if self.list.is_empty() || text.len() < WINDOW {
            return;
        }
        let mut done = vec![false; self.list.len()];
        let mut k = 0_u64;
        for (end, &byte) in text.iter().enumerate() {
            // The `WINDOW` bytes ending at `end`, little-endian.
            k = (k >> 8) | (u64::from(byte) << 56);
            let Some(pos) = (end + 1).checked_sub(WINDOW) else {
                continue;
            };
            let s = slot(k);
            if self.filter[s / 64] & (1 << (s % 64)) == 0 {
                continue;
            }
            let Some(ids) = self.index.get(&k) else {
                continue;
            };
            for &id in ids {
                let (bytes, tag) = &self.list[id];
                if done[id] || !wanted(*tag) {
                    continue;
                }
                if budget.comparisons == 0 {
                    budget.spent = true;
                    return;
                }
                budget.comparisons -= 1;
                budget.used += 1;
                if text[pos..].starts_with(bytes) && bounded(*tag, pos, pos + bytes.len()) {
                    done[id] = true;
                    hit(*tag, pos);
                }
            }
        }
    }
}

/// Percent-encoding of everything but unreserved bytes.
pub fn url_encode(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The value as a JSON string writer that escapes `/` writes it (without
/// the quotes).
pub fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '/' => out.push_str("\\/"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out
}
