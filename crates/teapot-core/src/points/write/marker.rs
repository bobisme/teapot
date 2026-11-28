//! Markers: a unique token woven into a payload (or sent alone), recorded
//! so a later reflection or anomaly check can find it in a response and
//! name the exact point and payload that put it there.
//!
//! # Shape
//!
//! `tp` and 8 lower-case hex digits: `tp3fa9c1d2`, 10 bytes, letters and
//! digits only, so it survives every location's escaping (URL, JSON, XML,
//! base64 of text) unchanged and is not a valid word anywhere.
//!
//! # Unique, and never in the payload
//!
//! [`Markers`] numbers its tokens 0, 1, 2, ... and maps the number through a
//! bijection of the 32-bit integers (a seeded add, then the murmur3
//! finaliser), so two tokens of one [`Markers`] are never equal (for up to
//! 2^32 of them) and the sequence looks random. The caller gives the seed
//! (the engine takes it from its clock and random source; core reads
//! neither), so a test or a replay gets the same tokens. Two [`Markers`]
//! with different seeds can collide, so one job or one scan uses one seed
//! and one sequence of numbers: [`Ordinals`], shared by every set of that
//! job or scan (bn-1b46: a scan keeps one set per endpoint, for the table,
//! and one sequence for the scan, so no token is issued twice in it). A token that occurs in the payload being marked (any case)
//! or in the value it replaces is skipped, so the token found in a response
//! is the one teapot added; a token that occurs in the original request
//! elsewhere by chance (about 2^-32 per candidate) is what the baseline
//! comparison (`core::baseline`) is for.
//!
//! # Looking a marker up
//!
//! [`MarkerTable::scan`] reads a response body, a header block or any bytes
//! and gives each [`Reflection`]: the [`MarkerRecord`] (`token`, `point`,
//! `location`, `class`, `encoding` chain, `weave`, the payload as given and
//! the bytes sent) and the offset. A response that upper-cases the token
//! still matches (`case_folded`). A token the table does not know is
//! ignored. At most [`MAX_REFLECTIONS`] hits per scan.
//!
//! The table is bounded: [`MAX_MARKERS`] records, and payload bytes kept in
//! full only up to [`MAX_KEPT_BYTES`] in all (a record past that keeps the
//! payload's BLAKE3 digest and length, which still attribute the hit).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::flow::WireBytes;
use crate::points::{Location, PointClass, PointId};

/// The token prefix.
pub const PREFIX: &str = "tp";

/// A token's length in bytes: the prefix and 8 hex digits.
pub const TOKEN_LEN: usize = 10;

/// What [`Weave::Placeholder`] replaces with the token.
pub const PLACEHOLDER: &[u8] = b"{{marker}}";

/// Most records in one [`MarkerTable`].
pub const MAX_MARKERS: usize = 200_000;

/// Most bytes of payload (and sent bytes) a table keeps in full.
pub const MAX_KEPT_BYTES: usize = 16 * 1024 * 1024;

/// Largest payload kept in full by itself.
pub const MAX_KEPT_PAYLOAD: usize = 64 * 1024;

/// Most hits one [`MarkerTable::scan`] returns.
pub const MAX_REFLECTIONS: usize = 256;

/// Where the token goes in what is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Weave {
    /// The token alone replaces the payload: the probe that asks "does this
    /// point reflect at all, and where".
    #[default]
    Alone,
    /// `token` then the payload.
    Prefix,
    /// The payload then `token`.
    Suffix,
    /// `token`, the payload, `token`: the form for finding how the payload
    /// is cut or re-encoded between two known strings.
    Surround,
    /// Each [`PLACEHOLDER`] in the payload becomes the token. A payload with
    /// none is refused (the placeholder is what says where).
    Placeholder,
}

impl Weave {
    /// The name in JSON and help.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alone => "alone",
            Self::Prefix => "prefix",
            Self::Suffix => "suffix",
            Self::Surround => "surround",
            Self::Placeholder => "placeholder",
        }
    }

    /// The bytes to write for `payload` and `token`; `None` for
    /// [`Weave::Placeholder`] with no placeholder in the payload.
    #[must_use]
    pub fn apply(self, payload: &[u8], token: &str) -> Option<Vec<u8>> {
        let token = token.as_bytes();
        Some(match self {
            Self::Alone => token.to_vec(),
            Self::Prefix => [token, payload].concat(),
            Self::Suffix => [payload, token].concat(),
            Self::Surround => [token, payload, token].concat(),
            Self::Placeholder => {
                let finder = memchr::memmem::Finder::new(PLACEHOLDER);
                let mut hits = finder.find_iter(payload).peekable();
                hits.peek()?;
                let mut out = Vec::with_capacity(payload.len());
                let mut from = 0;
                for at in hits {
                    out.extend_from_slice(&payload[from..at]);
                    out.extend_from_slice(token);
                    from = at + PLACEHOLDER.len();
                }
                out.extend_from_slice(&payload[from..]);
                out
            }
        })
    }
}

/// What a token stands for: enough to attribute a reflection to the exact
/// write. JSON form: all fields; bytes as [`WireBytes`] (text when valid
/// UTF-8, else base64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MarkerRecord {
    /// The token (not a secret).
    pub token: String,
    /// The point written.
    pub point: PointId,
    /// Its location.
    pub location: Location,
    /// Its class.
    pub class: PointClass,
    /// The nested encodings from the outermost point inwards (`base64`,
    /// `text`, `jwt`); empty for a point of the request itself.
    pub encoding: Vec<String>,
    /// How the token was woven in.
    pub weave: Weave,
    /// The payload as given, when it is at most [`MAX_KEPT_PAYLOAD`] bytes
    /// and the table has room ([`MAX_KEPT_BYTES`]); else `None`.
    pub payload: Option<WireBytes>,
    /// The bytes written into the point (payload and token), kept on the
    /// same terms as `payload`.
    pub sent: Option<WireBytes>,
    /// The payload's length.
    pub payload_len: usize,
    /// The payload's BLAKE3 digest, 64 hex digits: attributes a hit even
    /// when `payload` was not kept.
    pub payload_digest: String,
}

/// One token found in scanned bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reflection<'a> {
    /// What the token stands for.
    pub record: &'a MarkerRecord,
    /// Offset of the token's first byte.
    pub offset: usize,
    /// True when the response wrote the token in other than lower case.
    pub case_folded: bool,
}

/// The records of one run, by token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarkerTable {
    by_token: HashMap<String, MarkerRecord>,
    kept: usize,
}

impl MarkerTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A table of stored records (a job's rows read back). Records past
    /// [`MAX_MARKERS`] and repeated tokens are dropped.
    #[must_use]
    pub fn from_records(records: impl IntoIterator<Item = MarkerRecord>) -> Self {
        let mut table = Self::new();
        for record in records {
            let _ = table.insert(record);
        }
        table
    }

    /// How many records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_token.len()
    }

    /// True with no records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_token.is_empty()
    }

    /// The record of `token` (lower case).
    #[must_use]
    pub fn get(&self, token: &str) -> Option<&MarkerRecord> {
        self.by_token.get(token)
    }

    /// The records in token order, for storing.
    #[must_use]
    pub fn records(&self) -> Vec<&MarkerRecord> {
        let mut all: Vec<&MarkerRecord> = self.by_token.values().collect();
        all.sort_by(|a, b| a.token.cmp(&b.token));
        all
    }

    /// Adds a record. False (nothing added) when the token is already
    /// there or the table is full.
    pub fn insert(&mut self, mut record: MarkerRecord) -> bool {
        if self.by_token.len() >= MAX_MARKERS || self.by_token.contains_key(&record.token) {
            return false;
        }
        let size = record.payload.as_ref().map_or(0, |b| b.as_bytes().len())
            + record.sent.as_ref().map_or(0, |b| b.as_bytes().len());
        if self.kept + size > MAX_KEPT_BYTES {
            record.payload = None;
            record.sent = None;
        } else {
            self.kept += size;
        }
        self.by_token.insert(record.token.clone(), record);
        true
    }

    /// Every known token in `haystack`, in order, at most
    /// [`MAX_REFLECTIONS`]. Linear in the haystack; never panics.
    #[must_use]
    pub fn scan<'a>(&'a self, haystack: &[u8]) -> Vec<Reflection<'a>> {
        let mut out = Vec::new();
        if self.by_token.is_empty() {
            return out;
        }
        let mut from = 0;
        while let Some(found) = memchr::memchr2(b't', b'T', &haystack[from..]) {
            let at = from + found;
            from = at + 1;
            let Some(window) = haystack.get(at..at + TOKEN_LEN) else {
                break;
            };
            if !window[1].eq_ignore_ascii_case(&b'p')
                || !window[2..].iter().all(u8::is_ascii_hexdigit)
            {
                continue;
            }
            let folded = window.iter().any(u8::is_ascii_uppercase);
            let token = String::from_utf8_lossy(&window.to_ascii_lowercase()).into_owned();
            if let Some(record) = self.by_token.get(&token) {
                out.push(Reflection {
                    record,
                    offset: at,
                    case_folded: folded,
                });
                if out.len() >= MAX_REFLECTIONS {
                    break;
                }
            }
        }
        out
    }
}

/// The token numbers of one job or scan, shared by its [`Markers`]
/// (bn-1b46).
///
/// A token is a bijection of its number, so numbers drawn from one
/// [`Ordinals`] under one seed give distinct tokens: a scan that keeps one
/// [`Markers`] per endpoint (its own table, for lookup) shares one
/// `Ordinals` with the others and never issues the same token twice in the
/// scan. Cloning shares the sequence.
#[derive(Debug, Clone, Default)]
pub struct Ordinals(Arc<AtomicU64>);

impl Ordinals {
    /// A fresh sequence, from 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Numbers drawn so far (the bound is 2^32 per seed; a scan draws far
    /// fewer, `COMMANDS::MAX_FLOWS` endpoints times `MAX_POINTS` points).
    #[must_use]
    pub fn issued(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn take(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

/// Tokens of one run and the table that maps them back.
///
/// [`super::write`] takes one: it allocates a token per write, weaves it
/// in by [`Markers::weave`] and records it once the write succeeded.
#[derive(Debug, Clone)]
pub struct Markers {
    /// How the next writes weave the token.
    pub weave: Weave,
    seed: u64,
    next: u64,
    table: MarkerTable,
    /// bn-1b46: the numbers come from here instead of `next`, shared with
    /// the other sets of one job or scan (module docs).
    ordinals: Option<Ordinals>,
}

impl Markers {
    /// A fresh set: tokens numbered from 0 under `seed`, woven by `weave`.
    #[must_use]
    pub fn new(seed: u64, weave: Weave) -> Self {
        Self {
            weave,
            seed,
            next: 0,
            table: MarkerTable::new(),
            ordinals: None,
        }
    }

    /// A set with its own table that draws its token numbers from
    /// `ordinals`, the sequence of one job or scan (bn-1b46): sets that
    /// share it and the seed never issue the same token.
    #[must_use]
    pub fn sharing(seed: u64, weave: Weave, ordinals: Ordinals) -> Self {
        Self {
            weave,
            seed,
            next: 0,
            table: MarkerTable::new(),
            ordinals: Some(ordinals),
        }
    }

    /// The sequence this set draws from, when it shares one.
    #[must_use]
    pub const fn ordinals(&self) -> Option<&Ordinals> {
        self.ordinals.as_ref()
    }

    /// A set that carries on after `table` (a job resumed): its next token
    /// number is the table's size and past, so a token already recorded is
    /// never issued again (tokens in the table are skipped).
    #[must_use]
    pub fn resume(seed: u64, weave: Weave, table: MarkerTable) -> Self {
        let next = u64::try_from(table.len()).unwrap_or(u64::MAX);
        Self {
            weave,
            seed,
            next,
            table,
            ordinals: None,
        }
    }

    /// The records so far.
    #[must_use]
    pub const fn table(&self) -> &MarkerTable {
        &self.table
    }

    /// Takes the table (to store it or scan responses with it).
    #[must_use]
    pub fn into_table(self) -> MarkerTable {
        self.table
    }

    /// The token for number `n` under this seed: a bijection of `n` mod
    /// 2^32 (so distinct numbers below 2^32 give distinct tokens).
    #[must_use]
    pub fn token_of(&self, n: u64) -> String {
        // The seed's low half shifts the counter, its high half whitens the
        // result; both steps are bijections of u32, as is the finaliser.
        let low = u32::try_from(self.seed & 0xFFFF_FFFF).unwrap_or(0);
        let high = u32::try_from(self.seed >> 32).unwrap_or(0);
        let counter = u32::try_from(n & 0xFFFF_FFFF).unwrap_or(0);
        let mut x = counter.wrapping_add(low);
        x ^= x >> 16;
        x = x.wrapping_mul(0x85EB_CA6B);
        x ^= x >> 13;
        x = x.wrapping_mul(0xC2B2_AE35);
        x ^= x >> 16;
        x ^= high;
        format!("{PREFIX}{x:08x}")
    }

    /// The next token that occurs in none of `avoid` (any case). `None`
    /// after 2^32 tokens, or when 64 candidates in a row were all in
    /// `avoid` (a payload stuffed with tokens).
    pub(super) fn allocate(&mut self, avoid: &[&[u8]]) -> Option<String> {
        for _ in 0..64 {
            let n = self.number()?;
            let token = self.token_of(n);
            let clash = self.table.get(&token).is_some()
                || avoid
                    .iter()
                    .any(|hay| contains_folded(hay, token.as_bytes()));
            if !clash {
                return Some(token);
            }
        }
        None
    }

    /// The next number from the shared sequence, or from `next` (module
    /// docs); `None` past 2^32, where the bijection would repeat.
    fn number(&mut self) -> Option<u64> {
        let n = if let Some(ordinals) = &self.ordinals {
            ordinals.take()
        } else {
            let n = self.next;
            self.next += 1;
            n
        };
        (n < 1 << 32).then_some(n)
    }

    /// Records a token that was written.
    pub(super) fn record(&mut self, record: MarkerRecord) {
        let _ = self.table.insert(record);
    }
}

/// True when `needle` (lower-case ASCII) is in `hay` in any case.
fn contains_folded(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// The BLAKE3 digest of `payload`, as 64 lower-case hex digits.
pub(super) fn digest(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::Address;

    fn record(markers: &mut Markers, payload: &[u8]) -> MarkerRecord {
        let token = markers.allocate(&[payload]).unwrap_or_default();
        let address = Address::Name {
            name: "id".into(),
            occurrence: 0,
        };
        MarkerRecord {
            point: PointId::of(Location::Query, &address),
            location: Location::Query,
            class: PointClass::Query,
            encoding: Vec::new(),
            weave: markers.weave,
            payload: Some(WireBytes::new(payload.to_vec())),
            sent: None,
            payload_len: payload.len(),
            payload_digest: digest(payload),
            token,
        }
    }

    #[test]
    fn sets_of_one_scan_sharing_ordinals_never_repeat_a_token() {
        // bn-1b46: a scan keeps one table per endpoint and one sequence for
        // the scan, so a token issued at one endpoint is never issued again
        // at another (two seeds, or two counters, could collide).
        let ordinals = Ordinals::new();
        let mut a = Markers::sharing(7, Weave::Alone, ordinals.clone());
        let mut b = Markers::sharing(7, Weave::Alone, ordinals.clone());
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..500 {
            for markers in [&mut a, &mut b] {
                let token = markers.allocate(&[]).expect("a token");
                assert!(seen.insert(token), "a token was issued twice");
            }
        }
        assert_eq!(ordinals.issued(), 1_000);
    }

    #[test]
    fn per_endpoint_seeds_collide_which_is_why_one_sequence_is_shared() {
        // bn-1b46's review counterexample: mixing the endpoint's place into
        // a seed (the first shape of the overlapped scan's per-endpoint
        // sets) repeats a token at two endpoints. `Ordinals` is the fix.
        let mix = |i: u64| 0x0165 ^ i.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let one = Markers::new(mix(214), Weave::Alone);
        let other = Markers::new(mix(1399), Weave::Alone);
        assert_eq!(one.token_of(0), "tp51ecc1e2");
        assert_eq!(other.token_of(0), one.token_of(0), "the seeds collided");
        let ordinals = Ordinals::new();
        let one = Markers::sharing(mix(214), Weave::Alone, ordinals.clone());
        let other = Markers::sharing(mix(1399), Weave::Alone, ordinals.clone());
        // One seed for the scan and one sequence: distinct numbers.
        let mut seen = std::collections::BTreeSet::new();
        assert!(seen.insert(one.token_of(ordinals.issued())));
        let _ = ordinals.take();
        assert!(seen.insert(other.token_of(ordinals.issued())));
    }

    #[test]
    fn tokens_are_ten_bytes_of_tp_and_hex() {
        let markers = Markers::new(7, Weave::Alone);
        for n in 0..1000 {
            let token = markers.token_of(n);
            assert_eq!(token.len(), TOKEN_LEN);
            assert!(token.starts_with(PREFIX));
            assert!(
                token[2..]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
        }
    }

    #[test]
    fn a_hundred_thousand_tokens_are_all_different() {
        let markers = Markers::new(0x1234_5678_9abc_def0, Weave::Alone);
        let tokens: std::collections::HashSet<String> =
            (0..100_000).map(|n| markers.token_of(n)).collect();
        assert_eq!(tokens.len(), 100_000);
    }

    #[test]
    fn a_token_in_the_payload_is_skipped() {
        let mut markers = Markers::new(1, Weave::Alone);
        let first = markers.token_of(0).to_uppercase();
        let token = markers.allocate(&[first.as_bytes()]);
        assert_eq!(token, Some(markers.token_of(1)));
    }

    #[test]
    fn weaves() {
        assert_eq!(
            Weave::Alone.apply(b"x", "tp00000000"),
            Some(b"tp00000000".to_vec())
        );
        assert_eq!(
            Weave::Prefix.apply(b"x", "tp00000000"),
            Some(b"tp00000000x".to_vec())
        );
        assert_eq!(
            Weave::Suffix.apply(b"x", "tp00000000"),
            Some(b"xtp00000000".to_vec())
        );
        assert_eq!(
            Weave::Surround.apply(b"x", "tp00000000"),
            Some(b"tp00000000xtp00000000".to_vec())
        );
        assert_eq!(
            Weave::Placeholder.apply(b"<{{marker}}>{{marker}}", "tp00000000"),
            Some(b"<tp00000000>tp00000000".to_vec())
        );
        assert_eq!(Weave::Placeholder.apply(b"nothing", "tp00000000"), None);
    }

    #[test]
    fn scan_finds_known_tokens_in_any_case_and_ignores_unknown() {
        let mut markers = Markers::new(9, Weave::Prefix);
        let rec = record(&mut markers, b"'\"<x>");
        let token = rec.token.clone();
        markers.record(rec);
        let table = markers.table();
        let page = format!(
            "<p>http1234abcd tpdeadbeef {token} and {}</p>",
            token.to_uppercase()
        );
        let hits = table.scan(page.as_bytes());
        assert_eq!(hits.len(), 2);
        assert!(!hits[0].case_folded && hits[1].case_folded);
        assert_eq!(hits[0].record.point.as_str(), "p1:query:id");
        assert!(hits[0].offset < hits[1].offset);
        assert_eq!(table.scan(b"tp").len(), 0);
        assert_eq!(table.scan(b"").len(), 0);
    }

    #[test]
    fn the_table_is_bounded_and_keeps_digests() {
        let mut table = MarkerTable::new();
        let mut markers = Markers::new(3, Weave::Alone);
        let big = vec![b'a'; MAX_KEPT_PAYLOAD];
        for _ in 0..(MAX_KEPT_BYTES / MAX_KEPT_PAYLOAD + 4) {
            assert!(table.insert(record(&mut markers, &big)));
        }
        let cut = table
            .records()
            .iter()
            .filter(|r| r.payload.is_none())
            .count();
        assert!(cut >= 3, "later records drop their payload bytes: {cut}");
        assert!(table.records().iter().all(|r| r.payload_digest.len() == 64));
    }
}
