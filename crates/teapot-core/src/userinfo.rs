//! The one reading of URL user information (bn-14k3; from bn-wgw2,
//! th-53o16j; th-2j54c8, th-1s37qh, th-1hu33k).
//!
//! Every site that withholds user information uses this reading: the log
//! masker (`teapot-engine`'s `obs::mask`), the refused-mode message
//! ([`crate::mode::redact_userinfo`]) and the recorder
//! ([`crate::redact::mask_userinfo`] and the readers built on it). A site
//! picks how a span is shown (`[redacted]`, `***`, the secret only); none
//! reads the text on its own.
//!
//! This reading is for what is shown, and over-masks on purpose. A site that
//! refuses, rejects or gates on user information (a macro's literal
//! credential, a baseline's secret ID) reads it as a URL parser does instead:
//! [`crate::url_credential`], through `Redactor::for_refusal` (bn-2i78q).
//!
//! # Decode, judge, map back
//!
//! A rule that reads raw bytes is bypassed by every encoding it does not
//! decode (`%40`, `%3A`, `%2540`, `%5C`). So the text is first percent-decoded
//! to a fixed point ([`read`]): at most [`MAX_ROUNDS`] rounds, and every
//! decoded byte keeps the span of original bytes it came from (the rounds'
//! maps composed). The rules judge the decoded text; each span they find is
//! mapped back to its original bytes. A text still changing after
//! [`MAX_ROUNDS`] rounds, or too long to read ([`MAX_BYTES`]), or whose map
//! would be past its memory ([`read_within`]), cannot be judged: it is
//! withheld whole ([`Reading::runaway`], fail closed).
//!
//! # The rule, on the decoded text (round 4)
//!
//! Credentials are found in words, not in URL structure: each rule that read
//! a delimiter (`/`, `?`, `#`, a scheme's `://`) was bypassed by writing the
//! delimiter where the rule did not look. One rule, read the same in every
//! view:
//!
//! 1. **Word.** A word is bounded only by *written* white space (ASCII and
//!    Unicode) and the start and the end of the text. A byte decoded from an
//!    escape never breaks a word (a decoded space would split a secret from
//!    its marker). Nothing else breaks it: not a quote, a bracket, `=` or `(`
//!    (RFC 3986 lets a password hold the sub-delimiters `!$&'()*+,;=`), and
//!    not `/`, `\`, `?`, `#` or `:`. A quote or a bracket round a URL in JSON
//!    or prose is inside the word, so the word over-masks: it fails closed.
//!    The one limit is written white space inside a secret, which no URL can
//!    hold.
//! 2. **Marker.** `@`, written or decoded at any depth.
//! 3. **Credential.** In a word that holds a marker, the *user information*
//!    runs from the start of the word to the word's last marker, minus a
//!    written `scheme://` at the word start (the scheme's colon is not a
//!    password's). A secret is what follows the first `:` of the user
//!    information, written or decoded; a slash, `?` or `#` in it does not
//!    stop it.
//!
//! A site picks how the span is shown: the log and the refused-mode message
//! replace all the user information (`[redacted]@host`, a name alone too);
//! the recorder keeps the user name and masks only the secret
//! (`user:[REDACTED]@host`), and has nothing to mask where no colon stands
//! before the marker (`?email=a@b.c`, `bob@x.com`). It over-reads on purpose:
//! `host:8443/@user` and `12:30@ the meeting` hold a colon before a marker.
//!
//! # Bounded before it is allocated (th-1hu33k)
//!
//! The spans are produced one at a time ([`Cursor`]): nothing is kept per
//! span. What is kept is the decoded copy (at most [`MAX_BYTES`], decoded in
//! place) and the sparse map of the rounds, four bytes an escape, checked
//! against its budget before it is allocated ([`read_within`]). A caller
//! that collects the ranges ([`Reading::withheld`]) stops at a count that
//! fits its memory and withholds the whole text.
//!
use std::borrow::Cow;
use std::ops::Range;

use crate::redact::scan::memory_budget;

/// Most rounds of percent-decoding. A text that still holds an escape after
/// them is withheld whole.
pub const MAX_ROUNDS: usize = 4;

/// Longest text read through escapes: its decoded copy and its maps are kept.
/// A longer one that holds an escape is withheld whole.
pub const MAX_BYTES: usize = 4 << 20;

/// A text read through its escapes: the decoded bytes and where each came
/// from ([`read`]).
///
/// The map is sparse: a round keeps only where it decoded an escape (four
/// bytes each), not a source for every byte, so a body with a few escapes
/// costs its decoded copy and little more.
#[derive(Debug, Clone)]
pub struct Reading<'a> {
    original: &'a [u8],
    decoded: Cow<'a, [u8]>,
    /// One entry per round of decoding, in order.
    rounds: Vec<Round>,
    /// One bit per decoded byte, set when an escape of some round made it:
    /// empty when nothing was decoded. See [`Reading::written`].
    decoded_bits: Vec<u64>,
    runaway: bool,
}

/// One round of decoding: where it turned `%XX` into a byte.
#[derive(Debug, Clone)]
struct Round {
    /// The positions in the round's output of the bytes decoded from an
    /// escape, in order. The `k`th is from three input bytes at its position
    /// plus `2k`; every other output byte `p` is the input byte at `p + 2k`,
    /// `k` being the escapes before it.
    escapes: Vec<u32>,
    in_len: usize,
    out_len: usize,
}

impl Round {
    /// Where the input of output byte `p` starts.
    fn start(&self, p: usize) -> usize {
        p + 2 * self.escapes.partition_point(|&e| (e as usize) < p)
    }

    /// Where the input of output byte `p` ends.
    fn end(&self, p: usize) -> usize {
        let k = self.escapes.partition_point(|&e| (e as usize) < p);
        let escaped = self.escapes.get(k).is_some_and(|&e| e as usize == p);
        p + 2 * k + if escaped { 3 } else { 1 }
    }

    /// The input range of the output range `r`.
    fn back(&self, r: Range<usize>) -> Range<usize> {
        if r.is_empty() {
            let at = if r.start >= self.out_len {
                self.in_len
            } else {
                self.start(r.start)
            };
            return at..at;
        }
        self.start(r.start)..self.end(r.end - 1)
    }
}

/// Reads `bytes` through its escapes (module docs), the map within
/// [`memory_budget`] of the text.
#[must_use]
pub fn read(bytes: &[u8]) -> Reading<'_> {
    read_within(bytes, memory_budget(bytes.len()))
}

/// Reads `bytes` through its escapes, keeping at most `map_bytes` of map
/// (four bytes an escape, all rounds). It is counted before the map is
/// allocated: a text with more escapes is [runaway](Reading::runaway).
#[must_use]
pub fn read_within(bytes: &[u8], map_bytes: usize) -> Reading<'_> {
    read_rounds(bytes, map_bytes, MAX_ROUNDS, true)
}

/// Reads `bytes` through one round of escapes (bn-2i78q).
///
/// A server decodes a path, a query or a form value once before it reads a
/// URL in it ([`crate::url_credential`]). An escape the round leaves (`%2540`
/// reads as `%40`) stays as it is: that is not runaway. Runaway only when too
/// long ([`MAX_BYTES`]) or its map is past [`memory_budget`].
#[must_use]
pub fn read_once(bytes: &[u8]) -> Reading<'_> {
    read_rounds(bytes, memory_budget(bytes.len()), 1, false)
}

/// Reads `bytes` through at most `rounds` rounds of escapes. With
/// `to_fixed_point`, a text that still holds an escape after them is
/// runaway.
fn read_rounds(bytes: &[u8], map_bytes: usize, rounds: usize, to_fixed_point: bool) -> Reading<'_> {
    let mut reading = Reading {
        original: bytes,
        decoded: Cow::Borrowed(bytes),
        rounds: Vec::new(),
        decoded_bits: Vec::new(),
        runaway: false,
    };
    if !has_escape(bytes) {
        return reading;
    }
    if bytes.len() <= MAX_BYTES {
        // The bits of the decoded bytes are kept too (one bit a byte).
        let mut room =
            map_bytes.saturating_sub(bytes.len().div_ceil(8)) / std::mem::size_of::<u32>();
        // Decoded in place: one copy of the text, whatever the rounds.
        let mut buf = bytes.to_vec();
        for round_number in 1..=rounds {
            let Some(round) = decode_in_place(&mut buf, room) else {
                break;
            };
            room -= round.escapes.len();
            reading.rounds.push(round);
            if !has_escape(&buf) || (!to_fixed_point && round_number == rounds) {
                reading.decoded_bits = decoded_bits(bytes.len(), &reading.rounds);
                reading.decoded = Cow::Owned(buf);
                return reading;
            }
        }
    }
    // Too long, too many escapes, or still changing at the bound: it cannot
    // be judged.
    reading.rounds = Vec::new();
    reading.runaway = true;
    reading
}

/// Which bytes of the decoded text an escape made: bit `p` is set when the
/// decoded byte `p` was `%XX` in some round (a byte kept from one round to
/// the next keeps its bit). Built in place: a round writes bit `p` from bit
/// `p + 2k` or later, never from one it wrote.
fn decoded_bits(len: usize, rounds: &[Round]) -> Vec<u64> {
    let get = |bits: &[u64], p: usize| bits[p / 64] >> (p % 64) & 1 == 1;
    let mut bits = vec![0u64; len.div_ceil(64)];
    for round in rounds {
        let mut k = 0;
        for p in 0..round.out_len {
            let escaped = round.escapes.get(k).is_some_and(|&e| e as usize == p);
            let set = if escaped {
                k += 1;
                true
            } else {
                get(&bits, p + 2 * k)
            };
            if set {
                bits[p / 64] |= 1 << (p % 64);
            } else {
                bits[p / 64] &= !(1 << (p % 64));
            }
        }
    }
    bits
}

/// Whether `bytes` holds `%` and two hex digits: a round would change it.
#[must_use]
pub fn has_escape(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

/// The byte `%XX` at `i` stands for.
fn escape_at(bytes: &[u8], i: usize) -> Option<u8> {
    (bytes[i] == b'%' && i + 2 < bytes.len())
        .then(|| Some(hex(bytes[i + 1])? << 4 | hex(bytes[i + 2])?))
        .flatten()
}

/// One round of percent-decoding, in place. `None` when it holds more than
/// `room` escapes (counted first, so nothing is allocated for them).
/// `buf` is at most [`MAX_BYTES`] long, so every position fits a `u32`.
fn decode_in_place(buf: &mut Vec<u8>, room: usize) -> Option<Round> {
    let in_len = buf.len();
    let (mut count, mut i) = (0, 0);
    while i < in_len {
        if escape_at(buf, i).is_some() {
            count += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    if count > room {
        return None;
    }
    let mut escapes = Vec::with_capacity(count);
    let (mut read, mut write) = (0, 0);
    while read < in_len {
        if let Some(byte) = escape_at(buf, read) {
            escapes.push(u32::try_from(write).unwrap_or(u32::MAX));
            buf[write] = byte;
            read += 3;
        } else {
            buf[write] = buf[read];
            read += 1;
        }
        write += 1;
    }
    buf.truncate(write);
    Some(Round {
        escapes,
        in_len,
        out_len: write,
    })
}

/// The whole text as one range: what a text that cannot be judged is
/// withheld as.
#[must_use]
pub fn whole(len: usize) -> Vec<Range<usize>> {
    std::iter::once(0..len).collect()
}

const fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl Reading<'_> {
    /// True when the text cannot be judged (still changing after
    /// [`MAX_ROUNDS`] rounds, too long, or too many escapes for its memory):
    /// the caller withholds all of it.
    #[must_use]
    pub const fn runaway(&self) -> bool {
        self.runaway
    }

    /// The decoded bytes.
    #[must_use]
    pub fn decoded(&self) -> &[u8] {
        &self.decoded
    }

    fn decoded_slice(&self) -> &[u8] {
        &self.decoded
    }

    /// How many rounds of decoding were read.
    #[must_use]
    pub const fn rounds(&self) -> usize {
        self.rounds.len()
    }

    /// How many escapes the rounds decoded: the entries of the sparse map,
    /// four bytes each, for a caller with a memory budget to charge (the
    /// decoded copy is at most the length of the text).
    #[must_use]
    pub fn escape_count(&self) -> usize {
        self.rounds.iter().map(|r| r.escapes.len()).sum()
    }

    /// The bytes the reading keeps beside the decoded copy: four an escape
    /// and a bit for each byte of the text.
    #[must_use]
    pub fn kept_bytes(&self) -> usize {
        4 * self.escape_count() + 8 * self.decoded_bits.len()
    }

    /// The original bytes of the decoded range `r`.
    ///
    /// An empty range maps to the empty range at the original place of the
    /// byte it stands before.
    #[must_use]
    pub fn original(&self, r: Range<usize>) -> Range<usize> {
        self.rounds.iter().rev().fold(r, |r, round| round.back(r))
    }

    /// Whether the decoded byte `p` is one the text wrote, not one decoded from
    /// an escape.
    fn written(&self, p: usize) -> bool {
        self.decoded_bits
            .get(p / 64)
            .is_none_or(|word| word >> (p % 64) & 1 == 0)
    }

    /// The original ranges of the user information, merged. The whole text
    /// when it is [`runaway`](Reading::runaway), or when there are more of
    /// them than [`Reading::most_ranges`].
    #[must_use]
    pub fn withheld(&self) -> Vec<Range<usize>> {
        self.collect(Pick::Withheld)
    }

    /// The secrets of the user information that a recorder masks, as original
    /// ranges merged; the whole text when it is runaway: what follows the
    /// first `:` of the user information of each word (module docs).
    #[must_use]
    pub fn secrets(&self) -> Vec<Range<usize>> {
        self.collect(Pick::Secrets)
    }

    /// The most ranges [`Reading::withheld`] and [`Reading::secrets`] keep:
    /// what fits a quarter of the reader's memory for the text.
    #[must_use]
    pub const fn most_ranges(&self) -> usize {
        memory_budget(self.original.len()) / (4 * std::mem::size_of::<Range<usize>>())
    }

    fn collect(&self, pick: Pick) -> Vec<Range<usize>> {
        let most = self.most_ranges();
        let mut cursor = Cursor::new(pick);
        let mut out = Vec::new();
        while let Some(range) = cursor.next(self) {
            if out.len() >= most {
                // More than fit: nothing is built for the rest.
                return whole(self.original.len());
            }
            out.push(range);
        }
        out
    }

    /// How many bytes the word break at `p` takes: `Some` when the text
    /// wrote white space (Unicode too) there. A byte decoded from an escape
    /// is never a break.
    fn word_break(&self, p: usize) -> Option<usize> {
        let d = self.decoded_slice();
        let first = *d.get(p)?;
        let (breaks, len) = if first.is_ascii() {
            let c = char::from(first);
            (c.is_whitespace(), 1)
        } else {
            let end = (p + 4).min(d.len());
            d[p..end]
                .utf8_chunks()
                .next()
                .and_then(|chunk| chunk.valid().chars().next())
                .map_or((false, 1), |c| (c.is_whitespace(), c.len_utf8()))
        };
        (breaks && (p..p + len).all(|q| self.written(q))).then_some(len)
    }

    /// Where the user information of the word `word` starts: after a
    /// `scheme://` the text wrote at the word start, else at the word start.
    fn user_start(&self, word: &Range<usize>) -> usize {
        let d = self.decoded_slice();
        let written = |p: usize| p < word.end && self.written(p);
        let scheme = (word.start..word.end)
            .take_while(|&p| {
                written(p) && (d[p].is_ascii_alphanumeric() || matches!(d[p], b'+' | b'-' | b'.'))
            })
            .count();
        let colon = word.start + scheme;
        let slashes = (colon + 1..word.end)
            .take_while(|&p| written(p) && matches!(d[p], b'/' | b'\\'))
            .count();
        if scheme > 0 && written(colon) && d[colon] == b':' && slashes >= 2 {
            colon + 1 + slashes
        } else {
            word.start
        }
    }

    /// What the word `word` shows to `pick`, in decoded bytes: the user
    /// information (log), or the secret in it (recorder).
    fn pick(&self, pick: Pick, word: &Range<usize>) -> Option<Range<usize>> {
        let d = self.decoded_slice();
        let marker = word.start + d[word.clone()].iter().rposition(|&b| b == b'@')?;
        let user = self.user_start(word).min(marker)..marker;
        match pick {
            Pick::Withheld => Some(user),
            Pick::Secrets => {
                let colon = user.start + d[user].iter().position(|&b| b == b':')?;
                (colon + 1 < marker).then_some(colon + 1..marker)
            }
        }
    }
}

/// What a [`Cursor`] gives of each word that holds a marker.
#[derive(Debug, Clone, Copy)]
enum Pick {
    /// The user information (log, mode).
    Withheld,
    /// The secret in it (recorder).
    Secrets,
}

/// The ranges of a text's user information one at a time, in order, merged
/// and apart (th-1hu33k): nothing is kept per word, only the one range held
/// back to join the next when they touch.
#[derive(Debug, Clone)]
pub struct Cursor {
    pick: Pick,
    /// Where the next word search starts.
    at: usize,
    /// The range read last, in original bytes, held back.
    pending: Option<Range<usize>>,
    done: bool,
}

impl Cursor {
    /// A cursor over the secrets of a text ([`Reading::secrets`]), for a
    /// caller that keeps none of them.
    #[must_use]
    pub const fn secrets() -> Self {
        Self::new(Pick::Secrets)
    }

    const fn new(pick: Pick) -> Self {
        Self {
            pick,
            at: 0,
            pending: None,
            done: false,
        }
    }

    /// The next original range of `reading`, apart from the one before it:
    /// the whole text, once, when `reading` is runaway.
    pub fn next(&mut self, reading: &Reading<'_>) -> Option<Range<usize>> {
        if reading.runaway {
            return (!std::mem::replace(&mut self.done, true)).then_some(0..reading.original.len());
        }
        let len = reading.decoded_slice().len();
        loop {
            // The next word: skip written breaks, then read to the next one.
            while self.at < len
                && let Some(n) = reading.word_break(self.at)
            {
                self.at += n;
            }
            if self.at >= len {
                return self.pending.take();
            }
            let start = self.at;
            while self.at < len && reading.word_break(self.at).is_none() {
                self.at += 1;
            }
            let Some(decoded) = reading.pick(self.pick, &(start..self.at)) else {
                continue;
            };
            let range = reading.original(decoded);
            match &mut self.pending {
                // Touching or overlapping joins.
                Some(held) if range.start <= held.end => {
                    held.start = held.start.min(range.start);
                    held.end = held.end.max(range.end);
                }
                held => {
                    if let Some(out) = held.replace(range) {
                        return Some(out);
                    }
                }
            }
        }
    }
}

/// The original ranges of the user information of `bytes` ([`Reading::withheld`]).
#[must_use]
pub fn withheld(bytes: &[u8]) -> Vec<Range<usize>> {
    read(bytes).withheld()
}

/// `bytes` with the user information replaced by `mark`.
///
/// What stands outside the user information is kept as written, escapes
/// included. Bytes with no user information are returned as they are.
#[must_use]
pub fn replace<'a>(bytes: &'a [u8], mark: &[u8]) -> Cow<'a, [u8]> {
    replace_ranges(bytes, withheld(bytes), mark)
}

/// `bytes` with each of `ranges` (in order, and apart) replaced by `mark`,
/// borrowed when there is none.
#[must_use]
pub fn replace_ranges<'a>(
    bytes: &'a [u8],
    ranges: impl IntoIterator<Item = Range<usize>>,
    mark: &[u8],
) -> Cow<'a, [u8]> {
    let mut out: Option<Vec<u8>> = None;
    let mut copied = 0;
    for range in ranges {
        let out = out.get_or_insert_with(|| Vec::with_capacity(bytes.len()));
        out.extend_from_slice(&bytes[copied..range.start]);
        out.extend_from_slice(mark);
        copied = range.end;
    }
    out.map_or(Cow::Borrowed(bytes), |mut out| {
        out.extend_from_slice(&bytes[copied..]);
        Cow::Owned(out)
    })
}

/// What follows the last `@` of `bytes` (as decoded) taken as one run: the
/// text with no segments, for a host name (`user:pass@host` is `host`). Empty
/// when the text cannot be judged.
#[must_use]
pub fn after_last_marker(bytes: &[u8]) -> &[u8] {
    let reading = read(bytes);
    if reading.runaway() {
        return &bytes[bytes.len()..];
    }
    reading
        .decoded()
        .iter()
        .rposition(|&b| b == b'@')
        .map_or(bytes, |at| {
            let after = reading.original(at..at + 1).end;
            &bytes[after..]
        })
}

#[cfg(test)]
mod tests;
