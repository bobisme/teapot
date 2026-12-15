//! The user information a URL parser reads: what a refusal judges by
//! (bn-2i78q; th-oq5er3, th-3rtq9u).
//!
//! Masking ([`crate::userinfo`]) reads words, not URLs, and over-masks on
//! purpose: `https://shop.test:8443/cart?email=a@b.c` holds a colon before an
//! `@`, so the recorder masks `8443/cart?email=a`. That is right for what is
//! shown, and wrong for what is refused: a macro with that URL holds no
//! credential, and refusing it blocks the user. A refusal reads user
//! information the way a URL parser does, here, and nowhere else. Masking
//! never uses this reading (a test pins that what it finds is a part of what
//! masking masks).
//!
//! # What is read
//!
//! An **authority** starts after two or more `/` or `\` wherever they stand
//! in the text, with a scheme before them or none (`https://h`, `x-y://h`,
//! and the scheme-relative `//h` that a browser or server resolves against
//! its page; th-dyzz6c). It fails closed: `a//b:pw@d` is read as one too. It
//! also starts after the `scheme:` of a special scheme (`http`, `https`, `ws`,
//! `wss`, `ftp`) with fewer slashes (`https:alice:pw@h`, `https:/alice:pw@h`):
//! the WHATWG URL parser reads an authority there too. A scheme is the run
//! of letters, digits, `+`, `-` and `.` before the colon, from its first
//! letter. A `scheme:` that is not special and has no two slashes after it
//! (`mailto:a@b.c`, `localhost:3000/@user`, `12:30@ the meeting`) starts no
//! authority, and neither does one slash (`/u/@handle`).
//!
//! The authority ends where the parser ends it: at `/`, `\`, `?` or `#`, and
//! at a byte no URL is written with (white space, a control byte,
//! `"<>` `` ` `` `{}|^`), which ends a URL in JSON or prose. Its **user
//! information** is what stands before its last `@`; the **password** is what
//! follows the first `:` of it, when that is not empty.
//!
//! One case fails closed past the parser: an authority with no `@` whose port
//! is not a number but could be a password (`http://alice:hunter2/ss@host`).
//! No parser reads that as a host and a port, so the colon is taken for the
//! password's, and the user information runs on, across `/` and `\` and the
//! bytes above, to the last `@` before a `?`, a `#` or white space. A port that
//! is a number (`shop.test:8443/@user`), or holds a byte no password can
//! (`[REDACTED]`), is a port.
//!
//! # How deep
//!
//! The text as written, and the text decoded once ([`userinfo::read_once`]).
//! The sender writes a URL's authority as written: it percent-decodes nothing
//! before it splits the authority, and it refuses any `@` there
//! (`teapot-engine`'s `requests::parse_url`). A server that receives a path,
//! a query or a form value decodes it once, and may read a URL in it
//! (`/r/https:%2F%2Falice%3Apw%40host` reads `https://alice:pw@host`). A text
//! too long to decode is one credential, all of it (fail closed).
//!
//! Linear: each authority is read once, and the run an authority with a
//! password-like port reads on is read once for all of them.

use std::ops::Range;

use crate::userinfo;

/// The schemes the WHATWG URL parser reads an authority after with any
/// number of slashes (its "special" schemes that may hold user information).
const SPECIAL: [&[u8]; 5] = [b"http", b"https", b"ws", b"wss", b"ftp"];

/// One user information, in the bytes of the text read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    /// From the authority start to its `@`.
    userinfo: Range<usize>,
    /// After the first `:` of it to its `@`, when that is not empty.
    password: Option<Range<usize>>,
}

/// The original ranges of the passwords of `text` (module docs), in order,
/// merged and apart.
#[must_use]
pub fn passwords(text: &[u8]) -> Ranges<'_> {
    Ranges::new(text, Pick::Password)
}

/// The original ranges of the user information of `text` (module docs), a
/// user name alone included, in order, merged and apart.
#[must_use]
pub fn userinfos(text: &[u8]) -> Ranges<'_> {
    Ranges::new(text, Pick::Userinfo)
}

/// Whether `text` holds a password a URL parser reads (module docs).
#[must_use]
pub fn holds_password(text: &[u8]) -> bool {
    passwords(text).next().is_some()
}

/// `text` with each of `ranges` replaced by `mark`.
#[must_use]
pub fn replace(
    text: &[u8],
    ranges: impl IntoIterator<Item = Range<usize>>,
    mark: &[u8],
) -> Vec<u8> {
    userinfo::replace_ranges(text, ranges, mark).into_owned()
}

#[derive(Debug, Clone, Copy)]
enum Pick {
    Password,
    Userinfo,
}

impl Pick {
    const fn of(self, found: Found) -> Option<Range<usize>> {
        match self {
            Self::Password => found.password,
            Self::Userinfo => Some(found.userinfo),
        }
    }
}

/// The ranges of [`passwords`] or [`userinfos`]: those of the text as
/// written and those of the text decoded once, mapped back, merged.
pub struct Ranges<'a> {
    pick: Pick,
    text: &'a [u8],
    written: Scan,
    /// The next range of the written reading, read ahead.
    written_next: Option<Range<usize>>,
    decoded: Option<(userinfo::Reading<'a>, Scan)>,
    /// The next range of the decoded reading, read ahead.
    decoded_next: Option<Range<usize>>,
    /// The text could not be decoded: all of it, once.
    whole: Option<Range<usize>>,
    pending: Option<Range<usize>>,
}

impl<'a> Ranges<'a> {
    fn new(text: &'a [u8], pick: Pick) -> Self {
        let mut ranges = Self {
            pick,
            text,
            written: Scan::default(),
            written_next: None,
            decoded: None,
            decoded_next: None,
            whole: None,
            pending: None,
        };
        if userinfo::has_escape(text) {
            let reading = userinfo::read_once(text);
            if reading.runaway() {
                ranges.whole = Some(0..text.len());
                ranges.text = &[];
            } else {
                ranges.decoded = Some((reading, Scan::default()));
            }
        }
        ranges
    }

    /// The next range of the text as written.
    fn read_written(&mut self) -> Option<Range<usize>> {
        loop {
            let found = self.written.next_in(self.text)?;
            if let Some(r) = self.pick.of(found) {
                return Some(r);
            }
        }
    }

    /// The next range of the text decoded once, as original bytes.
    fn read_decoded(&mut self) -> Option<Range<usize>> {
        let (reading, scan) = self.decoded.as_mut()?;
        loop {
            let found = scan.next_in(reading.decoded())?;
            if let Some(r) = self.pick.of(found) {
                return Some(reading.original(r));
            }
        }
    }

    /// The next range of either reading: the one that starts first.
    fn next_any(&mut self) -> Option<Range<usize>> {
        if self.written_next.is_none() {
            self.written_next = self.read_written();
        }
        if self.decoded_next.is_none() {
            self.decoded_next = self.read_decoded();
        }
        match (&self.written_next, &self.decoded_next) {
            (Some(w), Some(d)) if d.start < w.start => self.decoded_next.take(),
            (Some(_), _) => self.written_next.take(),
            (None, _) => self.decoded_next.take(),
        }
    }
}

impl Iterator for Ranges<'_> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        if let Some(all) = self.whole.take() {
            return Some(all);
        }
        loop {
            let Some(range) = self.next_any() else {
                return self.pending.take();
            };
            if range.is_empty() {
                continue;
            }
            match &mut self.pending {
                // Each reading gives its ranges in order; what touches or
                // overlaps the one held back joins it.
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

/// The user information of one text, one authority at a time, in order of
/// its start (module docs). It holds positions only; the same text is given
/// to each step.
#[derive(Debug, Clone, Default)]
struct Scan {
    /// Where the next colon is looked for.
    at: usize,
    /// The end of the last authority read: an authority that starts before
    /// it is inside that one, and found with it.
    authority_end: usize,
    /// The last run read on past an authority ([`Scan::read_on`]): its start,
    /// its end, and its last `@`.
    run: Option<(usize, usize, Option<usize>)>,
}

impl Scan {
    /// The next user information of `d` (the same text at every step).
    fn next_in(&mut self, d: &[u8]) -> Option<Found> {
        while self.at < d.len() {
            let p = self.at
                + d[self.at..]
                    .iter()
                    .position(|&b| matches!(b, b':' | b'/' | b'\\'))?;
            let (start, next) = authority_start(d, p);
            self.at = next;
            let Some(start) = start else {
                continue;
            };
            if start < self.authority_end {
                continue;
            }
            let end = start
                + d[start..]
                    .iter()
                    .enumerate()
                    .position(|(i, &b)| ends_authority(d, start + i, b))
                    .unwrap_or(d.len() - start);
            self.authority_end = end;
            let authority = &d[start..end];
            let marker = match authority.iter().rposition(|&b| b == b'@') {
                Some(at) => Some(start + at),
                None if password_like_port(authority) => self.read_on(d, end),
                None => None,
            };
            if let Some(marker) = marker.filter(|&m| m > start) {
                let colon = d[start..marker].iter().position(|&b| b == b':');
                let password = colon
                    .map(|c| start + c + 1..marker)
                    .filter(|r| !r.is_empty());
                return Some(Found {
                    userinfo: start..marker,
                    password,
                });
            }
        }
        None
    }

    /// The last `@` from `from` to the next `?`, `#` or white space: where the
    /// user information of an authority with a password-like port ends. The
    /// run is read once: a later authority inside it takes its `@` from it.
    fn read_on(&mut self, d: &[u8], from: usize) -> Option<usize> {
        if let Some((start, end, last)) = self.run
            && (start..end).contains(&from)
        {
            return last.filter(|&at| at >= from);
        }
        let end = from
            + d[from..]
                .iter()
                .enumerate()
                .position(|(i, &b)| matches!(b, b'?' | b'#') || white_space(d, from + i, b))
                .unwrap_or(d.len() - from);
        let last = d[from..end]
            .iter()
            .rposition(|&b| b == b'@')
            .map(|at| from + at);
        self.run = Some((from, end, last));
        last
    }
}

/// Where an authority starts at `p` (a `:`, `/` or `\`, the start of its
/// run), if one does (module docs), and where to look next.
///
/// A run of two or more `/` or `\` starts one, with a scheme before it or
/// none (`https://h`, `//h`, `x//h`). A `:` starts one only after a special
/// scheme with fewer slashes than that (`https:h`, `https:/h`); with more,
/// the run that follows starts it.
fn authority_start(d: &[u8], p: usize) -> (Option<usize>, usize) {
    let slashes = |from: usize| {
        d[from..]
            .iter()
            .take_while(|&&b| matches!(b, b'/' | b'\\'))
            .count()
    };
    if d[p] != b':' {
        let run = slashes(p);
        return ((run >= 2).then_some(p + run), p + run);
    }
    let after = slashes(p + 1);
    if after >= 2 {
        return (None, p + 1);
    }
    let scheme_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
    let mut s = p;
    while s > 0 && scheme_byte(d[s - 1]) {
        s -= 1;
    }
    while s < p && !d[s].is_ascii_alphabetic() {
        s += 1;
    }
    let special = s < p && SPECIAL.iter().any(|sp| d[s..p].eq_ignore_ascii_case(sp));
    (special.then_some(p + 1 + after), p + 1)
}

/// Whether the byte `b` at `p` ends an authority: a delimiter a parser ends
/// it at, or a byte no URL is written with.
fn ends_authority(d: &[u8], p: usize, b: u8) -> bool {
    matches!(
        b,
        b'/' | b'\\' | b'?' | b'#' | b'"' | b'<' | b'>' | b'`' | b'{' | b'}' | b'|' | b'^'
    ) || white_space(d, p, b)
}

/// Whether `b` at `p` is white space (Unicode too) or a control byte.
fn white_space(d: &[u8], p: usize, b: u8) -> bool {
    if b.is_ascii() {
        return b.is_ascii_whitespace() || b.is_ascii_control();
    }
    let end = (p + 4).min(d.len());
    d[p..end]
        .utf8_chunks()
        .next()
        .and_then(|chunk| chunk.valid().chars().next())
        .is_some_and(char::is_whitespace)
}

/// Whether the port of `authority` (no `@` in it) is no number but could be
/// a password: no parser reads the authority as a host and a port.
fn password_like_port(authority: &[u8]) -> bool {
    let port = if authority.first() == Some(&b'[') {
        // An IP literal: the port follows its `]`.
        let Some(close) = authority.iter().position(|&b| b == b']') else {
            return false;
        };
        match authority[close + 1..].split_first() {
            Some((b':', port)) => port,
            _ => return false,
        }
    } else {
        match authority.iter().position(|&b| b == b':') {
            Some(colon) => &authority[colon + 1..],
            None => return false,
        }
    };
    let userinfo_byte =
        |b: u8| !b.is_ascii() || b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=:".contains(&b);
    !port.is_empty()
        && !port.iter().all(u8::is_ascii_digit)
        && port.iter().all(|&b| userinfo_byte(b))
}

#[cfg(test)]
mod tests;
