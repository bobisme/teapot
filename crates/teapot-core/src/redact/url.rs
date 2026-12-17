//! bn-20fp: a URL read by its own grammar.
//!
//! [`Redactor::url`] splits a URL into its parts and masks each value
//! inside its part:
//!
//! - **scheme and authority** (`scheme://` at the start, or `//`): the
//!   password of the user information (the whole user part when it has no
//!   colon) is masked; the host and port are kept;
//! - **path**: segments end at `/`; a segment's `;name=value` parameters
//!   end at `;` (and so at `/`, `?` and `#`);
//! - **query** (after the first `?`, to the first `#`): pairs end at `&`; a
//!   pair's value runs to its `&` (a `;` inside a value stays in it, as
//!   before), and a `;name=value` inside a value is judged too;
//! - **fragment** (after the first `#`): pairs like the query's when it
//!   holds a `=`.
//!
//! Only the raw delimiters split: a percent-encoded one (`%3F`, `%23`,
//! `%26`, `%3B`, `%2F`) is data, part of the value it stands in. A value
//! under a sensitive name ([`Redactor::is_sensitive_name`], the name
//! percent-decoded) is masked whole, to its delimiter. Every other value
//! keeps the rules it had: a query or fragment value is read as the text
//! it encodes ([`Redactor::nested`]), the secret formats are masked
//! anywhere in the URL, and the free-text name rule
//! ([`Redactor::named_values`]) reads each part on its own, so a value it
//! finds ends at the part's delimiter at the latest and never takes the
//! query or the next segment with it.
//!
//! A relative reference (no authority, a path that does not start with
//! `/`) has no segments a reader can trust: its path is read as one part.
//!
//! Text that is not a URL (white space, quotes, control characters, a byte
//! a URL is not written with, invalid UTF-8, a `://` inside the path) goes
//! the free-text way ([`Redactor::text_url_at`]), which fails closed: a
//! value there may take what follows it.

use std::ops::Range;

use super::{MASK, Redactor, scan, work};

/// The parts of a URL: byte ranges into it.
struct Parts {
    /// The `scheme://` or `//` before the authority, and the authority.
    authority: Option<(Range<usize>, Range<usize>)>,
    path: Range<usize>,
    /// After the `?`.
    query: Option<Range<usize>>,
    /// After the `#`.
    fragment: Option<Range<usize>>,
}

/// Whether `url` is written as a URL: valid UTF-8, its ASCII bytes the ones
/// RFC 3986 writes a URL with (unreserved, reserved and `%`), and no other
/// character white space or a control character.
fn written_as_url(url: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(url) else {
        return false;
    };
    text.chars().all(|c| {
        if c.is_ascii() {
            // bn-3jfd: the host bytes of the one class (unreserved, `%`,
            // sub-delims, `[`), and the other gen-delims.
            u8::try_from(c).is_ok_and(scan::host_start_byte) || ":/?#]@".contains(c)
        } else {
            !(c.is_whitespace() || c.is_control())
        }
    })
}

/// Where the authority of `url` starts: after a leading `scheme://`, or
/// after a leading `//` (a network-path reference).
fn authority_start(url: &[u8]) -> Option<usize> {
    if url.starts_with(b"//") {
        return Some(2);
    }
    if !url.first()?.is_ascii_alphabetic() {
        return None;
    }
    let end = url
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))?;
    url[end..].starts_with(b"://").then_some(end + 3)
}

/// The parts of `url`, or `None` when it is not written as a URL.
fn parse(url: &[u8]) -> Option<Parts> {
    if !written_as_url(url) {
        return None;
    }
    let mut at = 0;
    let authority = authority_start(url).map(|start| {
        let end = url[start..]
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
            .map_or(url.len(), |p| start + p);
        at = end;
        (0..start, start..end)
    });
    let path_end = url[at..]
        .iter()
        .position(|b| matches!(b, b'?' | b'#'))
        .map_or(url.len(), |p| at + p);
    let path = at..path_end;
    // A URL inside the path (`/go/http://u@h/`) is not one this grammar
    // reads: the free-text way takes the first `://` for the authority.
    if super::find(&url[path.clone()], b"://").is_some() {
        return None;
    }
    let mut at = path_end;
    let mut query = None;
    if url.get(at) == Some(&b'?') {
        let end = url[at..]
            .iter()
            .position(|&b| b == b'#')
            .map_or(url.len(), |p| at + p);
        query = Some(at + 1..end);
        at = end;
    }
    let fragment = (url.get(at) == Some(&b'#')).then(|| at + 1..url.len());
    Some(Parts {
        authority,
        path,
        query,
        fragment,
    })
}

impl Redactor {
    /// `url` redacted by the URL grammar (module docs); text that is not a
    /// URL by [`Redactor::text_url_at`]. `depth` is the layers of encoding
    /// already read ([`Redactor::nested`]).
    pub(super) fn url_at(&self, url: &[u8], depth: u8) -> Vec<u8> {
        // bn-2k90 (review th-1qvux3): every pipeline, nested ones too, is
        // charged to the meter first.
        if !work::charge(work::PIPELINE + url.len()) {
            return MASK.to_vec();
        }
        // The secret formats first, over the whole URL: a match is bounded
        // by its own format, and one that crosses a delimiter (a PEM's
        // base64 holds `/`) is masked whole. A mask holds no delimiter, so
        // the parts read after are the same. bn-3jfd: so is the secret of
        // every `user:secret@host` token, wherever it stands in the URL (a
        // secret may hold `;`, `&` or `=`, which split the parts below).
        let url_formatted = self.mask_userinfo(&self.formats(url));
        let Some(parts) = parse(&url_formatted) else {
            // bn-14k3: the text read here has its user-information secrets
            // masked already, by the one reader ([`super::mask_userinfo`]):
            // its authority rule takes the last raw `@` for the end of the
            // user information, and a `%40` after it is read by the reader
            // alone.
            return self.text_url_at(&url_formatted, depth);
        };
        let u = url_formatted.as_slice();
        let mut out = Vec::with_capacity(u.len());
        if let Some((prefix, authority)) = &parts.authority {
            out.extend_from_slice(&u[prefix.clone()]);
            out.extend_from_slice(&self.authority(&u[authority.clone()]));
        }
        let path = &u[parts.path.clone()];
        if parts.authority.is_some() || path.starts_with(b"/") {
            for (i, segment) in path.split(|&b| b == b'/').enumerate() {
                if i > 0 {
                    out.push(b'/');
                }
                if !work::charge(work::PART + segment.len()) {
                    out.extend_from_slice(MASK);
                    break;
                }
                out.extend_from_slice(&self.segment(segment));
            }
        } else {
            // A relative reference: one part (fail closed).
            out.extend_from_slice(&self.named_values(&self.segment(path)));
        }
        if let Some(query) = parts.query {
            out.push(b'?');
            // A raw `;` may split pairs on some servers (th-34bbbf): the
            // whole query is masked.
            if u[query.clone()].contains(&b';') {
                out.extend_from_slice(MASK);
            } else {
                out.extend_from_slice(&self.url_pairs(&u[query], depth));
            }
        }
        if let Some(fragment) = parts.fragment {
            out.push(b'#');
            let fragment = &u[fragment];
            if fragment.contains(&b'=') {
                out.extend_from_slice(&self.url_pairs(fragment, depth));
            } else {
                out.extend_from_slice(&self.named_values(&self.nested(fragment, false, depth)));
            }
        }
        out
    }

    /// An authority: the password of its user information masked (the
    /// whole user part when it has no colon); the host and port read by
    /// the name rule on their own.
    fn authority(&self, authority: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(authority.len());
        let at = authority.iter().rposition(|&b| b == b'@');
        if let Some(at) = at {
            let user = &authority[..at];
            // bn-3jfd: the one reading of `user:secret`, shared with the
            // free-text rule ([`scan::Reader::userinfo_secrets`]).
            if let Some(secret) = scan::userinfo_secret(user) {
                out.extend_from_slice(&user[..secret.start]);
            }
            out.extend_from_slice(MASK);
            out.push(b'@');
        }
        let host = &authority[at.map_or(0, |at| at + 1)..];
        out.extend_from_slice(&self.named_values(host));
        out
    }

    /// A path segment: its name and each `;name=value` parameter, each
    /// ending at the next `;`.
    fn segment(&self, segment: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(segment.len());
        for (i, piece) in segment.split(|&b| b == b';').enumerate() {
            if i > 0 {
                out.push(b';');
            }
            if !work::charge(work::PART + piece.len()) {
                out.extend_from_slice(MASK);
                break;
            }
            out.extend_from_slice(&self.param(piece));
        }
        out
    }

    /// One `name=value` piece of a path segment, or of a query or
    /// fragment value after a `;`: the value masked under a sensitive name
    /// (percent-decoded), else the piece read by the name rule on its own.
    fn param(&self, piece: &[u8]) -> Vec<u8> {
        self.sensitive_pair(piece).map_or_else(
            || self.named_values(piece),
            |eq| [&piece[..=eq], MASK].concat(),
        )
    }

    /// The `=` of `piece` when the name before it is sensitive.
    fn sensitive_pair(&self, piece: &[u8]) -> Option<usize> {
        let eq = piece.iter().position(|&b| b == b'=')?;
        // bn-2k90: every layer of encoding, the one reading of an encoded
        // name ([`Redactor::is_sensitive_encoded_name`]).
        self.is_sensitive_encoded_name(&piece[..eq]).then_some(eq)
    }

    /// A query or a fragment of pairs: each pair ends at `&`. A value under
    /// a sensitive name is masked to its `&`; any other is read as the text
    /// it encodes ([`Redactor::nested`]), then its `;name=value` pieces by
    /// name, then the pair by the name rule on its own.
    fn url_pairs(&self, text: &[u8], depth: u8) -> Vec<u8> {
        if !self.pairs_affordable(text) {
            return MASK.to_vec();
        }
        let mut out = Vec::with_capacity(text.len());
        for (i, pair) in text.split(|&b| b == b'&').enumerate() {
            if i > 0 {
                out.push(b'&');
            }
            if !work::charge(work::PART + pair.len()) {
                out.extend_from_slice(MASK);
                break;
            }
            if let Some(eq) = self.sensitive_pair(pair) {
                out.extend_from_slice(&pair[..=eq]);
                out.extend_from_slice(MASK);
                continue;
            }
            let read = pair.iter().position(|&b| b == b'=').map_or_else(
                || self.nested(pair, false, depth),
                |eq| [&pair[..=eq], &self.nested(&pair[eq + 1..], false, depth)].concat(),
            );
            // The first piece is the pair itself, judged above.
            let mut pieces = Vec::with_capacity(read.len());
            for (j, piece) in read.split(|&b| b == b';').enumerate() {
                if j > 0 {
                    pieces.push(b';');
                }
                if !work::charge(work::PART) {
                    pieces.extend_from_slice(MASK);
                    break;
                }
                match self.sensitive_pair(piece) {
                    Some(eq) if j > 0 => {
                        pieces.extend_from_slice(&piece[..=eq]);
                        pieces.extend_from_slice(MASK);
                    }
                    _ => pieces.extend_from_slice(piece),
                }
            }
            out.extend_from_slice(&self.named_values(&pieces));
        }
        out
    }

    /// Whether the meter can pay for [`Redactor::url_pairs`] over `text`
    /// (bn-1lfi8). It sums a lower bound of the charges the loop makes,
    /// each pair's own part and, for a pair not under a sensitive name, the
    /// pipeline of its value ([`Redactor::nested`]) and its first piece. When
    /// the sum reaches what is left, the loop would run the meter out
    /// anyway, after reading the pairs before: the meter is run out now, so
    /// the entry masks the whole value as it would have, without that work.
    fn pairs_affordable(&self, text: &[u8]) -> bool {
        #[cfg(test)]
        if !PRE_PASS.with(std::cell::Cell::get) {
            return true;
        }
        let Some(left) = work::left() else {
            return true;
        };
        let mut need: u64 = 0;
        for pair in text.split(|&b| b == b'&') {
            let mut part = work::PART + pair.len();
            if self.sensitive_pair(pair).is_none() {
                let value = pair
                    .iter()
                    .position(|&b| b == b'=')
                    .map_or(pair, |eq| &pair[eq + 1..]);
                part += work::PIPELINE + value.len() + work::PART;
            }
            need = need.saturating_add(u64::try_from(part).unwrap_or(u64::MAX));
            if need >= left {
                // A charge of what is left fails, and runs the meter out.
                return work::charge(usize::try_from(left).unwrap_or(usize::MAX));
            }
        }
        true
    }
}

#[cfg(test)]
thread_local! {
    /// Whether [`Redactor::pairs_affordable`] reads ahead; a test turns it
    /// off to compare the outputs.
    static PRE_PASS: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

#[cfg(test)]
mod tests;
