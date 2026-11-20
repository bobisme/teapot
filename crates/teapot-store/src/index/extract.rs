//! The text the index holds for a flow and for a body, built to the rules of
//! the in-memory filter evaluator (`teapot_core::filter::eval`, the reference
//! semantics), so that a trigram phrase match on it is the evaluator's
//! substring test:
//!
//! - the URL as the evaluator builds it (absolute-form target as sent, or
//!   `scheme://host[:port]target` from the destination, else the `Host`
//!   header);
//! - every header name and every value of the request and the response as
//!   received, each on its own line, so no match spans two of them;
//! - a body's text: content-decoded exactly as `filter::eval::inline_body_text`
//!   does it (same "is it coded" rule, same decoders and limits), then made
//!   UTF-8 with replacement characters.
//!
//! Everything is ASCII lower-cased, and only ASCII: the evaluator compares
//! "without ASCII case", and the FTS5 tables are `case_sensitive 1`.

use std::borrow::Cow;

use teapot_core::decode::{self, Coding, Limits};
use teapot_core::filter::eval::{MAX_BODY_TEXT, is_binary_body};
use teapot_core::flow::Headers;
use teapot_core::sniff::SNIFF_WINDOW;

/// The destination columns of a `flows` row (all set or none, by a CHECK).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Destination {
    pub(super) scheme: String,
    pub(super) host: String,
    pub(super) port: u16,
}

/// Header names and values, one per line, ASCII lower-cased.
pub(super) fn header_text(headers: &Headers) -> String {
    let mut out = String::with_capacity(headers.blob_len());
    for header in headers {
        out.push_str(&String::from_utf8_lossy(header.name()));
        out.push('\n');
        out.push_str(&String::from_utf8_lossy(header.value()));
        out.push('\n');
    }
    out.make_ascii_lowercase();
    out
}

const fn default_port(scheme: &str) -> Option<u16> {
    match scheme.as_bytes() {
        b"http" => Some(80),
        b"https" => Some(443),
        _ => None,
    }
}

/// The flow's URL as `filter::eval` builds it, ASCII lower-cased; `None`
/// when the evaluator has none (no request line, a non-UTF-8 target, no
/// scheme or host to put in front of an origin-form target).
pub(super) fn url(target: Option<&[u8]>, destination: Option<&Destination>) -> Option<String> {
    let target = std::str::from_utf8(target?).ok()?;
    if let Some((scheme, _)) = target.split_once("://")
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return Some(target.to_ascii_lowercase());
    }
    if !(target.starts_with('/') || target == "*") {
        return None;
    }
    // Without a destination the evaluator may find a host (the Host
    // header) but has no scheme for an origin-form target, so no URL.
    let d = destination?;
    let (scheme, host, port) = (d.scheme.as_str(), d.host.as_str(), d.port);
    let mut url = String::with_capacity(scheme.len() + host.len() + target.len() + 10);
    url.push_str(scheme);
    url.push_str("://");
    if host.contains(':') && !host.starts_with('[') {
        url.push('[');
        url.push_str(host);
        url.push(']');
    } else {
        url.push_str(host);
    }
    if Some(port) != default_port(scheme) {
        url.push(':');
        url.push_str(&port.to_string());
    }
    url.push_str(target);
    url.make_ascii_lowercase();
    Some(url)
}

/// True when the message has a content coding to undo: the evaluator's rule
/// (a `Content-Encoding` token that is neither empty nor `identity`).
fn is_coded(headers: &Headers) -> bool {
    headers.get_all(b"content-encoding").any(|v| {
        v.split(|&b| b == b',').any(|c| {
            let c = c.trim_ascii();
            !c.eq_ignore_ascii_case(b"identity") && !c.is_empty()
        })
    })
}

const fn coding_name(coding: Coding) -> &'static str {
    match coding {
        Coding::Gzip => "gzip",
        Coding::Deflate => "deflate",
        Coding::Brotli => "br",
        Coding::Zstd => "zstd",
    }
}

/// The coding part of a body's key: `''` when the body is read as is, the
/// codings in applied order (`gzip,br`), or `?` when the evaluator cannot
/// decode it (unknown coding, chain too deep). Two messages with the same
/// stored bytes and the same key read as the same text.
pub(super) fn coding_key(headers: &Headers) -> String {
    if !is_coded(headers) {
        return String::new();
    }
    decode::parse_header_values(
        headers.get_all(b"content-encoding"),
        Limits::default().max_depth,
    )
    .map_or_else(
        |_| UNKNOWN_CODING.to_owned(),
        |codings| {
            codings
                .iter()
                .map(|c| coding_name(*c))
                .collect::<Vec<_>>()
                .join(",")
        },
    )
}

/// [`coding_key`] for a body the evaluator cannot decode.
pub(super) const UNKNOWN_CODING: &str = "?";

/// How a body was indexed; the `body_index.state` text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyState {
    /// All of its text is in the index.
    Text,
    /// Its text is longer than the per-body cap; the first part is indexed.
    Cut,
    /// Being written: some of its chunks are in the index.
    Partial,
    /// Binary or an image: not indexed.
    Binary,
    /// No text to the filter language (unknown coding, or nothing decoded).
    Unavailable,
    /// The stored bytes could not be read.
    Unreadable,
}

impl BodyState {
    /// The `body_index.state` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Cut => "cut",
            Self::Partial => "partial",
            Self::Binary => "binary",
            Self::Unavailable => "unavailable",
            Self::Unreadable => "unreadable",
        }
    }
}

/// A body's index text and state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BodyText {
    /// `Text`, `Cut`, `Binary`, `Unavailable` or `Unreadable`.
    pub(super) state: BodyState,
    /// ASCII lower-cased; at most the cap.
    pub(super) text: String,
    /// The decoder stopped on bad or short data (the text is what decoded
    /// before that, as the evaluator also searches).
    pub(super) decode_fault: bool,
}

impl BodyText {
    pub(super) const fn empty(state: BodyState) -> Self {
        Self {
            state,
            text: String::new(),
            decode_fault: false,
        }
    }
}

/// How many stored bytes [`body_text`] needs for a body read as is: enough
/// for `cap` bytes of text (a character that starts before the cap is whole)
/// and for the sniffing window plus one byte, so the sniffer knows whether
/// the body goes on past its window as it does in the evaluator. A coded body
/// needs all of its bytes.
pub(super) const fn plain_prefix(cap: usize) -> usize {
    let need = cap.saturating_add(3);
    if need > SNIFF_WINDOW {
        need
    } else {
        SNIFF_WINDOW + 1
    }
}

/// A body's text for the index.
///
/// `key` is the body's [`coding_key`]; `bytes` is the stored body, or for a
/// body read as is (key `''`) at least its first [`plain_prefix`] bytes. The
/// text is the evaluator's text for the body cut to `cap` bytes at a
/// character boundary; the state says whether it was cut. A cap at the
/// evaluator's own limit ([`MAX_BODY_TEXT`]) never counts as cut: the
/// evaluator does not look further either.
pub(super) fn body_text(key: &str, bytes: &[u8], cap: usize) -> BodyText {
    let want = plain_prefix(cap);
    let mut fault = false;
    let decoded: Cow<'_, [u8]> = if key.is_empty() {
        Cow::Borrowed(bytes.get(..want).unwrap_or(bytes))
    } else {
        let limits = Limits {
            max_output: want,
            ..Limits::default()
        };
        // The key is canonical coding names, which parse back to the same
        // chain the message's headers gave.
        let decoded = decode::parse_codings(key, limits.max_depth)
            .and_then(|codings| decode::decode_chain(&codings, bytes, &limits));
        match decoded {
            Ok(d) if !d.data.is_empty() || d.is_complete() => {
                fault = matches!(
                    d.status,
                    decode::Status::Malformed { .. } | decode::Status::WindowTooLarge { .. }
                );
                Cow::Owned(d.data)
            }
            _ => return BodyText::empty(BodyState::Unavailable),
        }
    };
    if decoded.is_empty() {
        return BodyText {
            state: BodyState::Text,
            text: String::new(),
            decode_fault: fault,
        };
    }
    // The filter language's own rule: such a body is never searched.
    if is_binary_body(&decoded) {
        return BodyText {
            state: BodyState::Binary,
            text: String::new(),
            decode_fault: fault,
        };
    }
    let mut text = String::from_utf8_lossy(&decoded).into_owned();
    // Lossy repair never shortens, so a body longer than the prefix read
    // here always lands in this branch.
    let state = if text.len() > cap {
        text.truncate(text.floor_char_boundary(cap));
        if cap >= MAX_BODY_TEXT {
            BodyState::Text
        } else {
            BodyState::Cut
        }
    } else {
        BodyState::Text
    };
    text.make_ascii_lowercase();
    BodyText {
        state,
        text,
        decode_fault: fault,
    }
}

/// Text per body chunk, before the overlap.
pub(super) const CHUNK_BYTES: usize = 32 * 1024;

/// Longest needle the index answers, in bytes. Chunks overlap by one byte
/// less, so a needle this long or shorter lies whole in some chunk.
pub(super) const MAX_NEEDLE_BYTES: usize = 1024;

/// Splits `text` into chunks of about [`CHUNK_BYTES`], each running on
/// [`MAX_NEEDLE_BYTES`] - 1 bytes into the next one, all on character
/// boundaries: every substring of at most [`MAX_NEEDLE_BYTES`] bytes is
/// inside one chunk. An empty text has no chunks.
pub(super) fn chunks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let next = text.ceil_char_boundary(start + CHUNK_BYTES).min(text.len());
        let end = text
            .ceil_char_boundary(next.saturating_add(MAX_NEEDLE_BYTES - 1))
            .min(text.len());
        out.push(&text[start..end]);
        start = next;
    }
    out
}
