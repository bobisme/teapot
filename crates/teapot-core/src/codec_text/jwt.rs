//! JWT: decode header and payload, show `alg` and expiry. Never verifies or signs
//! (the token workbench is 1.1).
//!
//! Owner: bn-3g0.
//!
//! A token is three base64url segments joined by dots; the first two decode to
//! JSON, the third is the signature, which is only measured, never checked.
//! Everything shown here comes from an unverified token: any party can write
//! any claim, so [`Jwt`] says nothing about whether the token is genuine.
//!
//! # One JSON reader
//!
//! The header and the claims are read by `token::sign::json`, the bounded
//! reader of `token decode`, `edit` and `sign`: [`read_parts`] is the one
//! read of a token's parts, and `token::decode` calls it too. A key twice
//! in any object, at any depth, or nesting past 32 levels, is refused
//! ([`Refusal`], [`CodecError::Refused`]): parsers disagree on which of two
//! keys wins, so no value of such a token is shown or used. No caller reads
//! a part last-wins (bn-1yzh).
//!
//! # One recognizer
//!
//! What may be a token is said here once, and agrees with [`parse`]
//! (bn-1u5ys): [`looks_like`] for a whole text, [`find`] (and the crate's
//! `scan`, which `token select` uses) for the tokens inside a text. A
//! candidate is three dot-separated segments of base64url characters, each
//! with at most two `=` of padding at its end, the first two not empty, and
//! no white space: every text [`parse`] accepts or refuses has that shape,
//! and [`parse`] then decides between a token, a refused token and none. No
//! prefix (`eyJ`) is assumed: a header with JSON white space before its
//! `{`, or padded segments, is a token too. Nothing else may decide where
//! a JWT is. Where the views of a text are read (percent, base64, JSON
//! escapes), one search reads them for every caller,
//! `crate::token::select::each_token`: [`find`] and [`find_in_headers`]
//! list what it meets (bn-1d8ix, bn-h6veh).

use std::fmt;
use std::ops::ControlFlow;

use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{CodecError, Format, b64};
use crate::token::Part;
use crate::token::sign::json::{self, JsonError, Node};

const fn invalid(reason: &'static str) -> CodecError {
    CodecError::Invalid {
        format: Format::Jwt,
        reason,
    }
}

/// A decoded, unverified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwt {
    /// The header, a JSON object.
    pub header: Map<String, Value>,
    /// The payload (the claims), a JSON object.
    pub payload: Map<String, Value>,
    /// Size of the signature in bytes (0: none, as with `alg: none`).
    pub signature_len: usize,
}

impl Jwt {
    /// The `alg` header, if it is a string.
    #[must_use]
    pub fn alg(&self) -> Option<&str> {
        self.header.get("alg").and_then(Value::as_str)
    }

    /// The `typ` header, if it is a string.
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.header.get("typ").and_then(Value::as_str)
    }

    /// A numeric claim as whole seconds since the Unix epoch.
    #[must_use]
    pub fn seconds(&self, claim: &str) -> Option<i64> {
        let v = self.payload.get(claim)?;
        v.as_i64().or_else(|| {
            let f = v.as_f64()?;
            // Whole seconds are all a date needs; out-of-range floats are not dates.
            // The range check above the cast keeps it exact.
            #[allow(clippy::cast_possible_truncation)]
            (f.is_finite() && f.abs() < 1.0e15).then(|| f.floor() as i64)
        })
    }

    /// The `exp` claim.
    #[must_use]
    pub fn exp(&self) -> Option<i64> {
        self.seconds("exp")
    }

    /// A claim holding a time, as RFC 3339 UTC; `None` when absent or out of range.
    #[must_use]
    pub fn time(&self, claim: &str) -> Option<String> {
        OffsetDateTime::from_unix_timestamp(self.seconds(claim)?)
            .ok()?
            .format(&Rfc3339)
            .ok()
    }

    /// The token as compact JSON, `{"header": ..., "payload": ...}`.
    #[must_use]
    pub fn render(&self) -> String {
        let mut whole = Map::new();
        whole.insert("header".to_owned(), Value::Object(self.header.clone()));
        whole.insert("payload".to_owned(), Value::Object(self.payload.clone()));
        // A map of JSON values always serialises.
        serde_json::to_string(&Value::Object(whole)).unwrap_or_default()
    }
}

/// Whether `input` (trimmed) is a candidate token (module doc, "One recognizer").
///
/// That is three dot-separated segments of base64url characters, each with
/// at most two `=` at its end, the first two not empty. Every text
/// [`parse`] accepts or refuses is one; [`parse`] decides.
#[must_use]
pub fn looks_like(input: &str) -> bool {
    let parts: Vec<&str> = input.trim().split('.').collect();
    parts.len() == 3 && parts.iter().enumerate().all(|(at, p)| shaped(p, at < 2))
}

/// One segment of a candidate: base64url characters, then at most two `=`.
fn shaped(segment: &str, nonempty: bool) -> bool {
    let body = segment.trim_end_matches('=');
    segment.len() - body.len() <= 2
        && (!nonempty || !body.is_empty())
        && body.bytes().all(is_b64url)
}

/// A base64url character.
pub(crate) const fn is_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// A character a token's text may hold: base64url, `=` and `.`.
pub(crate) const fn in_token(b: u8) -> bool {
    is_b64url(b) || b == b'.' || b == b'='
}

/// One base64url segment, decoded; at most `max` bytes. Shared with the
/// token workbench (`crate::token`, bn-1645), so both agree on a segment.
pub(crate) fn segment(text: &str, max: usize) -> Result<Vec<u8>, CodecError> {
    let (bytes, alphabet) = b64::decode(text, max)?;
    if alphabet == b64::Alphabet::Standard {
        return Err(invalid("a segment uses the standard base64 alphabet"));
    }
    Ok(bytes)
}

/// A token whose header or claims the shared JSON reader refuses.
///
/// That is a key twice in an object, or nesting too deep. It holds no byte
/// of the token, and reads as `token decode` says it: `the token's payload
/// has a duplicate key in an object`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The part refused: the header or the payload.
    pub part: Part,
    /// What is wrong.
    pub error: JsonError,
}

impl Refusal {
    /// The stable kebab-case reason, the one `token decode` gives
    /// (`TokenError::kind`): `duplicate-key`, `too-deep` or `not-json`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self.error {
            JsonError::Duplicate => "duplicate-key",
            JsonError::TooDeep => "too-deep",
            JsonError::NotJson => "not-json",
        }
    }

    /// The one word every consumer that skips a refused token records in
    /// its own place for notes (bn-1u5ys): `jwt-refused-` and [`Self::kind`],
    /// as `jwt-refused-duplicate-key` or `jwt-refused-too-deep`. A passive
    /// check's coverage, `lead.jwt`'s lead, a scan's `identity_refused`, the
    /// point extraction's note in `fuzz start` and `teapot decode`'s advice
    /// all say this word, never their own paraphrase. A coverage word: lower
    /// case, digits and `-`, at most 32 bytes.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self.error {
            JsonError::Duplicate => "jwt-refused-duplicate-key",
            JsonError::TooDeep => "jwt-refused-too-deep",
            JsonError::NotJson => "jwt-refused-not-json",
        }
    }

    /// Keeps the refusal to say first of `kept` and `refusal`: a duplicate
    /// key outranks a depth bound, for it is the one to fix first (as `token
    /// decode --from` ranks them); otherwise the first one stays.
    pub const fn keep(kept: &mut Option<Self>, refusal: Self) {
        match kept {
            None => *kept = Some(refusal),
            Some(old)
                if !matches!(old.error, JsonError::Duplicate)
                    && matches!(refusal.error, JsonError::Duplicate) =>
            {
                *kept = Some(refusal);
            }
            Some(_) => {}
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the token's {} {}", self.part.name(), self.error)
    }
}

/// Why one part of a token is not read ([`read_parts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PartError {
    /// The segment is not base64url, or decodes past the bound.
    Segment(CodecError),
    /// The header or claims are not a JSON object (or not JSON at all).
    NotObject,
    /// A JSON object the shared reader refuses.
    Json(JsonError),
}

/// A decoded segment as a JSON object, read by the shared reader first: a
/// key twice anywhere, or nesting past its bound, is [`PartError::Json`].
/// Only bytes it accepted are built into the map, so no key is read
/// last-wins.
pub(crate) fn object(bytes: &[u8]) -> Result<Map<String, Value>, PartError> {
    let text = std::str::from_utf8(bytes).map_err(|_| PartError::NotObject)?;
    match json::parse(text, 0) {
        Ok(Node::Object(_)) => {}
        Ok(_) | Err(JsonError::NotJson) => return Err(PartError::NotObject),
        // The reader refuses a duplicate key or depth anywhere inside a
        // value whose syntax it has already checked whole. Only an object is
        // a header or claims: a list of objects with a key twice is not one.
        Err(error)
            if text
                .trim_start_matches([' ', '\t', '\n', '\r'])
                .starts_with('{') =>
        {
            return Err(PartError::Json(error));
        }
        Err(_) => return Err(PartError::NotObject),
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(PartError::NotObject),
    }
}

/// Reads the three segments of a signed token, each decoding to at most
/// `max` bytes: the one read of a header and claims (module doc, "One JSON
/// reader").
///
/// A JSON refusal is only said once the whole token is otherwise valid:
/// every segment decoded and both parts whole JSON objects. Anything that
/// fails earlier is not a token at all, and says what is wrong with it
/// (th-c0pee9). So a search never counts junk that happens to decode part
/// way as a token it could not read.
pub(crate) fn read_parts(
    header: &str,
    payload: &str,
    signature: &str,
    max: usize,
) -> Result<Jwt, (Part, PartError)> {
    let read = |text: &str| object(&segment(text, max).map_err(PartError::Segment)?);
    let mut refused = None;
    let mut keep = |part: Part, read: Result<Map<String, Value>, PartError>| match read {
        Ok(map) => Ok(map),
        Err(PartError::Json(error)) => {
            refused.get_or_insert((part, PartError::Json(error)));
            Ok(Map::new())
        }
        Err(e) => Err((part, e)),
    };
    let header = keep(Part::Header, read(header))?;
    let payload = keep(Part::Payload, read(payload))?;
    let signature_len = segment(signature, max)
        .map_err(|e| (Part::Signature, PartError::Segment(e)))?
        .len();
    if let Some(error) = refused {
        return Err(error);
    }
    Ok(Jwt {
        header,
        payload,
        signature_len,
    })
}

/// Parses a token. `max` bounds each decoded segment.
///
/// # Errors
///
/// [`CodecError::Invalid`] unless the input is three base64url segments whose
/// first two are JSON objects; [`CodecError::TooLarge`] past `max`;
/// [`CodecError::Refused`] for a header or claims the shared reader refuses
/// (module doc, "One JSON reader").
pub fn parse(input: &str, max: usize) -> Result<Jwt, CodecError> {
    let parts: Vec<&str> = input.trim().split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err(invalid("a token has three segments separated by dots"));
    };
    // The base64 reader skips white space; a token holds none (as `token
    // decode` says), so every token is a candidate ([`looks_like`]).
    if parts
        .iter()
        .any(|p| p.bytes().any(|b| b.is_ascii_whitespace()))
    {
        return Err(invalid("a token holds no white space"));
    }
    read_parts(header, payload, signature, max).map_err(|(part, e)| match e {
        PartError::Segment(e) => e,
        PartError::NotObject if part == Part::Header => invalid("the header is not a JSON object"),
        PartError::NotObject => invalid("the payload is not a JSON object"),
        PartError::Json(error) => CodecError::Refused(Refusal { part, error }),
    })
}

/// What [`scan`] saw in one window of three segments.
pub(crate) enum Seen {
    /// A token.
    Token(Jwt),
    /// A token the shared JSON reader refuses.
    Refused(Refusal),
    /// A window whose header decodes to a JSON object's start, that
    /// [`parse`] still does not take: not a token.
    Neither,
    /// A candidate longer than the scan's `max_text`: not read.
    Long,
}

/// Whether a window may be a token: its header decodes, within
/// [`MAX_SEGMENT`], to text whose first byte after JSON white space is
/// `{`. [`parse`] accepts or refuses nothing else (its reader needs an
/// object there), so this only spares it the windows it would turn down.
fn plausible(window: &str) -> bool {
    let header = window.split('.').next().unwrap_or_default();
    segment(header, MAX_SEGMENT).is_ok_and(|bytes| {
        bytes
            .iter()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .is_some_and(|&b| b == b'{')
    })
}

/// The one scan for tokens inside a text (module doc, "One recognizer"):
/// `visit(start, text, seen)` for each window it reads.
///
/// It reads maximal runs of token characters, split at each `=` that
/// cannot be padding (padding is only ever followed by more padding, a dot
/// or the end, so such an `=` separates a name from a value), and offers
/// each three consecutive dot-separated segments to [`parse`] (with
/// [`MAX_SEGMENT`]). A window it accepts is a token and its segments are
/// not offered again. A run's last `=` may be padding or the one `=` of
/// `name=value` (the name a token): both are tried. A window longer than
/// `max_text` is [`Seen::Long`] when it is a candidate, and not read.
pub(crate) fn scan(
    bytes: &[u8],
    max_text: usize,
    mut visit: impl FnMut(usize, &str, Seen) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let mut i = 0;
    while i < bytes.len() {
        if !in_token(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && in_token(bytes[i]) {
            i += 1;
        }
        let mut piece = start;
        for j in start..i {
            if bytes[j] == b'=' && j + 1 < i && !matches!(bytes[j + 1], b'=' | b'.') {
                windows(bytes, piece, j + 1, max_text, &mut visit)?;
                piece = j + 1;
            }
        }
        windows(bytes, piece, i, max_text, &mut visit)?;
    }
    ControlFlow::Continue(())
}

/// The windows of three segments of `bytes[start..end]` ([`scan`]).
fn windows(
    bytes: &[u8],
    start: usize,
    end: usize,
    max_text: usize,
    visit: &mut impl FnMut(usize, &str, Seen) -> ControlFlow<()>,
) -> ControlFlow<()> {
    // The starts of the last segments seen, at most three.
    let mut starts: Vec<usize> = Vec::with_capacity(3);
    let mut seg = start;
    loop {
        let stop = bytes[seg..end]
            .iter()
            .position(|&b| b == b'.')
            .map_or(end, |p| seg + p);
        starts.push(seg);
        if starts.len() == 3 {
            let from = starts[0];
            let text = &bytes[from..stop];
            let bare = if stop == end {
                text.strip_suffix(b"=")
            } else {
                None
            };
            let mut accepted = None;
            let mut refused = None;
            let mut neither = None;
            let mut long = None;
            for text in [Some(text), bare].into_iter().flatten() {
                // Token characters are ASCII.
                let Ok(t) = std::str::from_utf8(text) else {
                    continue;
                };
                if t.len() > max_text {
                    if looks_like(t) {
                        long = long.or(Some(t));
                    }
                    continue;
                }
                if !plausible(t) {
                    continue;
                }
                match parse(t, MAX_SEGMENT) {
                    Ok(token) => {
                        accepted = Some((t, token));
                        break;
                    }
                    Err(CodecError::Refused(r)) => refused = refused.or(Some((t, r))),
                    Err(_) => neither = neither.or(Some(t)),
                }
            }
            if let Some((t, token)) = accepted {
                visit(from, t, Seen::Token(token))?;
                starts.clear();
            } else {
                if let Some((t, refusal)) = refused {
                    visit(from, t, Seen::Refused(refusal))?;
                } else if let Some(t) = long {
                    visit(from, t, Seen::Long)?;
                } else if let Some(t) = neither {
                    visit(from, t, Seen::Neither)?;
                }
                starts.remove(0);
            }
        }
        if stop >= end {
            break;
        }
        seg = stop + 1;
    }
    ControlFlow::Continue(())
}

/// The bounds of one [`find`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindLimits {
    /// Most tokens listed, accepted and refused together.
    pub max_found: usize,
    /// Most windows offered to [`parse`] (those whose header opens a JSON
    /// object), in every view read.
    pub max_tries: usize,
    /// Longest token text read.
    pub max_text: usize,
}

/// Longest text [`find`] reads: past it the rest is not read, and the
/// result says so ([`Candidates::cut`]).
pub const MAX_FIND_TEXT: usize = 4 * 1024 * 1024;

/// One token [`find`] listed: where it is, and the token or why the
/// shared reader refused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Its first byte in the text: the token's own, or for one found only
    /// behind an encoding ([`Candidate::encoded`]), the first byte the
    /// decoders read for it (a percent escape whole, a JSON escape whole,
    /// base64 by whole groups of four characters; review cr-1ys756).
    pub start: usize,
    /// One past the last byte that holds it, the same way.
    pub end: usize,
    /// The token's text: `text[start..end]` when it is written as it is.
    pub text: String,
    /// Found only behind an encoding (percent, base64, JSON escapes).
    pub encoded: bool,
    /// The token, or its refusal ([`Refusal::reason`] is the word to say).
    pub token: Result<Jwt, Refusal>,
}

/// What [`find`] found, and whether a bound left any of the text unread.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidates {
    /// The tokens, accepted and refused: those written as they are, in
    /// text order, then those found only behind an encoding.
    pub found: Vec<Candidate>,
    /// A bound was reached: more tokens than `max_found`, more windows than
    /// `max_tries`, a text past [`MAX_FIND_TEXT`], or a part the search
    /// could not decode whole (past its depth or its decoded bytes). What
    /// was not read may hold a token.
    pub cut: bool,
    /// A candidate was longer than `max_text`, and not read.
    pub long: bool,
}

/// Every token in `text`, accepted or refused by the shared reader, within
/// `limits` (module doc, "One recognizer"): as written, then behind an
/// encoding.
///
/// The tokens as written come in text order, then those behind percent,
/// base64 and JSON escapes, composed, by the one search of the token
/// commands (`crate::token::select::each_token`, bn-h6veh): at most
/// [`crate::token::select::MAX_DECODE_DEPTH`] steps and
/// [`crate::token::select::MAX_DECODED`] decoded bytes, past which the
/// result is [`Candidates::cut`].
///
/// A token is found wherever it stands, with no prefix assumed. `text` is
/// bytes (a body need not be UTF-8); a token is ASCII. Each copy is listed
/// once, at the exact bytes that hold it ([`Candidate::start`]): two copies
/// are two, the same copy reached by two paths of decoding is one.
#[must_use]
pub fn find(text: &[u8], limits: &FindLimits) -> Candidates {
    let mut out = Candidates::default();
    let bytes = if text.len() > MAX_FIND_TEXT {
        out.cut = true;
        &text[..MAX_FIND_TEXT]
    } else {
        text
    };
    let mut tries = 0usize;
    let mut spent = 0;
    let gap = crate::token::select::each_token(bytes, &mut spent, limits.max_text, |hit| {
        let token = match hit.seen {
            Seen::Long => {
                out.long = true;
                return ControlFlow::Continue(());
            }
            _ if tries >= limits.max_tries => {
                out.cut = true;
                return ControlFlow::Break(());
            }
            Seen::Neither => {
                tries += 1;
                return ControlFlow::Continue(());
            }
            Seen::Token(token) => Ok(token),
            Seen::Refused(refusal) => Err(refusal),
        };
        tries += 1;
        // One copy once: its bytes and its text (review cr-1ys756).
        if out
            .found
            .iter()
            .any(|c| c.start == hit.span.start && c.end == hit.span.end && c.text == hit.text)
        {
            return ControlFlow::Continue(());
        }
        if out.found.len() >= limits.max_found {
            out.cut = true;
            return ControlFlow::Break(());
        }
        out.found.push(Candidate {
            start: hit.span.start,
            end: hit.span.end,
            text: hit.text.to_owned(),
            encoded: hit.depth > 0,
            token,
        });
        ControlFlow::Continue(())
    });
    out.cut |= gap.is_some();
    out
}

/// Most tokens [`find_in_headers`] returns for one message.
pub const MAX_FOUND: usize = 8;
/// Longest header value [`find_in_headers`] reads.
pub const MAX_VALUE: usize = 8 * 1024;
/// Longest token it decodes, per segment (also the cap on a name). The
/// token workbench uses the same cap (bn-1645).
pub const MAX_SEGMENT: usize = 16 * 1024;

/// A token found in a message's headers (bn-drg4). Unverified like every
/// [`Jwt`]: where it sits says nothing about whether it is genuine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundJwt {
    /// Where it was: `request header authorization`,
    /// `request cookie session`, `response set-cookie sid`. Printable.
    pub at: String,
    /// The decoded token, or why the shared reader refused it (a key
    /// twice, nesting too deep): such a token is listed, never dropped,
    /// and none of its values is read.
    pub token: Result<Jwt, Refusal>,
}

/// A name from the wire, safe to print: printable ASCII only, at most 64.
pub(crate) fn tidy(name: &[u8]) -> String {
    name.iter()
        .take(64)
        .map(|&b| {
            if b.is_ascii_graphic() {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect()
}

/// The name of the cookie pair (`name=value`, pairs split at `;`) whose
/// value holds byte `at` of `value`.
fn cookie_name(value: &[u8], at: usize) -> Option<&[u8]> {
    let begin = (0..at)
        .rev()
        .find(|&j| value[j] == b';')
        .map_or(0, |j| j + 1);
    let eq = (begin..at).find(|&j| value[j] == b'=')?;
    let name = value[begin..eq].trim_ascii();
    (!name.is_empty()).then_some(name)
}

/// The JWTs in `headers` of the `side` (`request` or `response`), and
/// whether the search was cut (a bound reached, so one may be missing).
///
/// Every token in a header value, wherever it stands, in any view of the
/// one search the token commands use (bn-1d8ix,
/// `crate::token::select::each_token`: as written, and behind percent,
/// base64 and JSON escapes, composed, to its bounds): in each cookie of
/// `Cookie` and each pair of `Set-Cookie` (at `<side> cookie <name>`,
/// `<side> set-cookie <name>`), in `Authorization` (`Bearer <token>`) and
/// any other header (`<side> header <name>`). One found only behind an
/// encoding is at `<place>, encoded`, under the cookie pair whose value
/// holds its bytes. Each copy once (its bytes and its text: the same token
/// twice is two, under one name or two; review cr-1ys756), at most
/// [`MAX_FOUND`] in all, in header order; a value longer than
/// [`MAX_VALUE`] is not read, and that cuts the search. Decoding only:
/// nothing is verified, and the signature is never returned, only its
/// size. A token the shared reader refuses is returned with its
/// [`Refusal`] in its place, never dropped.
#[must_use]
pub fn find_in_headers(headers: &crate::flow::Headers, side: &str) -> (Vec<FoundJwt>, bool) {
    let mut found: Vec<FoundJwt> = Vec::new();
    let mut cut = false;
    // One decoding budget for the message.
    let mut spent = 0;
    for header in headers {
        let value = header.value();
        let name = header.name().to_ascii_lowercase();
        if value.len() > MAX_VALUE {
            cut = true;
            continue;
        }
        let base = match name.as_slice() {
            b"cookie" => format!("{side} cookie"),
            b"set-cookie" => format!("{side} set-cookie"),
            _ => format!("{side} header {}", tidy(&name)),
        };
        let pairs = matches!(name.as_slice(), b"cookie" | b"set-cookie");
        // One copy once: its bytes in the value and its text (review
        // cr-1ys756). Two copies are two, under one name or two.
        let mut copies: Vec<(std::ops::Range<usize>, String)> = Vec::new();
        let gap = crate::token::select::each_token(
            value,
            &mut spent,
            crate::token::MAX_TOKEN_TEXT,
            |hit| {
                let token = match hit.seen {
                    Seen::Token(token) => Ok(token),
                    Seen::Refused(refusal) => Err(refusal),
                    Seen::Long | Seen::Neither => return ControlFlow::Continue(()),
                };
                if copies
                    .iter()
                    .any(|(span, text)| *span == hit.span && text == hit.text)
                {
                    return ControlFlow::Continue(());
                }
                if found.len() == MAX_FOUND {
                    cut = true;
                    return ControlFlow::Break(());
                }
                copies.push((hit.span.clone(), hit.text.to_owned()));
                let mut at = cookie_name(value, hit.span.start)
                    .filter(|_| pairs)
                    .map_or_else(|| base.clone(), |name| format!("{base} {}", tidy(name)));
                if hit.depth > 0 {
                    at.push_str(", encoded");
                }
                found.push(FoundJwt { at, token });
                ControlFlow::Continue(())
            },
        );
        cut |= gap.is_some();
        if found.len() == MAX_FOUND && cut {
            break;
        }
    }
    (found, cut)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn token(header: &str, payload: &str, sig: &[u8]) -> String {
        let e = |b: &[u8]| b64::encode(b, true, 1 << 20).expect("small");
        format!(
            "{}.{}.{}",
            e(header.as_bytes()),
            e(payload.as_bytes()),
            e(sig)
        )
    }

    #[test]
    fn finds_tokens_in_authorization_cookie_and_set_cookie() {
        use crate::flow::Headers;
        let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#, b"sig");
        let mut h = Headers::default();
        h.push(
            b"Authorization".to_vec(),
            format!("Bearer {t}").into_bytes(),
        );
        h.push(
            b"Cookie".to_vec(),
            format!("a=1; sid={t}; b=\"{t}\"; c=eyJnope").into_bytes(),
        );
        h.push(
            b"Set-Cookie".to_vec(),
            format!("tok={t}; HttpOnly").into_bytes(),
        );
        h.push(
            b"X-Other".to_vec(),
            b"hello eyJhbGciOiJIUzI1NiJ9.e30".to_vec(),
        );
        h.push(b"Authorization".to_vec(), b"Basic dXNlcjpwYXNz".to_vec());
        let at: Vec<String> = find_in_headers(&h, "request")
            .0
            .into_iter()
            .map(|f| f.at)
            .collect();
        assert_eq!(
            at,
            [
                "request header authorization",
                "request cookie sid",
                "request cookie b",
                "request set-cookie tok",
            ]
        );
        // A signature is a size, never a value.
        let (found, cut) = find_in_headers(&h, "request");
        assert!(!cut);
        assert_eq!(found[0].token.as_ref().expect("decoded").signature_len, 3);
        // An oversized value is not read, and the count is capped.
        let mut many = Headers::default();
        for i in 0..20 {
            many.push(format!("x-{i}").into_bytes(), t.clone().into_bytes());
        }
        let (listed, cut) = find_in_headers(&many, "response");
        assert_eq!((listed.len(), cut), (MAX_FOUND, true));
        let mut big = Headers::default();
        big.push(b"x".to_vec(), vec![b'a'; MAX_VALUE + 1]);
        let (listed, cut) = find_in_headers(&big, "request");
        assert_eq!((listed.len(), cut), (0, true));
    }

    /// bn-1d8ix: `flows show` lists a header token through the search the
    /// token commands use: anywhere in a value, and behind base64, a JSON
    /// escape or percent-encoding, at `<place>, encoded`.
    #[test]
    fn finds_a_header_token_behind_an_encoding() {
        use crate::flow::Headers;
        let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#, b"sig");
        let e = |b: &[u8]| b64::encode(b, false, 1 << 20).expect("small");
        let escaped: String = t.chars().fold(String::new(), |mut out, c| {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", u32::from(c)));
            out
        });
        let mut h = Headers::default();
        h.push(b"X-Note".to_vec(), format!("see {t} here").into_bytes());
        h.push(
            b"Cookie".to_vec(),
            format!("a=1; blob={}", e(format!(r#"{{"jwt":"{t}"}}"#).as_bytes())).into_bytes(),
        );
        h.push(
            b"X-Json".to_vec(),
            format!(r#"{{"t":"{escaped}"}}"#).into_bytes(),
        );
        h.push(
            b"Authorization".to_vec(),
            format!("Basic {}", e(format!("user:{t}").as_bytes())).into_bytes(),
        );
        let (found, cut) = find_in_headers(&h, "request");
        assert!(!cut);
        let at: Vec<&str> = found.iter().map(|f| f.at.as_str()).collect();
        assert_eq!(
            at,
            [
                "request header x-note",
                "request cookie blob, encoded",
                "request header x-json, encoded",
                "request header authorization, encoded",
            ]
        );
        for f in &found {
            assert_eq!(f.token.as_ref().expect("decoded").signature_len, 3);
        }
    }

    #[test]
    fn parses_claims_and_expiry() {
        let t = token(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"1","exp":1700000000}"#,
            b"sig",
        );
        assert!(looks_like(&t));
        let jwt = parse(&t, 1 << 20).expect("valid");
        assert_eq!((jwt.alg(), jwt.typ()), (Some("HS256"), Some("JWT")));
        assert_eq!(jwt.exp(), Some(1_700_000_000));
        assert_eq!(jwt.time("exp").as_deref(), Some("2023-11-14T22:13:20Z"));
        assert_eq!(jwt.time("nbf"), None);
        assert_eq!(jwt.signature_len, 3);
    }

    /// bn-1yzh: `parse` reads through the shared reader, as `token decode`
    /// does: a key twice in the header or the claims is refused with
    /// `token decode`'s words, never read last-wins.
    #[test]
    fn a_duplicate_key_is_refused_as_token_decode_refuses_it() {
        let cases = [
            (
                r#"{"alg":"none","alg":"HS256"}"#,
                r#"{"sub":"a"}"#,
                Part::Header,
            ),
            (
                r#"{"alg":"HS256"}"#,
                r#"{"sub":"alice","sub":"admin"}"#,
                Part::Payload,
            ),
            (
                r#"{"alg":"HS256"}"#,
                r#"{"u":{"role":"a","role":"b"}}"#,
                Part::Payload,
            ),
        ];
        for (header, claims, part) in cases {
            let t = token(header, claims, b"sig");
            let want = Refusal {
                part,
                error: JsonError::Duplicate,
            };
            assert_eq!(
                parse(&t, 1 << 20),
                Err(CodecError::Refused(want)),
                "{claims}"
            );
            assert_eq!(want.kind(), "duplicate-key");
            assert_eq!(want.reason(), "jwt-refused-duplicate-key");
            // The words `token decode` says for the same token.
            let token_decode = crate::token::decode(&t).expect_err("refused");
            assert_eq!(want.to_string(), token_decode.to_string());
            assert_eq!(want.kind(), token_decode.kind());
            // A header search lists it, refused, in its place.
            let mut h = crate::flow::Headers::default();
            h.push(
                b"Authorization".to_vec(),
                format!("Bearer {t}").into_bytes(),
            );
            let (found, _) = find_in_headers(&h, "request");
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].at, "request header authorization");
            assert_eq!(found[0].token, Err(want));
        }
        // Junk before the refusal is still not a token.
        let bad = format!(
            "{}.!!.c2ln",
            b64::encode(br#"{"a":1,"a":2}"#, true, 99).expect("small")
        );
        assert!(matches!(
            parse(&bad, 1 << 20),
            Err(CodecError::Invalid { .. })
        ));
    }

    #[test]
    fn alg_none_has_an_empty_signature() {
        let t = token(r#"{"alg":"none"}"#, "{}", b"");
        assert!(t.ends_with('.'));
        assert_eq!(parse(&t, 1 << 20).expect("valid").signature_len, 0);
    }

    #[test]
    fn rejects_what_is_not_a_token() {
        for bad in [
            "a.b",
            "a.b.c.d",
            "..",
            "e30.e30",
            "bm90anNvbg.e30.",
            "W10.e30.",
        ] {
            assert!(parse(bad, 99).is_err(), "{bad}");
        }
        // Standard-alphabet characters never appear in a JWT.
        assert!(!looks_like("ab+/.cd.ef"));
    }

    /// Base64url with its padding, as some issuers write it.
    fn padded(bytes: &[u8]) -> String {
        let mut text = b64::encode(bytes, true, 1 << 20).expect("small");
        while !text.len().is_multiple_of(4) {
            text.push('=');
        }
        text
    }

    /// The tokens of review cr-2weoxo (th-rlliq4): a header with JSON white
    /// space before its `{`, padded segments, a padded signature. None
    /// starts with `eyJ`, or none is unpadded.
    fn reviewers_tokens(claims: &str) -> Vec<String> {
        let e = |b: &[u8]| b64::encode(b, true, 1 << 20).expect("small");
        vec![
            format!("{}.{}.", e(br#" {"alg":"none"}"#), e(claims.as_bytes())),
            format!(
                "{}.{}.",
                padded(br#"{"alg":"none"}"#),
                padded(claims.as_bytes())
            ),
            format!(
                "{}.{}.{}",
                e(br#"{"alg":"HS256"}"#),
                e(claims.as_bytes()),
                padded(b"sig!")
            ),
        ]
    }

    fn found(text: &str) -> Vec<(&str, Result<Jwt, Refusal>)> {
        let limits = FindLimits {
            max_found: 64,
            max_tries: 1024,
            max_text: 1 << 16,
        };
        let all = find(text.as_bytes(), &limits);
        assert!(!all.cut && !all.long, "{text}");
        all.found
            .into_iter()
            .map(|c| (&text[c.start..c.end], c.token))
            .collect()
    }

    /// bn-1u5ys (th-rlliq4): a token is found wherever it stands and
    /// however its header starts; a refused one is listed with its refusal,
    /// never passed over.
    #[test]
    fn the_reviewers_tokens_are_found_in_every_place_refused_or_not() {
        let duplicate = Refusal {
            part: Part::Payload,
            error: JsonError::Duplicate,
        };
        // As the reviewer wrote them.
        for t in [
            "IHsiYWxnIjoibm9uZSJ9.eyJzdWIiOiJhbGljZSIsInN1YiI6ImFkbWluIn0.",
            "eyJhbGciOiJub25lIn0=.eyJzdWIiOiJhbGljZSIsInN1YiI6ImFkbWluIn0=.",
        ] {
            assert!(looks_like(t), "{t}");
            assert_eq!(parse(t, MAX_SEGMENT), Err(CodecError::Refused(duplicate)));
            assert_eq!(found(t), [(t, Err(duplicate))]);
        }
        for (claims, want) in [
            (r#"{"sub":"alice","sub":"admin"}"#, Err(duplicate)),
            (r#"{"sub":"alice"}"#, Ok(())),
        ] {
            for t in reviewers_tokens(claims) {
                assert!(looks_like(&t), "{t}");
                assert!(!t.starts_with("eyJ") || t.contains('='), "{t}");
                let read = parse(&t, MAX_SEGMENT).map_err(|e| match e {
                    CodecError::Refused(r) => r,
                    other => panic!("{t}: {other}"),
                });
                assert_eq!(read.as_ref().map(|_| ()).map_err(|r| *r), want, "{t}");
                // `token decode` agrees.
                assert_eq!(crate::token::decode(&t).is_ok(), want.is_ok(), "{t}");
                for text in [
                    format!(r#"{{"id_token":"{t}","n":1}}"#),
                    format!("grant=x&assertion={t}&b=2"),
                    format!("sid={t}; Path=/; HttpOnly"),
                    format!("Bearer {t}"),
                    format!("{t}={t}"),
                ] {
                    let all = found(&text);
                    assert!(!all.is_empty(), "{text}");
                    for (at, token) in all {
                        assert_eq!(at, t, "{text}");
                        assert_eq!(token.map(|_| ()), want, "{text}");
                    }
                }
                // The header and cookie listing of `flows show`.
                let mut h = crate::flow::Headers::default();
                h.push(
                    b"Authorization".to_vec(),
                    format!("Bearer {t}").into_bytes(),
                );
                h.push(b"Cookie".to_vec(), format!("a=1; sid={t}").into_bytes());
                h.push(
                    b"Set-Cookie".to_vec(),
                    format!("s={t}; HttpOnly").into_bytes(),
                );
                let (listed, _) = find_in_headers(&h, "request");
                assert_eq!(listed.len(), 3, "{t}");
                for one in listed {
                    assert_eq!(one.token.map(|_| ()), want, "{t}");
                }
            }
        }
        // Not a token: still not found.
        for text in [
            "eyJhbGciOiJIUzI1NiJ9.e30",
            "a.b.c",
            "e30!e30.e30",
            "W10.e30.",
            "hello",
        ] {
            assert_eq!(found(text), [], "{text}");
        }
    }

    #[test]
    fn find_says_when_a_bound_left_text_unread() {
        let t = token(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#, b"s");
        let text = format!("{t} {t} {t}");
        let one = FindLimits {
            max_found: 2,
            max_tries: 64,
            max_text: 4096,
        };
        let all = find(text.as_bytes(), &one);
        assert_eq!((all.found.len(), all.cut, all.long), (2, true, false));
        let all = find(
            text.as_bytes(),
            &FindLimits {
                max_found: 3,
                ..one
            },
        );
        assert_eq!((all.found.len(), all.cut), (3, false));
        let all = find(
            text.as_bytes(),
            &FindLimits {
                max_tries: 1,
                ..one
            },
        );
        assert_eq!((all.found.len(), all.cut), (1, true));
        let all = find(text.as_bytes(), &FindLimits { max_text: 8, ..one });
        assert_eq!((all.found.len(), all.cut, all.long), (0, false, true));
        let all = find("a".repeat(MAX_FIND_TEXT + 1).as_bytes(), &one);
        assert!(all.cut);
    }

    /// bn-h6veh: `find` reads every view of the one token search, as the
    /// token commands do: a token behind base64, percent or JSON escapes is
    /// listed after the ones written as they are, marked encoded, at the
    /// part of the text that holds it; its windows count against `tries`
    /// and it against `max`; a part past the decoding bounds cuts.
    #[test]
    fn find_reads_a_token_behind_an_encoding() {
        let all = FindLimits {
            max_found: 64,
            max_tries: 1024,
            max_text: 1 << 16,
        };
        let t = token(r#"{"alg":"none"}"#, r#"{"sub":"a"}"#, b"");
        let plain = token(r#"{"alg":"HS256"}"#, r#"{"sub":"b"}"#, b"s");
        let b64t = b64::encode(t.as_bytes(), true, 1 << 20).expect("small");
        let escaped = t.replace('.', "\\u002e");
        let percent = t.replace('.', "%2E");
        for (text, part) in [
            (
                format!(r#"{{"access_token":"{b64t}","b":"{plain}"}}"#),
                b64t.clone(),
            ),
            (
                format!(r#"{{"id_token":"{escaped}","b":"{plain}"}}"#),
                escaped,
            ),
            (format!("token={percent}&b={plain}"), percent),
        ] {
            let got = find(text.as_bytes(), &all);
            assert!(!got.cut && !got.long, "{text}");
            assert_eq!(got.found.len(), 2, "{text}");
            let (first, second) = (&got.found[0], &got.found[1]);
            assert!(!first.encoded, "{text}");
            assert_eq!(&text[first.start..first.end], plain, "{text}");
            assert_eq!(first.text, plain);
            assert!(second.encoded, "{text}");
            assert_eq!(second.text, t, "{text}");
            assert_eq!(
                second.token.as_ref().map(|j| j.alg().map(str::to_owned)),
                Ok(Some("none".to_owned()))
            );
            // The exact bytes that hold it.
            assert_eq!(&text[second.start..second.end], part, "{text}");
            // The caps hold for a token behind an encoding too.
            let one = find(
                text.as_bytes(),
                &FindLimits {
                    max_found: 1,
                    ..all
                },
            );
            assert_eq!((one.found.len(), one.cut), (1, true), "{text}");
            assert!(!one.found[0].encoded);
            let tries = find(
                text.as_bytes(),
                &FindLimits {
                    max_tries: 1,
                    ..all
                },
            );
            assert_eq!((tries.found.len(), tries.cut), (1, true), "{text}");
        }
        // Two copies of one encoded text are two entries, each at its own
        // bytes (cr-1ys756).
        let text = format!("a={b64t}&b={b64t}");
        let got = find(text.as_bytes(), &all);
        let spans: Vec<(usize, usize)> = got.found.iter().map(|c| (c.start, c.end)).collect();
        let a = 2;
        let b = a + b64t.len() + 3;
        assert_eq!(spans, [(a, a + b64t.len()), (b, b + b64t.len())]);
        // Past the depth bound: cut, never a clean pass.
        let mut deep = t;
        for _ in 0..=crate::token::select::MAX_DECODE_DEPTH {
            deep = b64::encode(deep.as_bytes(), true, 1 << 20).expect("small");
        }
        let got = find(deep.as_bytes(), &all);
        assert!(got.found.is_empty() && got.cut);
    }

    /// cr-1ys756: a token behind every codec, alone and composed, at every
    /// place in a text, is found at exactly the bytes that hold it: a
    /// percent or JSON escape whole, base64 by whole groups of four.
    #[test]
    fn an_encoded_token_is_found_at_the_exact_bytes_that_hold_it() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        let all = FindLimits {
            max_found: 64,
            max_tries: 1024,
            max_text: 1 << 16,
        };
        let t = token(r#"{"alg":"none"}"#, r#"{"sub":"a"}"#, b"sig");
        let percent_all = |b: &[u8]| {
            b.iter().fold(String::new(), |mut out, c| {
                use std::fmt::Write as _;
                let _ = write!(out, "%{c:02X}");
                out
            })
        };
        // The base64 characters that hold decoded bytes `a..b` of a text
        // of `n` characters: whole groups of four.
        let quanta = |a: usize, b: usize, n: usize| (4 * (a / 3), (4 * ((b - 1) / 3) + 4).min(n));
        let escaped = t.replace('.', "\\u002e");
        let quoted_b64 = URL_SAFE_NO_PAD.encode(format!("\"{escaped}\""));
        let std = STANDARD.encode(&t);
        let std_chars = std.trim_end_matches('=').len();
        let cases: Vec<(&str, String, (usize, usize))> = vec![
            ("percent dots", t.replace('.', "%2E"), (0, t.len() + 4)),
            ("percent all", percent_all(t.as_bytes()), (0, 3 * t.len())),
            ("percent twice", t.replace('.', "%252E"), (0, t.len() + 8)),
            ("json", format!("\"{escaped}\""), (1, escaped.len() + 1)),
            (
                "base64url",
                URL_SAFE_NO_PAD.encode(&t),
                (0, URL_SAFE_NO_PAD.encode(&t).len()),
            ),
            ("base64 padded", std, (0, std_chars)),
            (
                "base64 of json",
                quoted_b64.clone(),
                quanta(1, 1 + escaped.len(), quoted_b64.len()),
            ),
            (
                "percent of base64",
                percent_all(URL_SAFE_NO_PAD.encode(&t).as_bytes()),
                (0, 3 * URL_SAFE_NO_PAD.encode(&t).len()),
            ),
        ];
        for (case, enc, (lo, hi)) in cases {
            for before in 0..6 {
                for after in 0..3 {
                    let text = format!("{}{enc}{}", "!".repeat(before), "!".repeat(after));
                    let got = find(text.as_bytes(), &all);
                    assert!(!got.cut, "{case} {before} {after}");
                    let spans: Vec<(usize, usize, bool)> = got
                        .found
                        .iter()
                        .filter(|c| c.text == t)
                        .map(|c| (c.start, c.end, c.encoded))
                        .collect();
                    assert_eq!(
                        spans,
                        [(before + lo, before + hi, true)],
                        "{case} {before} {after}: {text}"
                    );
                }
            }
        }
    }

    /// Where a token may stand: a run of token characters starts or ends
    /// there, a dot is next to it, or an `=` that splits a run.
    fn left_edge(b: &[u8], i: usize) -> bool {
        i == 0 || !in_token(b[i - 1]) || b[i - 1] == b'.' || b[i - 1] == b'='
    }

    fn right_edge(b: &[u8], j: usize) -> bool {
        j == b.len()
            || !in_token(b[j])
            || b[j] == b'.'
            || (b[j] == b'=' && (j + 1 == b.len() || !matches!(b[j + 1], b'=' | b'.')))
    }

    fn piece() -> impl Strategy<Value = String> {
        let claims = proptest::collection::btree_map("[a-z]{1,4}", any::<u8>(), 0..3)
            .prop_map(|m| serde_json::to_string(&m).expect("map"));
        prop_oneof![
            (claims.clone(), 0..3usize, any::<bool>()).prop_map(|(c, ws, pad)| {
                let header = format!("{}{{\"alg\":\"none\"}}", [" ", "\n", "\t"][..ws].concat());
                if pad {
                    format!(
                        "{}.{}.{}",
                        padded(header.as_bytes()),
                        padded(c.as_bytes()),
                        padded(b"sg")
                    )
                } else {
                    token(&header, &c, b"sg")
                }
            }),
            (claims, any::<bool>()).prop_map(|(c, pad)| {
                let dup = c.replacen('{', r#"{"k":1,"k":2,"#, 1).replace(",}", "}");
                if pad {
                    format!(
                        "{}.{}.",
                        padded(br#" {"alg":"none"}"#),
                        padded(dup.as_bytes())
                    )
                } else {
                    token(r#"{"alg":"none"}"#, &dup, b"")
                }
            }),
            "[A-Za-z0-9_=. \"':;&,-]{0,10}",
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]
        /// bn-1u5ys: for any text, every token `parse` accepts or refuses
        /// inside it, where a token may stand, is listed by `find`, or
        /// overlaps one listed (a token takes its segments, so a window
        /// that shares them is not offered again).
        #[test]
        fn find_lists_every_token_parse_reads_inside_a_text(
            pieces in proptest::collection::vec(piece(), 0..8),
        ) {
            let text = pieces.concat();
            let b = text.as_bytes();
            let limits = FindLimits { max_found: 1 << 10, max_tries: 1 << 16, max_text: 1 << 16 };
            let all = find(b, &limits);
            prop_assert!(!all.cut && !all.long);
            for c in &all.found {
                let read = parse(&text[c.start..c.end], MAX_SEGMENT);
                match (&c.token, read) {
                    (Ok(a), Ok(b)) => prop_assert_eq!(a, &b),
                    (Err(a), Err(CodecError::Refused(b))) => prop_assert_eq!(*a, b),
                    other => prop_assert!(false, "{:?}", other),
                }
            }
            for i in (0..b.len()).filter(|&i| left_edge(b, i)) {
                for j in (i + 1..=b.len()).filter(|&j| right_edge(b, j)) {
                    let window = &text[i..j];
                    if !looks_like(window) || window.trim() != window {
                        continue;
                    }
                    if matches!(parse(window, MAX_SEGMENT), Ok(_) | Err(CodecError::Refused(_))) {
                        prop_assert!(
                            all.found.iter().any(|c| c.start < j && i < c.end),
                            "{window:?} in {text:?}"
                        );
                    }
                }
            }
        }
    }

    proptest! {
        #[test]
        fn claims_round_trip(
            claims in proptest::collection::btree_map("[a-z]{1,8}", any::<i32>(), 0..6),
            sig in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let payload = serde_json::to_string(&claims).expect("map");
            let t = token(r#"{"alg":"HS256"}"#, &payload, &sig);
            let jwt = parse(&t, 1 << 20).expect("valid");
            let expect: Map<String, Value> = claims.iter().map(|(k, v)| (k.clone(), Value::from(*v))).collect();
            prop_assert_eq!(jwt.payload, expect);
            prop_assert_eq!(jwt.signature_len, sig.len());
        }

        #[test]
        fn never_panics(text in ".{0,200}") {
            let _ = parse(&text, 64);
        }
    }
}
