//! Which token of a stored flow a `token` command works on.
//!
//! Owner: bn-1645. Every `token` command takes its token the same way:
//! text (or `-`, `@FILE`), or `--from FLOW` with `--occurrence N` when the
//! flow holds more than one (notes/m6-5-layout.md, "Token input").
//!
//! # What is a token here
//!
//! Exactly what [`super::decode`] accepts, so the search and the decoder
//! cannot disagree (review cr-2k9x6g). The search is the crate's one
//! recognizer (`jwt::scan`, the scan under [`jwt::find`]; bn-1u5ys): it
//! finds every maximal run of the characters a token may hold (base64url,
//! `=` and `.`), splits it where an `=` cannot be padding (the decoder
//! refuses padding inside a segment, so such an `=` separates a name from a
//! value), and offers each three consecutive dot-separated segments to the
//! decoder. A token is a window the decoder accepts. No prefix such as
//! `eyJ` is assumed.
//!
//! # Where tokens are looked for, in this order
//!
//! 1. The request headers, in wire order: each header's name, then its
//!    value (`Authorization: Bearer <token>`, each cookie, any value).
//! 2. The request target: the path, then the query.
//! 3. The request body.
//! 4. The response headers (`Set-Cookie` and the rest).
//! 5. The response body.
//!
//! Every body is tried as JSON, whatever its first byte; one that parses
//! (an object, an array, a bare string) is read through its unescaped
//! strings and keys (an object's keys in sorted order), each its own field.
//! Each field (a header's name or value, the path, the query, a body that
//! is not JSON, a JSON string or key) is read in its percent views:
//! percent-decoded once per round while a round changes it, at most
//! [`MAX_DECODE_ROUNDS`] rounds, then as it is. Then in every view of the
//! one search ([`Deep`], [`each_token`]: percent, base64 of either
//! alphabet, JSON escapes wherever they stand, composed, to
//! [`MAX_DECODE_DEPTH`] steps; bn-1d8ix): a part still decoding after that
//! is [`Gap::TooDeep`]. Decoded bytes count against [`MAX_DECODED`] per
//! message, for each of the two readings ([`Gap::DecodeBudget`]). An
//! occurrence is a copy: the bytes of the field that hold it (each codec
//! maps what it makes back to the bytes it read, [`Map`]) and its text. A
//! copy met in two views, or reached by two paths of decoding, is one
//! occurrence; two copies are two, in two cookies, two query fields, twice
//! under one name or two JSON values, written as they are or encoded
//! (review cr-1ys756). A
//! token's own text is not decoded further: a token nested in another's
//! claims is that token's content, not an occurrence.
//!
//! Each token found is an [`Occurrence`], numbered from 1 in that order, so
//! `--occurrence N` names the same token every time for a stored flow. The
//! tokens only the deeper views show (behind base64, a JSON escape, or
//! percent past [`MAX_DECODE_ROUNDS`]) are numbered after every other, at
//! `<place>, encoded` (bn-1d8ix), one per copy: the numbers a version that
//! read the percent views alone gave still name the same tokens, and a flow
//! where they add a token is refused without `--occurrence` (two different
//! tokens) or past the cap, never resolved to another token. Its
//! location ([`Occurrence::at`]) says where it is: `request header
//! authorization`, `request cookie sid`, `request query access_token`,
//! `request path`, `response body json id_token`, `request body field
//! assertion`, `response set-cookie session`. Every name in it comes from
//! the wire and goes through [`wire_label`]: withheld when [`withheld`]
//! says it may hold a token (a `.` between base64url characters, or an
//! escape, a plain textual test; or a token the search of [`left_in`]
//! finds in any view), failing closed.
//!
//! # One search for "holds a token"
//!
//! Every decision of whether a text holds a token goes through one search
//! of its views ([`Deep`]: percent, JSON strings wherever they stand,
//! base64 of either alphabet, composed): whether a known token is left in a
//! request ([`left_in`]), whether a field shown holds one
//! ([`withhold_text`], given the chosen token too, [`withhold_tokens`],
//! [`withheld`]), which tokens a flow holds ([`find`], and `flows show`'s
//! header listing), which tokens a text holds (`t.util.jwt.find`, which
//! the `jwt.*` passive checks and `lead.jwt` use: `jwt::find`, bn-h6veh)
//! and where the record redactor masks one
//! (`crate::redact`, [`record_spans`]). Where a field shown or a text
//! written out holds one, one map back ([`token_spans`]) says which bytes
//! go.
//!
//! # Complete or not
//!
//! A search that dropped anything is incomplete ([`Found::complete`]): more
//! than [`MAX_OCCURRENCES`] tokens, a body not read whole (past
//! [`MAX_BODY_SCAN`], cut when captured, or a content coding not undone:
//! the caller says so in [`Message::body_whole`]), a body that starts like
//! JSON and does not parse, a token the decoder refuses for its JSON (a
//! duplicate key, nesting too deep: [`Gap::Refused`]), or a flow still open
//! or with a body not stored yet ([`Message::pending`], from the flow's own
//! state). [`Found::gaps`] says what.
//!
//! A token that the decoder refuses for its JSON is neither listed (it
//! cannot be decoded, so no command may work on it) nor dropped without a
//! word: the search is incomplete, and says why.
//!
//! # Picking one ([`pick`])
//!
//! - A search that passed a cap ([`Gap::TooMany`]: more than
//!   [`MAX_OCCURRENCES`] tokens, or more than that many refused ones) takes
//!   nothing, with or without `--occurrence`: [`SelectError::TooMany`]. Every
//!   token of a flow is withheld from a chosen token's decoded fields
//!   ([`Found::other_texts`]), and a list cut at a cap cannot withhold the
//!   ones it cut, so it fails closed instead.
//! - `--occurrence N` takes the N-th, complete or not (but see above); past
//!   the end is an error.
//! - Without it, a token is taken only when the search was complete and
//!   every token found has the same text. Otherwise the call is refused:
//!   [`SelectError::Incomplete`], [`SelectError::Ambiguous`] or
//!   [`SelectError::None`]. Candidates are listed by number and location,
//!   never by their text.

use std::fmt;
use std::ops::ControlFlow;

use serde_json::Value;

use super::MAX_TOKEN_TEXT;
#[cfg(test)]
use super::decode;
use super::sign::json::JsonError;
use crate::codec_text::jwt::{self, Jwt, Seen, in_token, is_b64url};
use crate::flow::Headers;
use crate::redact::message_for_record;

/// Most tokens listed for one flow.
pub const MAX_OCCURRENCES: usize = 32;
/// Most bytes of one body searched: 1 MiB (the login body cap of
/// `sessions capture`).
pub const MAX_BODY_SCAN: usize = 1024 * 1024;
/// Most rounds of percent-decoding in the views [`find`] numbers in place.
///
/// Every view past it is read by the one search, to [`MAX_DECODE_DEPTH`]
/// steps, and its tokens are numbered after every other (bn-1d8ix).
pub const MAX_DECODE_ROUNDS: usize = 4;
/// Most bytes one message's decoding may produce: 4 times [`MAX_BODY_SCAN`].
///
/// Percent rounds count, and in [`left_in`] every codec's output. Four
/// times the cap of the bytes read, so any body under the cap gets a whole
/// first layer (one percent round, and base64 at its 4 offsets, each at
/// most 3/4 of the run). Past it is [`Gap::DecodeBudget`].
pub const MAX_DECODED: usize = 4 * MAX_BODY_SCAN;
/// Longest name from the wire shown in a location.
const MAX_NAME: usize = 64;
/// How far back a name is looked for before a token.
const MAX_LOOKBACK: usize = 4096;

/// One token found in a flow.
#[derive(Clone)]
pub struct Occurrence {
    /// Its number, from 1, in the order of the module docs.
    pub index: u32,
    /// Where it is; every wire name in it went through [`wire_label`].
    pub at: String,
    /// The decoded token. Unverified.
    pub token: Jwt,
    /// The token's text: a credential.
    text: String,
}

impl Occurrence {
    /// The token's text. A credential: name the use, never log it.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Debug for Occurrence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Occurrence")
            .field("index", &self.index)
            .field("at", &self.at)
            .field("text", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Something the search could not look at, so a token may be missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// More than [`MAX_OCCURRENCES`] tokens.
    TooMany,
    /// A body not read whole (`request` or `response`).
    BodyNotWhole(&'static str),
    /// A body that starts like JSON and does not parse.
    JsonUnreadable(&'static str),
    /// The flow is not finished, or a body it has is not stored yet.
    BodyPending,
    /// A part still decoding after [`MAX_DECODE_DEPTH`] steps of the one
    /// search ([`Deep`]).
    TooDeep,
    /// Decoding one message would produce more than [`MAX_DECODED`] bytes.
    DecodeBudget,
    /// A token the decoder refuses because its header or claims are JSON the
    /// workbench does not read (a duplicate key, nesting too deep). It is
    /// not an occurrence, and it is not nothing: no token can be taken by
    /// itself while one is refused.
    Refused(JsonError),
}

impl Gap {
    /// What it means, in words (no byte of the flow).
    #[must_use]
    pub fn describe(self) -> String {
        match self {
            Self::TooMany => format!("more than {MAX_OCCURRENCES} tokens"),
            Self::BodyNotWhole(side) => format!(
                "the {side} body was not read whole (past {} MiB, cut when captured, or still encoded)",
                MAX_BODY_SCAN >> 20
            ),
            Self::JsonUnreadable(side) => {
                format!("the {side} body looks like JSON but does not parse")
            }
            Self::BodyPending => {
                "the flow is still open, or a body of it is not stored yet".to_owned()
            }
            Self::TooDeep => format!(
                "a part is still decoding after {MAX_DECODE_DEPTH} steps of percent, JSON and base64 decoding"
            ),
            Self::DecodeBudget => format!(
                "decoding the message would make more than {} MiB",
                MAX_DECODED >> 20
            ),
            Self::Refused(JsonError::Duplicate) => {
                "a token in the flow is not decodable: its header or claims have a duplicate key (duplicate-key)".to_owned()
            }
            Self::Refused(JsonError::TooDeep) => {
                "a token in the flow is not decodable: its header or claims are nested too deep".to_owned()
            }
            Self::Refused(JsonError::NotJson) => {
                "a token in the flow is not decodable: its header or claims are not JSON".to_owned()
            }
        }
    }
}

/// The tokens of a flow.
#[derive(Debug, Clone, Default)]
pub struct Found {
    /// In order, numbered from 1.
    pub occurrences: Vec<Occurrence>,
    gaps: Vec<Gap>,
    /// The text of each token the decoder refused ([`Gap::Refused`]), once
    /// each, at most [`MAX_OCCURRENCES`]. A credential like any other: kept
    /// only to be withheld from output ([`Found::other_texts`]).
    refused: Vec<Withheld>,
    /// Bytes the current message's percent views made ([`MAX_DECODED`]).
    spent: usize,
    /// Bytes the current message's deeper views made ([`MAX_DECODED`]).
    deep_spent: usize,
    /// The tokens only a deeper view shows (`views_deep`), in the order
    /// met: numbered after every other ([`find`]).
    later: Vec<Later>,
}

/// A token only a deeper view shows, before it is numbered.
#[derive(Clone)]
struct Later {
    at: String,
    text: String,
    token: Jwt,
}

impl fmt::Debug for Later {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Later")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// The text of a token that is only ever withheld. `Debug` shows none of it.
#[derive(Clone, PartialEq, Eq)]
struct Withheld(String);

impl fmt::Debug for Withheld {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Found {
    /// Whether every place was searched whole: no token can be missing.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.gaps.is_empty()
    }

    /// What was not searched (empty when complete).
    #[must_use]
    pub fn gaps(&self) -> &[Gap] {
        &self.gaps
    }

    /// The one place a search records what it dropped.
    fn gap(&mut self, gap: Gap) {
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }

    /// The texts of every token found, picked or not, except `picked`'s
    /// own: the refused ones too, which cannot be picked but are credentials
    /// all the same. Sorted, once each. What `withhold_tokens` takes as
    /// `others`: no text of them may show in a chosen token's decoded
    /// fields.
    #[must_use]
    pub fn other_texts(&self, picked: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .occurrences
            .iter()
            .map(|o| o.text.as_str())
            .chain(self.refused.iter().map(|w| w.0.as_str()))
            .filter(|t| *t != picked)
            .map(str::to_owned)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Records a token the decoder refused: the gap, and its text for
    /// withholding. The 33rd distinct one records [`Gap::TooMany`] and
    /// breaks, so the scan stops there as it does for occurrences.
    fn refuse(&mut self, error: JsonError, text: &str) -> ControlFlow<()> {
        self.gap(Gap::Refused(error));
        if self.refused.iter().any(|w| w.0 == text) {
            return ControlFlow::Continue(());
        }
        if self.refused.len() == MAX_OCCURRENCES {
            self.gap(Gap::TooMany);
            return ControlFlow::Break(());
        }
        self.refused.push(Withheld(text.to_owned()));
        ControlFlow::Continue(())
    }

    /// Whether a cap was passed: the search stops there.
    fn stopped(&self) -> bool {
        self.gaps.contains(&Gap::TooMany)
    }

    /// Adds one occurrence, charging the cap as it is accepted: the 33rd
    /// records [`Gap::TooMany`] and breaks, so the scan stops there.
    fn push(&mut self, at: String, text: &str, token: Jwt) -> ControlFlow<()> {
        if self.occurrences.len() == MAX_OCCURRENCES {
            self.gap(Gap::TooMany);
            return ControlFlow::Break(());
        }
        let index = u32::try_from(self.occurrences.len() + 1).unwrap_or(u32::MAX);
        self.occurrences.push(Occurrence {
            index,
            at,
            token,
            text: text.to_owned(),
        });
        ControlFlow::Continue(())
    }

    /// Keeps a token only a deeper view shows, to be numbered after every
    /// other ([`find`]), charging the cap with the ones numbered so far: the
    /// one that would be the 33rd records [`Gap::TooMany`] and breaks.
    fn later(&mut self, at: String, text: &str, token: Jwt) -> ControlFlow<()> {
        if self.occurrences.len() + self.later.len() >= MAX_OCCURRENCES {
            self.gap(Gap::TooMany);
            return ControlFlow::Break(());
        }
        self.later.push(Later {
            at,
            text: text.to_owned(),
            token,
        });
        ControlFlow::Continue(())
    }
}

/// One message of a flow, as [`find`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    /// The headers.
    pub headers: &'a Headers,
    /// The request target (`/path?query`); `None` for a response.
    pub target: Option<&'a [u8]>,
    /// The body (decoded, at most [`MAX_BODY_SCAN`] bytes), if any.
    pub body: Option<&'a [u8]>,
    /// False when `body` is less than the whole body (cut at
    /// [`MAX_BODY_SCAN`], cut when captured, or a coding not undone).
    pub body_whole: bool,
    /// True when more of this message may still arrive: the flow is not
    /// finished, or the message has a body section and no stored piece of
    /// it. The caller decides it from the flow's own state.
    pub pending: bool,
}

/// What output shows in place of a wire string that may hold a token.
pub const WITHHELD: &str = "(withheld: may hold a token)";

/// Whether a wire string (a name, a key, `typ`, a decoded string) is
/// withheld from output.
///
/// It is when it has a `.` with a base64url character on each side of it,
/// or an escape (`%` or `\`) that may hide one: a plain textual test, not a
/// decoder test (review cr-2k9x6g), that withholds some harmless text
/// (`api.example.com`). And it is when the search of [`left_in`] finds a
/// token in it in any view ([`holds_token`]: base64 too, which no textual
/// test sees), or cannot read it whole.
#[must_use]
pub fn withheld(text: &[u8]) -> bool {
    looks_escaped_or_dotted(text) || holds_token(text)
}

/// The textual half of [`withheld`].
fn looks_escaped_or_dotted(text: &[u8]) -> bool {
    text.iter().any(|&b| b == b'%' || b == b'\\')
        || text
            .windows(3)
            .any(|w| w[1] == b'.' && is_b64url(w[0]) && is_b64url(w[2]))
}

/// A wire name (header, cookie, query or form name, JSON key, `typ`) as
/// output may show it.
///
/// [`WITHHELD`] when [`withheld`] says so, `(a name of N bytes, withheld)`
/// past 64 bytes, otherwise printable ASCII through the record redactor
/// (`redact::message_for_record`). The one helper for every wire-derived
/// name of a `token` reply.
#[must_use]
pub fn wire_label(raw: &[u8]) -> String {
    if looks_escaped_or_dotted(raw) {
        return WITHHELD.to_owned();
    }
    if raw.len() > MAX_NAME {
        return format!("(a name of {} bytes, withheld)", raw.len());
    }
    // The search only for a name that may be shown: a long one never is.
    if holds_token(raw) {
        return WITHHELD.to_owned();
    }
    message_for_record(&jwt::tidy(raw))
}

/// The chosen token's decoded header or claims as output shows them.
///
/// A string or key that holds the full text of another candidate token of
/// the flow (`others`), or its signature on its own, in any view the search
/// of [`left_in`] reads (percent, base64, JSON escapes, composed; the same
/// search, [`Deep`]), or that the search cannot read whole, is
/// [`WITHHELD`] (keys numbered so they stay apart): no other token's text
/// reaches the output.
/// Everything else is shown as decoded, URLs, hosts and a token nested in
/// the claims included; it is the chosen token's own content. A supplied
/// token has no others, so it is shown whole.
#[must_use]
pub fn withhold_tokens(object: &serde_json::Map<String, Value>, others: &[&str]) -> Value {
    fn walk(value: &Value, holds: &dyn Fn(&str) -> bool) -> Value {
        match value {
            Value::String(s) if holds(s) => Value::from(WITHHELD),
            Value::Array(items) => Value::Array(items.iter().map(|v| walk(v, holds)).collect()),
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                let mut hidden = 0;
                for (k, v) in map {
                    let key = if holds(k) {
                        hidden += 1;
                        format!("{WITHHELD} {hidden}")
                    } else {
                        k.clone()
                    };
                    out.insert(key, walk(v, holds));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
    let others: Vec<&str> = others.iter().copied().filter(|o| !o.is_empty()).collect();
    // A string the search cannot read whole may hold one: withheld.
    let holds = |text: &str| !others.is_empty() && Deep::known(&others).holds(text.as_bytes());
    walk(&Value::Object(object.clone()), &holds)
}

/// The JWS `alg` names output shows as they are (RFC 7518 and RFC 8037,
/// with `ES256K` of RFC 8812).
pub const KNOWN_ALGS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256",
    "ES384", "ES512", "ES256K", "EdDSA", "none",
];

/// A token's `alg` as output may show it: a name of [`KNOWN_ALGS`], or
/// `other` for any other text (the header is the wire's to write, so it may
/// hold another token); `None` when the header has no string `alg`.
#[must_use]
pub fn alg_label(token: &Jwt) -> Option<&'static str> {
    let alg = token.alg()?;
    Some(
        KNOWN_ALGS
            .iter()
            .find(|&&k| k == alg)
            .copied()
            .unwrap_or("other"),
    )
}

/// Where each byte of a decoded text comes from in its root: byte `k` from
/// the root's bytes `map[k].0..map[k].1` ([`views`], [`Walk`]). Every codec
/// of the set says it exactly: a percent escape is its three bytes, a JSON
/// escape its `\` sequence (each byte of a character it writes as several
/// comes from all of it), a byte of base64 the four characters of its
/// quantum. A root has none: its bytes are themselves (review cr-1ys756).
type Map = Vec<(u32, u32)>;

/// A view of a place and its [`Map`] (none: the place as it is).
type View = (Vec<u8>, Option<Map>);

/// An offset as a [`Map`] holds it (a text searched is far below 4 GiB).
fn offset(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// An offset a [`Map`] holds.
fn back(i: u32) -> usize {
    usize::try_from(i).unwrap_or(usize::MAX)
}

/// `range` of a text whose bytes come from `map`, as the range of its root
/// that holds those bytes: from the first byte the decoders read for its
/// first byte to the last they read for its last.
fn source(map: Option<&Map>, range: std::ops::Range<usize>) -> std::ops::Range<usize> {
    match map {
        Some(map) if !range.is_empty() => back(map[range.start].0)..back(map[range.end - 1].1),
        _ => range,
    }
}

/// `local` (each byte's range in the text it was decoded from) through that
/// text's own map: each byte's range in the root.
fn compose(parent: Option<&Map>, local: Map) -> Map {
    let Some(parent) = parent else {
        return local;
    };
    local
        .into_iter()
        .map(|(a, b)| (parent[back(a)].0, parent[back(b) - 1].1))
        .collect()
}

/// The value of a hex digit.
fn hex(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Whether `bytes` holds a percent escape (`%` and two hex digits).
fn has_escape(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'%', bytes).any(|i| {
        bytes.get(i + 1).copied().and_then(hex).is_some()
            && bytes.get(i + 2).copied().and_then(hex).is_some()
    })
}

/// One round of percent-decoding of `bytes`: each `%` and two hex digits is
/// one byte, every other byte stays as it is. With `map`, where each output
/// byte comes from in `bytes`, `at` added.
fn percent_round(bytes: &[u8], at: usize, mut map: Option<&mut Map>) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'%')
            .then(|| Some(hex(*bytes.get(i + 1)?)? << 4 | hex(*bytes.get(i + 2)?)?))
            .flatten();
        let width = if let Some(byte) = escaped {
            out.push(byte);
            3
        } else {
            out.push(bytes[i]);
            1
        };
        if let Some(map) = map.as_deref_mut() {
            map.push((offset(at + i), offset(at + i + width)));
        }
        i += width;
    }
    out
}

/// The views of a place: percent-decoded once per round while a round
/// changes it (at most [`MAX_DECODE_ROUNDS`] rounds, the most decoded
/// first), then the bytes as they are; each with its [`Map`] to the place
/// (none for the bytes as they are). Each decoded view is charged to
/// `spent` ([`MAX_DECODED`]). The gap, if any: a view still changing after
/// the last round ([`Gap::TooDeep`]), or the budget spent
/// ([`Gap::DecodeBudget`]); the views made so far are still returned.
fn views(bytes: &[u8], spent: &mut usize) -> (Vec<View>, Option<Gap>) {
    let mut decoded: Vec<View> = Vec::new();
    let mut gap = None;
    loop {
        let (last, last_map) = decoded
            .last()
            .map_or((bytes, None), |(b, m)| (b.as_slice(), m.as_ref()));
        if !has_escape(last) {
            break;
        }
        if decoded.len() == MAX_DECODE_ROUNDS {
            gap = Some(Gap::TooDeep);
            break;
        }
        if last.len() > MAX_DECODED.saturating_sub(*spent) {
            gap = Some(Gap::DecodeBudget);
            break;
        }
        let mut local = Map::new();
        let next = percent_round(last, 0, Some(&mut local));
        let map = compose(last_map, local);
        *spent += next.len();
        decoded.push((next, Some(map)));
    }
    decoded.reverse();
    decoded.push((bytes.to_vec(), None));
    (decoded, gap)
}

/// What a place is, for its location and how names are read back.
#[derive(Clone, Copy)]
enum Names {
    /// No name: the location is fixed.
    None,
    /// `name=value` pairs (query, form, cookie).
    Pairs,
    /// `name=value` pairs or `"key": "value"` (a body).
    Body,
}

/// A location: `base`, and the name read back before a token, if any.
fn label(base: &str, name: Option<(Option<&str>, &[u8])>) -> String {
    match name {
        None => base.to_owned(),
        Some((None, n)) => format!("{base} {}", wire_label(n)),
        Some((Some(kind), n)) => format!("{base} {kind} {}", wire_label(n)),
    }
}

/// Searches one logical field (a header's name or value, the path, the
/// query, a body that is not JSON, one JSON string or key) in its views
/// and adds its tokens to `found`. `base` is the location; a name read back
/// before a token is added to it.
///
/// An occurrence is a copy: the bytes of the field that hold it (the
/// [`Map`] of the view that shows it says which) and its text. A copy met
/// in two views, or reached by two paths of decoding, is one occurrence;
/// two copies are two, in one view or behind an encoding, whatever names
/// they are under (review cr-2k9x6g; cr-13ougk th-24dane; cr-1ys756).
///
/// First its percent views (`views`), whose tokens are numbered in place;
/// then every view of the one search ([`each_token`]: base64, JSON
/// escapes, composed), whose copies the percent views did not show are kept
/// for later ([`Found::later`]) and numbered after every other
/// (bn-1d8ix), at `<place>, encoded`, named by the JSON key before the
/// copy's bytes or the `name=value` pair they are in.
fn field(found: &mut Found, base: &str, bytes: &[u8], names: Names) {
    if found.stopped() {
        return;
    }
    // Every copy listed in this field. At most 33 entries: each new one is
    // pushed, and the 33rd push stops the search.
    let mut listed: std::collections::HashSet<(std::ops::Range<usize>, String)> =
        std::collections::HashSet::new();
    let (views, gap) = views(bytes, &mut found.spent);
    // A field still percent-encoded after the rounds of `views` is read on
    // by the deeper search below, which says its own gap.
    if let Some(gap) = gap.filter(|g| *g != Gap::TooDeep) {
        found.gap(gap);
    }
    for (view, map) in &views {
        // The one recognizer, shared with `jwt::find` (bn-1u5ys).
        let flow = jwt::scan(view, MAX_TOKEN_TEXT, |start, text, hit| {
            let token = match hit {
                Seen::Token(token) => token,
                Seen::Refused(refusal) => return found.refuse(refusal.error, text),
                // Longer than `token decode` reads, or not a token.
                Seen::Long | Seen::Neither => return ControlFlow::Continue(()),
            };
            #[cfg(test)]
            tests::DECODED.with(|n| n.set(n.get() + 1));
            let copy = source(map.as_ref(), start..start + text.len());
            if !listed.insert((copy, text.to_owned())) {
                return ControlFlow::Continue(());
            }
            let name = match names {
                Names::None => None,
                Names::Pairs => form_name(view, start).map(|n| (None, n)),
                Names::Body => json_key(view, start)
                    .map(|k| (Some("json"), k))
                    .or_else(|| form_name(view, start).map(|n| (Some("field"), n))),
            };
            found.push(label(base, name), text, token)
        });
        if flow.is_break() {
            return;
        }
    }
    // The deeper views: a copy none of the percent views showed is listed
    // once, after every other.
    let mut spent = found.deep_spent;
    let gap = each_token(bytes, &mut spent, MAX_TOKEN_TEXT, |hit| {
        let token = match hit.seen {
            Seen::Token(token) => token,
            Seen::Refused(refusal) => return found.refuse(refusal.error, hit.text),
            Seen::Long | Seen::Neither => return ControlFlow::Continue(()),
        };
        if !listed.insert((hit.span.clone(), hit.text.to_owned())) {
            return ControlFlow::Continue(());
        }
        let at = hit.span.start;
        let name = match names {
            Names::None => None,
            Names::Pairs => pair_name(bytes, at).map(|n| (None, n)),
            Names::Body => json_key(bytes, at)
                .map(|k| (Some("json"), k))
                .or_else(|| pair_name(bytes, at).map(|n| (Some("field"), n))),
        };
        let mut at = label(base, name);
        if hit.depth > 0 {
            at.push_str(", encoded");
        }
        found.later(at, hit.text, token)
    });
    found.deep_spent = spent;
    if let Some(gap) = gap {
        found.gap(gap);
    }
}

/// The name of the `name=value` pair (query, form or cookie text) whose
/// value holds byte `at`: the text from the `&` or `;` before it to its
/// first `=`, trimmed.
fn pair_name(bytes: &[u8], at: usize) -> Option<&[u8]> {
    let begin = (0..at)
        .rev()
        .find(|&j| matches!(bytes[j], b'&' | b';'))
        .map_or(0, |j| j + 1);
    let eq = (begin..at).find(|&j| bytes[j] == b'=')?;
    let name = bytes[begin..eq].trim_ascii();
    (!name.is_empty()).then_some(name)
}

/// A body that is JSON, as its unescaped strings and keys, each its own
/// field.
fn json(found: &mut Found, base: &str, value: &Value, key: Option<&str>) {
    if found.stopped() {
        return;
    }
    match value {
        Value::String(s) => {
            let at = key.map_or_else(
                || format!("{base} json"),
                |k| format!("{base} json {}", wire_label(k.as_bytes())),
            );
            field(found, &at, s.as_bytes(), Names::None);
        }
        Value::Array(items) => {
            for item in items {
                json(found, base, item, key);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                field(
                    found,
                    &format!("{base} json key"),
                    k.as_bytes(),
                    Names::None,
                );
                json(found, base, v, Some(k));
            }
        }
        _ => {}
    }
}

/// Each place of `message` but its body, in the order of the module docs:
/// each header's name, then its value (cookies as pairs), the path, then
/// the query. `visit` gets the location, the bytes and how names are read.
/// The one walk of a message's places, for [`find`] and [`left_in`].
fn places(side: &str, message: &Message<'_>, mut visit: impl FnMut(&str, &[u8], Names)) {
    for header in message.headers {
        let name = header.name().to_ascii_lowercase();
        visit(&format!("{side} header name"), header.name(), Names::None);
        let (base, names) = match name.as_slice() {
            b"cookie" => (format!("{side} cookie"), Names::Pairs),
            b"set-cookie" => (format!("{side} set-cookie"), Names::Pairs),
            _ => (format!("{side} header {}", wire_label(&name)), Names::None),
        };
        visit(&base, header.value(), names);
    }
    if let Some(target) = message.target {
        let (path, query) = target
            .iter()
            .position(|&b| b == b'?')
            .map_or((target, None), |q| (&target[..q], Some(&target[q + 1..])));
        visit(&format!("{side} path"), path, Names::None);
        if let Some(query) = query {
            visit(&format!("{side} query"), query, Names::Pairs);
        }
    }
}

/// The tokens of a request and its response, in the order of the module
/// docs, and whether the search was complete.
#[must_use]
pub fn find(request: Message<'_>, response: Option<Message<'_>>) -> Found {
    let mut found = Found::default();
    for (side, message) in [("request", Some(request)), ("response", response)] {
        let Some(message) = message else { continue };
        found.spent = 0;
        found.deep_spent = 0;
        if message.pending {
            found.gap(Gap::BodyPending);
        }
        places(side, &message, |base, bytes, names| {
            field(&mut found, base, bytes, names);
        });
        if let Some(body) = message.body {
            if !message.body_whole || body.len() > MAX_BODY_SCAN {
                found.gap(Gap::BodyNotWhole(side));
            }
            let body = &body[..body.len().min(MAX_BODY_SCAN)];
            let base = format!("{side} body");
            // Every body is tried as JSON, whatever its first byte; one that
            // parses is read through its strings and keys (only a string of
            // valid JSON can hold a token).
            if let Ok(value) = serde_json::from_slice::<Value>(body) {
                json(&mut found, &base, &value, None);
            } else {
                let first = body.iter().find(|b| !b.is_ascii_whitespace());
                if matches!(first, Some(b'{' | b'[' | b'"')) && message.body_whole {
                    found.gap(Gap::JsonUnreadable(side));
                }
                field(&mut found, &base, body, Names::Body);
            }
        }
    }
    // The tokens only a deeper view shows, after every other: a number an
    // older version gave (percent views only) names the same token.
    for later in std::mem::take(&mut found.later) {
        if found.push(later.at, &later.text, later.token).is_break() {
            break;
        }
    }
    found
}

/// Where the first mask of the store is ([`crate::redact::literal`]).
///
/// A token that `token attack` or `--apply` used is stored so from then on (bn-1yp7x).
/// The place is named as an [`Occurrence::at`] is, with no byte of what was there.
#[must_use]
pub fn masked_at(request: Message<'_>, response: Option<Message<'_>>) -> Option<String> {
    let mut at = None;
    for (side, message) in [("request", Some(request)), ("response", response)] {
        let Some(message) = message else { continue };
        let mut look = |place: &str, bytes: &[u8]| {
            if at.is_none() && crate::redact::literal::holds_mask(bytes) {
                at = Some(place.to_owned());
            }
        };
        places(side, &message, |place, bytes, _| look(place, bytes));
        look(&format!("{side} body"), message.body.unwrap_or_default());
    }
    at
}

/// Why a request may still carry a token after its copies were replaced
/// ([`left_in`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// A copy of the token, where [`find`] met it (its [`Occurrence::at`]:
    /// every wire name in it went through [`wire_label`]).
    Copy(String),
    /// A part the search could not read whole ([`Found::gaps`]), so a copy
    /// may be in it.
    Unchecked(Gap),
}

/// Whether `request` still holds `text`, or its signature on its own.
///
/// The one test of where a token appears, so it cannot disagree with the
/// search that took the token (bn-1hvi review cr-1z5my4), and so `token
/// attack` and `token edit|sign --apply` keep one rule (bn-2r2w review
/// cr-1z5kn3). First [`find`]: a token it meets with the same text is
/// [`Left::Copy`] at that occurrence's location. Then every place (each
/// header's name and value, the path, the query, the body) is searched
/// for the bytes of `text`, and of its signature on its own when that is
/// at least [`crate::token::attack::MIN_PART`] characters (a copy whose
/// header or claims were encoded again still carries it).
///
/// Each place is decoded by a closed set of codecs, applied again to what
/// each one makes, in any order, until none changes anything:
///
/// - percent-decoding (one round per step, of each run between control
///   bytes no codec reads past that holds an escape);
/// - JSON: each string or key written between two quotes, wherever it is
///   in the text (not only when the text is JSON whole: after a word, among
///   junk, in a `name=value` value), that holds an escape and no raw
///   control byte, gives its unescaped text (`Deep::json_strings`);
/// - base64, either alphabet, padding optional, ASCII white space and
///   vertical tab inside a run skipped (MIME line breaks; the same bytes
///   percent-decoding never splits at): each run at least as long, without
///   its white space, as the base64 form of the shortest part looked for,
///   decoded from each of its first 4 characters. Base64 has period 4, so
///   a base64 text starting anywhere in the run (after a word too) decodes
///   as part of one of those 4 outputs; the cost is linear, at most 3
///   times the run.
///
/// Every output is searched. Nothing outside that set is decoded (hex,
/// compression, encryption, a custom encoding): no search can find a token
/// behind an arbitrary transformation, so this one names its set and fails
/// closed at its bounds. A part still decoding after
/// [`MAX_DECODE_DEPTH`] steps is [`Gap::TooDeep`]; more than
/// [`MAX_DECODED`] decoded bytes for the request is [`Gap::DecodeBudget`].
///
/// A copy is [`Left::Copy`]: the place, then what was met (`its
/// signature`, `encoded`). A part that cannot be read whole may hold one
/// and is never taken as clean: [`Left::Unchecked`] for a gap of [`find`]
/// (a body cut, still encoded, open, past [`MAX_BODY_SCAN`], JSON that
/// does not parse, more than [`MAX_OCCURRENCES`] tokens, a field still
/// decoding after [`MAX_DECODE_DEPTH`] steps when no copy is found), or of
/// the decoding above. A token the decoder refuses for its
/// JSON is another token, not this one, and does not count.
///
/// # Errors
///
/// [`Left`], the first copy met, else the first gap.
pub fn left_in(request: Message<'_>, text: &str) -> Result<(), Left> {
    let found = find(request, None);
    if let Some(copy) = found.occurrences.iter().find(|o| o.text == text) {
        return Err(Left::Copy(copy.at.clone()));
    }
    let mut deep = Deep::known(&[text]);
    let mut roots: Vec<(String, Vec<u8>)> = Vec::new();
    places("request", &request, |base, bytes, _| {
        roots.push((base.to_owned(), bytes.to_vec()));
    });
    if let Some(body) = request.body {
        let body = &body[..body.len().min(MAX_BODY_SCAN)];
        roots.push(("request body".to_owned(), body.to_vec()));
    }
    deep.search(roots);
    if let Some(at) = deep.copy {
        return Err(Left::Copy(at));
    }
    found
        .gaps()
        .iter()
        .find(|g| !matches!(g, Gap::Refused(_)))
        .copied()
        .or(deep.walk.gap)
        .map_or(Ok(()), |gap| Err(Left::Unchecked(gap)))
}

/// Most decoding steps, across every codec, the search follows one place
/// through ([`Deep`]).
pub const MAX_DECODE_DEPTH: usize = 8;

/// The one search of a text's views, for every decision of whether a text
/// holds a token: [`left_in`] (is a known token left in a request), the
/// display ([`withhold_text`], [`withhold_tokens`], [`withheld`]: is any
/// token, or a known token's text, in a field shown), the listing ([`find`],
/// `flows show`'s header listing and `t.util.jwt.find`: which tokens a
/// field or a text holds; [`each_token`]) and the
/// record redactor (`crate::redact`: where a token is in a text written
/// out). Each decodes through every codec of the set [`left_in`] names
/// ([`Walk`]); they differ only in what is looked for in each text reached,
/// never in which texts are reached (bn-13bjk, bn-1d8ix). It stops at the
/// first hit.
struct Deep<'a> {
    /// What each text reached is searched for.
    look: Look<'a>,
    /// The walk of the views.
    walk: Walk,
    /// The first copy met, as [`Left::Copy`] names it.
    copy: Option<String>,
}

/// What [`Deep`] looks for in each text it reaches.
struct Look<'a> {
    /// These bytes, each with what it is (`None`: a token's whole text):
    /// known tokens, and each one's signature on its own when that is at
    /// least [`crate::token::attack::MIN_PART`] characters.
    known: Vec<(&'a [u8], Option<&'static str>)>,
    /// Any token too, the text of none known: [`token_shaped`].
    any: bool,
    /// The signatures [`Judge::learn`] met, as one automaton: a view that
    /// holds one holds a token's signature.
    learned: Option<&'a aho_corasick::AhoCorasick>,
}

/// The shortest text [`super::decode`] reads as a token, or refuses only
/// for its JSON: a header and claims that are each a JSON object (`{}`,
/// three characters: `e30`), two dots, and an empty signature. What the
/// any-token search ([`Look::any`]) decodes base64 runs down to.
const SHORTEST_TOKEN: usize = "e30.e30.".len();

impl<'a> Deep<'a> {
    /// A search for each of `texts` (a known token's text) and its
    /// signature on its own.
    fn known(texts: &[&'a str]) -> Self {
        Self::with(texts, false)
    }

    /// A search for any token ([`token_shaped`]).
    fn any() -> Self {
        Self::with(&[], true)
    }

    /// A search for any token, and for each of `texts` and its signature on
    /// its own: what a field shown beside a chosen token may not hold
    /// ([`withhold_text`]).
    fn shown(texts: &[&'a str]) -> Self {
        Self::with(texts, true)
    }

    fn with(texts: &[&'a str], any: bool) -> Self {
        let mut known = Vec::new();
        for text in texts.iter().filter(|t| !t.is_empty()) {
            known.push((text.as_bytes(), None));
            if let Some(signature) = text.rsplit('.').next()
                && signature.len() >= crate::token::attack::MIN_PART
                && signature.len() < text.len()
            {
                known.push((signature.as_bytes(), Some("its signature")));
            }
        }
        let shortest = known
            .iter()
            .map(|(p, _)| p.len())
            .chain(any.then_some(SHORTEST_TOKEN))
            .min()
            .unwrap_or(0);
        Self {
            look: Look {
                known,
                any,
                learned: None,
            },
            walk: Walk::new(shortest),
            copy: None,
        }
    }

    /// The same search with at most `cap` decoded bytes in place of
    /// [`MAX_DECODED`].
    const fn capped(mut self, cap: usize) -> Self {
        self.walk.cap = cap;
        self
    }

    /// The same search, looking for each needle of `learned` too, as a
    /// known token's signature ([`Judge::learn`]: built once per text, each
    /// needle [`crate::token::attack::MIN_PART`] bytes, so the shortest run
    /// decoded stays the one of a token's shape).
    const fn and_learned(mut self, learned: Option<&'a aho_corasick::AhoCorasick>) -> Self {
        self.look.learned = learned;
        self
    }

    /// Whether `bytes`, in any view the search reaches, holds what it looks
    /// for, or has a part it cannot read whole (a gap: fail closed).
    fn holds(mut self, bytes: &[u8]) -> bool {
        self.search(vec![(String::new(), bytes.to_vec())]);
        self.copy.is_some() || self.walk.gap.is_some()
    }

    /// Searches every root (its place, its bytes) and what the codecs make
    /// of it ([`Walk::run`]) until a copy is met.
    fn search(&mut self, roots: Vec<(String, Vec<u8>)>) {
        let look = &self.look;
        let mut copy = None;
        self.walk.run(roots, |place, bytes, depth, _, _| {
            copy = look.met(bytes, place, depth);
            if copy.is_some() {
                Visit::Stop
            } else {
                Visit::Go
            }
        });
        self.copy = copy;
    }
}

impl Look<'_> {
    /// Whether `bytes`, met at `place` after `depth` decoding steps, holds
    /// what is looked for: the copy as [`Left::Copy`] names it (the place,
    /// then what was met as [`Look::known`] names it, then `encoded`).
    fn met(&self, bytes: &[u8], place: &str, depth: usize) -> Option<String> {
        let what = self
            .known
            .iter()
            .find(|(part, _)| contains(bytes, part))
            .map(|(_, what)| *what)
            .or_else(|| {
                self.learned
                    .is_some_and(|ac| ac.is_match(bytes))
                    .then_some(Some("its signature"))
            })
            .or_else(|| (self.any && token_shaped(bytes)).then_some(None))?;
        Some(match (what, depth > 0) {
            (None, false) => place.to_owned(),
            (None, true) => format!("{place}, encoded"),
            (Some(what), false) => format!("{place}, {what}"),
            (Some(what), true) => format!("{place}, {what}, encoded"),
        })
    }
}

/// What a visit of [`Walk::run`] says to do next.
enum Visit {
    /// Stop the walk.
    Stop,
    /// Decode the text.
    Go,
    /// Decode the text with these ranges blanked out.
    Without(Vec<std::ops::Range<usize>>),
}

/// The walk of a text's views under one search ([`Deep`], and the listing
/// [`each_token`]): every place as it is, then everything one decoding step
/// makes of them, and so on to [`MAX_DECODE_DEPTH`]. Breadth first: a text
/// is visited once, at the least depth that reaches it, so the depth bound
/// never cuts a text a shorter path reaches (a depth-first search, which
/// met it first by a long path, did: bn-2dyp).
struct Walk {
    /// The shortest base64 run decoded, white space left out: the base64
    /// form of the shortest text looked for.
    min_run: usize,
    /// Most decoded bytes ([`MAX_DECODED`] unless [`Deep::capped`]).
    cap: usize,
    /// Decoded bytes made so far.
    spent: usize,
    /// Whether each text carries its [`Map`] to its root ([`each_token`]
    /// says where each token is; [`Deep`] only whether one is).
    maps: bool,
    /// Whether a base64 byte's map is the characters that hold its bits
    /// ([`b64_map_tight`]) instead of its whole group of four
    /// ([`b64_map`]): [`Judge::learn`] maps a token to the bytes that hold
    /// it and nothing of the text after it.
    tight: bool,
    /// Every text visited already, with the range of its root it comes
    /// from when the walk keeps maps: one met again (another path to the
    /// same bytes from the same part of the root) is not visited or charged
    /// again, while the same bytes decoded from another part of the root
    /// are another copy, visited on their own (review cr-1ys756). The walk
    /// goes one depth at a time, so a text is first met at the least depth
    /// any path gives it.
    seen: std::collections::HashSet<(Vec<u8>, u32, u32)>,
    /// The first gap met.
    gap: Option<Gap>,
    /// The texts end at a cut ([`cut_views`], bn-3ds12): what is open at
    /// the end may go on past it, so a base64 run that reaches the end is
    /// decoded however short, and a JSON string still open at the end is
    /// read to it.
    cut: bool,
}

/// One text a decoding step made: its bytes and, when the walk keeps maps,
/// where each comes from in the text it was decoded from.
struct Decoded {
    bytes: Vec<u8>,
    map: Map,
    /// Base64 made it.
    base64: bool,
}

impl Walk {
    fn new(shortest: usize) -> Self {
        Self {
            min_run: (shortest * 4).div_ceil(3).max(1),
            cap: MAX_DECODED,
            spent: 0,
            maps: false,
            tight: false,
            seen: std::collections::HashSet::new(),
            gap: None,
            cut: false,
        }
    }

    fn note(&mut self, gap: Gap) {
        self.gap.get_or_insert(gap);
    }

    /// Charges `n` decoded bytes; false, and the gap, past the cap. Inside
    /// a redaction they are charged to its work meter too
    /// (`crate::redact::work`), so a redaction stays within its work.
    fn charge(&mut self, n: usize) -> bool {
        if self.spent + n > self.cap || !crate::redact::work::charge(n) {
            self.note(Gap::DecodeBudget);
            return false;
        }
        self.spent += n;
        true
    }

    /// `visit(place, text, depth, map, base64)` for every root (its place,
    /// its bytes), then for what one decoding step makes of each, and so
    /// on, until the visit stops, nothing decodes any more, or a text still
    /// decodes at [`MAX_DECODE_DEPTH`] steps ([`Gap::TooDeep`]: what it
    /// makes is not visited). A visit may keep ranges of the text from being
    /// decoded ([`Visit::Without`]). `map` is the text's [`Map`] to its root
    /// when the walk keeps maps and the text is not a root; `base64`, whether
    /// a base64 step is on the path from its root.
    fn run(
        &mut self,
        roots: Vec<(String, Vec<u8>)>,
        mut visit: impl FnMut(&str, &[u8], usize, Option<&Map>, bool) -> Visit,
    ) {
        let bases: Vec<String> = roots.iter().map(|(base, _)| base.clone()).collect();
        let mut level: Vec<(usize, Option<Map>, Vec<u8>, bool)> = roots
            .into_iter()
            .enumerate()
            .map(|(place, (_, bytes))| (place, None, bytes, false))
            .collect();
        for depth in 0..=MAX_DECODE_DEPTH {
            let mut next = Vec::new();
            for (place, map, bytes, base64) in level {
                let (from, to) = match (&map, self.maps) {
                    (_, false) => (0, 0),
                    (None, true) => (0, offset(bytes.len())),
                    (Some(m), true) => (m.first().map_or(0, |r| r.0), m.last().map_or(0, |r| r.1)),
                };
                let key = (bytes, from, to);
                if self.seen.contains(&key) {
                    continue;
                }
                let (bytes, ..) = &key;
                let outputs = match visit(&bases[place], bytes, depth, map.as_ref(), base64) {
                    Visit::Stop => return,
                    Visit::Go => self.step(bytes, depth),
                    Visit::Without(spans) => self.step(&blanked(bytes, &spans), depth),
                };
                if !outputs.is_empty() {
                    if depth == MAX_DECODE_DEPTH {
                        self.note(Gap::TooDeep);
                    } else {
                        let maps = self.maps;
                        next.extend(outputs.into_iter().map(|out| {
                            let map = maps.then(|| compose(map.as_ref(), out.map));
                            (place, map, out.bytes, base64 || out.base64)
                        }));
                    }
                }
                self.seen.insert(key);
            }
            if next.is_empty() {
                return;
            }
            level = next;
        }
    }

    /// One decoding step of `bytes` by every codec of the set: what each
    /// one makes that differs from `bytes`, each output charged, with its
    /// [`Map`] into `bytes` when the walk keeps maps. The JSON strings of a
    /// place as it is (`depth` 0) are not charged: [`find`] reads a body
    /// that is JSON the same way, and they are at most the place.
    fn step(&mut self, bytes: &[u8], depth: usize) -> Vec<Decoded> {
        let mut out = Vec::new();
        // Percent-decoding, one round, of each run between bytes that
        // `splits_percent` (control bytes no codec reads past) that holds
        // an escape. No escape, token or encoding of one holds such a byte,
        // JSON text holds none, and base64 stops at it, so whatever the
        // whole field decodes to that the search can use is within one
        // run's output; and decoded binary, with an escape by chance, costs
        // its short runs, not its length.
        let mut from = 0;
        for run in bytes.split(|&b| splits_percent(b)) {
            let at = from;
            from += run.len() + 1;
            if !has_escape(run) {
                continue;
            }
            if run.len() > self.cap.saturating_sub(self.spent) {
                self.note(Gap::DecodeBudget);
                return out;
            }
            let mut map = Map::new();
            let decoded = percent_round(run, at, self.maps.then_some(&mut map));
            if !self.charge(decoded.len()) {
                return out;
            }
            out.push(Decoded {
                bytes: decoded,
                map,
                base64: false,
            });
        }
        // JSON strings, wherever they are in the text.
        self.json_strings(bytes, depth > 0, &mut out);
        // Base64.
        self.base64(bytes, &mut out);
        out
    }

    /// The unescaped text of each JSON string literal in `text`, wherever
    /// it is: no JSON parse, so a copy in `Bearer {"t":"e..."}`, in a
    /// `name=value` value, after a word or among junk is read like one in a
    /// body that is JSON whole. A candidate holds an escape and no raw
    /// control byte (RFC 8259 escapes them; and the binary a base64 run
    /// decodes to, with its quotes and backslashes, is not read as a text
    /// of strings, which would spend the whole decoded budget on noise); a
    /// text with no escape reads as it is, so it is searched already.
    ///
    /// Three readings of the quotes, because the text around a string is
    /// not JSON and says nothing true about which quote opens one:
    ///
    /// 1. As a JSON lexer does: a quote outside a string opens one, inside
    ///    it a backslash escapes the next byte, a quote closes it. A byte
    ///    before the string, a backslash too (the bytes a base64 word glued
    ///    before the run decodes to), is junk and never escapes its quote.
    /// 2. The same from after the first quote, which was a stray one
    ///    (`5" pipe {...}`).
    /// 3. Every quote ends one candidate and opens the next, escaped or not
    ///    (a stray quote between strings; the strings that hold no escaped
    ///    quote).
    ///
    /// Each reading is one pass whose candidates do not overlap, so the
    /// outputs are at most three times `text` in all. The same unescaped
    /// text from the same span is kept once.
    fn json_strings(&mut self, text: &[u8], charged: bool, out: &mut Vec<Decoded>) {
        let maps = self.maps;
        let cut = self.cut;
        let mut decoded: Vec<Decoded> = Vec::new();
        let mut known: std::collections::HashSet<(usize, Vec<u8>)> =
            std::collections::HashSet::new();
        let mut keep = |span: std::ops::Range<usize>| {
            let bytes = &text[span.clone()];
            if bytes.contains(&b'\\') && !bytes.iter().any(|&c| c < 0x20) {
                let mut map = Map::new();
                let one = json_unescape(bytes, span.start, maps.then_some(&mut map));
                if known.insert((span.start, one.clone())) {
                    decoded.push(Decoded {
                        bytes: one,
                        map,
                        base64: false,
                    });
                }
            }
        };
        let first = memchr::memchr(b'"', text);
        for (start, escapes) in [
            (0, true),
            (first.map_or(text.len(), |q| q + 1), true),
            (0, false),
        ] {
            let mut open: Option<usize> = None;
            let mut i = start;
            while i < text.len() {
                match text[i] {
                    b'\\' if escapes && open.is_some() => i += 1,
                    b'"' => {
                        if let Some(from) = open {
                            keep(from..i);
                        }
                        // Reading 3 opens the next at every quote; the
                        // lexer only after a close.
                        open = if escapes && open.is_some() {
                            None
                        } else {
                            Some(i + 1)
                        };
                    }
                    _ => {}
                }
                i += 1;
            }
            // At a cut, a string still open may close past it: read to the
            // end (bn-3ds12).
            if cut && let Some(from) = open {
                keep(from..text.len());
            }
        }
        let total: usize = decoded.iter().map(|d| d.bytes.len()).sum();
        if total > 0 && (!charged || self.charge(total)) {
            out.extend(decoded);
        }
    }

    /// Each base64 run of `view` (`base64_runs`) at least `min_run`
    /// characters long: decoded (either alphabet) from each of its first 4
    /// characters. A base64 text that starts at character `p` of the run is
    /// a part of the output from `p % 4`, so a run that starts after a word
    /// (`Basic <base64>`) is read too.
    fn base64(&mut self, view: &[u8], out: &mut Vec<Decoded>) {
        // Where the run that reaches the end starts, at the latest.
        let open_from = view.len()
            - view
                .iter()
                .rev()
                .take_while(|&&b| base64_char(b) || skipped_inside_run(b))
                .count();
        for (start, chars) in base64_runs(view) {
            // At a cut, a run that reaches the end may go on past it
            // (bn-3ds12): decoded however short.
            let open = self.cut && start >= open_from;
            if chars.len() < self.min_run && !(open && chars.len() >= 2) {
                continue;
            }
            let places = if self.maps {
                base64_places(view, start, chars.len())
            } else {
                Vec::new()
            };
            for first in 0..chars.len().min(4) {
                let decoded = b64_lenient(&chars[first..]);
                if !self.charge(decoded.len()) {
                    return;
                }
                let map = if self.maps && self.tight {
                    b64_map_tight(&places[first..], decoded.len())
                } else if self.maps {
                    b64_map(&places[first..], decoded.len())
                } else {
                    Map::new()
                };
                out.push(Decoded {
                    bytes: decoded,
                    map,
                    base64: true,
                });
            }
        }
    }
}

/// One window [`each_token`] met.
pub(crate) struct Hit<'a> {
    /// The window's text: a token's, when [`Hit::seen`] is a token or a
    /// refusal.
    pub text: &'a str,
    /// What the shared reader made of it ([`jwt::scan`]).
    pub seen: Seen,
    /// The decoding steps that reached it: 0, as written.
    pub depth: usize,
    /// The bytes of `text` that hold it: the window as written, or
    /// behind an encoding every byte the decoders read for its characters
    /// (a percent escape whole, a JSON escape whole, base64 by whole
    /// groups of four characters).
    pub span: std::ops::Range<usize>,
}

/// Every window of every view of `text` the search reads ([`Walk`]), in
/// the order the walk meets them: [`jwt::scan`]'s windows (each token the
/// decoder accepts or refuses for its JSON, and the ones longer than
/// `max_text` or that are no token), as a [`Hit`] with the exact bytes of
/// `text` that hold it. The one listing of tokens behind an encoding:
/// [`find`], `flows show`'s header listing (`jwt::find_in_headers`) and
/// `t.util.jwt.find` (`jwt::find`). A token's own text is not decoded
/// further: a token nested in another's claims is that token's content,
/// shown with it, not a token of the flow. The same copy reached by two
/// paths of decoding may be met twice, with the same span and text: a
/// caller that counts copies keeps one per span and text. `spent` is the
/// decoded bytes charged so far against [`MAX_DECODED`] (one budget per
/// message); the gap, if a part could not be read whole.
pub(crate) fn each_token(
    text: &[u8],
    spent: &mut usize,
    max_text: usize,
    mut visit: impl FnMut(Hit<'_>) -> ControlFlow<()>,
) -> Option<Gap> {
    let mut walk = Walk::new(SHORTEST_TOKEN);
    walk.maps = true;
    walk.spent = *spent;
    walk.run(
        vec![(String::new(), text.to_vec())],
        |_, view, depth, map, _| {
            let mut tokens = Vec::new();
            let flow = jwt::scan(view, max_text, |start, text, seen| {
                let window = start..start + text.len();
                if matches!(seen, Seen::Token(_) | Seen::Refused(_)) {
                    tokens.push(window.clone());
                }
                visit(Hit {
                    text,
                    seen,
                    depth,
                    span: source(map, window),
                })
            });
            match flow {
                ControlFlow::Break(()) => Visit::Stop,
                ControlFlow::Continue(()) if tokens.is_empty() => Visit::Go,
                ControlFlow::Continue(()) => Visit::Without(tokens),
            }
        },
    );
    *spent = walk.spent;
    walk.gap
}

/// Every view the one search reads of each of `roots` ([`Walk`]: each as it
/// is, then percent, JSON strings wherever they stand and base64 of either
/// alphabet, composed to [`MAX_DECODE_DEPTH`] steps), for the cut rule of a
/// body that is not whole (`crate::redact::cut`, bn-3ds12). The texts end
/// at a cut, so what is open at their end is read too ([`Walk::cut`]).
///
/// `visit(root, view, base64, at)` gets the index of the root a view was
/// decoded from, the view, whether base64 is on its path, and `at`, which
/// gives the place in that root where the codecs read byte `k` of the view
/// from (its first byte); it says whether to go on. False when the walk could not read every view (a gap, or the
/// visit stopped it): the caller fails closed.
pub(crate) fn cut_views(
    roots: Vec<Vec<u8>>,
    mut visit: impl FnMut(usize, &[u8], bool, &dyn Fn(usize) -> usize) -> bool,
) -> bool {
    let total: usize = roots.iter().map(Vec::len).sum();
    let mut walk = Walk::new(SHORTEST_TOKEN);
    walk.maps = true;
    walk.cut = true;
    walk.cap = MAX_DECODED.max(total.saturating_mul(4));
    let roots = roots
        .into_iter()
        .enumerate()
        .map(|(n, bytes)| (n.to_string(), bytes))
        .collect();
    let mut stopped = false;
    walk.run(roots, |place, view, _, map, base64| {
        let root = place.parse().unwrap_or(0);
        let at = |k: usize| map.map_or(k, |m| back(m[k].0));
        if visit(root, view, base64, &at) {
            Visit::Go
        } else {
            stopped = true;
            Visit::Stop
        }
    });
    !stopped && walk.gap.is_none()
}

/// The bytes a codec of [`left_in`]'s set reads past inside a run.
///
/// ASCII white space and vertical tab: tab, line feed, vertical tab, form
/// feed, carriage return, space. Base64 skips them inside a run (MIME line
/// breaks), JSON's own white space is among them, and percent-decoding
/// never splits at them (`splits_percent`). The one list (review
/// cr-1z5kn3, th-2jh2o9): a byte one codec joins across and another
/// splits at would let a copy through.
const fn skipped_inside_run(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ')
}

/// Where percent-decoding splits a field into runs: an ASCII control byte
/// or DEL that no codec reads past (`skipped_inside_run`).
const fn splits_percent(b: u8) -> bool {
    (b < 0x20 || b == 0x7f) && !skipped_inside_run(b)
}

/// A character of the base64 or base64url alphabet.
const fn base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

/// The base64 runs of `view`: each maximal stretch of alphabet characters
/// and the bytes `skipped_inside_run` takes between them, as its alphabet
/// characters alone, with the place in `view` of its first one. Anything
/// else ends a run (`=` padding too).
fn base64_runs(view: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut runs = Vec::new();
    let mut i = 0;
    while i < view.len() {
        if !base64_char(view[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut chars: Vec<u8> = Vec::new();
        while i < view.len() {
            let b = view[i];
            if base64_char(b) {
                chars.push(b);
            } else if !skipped_inside_run(b) {
                break;
            }
            i += 1;
        }
        runs.push((start, chars));
    }
    runs
}

/// The place in `view` of each alphabet character of the base64 run that
/// starts at `start` ([`base64_runs`]), `count` of them.
fn base64_places(view: &[u8], start: usize, count: usize) -> Vec<u32> {
    (start..view.len())
        .filter(|&i| base64_char(view[i]))
        .take(count)
        .map(offset)
        .collect()
}

/// The [`Map`] of `len` bytes [`b64_lenient`] made from characters at
/// `places`: byte `k` is in the quantum of characters `4 * (k / 3)` to
/// `4 * (k / 3) + 3` (the last one may be shorter), and comes from all of
/// them, from the first one's place to just past the last one's.
fn b64_map(places: &[u32], len: usize) -> Map {
    (0..len)
        .map(|k| {
            let first = 4 * (k / 3);
            let last = (first + 3).min(places.len() - 1);
            (places[first], places[last] + 1)
        })
        .collect()
}

/// The [`Map`] of `len` bytes [`b64_lenient`] made from characters at
/// `places`, each byte from the characters that hold its bits: byte `k`
/// (`r = k % 3` in its group) from characters `4 * (k / 3) + r` and the
/// one after it, from the first one's place to just past the second's.
fn b64_map_tight(places: &[u32], len: usize) -> Map {
    (0..len)
        .map(|k| {
            let first = 4 * (k / 3) + k % 3;
            let last = (first + 1).min(places.len() - 1);
            (places[first], places[last] + 1)
        })
        .collect()
}

/// `span` (the text between two quotes) as a JSON string reads it: `\n`,
/// `\"`, `\/`, `\uXXXX` (a surrogate pair as one character, a lone one as
/// U+FFFD) and the rest of the escapes of RFC 8259; any other escaped
/// character is the character, and a `\u` not followed by four hex digits
/// stays as it is. Lenient on purpose: the strictest reader of a text is not
/// the only reader, so what a looser one would read is read too.
fn json_unescape(span: &[u8], at: usize, mut map: Option<&mut Map>) -> Vec<u8> {
    fn hex4(bytes: &[u8]) -> Option<u32> {
        let digits = bytes.first_chunk::<4>()?;
        digits
            .iter()
            .try_fold(0u32, |acc, &d| Some(acc << 4 | char::from(d).to_digit(16)?))
    }
    let mut out = Vec::with_capacity(span.len());
    let mut i = 0;
    while i < span.len() {
        let from = i;
        let made = out.len();
        let b = span[i];
        if b != b'\\' || i + 1 == span.len() {
            out.push(b);
            i += 1;
        } else {
            let escaped = span[i + 1];
            i += 2;
            match escaped {
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'u' => match hex4(&span[i..]) {
                    Some(mut unit) => {
                        i += 4;
                        if (0xD800..0xDC00).contains(&unit)
                            && span[i..].starts_with(b"\\u")
                            && let Some(low) = hex4(&span[i + 2..])
                            && (0xDC00..0xE000).contains(&low)
                        {
                            unit = 0x1_0000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                            i += 6;
                        }
                        let c = char::from_u32(unit).unwrap_or('\u{FFFD}');
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    None => out.extend_from_slice(b"\\u"),
                },
                other => out.push(other),
            }
        }
        // Each byte made comes from the whole escape (or byte) read.
        if let Some(map) = map.as_deref_mut() {
            let range = (offset(at + from), offset(at + i));
            map.extend(std::iter::repeat_n(range, out.len() - made));
        }
    }
    out
}

/// The six bits of a base64 character, either alphabet.
const fn b64_value(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        _ => 63,
    }
}

/// Base64 characters of either alphabet as bytes, from the first: each
/// whole group of four, then a last group of two or three. No padding is
/// given (a run ends before it).
fn b64_lenient(chars: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(chars.len() / 4 * 3 + 2);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in chars {
        acc = (acc << 6) | u32::from(b64_value(b));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// Whether `needle` occurs in `hay`.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && memchr::memmem::find(hay, needle).is_some()
}

/// Most places in one header segment [`token_windows`] tries as the start
/// of a header; past it the window counts as a token (fail closed).
const MAX_HEADER_STARTS: usize = 64;

/// Whether `bytes` holds a token's shape anywhere ([`token_windows`]).
///
/// What [`Look::any`] looks for in each text [`Deep`] reaches.
fn token_shaped(bytes: &[u8]) -> bool {
    token_windows(bytes, |_| ControlFlow::Break(())).is_break()
}

/// Each token shape of `bytes`, wherever its edges are: in a run of token
/// characters, a segment between two dots that opens a JSON object (the
/// claims), and before the first dot a segment, or the end of one, that
/// opens a JSON object too (the header) ([`opens_json_object`]: decoded as
/// far as it goes, the first byte after JSON white space is `{`). The
/// signature is not read: anything may follow. `visit` gets the range from
/// the header's first character to the end of the signature (the next dot,
/// or the end of the run).
///
/// Looser than the decoder ([`jwt::scan`]) on purpose. A token met in a
/// decoded text has the bytes around it glued to it (base64 decoded from
/// where the run starts, a word before it, junk after it), and a window of
/// three whole segments would read that as no token; and a token cut short,
/// or with JSON the decoder refuses or cannot parse, is still a token's
/// text. Every window [`jwt::scan`] meets is one, and so is every text the
/// record redactor's old `eyJ` pattern masked (two segments that start
/// `eyJ`, the base64 of `{"`; bn-1d8ix).
fn token_windows(
    bytes: &[u8],
    mut visit: impl FnMut(std::ops::Range<usize>) -> ControlFlow<()>,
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
        let run = &bytes[start..i];
        let dots: Vec<usize> = memchr::memchr_iter(b'.', run).collect();
        for (n, pair) in dots.windows(2).enumerate() {
            let (header_end, claims_end) = (pair[0], pair[1]);
            if !opens_json_object(&run[header_end + 1..claims_end]) {
                continue;
            }
            let from = n.checked_sub(1).map_or(0, |p| dots[p] + 1);
            let end = start + dots.get(n + 2).copied().unwrap_or(run.len());
            let header = &run[from..header_end];
            let mut tried = 0;
            for k in (0..header.len()).filter(|&k| opens_object(header[k])) {
                tried += 1;
                if tried > MAX_HEADER_STARTS {
                    visit(start + from..end)?;
                    break;
                }
                if opens_json_object(&header[k..]) {
                    visit(start + from + k..end)?;
                    break;
                }
            }
        }
    }
    ControlFlow::Continue(())
}

/// Whether a base64url segment opens a JSON object: decoded as far as it
/// goes (to its first character that is not base64url, `=` padding
/// included), it starts as an object does: `{`, then a key's `"` or the
/// `}` of an empty one, with JSON white space before and between. It reads
/// only that far, so a segment cut short after that, or one whose JSON
/// does not parse, opens one too; a word such as `example`, whose first
/// two characters decode to `{` alone, does not.
fn opens_json_object(segment: &[u8]) -> bool {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut opened = false;
    for &c in segment {
        if !is_b64url(c) {
            return false;
        }
        acc = (acc << 6) | u32::from(b64_value(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = (acc >> bits) & 0xff;
            acc &= (1 << bits) - 1;
            match (byte, opened) {
                (0x20 | 0x09 | 0x0a | 0x0d, _) => {}
                (0x7b, false) => opened = true,
                (0x22 | 0x7d, true) => return true,
                _ => return false,
            }
        }
    }
    false
}

/// Whether a base64url character can start a segment that decodes to a
/// JSON object: its six bits are the top six of `{` or of JSON white space
/// (`e` for `{`, `I` for a space, `C` for a tab or a line feed, `D` for a
/// carriage return).
const fn opens_object(c: u8) -> bool {
    matches!(c, b'e' | b'I' | b'C' | b'D')
}

/// Whether a base64url segment could still open a JSON object as more of
/// it comes ([`opens_json_object`] of the segment and anything after it):
/// it opens one, or what it decodes to so far starts as one may (JSON white
/// space, `{`, white space again) with nothing that rules it out.
///
/// It reads at most [`COULD_OPEN_READ`] characters; a segment still
/// undecided there could (the safe side), so the cost of a start is fixed.
fn could_open_json_object(segment: &[u8]) -> bool {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut opened = false;
    for &c in segment.iter().take(COULD_OPEN_READ) {
        if !is_b64url(c) {
            return false;
        }
        acc = (acc << 6) | u32::from(b64_value(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = (acc >> bits) & 0xff;
            acc &= (1 << bits) - 1;
            match (byte, opened) {
                (0x20 | 0x09 | 0x0a | 0x0d, _) => {}
                (0x7b, false) => opened = true,
                (0x22 | 0x7d, true) => return true,
                _ => return false,
            }
        }
    }
    // The bits held back are the top of the next byte: they may make any.
    true
}

/// The earliest place in `view` from which a token shape ([`token_windows`])
/// could still be completed by bytes after its end (the cut rule of a body
/// that is not whole, `crate::redact::cut`, bn-3ds12): in the trailing run
/// of token characters, a header start ([`opens_object`]) whose segment
/// could still open a JSON object, and the segment after its dot too when
/// there is one. A token shape whose window the view holds whole, or that
/// cannot be one, is not live.
pub(crate) fn token_could_start(view: &[u8]) -> Option<usize> {
    let run = view.iter().rev().take_while(|&&b| in_token(b)).count();
    let mut start = view.len() - run;
    // One segment at a time: each header start in it, against the segment
    // after its dot (read once), if there is one.
    while start < view.len() {
        let dot = memchr::memchr(b'.', &view[start..]).map_or(view.len(), |d| start + d);
        let claims = (dot < view.len()).then(|| {
            let after = &view[dot + 1..];
            let end = memchr::memchr(b'.', after).unwrap_or(after.len());
            could_open_json_object(&after[..end])
        });
        if claims != Some(false) {
            for p in start..dot {
                if !opens_object(view[p]) {
                    continue;
                }
                // Past the work, a start counts as live (fail closed).
                if !crate::redact::work::charge(COULD_OPEN_READ)
                    || could_open_json_object(&view[p..dot])
                {
                    return Some(p);
                }
            }
        }
        start = dot + 1;
    }
    None
}

/// The most characters [`could_open_json_object`] reads of a segment.
const COULD_OPEN_READ: usize = 64;

/// What output shows in place of a part of a field that holds a token.
pub const TOKEN_SHOWN: &str = "(token)";

/// What output shows for a field that holds a token [`withhold_text`]
/// cannot cut out by its parts.
pub const FIELD_WITHHELD: &str = "(withheld: holds a token)";

/// Whether `bytes` holds a token (or a window the decoder refuses for its
/// JSON) in any view the search of [`left_in`] reaches ([`Deep`]: percent,
/// JSON strings wherever they stand, base64 of either alphabet, composed to
/// [`MAX_DECODE_DEPTH`] steps), wherever its edges are ([`token_shaped`]).
/// A text the search cannot read whole counts as holding one: fail closed.
fn holds_token(bytes: &[u8]) -> bool {
    Deep::any().holds(bytes)
}

/// Whether a byte ends a part of a field ([`token_spans`]): ASCII white
/// space, `/ ? & ; = # ,`, a quote and a backslash, so a path segment, a
/// query value, a word or a quoted string goes whole, and a part never
/// holds a quote or a backslash (a redacted JSON string stays one).
const fn splits_part(b: u8) -> bool {
    skipped_inside_run(b)
        || matches!(
            b,
            b'/' | b'?' | b'&' | b';' | b'=' | b'#' | b',' | b'"' | b'\'' | b'\\'
        )
}

/// Whether a byte ends a coarse part ([`token_spans`]): as
/// [`splits_part`], but `/ ? = #` stay inside, so a base64 text in the
/// standard alphabet (`+`, `/`, `=` padding) goes whole.
const fn splits_coarse(b: u8) -> bool {
    skipped_inside_run(b) || matches!(b, b'&' | b';' | b',' | b'"' | b'\'' | b'\\')
}

/// Most tokens [`Judge::learn`] maps in one text.
///
/// Every view counts, once a source range. Past it the text is withheld
/// whole (fail closed), so the ranges, the needles and the work on them
/// stay bounded (review th-draq4t).
pub const MAX_MAPPED_TOKENS: usize = 4096;

/// The judge of the one map back ([`token_spans`]) and of what is shown
/// after it: any token, each of `known` and its signature on its own
/// ([`Deep::shown`]), within `cap` decoded bytes; and, once
/// [`Judge::learn`] has read the text, the signature of each token met in
/// it. Every call is charged to the redaction's work meter
/// ([`crate::redact::work`]): [`withhold_text`] runs under a meter of its
/// own, the record redactor under its entry's.
pub(crate) struct Judge<'a> {
    known: &'a [&'a str],
    cap: usize,
    /// The range of the text each token [`Judge::learn`] met behind a
    /// decoding step was decoded from, its signature included.
    sources: Vec<std::ops::Range<usize>>,
    /// The first [`crate::token::attack::MIN_PART`] characters of the
    /// signature of each token [`Judge::learn`] met, as one automaton,
    /// built once per text.
    learned: Option<aho_corasick::AhoCorasick>,
}

impl<'a> Judge<'a> {
    const fn new(known: &'a [&'a str], cap: usize) -> Self {
        Self {
            known,
            cap,
            sources: Vec::new(),
            learned: None,
        }
    }

    /// Whether `bytes` holds what the judge looks for in any view, or has
    /// a part the search cannot read whole, or the work meter ran out
    /// (fail closed).
    pub(crate) fn holds(&self, bytes: &[u8]) -> bool {
        if !crate::redact::work::charge(crate::redact::work::SCAN + bytes.len()) {
            return true;
        }
        Deep::shown(self.known)
            .capped(self.cap)
            .and_learned(self.learned.as_ref())
            .holds(bytes)
    }

    /// Maps every token shape ([`token_windows`]) in every view of `text`
    /// ([`Walk`]) to the bytes of `text` it was decoded from (bn-1e7gs).
    /// A token's shape needs its header and claims, never its signature,
    /// so a split inside an encoded run (a MIME line break after the
    /// second dot, a `/` of the standard alphabet, an escape) leaves a
    /// part that holds the signature alone, which is no shape: a search
    /// for shapes would hide the first part and show that one, whatever
    /// the signature's length. The window runs from the header to the end
    /// of the signature, and its source is every byte any codec read for
    /// any byte of it, from the first to the last ([`source`]; a base64
    /// byte by the characters that hold its bits, [`b64_map_tight`]), so a
    /// part that holds a bit of the signature is in it: [`token_spans`]
    /// hides it, of any length, one byte included. A token as written
    /// needs no map: its window holds no byte a part splits at but `=`
    /// padding, so its part, or its coarse part, holds it whole, signature
    /// included, and the levels of [`token_spans`] hide that.
    ///
    /// The second net: the first `MIN_PART` characters of each signature
    /// at least that long, as needles of the judge, so a copy of the
    /// signature elsewhere in the text, in any view, is found too. A
    /// shorter signature is no needle (it would match too much); the map
    /// covers it where it stands.
    ///
    /// False, and the caller withholds the whole text, when the walk could
    /// not read every view, met more than [`MAX_MAPPED_TOKENS`] tokens, or
    /// ran out of work (each view's scan is charged).
    fn learn(&mut self, text: &[u8]) -> bool {
        let min = crate::token::attack::MIN_PART;
        let mut walk = Walk::new(SHORTEST_TOKEN);
        walk.cap = self.cap;
        walk.maps = true;
        walk.tight = true;
        let mut sources = std::collections::HashSet::new();
        let mut needles = std::collections::HashSet::new();
        let mut ok = true;
        walk.run(
            vec![(String::new(), text.to_vec())],
            |_, view, depth, map, _| {
                if !crate::redact::work::charge(crate::redact::work::SCAN + view.len()) {
                    ok = false;
                    return Visit::Stop;
                }
                let flow = token_windows(view, |window| {
                    // The window runs from the header to the end of the
                    // signature: two dots, the signature after the second.
                    if let Some(signature) = view[window.clone()].splitn(3, |&b| b == b'.').nth(2)
                        && signature.len() >= min
                    {
                        needles.insert(signature[..min].to_vec());
                    }
                    // A token as written (no decoding step) is mapped too, to
                    // count it; its range is not widened ([`token_spans`]).
                    sources.insert((source(map, window), depth > 0));
                    if sources.len() > MAX_MAPPED_TOKENS {
                        return ControlFlow::Break(());
                    }
                    ControlFlow::Continue(())
                });
                if flow.is_break() {
                    ok = false;
                    return Visit::Stop;
                }
                Visit::Go
            },
        );
        if !ok || walk.gap.is_some() {
            return false;
        }
        let mut sources: Vec<_> = sources
            .into_iter()
            .filter_map(|(range, decoded)| decoded.then_some(range))
            .collect();
        sources.sort_unstable_by_key(|r| (r.start, r.end));
        self.sources = sources;
        if !needles.is_empty() {
            let Ok(ac) = aho_corasick::AhoCorasick::new(needles) else {
                return false;
            };
            self.learned = Some(ac);
        }
        true
    }
}

/// The one map back from "this text holds a token in some view" to the
/// bytes to hide: decode, judge, map back (bn-1d8ix). `judge` is the
/// judge ([`Deep`]); when the text holds a token, it first maps each token
/// in any view to the bytes it was decoded from ([`Judge::learn`]), so a
/// part that holds a token's signature alone, cut from its header and
/// claims by a split, is hidden with them, and what is shown is judged
/// with the signatures learned too (bn-1e7gs). Without a token, no range.
/// Otherwise, with `windows`, first each token shape as written
/// ([`token_windows`]); then each token's source bytes, widened to whole
/// parts at its ends ([`splits_part`]); then, while the
/// text with what is hidden so far blanked out still holds one, each part
/// that holds one ([`splits_part`]), then the inside of each quoted string
/// that holds one with its quotes (`quoted`: a token behind JSON escapes),
/// then each coarse part ([`splits_coarse`]). A part is hidden whole or not
/// at all: never a decoded remainder, and a token inside a base64 blob
/// takes the whole part with it. No range holds a quote or a backslash
/// that is not inside it whole. `None` when a token is still found after
/// that (one written across a split): the caller hides the whole text,
/// failing closed. The caller still judges what it shows (a mask text
/// joined to the bytes around it is read again).
fn token_spans(
    text: &[u8],
    judge: &mut Judge<'_>,
    windows: bool,
) -> Option<Vec<std::ops::Range<usize>>> {
    if !judge.holds(text) {
        return Some(Vec::new());
    }
    if !judge.learn(text) {
        return None;
    }
    let holds = |bytes: &[u8]| judge.holds(bytes);
    let mut spans = Vec::new();
    if windows {
        let _ = token_windows(text, |range| {
            spans.push(range);
            ControlFlow::Continue(())
        });
    }
    // Each token met in any view, by the bytes it was decoded from
    // ([`Judge::learn`]), widened at its two ends to whole parts: the
    // parts it starts and ends in go whole, every byte between with them.
    let splits: Vec<usize> = (0..text.len()).filter(|&i| splits_part(text[i])).collect();
    for range in &judge.sources {
        if range.is_empty() {
            continue;
        }
        // After the last split before the range, to the first split at or
        // after its end.
        let before = splits.partition_point(|&s| s < range.start);
        let start = before.checked_sub(1).map_or(0, |i| splits[i] + 1);
        let after = splits.partition_point(|&s| s < range.end);
        let end = splits.get(after).copied().unwrap_or(text.len());
        spans.push(start..end);
    }
    for level in [Level::Parts, Level::Quoted, Level::Coarse] {
        let blank = blanked(text, &spans);
        if !holds(&blank) {
            return Some(spans);
        }
        match level {
            Level::Quoted => {
                for (open, close) in quoted(&blank) {
                    if open + 1 < close && holds(&blank[open..=close]) {
                        spans.push(open + 1..close);
                    }
                }
            }
            Level::Parts | Level::Coarse => {
                let split = if matches!(level, Level::Parts) {
                    splits_part
                } else {
                    splits_coarse
                };
                let mut from = 0;
                for end in (0..=blank.len()).filter(|&i| i == blank.len() || split(blank[i])) {
                    if from < end && holds(&blank[from..end]) {
                        spans.push(from..end);
                    }
                    from = end + 1;
                }
            }
        }
    }
    (!holds(&blanked(text, &spans))).then_some(spans)
}

/// The levels of [`token_spans`], in order.
#[derive(Clone, Copy)]
enum Level {
    Parts,
    Quoted,
    Coarse,
}

/// The quoted strings of `text` as a JSON lexer reads them: a quote opens
/// one, inside it a backslash escapes the next byte, a quote closes it.
/// Each as the places of its two quotes.
fn quoted(text: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut open = None;
    let mut i = 0;
    while i < text.len() {
        match (text[i], open) {
            (b'\\', Some(_)) => i += 1,
            (b'"', Some(from)) => {
                out.push((from, i));
                open = None;
            }
            (b'"', None) => open = Some(i),
            _ => {}
        }
        i += 1;
    }
    out
}

/// `text` with each range of `spans` blanked out: `!`, a byte no codec of
/// the search reads and no token holds.
fn blanked(text: &[u8], spans: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut out = text.to_vec();
    for span in spans {
        out[span.clone()].fill(b'!');
    }
    out
}

/// `text` with each range of `spans` (merged where they overlap or touch)
/// replaced by `mask`.
pub(crate) fn masked(text: &[u8], spans: &[std::ops::Range<usize>], mask: &[u8]) -> Vec<u8> {
    let mut spans = spans.to_vec();
    spans.sort_by_key(|s| s.start);
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    let mut i = 0;
    while i < spans.len() {
        let (start, mut end) = (spans[i].start, spans[i].end);
        while i + 1 < spans.len() && spans[i + 1].start <= end {
            i += 1;
            end = end.max(spans[i].end);
        }
        if start >= at {
            out.extend_from_slice(&text[at..start]);
            out.extend_from_slice(mask);
            at = end;
        } else if end > at {
            at = end;
        }
        i += 1;
    }
    out.extend_from_slice(&text[at..]);
    out
}

/// The record redactor's ranges to mask in `text` ([`token_spans`], token
/// shapes as written first), and the judge to read the masked text with
/// (`crate::redact`, bn-1d8ix): whether a text holds a token in any view
/// [`Deep`] reads, or the signature of one met in `text` ([`Judge::learn`]),
/// failing closed. The decoded bytes may reach four times `text`'s length,
/// at least [`MAX_DECODED`] (a text written out can be longer than a body
/// searched here), and are charged to the redaction's work meter. `None`
/// to mask it whole.
pub(crate) fn record_spans(text: &[u8]) -> Option<(Vec<std::ops::Range<usize>>, Judge<'static>)> {
    let mut judge = Judge::new(&[], MAX_DECODED.max(text.len().saturating_mul(4)));
    let spans = token_spans(text, &mut judge, true)?;
    Some((spans, judge))
}

/// A field from the wire or the command line as output may show it.
///
/// A path, a URL, a method, a location: every part of it in which the
/// token search finds a token, in any view it reads (the views of
/// [`left_in`]: a path segment with `%2E` for its dots, a token in base64
/// or behind a JSON escape, and those composed), is [`TOKEN_SHOWN`]. So is
/// every part that holds one of `known` (the chosen token, from the command
/// that shows the field), or its signature on its own, in any of those
/// views ([`Deep::shown`]): a copy of the signature alone is not a token's
/// shape, so only a search that knows the token finds it. A part is shown
/// as written or not at all: never a decoded remainder, and a token inside
/// a base64 blob takes the whole part with it ([`token_spans`], the one
/// map back).
///
/// Parts are split at `/ ? & ; = # ,`, quotes, a backslash and white
/// space, so a path segment or a query value goes whole; then, for what is
/// still found, at quotes, a backslash, white space and `& ; ,` alone. When
/// a token is still found after that (one written across a split), the
/// whole field is [`FIELD_WITHHELD`]: fail closed. A part that holds a
/// bit of a found token's signature goes with the token, whatever the
/// signature's length (bn-1e7gs, [`Judge::learn`]). Past
/// [`MAX_MAPPED_TOKENS`] tokens, or past the work meter of the field's
/// length ([`crate::redact::work`]), the whole field is withheld too. The
/// one withholding function of `token attack`'s output (bn-1hvi review
/// cr-1z5my4).
#[must_use]
pub fn withhold_text(text: &str, known: &[&str]) -> String {
    // One work meter for the whole field (review th-draq4t): past it, the
    // field is withheld whole.
    crate::redact::work::metered(text.len(), || withhold_text_metered(text, known))
        .unwrap_or_else(|| FIELD_WITHHELD.to_owned())
}

/// [`withhold_text`] under its meter.
fn withhold_text_metered(text: &str, known: &[&str]) -> String {
    let mut judge = Judge::new(known, MAX_DECODED);
    let Some(spans) = token_spans(text.as_bytes(), &mut judge, false) else {
        return FIELD_WITHHELD.to_owned();
    };
    if spans.is_empty() {
        return text.to_owned();
    }
    let out = masked(text.as_bytes(), &spans, TOKEN_SHOWN.as_bytes());
    if judge.holds(&out) {
        return FIELD_WITHHELD.to_owned();
    }
    // Every range ends at an ASCII byte or the end, so the text stays UTF-8.
    String::from_utf8(out).unwrap_or_else(|_| FIELD_WITHHELD.to_owned())
}

/// Why no one token was picked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectError {
    /// The search passed a cap ([`Gap::TooMany`]), so some token of the flow
    /// is not in the list to withhold: nothing is taken, `--occurrence`
    /// or not.
    TooMany {
        /// How many were found before the cap.
        count: usize,
    },
    /// The search was complete and found no token.
    None,
    /// The search was not complete ([`Found::gaps`]) and no `--occurrence`
    /// was given: a token may be missing, so none is taken.
    Incomplete {
        /// How many were found.
        count: usize,
    },
    /// Two or more different tokens and no `--occurrence`.
    Ambiguous {
        /// How many were found.
        count: usize,
    },
    /// `--occurrence` past the end (or 0).
    OutOfRange {
        /// The number given.
        given: u32,
        /// How many were found.
        count: usize,
    },
}

/// The token `occurrence` names, or the only one (see the module docs).
///
/// # Errors
///
/// [`SelectError`].
pub fn pick(found: &Found, occurrence: Option<u32>) -> Result<&Occurrence, SelectError> {
    let all = &found.occurrences;
    // Fail closed: the texts to withhold ([`Found::other_texts`]) stop at the
    // cap, so a token past it would show in a chosen token's fields.
    if found.stopped() {
        return Err(SelectError::TooMany { count: all.len() });
    }
    let Some(given) = occurrence else {
        if !found.complete() {
            return Err(SelectError::Incomplete { count: all.len() });
        }
        return match all.as_slice() {
            [] => Err(SelectError::None),
            [first, rest @ ..] if rest.iter().all(|o| o.text == first.text) => Ok(first),
            _ => Err(SelectError::Ambiguous { count: all.len() }),
        };
    };
    let nth = usize::try_from(given)
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| all.get(i));
    match nth {
        Some(one) => Ok(one),
        None if all.is_empty() => Err(SelectError::None),
        None => Err(SelectError::OutOfRange {
            given,
            count: all.len(),
        }),
    }
}

/// The JSON key a string value starting at `start` belongs to:
/// `"key": "<token>`.
fn json_key(bytes: &[u8], start: usize) -> Option<&[u8]> {
    let mut i = start.checked_sub(1)?;
    if bytes[i] != b'"' {
        return None;
    }
    let skip_space = |mut i: usize| {
        while i > 0 && bytes[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
        i
    };
    i = skip_space(i);
    i = i.checked_sub(1)?;
    if bytes[i] != b':' {
        return None;
    }
    i = skip_space(i);
    i = i.checked_sub(1)?;
    if bytes[i] != b'"' {
        return None;
    }
    let close = i;
    let floor = close.saturating_sub(MAX_LOOKBACK);
    let open = (floor..close).rev().find(|&j| bytes[j] == b'"')?;
    let key = &bytes[open + 1..close];
    (!key.is_empty()).then_some(key)
}

/// The name of a `name=<token>` pair (query, form or cookie text).
fn form_name(bytes: &[u8], start: usize) -> Option<&[u8]> {
    let eq = start.checked_sub(1)?;
    if bytes[eq] != b'=' {
        return None;
    }
    let floor = eq.saturating_sub(MAX_LOOKBACK);
    let begin = (floor..eq)
        .rev()
        .find(|&j| {
            matches!(bytes[j], b'&' | b'?' | b';' | b',' | b'"' | b'\'')
                || bytes[j].is_ascii_whitespace()
        })
        .map_or(floor, |j| j + 1);
    let name = &bytes[begin..eq];
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::codec_text::b64;
    use crate::token::tests::token;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        let mut h = Headers::default();
        for (n, v) in pairs {
            h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
        }
        h
    }

    fn at(found: &Found) -> Vec<&str> {
        found.occurrences.iter().map(|o| o.at.as_str()).collect()
    }

    fn request<'a>(
        h: &'a Headers,
        target: Option<&'a [u8]>,
        body: Option<&'a [u8]>,
    ) -> Message<'a> {
        Message {
            headers: h,
            target,
            body,
            body_whole: true,
            pending: false,
        }
    }

    thread_local! {
        /// Tokens the scan decoded and accepted, on this thread.
        pub(super) static DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Round 3 (th-3qbymz): the reviewer's body, `e30.e30.cw ` 95,325 times
    /// (about 1 MiB), stops at the 33rd token: incomplete, at most 33
    /// tokens decoded.
    #[test]
    fn a_body_of_one_token_repeated_stops_at_the_cap() {
        let body = "e30.e30.cw ".repeat(95_325);
        assert!(body.len() <= MAX_BODY_SCAN);
        let h = Headers::default();
        DECODED.with(|n| n.set(0));
        let found = find(
            request(&h, None, None),
            Some(request(&h, None, Some(body.as_bytes()))),
        );
        assert_eq!(found.occurrences.len(), MAX_OCCURRENCES);
        assert_eq!(found.gaps(), [Gap::TooMany]);
        assert!(matches!(
            pick(&found, None),
            Err(SelectError::TooMany { count: 32 })
        ));
        assert!(DECODED.with(std::cell::Cell::get) <= MAX_OCCURRENCES + 1);
        // Past the cap nothing more is scanned, in any later field.
        let many: Vec<(String, String)> = (0..40)
            .map(|i| (format!("x-{i}"), "e30.e30.cw".to_owned()))
            .collect();
        let refs: Vec<(&str, &str)> = many.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        let h = headers(&refs);
        DECODED.with(|n| n.set(0));
        let found = find(
            request(&h, Some(b"/?a=e30.e30.dA"), Some(body.as_bytes())),
            None,
        );
        assert_eq!(found.occurrences.len(), MAX_OCCURRENCES);
        assert_eq!(DECODED.with(std::cell::Cell::get), MAX_OCCURRENCES + 1);
    }

    #[test]
    fn every_place_in_a_fixed_order_with_stable_numbers() {
        let a = token(r#"{"alg":"HS256"}"#, r#"{"n":"a"}"#, b"1");
        let b = token(r#"{"alg":"RS256"}"#, r#"{"n":"b"}"#, b"2");
        let c = token(r#"{"alg":"none"}"#, r#"{"n":"c"}"#, b"");
        let req = headers(&[
            ("Authorization", &format!("Bearer {a}")),
            ("Cookie", &format!("x=1; sid={b}")),
        ]);
        let target = format!("/reset/{c}?next=/&access_token={a}");
        let sent_body = format!("grant=1&assertion={b}");
        let res = headers(&[("Set-Cookie", &format!("session={c}; HttpOnly"))]);
        let answer = format!(r#"{{"access_token" : "{a}", "list": ["{b}"], "id_token":"{c}"}}"#);
        let found = find(
            request(&req, Some(target.as_bytes()), Some(sent_body.as_bytes())),
            Some(request(&res, None, Some(answer.as_bytes()))),
        );
        assert_eq!(
            at(&found),
            [
                "request header authorization",
                "request cookie sid",
                "request path",
                "request query access_token",
                "request body field assertion",
                "response set-cookie session",
                // A JSON body's strings in key order.
                "response body json access_token",
                "response body json id_token",
                "response body json list",
            ]
        );
        let numbers: Vec<u32> = found.occurrences.iter().map(|o| o.index).collect();
        assert_eq!(numbers, (1..=9).collect::<Vec<_>>());
        assert_eq!(found.occurrences[2].token.alg(), Some("none"));
        assert!(found.complete());
        // Debug never shows the text.
        let debug = format!("{found:?}");
        assert!(
            !debug.contains(&a) && debug.contains("<redacted>"),
            "{debug}"
        );
    }

    /// Every spelling the decoder accepts is found (review cr-2k9x6g,
    /// th-1ehk6m): padding, percent-encoding, JSON escapes, a header that
    /// starts with white space, a value over the old 8 KiB header cap.
    #[test]
    fn discovery_finds_every_spelling_the_decoder_accepts() {
        let e = |b: &[u8]| b64::encode(b, true, 1 << 20).expect("small");
        let pad = |b: &[u8]| {
            let text = e(b);
            let n = (4 - text.len() % 4) % 4;
            text + &"=".repeat(n)
        };
        let padded = format!(
            "{}.{}.{}",
            pad(br#"{"alg":"HS256"}"#),
            pad(b"{}"),
            pad(b"s")
        );
        assert!(padded.contains("=.") && padded.ends_with("=="));
        assert!(decode(&padded).is_ok());
        let spaced = format!("{}.{}.{}", e(br#"{ "alg":"HS256"}"#), e(b"{}"), e(b"s2"));
        assert!(spaced.starts_with("eyAi"));
        let lead = format!("{}.{}.{}", e(b"\n{}"), e(b"{}"), e(b"s5"));
        assert!(!lead.starts_with("ey"));
        let big = token(
            r#"{"alg":"HS256"}"#,
            &format!(r#"{{"pad":"{}"}}"#, "A".repeat(6200)),
            b"s3",
        );
        assert!(big.len() > 8 * 1024, "past the old 8 KiB header cap");
        let plain = token(r#"{"alg":"HS256"}"#, "{}", b"s4");
        for (place, h, target, body, want) in [
            (
                "padding in a query",
                vec![],
                format!("/?t={padded}"),
                String::new(),
                "request query t",
            ),
            (
                "percent-encoded dots",
                vec![],
                format!("/?t={}", plain.replace('.', "%2E")),
                String::new(),
                "request query t",
            ),
            (
                "JSON escapes",
                vec![],
                "/".to_owned(),
                format!(r#"{{"t":"{}"}}"#, plain.replace('.', "\\u002e")),
                "request body json t",
            ),
            (
                "white space first",
                vec![("X-T", spaced)],
                "/".to_owned(),
                String::new(),
                "request header x-t",
            ),
            (
                "white space before",
                vec![("X-T", lead)],
                "/".to_owned(),
                String::new(),
                "request header x-t",
            ),
            (
                "a large header",
                vec![("Authorization", format!("Bearer {big}"))],
                "/".to_owned(),
                String::new(),
                "request header authorization",
            ),
        ] {
            let pairs: Vec<(&str, &str)> = h.iter().map(|(n, v)| (*n, v.as_str())).collect();
            let hs = headers(&pairs);
            let found = find(
                request(&hs, Some(target.as_bytes()), Some(body.as_bytes())),
                None,
            );
            assert_eq!(at(&found), [want], "{place}");
            assert!(found.complete(), "{place}");
        }
    }

    #[test]
    fn picking_one() {
        let a = token(r#"{"alg":"HS256"}"#, "{}", b"1");
        let b = token(r#"{"alg":"HS256"}"#, "{}", b"2");
        let one = |pairs: &[(&str, &str)]| {
            let h = headers(pairs);
            find(request(&h, None, None), None)
        };
        let none = one(&[("Accept", "*/*")]);
        assert_eq!(pick(&none, None).map(|o| o.index), Err(SelectError::None));
        assert_eq!(
            pick(&none, Some(1)).map(|o| o.index),
            Err(SelectError::None)
        );
        // The same token twice is not ambiguous.
        let same = one(&[("Authorization", &format!("Bearer {a}")), ("X-Token", &a)]);
        assert_eq!(pick(&same, None).map(|o| o.index), Ok(1));
        let two = one(&[("Authorization", &format!("Bearer {a}")), ("X-Token", &b)]);
        assert_eq!(
            pick(&two, None).map(|o| o.index),
            Err(SelectError::Ambiguous { count: 2 })
        );
        assert_eq!(pick(&two, Some(2)).map(|o| o.index), Ok(2));
        for given in [0, 3, u32::MAX] {
            assert_eq!(
                pick(&two, Some(given)).map(|o| o.index),
                Err(SelectError::OutOfRange { given, count: 2 })
            );
        }
    }

    /// One rule (review cr-2k9x6g, th-17uwuf): a search that dropped
    /// anything never picks a token by itself, even when every token it
    /// saw is the same.
    #[test]
    fn an_incomplete_search_never_picks_by_itself() {
        let a = token(r#"{"alg":"HS256"}"#, "{}", b"A");
        let b = token(r#"{"alg":"HS256"}"#, "{}", b"B");
        // 32 headers with A and a 33rd with B.
        let mut pairs: Vec<(String, String)> =
            (0..32).map(|i| (format!("x-{i}"), a.clone())).collect();
        pairs.push(("x-last".to_owned(), b));
        let refs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let h = headers(&refs);
        let found = find(request(&h, None, None), None);
        assert_eq!(found.occurrences.len(), MAX_OCCURRENCES);
        assert_eq!(found.gaps(), [Gap::TooMany]);
        for given in [None, Some(1)] {
            assert_eq!(
                pick(&found, given).map(|o| o.index),
                Err(SelectError::TooMany { count: 32 })
            );
        }
        // A body not read whole, on either side.
        let h = headers(&[("Authorization", &format!("Bearer {a}"))]);
        let cut = Message {
            body_whole: false,
            ..request(&h, None, Some(b"x"))
        };
        for found in [find(cut, None), find(request(&h, None, None), Some(cut))] {
            assert!(!found.complete());
            assert!(matches!(found.gaps(), [Gap::BodyNotWhole(_)]));
            assert!(matches!(
                pick(&found, None),
                Err(SelectError::Incomplete { .. })
            ));
        }
        // A body that starts like JSON and does not parse.
        let found = find(request(&h, None, Some(b"{\"a\": \"\\u00")), None);
        assert_eq!(found.gaps(), [Gap::JsonUnreadable("request")]);
    }

    /// Wire names never carry a token into output (review cr-2k9x6g,
    /// th-2tk66f).
    #[test]
    fn a_wire_name_never_carries_a_token() {
        let a = token(r#"{"alg":"HS256"}"#, "{}", b"A");
        let b = token(r#"{"alg":"HS256"}"#, "{}", b"B");
        assert_eq!(wire_label(a.as_bytes()), WITHHELD);
        assert_eq!(wire_label(b"sid"), "sid");
        assert!(wire_label(&[b'n'; 65]).contains("65 bytes, withheld"));
        let h = headers(&[("Cookie", &format!("{a}={b}"))]);
        let body = format!(r#"{{"{a}": "{b}"}}"#);
        let found = find(
            request(
                &h,
                Some(format!("/?{a}={b}").as_bytes()),
                Some(body.as_bytes()),
            ),
            None,
        );
        // The name is found as a token too, and the value is named
        // without it.
        let texts: Vec<&str> = found.occurrences.iter().map(Occurrence::text).collect();
        assert_eq!(texts, [&a, &b, &a, &b, &a, &b], "{found:?}");
        assert_eq!(
            found.occurrences[1].at,
            format!("request cookie {WITHHELD}")
        );
        for o in &found.occurrences {
            assert!(!o.at.contains(&a) && !o.at.contains("eyJ"), "{}", o.at);
        }
    }

    /// Round 2 (th-17uwuf): a flow still open, or a body not stored yet,
    /// makes the search incomplete.
    #[test]
    fn a_pending_message_makes_the_search_incomplete() {
        let h = headers(&[("Authorization", "Bearer e30.e30.cw")]);
        let open = Message {
            pending: true,
            ..request(&h, None, None)
        };
        for found in [find(open, None), find(request(&h, None, None), Some(open))] {
            assert_eq!(found.gaps(), [Gap::BodyPending]);
            assert!(matches!(
                pick(&found, None),
                Err(SelectError::Incomplete { .. })
            ));
            assert_eq!(pick(&found, Some(1)).map(|o| o.index), Ok(1));
        }
    }

    /// Round 2 (th-1ehk6m): every body is tried as JSON, a bare string
    /// with escaped dots and leading white space too, on either side.
    #[test]
    fn a_body_that_is_a_json_string_is_read_unescaped() {
        let h = headers(&[("Authorization", "Bearer e30.e30.cw")]);
        let none = Headers::default();
        for body in [
            &br#""e30\u002ee30\u002edA""#[..],
            b" \n\t\"e30\\u002ee30\\u002edA\"",
        ] {
            let sent = find(request(&h, None, Some(body)), None);
            let answered = find(
                request(&h, None, None),
                Some(request(&none, None, Some(body))),
            );
            for (found, side) in [(sent, "request"), (answered, "response")] {
                let texts: Vec<&str> = found.occurrences.iter().map(Occurrence::text).collect();
                assert_eq!(texts, ["e30.e30.cw", "e30.e30.dA"], "{side}");
                assert_eq!(found.occurrences[1].at, format!("{side} body json"));
                assert!(found.complete(), "{side}");
                assert_eq!(
                    pick(&found, None).map(|o| o.index),
                    Err(SelectError::Ambiguous { count: 2 })
                );
            }
        }
    }

    /// Round 2 (th-2tk66f): a label is withheld by a plain textual test, so
    /// a token with a base64url character glued to either side never shows.
    #[test]
    fn a_label_with_a_dot_between_base64url_characters_is_withheld() {
        for text in [
            &b"xe30.e30.cw"[..],
            b"e30.e30.cwx",
            b"xe30.e30.cwx",
            b"a.b",
            b"api.example.com",
            b"e30%2Ee30%2Ecw",
            b"e30\\u002ee30",
        ] {
            assert!(withheld(text), "{}", String::from_utf8_lossy(text));
            assert_eq!(wire_label(text), WITHHELD);
        }
        for text in [
            &b"sid"[..],
            b"access_token",
            b"a.",
            b".b",
            b"x-api-key",
            b"v1. 2",
        ] {
            assert!(!withheld(text), "{}", String::from_utf8_lossy(text));
        }
        // The reviewer's input, and a glued character in each named place.
        let h = headers(&[
            ("Authorization", "Bearer e30.e30.cw"),
            ("Cookie", "xe30.e30.cw=e30.e30.dA; e30.e30.cwy=e30.e30.dB"),
        ]);
        let body = br#"{"xe30.e30.cw": "e30.e30.dC", "e30.e30.cwy": "e30.e30.dD"}"#;
        let found = find(
            request(
                &h,
                Some(b"/?xe30.e30.cw=e30.e30.dA&e30.e30.cwy=e30.e30.dB"),
                Some(body),
            ),
            Some(request(
                &Headers::default(),
                None,
                Some(b"xe30.e30.cw=e30.e30.dE&e30.e30.cwy=e30.e30.dF"),
            )),
        );
        // `e30.e30.cwy` is a token too, so it is found as one.
        assert_eq!(found.occurrences.len(), 13, "{found:?}");
        for o in &found.occurrences {
            assert!(!o.at.contains("e30"), "{}", o.at);
        }
        let at = at(&found);
        for place in [
            "request cookie",
            "request query",
            "request body json",
            "response body field",
        ] {
            let want = format!("{place} {WITHHELD}");
            assert_eq!(
                at.iter().filter(|a| **a == want).count(),
                2,
                "{place}: {at:?}"
            );
        }
    }

    /// Round 2 (th-3s60yx): the same token in two cookies, two query or
    /// form fields, or two JSON values is two occurrences; in two views of
    /// one field, one.
    #[test]
    fn occurrences_are_logical_fields() {
        let h = headers(&[("Cookie", "first=e30.e30.cw; second=e30.e30.cw")]);
        let none = Headers::default();
        let found = find(
            request(&h, None, None),
            Some(request(&none, None, Some(b"e30.e30.dA"))),
        );
        assert_eq!(
            at(&found),
            [
                "request cookie first",
                "request cookie second",
                "response body"
            ]
        );
        assert_eq!(
            pick(&found, Some(2)).map(Occurrence::text),
            Ok("e30.e30.cw")
        );
        let found = find(
            request(
                &none,
                Some(b"/?a=e30.e30.cw&b=e30%2Ee30%2Ecw&c=e30.e30.cw"),
                Some(br#"{"x": "e30.e30.cw", "y": ["e30.e30.cw"]}"#),
            ),
            None,
        );
        assert_eq!(
            at(&found),
            [
                "request query a",
                "request query b",
                "request query c",
                "request body json x",
                "request body json y",
            ]
        );
        // One field in two views: one occurrence.
        let found = find(request(&none, Some(b"/?t=e30.e30.cw%20"), None), None);
        assert_eq!(at(&found), ["request query t"]);
    }

    #[test]
    fn a_decoded_object_never_shows_another_token() {
        let a = token(r#"{"alg":"HS256"}"#, "{}", b"A");
        let claims = format!(
            r#"{{"sub":"x","act":"{a}","list":[1,"Bearer {a}"],"{a}":{{"{a}":true}},"n":{{"k":"v"}}}}"#
        );
        let jwt = decode(&token(r#"{"alg":"HS256"}"#, &claims, b"B")).expect("a token");
        let shown = withhold_tokens(&jwt.payload, &[&a]);
        assert!(!shown.to_string().contains(&a), "{shown}");
        assert_eq!(shown["sub"], "x");
        assert_eq!(shown["act"], WITHHELD);
        assert_eq!(shown["list"][1], WITHHELD);
        assert_eq!(shown["n"]["k"], "v");
        assert_eq!(
            shown[format!("{WITHHELD} 1")][format!("{WITHHELD} 1")],
            true
        );
        // Percent-encoded, it is withheld too.
        let encoded = a.replace('.', "%2E");
        let mut map = serde_json::Map::new();
        map.insert("next".to_owned(), Value::from(format!("/cb?t={encoded}")));
        assert_eq!(withhold_tokens(&map, &[&a])["next"], WITHHELD);
    }

    /// Lead ruling before round 3: only another candidate's text is
    /// withheld from the chosen token's claims; URLs, hosts, addresses and
    /// a token nested in its own claims are shown as decoded.
    #[test]
    fn the_chosen_tokens_own_claims_are_shown() {
        let nested = token(r#"{"alg":"HS256"}"#, r#"{"sub":"inner"}"#, b"N");
        let other = token(r#"{"alg":"HS256"}"#, "{}", b"O");
        let claims = format!(
            r#"{{"iss":"https://auth.example.com/","aud":"api.example.com","email":"alice@example.com","act":"{nested}","q":"a%2Eb"}}"#
        );
        let jwt = decode(&token(r#"{"alg":"HS256"}"#, &claims, b"C")).expect("a token");
        for others in [&[][..], &[other.as_str()][..]] {
            let shown = withhold_tokens(&jwt.payload, others);
            assert_eq!(shown, Value::Object(jwt.payload.clone()), "{others:?}");
        }
    }

    #[test]
    fn only_known_algs_are_shown() {
        let a = token(r#"{"alg":"HS256"}"#, "{}", b"A");
        let b = token(&format!(r#"{{"alg":"{a}"}}"#), "{}", b"B");
        let c = token(r#"{"typ":"JWT"}"#, "{}", b"C");
        let label = |t: &str| alg_label(&decode(t).expect("a token"));
        assert_eq!(label(&a), Some("HS256"));
        assert_eq!(label(&b), Some("other"));
        assert_eq!(label(&c), None);
        assert_eq!(
            label(&token(r#"{"alg":"hs256"}"#, "{}", b"")),
            Some("other")
        );
    }

    /// bn-7tob: a token the decoder refuses for a duplicate key is neither
    /// an occurrence nor silently gone: the search says it is incomplete,
    /// and why, in every place a token is looked for.
    #[test]
    fn a_token_with_a_duplicate_key_is_reported_not_dropped() {
        let good = token(r#"{"alg":"HS256"}"#, r#"{"n":"good"}"#, b"1");
        let bad = [
            token(r#"{"alg":"HS256","b64":false,"b64":true}"#, "{}", b"1"),
            token(r#"{"alg":"HS256","crit":["x"],"crit":[]}"#, "{}", b"1"),
            token(r#"{"alg":"none","alg":"HS256"}"#, "{}", b"1"),
            token(r#"{"alg":"HS256"}"#, r#"{"sub":"a","sub":"b"}"#, b"1"),
        ];
        let refused = [Gap::Refused(JsonError::Duplicate)];
        for bad in &bad {
            let none = Headers::default();
            let only = |h: &Headers, target: Option<&[u8]>, body: Option<&[u8]>| {
                find(request(h, target, body), None)
            };
            let cookie = headers(&[("Cookie", &format!("sid={bad}"))]);
            let bearer = headers(&[("Authorization", &format!("Bearer {bad}"))]);
            let target = format!("/x?access_token={bad}");
            let form = format!("assertion={bad}");
            let json = format!(r#"{{"id_token":"{bad}"}}"#);
            let padded = format!("{bad}=");
            for found in [
                only(&cookie, None, None),
                only(&bearer, None, None),
                only(&none, Some(target.as_bytes()), None),
                only(&none, None, Some(form.as_bytes())),
                only(&none, None, Some(json.as_bytes())),
                only(&none, None, Some(padded.as_bytes())),
            ] {
                assert!(found.occurrences.is_empty(), "{:?}", found.occurrences);
                assert_eq!(found.gaps(), refused);
                assert!(!found.complete());
                assert!(matches!(
                    pick(&found, None),
                    Err(SelectError::Incomplete { count: 0 })
                ));
                let said = found.gaps()[0].describe();
                assert!(said.contains("duplicate-key") && said.contains("not decodable"));
                assert!(!said.contains(bad.as_str()), "{said}");
            }
            // Beside a good token: that one is listed, the search is not
            // complete, and none is taken by itself.
            let both = headers(&[
                ("Authorization", &format!("Bearer {good}")),
                ("Cookie", &format!("sid={bad}")),
            ]);
            let found = only(&both, None, None);
            assert_eq!(at(&found), ["request header authorization"]);
            assert_eq!(found.gaps(), refused);
            assert!(matches!(
                pick(&found, None),
                Err(SelectError::Incomplete { count: 1 })
            ));
            assert!(pick(&found, Some(1)).is_ok());
        }
        // A good token alone is complete, as before.
        let ok = headers(&[("Authorization", &format!("Bearer {good}"))]);
        let found = find(request(&ok, None, None), None);
        assert!(found.complete() && found.occurrences.len() == 1);
    }

    /// th-c0pee9: text that decodes only part way is not a token, so it
    /// never makes the search incomplete: a valid token beside it is still
    /// taken by itself, in every place a token is looked for.
    #[test]
    fn junk_that_decodes_part_way_never_blocks_a_valid_token() {
        let e = |text: &str| b64::encode(text.as_bytes(), true, 1 << 20).expect("small");
        let good = token(r#"{"alg":"HS256"}"#, r#"{"n":"good"}"#, b"1");
        let dup = e(r#"{"alg":"HS256","alg":"HS256"}"#);
        let dup_claims = e(r#"{"a":1,"a":2}"#);
        let deep = e(&format!("{}1{}", r#"{"a":"#.repeat(40), "}".repeat(40)));
        let junk = [
            // Refused header, then a signature that is not base64.
            format!("{dup}.{}.a", e("{}")),
            // Refused header, then a payload that is not JSON, or not base64.
            format!("{dup}.{}.{}", e("nope"), e("s")),
            format!("{dup}.!!.{}", e("s")),
            // Refused claims, then a signature too long or not base64.
            format!(
                "{}.{dup_claims}.{}",
                e(r#"{"alg":"HS256"}"#),
                "A".repeat(40_000)
            ),
            format!("{}.{dup_claims}.a", e(r#"{"alg":"HS256"}"#)),
            // Too deep, then a bad signature.
            format!("{deep}.{}.a", e("{}")),
            // A list holding a duplicate is not a header.
            format!("{}.{}.{}", e(r#"[{"a":1,"a":2}]"#), e("{}"), e("s")),
        ];
        for junk in &junk {
            let bearer = headers(&[("Authorization", &format!("Bearer {good}"))]);
            let with =
                |name: &str| headers(&[("Authorization", &format!("Bearer {good}")), (name, junk)]);
            let cookie = headers(&[
                ("Authorization", &format!("Bearer {good}")),
                ("Cookie", &format!("sid={junk}")),
            ]);
            let target = format!("/x?access_token={junk}");
            let form = format!("assertion={junk}");
            let json = format!(r#"{{"id_token":"{junk}"}}"#);
            let other = with("X-Other");
            let found = [
                find(request(&cookie, None, None), None),
                find(request(&bearer, Some(target.as_bytes()), None), None),
                find(request(&bearer, None, Some(form.as_bytes())), None),
                find(request(&bearer, None, Some(json.as_bytes())), None),
                find(request(&other, None, None), None),
                find(
                    request(&bearer, None, None),
                    Some(request(&with("X-Answer"), None, None)),
                ),
            ];
            for (i, found) in found.iter().enumerate() {
                assert!(found.gaps().is_empty(), "carrier {i}: {:?}", found.gaps());
                assert!(found.complete());
                assert_eq!(
                    pick(found, None).ok().map(Occurrence::text),
                    Some(good.as_str()),
                    "carrier {i}"
                );
            }
        }
    }

    /// th-3gd0gh: a refused token is a credential: its text is in the set
    /// of other tokens' texts, so it is withheld from a chosen token's
    /// decoded fields, and `Debug` of the search shows none of it.
    #[test]
    fn a_refused_token_is_withheld_like_any_other() {
        let bad = token(r#"{"alg":"HS256","alg":"HS256"}"#, "{}", b"sig");
        let deep = token(
            r#"{"alg":"HS256"}"#,
            &format!("{}1{}", r#"{"a":"#.repeat(40), "}".repeat(40)),
            b"sig",
        );
        let claims = format!(r#"{{"act":"{bad}","nest":["{deep}"],"{bad}":1}}"#);
        let a = token(r#"{"alg":"HS256"}"#, &claims, b"A");
        let h = headers(&[
            ("Authorization", &format!("Bearer {a}")),
            ("Cookie", &format!("sid={bad}; other={deep}; again={bad}")),
        ]);
        let found = find(request(&h, None, None), None);
        assert_eq!(found.occurrences.len(), 1);
        assert_eq!(
            found.gaps(),
            [
                Gap::Refused(JsonError::Duplicate),
                Gap::Refused(JsonError::TooDeep)
            ]
        );
        let picked = pick(&found, Some(1)).expect("one");
        let others = found.other_texts(picked.text());
        let mut want = vec![bad.clone(), deep.clone()];
        want.sort_unstable();
        assert_eq!(others, want);
        let refs: Vec<&str> = others.iter().map(String::as_str).collect();
        let shown = withhold_tokens(&picked.token.payload, &refs).to_string();
        assert!(!shown.contains(&bad) && !shown.contains(&deep), "{shown}");
        assert!(shown.contains(WITHHELD), "{shown}");
        let debug = format!("{found:?}");
        assert!(!debug.contains(&bad) && !debug.contains(&deep), "{debug}");
        // Without the refused ones, the old set let them through.
        let alone = withhold_tokens(&picked.token.payload, &[]).to_string();
        assert!(alone.contains(&bad));
    }

    /// th-3gd0gh round 2: the withhold list is kept to a cap, so past it
    /// nothing is taken (fail closed); exactly at the cap every text is kept.
    #[test]
    fn a_search_past_the_cap_takes_nothing() {
        let refused = |i: usize| {
            token(
                &format!(r#"{{"alg":"HS256","alg":"HS256","kid":"{i}"}}"#),
                "{}",
                b"s",
            )
        };
        let valid = |i: usize| token(r#"{"alg":"HS256"}"#, &format!(r#"{{"n":{i}}}"#), b"s");
        let find_in = |texts: &[String]| {
            let pairs: Vec<(String, &str)> = texts
                .iter()
                .enumerate()
                .map(|(i, t)| (format!("x-{i}"), t.as_str()))
                .collect();
            let refs: Vec<(&str, &str)> = pairs.iter().map(|(n, v)| (n.as_str(), *v)).collect();
            find(request(&headers(&refs), None, None), None)
        };
        // Refused: 33 distinct stops the search; 32 are all kept.
        let many: Vec<String> = (0..33).map(refused).collect();
        let found = find_in(&many);
        assert!(found.gaps().contains(&Gap::TooMany));
        for given in [None, Some(1)] {
            assert_eq!(
                pick(&found, given).map(|o| o.index),
                Err(SelectError::TooMany { count: 0 })
            );
        }
        let fits = find_in(&many[..32]);
        assert!(!fits.gaps().contains(&Gap::TooMany));
        assert_eq!(fits.other_texts("").len(), 32);
        // Valid: 33 stops, 32 does not.
        let many: Vec<String> = (0..33).map(valid).collect();
        let found = find_in(&many);
        for given in [None, Some(1)] {
            assert_eq!(
                pick(&found, given).map(|o| o.index),
                Err(SelectError::TooMany { count: 32 })
            );
        }
        let fits = find_in(&many[..32]);
        assert_eq!(pick(&fits, Some(1)).map(|o| o.index), Ok(1));
        assert_eq!(fits.other_texts(&many[0]).len(), 31);
    }

    #[test]
    fn strict_about_what_the_decoder_refuses() {
        let a = token(r#"{"alg":"HS256"}"#, "{}", b"1");
        // Glued to a word, malformed: not a token. A sentence's full stop
        // after it is not part of it.
        let body = format!("x{a} eyJub3Q.eyJub3Q.x eyJhbGciOiJIUzI1NiJ9.bm90anNvbg.c2ln end {a}.");
        let h = Headers::default();
        let found = find(request(&h, None, Some(body.as_bytes())), None);
        assert_eq!(at(&found), ["request body"]);
        assert_eq!(found.occurrences[0].text(), a);
    }

    proptest::proptest! {
        /// Any token the decoder accepts, written with or without padding
        /// and JSON white space, is found wherever it sits between
        /// separators: the search and the decoder cannot drift.
        #[test]
        fn finds_what_the_decoder_accepts(
            key in "[a-z]{1,8}",
            value in "[ -~]{0,40}",
            space in proptest::sample::select(vec!["", " ", "\n", "\t ", "\r\n"]),
            sig in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..70),
            padded in proptest::prelude::any::<[bool; 3]>(),
            before in proptest::sample::select(vec!["", "x ", "Bearer ", "a=", "\"", "(", "?q=1&t=", "; s="]),
            after in proptest::sample::select(vec!["", " ", ".", "\"", ";", "&b=2", ")", "=x", ", y"]),
        ) {
            let header = format!("{space}{{{space}\"alg\":\"HS256\",\"{key}\":{}}}{space}", serde_json::Value::from(value.as_str()));
            let seg = |b: &[u8], pad: bool| {
                let text = b64::encode(b, true, 1 << 20).expect("small");
                let n = if pad { (4 - text.len() % 4) % 4 } else { 0 };
                text + &"=".repeat(n)
            };
            let text = format!(
                "{}.{}.{}",
                seg(header.as_bytes(), padded[0]),
                seg(b"{}", padded[1]),
                seg(&sig, padded[2])
            );
            proptest::prop_assume!(decode(&text).is_ok());
            let body = format!("{before}{text}{after}");
            let h = Headers::default();
            let found = find(request(&h, None, Some(body.as_bytes())), None);
            // One token, the same one (`AAA=x` may read as `AAA=` or as
            // `AAA` and `=x`: two spellings of the same bytes).
            proptest::prop_assert_eq!(found.occurrences.len(), 1);
            let one = &found.occurrences[0];
            proptest::prop_assert_eq!(&one.token, &decode(&text).expect("accepted"));
            proptest::prop_assert_eq!(one.text().trim_end_matches('='), text.trim_end_matches('='));
            // The display's test meets it too, alone and with bytes glued
            // to either side (bn-13bjk).
            proptest::prop_assert!(token_shaped(body.as_bytes()));
            let glued = format!("xQ{text}Zq");
            proptest::prop_assert!(token_shaped(glued.as_bytes()));
        }

        #[test]
        fn never_panics(body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..400), target in ".{0,100}") {
            let h = Headers::default();
            let mut b = body;
            b.extend_from_slice(b"eyJ=\"eyJ\":\"eyJ.=.%2E");
            let _ = find(request(&h, Some(target.as_bytes()), Some(&b)), None);
            let _ = wire_label(&b);
            // Every window the decoder meets is a token shape (bn-13bjk).
            if jwt::scan(&b, MAX_TOKEN_TEXT, |_, _, seen| match seen {
                Seen::Token(_) | Seen::Refused(_) => ControlFlow::Break(()),
                Seen::Long | Seen::Neither => ControlFlow::Continue(()),
            }).is_break() {
                proptest::prop_assert!(token_shaped(&b));
            }
        }
    }

    /// bn-1hvi review cr-1z5my4 (th-2n811x): a copy left in a request is
    /// found in every view the search reads, and a part it cannot read is
    /// never taken as clean.
    #[test]
    fn a_copy_left_in_a_request_is_found_in_every_view() {
        let t = token(
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"alice-left"}"#,
            b"signature!",
        );
        let encoded = t.replace('.', "%2E");
        let escaped = t.replace('.', "\\u002e");
        let placed = headers(&[("Authorization", "Bearer AZaz09-_AZaz09-_")]);
        assert_eq!(
            left_in(request(&placed, Some(b"/me"), Some(b"a=1")), &t),
            Ok(())
        );
        let form = format!("t={encoded}");
        let json = format!("{{\"t\":\"{escaped}\"}}");
        let raw = format!("t={t}");
        for (body, at) in [
            (form.as_str(), "request body field t"),
            (json.as_str(), "request body json t"),
            (raw.as_str(), "request body field t"),
        ] {
            assert_eq!(
                left_in(request(&placed, Some(b"/me"), Some(body.as_bytes())), &t),
                Err(Left::Copy(at.to_owned())),
                "{body}"
            );
        }
        let path = format!("/{encoded}");
        assert_eq!(
            left_in(request(&placed, Some(path.as_bytes()), None), &t),
            Err(Left::Copy("request path".to_owned()))
        );
        let query = format!("/me?next={encoded}");
        assert_eq!(
            left_in(request(&placed, Some(query.as_bytes()), None), &t),
            Err(Left::Copy("request query next".to_owned()))
        );
        let named = headers(&[("Authorization", "Bearer x"), (t.as_str(), "1")]);
        assert_eq!(
            left_in(request(&named, Some(b"/"), None), &t),
            Err(Left::Copy("request header name".to_owned()))
        );
        // Another token is not a copy of this one.
        let other = token(r#"{"alg":"HS256"}"#, r#"{"sub":"bob-left"}"#, b"signature!");
        let path = format!("/{other}");
        assert_eq!(
            left_in(request(&placed, Some(path.as_bytes()), None), &t),
            Ok(())
        );
        // A part not read whole may hold one.
        let mut cut = request(&placed, Some(b"/"), Some(b"a=1"));
        cut.body_whole = false;
        assert_eq!(
            left_in(cut, &t),
            Err(Left::Unchecked(Gap::BodyNotWhole("request")))
        );
        let mut open = request(&placed, Some(b"/"), None);
        open.pending = true;
        assert_eq!(left_in(open, &t), Err(Left::Unchecked(Gap::BodyPending)));
        assert_eq!(
            left_in(request(&placed, Some(b"/"), Some(b"{\"t\": ")), &t),
            Err(Left::Unchecked(Gap::JsonUnreadable("request")))
        );
        // A copy is named before a gap.
        let mut both = request(&placed, Some(path.as_bytes()), Some(raw.as_bytes()));
        both.body_whole = false;
        assert_eq!(
            left_in(both, &t),
            Err(Left::Copy("request body field t".to_owned()))
        );
    }

    /// `t` with each dot percent-encoded `rounds` times (`%2E`, `%252E`, ...).
    fn dots_encoded(t: &str, rounds: usize) -> String {
        t.replace('.', &format!("%{}2E", "25".repeat(rounds - 1)))
    }

    /// A token with a signature long enough to be looked for on its own.
    fn deep_token() -> String {
        token(
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"alice-deep"}"#,
            b"a-signature-of-enough-bytes",
        )
    }

    /// The request a replaced token leaves, with `body`, searched for `t`.
    fn in_body(t: &str, body: &str) -> Result<(), Left> {
        let placed = headers(&[
            ("Authorization", "Bearer AZaz09-_AZaz09-_"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ]);
        left_in(request(&placed, Some(b"/me"), Some(body.as_bytes())), t)
    }

    fn copy(at: &str) -> Result<(), Left> {
        Err(Left::Copy(at.to_owned()))
    }

    /// Whether `left` is a copy behind an encoding in the request body,
    /// under whichever name: the listing names one by the field that holds
    /// its bytes (`request body field token, encoded`; cr-1ys756), the
    /// guard's own search by the body.
    fn encoded_in_body(left: &Result<(), Left>) -> bool {
        matches!(left, Err(Left::Copy(at)) if at.starts_with("request body") && at.ends_with(", encoded") && !at.contains("signature"))
    }

    /// `bytes` with every byte percent-encoded.
    fn percent_all(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "%{b:02X}");
            out
        })
    }

    /// bn-2r2w review cr-1z5kn3 (th-1yibrv): a copy percent-encoded again
    /// is found; `find` names the field up to four rounds, the decoding
    /// search goes on to eight steps.
    #[test]
    fn a_copy_percent_encoded_again_is_found() {
        let t = deep_token();
        // The reviewer's reproducer: the dots encoded twice. The search
        // `--from` uses reads four rounds, so it names the field.
        for rounds in [2, 3, 4] {
            assert_eq!(
                in_body(&t, &format!("token={}", dots_encoded(&t, rounds))),
                copy("request body field token"),
                "{rounds} rounds"
            );
        }
        // Every byte encoded five to eight times: past `find`'s rounds, the
        // decoding search finds it.
        let every = percent_all(t.as_bytes());
        for rounds in 5..=8 {
            let field = every.replace('%', &format!("%{}", "25".repeat(rounds - 1)));
            assert!(
                encoded_in_body(&in_body(&t, &format!("token={field}"))),
                "{rounds} rounds"
            );
        }
        // In the path and a header too.
        let placed = headers(&[("Authorization", "Bearer AZaz09-_AZaz09-_")]);
        let path = format!("/x/{}", dots_encoded(&t, 3));
        assert_eq!(
            left_in(request(&placed, Some(path.as_bytes()), None), &t),
            copy("request path")
        );
        let extra = headers(&[
            ("Authorization", "Bearer AZaz09-_AZaz09-_"),
            ("X-Old", &dots_encoded(&t, 2)),
        ]);
        assert_eq!(
            left_in(request(&extra, Some(b"/"), None), &t),
            copy("request header x-old")
        );
        // Decoding past the budget is unchecked, never clean.
        let big = format!("%41{}", "A".repeat(1_000_000));
        assert_eq!(in_body(&t, &big), Err(Left::Unchecked(Gap::DecodeBudget)));
    }

    /// bn-2r2w review cr-1z5kn3 (th-1yibrv) round 2: base64 is decoded as
    /// often as it is met, either alphabet, MIME-wrapped too, and the
    /// signature on its own is found.
    #[test]
    fn a_copy_in_base64_at_any_depth_or_wrapped_or_its_signature_is_found() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        let t = deep_token();
        let signature = t.rsplit('.').next().expect("signature");
        let once = STANDARD.encode(&t);
        // The reviewer's round-2 reproducers: base64 twice, and base64
        // with a line break every 8 characters.
        let twice = STANDARD.encode(&once);
        let wrapped = once
            .as_bytes()
            .chunks(8)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join("\r\n");
        let json = STANDARD.encode(format!("{{\"t\":\"{t}\"}}"));
        for b in [
            format!("token={once}"),
            format!("token={twice}"),
            format!("token={wrapped}"),
            format!("token={}", wrapped.replace("\r\n", "\n")),
            format!("token={json}"),
            format!("token={}&x=1", URL_SAFE_NO_PAD.encode(&t)),
            format!("token={}", percent_all(once.as_bytes())),
        ] {
            assert!(encoded_in_body(&in_body(&t, &b)), "{b}");
        }
        // Base64 after a word, in a header.
        let basic = headers(&[
            ("Authorization", "Bearer AZaz09-_AZaz09-_"),
            (
                "X-Auth",
                &format!("Basic {}", STANDARD.encode(format!("u:{t}"))),
            ),
        ]);
        assert_eq!(
            left_in(request(&basic, Some(b"/"), None), &t),
            copy("request header x-auth, encoded")
        );
        // The signature on its own.
        assert_eq!(
            in_body(&t, &format!("sig={signature}")),
            copy("request body, its signature")
        );
        assert_eq!(
            in_body(&t, &format!("sig={}", URL_SAFE_NO_PAD.encode(signature))),
            copy("request body, its signature, encoded")
        );
        // A short signature is not looked for on its own.
        let short = token(r#"{"alg":"HS256"}"#, r#"{"sub":"bob-deep"}"#, b"signature!");
        let short_sig = short.rsplit('.').next().expect("signature");
        assert_eq!(in_body(&short, &format!("s={short_sig}")), Ok(()));
    }

    /// bn-2r2w review cr-1z5kn3 round 3 (th-5p5415, bn-19ym): base64 is
    /// read at its 4 offsets, so a base64 text starting at any character of
    /// a longer run, or after a word in the same MIME run, is found, and a
    /// token-free body under the cap is decoded whole within the budget.
    #[test]
    fn base64_at_any_alignment_is_found_and_a_body_under_the_cap_is_read_whole() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let t = deep_token();
        let once = STANDARD.encode(&t);
        let once = once.trim_end_matches('=');
        // Glued to 0 to 7 alphabet characters before and after: every
        // alignment of the run.
        for k in 0..8 {
            let b = format!("token={}{once}QUJDRA", &"QUJDRUZH"[..k]);
            assert!(encoded_in_body(&in_body(&t, &b)), "{k}");
        }
        // After a word in the same MIME run, lines of 8.
        for word in ["a", "ab", "abc", "abcd", "Basic"] {
            let wrapped = once
                .as_bytes()
                .chunks(8)
                .map(|c| std::str::from_utf8(c).expect("ascii"))
                .collect::<Vec<_>>()
                .join("\r\n");
            let b = format!("token={word}\r\n{wrapped}");
            assert!(encoded_in_body(&in_body(&t, &b)), "{word}");
        }
        // The reviewer's reproducer: no token, under the cap, accepted.
        let started = std::time::Instant::now();
        let words = "a ".repeat(500_000);
        assert_eq!(in_body(&t, &words), Ok(()));
        // A 1 MiB body of random-looking base64 text, no token: accepted.
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let random: Vec<u8> = (0..MAX_BODY_SCAN / 4 * 3)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect();
        let text = STANDARD.encode(&random);
        assert_eq!(text.len(), MAX_BODY_SCAN);
        assert_eq!(in_body(&t, &text), Ok(()));
        // Linear: both take a small part of a second; the bound is generous.
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// bn-2r2w review cr-1z5kn3 round 4 (th-2jh2o9): one list of the bytes
    /// codecs read past. For every byte base64 skips inside a run, base64(T)
    /// cut in chunks of 8, each chunk percent-encoded and the chunks joined
    /// by that byte, is refused (percent-decoding must not split there).
    /// Every byte percent-decoding splits at ends a base64 run.
    #[test]
    fn the_codecs_share_one_list_of_bytes_read_past() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let t = deep_token();
        let once = STANDARD.encode(&t);
        let chunks: Vec<String> = once.as_bytes().chunks(8).map(percent_all).collect();
        let skipped: Vec<u8> = (0..=255u8).filter(|&b| skipped_inside_run(b)).collect();
        assert_eq!(skipped, b"\t\n\x0b\x0c\r ", "the list");
        for b in (0..=255u8).filter(|&b| skipped_inside_run(b)) {
            let joined = chunks.join(std::str::from_utf8(&[b]).expect("ascii"));
            assert!(
                matches!(in_body(&t, &format!("token={joined}")), Err(Left::Copy(_))),
                "joined by byte {b:#04x}"
            );
            // Base64 reads past it: one run.
            assert_eq!(
                base64_runs(&[b'Q', b'U', b'J', b, b'D', b'R']).len(),
                1,
                "{b:#04x}"
            );
        }
        for b in (0..=255u8).filter(|&b| splits_percent(b)) {
            assert!(!skipped_inside_run(b), "{b:#04x}");
            // Base64 stops at it: two runs.
            assert_eq!(
                base64_runs(&[b'Q', b'U', b'J', b, b'D', b'R']).len(),
                2,
                "{b:#04x}"
            );
        }
        // The round-4 reproducer by name: chunks joined by form feed.
        assert!(encoded_in_body(&in_body(
            &t,
            &format!("token={}", chunks.join("\x0c"))
        )));
    }

    /// bn-2r2w review cr-1z5kn3 (th-1yibrv) round 2: the codecs nest in any
    /// order, up to eight steps in all; a part still decoding at the eighth
    /// step is unchecked.
    #[test]
    fn codecs_nest_in_any_order_up_to_eight_steps() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let t = deep_token();
        // Every character escaped, so neither the token nor its signature
        // shows before the last unescaping.
        let escaped = t.chars().fold(String::new(), |mut out, c| {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
            out
        });
        // percent(base64(JSON(T))): three codecs, three steps.
        let json = format!(r#"{{"t":"{escaped}"}}"#);
        let mixed = percent_all(STANDARD.encode(&json).as_bytes());
        assert!(encoded_in_body(&in_body(&t, &format!("data={mixed}"))));
        // JSON text in a form value.
        assert!(encoded_in_body(&in_body(&t, &format!("data={json}"))));
        // JSON in JSON: the body is the first level, `find` reads it, and
        // its listing reads each string of it eight steps deeper (bn-1d8ix).
        let mut nested = json;
        assert_eq!(in_body(&t, &nested), copy("request body json t"));
        for levels in 2..=9 {
            nested = serde_json::json!({ "x": nested }).to_string();
            assert_eq!(
                in_body(&t, &nested),
                copy("request body json x, encoded"),
                "{levels}"
            );
        }
        nested = serde_json::json!({ "x": nested }).to_string();
        assert_eq!(in_body(&t, &nested), Err(Left::Unchecked(Gap::TooDeep)));
        // Base64 eight times is read; nine times is still decoding at the
        // eighth step.
        let mut layers = t.clone();
        for n in 1..=9 {
            layers = STANDARD.encode(&layers);
            let got = in_body(&t, &format!("token={layers}"));
            if n <= MAX_DECODE_DEPTH {
                assert!(encoded_in_body(&got), "{n} layers: {got:?}");
            } else {
                assert_eq!(got, Err(Left::Unchecked(Gap::TooDeep)), "{n} layers");
            }
        }
        // Percent nine times over every byte: unchecked too.
        let nine = percent_all(t.as_bytes()).replace('%', &format!("%{}", "25".repeat(8)));
        assert_eq!(
            in_body(&t, &format!("token={nine}")),
            Err(Left::Unchecked(Gap::TooDeep))
        );
        // Outside the set (hex): not decoded, so not found, as documented.
        let hex = t.bytes().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        });
        assert_eq!(in_body(&t, &format!("token={hex}")), Ok(()));
    }

    /// `t` with every character a `\uXXXX` escape: the text of a JSON string
    /// that holds the token and shows no byte of it before it is unescaped.
    fn json_escaped(t: &str) -> String {
        t.chars().fold(String::new(), |mut out, c| {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
            out
        })
    }

    /// bn-2dyp (property test `token_guard_props`): a JSON string is read
    /// wherever it is in a text, not only when the whole text, or a
    /// `name=value` value, is JSON. The test found `Bearer {"t":"\u0065.."}`,
    /// a path segment `"\u0065.."`, and the same behind base64 or percent
    /// with a word before it, all accepted.
    #[test]
    fn a_json_string_is_read_wherever_it_is_in_the_text() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let t = deep_token();
        let json = format!(r#"{{"access_token":"{}","x":1}}"#, json_escaped(&t));
        let escaped_string = format!("\"{}\"", json_escaped(&t));
        let in_header = |value: String| {
            let placed = headers(&[("Authorization", &value)]);
            left_in(request(&placed, Some(b"/me"), None), &t)
        };
        for (what, value) in [
            ("after a word", format!("Bearer {json}")),
            ("before a word", format!("{json} extra")),
            ("among junk", format!("a1 ;; {json} }}{{ \\ z")),
            ("a string alone", format!("Bearer {escaped_string}")),
            ("glued", format!("tok{json}")),
            (
                "behind base64 after a word",
                format!("Bearer {}", STANDARD.encode(&json)),
            ),
            (
                "behind base64 and a word",
                format!("{} extra", STANDARD.encode(&json)),
            ),
            (
                "behind percent after a word",
                format!("Bearer {}", percent_all(json.as_bytes())),
            ),
            ("in a cookie", format!("a=1; sid={json}; z=2")),
            // A stray quote before it, an odd number of quotes in all.
            ("after a stray quote", format!(r#"5" pipe {json}"#)),
            // A backslash right before the opening quote, from text or from
            // the bytes a base64 word before the run decodes to (`A_Bc` is
            // 03 F0 5C): the quote is not escaped, it is not in a string.
            ("after a backslash", format!(r"x\{json}")),
            (
                "behind a base64 word ending in a backslash",
                format!("A_Bc\t{}", STANDARD.encode(&escaped_string)),
            ),
            // The escaped quote of a string inside a string.
            (
                "inside another string",
                format!(
                    r#"{{"x":"{}"}}"#,
                    json.replace('\\', "\\\\").replace('"', "\\\"")
                ),
            ),
        ] {
            assert_eq!(
                in_header(value),
                copy("request header authorization, encoded"),
                "{what}"
            );
        }
        // The same in the path, where a segment has no name or value.
        let placed = headers(&[]);
        let path = format!("/v1/{escaped_string}/me");
        assert_eq!(
            left_in(request(&placed, Some(path.as_bytes()), None), &t),
            copy("request path, encoded")
        );
        // Nothing is invented: a text with quotes and backslashes and no
        // token, and escapes that are not one, are accepted.
        for clean in [
            r#"say "hi\n" and "bye\u00zz" then \" \\ "#,
            r#"{"a":"\u0041\u0042","b":["\n","\/"]}"#,
            "\"\\ud800\"",
        ] {
            assert_eq!(in_header(clean.to_owned()), Ok(()), "{clean}");
        }
        // A raw control byte is no JSON string: the binary a base64 run of
        // noise decodes to is not read as strings (the 1 MiB test above).
        assert_eq!(in_header(format!("\"\x01{}\"", json_escaped(&t))), Ok(()));
    }

    /// `json_unescape` reads what RFC 8259 says, a surrogate pair as one
    /// character, and leaves what is not an escape.
    #[test]
    fn a_json_string_unescapes_as_json_does() {
        let got = json_unescape(br#"a\"b\\c\/d\n\t\u0041\ud83d\ude00\ud800x\q\u12"#, 0, None);
        assert_eq!(
            String::from_utf8_lossy(&got),
            "a\"b\\c/d\n\tA\u{1f600}\u{fffd}xq\\u12"
        );
    }

    /// bn-2dyp (property test `token_guard_props`): one decoded text met
    /// again by a shorter path is searched again. The first visit, eight
    /// steps in, was cut by the depth bound; remembering it as done made the
    /// shorter path skip it, so a copy eight steps from the second place
    /// was named unchecked instead of found.
    #[test]
    fn a_text_met_again_at_a_shallower_depth_is_searched_again() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let t = deep_token();
        let layers = |n: usize| (0..n).fold(t.clone(), |text, _| STANDARD.encode(&text));
        // `x-a` holds 15 layers: the text of 7 layers is met at the eighth
        // step. `x-b` holds 8: the same text is met at the first.
        let placed = headers(&[("X-A", &layers(15)), ("X-B", &layers(8))]);
        assert_eq!(
            left_in(request(&placed, Some(b"/"), None), &t),
            copy("request header x-b, encoded")
        );
        // The deeper one alone is still too deep.
        let placed = headers(&[("X-A", &layers(15))]);
        assert_eq!(
            left_in(request(&placed, Some(b"/"), None), &t),
            Err(Left::Unchecked(Gap::TooDeep))
        );
    }

    /// bn-1hvi review cr-1z5my4 (th-3u5h83): a field shown never holds a
    /// token, whatever view hides it.
    #[test]
    fn a_field_shown_never_holds_a_token_in_any_view() {
        let t = token(
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"alice-shown"}"#,
            b"signature!",
        );
        let encoded = t.replace('.', "%2E");
        let lower = t.replace('.', "%2e");
        for plain in ["/api/me?x=1", "GET", "request header authorization", ""] {
            assert_eq!(withhold_text(plain, &[]), plain);
        }
        for (field, want) in [
            (format!("/api/{encoded}/x"), "/api/(token)/x"),
            (format!("/api/{lower}"), "/api/(token)"),
            (
                format!("/api?access_token={t}&x=1"),
                "/api?access_token=(token)&x=1",
            ),
            (
                format!("https://keys.test/{encoded}.json"),
                "https://keys.test/(token)",
            ),
            (format!("/a,{t};b"), "/a,(token);b"),
        ] {
            let shown = withhold_text(&field, &[]);
            assert_eq!(shown, want, "{field}");
            assert!(!holds_token(shown.as_bytes()), "{shown}");
        }
        // A token the parts cannot cut out (padding read as `=`) goes with
        // its coarse part (bn-1d8ix: split at white space, quotes and
        // `& ; ,` alone).
        // A 14-byte header is 19 characters: one `=` of padding.
        let odd = token(
            r#"{"alg":"none"}"#,
            r#"{"sub":"alice-shown"}"#,
            b"signature!",
        );
        let dot = odd.find('.').expect("dot");
        let padded = format!("{}=.{}", &odd[..dot], &odd[dot + 1..]);
        assert!(decode(&padded).is_ok());
        assert_eq!(
            withhold_text(&format!("a /x/{padded} b"), &[]),
            "a (token) b"
        );
        // A JSON string: its inside, the quotes stay.
        let escaped: String = t.chars().fold(String::new(), |mut out, c| {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", u32::from(c)));
            out
        });
        assert_eq!(
            withhold_text(&format!(r#"x {{"t":"{escaped}"}} y"#), &[]),
            r#"x {"t":"(token)"} y"#
        );
        // One no part holds alone (base64 broken by white space, which the
        // decoder reads past): it was withheld whole; the map from the
        // decoded token to the bytes it came from (bn-1e7gs) cuts it out
        // with the white space inside it, and the words around stay.
        let b64 = b64::encode(t.as_bytes(), true, 1 << 20).expect("small");
        let (one, two) = b64.split_at(b64.len() / 2);
        assert_eq!(
            withhold_text(&format!("x {one} {two} y"), &[]),
            "x (token) y"
        );
    }

    // ---- bn-13bjk: the display reads every view the guard reads ----------

    /// The codecs of the guard's set, one step each, for the cases below.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Percent,
        Base64,
        Base64Url,
        Json,
    }

    fn step(text: &str, how: Step) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        match how {
            Step::Percent => percent_all(text.as_bytes()),
            Step::Base64 => STANDARD.encode(text),
            Step::Base64Url => URL_SAFE_NO_PAD.encode(text),
            // Every character as `\uXXXX`, quoted: a JSON string.
            Step::Json => {
                let mut out = String::from("\"");
                for c in text.chars() {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                out.push('"');
                out
            }
        }
    }

    /// `text` under each view the guard reads, alone and nested 1 to 4
    /// deep: what each case is called, and the encoded text.
    fn encodings(text: &str) -> Vec<(String, String)> {
        use Step::{Base64, Base64Url, Json, Percent};
        let mut out = Vec::new();
        for one in [Percent, Base64, Base64Url, Json] {
            out.push((format!("{one:?}"), step(text, one)));
        }
        for chain in [
            &[Base64Url][..],
            &[Json, Base64Url],
            &[Base64Url, Json, Percent],
            &[Json, Base64, Percent, Base64Url],
            &[Base64, Base64],
            &[Percent, Json, Base64Url, Base64Url],
        ] {
            let enc = chain.iter().fold(text.to_owned(), |t, &how| step(&t, how));
            out.push((format!("nested {}: {chain:?}", chain.len()), enc));
        }
        out
    }

    /// The field shown holds no copy of `t` by the guard's own search.
    fn no_copy_left(shown: &str, t: &str) -> bool {
        let placed = headers(&[("X-Shown", shown)]);
        !matches!(
            left_in(request(&placed, Some(b"/"), None), t),
            Err(Left::Copy(_))
        )
    }

    /// bn-13bjk: a token behind base64, a JSON escape, percent, or those
    /// nested, in a shown field, is withheld; the parts around it stay. The
    /// display read percent views only, so all but the percent cases showed.
    #[test]
    fn a_field_shown_withholds_a_token_in_every_view_the_guard_reads() {
        let t = deep_token();
        for (case, enc) in encodings(&t) {
            // The guard finds it, so the display must withhold it.
            assert!(!no_copy_left(&enc, &t), "{case}: the guard misses it");
            for field in [
                format!("/api/{enc}/me"),
                format!("/api?a=1&t={enc}&b=2"),
                format!("Bearer {enc}"),
                format!("flow 3 request header x-auth: {enc}, more"),
                enc.clone(),
            ] {
                let shown = withhold_text(&field, &[]);
                assert!(!holds_token(shown.as_bytes()), "{case}: {shown}");
                assert!(no_copy_left(&shown, &t), "{case}: {field} shows as {shown}");
                assert!(
                    shown.contains(TOKEN_SHOWN) || shown == FIELD_WITHHELD,
                    "{case}: {shown}"
                );
            }
            // A part with no `/ = +` in it goes whole, the rest stays; a
            // quoted string keeps its quotes (bn-1d8ix).
            if !enc.contains(['/', '=', '+', ',', ';', '&', '?', '#']) {
                let want = if enc.starts_with('"') {
                    "/api/\"(token)\"/me"
                } else {
                    "/api/(token)/me"
                };
                assert_eq!(
                    withhold_text(&format!("/api/{enc}/me"), &[]),
                    want,
                    "{case}"
                );
            }
        }
        // Text with no token stays as it is, long base64 included.
        for plain in [
            "/api/v1/users/abcdefghijklmnopqrstuvwxyz0123456789/profile",
            "request header authorization",
            "https://auth.example.com/.well-known/jwks.json",
            "aGVsbG8gd29ybGQsIHRoaXMgaXMgbm90IGEgdG9rZW4=",
            "%7B%22a%22%3A1%7D",
        ] {
            assert_eq!(withhold_text(plain, &[]), plain);
        }
    }

    /// bn-13bjk: another candidate's text, or its signature alone, in any
    /// view the guard reads, is withheld from a chosen token's claims.
    #[test]
    fn a_decoded_object_withholds_another_token_in_every_view() {
        let other = deep_token();
        let signature = other.rsplit('.').next().expect("a signature").to_owned();
        for plain in [&other, &signature] {
            for (case, enc) in encodings(plain) {
                let mut map = serde_json::Map::new();
                map.insert("next".to_owned(), Value::from(format!("/cb?t={enc}")));
                map.insert(format!("k {enc}"), Value::from(1));
                map.insert("sub".to_owned(), Value::from("alice"));
                let shown = withhold_tokens(&map, &[&other]);
                assert_eq!(shown["next"], WITHHELD, "{case}");
                assert_eq!(shown[format!("{WITHHELD} 1")], 1, "{case}");
                assert_eq!(shown["sub"], "alice", "{case}");
                // No other token: shown as decoded.
                assert_eq!(withhold_tokens(&map, &[]), Value::Object(map.clone()));
            }
        }
    }

    /// bn-13bjk: a wire name short enough to show that is a token in base64
    /// or behind an escape is withheld; no textual test sees base64.
    #[test]
    fn a_wire_name_in_base64_of_a_token_is_withheld() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        for t in ["e30.e30.", "e30.e30.cw", "eyJhIjoxfQ.e30.c2ln"] {
            for name in [
                URL_SAFE_NO_PAD.encode(t),
                STANDARD.encode(t),
                URL_SAFE_NO_PAD.encode(URL_SAFE_NO_PAD.encode(t)),
            ] {
                assert!(name.len() <= MAX_NAME, "{name}");
                assert!(withheld(name.as_bytes()), "{t}: {name}");
                assert_eq!(wire_label(name.as_bytes()), WITHHELD, "{t}: {name}");
            }
        }
        for name in [
            "sid",
            "access_token",
            "x-api-key",
            "content-type",
            "Zm9vYmFyYmF6cXV4",
        ] {
            assert!(!withheld(name.as_bytes()), "{name}");
            assert_eq!(wire_label(name.as_bytes()), name);
        }
    }

    /// bn-13bjk: a token met in a decoded text has the bytes around it
    /// glued on; the display's test reads it there, and nothing shorter
    /// than [`SHORTEST_TOKEN`] is one.
    #[test]
    fn a_token_shape_is_read_wherever_its_edges_are() {
        let t = deep_token();
        for text in [
            t.clone(),
            format!("x{t}"),
            format!("Zq9{t}AbC"),
            format!("a.b{t}.c"),
            format!("sid={t}"),
            "e30.e30.".to_owned(),
        ] {
            assert!(token_shaped(text.as_bytes()), "{text}");
        }
        // Binary glued on, as base64 decoded from a run's start leaves it.
        let binary = [&[0x00, 0xff, b'Q'][..], t.as_bytes(), &[b'z', 0xfe]].concat();
        assert!(token_shaped(&binary));
        for text in [
            "api.example.com",
            "a.b.c",
            "e30.e30",
            "e30..",
            "v1.2.3",
            "e30.bm9wZQ.x",
            // bn-1d8ix: `ex`, `ew`, `ey` decode to `{` alone; a word is
            // not an object's start.
            "elsewhere.example.com",
            "www.exyz.eyes.express",
        ] {
            assert!(!token_shaped(text.as_bytes()), "{text}");
        }
        // The starts tried are those of `{` and JSON white space.
        for open in *b"{ \t\n\r" {
            let first = b64::encode(&[open], true, 8).expect("small").into_bytes()[0];
            assert!(opens_object(first), "{}", char::from(first));
        }
        assert_eq!(decode("e30.e30.").map(|_| ()), Ok(()));
    }

    // ---- bn-1d8ix ------------------------------------------------------

    /// A field shown beside a chosen token withholds that token's signature
    /// on its own, as written and behind every codec of the search; a
    /// shape-only search (no token known) cannot see a lone signature.
    #[test]
    fn a_field_shown_withholds_the_chosen_tokens_signature_in_every_view() {
        let t = deep_token();
        let signature = t.rsplit('.').next().expect("signature");
        assert!(signature.len() >= crate::token::attack::MIN_PART);
        let mut cases = vec![("as written".to_owned(), signature.to_owned())];
        cases.extend(encodings(signature));
        for (case, enc) in cases {
            for field in [
                format!("/api/{enc}/me"),
                format!("/api?a=1&s={enc}&b=2"),
                format!("flow 3 request header x-sig: {enc}, more"),
            ] {
                // The guard finds the signature in it.
                assert!(!no_copy_left(&field, &t), "{case}: {field}");
                // Without the token known, nothing is token-shaped.
                assert_eq!(withhold_text(&field, &[]), field, "{case}");
                let shown = withhold_text(&field, &[&t]);
                assert!(no_copy_left(&shown, &t), "{case}: {field} shows as {shown}");
                assert!(
                    shown.contains(TOKEN_SHOWN) || shown == FIELD_WITHHELD,
                    "{case}: {shown}"
                );
            }
        }
        // A field with neither stays as it is.
        let plain = "/api/v1/users/abcdefghijklmnopqrstuvwxyz0123456789/profile";
        assert_eq!(withhold_text(plain, &[&t]), plain);
    }

    /// bn-1e7gs (property test `token_guard_props`): a base64 run the
    /// search reads across a line break (MIME), split right after the
    /// token's second dot, is two parts: one decodes to a token's shape
    /// (header and claims), the other to the signature alone, which is no
    /// shape. The display and the record redactor hid the first and
    /// showed the second; the guard found the signature in what they
    /// showed. Each run-joining byte, with the signature behind percent
    /// or not, and the whole behind percent too.
    /// bn-1e7gs review th-3efkvk: a signature of any length, cut from its
    /// header and claims by a split inside the run, goes with them: in the
    /// display and in the record, by the map from the decoded token to the
    /// bytes it came from, not by a needle (a signature under 16
    /// characters is none). The reviewer's case first, then signatures of
    /// 1, 4, 15 and 16 characters, each run-joining byte, both alphabets,
    /// the whole behind percent too.
    #[test]
    fn a_short_signature_split_from_its_token_is_never_shown() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
        let redactor = crate::redact::Redactor::standard();
        let mask = std::str::from_utf8(crate::redact::MASK).expect("ascii");
        let check = |enc: &str| {
            for field in [
                enc.to_owned(),
                format!("/v1/{enc}/me"),
                format!("x {enc} y"),
            ] {
                assert!(holds_token(field.as_bytes()), "{field:?}");
                let shown = withhold_text(&field, &[]);
                assert_eq!(shown, field.replace(enc, TOKEN_SHOWN), "{field:?}");
                let recorded = String::from_utf8(redactor.scrub(field.as_bytes())).expect("utf-8");
                assert_eq!(recorded, field.replace(enc, mask), "{field:?}");
            }
        };
        // The reviewer's: `e30.eyJhIjoxfQ.AAAAAAAAAAAAAAA`, a 15-character
        // signature, split at the second dot by a line feed.
        check("ZTMwLmV5SmhJam94ZlEu\nQUFBQUFBQUFBQUFBQUFB");
        // `e30.eyJhIjoxfQ.` is 15 characters, whole base64 groups.
        let head = "e30.eyJhIjoxfQ.";
        let sig = "Zq9_x-Ab3KLmNoPqR";
        for len in [1, 4, 15, 16] {
            for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
                let one = engine.encode(head);
                let two = engine.encode(&sig[..len]);
                for brk in ["\t", "\n", "\x0b", "\x0c", "\r", " ", "\r\n"] {
                    let run = format!("{one}{brk}{two}");
                    let outer = run.bytes().fold(String::new(), |mut out, b| {
                        let _ = write!(out, "%{b:02X}");
                        out
                    });
                    check(&run);
                    check(&outer);
                }
            }
        }
    }

    /// bn-1e7gs review th-draq4t: many distinct tokens in one field or
    /// record cost work linear in the text, charged to the work meter, and
    /// past [`MAX_MAPPED_TOKENS`] the text is withheld whole: never partly
    /// shown. 40,000 tokens as written (999,999 bytes) and 40,000 in
    /// base64, then 3,000 in base64 (under the cap: each cut out, the rest
    /// shown). The bound is generous for a debug build under load; the
    /// quadratic judge took far longer.
    #[test]
    fn many_distinct_tokens_are_bounded_and_never_partly_shown() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let redactor = crate::redact::Redactor::standard();
        let started = std::time::Instant::now();
        let raw: Vec<String> = (0..40_000).map(|i| format!("e30.e30.{i:016}")).collect();
        let encoded: Vec<String> = raw.iter().map(|t| URL_SAFE_NO_PAD.encode(t)).collect();
        for tokens in [&raw, &encoded] {
            let field = tokens.join("&");
            let shown = withhold_text(&field, &[]);
            assert_eq!(shown, FIELD_WITHHELD);
            assert_eq!(redactor.scrub(field.as_bytes()), crate::redact::MASK);
        }
        let some = encoded[..3000].join("&");
        let shown = withhold_text(&some, &[]);
        assert_eq!(shown, vec![TOKEN_SHOWN; 3000].join("&"));
        let recorded = redactor.scrub(some.as_bytes());
        let mask = std::str::from_utf8(crate::redact::MASK).expect("ascii");
        assert_eq!(
            String::from_utf8(recorded).expect("utf-8"),
            vec![mask; 3000].join("&")
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_token_split_from_its_signature_inside_a_run_is_never_shown() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        let redactor = crate::redact::Redactor::standard();
        // A token whose signature starts at a whole base64 group, so the
        // part after the break decodes to the whole signature.
        let t = (0..3)
            .map(|n| {
                token(
                    r#"{"alg":"HS256"}"#,
                    &format!(r#"{{"sub":"alice{}"}}"#, "x".repeat(n)),
                    b"a-signature-of-enough-bytes",
                )
            })
            .find(|t| t.rfind('.').is_some_and(|d| (d + 1) % 3 == 0))
            .expect("one of three aligns");
        let s = t.rfind('.').expect("a dot") + 1;
        let sig_escaped = format!("{}%{:02X}", &t[s..t.len() - 1], t.as_bytes()[t.len() - 1]);
        for (case, tail) in [("plain", t[s..].to_owned()), ("percent", sig_escaped)] {
            for brk in ["\t", "\n", "\x0b", "\x0c", "\r", " ", "\r\n", "\t\n"] {
                let run = format!(
                    "{}{brk}{}",
                    STANDARD_NO_PAD.encode(&t[..s]),
                    STANDARD_NO_PAD.encode(&tail)
                );
                let outer = run.bytes().fold(String::new(), |mut out, b| {
                    let _ = write!(out, "%{b:02x}");
                    out
                });
                for enc in [&run, &outer] {
                    for field in [
                        format!("/v1/{enc}/me"),
                        format!("x {enc} y"),
                        format!("https://api.test/me?a=1&t={enc}&b=2"),
                    ] {
                        let what = format!("{case} {brk:?}: {field:?}");
                        assert!(!no_copy_left(&field, &t), "{what}");
                        let shown = withhold_text(&field, &[]);
                        assert!(no_copy_left(&shown, &t), "{what} shows as {shown:?}");
                        assert!(shown.contains(TOKEN_SHOWN) || shown == FIELD_WITHHELD);
                        if field.starts_with("/v1/") && shown != FIELD_WITHHELD {
                            assert!(
                                shown.starts_with("/v1/") && shown.ends_with("/me"),
                                "{shown}"
                            );
                        }
                        let recorded =
                            String::from_utf8(redactor.scrub(field.as_bytes())).expect("utf-8");
                        assert!(
                            no_copy_left(&recorded, &t),
                            "{what} is recorded as {recorded:?}"
                        );
                    }
                }
            }
        }
    }

    /// The listing reads every view the search reads: a token behind
    /// base64, a JSON escape or both is a candidate, numbered after every
    /// token the percent views show, so a number an older version gave
    /// still names the same token; and it is one of the others withheld
    /// from a chosen token's claims.
    #[test]
    fn a_token_behind_an_encoding_is_listed_after_the_others() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        let plain = token(r#"{"alg":"HS256"}"#, r#"{"sub":"plain"}"#, b"sig-plain");
        let blob = token(r#"{"alg":"HS256"}"#, r#"{"sub":"blob"}"#, b"sig-blob");
        let jar = token(r#"{"alg":"HS256"}"#, r#"{"sub":"jar"}"#, b"sig-jar");
        let escaped = token(r#"{"alg":"HS256"}"#, r#"{"sub":"esc"}"#, b"sig-esc");
        let query = token(r#"{"alg":"HS256"}"#, r#"{"sub":"query"}"#, b"sig-query");
        let escaped_json = json_escaped(&escaped);
        let h = headers(&[
            // Before the plain token on the wire, numbered after it.
            ("X-Blob", &STANDARD.encode(&blob)),
            ("Authorization", &format!("Bearer {plain}")),
            (
                "Cookie",
                &format!(
                    "a=1; jar={}",
                    URL_SAFE_NO_PAD.encode(format!(r#"{{"jwt":"{jar}"}}"#))
                ),
            ),
            ("X-Json", &format!(r#"{{"t":"{escaped_json}"}}"#)),
        ]);
        let target = format!("/p?q={}", percent_all(query.as_bytes()));
        let found = find(request(&h, Some(target.as_bytes()), None), None);
        assert!(found.complete(), "{:?}", found.gaps());
        // What the percent views alone list, numbered as before.
        assert_eq!(
            at(&found),
            [
                "request header authorization",
                "request query q",
                "request header x-blob, encoded",
                "request cookie jar, encoded",
                "request header x-json, encoded",
            ]
        );
        let texts: Vec<&str> = found.occurrences.iter().map(Occurrence::text).collect();
        assert_eq!(texts, [&plain, &query, &blob, &jar, &escaped]);
        assert_eq!(
            pick(&found, Some(1)).map(Occurrence::text),
            Ok(plain.as_str())
        );
        assert_eq!(
            pick(&found, Some(3)).map(Occurrence::text),
            Ok(blob.as_str())
        );
        assert_eq!(
            pick(&found, None).map(|o| o.index),
            Err(SelectError::Ambiguous { count: 5 })
        );
        // Each behind an encoding is one of the others withheld from the
        // chosen token's claims, in any view.
        let others = found.other_texts(&plain);
        for t in [&blob, &jar, &escaped, &query] {
            assert!(others.contains(t));
        }
        let others: Vec<&str> = others.iter().map(String::as_str).collect();
        let mut claims = serde_json::Map::new();
        claims.insert("a".into(), STANDARD.encode(&blob).into());
        claims.insert("b".into(), "mine".into());
        let shown = withhold_tokens(&claims, &others);
        assert_eq!(shown["a"], WITHHELD);
        assert_eq!(shown["b"], "mine");
        // A copy behind an encoding in a field that also holds the token as
        // written is another copy (cr-1ys756): two occurrences, one text,
        // so the token is still taken without `--occurrence`.
        let h = headers(&[("X-Both", &format!("{plain} {}", STANDARD.encode(&plain)))]);
        let found = find(request(&h, None, None), None);
        assert_eq!(
            at(&found),
            ["request header x-both", "request header x-both, encoded"]
        );
        assert_eq!(pick(&found, None).map(Occurrence::text), Ok(plain.as_str()));
    }

    /// Review cr-13ougk (th-24dane): one occurrence per place and copy,
    /// behind an encoding as written. The same token in base64 in two
    /// query fields or two cookies is two candidates, one at each, so
    /// `--occurrence 2` names the second; a copy as written in one pair and
    /// encoded in another is two; and a copy the percent views list under
    /// no pair's name is still one.
    #[test]
    fn the_same_token_behind_an_encoding_in_two_places_is_two_occurrences() {
        // The reviewer's request: each value is base64 of `e30.e30.c2ln`.
        let x = "ZTMwLmUzMC5jMmxu";
        let h = Headers::default();
        let target = format!("/p?a={x}&b={x}");
        let found = find(request(&h, Some(target.as_bytes()), None), None);
        assert!(found.complete(), "{:?}", found.gaps());
        assert_eq!(
            at(&found),
            ["request query a, encoded", "request query b, encoded"]
        );
        let second = pick(&found, Some(2)).expect("a second occurrence");
        assert_eq!(second.text(), "e30.e30.c2ln");
        assert_eq!(second.at, "request query b, encoded");
        // Two cookies, and the header listing of `flows show`.
        let h = headers(&[("Cookie", &format!("a={x}; b={x}"))]);
        let found = find(request(&h, None, None), None);
        assert_eq!(
            at(&found),
            ["request cookie a, encoded", "request cookie b, encoded"]
        );
        let (listed, cut) = jwt::find_in_headers(&h, "request");
        assert!(!cut);
        let places: Vec<&str> = listed.iter().map(|j| j.at.as_str()).collect();
        assert_eq!(
            places,
            ["request cookie a, encoded", "request cookie b, encoded"]
        );
        // As written in one pair, encoded in the other.
        let t = "e30.e30.c2ln";
        let h = Headers::default();
        let target = format!("/p?a={t}&b={x}");
        let found = find(request(&h, Some(target.as_bytes()), None), None);
        assert_eq!(at(&found), ["request query a", "request query b, encoded"]);
        // One copy the percent views name by no pair (a space before it):
        // the pair's deeper view meets the same copy, not a second one.
        let target = format!("/p?a=foo%20{t}");
        let found = find(request(&h, Some(target.as_bytes()), None), None);
        assert_eq!(at(&found), ["request query"]);
        // Twice in one place, once each in its views: one.
        let target = format!("/p?a={x}");
        let found = find(request(&h, Some(target.as_bytes()), None), None);
        assert_eq!(at(&found), ["request query a, encoded"]);
    }

    /// Review cr-1ys756 (th-3tnvi8): a copy is its bytes, not its name. The
    /// same encoded token under one name twice and another once, in a
    /// query, a cookie and a form body, is three occurrences (two for the
    /// cookie), and `flows show` lists each.
    #[test]
    fn repeated_names_keep_every_encoded_copy() {
        let x = "ZTMwLmUzMC5jMmxu";
        let h = Headers::default();
        let target = format!("/p?a={x}&a={x}&b={x}");
        let found = find(request(&h, Some(target.as_bytes()), None), None);
        assert!(found.complete(), "{:?}", found.gaps());
        assert_eq!(
            at(&found),
            [
                "request query a, encoded",
                "request query a, encoded",
                "request query b, encoded"
            ]
        );
        assert_eq!(pick(&found, Some(3)).map(|o| o.index), Ok(3));
        let h = headers(&[("Cookie", &format!("a={x}; a={x}"))]);
        let found = find(request(&h, None, None), None);
        assert_eq!(
            at(&found),
            ["request cookie a, encoded", "request cookie a, encoded"]
        );
        let (listed, _) = jwt::find_in_headers(&h, "request");
        assert_eq!(listed.len(), 2);
        let h = Headers::default();
        let body = format!("t={x}&t={x}");
        let found = find(request(&h, None, Some(body.as_bytes())), None);
        assert_eq!(
            at(&found),
            [
                "request body field t, encoded",
                "request body field t, encoded"
            ]
        );
    }

    /// A token only a deeper view shows counts against the cap like any
    /// other: past it, nothing is taken.
    #[test]
    fn tokens_behind_an_encoding_count_against_the_cap() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let mut pairs: Vec<(String, String)> = Vec::new();
        for i in 0..MAX_OCCURRENCES {
            let t = token(r#"{"alg":"HS256"}"#, &format!(r#"{{"n":{i}}}"#), b"sig");
            let value = if i % 2 == 0 { t } else { STANDARD.encode(&t) };
            pairs.push((format!("x-{i}"), value));
        }
        let extra = token(r#"{"alg":"HS256"}"#, r#"{"n":"extra"}"#, b"sig");
        pairs.push(("x-extra".to_owned(), STANDARD.encode(&extra)));
        let refs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let h = headers(&refs);
        let found = find(request(&h, None, None), None);
        assert!(found.gaps().contains(&Gap::TooMany));
        assert_eq!(found.occurrences.len(), MAX_OCCURRENCES);
        assert_eq!(
            pick(&found, Some(1)).map(|o| o.index),
            Err(SelectError::TooMany {
                count: MAX_OCCURRENCES
            })
        );
    }

    /// The search is bounded by construction on a large input: a body of 1
    /// MiB that is one long base64 run, a body that nests base64 in itself
    /// to the depth bound, and a header per kilobyte. Each search ends, and
    /// says a gap when it stopped at a bound.
    #[test]
    fn a_large_input_stays_within_the_bounds() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let started = std::time::Instant::now();
        let noise: Vec<u8> = (0..MAX_BODY_SCAN)
            .map(|i| b"ABCDEFGHabcdefgh01234567+/"[(i * 7 + i / 13) % 26])
            .collect();
        let h = headers(&[("X-A", "1")]);
        let found = find(request(&h, Some(b"/"), Some(&noise)), None);
        assert!(found.occurrences.is_empty());
        // Nested base64: each level a third larger, cut at the body cap.
        let t = deep_token();
        let mut nested = t.into_bytes();
        while nested.len() < MAX_BODY_SCAN / 2 {
            let mut padded = STANDARD.encode(&nested).into_bytes();
            padded.extend_from_slice(&noise[..padded.len().min(4096)]);
            nested = padded;
        }
        let found = find(request(&h, Some(b"/"), Some(&nested)), None);
        assert!(
            !found.occurrences.is_empty() || !found.complete(),
            "found nothing and said nothing"
        );
        // Many headers of base64 noise share one budget per message.
        let many: Vec<(String, String)> = (0..1024)
            .map(|i| {
                (
                    format!("x-{i}"),
                    String::from_utf8_lossy(&noise[i..i + 1024]).into_owned(),
                )
            })
            .collect();
        let refs: Vec<(&str, &str)> = many.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        let many = headers(&refs);
        let found = find(request(&many, Some(b"/"), None), None);
        assert!(found.occurrences.is_empty());
        // The record redactor's judge, over 4 MiB.
        let big = noise.repeat(4);
        let _ = record_spans(&big);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(120),
            "{:?}",
            started.elapsed()
        );
    }

    /// The map back cuts out each token by the smallest part that holds
    /// it, and never takes a quote or a backslash it does not hold whole.
    #[test]
    fn a_token_is_cut_out_by_its_part() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let t = deep_token();
        let mask = |text: &str| {
            record_spans(text.as_bytes()).map(|(spans, _)| {
                String::from_utf8(masked(text.as_bytes(), &spans, b"[M]")).expect("utf-8")
            })
        };
        let std = STANDARD.encode(&t);
        for (text, want) in [
            (format!("a {t} b"), "a [M] b".to_owned()),
            (format!("x_{t}.more"), "x_[M].more".to_owned()),
            // Padding is a part of its own, and shows nothing.
            (
                format!("q={}&r=2", STANDARD.encode(&t)),
                "q=[M]==&r=2".to_owned(),
            ),
            (format!("Basic {std}"), "Basic [M]==".to_owned()),
            (
                format!(r#"{{"t":"{}"}}"#, json_escaped(&t)),
                r#"{"t":"[M]"}"#.to_owned(),
            ),
            ("nothing here".to_owned(), "nothing here".to_owned()),
        ] {
            assert_eq!(mask(&text).as_deref(), Some(want.as_str()), "{text}");
        }
    }
}
