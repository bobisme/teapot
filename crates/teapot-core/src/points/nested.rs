//! Nested insertion points (plan 4, 6.2, 9.2): values inside encodings.
//!
//! A point whose value decodes (JSON inside base64 inside a cookie, a JWT's
//! payload, URL-encoded JSON, JSON in a JSON string) gives the points
//! inside it, with the chain of encodings in the address, so a payload
//! written there is re-encoded outwards in the same encodings, alphabet,
//! padding and escaping.
//!
//! [`add`] runs inside [`super::extract`] (the `bn-1cea` slot of
//! `extract.rs::run`), after every other point and within [`MAX_POINTS`].
//! [`rewrite`] turns a payload for a nested point into the new value of its
//! outermost point, which `write.rs` (bn-3ig5) then writes into the request
//! as it writes any point.
//!
//! # What is tried, in what order, on what evidence
//!
//! A guess that is wrong makes garbage points, so a decoding is offered only
//! on evidence, and only when it gives at least one point. For each point
//! value the encodings below are tried in this order; the first that gives
//! a point is the only one used for that value:
//!
//! | Encoding (id name) | Evidence | Inner structures |
//! |---|---|---|
//! | `jwt` | three dot-separated base64url segments, the first two decode to JSON objects the token reader accepts (`core::codec_text::jwt::parse`: no key twice, at most 32 levels; a refused token gives no point and the note of the reader's word, `jwt-refused-duplicate-key` or `jwt-refused-too-deep`, bn-1yzh, bn-1u5ys), no space around the token, and the payload segment is the unpadded base64url of its bytes | JSON (the payload) |
//! | `text` | the value itself is a JSON object or array (JSON in a JSON string, a query value, a cookie) | JSON |
//! | `text` | otherwise: at least one `%XX` escape, and the decoded text percent-encodes back to the same bytes (below) | JSON, XML, form of two or more pairs |
//! | `base64` | standard or URL-safe base64 with no whitespace that encodes back to the same text (below) and decodes to UTF-8; percent-encoded base64 (`eyJ...%3D`) is decoded first on the same round-trip rule | JSON, XML, form |
//!
//! **Percent-encoding is a layer, not an encoding name.** URL-encoded JSON
//! and raw JSON are both `text`; URL-encoded base64 and raw base64 are both
//! `base64`. So a write that removes the last `%XX` from URL-encoded JSON
//! or base64 (or adds the first) keeps every id: whether a value is
//! decoded depends on the value, but the id of what is found never does.
//! A URL-encoded form or XML is the exception: with no `%XX` it is not
//! read at all, and [`rewrite`] refuses such a write ("Siblings kept"). The
//! percent style read from the original is kept on writing, and the layer
//! does not count towards [`MAX_NESTED_DEPTH`].
//!
//! Inner structures, each on its own evidence:
//!
//! * **JSON**: the text parses as a JSON object or array. Every scalar
//!   (string, number, boolean, `null`) is a point, keys in byte order and
//!   array items in order (the order of the parameter inventory); the step
//!   is `json:<path>` from the decoded document's root. A string's value is
//!   its text; any other scalar's is its JSON text as written.
//! * **XML**: the text starts with `<` (after spaces) and is well formed
//!   (`super`'s XML reader stops on no error and no limit). Each leaf
//!   element with content and each attribute is a point (`xml:/r/id`); an
//!   empty element written `<a/>` has nothing to splice into and is not.
//! * **Form**: `name=value` pairs joined by `&`, every pair with an `=`, no
//!   empty pair, names of 1 to 64 bytes of `A-Z a-z 0-9 _ . - [ ]`, only
//!   printable ASCII (no space), at least one non-empty value, and the text
//!   is not itself base64 (`dXNlcg==` is not the field `dXNlcg`):
//!   `lang=en&theme=dark`. A value is percent-decoded with `+` as a space.
//!   A value with no decoding at all is never read as a form (`a=b` in a
//!   cookie is too often just text), and a percent-encoded one needs at
//!   least two pairs: one `name=value` is too often a value holding an
//!   `=` (`abc%3D%3D`), which would put a piece of a value, maybe a
//!   credential, into an id. Inside base64 one pair is enough.
//!
//! **Round trip.** A layer that does not give back exactly its own bytes is
//! not offered: decode, then encode in the style read from the value, must
//! give the value byte for byte. So whitespace-wrapped base64, non-zero
//! trailing bits, `%7b` next to `%7D`, a byte both escaped and literal, a
//! padded JWT segment are all not nested points. This is what makes
//! "write the original value back" give the original request.
//!
//! **Siblings kept** (bn-34au). A write at a nested point must leave every
//! other point where it was, so [`rewrite`] reads each holder's new value
//! as extraction would and refuses ([`WriteError::ContainerChanges`]) when
//! it is not read under the same encoding with every leaf it had (the
//! written leaf aside: an XML element emptied by the write is not a leaf
//! any more, and that is the written point's own business). The case it
//! catches: the evidence for a URL-encoded form or XML is a `%XX` escape,
//! and when the only escapes are in the written leaf, a payload that needs
//! none (`""`, `1`) takes the last one away; `a=1&b=%40` with `b` written
//! empty is `a=1&b=`, sent as asked but read as plain text, so `a` is gone.
//! No escape can be added back faithfully (an unreserved byte escaped, or a
//! byte both escaped and literal, fails the round trip), so the write is
//! not made. A payload with a byte that needs escaping keeps an escape and
//! is written.
//!
//! **Styles** read from the value (they are not in the id, which must not
//! change when a value does):
//!
//! * base64: the alphabet is URL-safe when `-` or `_` appears, standard
//!   when `+` or `/` does; with neither, padding (`=`) says standard and no
//!   padding says URL-safe. Padding is written when the value had `=`, or
//!   when it is standard and its length is a multiple of 4.
//! * URL: hex digits in the case the value used (upper when it shows no
//!   letter); a byte the value wrote literally stays literal, the RFC 3986
//!   unreserved characters stay literal, `%` and every other byte is
//!   escaped. `+` is a literal plus.
//! * JWT: the header and signature segments are kept byte for byte; the
//!   payload is written unpadded base64url.
//!
//! # Writing into a JWT
//!
//! A point inside a JWT payload is read-only by default ([`read_only`]):
//! [`rewrite`] refuses it unless [`WriteOptions::jwt`] is set, which a check
//! sets when what it tests is the token itself. Writing there changes the
//! payload segment only; the header (`alg`) and the signature are kept as
//! they were, so the signature no longer matches and a server that
//! verifies rejects the request. That is the test (does the server verify
//! the signature at all); this module never signs, re-signs or changes
//! `alg` (an `alg: none` or key-confusion variant is a check's own edit of
//! the header, which is not a point here). The signature is never a point,
//! nor is the header.
//!
//! # Values written
//!
//! A payload equal to the value already there keeps the original bytes (so
//! a JSON escape such as `\/` or an XML `&#65;` survives a write of the
//! original).
//! Otherwise: into a JSON string, a JSON string of the payload; into another
//! JSON scalar, the payload as is when it is a JSON number, boolean or
//! `null` with no space around it, else a JSON string of it (a payload is
//! never spliced in as an object or array, so the point stays a leaf);
//! into XML, the payload with `& < > " '` escaped; into a form value, the
//! payload percent-encoded (unreserved characters literal, upper-case hex).
//!
//! # Ids
//!
//! The chain of the id grammar p1 (module doc of [`super`]):
//! `p1:cookie:data>base64>json:$.role`. Vectors (pinned in the tests):
//!
//! | Value | Id |
//! |---|---|
//! | cookie `data`, base64 JSON, its `role` | `p1:cookie:data>base64>json:$.role` |
//! | cookie `t`, URL-encoded base64 JSON, its `a` | `p1:cookie:t>base64>json:$.a` |
//! | cookie `jwt`, a JWT, its `sub` claim | `p1:cookie:jwt>jwt>json:$.sub` |
//! | JSON body `{"data":"{\"role\":1}"}`, `role` | `p1:json:$.data>text>json:$.role` |
//! | cookie `d`, `%7B%22a%22%3A1%7D`, `a` | `p1:cookie:d>text>json:$.a` |
//! | query `s`, base64 XML `<r><id>1</id></r>` | `p1:query:s>base64>xml:/r/id` |
//! | cookie `prefs`, `lang%3Den%26theme%3Ddark`, `theme` | `p1:cookie:prefs>text>form:theme` |
//! | two levels: base64 JSON whose `$.inner` is base64 JSON | `p1:cookie:d>base64>json:$.inner>base64>json:$.x` |
//!
//! A nested point's [`Point::name`] is the chain for people
//! (`data>base64>$.role`); its span is `None` (its bytes are not in the
//! request as such); its class is its outermost point's.
//!
//! # Hostile input
//!
//! At most [`MAX_NESTED_DEPTH`] links in a chain (plan 6.2: three nested
//! encodings; a link is one `>encoding>`); a fourth is not followed. Nested
//! points count in [`MAX_POINTS`] and come after every other point, breadth
//! first, so they never push out a point of the request itself. A value
//! longer than [`MAX_POINT_VALUE`] minus 4 bytes may have been cut and is not
//! decoded. Every layer's output is no longer than its input (base64 and
//! percent-decoding shrink; a JWT payload is part of the token), and the
//! whole extraction spends at most [`MAX_NESTED_WORK`] bytes of decoding and
//! scanning; past it, or past the cap, the remaining nested points are
//! dropped with [`super::Note::Cap`]. Nothing here panics on any input, and
//! no value appears in an id, an error or `Debug`.
//!
//! Owner: bn-1cea (M5, notes/m5-layout.md).

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::Value;

use super::{Address, Location, MAX_POINT_VALUE, MAX_POINTS, Point, PointId, Step, xml};
use crate::codec_text::{b64, jwt, percent};
use crate::edit::json_path::{self, JsonPath, Segment};
use crate::sniff::pretty::percent_decode;

/// Most links (`>encoding>`) in a nested chain: plan 6.2's three nested
/// encodings. A value at this depth is not decoded again.
pub const MAX_NESTED_DEPTH: usize = 3;

/// Most bytes of decoding and scanning nested extraction spends on one
/// request.
///
/// Each value tried counts its length once per encoding tried, each nested
/// JSON leaf the length of its document (finding its exact bytes is a scan
/// of it).
pub const MAX_NESTED_WORK: usize = 16 * 1024 * 1024;

/// Longest form name read inside a decoded value.
const MAX_FORM_NAME: usize = 64;

/// A decoding between a point and the points inside its value (module doc,
/// "What is tried"). Its name is the `encoding` of the id grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encoding {
    /// A JSON Web Token's payload (read-only by default).
    Jwt,
    /// The value is JSON as it is, or JSON, XML or form text
    /// percent-encoded.
    Text,
    /// Base64, standard or URL-safe, possibly percent-encoded (the style is
    /// read from the value).
    Base64,
}

impl Encoding {
    /// Every encoding, in the order they are tried.
    pub const ALL: [Self; 3] = [Self::Jwt, Self::Text, Self::Base64];

    /// The name in the id and in [`Address::Nested`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::Text => "text",
            Self::Base64 => "base64",
        }
    }

    /// The encoding of a name; `None` for a name this module never writes.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.as_str() == name)
    }
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How many links of nested chain an address has: 0 for a point of the
/// request itself.
#[must_use]
pub fn depth(address: &Address) -> usize {
    let mut depth = 0;
    let mut at = address;
    while let Address::Nested { outer, .. } = at {
        depth += 1;
        at = &outer.address;
    }
    depth
}

/// True for a point inside a JWT payload at any link: [`rewrite`] refuses
/// it unless [`WriteOptions::jwt`] (module doc, "Writing into a JWT").
#[must_use]
pub fn read_only(point: &Point) -> bool {
    let mut at = &point.address;
    while let Address::Nested {
        outer, encoding, ..
    } = at
    {
        if encoding == Encoding::Jwt.as_str() {
            return true;
        }
        at = &outer.address;
    }
    false
}

/// What [`rewrite`] may write through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteOptions {
    /// Write into a JWT payload, keeping the header and the (now
    /// mismatched) signature. Off by default.
    pub jwt: bool,
}

/// A payload re-encoded outwards: write `value` at `outermost` (a point of
/// the request itself) and the nested point holds the payload. `Debug`
/// prints the value's length only.
#[derive(Clone, PartialEq, Eq)]
pub struct Rewrite<'a> {
    /// The point of the request whose value changes.
    pub outermost: &'a Point,
    /// Its new value, decoded as [`Point::value`] is (the caller encodes it
    /// for its location, as for any payload).
    pub value: String,
}

impl fmt::Debug for Rewrite<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rewrite")
            .field("outermost", &self.outermost.id)
            .field("value", &format_args!("<{} bytes>", self.value.len()))
            .finish()
    }
}

/// Why [`rewrite`] wrote nothing. Names ids, never values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    /// The point is a point of the request itself; write it directly.
    #[error("{id} is not a nested point; write it directly")]
    NotNested {
        /// The point.
        id: PointId,
    },
    /// The point holding a link of the chain is not in the list given.
    #[error("the point {id} that holds a nested point is not among the request's points")]
    OuterMissing {
        /// The missing holder.
        id: PointId,
    },
    /// The chain goes through a JWT and [`WriteOptions::jwt`] is off.
    #[error(
        "{id} is inside a JWT payload, which is read-only unless the check asks (WriteOptions::jwt); the signature would no longer match"
    )]
    ReadOnly {
        /// The point.
        id: PointId,
    },
    /// An encoding name this module never writes.
    #[error("{id} names an unknown encoding {encoding:?}")]
    UnknownEncoding {
        /// The point.
        id: PointId,
        /// The name.
        encoding: String,
    },
    /// The holder's value no longer decodes as the chain says, or the inner
    /// address is not in it (the points are of another request).
    #[error("the value of {id} does not decode to the address the nested point names")]
    Stale {
        /// The holder.
        id: PointId,
    },
    /// More links than [`MAX_NESTED_DEPTH`].
    #[error("{id} has more than {MAX_NESTED_DEPTH} nested links")]
    TooDeep {
        /// The point.
        id: PointId,
    },
    /// The holder's new value would not be read as the same container: the
    /// encoding the chain names would not be found in it, or a point beside
    /// the written one would be lost (module doc, "Siblings kept"; bn-34au).
    #[error(
        "writing there would change how the value of {id} is read: the points beside it would be lost"
    )]
    ContainerChanges {
        /// The holder whose value would read differently.
        id: PointId,
    },
}

/// The new value of `point`'s outermost point that puts `payload` at
/// `point`.
///
/// It re-encodes outwards through each link of the chain in the style of
/// the original values in `points` (the points of the same extraction).
/// Writing `point.value` gives the outermost point's value unchanged.
///
/// # Errors
///
/// [`WriteError`]: not nested, a holder missing from `points`, a JWT link
/// without [`WriteOptions::jwt`], an unknown encoding, a holder value that
/// does not decode to the inner address, or a chain over
/// [`MAX_NESTED_DEPTH`].
pub fn rewrite<'a>(
    points: &'a [Point],
    point: &'a Point,
    payload: &str,
    options: WriteOptions,
) -> Result<Rewrite<'a>, WriteError> {
    if !matches!(point.address, Address::Nested { .. }) {
        return Err(WriteError::NotNested {
            id: point.id.clone(),
        });
    }
    if depth(&point.address) > MAX_NESTED_DEPTH {
        return Err(WriteError::TooDeep {
            id: point.id.clone(),
        });
    }
    if read_only(point) && !options.jwt {
        return Err(WriteError::ReadOnly {
            id: point.id.clone(),
        });
    }
    let mut current = point;
    let mut value = payload.to_owned();
    // The written leaf itself may stop being a leaf (an emptied XML
    // element); a holder further out may not.
    let mut written_leaf = true;
    while let Address::Nested {
        outer,
        encoding,
        inner,
    } = &current.address
    {
        let encoding =
            Encoding::from_name(encoding).ok_or_else(|| WriteError::UnknownEncoding {
                id: point.id.clone(),
                encoding: crate::redact::cut_for_message(encoding, 32),
            })?;
        let holder_id = PointId::of(outer.location, &outer.address);
        let holder =
            points
                .iter()
                .find(|p| p.id == holder_id)
                .ok_or_else(|| WriteError::OuterMissing {
                    id: holder_id.clone(),
                })?;
        let written = rewrite_link(&holder.value, encoding, inner, &value).ok_or_else(|| {
            WriteError::Stale {
                id: holder_id.clone(),
            }
        })?;
        let exempt = written_leaf.then_some(&**inner);
        if !keeps_siblings(&holder.value, &written, encoding, exempt) {
            return Err(WriteError::ContainerChanges { id: holder_id });
        }
        written_leaf = false;
        value = written;
        current = holder;
    }
    Ok(Rewrite {
        outermost: current,
        value,
    })
}

/// What [`add`] left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Added {
    /// The cap or [`MAX_NESTED_WORK`] left nested points out.
    pub(super) cut: bool,
    /// A value is a JWT the shared token reader refuses
    /// ([`super::Note::jwt_refused`]): no point was read inside it. The
    /// refusal to say ([`jwt::Refusal::keep`]).
    pub(super) jwt_refused: Option<jwt::Refusal>,
}

/// Adds the nested points of `points` (breadth first, after them) while
/// there is room under [`MAX_POINTS`], and says what was left out.
pub(super) fn add(points: &mut Vec<Point>) -> Added {
    let mut work = Work {
        left: MAX_NESTED_WORK,
    };
    let mut out = Added::default();
    let mut at = 0;
    while at < points.len() {
        let parent = &points[at];
        at += 1;
        if !parent.present || parent.file || depth(&parent.address) >= MAX_NESTED_DEPTH {
            continue;
        }
        let room = MAX_POINTS.saturating_sub(points.len());
        // With no room, still look (for one leaf) so the cut is noted.
        let Some(found) = decode(&parent.value, room.max(1), &mut work, &mut out.jwt_refused)
        else {
            if work.left == 0 {
                out.cut = true;
                return out;
            }
            continue;
        };
        if room == 0 {
            out.cut = true;
            continue;
        }
        out.cut |= found.more;
        let parent = parent.clone();
        let encoding = found.encoding.as_str();
        for leaf in found.leaves {
            let name = format!("{}>{encoding}>{}", parent.name, leaf.name);
            if let Some(point) = Point::nested(&parent, encoding, leaf.step, name, leaf.value) {
                points.push(point);
            }
        }
        if work.left == 0 {
            out.cut = true;
            return out;
        }
    }
    out
}

/// The budget of [`MAX_NESTED_WORK`].
struct Work {
    left: usize,
}

impl Work {
    /// Spends `bytes`; false (and nothing left) when they are not there.
    const fn take(&mut self, bytes: usize) -> bool {
        if bytes > self.left {
            self.left = 0;
            false
        } else {
            self.left -= bytes;
            true
        }
    }
}

/// One point inside a decoded value.
struct Leaf {
    step: Step,
    name: String,
    value: String,
}

/// The points of one value under its first encoding that gives any.
struct Found {
    encoding: Encoding,
    leaves: Vec<Leaf>,
    /// More leaves than the room asked for.
    more: bool,
}

/// Which structures are read inside a decoding (JSON always is).
#[derive(Clone, Copy)]
struct Structures {
    xml: bool,
    /// Fewest pairs a form needs; 0: no form.
    form: usize,
}

/// The points of `value` under its first encoding that gives any;
/// `jwt_refused` keeps the refusal when it is a JWT the shared reader
/// refuses.
fn decode(
    value: &str,
    room: usize,
    work: &mut Work,
    jwt_refused: &mut Option<jwt::Refusal>,
) -> Option<Found> {
    if value.is_empty() || value.len() > MAX_POINT_VALUE.saturating_sub(4) {
        return None;
    }
    for encoding in Encoding::ALL {
        if !work.take(value.len()) {
            return None;
        }
        let Some((doc, wrapped)) = unwrap(encoding, value) else {
            if encoding == Encoding::Jwt
                && let Some(refusal) = refused_jwt(value)
            {
                jwt::Refusal::keep(jwt_refused, refusal);
            }
            continue;
        };
        let (leaves, more) = structure(&doc, wrapped.structures(), room, work);
        if !leaves.is_empty() {
            return Some(Found {
                encoding,
                leaves,
                more,
            });
        }
        if work.left == 0 {
            return None;
        }
    }
    None
}

/// The leaves of a decoded document, at most `room`, and whether there
/// were more.
fn structure(doc: &str, allow: Structures, room: usize, work: &mut Work) -> (Vec<Leaf>, bool) {
    let trimmed = doc.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return json_leaves(doc, room, work);
    }
    if allow.xml && trimmed.starts_with('<') {
        return xml_leaves(doc, room);
    }
    if allow.form > 0 {
        return form_leaves(doc, room, allow.form);
    }
    (Vec::new(), false)
}

// ---- encodings ---------------------------------------------------------------

/// How a value was wrapped around its document, read from the value.
enum Wrapped {
    /// `text`: raw JSON (`None`) or percent-encoded text.
    Text(Option<UrlStyle>),
    /// `base64`, inside an optional percent-encoding.
    Base64(Option<UrlStyle>, B64Style),
    Jwt {
        /// The header segment, as sent.
        header: String,
        /// The signature segment, as sent.
        signature: String,
    },
}

impl Wrapped {
    /// Which inner structures are read inside (module doc, "What is
    /// tried"): raw text and a JWT payload are JSON only.
    const fn structures(&self) -> Structures {
        match self {
            Self::Text(None) | Self::Jwt { .. } => Structures {
                xml: false,
                form: 0,
            },
            // One URL-encoded `name=value` is too often a value with an
            // `=` in it (a token's padding, `a=b` text): it would put a
            // piece of a value into an id. Two pairs are a form.
            Self::Text(Some(_)) => Structures { xml: true, form: 2 },
            Self::Base64(..) => Structures { xml: true, form: 1 },
        }
    }
}

/// A JSON object or array, as it is.
fn is_json_container(text: &str) -> bool {
    let t = text.trim_start();
    (t.starts_with('{') || t.starts_with('['))
        && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

/// The document inside `value` under `encoding`, and how to wrap a new one
/// the same way; `None` without the evidence or the round trip.
fn unwrap(encoding: Encoding, value: &str) -> Option<(String, Wrapped)> {
    match encoding {
        Encoding::Text => {
            if is_json_container(value) {
                return Some((value.to_owned(), Wrapped::Text(None)));
            }
            url_decode(value).map(|(doc, style)| (doc, Wrapped::Text(Some(style))))
        }
        Encoding::Base64 => {
            if percent::escapes(value) == 0 {
                let (doc, b64) = b64_decode(value)?;
                return Some((doc, Wrapped::Base64(None, b64)));
            }
            let (text, url) = url_decode(value)?;
            let (doc, b64) = b64_decode(&text)?;
            Some((doc, Wrapped::Base64(Some(url), b64)))
        }
        Encoding::Jwt => jwt_payload(value),
    }
}

/// `doc` wrapped as the original was.
fn wrap(wrapped: &Wrapped, doc: &str) -> String {
    match wrapped {
        Wrapped::Text(None) => doc.to_owned(),
        Wrapped::Text(Some(style)) => url_encode(doc.as_bytes(), style),
        Wrapped::Base64(None, b64) => b64_encode(doc.as_bytes(), *b64),
        Wrapped::Base64(Some(url), b64) => {
            url_encode(b64_encode(doc.as_bytes(), *b64).as_bytes(), url)
        }
        Wrapped::Jwt { header, signature } => {
            format!("{header}.{}.{signature}", URL_SAFE_NO_PAD.encode(doc))
        }
    }
}

/// The refusal when `value` has a JWT's shape and the shared reader refuses
/// its header or claims (bn-1yzh). Asked only when [`jwt_payload`] gave
/// nothing.
fn refused_jwt(value: &str) -> Option<jwt::Refusal> {
    if value.trim() != value || !jwt::looks_like(value) {
        return None;
    }
    match jwt::parse(value, MAX_POINT_VALUE) {
        Err(crate::codec_text::CodecError::Refused(refusal)) => Some(refusal),
        _ => None,
    }
}

/// The payload of a JWT and how to wrap a new one. The header and claims
/// are read by the shared token reader (`jwt::parse`): a key twice, or
/// nesting too deep, gives `None`, never the last of two keys.
fn jwt_payload(value: &str) -> Option<(String, Wrapped)> {
    if value.trim() != value || !jwt::looks_like(value) {
        return None;
    }
    jwt::parse(value, MAX_POINT_VALUE).ok()?;
    let mut parts = value.split('.');
    let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
    let (bytes, _) = b64::decode(payload, MAX_POINT_VALUE).ok()?;
    if URL_SAFE_NO_PAD.encode(&bytes) != payload {
        return None;
    }
    let doc = String::from_utf8(bytes).ok()?;
    Some((
        doc,
        Wrapped::Jwt {
            header: header.to_owned(),
            signature: signature.to_owned(),
        },
    ))
}

/// The base64 style of a value (module doc, "Styles").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct B64Style {
    url_safe: bool,
    padded: bool,
}

fn b64_decode(text: &str) -> Option<(String, B64Style)> {
    if text.is_empty() || text.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let (bytes, alphabet) = b64::decode(text, MAX_POINT_VALUE).ok()?;
    let has_pad = text.ends_with('=');
    let url_safe = match alphabet {
        b64::Alphabet::Standard => false,
        b64::Alphabet::UrlSafe => true,
        b64::Alphabet::Either => !has_pad,
    };
    let style = B64Style {
        url_safe,
        padded: has_pad || (!url_safe && text.len().is_multiple_of(4)),
    };
    if b64_encode(&bytes, style) != text {
        return None;
    }
    String::from_utf8(bytes).ok().map(|doc| (doc, style))
}

fn b64_encode(bytes: &[u8], style: B64Style) -> String {
    match (style.url_safe, style.padded) {
        (false, true) => STANDARD.encode(bytes),
        (false, false) => STANDARD_NO_PAD.encode(bytes),
        (true, true) => URL_SAFE.encode(bytes),
        (true, false) => URL_SAFE_NO_PAD.encode(bytes),
    }
}

/// The percent-encoding style of a value (module doc, "Styles").
struct UrlStyle {
    lower: bool,
    /// Bytes the value wrote literally.
    literal: [bool; 256],
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn url_decode(text: &str) -> Option<(String, UrlStyle)> {
    if percent::escapes(text) == 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut style = UrlStyle {
        lower: false,
        literal: [false; 256],
    };
    let mut case_seen = false;
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let high = bytes.get(at + 1).copied();
            let low = bytes.get(at + 2).copied();
            let (Some(h), Some(l)) = (high.and_then(hex_value), low.and_then(hex_value)) else {
                // A bare `%` does not encode back to itself.
                return None;
            };
            for digit in [high, low].into_iter().flatten() {
                if digit.is_ascii_alphabetic() && !case_seen {
                    case_seen = true;
                    style.lower = digit.is_ascii_lowercase();
                }
            }
            out.push(h << 4 | l);
            at += 3;
        } else {
            style.literal[usize::from(byte)] = true;
            out.push(byte);
            at += 1;
        }
    }
    let doc = String::from_utf8(out).ok()?;
    (url_encode(doc.as_bytes(), &style) == text).then_some((doc, style))
}

fn url_encode(bytes: &[u8], style: &UrlStyle) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let digits = if style.lower { LOWER } else { UPPER };
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if byte != b'%' && (unreserved || style.literal[usize::from(byte)]) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(digits[usize::from(byte >> 4)]));
            out.push(char::from(digits[usize::from(byte & 0xf)]));
        }
    }
    out
}

/// Percent-encoding for a form value: unreserved literal, upper-case hex.
fn form_encode(text: &str) -> String {
    url_encode(
        text.as_bytes(),
        &UrlStyle {
            lower: false,
            literal: [false; 256],
        },
    )
}

// ---- structures --------------------------------------------------------------

/// The value at a JSON span: a string's text, else the JSON text as written.
fn json_scalar_text(raw: &str) -> Option<String> {
    if raw.starts_with('"') {
        serde_json::from_str::<String>(raw).ok()
    } else {
        Some(raw.to_owned())
    }
}

fn json_leaves(doc: &str, room: usize, work: &mut Work) -> (Vec<Leaf>, bool) {
    let Ok(value) = serde_json::from_str::<Value>(doc) else {
        return (Vec::new(), false);
    };
    if !value.is_object() && !value.is_array() {
        return (Vec::new(), false);
    }
    let mut paths = Vec::new();
    walk(&value, &mut Vec::new(), &mut paths, room + 1);
    let more = paths.len() > room;
    paths.truncate(room);
    let mut leaves = Vec::with_capacity(paths.len());
    for path in paths {
        if !work.take(doc.len()) {
            return (leaves, true);
        }
        // The exact bytes, so a repeated key gives the value that is there.
        let Some(value) = json_path::locate(doc.as_bytes(), &path)
            .ok()
            .and_then(|span| doc.get(span.start..span.end))
            .and_then(json_scalar_text)
        else {
            continue;
        };
        leaves.push(Leaf {
            name: path.rooted().to_string(),
            step: Step {
                location: Location::Json,
                address: Address::Json { path },
            },
            value,
        });
    }
    (leaves, more)
}

/// Paths of every scalar, keys in byte order, at most `max`.
fn walk(value: &Value, prefix: &mut Vec<Segment>, out: &mut Vec<JsonPath>, max: usize) {
    if out.len() >= max {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                prefix.push(Segment::Key(key.clone()));
                walk(item, prefix, out, max);
                prefix.pop();
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                prefix.push(Segment::Index(index));
                walk(item, prefix, out, max);
                prefix.pop();
            }
        }
        _ => out.push(JsonPath::new(prefix.clone())),
    }
}

fn xml_leaves(doc: &str, room: usize) -> (Vec<Leaf>, bool) {
    let read = xml::read(doc.as_bytes(), room);
    let more = match read.stop {
        Some(xml::Stop::Malformed | xml::Stop::Limit) => return (Vec::new(), false),
        Some(xml::Stop::Full) => true,
        None => false,
    };
    let leaves = read
        .leaves
        .into_iter()
        .filter(|leaf| leaf.span.is_some())
        .map(|leaf| Leaf {
            name: leaf.path.clone(),
            step: Step {
                location: Location::Xml,
                address: Address::Xml { path: leaf.path },
            },
            value: leaf.value,
        })
        .collect();
    (leaves, more)
}

/// One `name=value` pair of a form text: the name and the raw value's
/// byte range.
struct Pair<'a> {
    name: &'a str,
    start: usize,
    end: usize,
}

/// The pairs of a form text by the module doc's evidence; `None` when it
/// is not one.
fn form_pairs(doc: &str) -> Option<Vec<Pair<'_>>> {
    if doc.is_empty() || !doc.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let mut pairs = Vec::new();
    let mut at = 0;
    for raw in doc.split('&') {
        let start = at;
        at += raw.len() + 1;
        let (name, _) = raw.split_once('=')?;
        let name_ok = (1..=MAX_FORM_NAME).contains(&name.len())
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'[' | b']')
            });
        if !name_ok {
            return None;
        }
        pairs.push(Pair {
            name,
            start: start + name.len() + 1,
            end: start + raw.len(),
        });
    }
    let some_value = pairs.iter().any(|p| p.end > p.start);
    // Padded base64 (`dXNlcg==`) has the shape of one empty field.
    let base64 = b64::decode(doc, MAX_POINT_VALUE).is_ok();
    (some_value && !base64).then_some(pairs)
}

fn form_leaves(doc: &str, room: usize, min_pairs: usize) -> (Vec<Leaf>, bool) {
    let Some(pairs) = form_pairs(doc).filter(|p| p.len() >= min_pairs) else {
        return (Vec::new(), false);
    };
    let more = pairs.len() > room;
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut leaves = Vec::new();
    for pair in pairs.into_iter().take(room) {
        let count = seen.entry(pair.name).or_default();
        let occurrence = *count;
        *count += 1;
        let raw = doc.get(pair.start..pair.end).unwrap_or_default();
        leaves.push(Leaf {
            name: pair.name.to_owned(),
            step: Step {
                location: Location::Form,
                address: Address::Name {
                    name: pair.name.to_owned(),
                    occurrence,
                },
            },
            value: percent_decode(raw),
        });
    }
    (leaves, more)
}

// ---- writing -----------------------------------------------------------------

/// `holder` (a value) with `payload` written at `inner` inside its
/// `encoding`; `None` when the value does not decode or `inner` is not in it.
fn rewrite_link(holder: &str, encoding: Encoding, inner: &Step, payload: &str) -> Option<String> {
    let (doc, wrapped) = unwrap(encoding, holder)?;
    let doc = write_leaf(&doc, inner, payload)?;
    Some(wrap(&wrapped, &doc))
}

/// True when `new`, the value `old` takes after a write inside it, is read
/// as `old` was: under `encoding`, with every leaf of `old` but `exempt`
/// (the written leaf, at the innermost link only; module doc, "Siblings
/// kept"). An unchanged value is.
fn keeps_siblings(old: &str, new: &str, encoding: Encoding, exempt: Option<&Step>) -> bool {
    if old == new {
        return true;
    }
    let read = |value: &str| {
        let mut work = Work {
            left: MAX_NESTED_WORK,
        };
        // A refused JWT gives no leaves; only the leaves count here.
        decode(value, MAX_POINTS, &mut work, &mut None)
    };
    // Extraction read `old` under `encoding` (the first that gave a leaf);
    // when it does not now, the points are of another value and the write
    // is not this check's to refuse.
    let Some(before) = read(old).filter(|f| f.encoding == encoding) else {
        return true;
    };
    let Some(after) = read(new).filter(|f| f.encoding == encoding) else {
        return false;
    };
    let kept: HashSet<&Step> = after.leaves.iter().map(|l| &l.step).collect();
    before
        .leaves
        .iter()
        .filter(|l| Some(&l.step) != exempt)
        .all(|l| kept.contains(&l.step))
}

/// `doc` with `[start, end)` replaced by `text`; `None` off a character
/// boundary or out of range.
fn splice(doc: &str, start: usize, end: usize, text: &str) -> Option<String> {
    let (before, after) = (doc.get(..start)?, doc.get(end..)?);
    if start > end {
        return None;
    }
    Some([before, text, after].concat())
}

fn write_leaf(doc: &str, inner: &Step, payload: &str) -> Option<String> {
    match (&inner.location, &inner.address) {
        (Location::Json, Address::Json { path }) => {
            let span = json_path::locate(doc.as_bytes(), path).ok()?;
            let raw = doc.get(span.start..span.end)?;
            let text = if json_scalar_text(raw).as_deref() == Some(payload) {
                raw.to_owned()
            } else if !raw.starts_with('"') && json_scalar(payload) {
                payload.to_owned()
            } else {
                serde_json::to_string(payload).ok()?
            };
            splice(doc, span.start, span.end, &text)
        }
        (Location::Xml, Address::Xml { path }) => {
            let read = xml::read(doc.as_bytes(), MAX_POINTS);
            let leaf = read.leaves.into_iter().find(|l| &l.path == path)?;
            let (start, end) = leaf.span?;
            let text = if leaf.value == payload {
                doc.get(start..end)?.to_owned()
            } else {
                xml_escape(payload)
            };
            splice(doc, start, end, &text)
        }
        (Location::Form, Address::Name { name, occurrence }) => {
            let pairs = form_pairs(doc)?;
            let pair = pairs.iter().filter(|p| p.name == name).nth(*occurrence)?;
            let raw = doc.get(pair.start..pair.end)?;
            let text = if percent_decode(raw) == payload {
                raw.to_owned()
            } else {
                form_encode(payload)
            };
            splice(doc, pair.start, pair.end, &text)
        }
        _ => None,
    }
}

/// A JSON number, boolean or `null` with no space around it: what is
/// written as is into a non-string JSON leaf.
fn json_scalar(text: &str) -> bool {
    text.trim() == text
        && matches!(
            serde_json::from_str::<Value>(text),
            Ok(Value::Number(_) | Value::Bool(_) | Value::Null)
        )
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests;
