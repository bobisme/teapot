//! Body comparison on decoded content, by sniffed type: JSON structurally, text
//! by line, binary by length and hash; completeness states respected.
//!
//! # Pipeline
//!
//! 1. A body over the decode input cap (`decode.max_input`, 20 MiB) is not
//!    decoded: it is compared by captured length and hash only
//!    ([`CompareMode::Hashed`]). Two bodies held by hash in the store are
//!    compared without loading them.
//! 2. Otherwise the bodies' bytes are fetched, the `Content-Encoding` is
//!    undone with the limits of [`crate::decode`], and each side is sniffed
//!    ([`crate::sniff`]).
//! 3. Both JSON and both complete: structural diff ([`CompareMode::Json`]).
//!    Both text (or empty): line diff ([`CompareMode::Text`]). Anything else:
//!    length and hash of the decoded bytes ([`CompareMode::Binary`]).
//! 4. [`Equality`] says what may be claimed (below), and `similarity` is the
//!    number defined in [`super::similarity`].
//!
//! # Completeness
//!
//! A side is *whole* when its body is `complete` and its content coding
//! decoded to the end. If either side is not whole, JSON is not parsed (a cut
//! document is not a document) and the verdict is:
//!
//! - [`Equality::Different`] when the two byte strings disagree somewhere both
//!   have bytes, or when the shorter one is whole and the other is longer;
//! - otherwise [`Equality::Undetermined`]: never `Equal`.
//!
//! Owner: bn-xdq.

use std::borrow::Cow;

use schemars::JsonSchema;
use serde::Serialize;

use super::json::{self, JsonDiff};
use super::similarity::{self, token_similarity};
use super::text::{TextDiff, diff_text};
use super::{BodyResolver, Budget, DiffLimits, Side};
use crate::decode::{ChainError, Status, decode_body};
use crate::flow::{Body, BodyGap, BodyHash, BodyRef, Completeness, Headers};
use crate::sniff::{Kind, Sniff, sniff_message};

/// What can be said about two bodies being the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Equality {
    /// Whole on both sides and equal (JSON: equal as values; text: equal as
    /// decoded text; otherwise equal bytes).
    Equal,
    /// Known to differ.
    Different,
    /// Not known: a side is truncated, interrupted, partly decoded or
    /// unavailable, and what is there does not already differ; or the bodies
    /// are over the decode cap and their content codings differ.
    Undetermined,
}

/// How the bodies were compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompareMode {
    /// Identical stored bytes and codings and whole: nothing was decoded.
    Identical,
    /// Structurally, as JSON ([`BodyDetail::Json`]).
    Json,
    /// By line ([`BodyDetail::Text`]).
    Text,
    /// By length and hash of the decoded bytes.
    Binary,
    /// By stored length and hash only: over the decode cap.
    Hashed,
    /// A body could not be fetched.
    Unavailable,
}

/// How good the `similarity` number is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SimilarityBasis {
    /// The decoded content is identical: 1.0.
    Identical,
    /// Token similarity over all tokens.
    Tokens,
    /// Token similarity over the first tokens only (a body had more than the
    /// limit).
    TokensPartial,
    /// Binary: 1.0 or 0.0 by equal bytes.
    Bytes,
    /// Not computed (hashed or unavailable bodies): 0.0 when not identical.
    NotComputed,
}

/// Why a side could not be judged whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    /// Only a prefix was captured (over the cap).
    Truncated,
    /// The body ended early.
    Interrupted,
    /// The body is still arriving: only what was stored so far (bn-2xer).
    Partial,
    /// Decoding stopped at a limit.
    DecodeTruncated,
    /// The coded bytes are corrupt, or ask for too much memory.
    DecodeMalformed,
    /// The body's bytes are not in the store.
    Unavailable,
    /// The head announces a body, and the flow holds none (an import without
    /// it).
    Missing,
}

/// `diff` where a side holds no body though it had one or may have
/// (`gaps`, of `a` and `b`): nothing can be said of the two bodies, so what
/// comparing it as an empty one gave is dropped.
pub(super) fn with_gaps(diff: BodyDiff, gaps: [Option<BodyGap>; 2]) -> BodyDiff {
    if gaps == [None, None] {
        return diff;
    }
    let mut incomplete = diff.incomplete;
    for (side, gap) in [Side::A, Side::B].into_iter().zip(gaps) {
        incomplete.extend(gap.map(|gap| Incomplete {
            side,
            reason: gap.into(),
        }));
    }
    BodyDiff {
        equality: Equality::Undetermined,
        mode: CompareMode::Unavailable,
        similarity: 0.0,
        similarity_basis: SimilarityBasis::NotComputed,
        incomplete,
        detail: BodyDetail::None,
        ..diff
    }
}

impl BodyDiff {
    /// The similarity; `None` when nothing is known of it.
    pub(super) fn known_similarity(&self) -> Option<f64> {
        let unknown = self.equality == Equality::Undetermined
            && self.similarity_basis == SimilarityBasis::NotComputed;
        (!unknown).then_some(self.similarity)
    }
}

impl From<BodyGap> for IncompleteReason {
    fn from(gap: BodyGap) -> Self {
        match gap {
            BodyGap::Open => Self::Partial,
            BodyGap::Lost => Self::Interrupted,
            BodyGap::NotStored => Self::Missing,
        }
    }
}

/// A side of the pair that could not be judged whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Incomplete {
    /// Which flow.
    pub side: Side,
    /// Why.
    pub reason: IncompleteReason,
}

/// Facts about one side's body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct BodyInfo {
    /// The message has a body section (an empty body is present; a missing
    /// one is not).
    pub present: bool,
    /// Captured bytes, as stored (still content-encoded).
    pub captured_len: u64,
    /// Completeness as recorded.
    pub completeness: Option<Completeness>,
    /// Bytes after decoding, when decoding ran.
    pub decoded_len: Option<u64>,
    /// What the content is (`json`, `text`, `binary`, ...), when sniffed.
    pub kind: Option<String>,
    /// Fingerprint of the compared bytes: `blake3:<hex>` for a stored body
    /// compared by its store hash, else `fnv1a64:<hex>` (not cryptographic;
    /// for display and quick checks, never used to claim equality). Filled in
    /// binary and hashed modes.
    pub hash: Option<String>,
    /// A `Content-Encoding` that could not be undone, so the stored bytes
    /// were compared as they are.
    pub decode_note: Option<String>,
}

/// The detail that goes with a [`CompareMode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BodyDetail {
    /// No detail: the bodies were identical, binary, hashed or unavailable.
    None,
    /// Structural JSON changes.
    Json(JsonDiff),
    /// Line changes.
    Text(TextDiff),
}

/// The difference between two bodies.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct BodyDiff {
    /// What may be claimed.
    pub equality: Equality,
    /// How they were compared.
    pub mode: CompareMode,
    /// Side `a`.
    pub a: BodyInfo,
    /// Side `b`.
    pub b: BodyInfo,
    /// 0 to 1, defined in [`super::similarity`]; 1.0 only for identical decoded
    /// content.
    pub similarity: f64,
    /// How `similarity` was reached.
    pub similarity_basis: SimilarityBasis,
    /// Sides that could not be judged whole.
    pub incomplete: Vec<Incomplete>,
    /// The detail for `mode`.
    pub detail: BodyDetail,
    /// Steps of work taken (see [`DiffLimits::step_bound`]).
    pub steps: u64,
}

/// A body to compare with the headers of its message.
pub type BodyOf<'a> = (&'a Headers, Option<&'a Body>);

fn fnv1a(bytes: &[u8]) -> String {
    let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("fnv1a64:{hash:016x}")
}

fn raw_reason(body: Option<&Body>) -> Option<IncompleteReason> {
    match body?.completeness {
        Completeness::Complete => None,
        Completeness::Truncated => Some(IncompleteReason::Truncated),
        Completeness::Interrupted => Some(IncompleteReason::Interrupted),
        Completeness::Partial => Some(IncompleteReason::Partial),
    }
}

fn base_info(body: Option<&Body>) -> BodyInfo {
    BodyInfo {
        present: body.is_some(),
        captured_len: body.map_or(0, |b| b.captured_len),
        completeness: body.map(|b| b.completeness),
        ..BodyInfo::default()
    }
}

/// The stored bytes of a body: borrowed when held in memory, fetched when
/// held by hash. A missing body is empty.
fn fetch<'a>(body: Option<&'a Body>, resolver: &dyn BodyResolver) -> Option<Cow<'a, [u8]>> {
    match body.map(|b| &b.content) {
        None => Some(Cow::Borrowed(&[])),
        Some(BodyRef::Bytes(bytes)) => Some(Cow::Borrowed(bytes.as_bytes())),
        Some(BodyRef::Hash(hash)) => resolver.resolve(hash).map(Cow::Owned),
    }
}

const fn store_hash(body: Option<&Body>) -> Option<&BodyHash> {
    match body {
        Some(Body {
            content: BodyRef::Hash(hash),
            ..
        }) => Some(hash),
        _ => None,
    }
}

/// Stored length: what was captured, or the held bytes if longer (a body
/// built in memory may disagree with its own `captured_len`; never trust it
/// to be small).
fn stored_len(body: Option<&Body>) -> u64 {
    body.map_or(0, |b| match &b.content {
        BodyRef::Bytes(bytes) => bytes.as_bytes().len() as u64,
        BodyRef::Hash(_) => b.captured_len,
    })
}

/// The verdict for two byte strings when sides may be cut short (module docs).
fn bytes_verdict(a: &[u8], whole_a: bool, b: &[u8], whole_b: bool) -> Equality {
    let shortest = a.len().min(b.len());
    let common = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    if common < shortest {
        Equality::Different
    } else if a.len() == b.len() {
        if whole_a && whole_b {
            Equality::Equal
        } else {
            Equality::Undetermined
        }
    } else if (a.len() < b.len() && whole_a) || (b.len() < a.len() && whole_b) {
        Equality::Different
    } else {
        Equality::Undetermined
    }
}

/// One side after decoding.
struct Decoded<'a> {
    data: Cow<'a, [u8]>,
    whole: bool,
    reason: Option<IncompleteReason>,
    note: Option<String>,
}

fn decode_side<'a>(headers: &Headers, raw: &'a [u8], limits: &DiffLimits) -> Decoded<'a> {
    if !headers.contains(b"content-encoding") {
        if raw.len() > limits.decode.max_output {
            return Decoded {
                data: Cow::Borrowed(raw.get(..limits.decode.max_output).unwrap_or_default()),
                whole: false,
                reason: Some(IncompleteReason::DecodeTruncated),
                note: None,
            };
        }
        return Decoded {
            data: Cow::Borrowed(raw),
            whole: true,
            reason: None,
            note: None,
        };
    }
    match decode_body(headers, raw, &limits.decode) {
        Ok(decoded) => {
            let reason = match decoded.status {
                Status::Complete => None,
                Status::Truncated { .. } => Some(IncompleteReason::DecodeTruncated),
                Status::Malformed { .. } | Status::WindowTooLarge { .. } => {
                    Some(IncompleteReason::DecodeMalformed)
                }
            };
            Decoded {
                whole: reason.is_none(),
                reason,
                data: Cow::Owned(decoded.data),
                note: None,
            }
        }
        Err(error @ (ChainError::UnknownCoding(_) | ChainError::TooDeep { .. })) => Decoded {
            data: Cow::Borrowed(raw),
            whole: true,
            reason: None,
            note: Some(error.to_string()),
        },
    }
}

/// The text of a sniffed body, for kinds that are text; empty is empty text.
fn text_of(sniff: &Sniff, data: &[u8], limits: &DiffLimits) -> Option<String> {
    if sniff.kind == Kind::Empty {
        return Some(String::new());
    }
    sniff.text(data, limits.decode.max_output).map(|t| t.text)
}

const fn is_json(kind: &Kind) -> bool {
    matches!(kind, Kind::Json | Kind::GraphQl { .. })
}

/// Compare two bodies, each with the headers of its message (for the
/// `Content-Encoding` and `Content-Type`). `None` is a message with no body
/// section and compares as empty.
///
/// Never panics. The work is bounded as the module docs of [`super`] say.
#[must_use]
pub fn diff_bodies(
    a: BodyOf<'_>,
    b: BodyOf<'_>,
    resolver: &dyn BodyResolver,
    limits: &DiffLimits,
) -> BodyDiff {
    let mut out = BodyDiff {
        equality: Equality::Undetermined,
        mode: CompareMode::Unavailable,
        a: base_info(a.1),
        b: base_info(b.1),
        similarity: 0.0,
        similarity_basis: SimilarityBasis::NotComputed,
        incomplete: Vec::new(),
        detail: BodyDetail::None,
        steps: 0,
    };
    for (side, body) in [(Side::A, a.1), (Side::B, b.1)] {
        if let Some(reason) = raw_reason(body) {
            out.incomplete.push(Incomplete { side, reason });
        }
    }
    // The same stored bytes under the same codings decode the same.
    let same_coding =
        a.0.get_all(b"content-encoding")
            .eq(b.0.get_all(b"content-encoding"));
    let cap = limits.decode.max_input as u64;
    if stored_len(a.1) > cap || stored_len(b.1) > cap {
        // No coding changes what an empty body holds.
        let comparable = same_coding || stored_len(a.1) == 0 || stored_len(b.1) == 0;
        return diff_hashed(out, a.1, b.1, comparable, resolver);
    }
    // They are the same by their hash too, whether or not the store still has
    // them.
    let same_hash = store_hash(a.1).is_some() && store_hash(a.1) == store_hash(b.1);
    if same_hash && same_coding && out.incomplete.is_empty() {
        return identical(out);
    }
    let (Some(raw_a), Some(raw_b)) = (fetch(a.1, resolver), fetch(b.1, resolver)) else {
        for (side, body) in [(Side::A, a.1), (Side::B, b.1)] {
            if fetch(body, resolver).is_none() {
                out.incomplete.push(Incomplete {
                    side,
                    reason: IncompleteReason::Unavailable,
                });
            }
        }
        return out;
    };
    if raw_a == raw_b && same_coding && out.incomplete.is_empty() {
        return identical(out);
    }
    compare_decoded(out, (a.0, &raw_a), (b.0, &raw_b), limits)
}

/// `out` for two whole bodies of the same bytes.
fn identical(out: BodyDiff) -> BodyDiff {
    BodyDiff {
        equality: Equality::Equal,
        mode: CompareMode::Identical,
        similarity: 1.0,
        similarity_basis: SimilarityBasis::Identical,
        ..out
    }
}

fn compare_decoded(
    mut out: BodyDiff,
    a: (&Headers, &[u8]),
    b: (&Headers, &[u8]),
    limits: &DiffLimits,
) -> BodyDiff {
    let da = decode_side(a.0, a.1, limits);
    let db = decode_side(b.0, b.1, limits);
    for (side, d) in [(Side::A, &da), (Side::B, &db)] {
        if let Some(reason) = d.reason {
            out.incomplete.push(Incomplete { side, reason });
        }
    }
    out.a.decoded_len = Some(da.data.len() as u64);
    out.b.decoded_len = Some(db.data.len() as u64);
    out.a.decode_note.clone_from(&da.note);
    out.b.decode_note.clone_from(&db.note);
    let sniff_a = sniff_message(a.0, &da.data);
    let sniff_b = sniff_message(b.0, &db.data);
    out.a.kind = Some(sniff_a.kind.name().to_owned());
    out.b.kind = Some(sniff_b.kind.name().to_owned());
    let whole_a = da.whole && raw_whole(&out, Side::A);
    let whole_b = db.whole && raw_whole(&out, Side::B);
    let mut budget = Budget::new(limits.max_steps);
    let texts = (
        text_of(&sniff_a, &da.data, limits),
        text_of(&sniff_b, &db.data, limits),
    );
    let identical_bytes = da.data == db.data;

    // Json needs both documents whole and small; anything else falls through
    // to text, then to bytes.
    let parsed = match (&texts.0, &texts.1) {
        (Some(ta), Some(tb))
            if whole_a
                && whole_b
                && is_json(&sniff_a.kind)
                && is_json(&sniff_b.kind)
                && da.data.len().max(db.data.len()) <= limits.max_structured_bytes =>
        {
            json::parse(ta).ok().zip(json::parse(tb).ok())
        }
        _ => None,
    };
    let verdict_from_bytes = || bytes_verdict(&da.data, whole_a, &db.data, whole_b);
    if let Some((va, vb)) = parsed {
        let diff = json::diff_json(&va, &vb, limits, &mut budget);
        out.mode = CompareMode::Json;
        out.equality = if diff.is_empty() {
            Equality::Equal
        } else {
            Equality::Different
        };
        out.detail = BodyDetail::Json(diff);
    } else if let (Some(ta), Some(tb)) = (&texts.0, &texts.1) {
        let diff = diff_text(ta, tb, limits, &mut budget);
        out.mode = CompareMode::Text;
        out.equality = if whole_a && whole_b {
            if diff.is_empty() {
                Equality::Equal
            } else {
                Equality::Different
            }
        } else {
            verdict_from_bytes()
        };
        out.detail = BodyDetail::Text(diff);
    } else {
        out.mode = CompareMode::Binary;
        out.equality = verdict_from_bytes();
        out.a.hash = Some(fnv1a(&da.data));
        out.b.hash = Some(fnv1a(&db.data));
    }

    // Similarity.
    if let (CompareMode::Json | CompareMode::Text, (Some(ta), Some(tb))) = (out.mode, &texts) {
        let s = token_similarity(ta, tb, limits.max_tokens, &mut budget);
        let identical = ta == tb || out.equality == Equality::Equal;
        out.similarity = similarity::finish(s.value, identical);
        out.similarity_basis = if identical {
            SimilarityBasis::Identical
        } else if s.partial {
            SimilarityBasis::TokensPartial
        } else {
            SimilarityBasis::Tokens
        };
    } else {
        out.similarity = if identical_bytes { 1.0 } else { 0.0 };
        out.similarity_basis = if identical_bytes {
            SimilarityBasis::Identical
        } else {
            SimilarityBasis::Bytes
        };
    }
    out.steps = budget.steps;
    out
}

/// True when the recorded completeness of `side` is `complete`.
fn raw_whole(out: &BodyDiff, side: Side) -> bool {
    !out.incomplete.iter().any(|i| {
        i.side == side
            && matches!(
                i.reason,
                IncompleteReason::Truncated
                    | IncompleteReason::Interrupted
                    | IncompleteReason::Partial
            )
    })
}

/// Over the decode cap: stored length and hash only. They say nothing of the
/// content of two bodies whose codings differ (not `comparable`).
fn diff_hashed(
    mut out: BodyDiff,
    a: Option<&Body>,
    b: Option<&Body>,
    comparable: bool,
    resolver: &dyn BodyResolver,
) -> BodyDiff {
    out.mode = CompareMode::Hashed;
    if !comparable {
        out.a.hash = store_hash(a).map(|h| format!("blake3:{h}"));
        out.b.hash = store_hash(b).map(|h| format!("blake3:{h}"));
        return out;
    }
    let whole_a = a.is_none_or(Body::is_complete);
    let whole_b = b.is_none_or(Body::is_complete);
    let (la, lb) = (stored_len(a), stored_len(b));
    if la != lb {
        out.equality = if (la < lb && whole_a) || (lb < la && whole_b) {
            Equality::Different
        } else {
            Equality::Undetermined
        };
        out.a.hash = store_hash(a).map(|h| format!("blake3:{h}"));
        out.b.hash = store_hash(b).map(|h| format!("blake3:{h}"));
        return out;
    }
    let same = if let (Some(ha), Some(hb)) = (store_hash(a), store_hash(b)) {
        out.a.hash = Some(format!("blake3:{ha}"));
        out.b.hash = Some(format!("blake3:{hb}"));
        ha == hb
    } else {
        let (Some(ra), Some(rb)) = (fetch(a, resolver), fetch(b, resolver)) else {
            out.mode = CompareMode::Unavailable;
            for (side, body) in [(Side::A, a), (Side::B, b)] {
                if fetch(body, resolver).is_none() {
                    out.incomplete.push(Incomplete {
                        side,
                        reason: IncompleteReason::Unavailable,
                    });
                }
            }
            return out;
        };
        out.a.hash = Some(store_hash(a).map_or_else(|| fnv1a(&ra), |h| format!("blake3:{h}")));
        out.b.hash = Some(store_hash(b).map_or_else(|| fnv1a(&rb), |h| format!("blake3:{h}")));
        ra == rb
    };
    out.equality = if !same {
        Equality::Different
    } else if whole_a && whole_b {
        Equality::Equal
    } else {
        Equality::Undetermined
    };
    if same {
        out.similarity = 1.0;
        out.similarity_basis = SimilarityBasis::Identical;
    }
    out
}
