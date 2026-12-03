//! Structured owner evidence (bn-2xgm): when an `own-data` cell is
//! cleared.
//!
//! Masked equality (module doc of [`super`], "Identity") only shows that
//! each viewer's identity sits at the same places in the two answers. It
//! does not show that the rest of the answer is the viewer's own: a
//! `{"viewer": ...}` envelope or a "Signed in as" banner can wrap another
//! user's data. So `own-data` alone never clears a cell. A cell is cleared
//! as `own-data` only with [`OwnerEvidence`], which is structured, never
//! textual:
//!
//! 1. Every answer (each reference answer and the candidate's) is a whole
//!    JSON document: no cut body, no other content, and no object that
//!    names one member twice, at any depth (review th-1y0naj: a parser
//!    keeps one of the two, but both were delivered; the parse refuses
//!    the repeat before a map drops it).
//! 2. There is exactly one **owner object**: a JSON object, on every
//!    side (review th-29xdd4: a record object inside an array qualifies;
//!    an array never does, a root array included: a members or viewers
//!    list that names the viewer says who may see the data, not whose it
//!    is), with at least one field whose whole value is one of the candidate's
//!    own identity values in the candidate's answer and one of the
//!    reference's own values, at the same path, in every reference answer.
//!    Such a field *follows the identity*. Every following field of the
//!    owner, on every side, must match a value its session *declared*
//!    (review cr-2jh1ud: a derived value, from a token's claims, a login
//!    macro's literal or a "who am I" answer, is what the target can set;
//!    it still feeds the leak signal, but proves no owner). Fields of one
//!    object count as one owner (`owner.email` and `owner.name`); two
//!    objects are competing owners and give no evidence. An owner object
//!    inside a known envelope (a top-level key in [`ENVELOPE_KEYS`]:
//!    `user`, `viewer`, `me`, `session`, `account`, ...) does not count:
//!    an envelope names who asks, not whose the data is. Headers are never
//!    read for it. Paths are read with identity values in keys masked
//!    (`{"alice":{..}}` is at `["{identity}"]`); when two objects or arrays
//!    (or one and a leaf) reach one path that way on any side (review
//!    th-233e2r: `{"alice":{..},"alice@x":{..}}`), the path names no one
//!    container, and the whole document gives no evidence, before any
//!    owner is chosen. Each side's identity leaves are then read on their
//!    own (review th-3riji1): outside the envelope, every leaf whose whole
//!    value is an identity value, on every side, is under the owner
//!    object, so the owner is the one object path that holds them on every
//!    side. A second owner only the references hold, an extra identity
//!    leaf only the candidate holds, or one the candidate lacks gives no
//!    evidence.
//! 3. The **protected fields** change: every JSON leaf outside the
//!    envelope and the whole owner object (review th-1q6ybl: every leaf
//!    under the owner, a display name or a nested profile as well as its
//!    following fields, is the owner's; a root owner leaves none, so it
//!    gives no evidence), the leaves named as ids or clocks
//!    (`crate::baseline::VOLATILE_KEYS`) and the leaves that differ
//!    between the reference answers on their own, compared with each
//!    session's identity values masked, raw otherwise (review th-1hmzma:
//!    a change is a raw difference; normalisation never makes one). A leaf
//!    that normalisation reads as a time or a date
//!    (`crate::baseline::classes`) in any answer, with that answer's own
//!    `Date` header (the target's text), is never protected. A protected field is present on every
//!    side, and is no identity value on any side (review th-3riji1: a leaf
//!    one side has and another lacks is never a change). Flags never count (review cr-2jh1ud),
//!    and a path is a flag when it is one on any side that has it (review
//!    th-ilgkr9: a reference string the candidate answers as `true` or
//!    `null` is no change): a boolean or a null, or a leaf named (or under a key named) as a
//!    permission, a role or a flag ([`FLAG_KEYS`], `is_`/`has_`/`can_`
//!    prefixes): what an application varies per viewer around the same
//!    data. At least [`MIN_CHANGED`] must differ between the reference and
//!    the candidate. When none does, the data is the same resource seen by
//!    two viewers: that is not own data; when one does, it may be one
//!    per-viewer field around the same data, so it is too few.
//!
//! Every fact about a leaf (in an envelope, named as an id or a clock, a
//! flag, read as a time, an identity value, a duplicate) is read on every
//! side at its masked path, once, and the owner fields and the protected
//! fields read only that (review th-gozy89): a key masked as an identity
//! can be a reserved envelope key or a volatile name on one side only, and
//! a leaf that one side disqualifies is disqualified. An identity leaf is
//! let off as an envelope's only when it is in an envelope on every side.
//!
//! Anything that keeps the check from reading all of this gives no
//! evidence, and the cell stays as it was, with the [`OwnerGap`] that says
//! why: a truncated identity, an identity pass cut or ambiguous, a body
//! that is cut, not JSON or does not parse, a document past the bounds, a
//! field that holds the other session's value, no owner, competing owners,
//! an owner only inside an envelope, an owner field matched by a derived
//! value, an owner that is an array, not an object, an owner at the
//! document root, two containers at one masked path, a repeated member
//! name, an identity leaf outside the owner on some side, or fewer than [`MIN_CHANGED`]
//! protected fields that changed.
//! Evidence only ever clears; its absence keeps the cell's class and
//! review signal as they were.
//!
//! # What is shown
//!
//! Paths and counts only: the owner object's path, its following fields'
//! paths, and how many protected fields were compared and changed. Never a
//! value, and never a key (reviews th-2zgsq7 and th-28o1wf: a key is the
//! target's text whatever its shape, and a map keyed by e-mails, tokens or
//! all-letter account names would show them). The raw paths stay inside
//! this module; a shown path keeps only the structure: every object key is
//! `[key]`, a key that holds an identity value `["{identity}"]`, and array
//! indices stay (`$.data.owner` is shown as `$[key][key]`, `$.items[0]`
//! as `$[key][0]`). What a field means is told by the counts, not its name.
//! A long shown path is cut and hashed as `crate::baseline` cuts paths.
//!
//! # Bounds
//!
//! Each body is at most `MAX_COMPARE_BODY` bytes (else it is cut), parsed
//! with `serde_json`'s nesting limit, and holds at most [`MAX_LEAVES`]
//! leaves. Each key and leaf is read once by the identity automaton,
//! charged to the comparison's `Budget` as a body scan is; parsing is
//! charged the same way. A budget that runs out makes the field scan cut,
//! so the check gives no evidence.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::identity::{Hits, Masker, Whose, scan_steps};
use super::{MAX_COMPARE_BODY, Reply};
use crate::baseline::classes::{self, ClassCtx};
use crate::baseline::{is_volatile_key, path_key, render_key};
use crate::diff::Budget;

/// The reason code an `own-data` cell cleared by owner evidence is stored
/// with.
pub const OWNER_EVIDENCE: &str = "owner-evidence";

/// Top-level JSON keys that are a viewer envelope: they name who asks, not
/// whose the data is. Compared lower case with `_`, `-` and `.` removed.
pub const ENVELOPE_KEYS: &[&str] = &[
    "account",
    "currentuser",
    "loggedinuser",
    "me",
    "principal",
    "session",
    "user",
    "viewer",
    "whoami",
];

/// JSON keys whose leaves are flags, never a protected change.
///
/// They name what an application varies per viewer around the same data
/// (review cr-2jh1ud of bn-2xgm); the leaves under them count as flags too.
/// Compared lower case with `_`, `-` and `.` removed.
pub const FLAG_KEYS: &[&str] = &[
    "abilities",
    "access",
    "accesslevel",
    "acl",
    "actions",
    "capabilities",
    "editable",
    "perms",
    "permission",
    "permissions",
    "privileges",
    "readonly",
    "rights",
    "role",
    "roles",
    "scope",
    "scopes",
    "writable",
];

/// The fewest protected fields that must change (beside flags) for owner
/// evidence (review cr-2jh1ud of bn-2xgm): one changed field around the
/// same data is too few.
pub const MIN_CHANGED: u32 = 2;

/// Most leaves one answer may hold for the check (else [`OwnerGap::TooLarge`]).
pub const MAX_LEAVES: usize = 50_000;

/// Most owner field paths an [`OwnerEvidence`] lists.
pub const MAX_SHOWN_FIELDS: usize = 8;

/// What an identity value is replaced with in keys and leaves.
const MARK: &[u8] = b"{identity}";

/// The structured evidence that the candidate's answer is its own data
/// (module doc). Paths and counts only, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OwnerEvidence {
    /// The owner object's path as shown: structure only, every key `[key]`
    /// (`$.data.owner` is `$[key][key]`: module doc, "What is shown").
    pub path: String,
    /// Its fields that follow each session's identity, by path (at most
    /// [`MAX_SHOWN_FIELDS`]).
    pub fields: Vec<String>,
    /// How many fields follow the identity (all of them, also past the
    /// ones listed).
    pub following: u32,
    /// The protected fields compared: JSON leaves outside the envelope and
    /// the whole owner object, not named as ids or clocks, not flags, the
    /// same in every reference answer.
    pub protected: u32,
    /// Of them (with those only the candidate has), how many differ between
    /// the reference and the candidate: at least [`MIN_CHANGED`].
    pub changed: u32,
}

/// Why there is no owner evidence: a stable kebab-case code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OwnerGap {
    /// A session's identity was cut while it was made: a value it lacks
    /// may be the one that names the owner.
    IdentityTruncated,
    /// The identity pass was cut (a match cap, the step budget, no free
    /// sentinel, the masked comparison cut).
    IdentityPartial,
    /// A byte form stands for values of both sessions: whose it is cannot
    /// be told.
    Ambiguous,
    /// An answer is cut (past the read limit, not captured or decoded
    /// whole).
    CutBody,
    /// An answer is not JSON (an HTML banner, text, binary).
    NotJson,
    /// An answer looks like JSON but does not parse (or nests too deep).
    Unparseable,
    /// An answer holds more than [`MAX_LEAVES`] leaves, or the step budget
    /// could not cover it.
    TooLarge,
    /// Only one reference answer: what varies on its own is unknown.
    Unmasked,
    /// A field holds the other session's identity value.
    CrossedIdentity,
    /// No field follows the identity.
    NoOwnerPath,
    /// Fields of more than one object follow the identity: competing
    /// owners.
    SeveralOwnerPaths,
    /// The only fields that follow the identity are inside a viewer
    /// envelope ([`ENVELOPE_KEYS`]).
    EnvelopeOnly,
    /// No protected field differs: the same data seen by two viewers.
    ProtectedUnchanged,
    /// Review cr-2jh1ud of bn-2xgm: a field that follows the identity
    /// matched a value derived for its session (a token's claims, a login
    /// macro's literal, a "who am I" answer: what the target can set), on
    /// some side, not one its session declared.
    IdentityDerived,
    /// Review cr-2jh1ud of bn-2xgm: fewer than [`MIN_CHANGED`] protected
    /// fields (flags left out) differ: one per-viewer field around the same
    /// data is not own data.
    FewChanges,
    /// Review cr-2jh1ud of bn-2xgm (th-1q6ybl): the owner object is the
    /// document root, so no leaf is outside the owner and nothing is
    /// protected.
    OwnerIsRoot,
    /// Review cr-2jh1ud of bn-2xgm (th-29xdd4): the fields that follow the
    /// identity sit in an array (a members or viewers list, a root array),
    /// not in a JSON object, on some side: a list that names the viewer
    /// says who may see the data, not whose it is.
    OwnerNotObject,
    /// Review cr-2jh1ud of bn-2xgm (th-233e2r): on some side, two objects
    /// or arrays (or one and a leaf) reach the same path once identity
    /// values in keys are masked (`{"alice":{..},"alice@x":{..}}`): the
    /// path no longer names one container, so the document gives no
    /// evidence.
    ContainerCollision,
    /// Review cr-2jh1ud of bn-2xgm (th-1y0naj): an object names one member
    /// twice, at any depth, on some side. A parser keeps one of the two;
    /// the other was still delivered, so the structure proves nothing.
    DuplicateMember,
    /// Review cr-2jh1ud of bn-2xgm (th-3riji1): on some side, a leaf whose
    /// whole value is an identity value lies outside the owner object (and
    /// outside the envelope): a second owner, or an identity that would
    /// count as a change.
    IdentityOutsideOwner,
}

impl OwnerGap {
    /// The kebab-case code, as serialized.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentityTruncated => "identity-truncated",
            Self::IdentityPartial => "identity-partial",
            Self::Ambiguous => "ambiguous",
            Self::CutBody => "cut-body",
            Self::NotJson => "not-json",
            Self::Unparseable => "unparseable",
            Self::TooLarge => "too-large",
            Self::Unmasked => "unmasked",
            Self::CrossedIdentity => "crossed-identity",
            Self::NoOwnerPath => "no-owner-path",
            Self::SeveralOwnerPaths => "several-owner-paths",
            Self::EnvelopeOnly => "envelope-only",
            Self::ProtectedUnchanged => "protected-unchanged",
            Self::IdentityDerived => "identity-derived",
            Self::FewChanges => "few-changes",
            Self::OwnerIsRoot => "owner-is-root",
            Self::OwnerNotObject => "owner-not-object",
            Self::ContainerCollision => "container-collision",
            Self::DuplicateMember => "duplicate-member",
            Self::IdentityOutsideOwner => "identity-outside-owner",
        }
    }
}

/// The owner check of one cell: evidence found, or why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "evidence", rename_all = "kebab-case")]
pub enum OwnerCheck {
    /// The answer is the candidate's own data: the cell is cleared.
    Found(OwnerEvidence),
    /// No evidence: the cell keeps its class and its review signal.
    Missing {
        /// Why.
        reason: OwnerGap,
    },
}

impl OwnerCheck {
    /// The evidence, when found.
    #[must_use]
    pub const fn evidence(&self) -> Option<&OwnerEvidence> {
        match self {
            Self::Found(e) => Some(e),
            Self::Missing { .. } => None,
        }
    }

    /// Why not, when missing.
    #[must_use]
    pub const fn gap(&self) -> Option<OwnerGap> {
        match self {
            Self::Found(_) => None,
            Self::Missing { reason } => Some(*reason),
        }
    }
}

impl From<Result<OwnerEvidence, OwnerGap>> for OwnerCheck {
    fn from(r: Result<OwnerEvidence, OwnerGap>) -> Self {
        match r {
            Ok(e) => Self::Found(e),
            Err(reason) => Self::Missing { reason },
        }
    }
}

/// One leaf of an answer, its value masked.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one leaf, each read on its own"
)]
struct Leaf {
    /// The kind and the raw value, identity values masked (review
    /// th-1hmzma of bn-2xgm: a change is a raw difference, never one that
    /// normalisation made).
    text: String,
    /// Review th-1hmzma: normalisation, in this answer's context (its
    /// `Date` header, the target's text), reads a time or a date in it. Such
    /// a leaf is never a protected field, whatever the other answers read.
    classed: bool,
    /// Whose value the whole leaf is.
    whose: Option<Whose>,
    /// Under a top-level envelope key.
    envelope: bool,
    /// Named as an id or a clock (here or above).
    volatile: bool,
    /// Review cr-2jh1ud of bn-2xgm: a flag, never counted as a protected
    /// change: a boolean or a null, or named as a permission, a role or a
    /// flag (here or above, [`is_flag_key`]).
    flag: bool,
    /// The whole value is an identity value its session declared.
    declared: bool,
    /// The object (or array) that holds it: an index into [`Doc::parents`].
    parent: usize,
}

/// One answer, flattened.
#[derive(Default)]
struct Doc {
    leaves: BTreeMap<Box<str>, Leaf>,
    /// The paths of the objects and arrays that hold a leaf.
    parents: Vec<Box<str>>,
    /// Review th-2zgsq7 of bn-2xgm: each of [`Doc::parents`] as shown
    /// ([`show_key`]).
    parents_shown: Vec<Box<str>>,
    /// Review th-2zgsq7: each identity leaf's path as shown.
    shown: BTreeMap<Box<str>, Box<str>>,
    /// Review th-1q6ybl of bn-2xgm: the index in [`Doc::parents`] of the
    /// object or array that holds each one (a smaller index; 0 at the top).
    up: Vec<usize>,
    /// Review th-29xdd4 of bn-2xgm: the paths of the objects among
    /// [`Doc::parents`] (the rest are arrays).
    objects: BTreeSet<Box<str>>,
    /// Review th-233e2r of bn-2xgm: how many source objects and arrays
    /// reached each path (keys masked as identities can bring two to one).
    containers: BTreeMap<Box<str>, u32>,
    /// Review th-233e2r: two containers, or a container and a leaf,
    /// reached one path: the document gives no owner evidence.
    collided: bool,
    /// Paths two keys masked to (`{"alice":1,"alice@x":2}`): never an
    /// owner, never compared.
    dups: BTreeSet<Box<str>>,
    /// What its keys and leaves hold.
    hits: Hits,
}

impl Doc {
    /// The entry above the root at index 0 of [`Doc::parents`].
    fn top(&mut self) {
        self.parents.push("".into());
        self.parents_shown.push("".into());
        self.up.push(0);
    }

    /// Records the object (or array) at `path`, held by `up`: its index in
    /// [`Doc::parents`].
    fn container(&mut self, path: &str, shown: &str, up: usize, object: bool) -> usize {
        let at = self.parents.len();
        self.parents_shown.push(shown.into());
        let seen = self.containers.entry(path.into()).or_insert(0);
        *seen = seen.saturating_add(1);
        self.collided |= *seen > 1 || self.leaves.contains_key(path);
        self.parents.push(path.into());
        self.up.push(up);
        if object {
            self.objects.insert(path.into());
        }
        at
    }
}

/// Whether normalisation, in `ctx`, reads a time or a date in `value`
/// (review th-1hmzma of bn-2xgm), or `value` holds its marker already.
fn is_classed(value: &str, ctx: ClassCtx, budget: &mut Budget) -> bool {
    let mut steps = 0_u64;
    let (norm, _) = classes::normalise(value, ctx, &mut steps);
    budget.count(steps);
    norm.contains(classes::MARK) || value.contains(classes::MARK)
}

/// The raw path and the shown path of `node`'s member keyed `key` (masked).
fn child_paths(node: &Visit<'_>, key: &[u8]) -> (Box<str>, Box<str>) {
    let key = String::from_utf8_lossy(key);
    let mut path = node.path.to_string();
    render_key(&mut path, &key);
    let mut shown = node.shown.to_string();
    show_key(&mut shown, &key);
    (path_key(&path), path_key(&shown))
}

/// Reviews th-2zgsq7 and th-28o1wf of bn-2xgm: `key` (masked) as shown on
/// `path`. Every key is the target's text, whatever its shape (an all-letter
/// key can be a token or an account name), so a shown path keeps only the
/// structure: a key that holds an identity value is `["{identity}"]`, every
/// other key is `[key]`.
fn show_key(path: &mut String, key: &str) {
    if key.as_bytes() == MARK {
        path.push_str("[\"{identity}\"]");
    } else {
        path.push_str("[key]");
    }
}

fn is_envelope_key(key: &str) -> bool {
    let squashed: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .take(40)
        .flat_map(char::to_lowercase)
        .collect();
    ENVELOPE_KEYS.contains(&squashed.as_str())
}

/// Whether `key` names a permission, a role or a flag (review cr-2jh1ud of
/// bn-2xgm): what an application varies per viewer around the same data.
/// `is_`, `has_`, `can_`, `may_` and `allow` prefixes (also camel case:
/// `canEdit`), names ending in `enabled` or `flag`, and [`FLAG_KEYS`].
fn is_flag_key(key: &str) -> bool {
    let prefixed = ["is", "has", "can", "may", "allow"].iter().any(|p| {
        key.get(..p.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(p))
            && key
                .as_bytes()
                .get(p.len())
                .is_none_or(|b| matches!(b, b'_' | b'-') || b.is_ascii_uppercase())
    });
    let squashed: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .take(40)
        .flat_map(char::to_lowercase)
        .collect();
    prefixed
        || squashed.ends_with("enabled")
        || squashed.ends_with("flag")
        || squashed.ends_with("flags")
        || FLAG_KEYS.contains(&squashed.as_str())
}

fn looks_json(reply: &Reply<'_>) -> bool {
    reply
        .headers
        .get(b"content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().windows(4).any(|w| w == b"json"))
        || reply
            .body
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| matches!(b, b'{' | b'['))
}

/// The whole JSON document of `reply`.
fn parse(reply: &Reply<'_>, budget: &mut Budget) -> Result<Value, OwnerGap> {
    if reply.body.len() > MAX_COMPARE_BODY {
        return Err(OwnerGap::CutBody);
    }
    let probe = reply
        .body
        .get(..crate::challenge::MAX_BODY_PREFIX + 1)
        .unwrap_or(reply.body);
    if crate::filter::eval::is_binary_body(probe) || !looks_json(reply) {
        return Err(OwnerGap::NotJson);
    }
    if !budget.spend(scan_steps(reply.body.len())) {
        return Err(OwnerGap::TooLarge);
    }
    // Review th-1y0naj: a repeated member name, at any depth, is caught
    // while parsing, before a map keeps only one of the two.
    let mut de = serde_json::Deserializer::from_slice(reply.body);
    let parsed = Strict::deserialize(&mut de).and_then(|Strict(v)| de.end().map(|()| v));
    parsed.map_err(|e| {
        if e.to_string().starts_with(DUPLICATE) {
            OwnerGap::DuplicateMember
        } else {
            OwnerGap::Unparseable
        }
    })
}

/// The error a repeated member name raises in [`Strict`].
const DUPLICATE: &str = "teapot: duplicate member";

/// A JSON document parsed as [`Value`], refusing an object that names one
/// member twice (review th-1y0naj of bn-2xgm). `serde_json`'s nesting
/// limit still applies.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> serde::de::Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: serde::Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
        Strict::deserialize(de).map(|Strict(v)| v)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            items.push(v);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut members = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if members.contains_key(&key) {
                return Err(serde::de::Error::custom(DUPLICATE));
            }
            let Strict(v) = map.next_value()?;
            members.insert(key, v);
        }
        Ok(Value::Object(members))
    }
}

/// One node to visit: its value, its path (cut as the baseline cuts it),
/// its parent's index in [`Doc::parents`], and whether it is under an
/// envelope or a volatile name.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one node, each inherited on its own"
)]
struct Visit<'v> {
    value: &'v Value,
    path: Box<str>,
    /// The path as shown ([`show_key`]).
    shown: Box<str>,
    parent: usize,
    envelope: bool,
    volatile: bool,
    flag: bool,
    top: bool,
}

/// Flattens `doc` without recursion, every key and leaf read once by
/// `masker` (a key that holds a value is masked in the path).
fn flatten(
    doc: &Value,
    masker: &Masker,
    ctx: ClassCtx,
    budget: &mut Budget,
) -> Result<Doc, OwnerGap> {
    let mut out = Doc::default();
    let mut stack = vec![Visit {
        value: doc,
        path: "$".into(),
        shown: "$".into(),
        parent: 0,
        envelope: false,
        volatile: false,
        flag: false,
        top: true,
    }];
    out.top();
    // Every node pushed gives at least one leaf, so the leaves bound the
    // stack too.
    let room = |out: &Doc, stack: usize, more: usize| {
        out.leaves.len().saturating_add(stack).saturating_add(more) <= MAX_LEAVES
    };
    while let Some(node) = stack.pop() {
        let (kind, text): (char, std::borrow::Cow<'_, str>) = match node.value {
            Value::Object(map) if !map.is_empty() => {
                if !room(&out, stack.len(), map.len()) {
                    return Err(OwnerGap::TooLarge);
                }
                let parent = out.container(&node.path, &node.shown, node.parent, true);
                let mut children = Vec::with_capacity(map.len());
                for (k, v) in map {
                    let field = masker.field(k.as_bytes(), MARK, budget);
                    if field.hits.partial {
                        return Err(OwnerGap::IdentityPartial);
                    }
                    out.hits = out.hits.or(field.hits);
                    let (path, shown) = child_paths(&node, &field.masked);
                    children.push(Visit {
                        value: v,
                        path,
                        shown,
                        parent,
                        envelope: node.envelope || (node.top && is_envelope_key(k)),
                        volatile: node.volatile || is_volatile_key(k),
                        flag: node.flag || is_flag_key(k),
                        top: false,
                    });
                }
                stack.extend(children.into_iter().rev());
                continue;
            }
            Value::Array(items) if !items.is_empty() => {
                if !room(&out, stack.len(), items.len()) {
                    return Err(OwnerGap::TooLarge);
                }
                let parent = out.container(&node.path, &node.shown, node.parent, false);
                for (i, v) in items.iter().enumerate().rev() {
                    stack.push(Visit {
                        value: v,
                        path: path_key(&format!("{}[{i}]", node.path)),
                        shown: path_key(&format!("{}[{i}]", node.shown)),
                        parent,
                        envelope: node.envelope,
                        volatile: node.volatile,
                        flag: node.flag,
                        top: false,
                    });
                }
                continue;
            }
            Value::Object(_) => ('o', "{}".into()),
            Value::Array(_) => ('a', "[]".into()),
            Value::String(s) => ('s', s.as_str().into()),
            Value::Number(n) => ('n', n.to_string().into()),
            Value::Bool(b) => ('b', if *b { "true" } else { "false" }.into()),
            Value::Null => ('z', "null".into()),
        };
        if !room(&out, 0, 1) {
            return Err(OwnerGap::TooLarge);
        }
        let field = masker.field(text.as_bytes(), MARK, budget);
        if field.hits.partial {
            return Err(OwnerGap::IdentityPartial);
        }
        out.hits = out.hits.or(field.hits);
        let value = String::from_utf8_lossy(&field.masked);
        let leaf = Leaf {
            classed: is_classed(&value, ctx, budget),
            text: format!("{kind}{value}"),
            whose: field.whole,
            envelope: node.envelope,
            volatile: node.volatile,
            flag: node.flag || matches!(kind, 'b' | 'z'),
            declared: field.declared,
            parent: node.parent,
        };
        out.collided |= out.containers.contains_key(&node.path);
        if leaf.whose.is_some() {
            out.shown.insert(node.path.clone(), node.shown);
        }
        if out.leaves.insert(node.path.clone(), leaf).is_some() {
            out.dups.insert(node.path);
        }
    }
    Ok(out)
}

/// The owner check (module doc) over the reference answers `references`
/// (the first is the reference; at least two are needed) and the
/// candidate's answer, with `masker`'s values.
pub(super) fn check(
    masker: &Masker,
    references: &[Reply<'_>],
    candidate: Reply<'_>,
    budget: &mut Budget,
) -> Result<OwnerEvidence, OwnerGap> {
    if references.len() < 2 {
        return Err(OwnerGap::Unmasked);
    }
    let read = |r: &Reply<'_>, budget: &mut Budget| -> Result<Doc, OwnerGap> {
        let doc = parse(r, budget)?;
        let ctx = ClassCtx {
            date: r.headers.get(b"date").and_then(classes::http_date_secs),
        };
        flatten(&doc, masker, ctx, budget)
    };
    let mut refs = Vec::with_capacity(references.len());
    for r in references {
        refs.push(read(r, budget)?);
    }
    let cand = read(&candidate, budget)?;
    judge(&refs, &cand)
}

fn judge(refs: &[Doc], cand: &Doc) -> Result<OwnerEvidence, OwnerGap> {
    let ambiguous =
        |d: &Doc| d.hits.ambiguous || d.leaves.values().any(|l| l.whose == Some(Whose::Ambiguous));
    if ambiguous(cand) || refs.iter().any(ambiguous) {
        return Err(OwnerGap::Ambiguous);
    }
    if cand.hits.reference || refs.iter().any(|d| d.hits.candidate) {
        return Err(OwnerGap::CrossedIdentity);
    }
    // Review th-233e2r: a path that two source containers reached (keys
    // masked as identities) names no one container, so no owner can be
    // read anywhere in the document, on any side.
    if cand.collided || refs.iter().any(|d| d.collided) {
        return Err(OwnerGap::ContainerCollision);
    }
    // Review th-gozy89: what every side says about each path, read once;
    // every eligibility check below reads only this.
    let facts = merge(refs, cand);
    let fact = |path: &str| facts.get(path).copied().unwrap_or_default();
    // The fields that follow the identity, by owner object.
    let mut owners: BTreeMap<&str, (Vec<&str>, bool)> = BTreeMap::new();
    for (path, leaf) in &cand.leaves {
        let f = fact(path);
        if leaf.whose != Some(Whose::Candidate) || f.volatile || f.flag || f.classed || f.dup {
            continue;
        }
        let follows = refs.iter().all(|d| {
            d.leaves
                .get(path)
                .is_some_and(|l| l.whose == Some(Whose::Reference))
        });
        if follows {
            let parent = cand.parents.get(leaf.parent).map_or("", |p| &**p);
            let entry = owners.entry(parent).or_insert((Vec::new(), false));
            entry.0.push(path);
            // An envelope on any side makes it an envelope owner.
            entry.1 |= f.envelope;
        }
    }
    let outside: Vec<(&str, &Vec<&str>)> = owners
        .iter()
        .filter(|(_, (_, envelope))| !envelope)
        .map(|(p, (fields, _))| (*p, fields))
        .collect();
    let (owner, fields) = match outside.as_slice() {
        [] if owners.is_empty() => return Err(OwnerGap::NoOwnerPath),
        [] => return Err(OwnerGap::EnvelopeOnly),
        [one] => *one,
        _ => return Err(OwnerGap::SeveralOwnerPaths),
    };
    // Review th-3riji1: each side's identity leaves, read on their own (not
    // only where the candidate has one): outside the envelope, every one
    // is under the owner object, on every side.
    // Review th-gozy89: an identity leaf is let off as an envelope's only
    // when it is in an envelope on every side that has it.
    if std::iter::once(cand).chain(refs).any(|d| {
        d.leaves.iter().any(|(path, l)| {
            l.whose.is_some() && !fact(path).envelope_everywhere() && !under(d, l, owner)
        })
    }) {
        return Err(OwnerGap::IdentityOutsideOwner);
    }
    // Review cr-2jh1ud: every owner field, on every side, must match a
    // value its session declared; a derived value is the target's word.
    let declared = |d: &Doc, path: &str| d.leaves.get(path).is_some_and(|l| l.declared);
    if !fields
        .iter()
        .all(|p| declared(cand, p) && refs.iter().all(|d| declared(d, p)))
    {
        return Err(OwnerGap::IdentityDerived);
    }
    // Review th-29xdd4: the owner is a JSON object on every side; an array
    // that holds the identity (a members list, a root array) is not. A
    // record object inside an array still is.
    if !cand.objects.contains(owner) || refs.iter().any(|d| !d.objects.contains(owner)) {
        return Err(OwnerGap::OwnerNotObject);
    }
    // Review th-1q6ybl: no leaf is outside a root owner, so nothing is
    // protected.
    if owner == "$" {
        return Err(OwnerGap::OwnerIsRoot);
    }
    // Review th-1q6ybl: every leaf under the owner object (its display
    // name, its profile, its record's other fields) is the owner's, not a
    // protected field, on every side.
    // Review th-gozy89: on any side, under the owner too.
    let sides = refs.len().saturating_add(1);
    let eligible = |path: &str| {
        let f = fact(path);
        f.protectable(sides)
            && !std::iter::once(cand)
                .chain(refs)
                .any(|d| d.leaves.get(path).is_some_and(|l| under(d, l, owner)))
    };
    let (protected, changed) = protected_changes(refs, cand, &eligible);
    if changed == 0 {
        return Err(OwnerGap::ProtectedUnchanged);
    }
    if changed < MIN_CHANGED {
        return Err(OwnerGap::FewChanges);
    }
    // Review th-2zgsq7: the raw paths stay here; what leaves shows each key
    // only when it is a plain name.
    let shown_leaf = |p: &str| {
        cand.shown
            .get(p)
            .map_or_else(|| "[path]".to_owned(), ToString::to_string)
    };
    let shown_owner = fields
        .first()
        .and_then(|p| cand.leaves.get(*p))
        .and_then(|l| cand.parents_shown.get(l.parent))
        .map_or_else(|| "[path]".to_owned(), ToString::to_string);
    Ok(OwnerEvidence {
        path: shown_owner,
        fields: fields
            .iter()
            .take(MAX_SHOWN_FIELDS)
            .map(|p| shown_leaf(p))
            .collect(),
        following: u32::try_from(fields.len()).unwrap_or(u32::MAX),
        protected,
        changed,
    })
}

/// Whether `leaf` of `doc` is anywhere under the object or array at
/// `owner`: its parent or any object or array above it.
fn under(doc: &Doc, leaf: &Leaf, owner: &str) -> bool {
    let mut at = leaf.parent;
    loop {
        if doc.parents.get(at).is_some_and(|p| &**p == owner) {
            return true;
        }
        match doc.up.get(at) {
            Some(&next) if next < at => at = next,
            _ => return false,
        }
    }
}

/// The protected fields compared and the ones that changed ([`judge`]):
/// the paths `eligible` lets in (review th-gozy89: decided from every side
/// at once, [`Facts::protectable`]), the same in every reference answer.
/// Values are compared raw (identity values masked): a change is a raw
/// difference (review th-1hmzma).
fn protected_changes(refs: &[Doc], cand: &Doc, eligible: &dyn Fn(&str) -> bool) -> (u32, u32) {
    let Some((first, others)) = refs.split_first() else {
        return (0, 0);
    };
    let (mut protected, mut changed) = (0_u32, 0_u32);
    for (path, leaf) in &first.leaves {
        if !eligible(path) {
            continue;
        }
        let stable = others
            .iter()
            .all(|d| d.leaves.get(path).is_some_and(|l| l.text == leaf.text));
        if !stable {
            continue;
        }
        protected = protected.saturating_add(1);
        if cand.leaves.get(path).is_none_or(|c| c.text != leaf.text) {
            changed = changed.saturating_add(1);
        }
    }
    (protected, changed)
}

/// What every side (the candidate and each reference answer) says about
/// one path (review th-gozy89 of bn-2xgm). A key masked as an identity can
/// be a reserved envelope key, a volatile name or a flag on one side and a
/// plain key on another, so every fact is the union over the sides that
/// have the leaf: one side that disqualifies a leaf disqualifies it.
#[derive(Default, Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one path, each a union over the sides"
)]
struct Facts {
    /// How many sides have a leaf at the path.
    sides: usize,
    /// In an envelope on some side.
    envelope: bool,
    /// In an envelope on every side that has it.
    envelope_all: bool,
    /// Named as an id or a clock on some side.
    volatile: bool,
    /// A flag on some side.
    flag: bool,
    /// Read as a time on some side.
    classed: bool,
    /// An identity value on some side.
    identity: bool,
    /// Two keys masked to it on some side.
    dup: bool,
}

impl Facts {
    /// In an envelope on every side that has it.
    const fn envelope_everywhere(self) -> bool {
        self.sides > 0 && self.envelope_all
    }

    /// A protected field, as far as the leaf goes: present on all `sides`,
    /// and on none of them in an envelope, volatile, a flag, a time, an
    /// identity value or a duplicate.
    const fn protectable(self, sides: usize) -> bool {
        self.sides == sides
            && !self.envelope
            && !self.volatile
            && !self.flag
            && !self.classed
            && !self.identity
            && !self.dup
    }
}

/// [`Facts`] for every leaf path of `refs` and `cand`.
fn merge<'d>(refs: &'d [Doc], cand: &'d Doc) -> BTreeMap<&'d str, Facts> {
    let mut facts: BTreeMap<&str, Facts> = BTreeMap::new();
    for d in std::iter::once(cand).chain(refs) {
        for (path, l) in &d.leaves {
            let f = facts.entry(path).or_insert_with(|| Facts {
                envelope_all: true,
                ..Facts::default()
            });
            f.sides = f.sides.saturating_add(1);
            f.envelope |= l.envelope;
            f.envelope_all &= l.envelope;
            f.volatile |= l.volatile;
            f.flag |= l.flag;
            f.classed |= l.classed;
            f.identity |= l.whose.is_some();
            f.dup |= d.dups.contains(&**path);
        }
    }
    facts
}
