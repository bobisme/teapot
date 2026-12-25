//! The finding model (plan 9.15), sans-io.
//!
//! A finding: check id, severity (`info`, `low`, `medium`, `high`,
//! `critical`), confidence (`tentative`, `firm`, `certain`), endpoint
//! (shape key, scheme, host, port, method, template), point (its stable id
//! and the point as JSON), title, description, remediation, detail, evidence
//! flow ids with roles (`evidence`, `baseline`, `control`, `reference`).
//! [`Finding`] is what a check reports; `teapot_store::findings` stores it,
//! one row per [`Fingerprint`].
//!
//! # Fingerprints
//!
//! [`fingerprint`] of a check id, a shape key and a point id: a BLAKE3 of the three,
//! with its version ([`FINGERPRINT_VERSION`], 1 in M5) in the text and in
//! the hash's key; never a flow id or a time. The store merges by it
//! (`findings.fingerprint`, `sql/v8_m5.sql`); SARIF export uses it as
//! `partialFingerprints`; `runs diff` (9.15) compares by it. A host-wide
//! finding uses the host's root shape and no point.
//!
//! The encoding of version 1, fixed (a change re-opens every dismissed
//! finding, so it is tested against fixed vectors):
//!
//! - BLAKE3 in key-derivation mode with the context string
//!   `teapot finding fingerprint v1`;
//! - then the check id and the shape key, each as its byte length (8 bytes,
//!   little-endian) and its UTF-8 bytes;
//! - then the point: the byte `0` for none, or the byte `1` and the point id
//!   as above;
//! - the first 16 bytes of the output, as lower-case hex after `f1-`.
//!
//! Every field is length-prefixed, so no two different inputs encode alike
//! (`("ab", "c")` and `("a", "bc")`, a point of `""` and no point, differ).
//! The point id is opaque here: whatever stable text `crate::points` gives
//! (bn-2ovj), never parsed.
//!
//! # Lead names
//!
//! The lead table's merge key ([`lead_key`]: rule, shape key and point id,
//! the same encoding under the context `teapot lead merge key v1`, text
//! `l1-<32 hex>`) and the stored names of leads ([`LeadState`],
//! [`LeadSource`], [`DismissScope`]) are here too, beside the finding names,
//! so the store, the API types and `crate::leads` (bn-2l53) share one
//! definition.
//!
//! Owner: bn-2xvu (M5, notes/m5-layout.md).

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::flow::FlowId;

/// The version of [`fingerprint`]'s encoding, stored beside each
/// fingerprint (`findings.fingerprint_version`) and written in its text
/// (`f1-...`).
pub const FINGERPRINT_VERSION: u32 = 1;

/// The version of [`lead_key`]'s encoding, written in its text (`l1-...`).
pub const LEAD_KEY_VERSION: u32 = 1;

/// The BLAKE3 key-derivation context of version 1 fingerprints.
const FINGERPRINT_CONTEXT: &str = "teapot finding fingerprint v1";

/// The BLAKE3 key-derivation context of version 1 lead keys.
const LEAD_KEY_CONTEXT: &str = "teapot lead merge key v1";

/// Bytes of the hash kept in the text (128 bits, as `crate::shape` keys).
const DIGEST_BYTES: usize = 16;

// ---------------------------------------------------------------------------
// Stored names.

/// A name that is not one of a stored set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {what} {name:?} (one of: {expected})")]
pub struct UnknownName {
    /// Which set (`severity`, `confidence`, ...).
    pub what: &'static str,
    /// The text given, cut to 32 characters.
    pub name: String,
    /// The names of the set, comma-separated.
    pub expected: &'static str,
}

/// Defines an enum of stored names: `ALL`, `as_str`, `Display`, `FromStr`
/// and serde as the name. The serde rename and `as_str` come from one
/// literal, so they cannot disagree.
macro_rules! names {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident ($what:literal, $expected:literal) {
            $( $(#[$vmeta:meta])* $variant:ident => $text:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
            JsonSchema,
        )]
        $vis enum $name {
            $( $(#[$vmeta])* #[serde(rename = $text)] $variant, )+
        }

        impl $name {
            /// Every name, in order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The name in JSON, the store column and command arguments.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = UnknownName;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|v| v.as_str() == text)
                    .ok_or_else(|| UnknownName {
                        what: $what,
                        // bn-13yf round 11: whole, or withheld when a
                        // cut could hide a value (an `@` past the cut).
                        name: crate::redact::cut_for_message(text, 32),
                        expected: $expected,
                    })
            }
        }
    };
}

names! {
    /// How bad a finding is. Ordered: `Info` is the least.
    pub enum Severity ("severity", "info, low, medium, high, critical") {
        /// Informational.
        Info => "info",
        /// Low.
        Low => "low",
        /// Medium.
        Medium => "medium",
        /// High.
        High => "high",
        /// Critical.
        Critical => "critical",
    }
}

names! {
    /// How sure the check is. Ordered: `Tentative` is the least.
    pub enum Confidence ("confidence", "tentative, firm, certain") {
        /// It may be a false positive.
        Tentative => "tentative",
        /// Probably real.
        Firm => "firm",
        /// Shown beyond doubt (a reproduction confirmed it).
        Certain => "certain",
    }
}

names! {
    /// Where a finding is in its life (`findings.state`).
    #[non_exhaustive]
    pub enum FindingState ("finding state", "open, dismissed, fixed") {
        /// Found and not dealt with.
        Open => "open",
        /// A person said it is not a problem (with a reason). A dismissed
        /// finding found again stays dismissed.
        Dismissed => "dismissed",
        /// Marked fixed (a `--verify` that no longer reproduces). Found
        /// again, it is open again.
        Fixed => "fixed",
    }
}

names! {
    /// What reported a finding (`findings.source`).
    #[non_exhaustive]
    pub enum FindingSource ("finding source", "passive, active, builtin, lead") {
        /// A passive check, on captured traffic.
        Passive => "passive",
        /// An active check of a scan.
        Active => "active",
        /// A check built into the engine (`authz.idor`).
        Builtin => "builtin",
        /// A promoted lead.
        Lead => "lead",
    }
}

names! {
    /// What a flow shows for a finding (`finding_evidence.role`). Only
    /// `evidence` flows answer `has:finding`.
    #[non_exhaustive]
    pub enum EvidenceRole ("evidence role", "evidence, baseline, control, reference") {
        /// The flow that shows the problem.
        Evidence => "evidence",
        /// The unmodified request it is compared with.
        Baseline => "baseline",
        /// A control request (a benign payload, another session).
        Control => "control",
        /// Any other flow worth keeping beside it.
        Reference => "reference",
    }
}

names! {
    /// What was done to an endpoint (`endpoint_tests.kind`): lead ranking
    /// (9.6) ranks an endpoint tested recently lower.
    #[non_exhaustive]
    pub enum TestKind ("endpoint test kind", "scanned, fuzzed, replayed-edited, raced, minimised") {
        /// An active scan evaluated it.
        Scanned => "scanned",
        /// A fuzz job sent to it.
        Fuzzed => "fuzzed",
        /// A person replayed it with edits.
        ReplayedEdited => "replayed-edited",
        /// A race job sent to it.
        Raced => "raced",
        /// A minimise job sent to it.
        Minimised => "minimised",
    }
}

names! {
    /// Where a lead is in its life (`leads.state`).
    #[non_exhaustive]
    pub enum LeadState ("lead state", "open, dismissed, promoted") {
        /// Raised and not dealt with.
        Open => "open",
        /// Hidden by a dismissal of any scope, or closed because it is no
        /// longer true.
        Dismissed => "dismissed",
        /// Turned into a finding (`leads.promoted_finding`).
        Promoted => "promoted",
    }
}

names! {
    /// What raised a lead (`leads.source`).
    #[non_exhaustive]
    pub enum LeadSource ("lead source", "lua, cross") {
        /// A per-flow Lua rule (`t.lead`).
        Lua => "lua",
        /// A cross-flow rule built into the engine.
        Cross => "cross",
    }
}

names! {
    /// What a lead dismissal hides (`lead_dismissals.scope`, plan 9.6).
    pub enum DismissScope ("dismiss scope", "lead, endpoint, rule") {
        /// This lead: its rule, endpoint and point.
        Lead => "lead",
        /// This rule on this endpoint, every point.
        Endpoint => "endpoint",
        /// This rule everywhere.
        Rule => "rule",
    }
}

// ---------------------------------------------------------------------------
// Fingerprints and lead keys.

/// What [`Fingerprint`] or [`LeadKey`] text parsing refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{text:?} is not a {what} ({form})")]
pub struct BadKey {
    /// `fingerprint` or `lead key`.
    pub what: &'static str,
    /// The text given, cut to 48 characters.
    pub text: String,
    /// The form expected.
    pub form: &'static str,
}

/// A finding's identity across runs: `f<version>-<32 lower-case hex>`.
///
/// Made by [`fingerprint`]; read back from the store with
/// [`Fingerprint::from_str`], which accepts any version (a later build's
/// rows stay readable) and checks only the form.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct Fingerprint(String);

/// A lead's merge key: `l<version>-<32 lower-case hex>` ([`lead_key`]).
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(try_from = "String", into = "String")]
pub struct LeadKey(String);

/// Reads `<letter><version>-<32 hex>`; returns the version.
fn key_version(text: &str, letter: char) -> Option<u32> {
    let rest = text.strip_prefix(letter)?;
    let (version, hex) = rest.split_once('-')?;
    if version.is_empty()
        || version.starts_with('0')
        || !version.bytes().all(|b| b.is_ascii_digit())
        || hex.len() != DIGEST_BYTES * 2
        || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    version.parse().ok()
}

macro_rules! key_type {
    ($name:ident, $letter:literal, $what:literal, $form:literal) => {
        impl $name {
            /// The text form.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The encoding version in the text.
            #[must_use]
            pub fn version(&self) -> u32 {
                key_version(&self.0, $letter).unwrap_or(0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = BadKey;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                if key_version(text, $letter).is_some() {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(BadKey {
                        what: $what,
                        text: crate::redact::cut_for_message(&text, 48),
                        form: $form,
                    })
                }
            }
        }

        impl TryFrom<String> for $name {
            type Error = BadKey;

            fn try_from(text: String) -> Result<Self, Self::Error> {
                if key_version(&text, $letter).is_some() {
                    Ok(Self(text))
                } else {
                    text.parse()
                }
            }
        }

        impl From<$name> for String {
            fn from(key: $name) -> Self {
                key.0
            }
        }
    };
}

key_type!(Fingerprint, 'f', "fingerprint", "f<version>-<32 hex>");
key_type!(LeadKey, 'l', "lead key", "l<version>-<32 hex>");

/// Appends one length-prefixed field.
fn field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

/// The encoding of the module docs: `letter`, `version`, then the hex of
/// the first [`DIGEST_BYTES`] of the keyed hash.
fn encode(
    context: &str,
    letter: char,
    version: u32,
    first: &str,
    shape_key: &str,
    point_id: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    field(&mut hasher, first.as_bytes());
    field(&mut hasher, shape_key.as_bytes());
    match point_id {
        None => {
            hasher.update(&[0]);
        }
        Some(point) => {
            hasher.update(&[1]);
            field(&mut hasher, point.as_bytes());
        }
    }
    let hash = hasher.finalize();
    let mut text = format!("{letter}{version}-");
    for byte in &hash.as_bytes()[..DIGEST_BYTES] {
        use fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The fingerprint of a finding of `check_id` on `shape_key` at `point_id`.
///
/// `None` is the endpoint as a whole; the version is
/// [`FINGERPRINT_VERSION`]. Deterministic: the same three give the same
/// fingerprint on every machine and run; nothing else goes in.
#[must_use]
pub fn fingerprint(check_id: &str, shape_key: &str, point_id: Option<&str>) -> Fingerprint {
    Fingerprint(encode(
        FINGERPRINT_CONTEXT,
        'f',
        FINGERPRINT_VERSION,
        check_id,
        shape_key,
        point_id,
    ))
}

/// The merge key of a lead of `rule` on `shape_key` at `point_id`
/// (`leads.merge_key`), at [`LEAD_KEY_VERSION`]: one lead row per key, and
/// the key a `lead`-scope dismissal names.
#[must_use]
pub fn lead_key(rule: &str, shape_key: &str, point_id: Option<&str>) -> LeadKey {
    LeadKey(encode(
        LEAD_KEY_CONTEXT,
        'l',
        LEAD_KEY_VERSION,
        rule,
        shape_key,
        point_id,
    ))
}

// ---------------------------------------------------------------------------
// The model.

/// The endpoint a finding is about. Not a reference to a site-map row: a
/// finding outlives a site-map rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Endpoint {
    /// The endpoint shape key (`crate::shape::ShapeKey::as_str`; a host-wide
    /// finding uses the host's root shape).
    pub shape_key: String,
    /// `http` or `https`.
    pub scheme: String,
    /// The host, as the shape has it.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The method.
    pub method: String,
    /// The path template (`/shop/{id}`).
    pub template: String,
}

/// An insertion point as a finding or lead stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PointRef {
    /// The point's stable id (`crate::points`, bn-2ovj): opaque text, the
    /// third part of the fingerprint.
    pub id: String,
    /// The point as JSON (location, name, class, ...), for display.
    pub point: serde_json::Value,
}

/// One flow behind a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Evidence {
    /// The flow; `None` when it was not saved.
    pub flow: Option<FlowId>,
    /// What it shows.
    pub role: EvidenceRole,
    /// What this flow shows (a JSON object, redacted by the writer of the
    /// row: never a credential value).
    pub note: serde_json::Value,
}

/// A finding as a check reports it. The store keeps one row per
/// [`Finding::fingerprint`]; text and JSON here must already be redacted
/// (the recorder, `teapot_engine::findings`, does it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    /// The check's id (`xss.reflected`, `authz.idor`).
    pub check_id: String,
    /// How bad.
    pub severity: Severity,
    /// How sure.
    pub confidence: Confidence,
    /// What reported it.
    pub source: FindingSource,
    /// The endpoint.
    pub endpoint: Endpoint,
    /// The insertion point; `None` for the endpoint as a whole.
    pub point: Option<PointRef>,
    /// One line.
    pub title: String,
    /// What is wrong.
    pub description: String,
    /// How to fix it.
    pub remediation: String,
    /// What the check reported beyond the fixed fields (a JSON object).
    pub detail: serde_json::Value,
    /// Findings of one check grouped across endpoints (bn-89xq): the
    /// group's key, if any.
    pub group_key: Option<String>,
    /// The session it was found as, by name.
    pub session: Option<String>,
    /// The flows behind it.
    pub evidence: Vec<Evidence>,
}

impl Finding {
    /// This finding's fingerprint: [`fingerprint`] of its check id, shape
    /// key and point id.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint(
            &self.check_id,
            &self.endpoint.shape_key,
            self.point.as_ref().map(|p| p.id.as_str()),
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const SHAPE: &str = "s1-0123456789abcdef0123456789abcdef";

    /// Fixed vectors: a change to any of these re-opens every dismissed
    /// finding and splits every merged one. Never update them to make a
    /// test pass; a new encoding is a new version. They were computed
    /// apart from this code, with `b3sum --derive-key "<context>"` over the
    /// encoding of the module docs.
    #[test]
    fn version_one_fingerprints_are_fixed() {
        let cases = [
            (
                ("xss.reflected", SHAPE, Some("query:q")),
                "f1-e989fd37ca0d2a77064be43f89200c1a",
            ),
            (
                ("xss.reflected", SHAPE, None),
                "f1-3e559718db487df55beb2bc4e5d99ba5",
            ),
            (
                ("xss.reflected", SHAPE, Some("")),
                "f1-eb31dc3b24a5fde567f9b19709a092f8",
            ),
            (("", "", None), "f1-f5acb98b8788572369771f82a8cc274c"),
            (
                ("authz.idor", SHAPE, Some("path:1 caf\u{e9}")),
                "f1-eee76c1d2436beb99ec7c00be0e5860b",
            ),
        ];
        for ((check, shape, point), want) in cases {
            assert_eq!(
                fingerprint(check, shape, point).as_str(),
                want,
                "{check:?} {shape:?} {point:?}"
            );
        }
    }

    #[test]
    fn version_one_lead_keys_are_fixed() {
        assert_eq!(
            lead_key("lead.reflection", SHAPE, Some("query:q")).as_str(),
            "l1-8aedde91f91092cd5e3b3892115e66a6"
        );
        assert_eq!(
            lead_key("lead.reflection", SHAPE, None).as_str(),
            "l1-50f0be4298b04b5e38c244a46e5a300b"
        );
    }

    #[test]
    fn lead_keys_and_fingerprints_differ_on_the_same_parts() {
        let f = fingerprint("a.b", SHAPE, Some("p"));
        let l = lead_key("a.b", SHAPE, Some("p"));
        assert_ne!(&f.as_str()[3..], &l.as_str()[3..]);
    }

    #[test]
    fn the_encoding_has_no_ambiguous_joins() {
        let pairs = [
            (("ab", "c", None), ("a", "bc", None)),
            (("a", "b", Some("")), ("a", "b", None)),
            (("a", "", Some("b")), ("a", "b", None)),
            (("a\0", "b", None), ("a", "\0b", None)),
        ];
        for (x, y) in pairs {
            assert_ne!(
                fingerprint(x.0, x.1, x.2),
                fingerprint(y.0, y.1, y.2),
                "{x:?} {y:?}"
            );
        }
    }

    #[test]
    fn keys_parse_back_and_refuse_other_text() {
        let f = fingerprint("xss.reflected", SHAPE, None);
        assert_eq!(f.version(), FINGERPRINT_VERSION);
        assert_eq!(f.as_str().parse::<Fingerprint>(), Ok(f.clone()));
        let json = serde_json::to_string(&f).expect("json");
        assert_eq!(serde_json::from_str::<Fingerprint>(&json).expect("back"), f);
        // A later version's row is still readable.
        let later = format!("f12-{}", &f.as_str()[3..]);
        assert_eq!(later.parse::<Fingerprint>().map(|k| k.version()), Ok(12));
        for bad in [
            "",
            "f1-",
            "f0-0123456789abcdef0123456789abcdef",
            "f01-0123456789abcdef0123456789abcdef",
            "f-0123456789abcdef0123456789abcdef",
            "f1-0123456789ABCDEF0123456789abcdef",
            "f1-0123456789abcdef0123456789abcde",
            "l1-0123456789abcdef0123456789abcdef",
            "f1-0123456789abcdef0123456789abcdef0",
        ] {
            assert!(bad.parse::<Fingerprint>().is_err(), "{bad:?}");
            assert!(serde_json::from_value::<Fingerprint>(bad.into()).is_err());
        }
        assert!(
            "l1-0123456789abcdef0123456789abcdef"
                .parse::<LeadKey>()
                .is_ok()
        );
    }

    #[test]
    fn names_round_trip_through_text_and_json() {
        fn check<T>(all: &[T])
        where
            T: Copy
                + fmt::Display
                + FromStr<Err = UnknownName>
                + Serialize
                + PartialEq
                + fmt::Debug,
        {
            for v in all {
                let text = v.to_string();
                assert_eq!(text.parse::<T>(), Ok(*v));
                assert_eq!(
                    serde_json::to_value(v).expect("json"),
                    serde_json::json!(text)
                );
            }
        }
        check(Severity::ALL);
        check(Confidence::ALL);
        check(FindingState::ALL);
        check(FindingSource::ALL);
        check(EvidenceRole::ALL);
        check(TestKind::ALL);
        check(LeadState::ALL);
        check(LeadSource::ALL);
        check(DismissScope::ALL);
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
        assert!(Confidence::Certain > Confidence::Tentative);
        assert_eq!(TestKind::ReplayedEdited.as_str(), "replayed-edited");
        let e = "severe".parse::<Severity>().expect_err("unknown");
        assert!(e.to_string().contains("info, low"), "{e}");
    }

    fn part() -> impl Strategy<Value = String> {
        prop_oneof![
            Just(String::new()),
            "[a-z.\\-]{1,12}",
            "\\PC{0,24}",
            Just(SHAPE.to_owned()),
        ]
    }

    proptest! {
        /// Two runs on the same input give the same fingerprint; another
        /// point (or no point) gives another.
        #[test]
        fn fingerprints_are_stable_and_differ_by_point(
            check in part(),
            shape in part(),
            point in proptest::option::of(part()),
            other in proptest::option::of(part()),
        ) {
            let a = fingerprint(&check, &shape, point.as_deref());
            // A second, separately built input (a second "run").
            let (check2, shape2) = (String::from(check.as_str()), String::from(shape.as_str()));
            let b = fingerprint(&check2, &shape2, point.as_deref().map(str::to_owned).as_deref());
            prop_assert_eq!(&a, &b);
            prop_assert_eq!(a.as_str().parse::<Fingerprint>(), Ok(a.clone()));
            if other != point {
                prop_assert_ne!(&a, &fingerprint(&check, &shape, other.as_deref()));
            }
        }

        /// Any change to the check id or the shape key changes it too.
        #[test]
        fn fingerprints_differ_by_check_and_shape(
            check in part(), shape in part(), point in proptest::option::of(part()),
            check2 in part(), shape2 in part(),
        ) {
            let a = fingerprint(&check, &shape, point.as_deref());
            if (check2.as_str(), shape2.as_str()) != (check.as_str(), shape.as_str()) {
                prop_assert_ne!(a, fingerprint(&check2, &shape2, point.as_deref()));
            }
        }
    }
}
