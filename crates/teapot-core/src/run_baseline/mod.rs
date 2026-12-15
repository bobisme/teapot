//! Run baselines (plan 9.15): one finished scan, saved under a name, and
//! its portable file `teapot-baseline` version 1.
//!
//! Owner: bn-i3c1 (M6.5, notes/m6-5-layout.md). The tables are
//! `teapot_store::run_baselines` (schema v14); the commands are `teapot
//! baselines save|list|show|export|import`
//! (`teapot-engine::commands::baselines`). bn-3rkk's `diff.rs` compares two;
//! bn-3ba1 reads a baseline for `scan start --baseline NAME --fail-on new`.
//!
//! A run baseline is not the M5 response baseline of [`crate::baseline`],
//! and not a `--run` grouping (bn-u4h5): `runs show` adds up what the
//! members of a grouping spent, while a run baseline is a saved snapshot of
//! what one scan job evaluated and found. The grouping key of the job, if it
//! had one, is kept as [`Source::accounting_run`] and means nothing more.
//!
//! # What a baseline holds
//!
//! - [`Run`]: how the job ended (its state, end reason, `complete`), what it
//!   was asked to do (profile, the check set, point classes, methods, the
//!   session, the scope) and how far its plan got. bn-3rkk compares these to
//!   decide whether two runs are comparable.
//! - [`Endpoint`]s: each endpoint the job evaluated, by its shape key, with
//!   the checks it ran at the endpoint as a whole and its insertion
//!   [`Point`]s (the parameters, by point ID) with the checks run at each. A
//!   check whose run errored, was cut by a stop or had a request refused is
//!   listed as `unfinished`, never as evaluated: "gone" may only be said of
//!   what was evaluated.
//! - [`Finding`]s: the findings the job found, by their versioned
//!   fingerprint, with the check, severity, confidence, state and title.
//! - [`Challenged`]: the hosts the scan saw challenged or blocked and did
//!   not clear, where nothing it says counts as evaluated.
//!
//! [`diff`] compares two baselines (`teapot baselines diff`, bn-3rkk).
//!
//! # The check set
//!
//! [`Run::checks`] is the scan's check set, and [`Run::checks_partial`]
//! says how much of it (reviews th-3kjdw9, th-2ch40b):
//!
//! - `false`: the whole set. A save writes it when the scan's job recorded
//!   its whole set (`checks_all`). Every evaluated or unfinished check of
//!   the file is one of `checks`; the seal refuses any other.
//! - `true`: part of it. A save writes it for a job of an older teapot,
//!   which recorded only the report's first 50 checks.
//! - absent: unknown, a file written before teapot recorded it (those
//!   kept the first 50 checks too). It is read as partial, not refused,
//!   and stays absent, so the file keeps its bytes and its digest.
//!
//! A partial or unknown set accepts evidence for checks outside it, and a
//! diff compares no finding of the run: each is `check-set-unknown`, never
//! gone. A save never leaves the key out, so a new file cannot pass for an
//! older one.
//!
//! Every identity is versioned and none is a local row ID: shape keys
//! (`s1-`), point IDs (`p1:`), fingerprints (`f1-`) and check IDs. Two
//! projects that ran the same scan of the same endpoints write the same
//! [`RunBaseline::digest`], whatever their flow and job IDs. [`Source`]
//! holds what is local to the project that saved it (the job's ID, its
//! times): it is informational and outside the digest.
//!
//! # Sealing
//!
//! A baseline is stored or written only as [`RunBaseline::seal`] leaves it
//! (`fields.rs`, review th-3sqdct): every string field is either of a
//! fixed syntax, rewritten from its parsed value, or free text run through
//! the export rules ([`crate::redact::Redactor`], the ones `flows export`
//! and `findings export` use). A point ID is a name, not a value; one the
//! rules would change is replaced by a hash of itself ([`portable_point`]),
//! so it still matches across runs and holds nothing readable. A save, an
//! import and an export all seal.
//!
//! # The file
//!
//! Compact JSON, keys in a fixed order, lists sorted by identity: the same
//! baseline is the same bytes. `format` and `version` are its first two
//! keys, so [`read`] refuses another format or version before it reads
//! anything else. The file is untrusted input: [`read`] charges every limit
//! of [`Limits`] as it reads, before it builds what it charges for. A
//! refusal names a place by schema names, indexes or a byte offset, never
//! by the file's text (review th-1pokkc). Every file this build writes is
//! read back by [`read`] before it is stored or written (review th-s3m6lg).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::findings::{Confidence, FINGERPRINT_VERSION, FindingState, Severity};
use crate::points::ID_VERSION as POINT_ID_VERSION;
use crate::redact::Redactor;
use crate::shape::KEY_VERSION as SHAPE_KEY_VERSION;

pub mod diff;
mod fields;
mod read;
#[cfg(test)]
mod tests;

pub use fields::{INCOMPLETE, STATES, Sealed};
pub use read::read;

/// The `format` of the file.
pub const FORMAT: &str = "teapot-baseline";

/// The file format version this build writes and reads. It does not follow
/// the schema version of the project (notes/m6-5-layout.md).
pub const VERSION: u32 = 1;

/// The longest baseline name.
pub const MAX_NAME: usize = 64;

/// The bounds of one baseline, on save, on import and in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of the file.
    pub max_bytes: usize,
    /// Evaluated endpoints.
    pub max_endpoints: u64,
    /// Insertion points, over every endpoint.
    pub max_points: u64,
    /// Check IDs listed as evaluated or unfinished, over every endpoint and
    /// point.
    pub max_evaluations: u64,
    /// Findings.
    pub max_findings: u64,
    /// Checks in the check set, scope entries, point classes: each list.
    pub max_list: u64,
    /// Bytes of one string.
    pub max_text: usize,
    /// Entries of the file: every string, every list element and every key
    /// of the top object, each charged before it is built. Every other
    /// value (a number, a boolean, a null, a key of a nested object) is a
    /// field of an object of a fixed shape of at most 17 fields under one of
    /// these, so the whole file holds at most a fixed multiple of this many
    /// values (review th-1oh6qm).
    pub max_entries: u64,
}

impl Limits {
    /// The limits of version 1.
    pub const DEFAULT: Self = Self {
        max_bytes: 32 << 20,
        max_endpoints: 50_000,
        max_points: 500_000,
        max_evaluations: 2_000_000,
        max_findings: 100_000,
        max_list: 10_000,
        max_text: 4096,
        max_entries: 8_000_000,
    };
}

/// The deepest nesting of a version 1 file.
///
/// The top object, `endpoints`, an endpoint, `points`, a point, its
/// `checks`, a string. The reader's types have no deeper place, so deeper
/// input is refused where it starts.
pub const MAX_DEPTH: usize = 7;

/// One saved run (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunBaseline {
    /// Its name in the project (`main`).
    pub name: String,
    /// When it was saved (RFC 3339).
    pub saved: String,
    /// The teapot version that wrote it.
    pub teapot: String,
    /// `sha256:` of its content ([`RunBaseline::content_digest`]).
    pub digest: String,
    /// What is local to the project that saved it.
    pub source: Source,
    /// The run.
    pub run: Run,
    /// The versions of the identities it uses.
    pub identities: Identities,
    /// The endpoints evaluated, by shape key.
    pub endpoints: Vec<Endpoint>,
    /// The findings found, by fingerprint.
    pub findings: Vec<Finding>,
}

/// What is local to the project that saved a baseline: informational, never
/// compared, outside the digest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// The scan job's ID in that project.
    pub job: u64,
    /// The job's `--run` grouping key (bn-u4h5), if it had one.
    #[serde(default, deserialize_with = "read::opt_long")]
    pub accounting_run: Option<String>,
    /// When the job started (RFC 3339).
    #[serde(default, deserialize_with = "read::opt_short")]
    pub started: Option<String>,
    /// When it ended.
    #[serde(default, deserialize_with = "read::opt_short")]
    pub ended: Option<String>,
}

/// How the run ended and what it was asked to do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Run {
    /// The job's kind: `scan`.
    #[serde(deserialize_with = "read::short")]
    pub kind: String,
    /// Its end state: `completed`, `stopped`, `budget`, `pass-stop`, ...
    #[serde(deserialize_with = "read::short")]
    pub state: String,
    /// Why it ended, when it did not complete.
    #[serde(default, deserialize_with = "read::opt_short")]
    pub end_reason: Option<String>,
    /// The scan's own verdict: the plan ran to its end.
    pub complete: bool,
    /// Why it is not complete; null when it is.
    #[serde(default, deserialize_with = "read::opt_short")]
    pub incomplete: Option<String>,
    /// `quick`, `standard` or `thorough`.
    #[serde(deserialize_with = "read::short")]
    pub profile: String,
    /// The active checks ran.
    pub active: bool,
    /// The passive checks ran over the selection.
    pub passive: bool,
    /// The check set: the active checks planned, by ID, sorted.
    #[serde(deserialize_with = "read::short_list")]
    pub checks: Vec<String>,
    /// Whether `checks` is only part of the check set (the module docs, "The check set"):
    /// `false` when the save read the job's whole set, `true` when the job
    /// recorded only part of it, absent (`None`) in a file written before
    /// teapot recorded it. Only `false` makes the set whole. A save always
    /// writes it; an absent key stays absent through import, seal and
    /// export, so an older file keeps its bytes and digest. `null` is
    /// refused.
    // The schema says what the reader takes: the key may be absent, and when
    // it is there it is a boolean, never `null`. `with` stops schemars from
    // making the `Option` nullable (bn-1wmp).
    #[serde(
        default,
        deserialize_with = "read::present_bool",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "bool")]
    pub checks_partial: Option<bool>,
    /// The point classes tested, sorted.
    #[serde(deserialize_with = "read::short_list")]
    pub classes: Vec<String>,
    /// `get` or `all`.
    #[serde(deserialize_with = "read::short")]
    pub methods: String,
    /// The session it sent as, by name.
    #[serde(default, deserialize_with = "read::opt_long")]
    pub session: Option<String>,
    /// The scope it ran under, one entry each, as `scope list` shows them.
    #[serde(deserialize_with = "read::long_list")]
    pub scope: Vec<String>,
    /// What it planned.
    pub planned: Planned,
    /// How far it got.
    pub progress: Progress,
    /// The hosts it saw challenged or blocked and did not clear (bn-3rkk);
    /// absent when none.
    #[serde(default, skip_serializing_if = "Challenged::is_empty")]
    pub challenged: Challenged,
}

impl Run {
    /// `checks` is known to be the whole check set: `checks_partial` is
    /// `false`. A partial or unknown set holds evidence for checks outside
    /// it, and no finding of the run is compared (the module docs, "The check set").
    #[must_use]
    pub const fn checks_whole(&self) -> bool {
        matches!(self.checks_partial, Some(false))
    }
}

/// The hosts a run saw challenged or blocked and did not clear.
///
/// They are the scan report's `challenged_not_cleared` (bn-dmw5) and
/// `blocked_hosts`. What the run says of an endpoint on one of them is not
/// an evaluation, clean or not: a check there may have been answered by the
/// challenge ([`diff`](self::diff)).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Challenged {
    /// The hosts, lower case, without brackets, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "read::long_list")]
    pub hosts: Vec<String>,
    /// The scan listed only some of them, so no host is known to be clear.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

impl Challenged {
    /// No host, and the list is whole.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.hosts.is_empty() && !self.partial
    }

    /// Whether what a run says at `origin` is under a challenge: its host is
    /// listed, the list is partial, or the origin is not one
    /// [`parse_origin`] reads, so no host can be ruled out (fail closed,
    /// review th-25w5f0).
    #[must_use]
    pub fn covers(&self, origin: &str) -> bool {
        let Some(o) = parse_origin(origin) else {
            return true;
        };
        self.partial
            || self
                .hosts
                .binary_search_by(|h| h.as_str().cmp(o.host))
                .is_ok()
    }
}

/// An origin as a baseline holds it, parsed by [`parse_origin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin<'a> {
    /// `http` or `https`.
    pub scheme: &'a str,
    /// The host, as [`Challenged::hosts`] holds hosts: an IPv6 address
    /// without its brackets.
    pub host: &'a str,
    /// The port, when the origin gives one.
    pub port: Option<u16>,
}

/// `text` as `scheme://host[:port]`, if it is exactly that and nothing
/// else (review th-25w5f0).
///
/// The scheme is `http` or `https`; a canonical host
/// ([`canon_host`]), an IPv6 address in brackets; a decimal port 1 to 65535
/// with no leading zero; no user information, path, query or fragment. The
/// one origin rule of a baseline: the seal refuses any other origin, and
/// the diff counts any other origin as challenged.
#[must_use]
pub fn parse_origin(text: &str) -> Option<Origin<'_>> {
    let (scheme, rest) = text.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    // The host, and what follows it: nothing, or `:` and the port.
    let (host, after) = if let Some(v6) = rest.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        if !host.contains(':') {
            return None;
        }
        (host, after)
    } else {
        match rest.split_once(':') {
            Some((host, _)) => (host, rest.strip_prefix(host)?),
            None => (rest, ""),
        }
    };
    canon_host(host)?;
    let port = match after {
        "" => None,
        p => {
            let digits = p.strip_prefix(':')?;
            let ok = (1..=5).contains(&digits.len())
                && digits.bytes().all(|b| b.is_ascii_digit())
                && !digits.starts_with('0');
            Some(digits.parse::<u16>().ok().filter(|_| ok)?)
        }
    };
    Some(Origin { scheme, host, port })
}

/// `host`, if it is a canonical host.
///
/// That is a name as the proxy canonicalizes names (lower case, no trailing
/// dot), or an IP address as it prints addresses (IPv6 compressed, without
/// brackets). Nothing is rewritten:
/// any other spelling is refused, so a value the export rules would mask is
/// seen as it was given (`fields.rs`).
#[must_use]
pub fn canon_host(host: &str) -> Option<String> {
    use crate::names::canonical::{WireHost, canonicalize_server_name};
    let canonical = match canonicalize_server_name(host.as_bytes()).ok()? {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_string(),
    };
    (canonical == host).then_some(canonical)
}

/// What a run planned.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Planned {
    /// Endpoints.
    pub endpoints: u64,
    /// Insertion points.
    pub points: u64,
    /// Work items: (point, check) pairs and endpoint checks.
    pub work: u64,
}

/// How far a run got.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    /// Endpoints all of whose work was taken.
    pub endpoints_done: u64,
    /// Endpoints whose baseline, or every probed point, was blocked.
    pub endpoints_blocked: u64,
    /// Endpoints left untested because their target stopped answering.
    pub endpoints_unreachable: u64,
    /// Work items run.
    pub work_ran: u64,
}

/// The versions of the identities a baseline uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Identities {
    /// Endpoint shape keys (`s1-`).
    pub shape_key: u32,
    /// Insertion point IDs (`p1:`).
    pub point_id: u32,
    /// Finding fingerprints (`f1-`).
    pub fingerprint: u32,
}

impl Identities {
    /// The versions this build makes.
    pub const CURRENT: Self = Self {
        shape_key: SHAPE_KEY_VERSION,
        point_id: POINT_ID_VERSION,
        fingerprint: FINGERPRINT_VERSION,
    };
}

/// One evaluated endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    /// Its shape key: the identity.
    #[serde(deserialize_with = "read::short")]
    pub key: String,
    /// `GET`, `POST`, ...
    #[serde(deserialize_with = "read::short")]
    pub method: String,
    /// `scheme://host[:port]` ([`parse_origin`]).
    #[serde(deserialize_with = "read::long")]
    pub origin: String,
    /// The path template (redacted).
    #[serde(deserialize_with = "read::long")]
    pub template: String,
    /// The checks evaluated at the endpoint as a whole, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "read::evaluations")]
    pub checks: Vec<String>,
    /// The checks run at the endpoint as a whole that did not finish
    /// cleanly (an error, a stop, a refused request), sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "read::evaluations")]
    pub unfinished: Vec<String>,
    /// Its insertion points, by ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "read::points")]
    pub points: Vec<Point>,
}

/// One evaluated insertion point (a parameter) of an endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Point {
    /// The point ID (`p1:query:q` is the query parameter `q`).
    #[serde(deserialize_with = "read::id")]
    pub id: String,
    /// The checks evaluated here, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "read::evaluations")]
    pub checks: Vec<String>,
    /// The checks run here that did not finish cleanly, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "read::evaluations")]
    pub unfinished: Vec<String>,
}

/// One finding of the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Its versioned fingerprint: the identity.
    #[serde(deserialize_with = "read::short")]
    pub fingerprint: String,
    /// The check's ID.
    #[serde(deserialize_with = "read::short")]
    pub check: String,
    /// The endpoint's shape key.
    #[serde(deserialize_with = "read::short")]
    pub endpoint: String,
    /// The point's ID; null for the endpoint as a whole.
    #[serde(default, deserialize_with = "read::opt_id")]
    pub point: Option<String>,
    /// How bad.
    pub severity: Severity,
    /// How sure.
    pub confidence: Confidence,
    /// Its state when the baseline was saved.
    pub state: FindingState,
    /// One line (redacted).
    #[serde(deserialize_with = "read::long")]
    pub title: String,
}

/// Why a baseline file or a baseline cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FileError {
    /// Over [`Limits::max_bytes`].
    #[error("the baseline file is larger than {limit} bytes")]
    TooLarge {
        /// The limit.
        limit: usize,
    },
    /// A list or the whole file has more entries than its limit.
    #[error("the baseline has more than {limit} {what}")]
    TooMany {
        /// What was counted.
        what: &'static str,
        /// The limit.
        limit: u64,
    },
    /// A string over [`Limits::max_text`] (or a field's own bound).
    #[error("a string in the baseline is longer than {limit} bytes")]
    TooLong {
        /// The limit.
        limit: usize,
    },
    /// Not a `teapot-baseline` file.
    #[error("this is not a teapot baseline file (its first key must be `format`: \"{FORMAT}\")")]
    NotABaseline,
    /// A format version this build does not read.
    #[error(
        "this baseline file is format version {found}; this teapot reads version {VERSION} only"
    )]
    UnsupportedVersion {
        /// The version in the file.
        found: u64,
    },
    /// Identities of a version this build does not make.
    #[error(
        "this baseline uses {what} version {found}; this teapot makes version {known}, so its entries cannot be compared"
    )]
    UnsupportedIdentity {
        /// `shape key`, `point ID` or `fingerprint`.
        what: &'static str,
        /// The version in the file.
        found: u32,
        /// The version this build makes.
        known: u32,
    },
    /// Not JSON, or not the version 1 structure.
    #[error("the baseline file is malformed: {problem}{}", at_byte(*.byte))]
    Malformed {
        /// What is wrong, in fixed words.
        problem: Problem,
        /// Where: a byte offset into the file, when the reader knows it.
        byte: Option<u64>,
    },
    /// A value that breaks a rule of the format.
    #[error("the baseline is invalid at {at}: {rule}")]
    Invalid {
        /// The rule broken, in fixed words.
        rule: &'static str,
        /// Where, by schema names and indexes only (`$.endpoints[3].key`).
        at: String,
    },
    /// The content does not match its digest: it was changed after it was
    /// written, or cut.
    #[error(
        "the baseline's content does not match its digest: the file was changed after it was exported"
    )]
    DigestMismatch,
    /// This build's own file of the baseline would not read back
    /// ([`RunBaseline::seal`]).
    #[error("this teapot could not read this baseline back from its own file: {0}")]
    WouldNotReload(Box<Self>),
}

/// What is wrong with a malformed file: fixed words, never the file's text
/// (review th-1pokkc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// Not JSON.
    NotJson,
    /// It ends before the baseline does.
    CutShort,
    /// A key, a value or a type that is not where version 1 has it.
    Structure,
    /// A key version 1 does not have.
    UnknownKey,
    /// A key of the top object twice.
    Duplicate(&'static str),
    /// A key of the top object missing.
    Missing(&'static str),
    /// The second key is not `version`.
    SecondKey,
    /// The types were deserialized outside [`read`].
    OutsideReader,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotJson => f.write_str("it is not JSON"),
            Self::CutShort => f.write_str("it ends before the baseline does"),
            Self::Structure => {
                f.write_str("a key, a value or a type there is not one version 1 has in that place")
            }
            Self::UnknownKey => f.write_str("a key there is not one version 1 has"),
            Self::Duplicate(key) => write!(f, "the key `{key}` is there twice"),
            Self::Missing(key) => write!(f, "the key `{key}` is missing"),
            Self::SecondKey => f.write_str("its second key is not `version`"),
            Self::OutsideReader => {
                f.write_str("a baseline is read only through run_baseline::read")
            }
        }
    }
}

fn at_byte(byte: Option<u64>) -> String {
    byte.map_or_else(String::new, |b| format!(" at byte {b}"))
}

/// Whether `name` is a baseline name: 1 to [`MAX_NAME`] bytes of
/// `A-Z a-z 0-9 . _ -`, not starting with `.` or `-`.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.starts_with(['.', '-'])
}

/// `sha256:` and the hex of `bytes`' digest.
fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The point ID a baseline stores for `id`.
///
/// `id` itself, unless the export rules would change it; then
/// `p1:<location>:~` and 32 hex digits of its SHA-256, which is still a
/// point ID, still the same for the same point and holds nothing readable.
#[must_use]
pub fn portable_point(redactor: &Redactor, id: &str) -> String {
    if redactor.scrub(id.as_bytes()) == id.as_bytes() {
        return id.to_owned();
    }
    let location = id
        .strip_prefix("p1:")
        .and_then(|rest| rest.split([':', '~', '>']).next())
        .filter(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_lowercase()))
        .unwrap_or("query");
    let digest = Sha256::digest(id.as_bytes());
    let mut out = format!("p1:{location}:~");
    for b in digest.iter().take(16) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A list of check IDs sorted with no repeat.
fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids.dedup();
    ids
}

/// The part of a baseline its digest covers, in file order.
#[derive(Serialize)]
struct Content<'a> {
    identities: &'a Identities,
    run: &'a Run,
    endpoints: &'a [Endpoint],
    findings: &'a [Finding],
}

/// The whole file, in file order: `format` and `version` first.
///
/// Also the root of the file's JSON schema ([`file_schema`]), so the schema
/// is generated from the types the writer serializes and the reader fills.
#[derive(Serialize, JsonSchema)]
#[schemars(
    title = "teapot-baseline",
    description = "A run baseline file, format `teapot-baseline` version 1.",
    deny_unknown_fields
)]
struct Wire<'a> {
    /// Always `teapot-baseline`; it must be the first key.
    #[schemars(extend("const" = "teapot-baseline"))]
    format: &'static str,
    /// Always 1; it must be the second key.
    #[schemars(extend("const" = 1))]
    version: u32,
    name: &'a str,
    saved: &'a str,
    teapot: &'a str,
    digest: &'a str,
    source: &'a Source,
    identities: &'a Identities,
    run: &'a Run,
    endpoints: &'a [Endpoint],
    findings: &'a [Finding],
}

/// The JSON schema of the baseline file, generated from the types the
/// writer serializes.
///
/// It says what [`read`] accepts, key by key: which keys may be absent,
/// which may be `null`, and that no key is unknown. It cannot say the key
/// order (`format`, then `version`, first), the string bounds
/// ([`Limits`]) or the rules of [`RunBaseline::validate`]; a test holds
/// the schema and the reader to the same answer on `null` and absent keys
/// (bn-1wmp).
#[must_use]
pub fn file_schema() -> schemars::Schema {
    schemars::schema_for!(Wire<'static>)
}

impl RunBaseline {
    /// `sha256:` of the canonical JSON of the identities, the run, the
    /// endpoints and the findings: what two projects that ran the same scan
    /// share.
    #[must_use]
    pub fn content_digest(&self) -> String {
        let content = Content {
            identities: &self.identities,
            run: &self.run,
            endpoints: &self.endpoints,
            findings: &self.findings,
        };
        // Plain structs, strings and numbers: serializing cannot fail.
        sha256(&serde_json::to_vec(&content).unwrap_or_default())
    }

    /// The file: compact JSON, keys in file order, a newline at the end.
    /// What this build writes is [`Sealed::bytes`]: these bytes, checked to
    /// read back ([`RunBaseline::seal`]).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let wire = Wire {
            format: FORMAT,
            version: VERSION,
            name: &self.name,
            saved: &self.saved,
            teapot: &self.teapot,
            digest: &self.digest,
            source: &self.source,
            identities: &self.identities,
            run: &self.run,
            endpoints: &self.endpoints,
            findings: &self.findings,
        };
        let mut bytes = serde_json::to_vec(&wire).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Insertion points, over every endpoint.
    #[must_use]
    pub fn points(&self) -> u64 {
        self.endpoints.iter().map(|e| e.points.len() as u64).sum()
    }

    /// (check, endpoint or point) pairs evaluated, and those unfinished.
    #[must_use]
    pub fn evaluations(&self) -> (u64, u64) {
        self.endpoints.iter().fold((0, 0), |(done, open), e| {
            let points = e.points.iter().fold((0, 0), |(d, o), p| {
                (d + p.checks.len() as u64, o + p.unfinished.len() as u64)
            });
            (
                done + e.checks.len() as u64 + points.0,
                open + e.unfinished.len() as u64 + points.1,
            )
        })
    }
}

/// What a scan job left that a baseline is built from ([`assemble`]); the
/// store reads it, the command adds the run.
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    /// One row per check run of the job (`endpoint_tests` of kind
    /// `scanned`).
    pub tests: Vec<Test>,
    /// The endpoints the tests name, from the site map.
    pub endpoints: Vec<EndpointFacts>,
    /// The findings bound to the job.
    pub findings: Vec<Finding>,
}

/// One check run at an endpoint or a point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// The endpoint's shape key.
    pub shape_key: String,
    /// The point; `None` for the endpoint as a whole.
    pub point_id: Option<String>,
    /// The check.
    pub check: String,
    /// It ran to its end with no error and no refused request.
    pub clean: bool,
}

/// What the site map says of one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointFacts {
    /// Its shape key.
    pub shape_key: String,
    /// The method.
    pub method: String,
    /// `scheme://host:port`.
    pub origin: String,
    /// The path template.
    pub template: String,
}

/// Why [`assemble`] could not build a baseline.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AssembleError {
    /// A test names an endpoint the site map does not have.
    #[error("the site map has no endpoint {0} that the job tested")]
    NoEndpoint(String),
    /// The result is not a valid baseline.
    #[error(transparent)]
    File(#[from] FileError),
}

/// Builds a baseline from a job's [`Evidence`] and seals it
/// ([`RunBaseline::seal`]): one endpoint per shape key tested, the points
/// and checks under it, the findings as given.
///
/// # Errors
///
/// [`AssembleError::NoEndpoint`] for a test whose endpoint the site map
/// does not hold; [`AssembleError::File`] for a result over a limit or
/// against a rule.
pub fn assemble(
    head: Head,
    evidence: Evidence,
    redactor: &Redactor,
    limits: &Limits,
) -> Result<Sealed, AssembleError> {
    let mut endpoints: BTreeMap<String, Endpoint> = BTreeMap::new();
    let facts: BTreeMap<&str, &EndpointFacts> = evidence
        .endpoints
        .iter()
        .map(|e| (e.shape_key.as_str(), e))
        .collect();
    for test in evidence.tests {
        let endpoint = match endpoints.entry(test.shape_key.clone()) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(v) => {
                let f = facts
                    .get(test.shape_key.as_str())
                    .ok_or_else(|| AssembleError::NoEndpoint(test.shape_key.clone()))?;
                v.insert(Endpoint {
                    key: f.shape_key.clone(),
                    method: f.method.to_ascii_uppercase(),
                    origin: f.origin.clone(),
                    template: f.template.clone(),
                    ..Endpoint::default()
                })
            }
        };
        let (checks, unfinished) = match test.point_id {
            None => (&mut endpoint.checks, &mut endpoint.unfinished),
            Some(id) => {
                endpoint.points.push(Point {
                    id,
                    ..Point::default()
                });
                let p = endpoint.points.last_mut().unwrap_or_else(|| unreachable!());
                (&mut p.checks, &mut p.unfinished)
            }
        };
        if test.clean {
            checks.push(test.check);
        } else {
            unfinished.push(test.check);
        }
    }
    let baseline = RunBaseline {
        name: head.name,
        saved: head.saved,
        teapot: head.teapot,
        digest: String::new(),
        source: head.source,
        run: head.run,
        identities: Identities::CURRENT,
        endpoints: endpoints.into_values().collect(),
        findings: evidence.findings,
    };
    Ok(baseline.seal(redactor, limits)?)
}

/// What a baseline says of itself besides the evidence.
#[derive(Debug, Clone)]
pub struct Head {
    /// Its name.
    pub name: String,
    /// When it is saved (RFC 3339).
    pub saved: String,
    /// This teapot's version.
    pub teapot: String,
    /// What is local to this project.
    pub source: Source,
    /// The run.
    pub run: Run,
}
