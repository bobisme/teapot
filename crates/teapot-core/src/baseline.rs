//! Baselines (plan 4, 9.2, 9.7): what varies on its own between responses
//! to the same request, and baseline-aware similarity.
//!
//! [`Baseline::of`] takes one to [`MAX_SAMPLES`] responses to the same
//! request ([`Sample`]s; [`RECOMMENDED_SAMPLES`] is three) and records the
//! statuses, the body length range, timing (median and spread), and which
//! header values and body regions varied. [`Baseline::differs`] then judges
//! a candidate response: [`Class::Same`], [`Class::Different`] with the
//! regions that changed outside the varying ones, or [`Class::Blocked`] (a
//! challenge, plan 9.4). Every verdict also carries a baseline-aware
//! similarity (0 to 1) for ranking.
//!
//! Sans-io and deterministic: no I/O, no clock (times are durations the
//! caller measured on the engine clock), and the same inputs give the same
//! verdict. Used by `ctx:baseline` / `ctx:differs` (bn-2hj1), the probe
//! stage (bn-2x8g), the fuzz similarity column (bn-1hcj), the minimiser's
//! judge (bn-ouj1) and the authorization classifier ([`crate::authz`],
//! which masks through [`Baseline::similarity`]).
//!
//! # Regions
//!
//! A body is read as one of:
//!
//! - **JSON** (content type names `json`, or the text starts with `{` or
//!   `[`, and it parses): one region per leaf, keyed by its path
//!   (`$.order.items[2].qty`). Key order and whitespace never count.
//! - **HTML** (content type names `html` or `xml`, or the text starts with
//!   `<`): cut at markup boundaries, one region per tag (`<input ...>`) and
//!   per text run between tags. This is a segmentation, not a parse (no tree
//!   is built; `core/html` stays the one HTML parser): the comparison needs
//!   positions, and a tag's attributes stay in their tag's region.
//! - **Text**: one region per non-blank line.
//! - **Opaque**: a binary body, or one over [`MAX_MODELLED_BODY`] (2 MiB),
//!   is compared by SHA-256 and length only, and the verdict carries
//!   [`Note::HashedOver`] when the size was the reason.
//!
//! Headers are regions too (`header content-type`), by lower-case name,
//! except the names in [`VOLATILE_HEADERS`] (dates, lengths, trace ids,
//! cache bookkeeping); `set-cookie` is compared by cookie name only.
//!
//! # Tokens
//!
//! A region's text is cut into tokens: runs of alphanumerics and `_`, and
//! every other visible character on its own (so `-5` differs from `5`, and
//! `1.5` from `15`). Whitespace does not count.
//!
//! # What varies on its own
//!
//! Three rules, each of which can only make the baseline *more* tolerant
//! where the samples or the value itself give a reason:
//!
//! 1. **Observed variation.** The samples are aligned region by region
//!    (JSON by path; lines and HTML segments by common prefix, common suffix
//!    and a longest common subsequence of the middle). A region whose token
//!    count changed between samples, or that is missing from some sample,
//!    varies as a whole; in a region of equal token count only the token
//!    *positions* that changed vary, so a CSRF token in a tag is masked and
//!    the rest of the tag still counts. Where samples had extra or fewer
//!    lines (a list that grows), extra candidate lines there are allowed;
//!    a JSON array whose length varied allows extra items.
//! 2. **Value classes**, masked whatever the samples showed, because a value
//!    that did not change between two requests 50 ms apart can still roll
//!    over before the next one (the bn-2p5n lead note): a timestamp whose
//!    minute ticks over is not a difference. The classes
//!    ([`classes::ValueClass`]) are date-times (ISO 8601 / RFC 3339, with
//!    `T` or a space), HTTP dates, times of day with seconds, and Unix
//!    seconds or milliseconds **only when within
//!    [`EPOCH_WINDOW_SECS`](classes::EPOCH_WINDOW_SECS) of the response's
//!    own `Date` header** (without that anchor a ten-digit number is an id
//!    or an amount, and stays one). Each such value is one token standing
//!    for "some time": it must still be a time in the candidate.
//! 3. **Volatile names**: a JSON leaf whose key is in [`VOLATILE_KEYS`]
//!    (`request_id`, `trace_id`, `nonce`, `csrf_token`, `fetched_at`,
//!    `elapsed_ms`, ...: ids and clocks by name) varies as a whole.
//!
//! What is deliberately **not** masked by class: UUIDs, long hex or base64
//! tokens, and counters. A request id that rotates every N requests looks
//! exactly like a per-user API key or a per-record id, and a counter looks
//! exactly like an amount or a quantity; masking those by shape would make
//! "Bob gets his own key at Alice's URL" read as the same answer, a false
//! IDOR, and would hide `qty: 2` becoming `qty: 3`. They are masked when the
//! samples show them varying (rule 1) or their key names them (rule 3);
//! take [`RECOMMENDED_SAMPLES`] samples when the budget allows, so a value
//! that agreed by luck between two samples gets a second chance to show.
//!
//! # Verdict
//!
//! In order, the first that holds:
//!
//! 1. **Blocked**: the candidate matches a challenge signature
//!    ([`BlockReason::Challenge`]), or a baseline sample did
//!    ([`BlockReason::ReferenceChallenge`]): nothing can be concluded.
//! 2. **Different**: the status is not one the samples had, or any header
//!    or body region changed outside what varies. The [`Change`]s name the
//!    regions (at most [`MAX_CHANGES`], then `more: true`); they hold region
//!    names, never values.
//! 3. **Same** otherwise.
//!
//! There is no similarity threshold in this decision: one changed region
//! is a difference, whatever share of the page it is, so a changed error
//! message on a long page is found. The similarity is reported beside it:
//! the Sorensen-Dice coefficient (as `diff::similarity`) of the word tokens
//! of both bodies with every varying token left out, rounded to four
//! decimals; 1.0 means no body region changed and is never reported
//! otherwise ([`crate::diff::similarity::MAX_WHEN_DIFFERENT`]). Callers that
//! decide by threshold name theirs: authorization uses `[authz]
//! same-similarity` ([`crate::authz::DEFAULT_SAME_SIMILARITY`], 0.95).
//!
//! # Bounds (hostile input)
//!
//! Every response is attacker-controlled. Bodies over [`MAX_MODELLED_BODY`]
//! are hashed (linear); below it, reading is one pass over the text, JSON is
//! flattened without recursion (`serde_json` refuses nesting over 128), and
//! at most [`MAX_REGIONS`] regions are kept per body (the rest is one region;
//! a JSON document with more leaves is read as text). Alignment of a middle
//! of `n` by `m` segments runs only when `n * m <= MAX_ALIGN_CELLS`
//! (2 MiB of table; otherwise the middle is one run and the verdict notes
//! [`Note::AlignmentCut`]), and pairing within an unequal run looks at most
//! [`GREEDY_WINDOW`] segments ahead. JSON paths are kept to
//! [`MAX_PATH_BYTES`]. So work is linear in the bytes plus one alignment
//! table per sample: [`step_bound`] is the most a call can count in
//! [`Verdict::steps`] / [`Baseline::steps`], and the tests hold adversarial
//! bodies to it.
//!
//! Owner: bn-bwr2 (M5, notes/m5-layout.md).

pub mod classes;
mod model;
/// The JSON path helpers authz's owner evidence shares (bn-2xgm).
pub(crate) use model::{is_volatile_key, path_key, render_key};

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::challenge::{Challenge, Matcher};
use crate::diff::similarity::finish;
use crate::flow::Headers;
use classes::ClassCtx;
use model::{BodyModel, Changes, HeaderModel, Parsed, Tally};

/// Most samples a baseline takes.
pub const MAX_SAMPLES: usize = 8;
/// Samples a caller should take when its budget allows: two show what
/// varies, a third catches what agreed between two by luck.
pub const RECOMMENDED_SAMPLES: usize = 3;
/// Bodies larger than this (2 MiB) are compared by hash and length only.
pub const MAX_MODELLED_BODY: usize = 2 * 1024 * 1024;
/// Most regions kept per body; past it the rest is one region.
pub const MAX_REGIONS: usize = 50_000;
/// Largest alignment table (cells) for the unmatched middle of two bodies.
pub const MAX_ALIGN_CELLS: usize = 1 << 20;
/// How far ahead a baseline segment looks for its partner in an unequal run.
pub const GREEDY_WINDOW: usize = 64;
/// Most changes listed in a verdict.
pub const MAX_CHANGES: usize = 64;
/// Longest JSON path kept as a region name; a longer one is cut and hashed.
pub const MAX_PATH_BYTES: usize = 256;
/// Most regions listed by [`Baseline::varying`].
pub const MAX_VARYING_LISTED: usize = 256;

/// Header names never compared: they change with every response by design.
pub const VOLATILE_HEADERS: &[&str] = &[
    "age",
    "alt-svc",
    "cf-cache-status",
    "cf-ray",
    "connection",
    "content-length",
    "date",
    "etag",
    "expires",
    "keep-alive",
    "last-modified",
    "nel",
    "report-to",
    "request-id",
    "server-timing",
    "traceparent",
    "tracestate",
    "transfer-encoding",
    "via",
    "x-amz-cf-id",
    "x-amz-cf-pop",
    "x-amz-request-id",
    "x-amzn-requestid",
    "x-amzn-trace-id",
    "x-b3-spanid",
    "x-b3-traceid",
    "x-cache",
    "x-cache-hits",
    "x-correlation-id",
    "x-request-id",
    "x-response-time",
    "x-runtime",
    "x-served-by",
    "x-timer",
    "x-trace-id",
];

/// JSON keys whose values vary as a whole.
///
/// Compared lower case with `_`, `-` and `.` removed (`request_id`,
/// `requestId` and `request-id` are all `requestid`). Ids and clocks named
/// as such; never names that also hold data (`id`, `token`, `time`,
/// `date`).
pub const VOLATILE_KEYS: &[&str] = &[
    "authenticitytoken",
    "correlationid",
    "csrf",
    "csrftoken",
    "durationms",
    "elapsed",
    "elapsedms",
    "fetchedat",
    "generatedat",
    "latency",
    "latencyms",
    "nonce",
    "now",
    "renderedat",
    "reqid",
    "requestid",
    "servedat",
    "servertime",
    "spanid",
    "took",
    "tookms",
    "traceid",
    "uptime",
    "xsrf",
    "xsrftoken",
];

/// The most steps one [`Baseline::of`] or [`Baseline::differs`] call counts.
///
/// `bytes` is the body bytes (all samples, or baseline plus candidate) and
/// `samples` the alignments run. Linear in the bytes: each byte is read a constant
/// number of times, a token is compared at most [`GREEDY_WINDOW`] times,
/// and each alignment adds at most [`MAX_ALIGN_CELLS`].
#[must_use]
pub const fn step_bound(bytes: u64, samples: u64) -> u64 {
    bytes
        .saturating_mul(GREEDY_WINDOW as u64 + 8)
        .saturating_add(samples.saturating_mul(MAX_ALIGN_CELLS as u64))
        .saturating_add(64)
}

/// One response to the baseline request (or a candidate).
#[derive(Debug, Clone, Copy)]
pub struct Sample<'a> {
    /// The status code; `None` when the status line did not parse.
    pub status: Option<u16>,
    /// The response headers.
    pub headers: &'a Headers,
    /// The whole decoded body (content coding undone by the caller).
    pub body: &'a [u8],
    /// Time to the response, measured by the caller on the engine clock.
    pub elapsed: Option<Duration>,
}

impl<'a> Sample<'a> {
    /// A sample without timing.
    #[must_use]
    pub const fn new(status: Option<u16>, headers: &'a Headers, body: &'a [u8]) -> Self {
        Self {
            status,
            headers,
            body,
            elapsed: None,
        }
    }

    /// The same sample with a measured time.
    #[must_use]
    pub const fn with_elapsed(self, elapsed: Duration) -> Self {
        Self {
            elapsed: Some(elapsed),
            ..self
        }
    }

    fn ctx(&self) -> ClassCtx {
        ClassCtx {
            date: self.headers.get(b"date").and_then(classes::http_date_secs),
        }
    }
}

/// What the caller can set beyond the samples.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options<'a> {
    /// The challenge signatures; `None` is the bundled set.
    pub challenge: Option<&'a Matcher>,
}

/// Why a baseline could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BaselineError {
    /// No samples were given.
    #[error("a baseline needs at least one response")]
    NoSamples,
    /// More than [`MAX_SAMPLES`] samples.
    #[error("a baseline takes at most {MAX_SAMPLES} responses, not {given}")]
    TooManySamples {
        /// How many were given.
        given: usize,
    },
}

/// A part of a response that can differ.
///
/// Line and node numbers are those of the first baseline sample for a
/// region that changed or was removed, and those of the candidate for one
/// it added.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Region {
    /// The status code.
    Status,
    /// A header, by lower-case name (at most 64 characters).
    Header {
        /// The header name.
        name: String,
    },
    /// The body as a whole (opaque bodies, or a change of body kind).
    Body,
    /// A line of a text body (1-based, in the response it was found in).
    Line {
        /// The line number.
        line: u32,
    },
    /// A tag of an HTML body (1-based segment number).
    HtmlTag {
        /// The segment number.
        node: u32,
        /// The tag name, lower case (`input`, `/form`).
        tag: String,
    },
    /// A text run of an HTML body (1-based segment number).
    HtmlText {
        /// The segment number.
        node: u32,
    },
    /// A JSON leaf, by path (`$.a.b[0]`; at most [`MAX_PATH_BYTES`]).
    Json {
        /// The path.
        path: String,
    },
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("status"),
            Self::Header { name } => write!(f, "header {name}"),
            Self::Body => f.write_str("body"),
            Self::Line { line } => write!(f, "line {line}"),
            Self::HtmlTag { node, tag } => write!(f, "html <{tag}> #{node}"),
            Self::HtmlText { node } => write!(f, "html text #{node}"),
            Self::Json { path } => write!(f, "json {path}"),
        }
    }
}

/// How a region changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    /// Present on both sides, different outside what varies.
    Changed,
    /// Only the candidate has it.
    Added,
    /// Only the baseline has it.
    Removed,
    /// Its type changed (a JSON number became a string, a JSON body became
    /// HTML).
    Kind,
}

/// One region that changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Change {
    /// Where.
    pub region: Region,
    /// How.
    pub change: ChangeKind,
}

/// Something the caller should know about how a verdict was reached.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Note {
    /// A body over 2 MiB: compared by hash and length only.
    HashedOver,
    /// The opaque bodies of the samples differed; the candidate was judged
    /// by length range alone.
    LengthOnly,
    /// One sample: only value classes and names are masked, nothing was
    /// learned from variation (lower confidence).
    SingleSample,
    /// The samples' bodies were of different kinds (JSON and HTML, say);
    /// the baseline is the first sample's.
    Unstable,
    /// The samples' statuses differed.
    StatusVaries,
    /// A body middle was too large to align; it is one region.
    AlignmentCut,
    /// A body had more than [`MAX_REGIONS`] regions.
    RegionsCut,
}

impl Note {
    /// The kebab-case code, as serialized.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HashedOver => "hashed-over",
            Self::LengthOnly => "length-only",
            Self::SingleSample => "single-sample",
            Self::Unstable => "unstable",
            Self::StatusVaries => "status-varies",
            Self::AlignmentCut => "alignment-cut",
            Self::RegionsCut => "regions-cut",
        }
    }

    /// A sentence for people.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::HashedOver => "body over 2 MiB: compared by hash and length only",
            Self::LengthOnly => {
                "the baseline bodies differed and are opaque: judged by length range only"
            }
            Self::SingleSample => "one baseline response: only timestamps and named ids are masked",
            Self::Unstable => {
                "the baseline responses had different body kinds: compared with the first"
            }
            Self::StatusVaries => "the baseline responses had different statuses",
            Self::AlignmentCut => "a body part was too large to align and is judged as a whole",
            Self::RegionsCut => "a body had too many regions; the rest is judged as one",
        }
    }
}

/// Why a verdict is Blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BlockReason {
    /// The candidate matched a challenge signature.
    Challenge,
    /// A baseline sample matched a challenge signature.
    ReferenceChallenge,
}

/// The candidate, relative to the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "class", rename_all = "kebab-case")]
pub enum Class {
    /// Nothing changed outside what varies on its own.
    Same,
    /// Something changed.
    Different {
        /// The regions that changed, at most [`MAX_CHANGES`].
        changes: Vec<Change>,
        /// More changed than listed.
        more: bool,
    },
    /// Not judged: a challenge.
    Blocked {
        /// Which side was challenged.
        reason: BlockReason,
        /// The challenge vendor slug.
        vendor: String,
        /// The challenge signature id.
        signature: String,
    },
}

/// A [`Class`] and how it was reached.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Verdict {
    /// The class.
    #[serde(flatten)]
    pub class: Class,
    /// Baseline-aware body similarity, 0 to 1 (module doc); 1.0 for a
    /// Blocked verdict, which compares nothing.
    pub similarity: f64,
    /// How the verdict was reached (sorted, distinct).
    pub notes: Vec<Note>,
    /// Steps of counted work, at most [`step_bound`].
    pub steps: u64,
}

impl Verdict {
    /// The candidate is the same as the baseline.
    #[must_use]
    pub const fn is_same(&self) -> bool {
        matches!(self.class, Class::Same)
    }

    /// The candidate differs from the baseline.
    #[must_use]
    pub const fn is_different(&self) -> bool {
        matches!(self.class, Class::Different { .. })
    }

    /// The candidate or the baseline was challenged.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self.class, Class::Blocked { .. })
    }

    /// The changed regions (empty unless Different).
    #[must_use]
    pub fn changes(&self) -> &[Change] {
        match &self.class {
            Class::Different { changes, .. } => changes,
            _ => &[],
        }
    }
}

/// Timing of the samples that carried one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// How many samples had a time.
    pub samples: u32,
    /// The median (the lower middle for an even count).
    pub median: Duration,
    /// The fastest.
    pub min: Duration,
    /// The slowest.
    pub max: Duration,
}

impl Timing {
    /// `max - min`.
    #[must_use]
    pub const fn spread(&self) -> Duration {
        self.max.saturating_sub(self.min)
    }

    fn of(times: &mut [Duration]) -> Option<Self> {
        times.sort_unstable();
        let (min, max) = (*times.first()?, *times.last()?);
        Some(Self {
            samples: u32::try_from(times.len()).unwrap_or(u32::MAX),
            median: times.get((times.len() - 1) / 2).copied().unwrap_or(min),
            min,
            max,
        })
    }
}

/// A serializable view of a baseline, for `--json` output and logs. Holds
/// region names and sizes, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Summary {
    /// Samples taken.
    pub samples: u32,
    /// Distinct statuses (`null` for an unparsed status line).
    pub statuses: Vec<Option<u16>>,
    /// Shortest body, bytes.
    pub length_min: u64,
    /// Longest body, bytes.
    pub length_max: u64,
    /// `json`, `html`, `text` or `opaque`.
    pub body: String,
    /// Regions that vary on their own (at most [`MAX_VARYING_LISTED`]).
    pub varying: Vec<Region>,
    /// More regions vary than listed.
    pub varying_more: bool,
    /// Median time in milliseconds, when samples had times.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_ms: Option<u64>,
    /// `max - min` in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spread_ms: Option<u64>,
    /// Notes on how the baseline was built.
    pub notes: Vec<Note>,
    /// A sample was challenged: every verdict is Blocked.
    pub blocked: bool,
}

/// What a set of responses to one request has in common (module doc).
#[derive(Debug, Clone)]
pub struct Baseline {
    samples: u32,
    statuses: Vec<Option<u16>>,
    length: (u64, u64),
    timing: Option<Timing>,
    headers: HeaderModel,
    body: BodyModel,
    blocked: Option<Challenge>,
    notes: BTreeSet<Note>,
    steps: u64,
}

impl Baseline {
    /// A baseline from `samples` with the bundled challenge signatures.
    ///
    /// # Errors
    /// No samples, or more than [`MAX_SAMPLES`].
    pub fn of(samples: &[Sample<'_>]) -> Result<Self, BaselineError> {
        Self::of_with(samples, &Options::default())
    }

    /// A baseline from `samples` (module doc).
    ///
    /// # Errors
    /// No samples, or more than [`MAX_SAMPLES`].
    pub fn of_with(samples: &[Sample<'_>], options: &Options<'_>) -> Result<Self, BaselineError> {
        let (first, rest) = samples.split_first().ok_or(BaselineError::NoSamples)?;
        if samples.len() > MAX_SAMPLES {
            return Err(BaselineError::TooManySamples {
                given: samples.len(),
            });
        }
        let matcher = options.challenge.unwrap_or_else(|| Matcher::bundled());
        let blocked = samples
            .iter()
            .find_map(|s| matcher.classify(s.status.unwrap_or(0), s.headers, s.body));
        let mut steps = 0u64;
        let mut notes = BTreeSet::new();
        let mut cut = false;
        let mut headers = HeaderModel {
            units: model::header_units(first.headers, first.ctx(), &mut steps),
        };
        let mut body = BodyModel::new(model::parse(
            first.body,
            first.headers,
            first.ctx(),
            &mut steps,
            &mut cut,
        ));
        for s in rest {
            headers.learn(
                &model::header_units(s.headers, s.ctx(), &mut steps),
                &mut steps,
            );
            let parsed = model::parse(s.body, s.headers, s.ctx(), &mut steps, &mut cut);
            body.learn(&parsed, &mut steps, &mut notes);
        }
        if cut {
            notes.insert(Note::RegionsCut);
        }
        if rest.is_empty() {
            notes.insert(Note::SingleSample);
        }
        if samples.iter().any(|s| s.body.len() > MAX_MODELLED_BODY) {
            notes.insert(Note::HashedOver);
        }
        let statuses: BTreeSet<Option<u16>> = samples.iter().map(|s| s.status).collect();
        if statuses.len() > 1 {
            notes.insert(Note::StatusVaries);
        }
        let lengths = samples.iter().map(|s| s.body.len() as u64);
        let length = (
            lengths.clone().min().unwrap_or(0),
            lengths.max().unwrap_or(0),
        );
        let mut times: Vec<Duration> = samples.iter().filter_map(|s| s.elapsed).collect();
        Ok(Self {
            samples: u32::try_from(samples.len()).unwrap_or(u32::MAX),
            statuses: statuses.into_iter().collect(),
            length,
            timing: Timing::of(&mut times),
            headers,
            body,
            blocked,
            notes,
            steps,
        })
    }

    /// Judge `candidate` with the bundled challenge signatures.
    #[must_use]
    pub fn differs(&self, candidate: &Sample<'_>) -> Verdict {
        self.differs_with(candidate, &Options::default())
    }

    /// Judge `candidate` (module doc, "Verdict").
    #[must_use]
    pub fn differs_with(&self, candidate: &Sample<'_>, options: &Options<'_>) -> Verdict {
        let matcher = options.challenge.unwrap_or_else(|| Matcher::bundled());
        let blocked = |reason, found: &Challenge| Verdict {
            class: Class::Blocked {
                reason,
                vendor: found.vendor.clone(),
                signature: found.signature_id.clone(),
            },
            similarity: 1.0,
            notes: Vec::new(),
            steps: 0,
        };
        if let Some(found) = matcher.classify(
            candidate.status.unwrap_or(0),
            candidate.headers,
            candidate.body,
        ) {
            return blocked(BlockReason::Challenge, &found);
        }
        if let Some(found) = &self.blocked {
            return blocked(BlockReason::ReferenceChallenge, found);
        }
        let mut steps = 0u64;
        let mut changes = Changes::default();
        let mut notes = self.notes.clone();
        if !self.statuses.contains(&candidate.status) {
            changes.push(Region::Status, ChangeKind::Changed);
        }
        let ctx = candidate.ctx();
        self.headers.compare(
            &model::header_units(candidate.headers, ctx, &mut steps),
            &mut steps,
            &mut changes,
        );
        let similarity = self.body_compare(candidate, ctx, &mut steps, &mut changes, &mut notes);
        let class = if changes.list.is_empty() {
            Class::Same
        } else {
            Class::Different {
                changes: changes.list,
                more: changes.more,
            }
        };
        Verdict {
            class,
            similarity,
            notes: notes.into_iter().collect(),
            steps,
        }
    }

    fn body_compare(
        &self,
        candidate: &Sample<'_>,
        ctx: ClassCtx,
        steps: &mut u64,
        changes: &mut Changes,
        notes: &mut BTreeSet<Note>,
    ) -> f64 {
        let mut cut = false;
        let parsed = model::parse(candidate.body, candidate.headers, ctx, steps, &mut cut);
        if cut {
            notes.insert(Note::RegionsCut);
        }
        let mut tally = Tally::default();
        self.body
            .compare(&parsed, steps, &mut tally, changes, notes);
        if matches!(parsed, Parsed::Opaque { .. }) || matches!(self.body, BodyModel::Opaque { .. })
        {
            return if changes.body { 0.0 } else { 1.0 };
        }
        finish(tally.value(), !changes.body)
    }

    /// The baseline-aware similarity of `candidate` (the verdict's
    /// `similarity`, without the challenge test). The fuzz column and the
    /// authorization classifier read this.
    #[must_use]
    pub fn similarity(&self, candidate: &Sample<'_>) -> (f64, u64) {
        let mut steps = 0u64;
        let mut changes = Changes::default();
        let mut notes = BTreeSet::new();
        let value = self.body_compare(
            candidate,
            candidate.ctx(),
            &mut steps,
            &mut changes,
            &mut notes,
        );
        (value, steps)
    }

    /// How many samples it was built from.
    #[must_use]
    pub const fn samples(&self) -> u32 {
        self.samples
    }

    /// The distinct statuses of the samples.
    #[must_use]
    pub fn statuses(&self) -> &[Option<u16>] {
        &self.statuses
    }

    /// The shortest and longest sample body, in bytes.
    #[must_use]
    pub const fn length(&self) -> (u64, u64) {
        self.length
    }

    /// Timing of the samples that carried a time.
    #[must_use]
    pub const fn timing(&self) -> Option<Timing> {
        self.timing
    }

    /// The challenge a sample matched, if any.
    #[must_use]
    pub const fn blocked(&self) -> Option<&Challenge> {
        self.blocked.as_ref()
    }

    /// Notes on how it was built.
    #[must_use]
    pub fn notes(&self) -> Vec<Note> {
        self.notes.iter().copied().collect()
    }

    /// Steps counted while building it, at most [`step_bound`].
    #[must_use]
    pub const fn steps(&self) -> u64 {
        self.steps
    }

    /// The header and body regions that vary on their own, in order (at
    /// most [`MAX_VARYING_LISTED`]), and whether more vary.
    #[must_use]
    pub fn varying(&self) -> (Vec<Region>, bool) {
        let mut out = Vec::new();
        if self.statuses.len() > 1 {
            out.push(Region::Status);
        }
        self.headers.varying(&mut out);
        self.body.varying(&mut out);
        let more = out.len() > MAX_VARYING_LISTED;
        out.truncate(MAX_VARYING_LISTED);
        (out, more)
    }

    /// A serializable view.
    #[must_use]
    pub fn summary(&self) -> Summary {
        let (varying, varying_more) = self.varying();
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        Summary {
            samples: self.samples,
            statuses: self.statuses.clone(),
            length_min: self.length.0,
            length_max: self.length.1,
            body: self.body.kind_name().to_owned(),
            varying,
            varying_more,
            median_ms: self.timing.map(|t| ms(t.median)),
            spread_ms: self.timing.map(|t| ms(t.spread())),
            notes: self.notes(),
            blocked: self.blocked.is_some(),
        }
    }
}
