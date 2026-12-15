//! The scan planner (plan 9.2), sans-io.
//!
//! [`ScanPlan::build`] (flows, checks, options) turns the selected flows,
//! the active checks (as [`CheckSpec`] data) and the [`Options`] (profile,
//! point classes, methods) into an ordered plan: one [`PlannedEndpoint`] per
//! endpoint shape (dedup), its [`PlannedPoint`]s with the checks that run
//! at each, the [`Skip`] list with reasons, and the [`Estimate`] of
//! requests. [`ScanPlan::work`] walks the work list: (endpoint, point,
//! check, payload count by profile). Nothing here sends, reads a store or a
//! clock: the scan job (bn-8gw9) gives the data and runs the plan.
//!
//! # The seam with the check registry
//!
//! The check registry (`engine/checks`, bn-2324) is not a dependency: a
//! check reaches the planner as a [`CheckSpec`], which the registry (or a
//! test) fills from what a check declares: its id, whether it runs per
//! point or once per endpoint, the point classes it takes, its payload count
//! per [`Profile`], its own baseline requests, whether its payloads wait for
//! the probe stage to see a reaction, its timing confirmation requests, and
//! whether it writes a foreign `Host`. A field added later gets a default so
//! existing callers keep compiling.
//!
//! # Endpoints
//!
//! Flows are grouped by [`ShapeKey`]. Each group's representative is its
//! newest (highest id) flow that is in scope and answered; the endpoint
//! says how many selected flows it stands for. A group with no flow in
//! scope is skipped [`SkipReason::OutOfScope`], one with no answered flow in
//! scope [`SkipReason::Unanswered`]. Endpoints are ordered by host, port,
//! scheme, path template, method and shape key, so the input order of the
//! flows never changes the plan. [`representatives`] gives the chosen flow
//! ids from metadata alone, so a caller extracts points only for them.
//!
//! # Methods
//!
//! Lead decision (notes/m5-plan-fixes.md question 1): only `GET` and `HEAD`
//! endpoints are scanned unless [`Methods::All`] (`--methods all --yes`).
//! Every point of another endpoint is skipped [`SkipReason::Method`], so
//! the plan counts them ([`ScanPlan::skipped_for_method`]), and
//! [`Estimate::methods_all_adds`] says how many requests `--methods all`
//! would add.
//!
//! # Points and classes
//!
//! A point runs when its [`PointClass`] is selected: `--points` when given
//! ([`Options::points`]), else the profile's [`Profile::classes`]. `quick`
//! takes `query`, `body` and `path`; `standard` and `thorough` every class.
//! A point whose class is not selected is skipped [`SkipReason::Class`]; one
//! no check takes, [`SkipReason::NoCheck`]. So ambient points (User-Agent,
//! Referer, the session cookie) are not scanned in `quick` unless
//! `--points` names `ambient`.
//!
//! **Ambient points** run once per origin (scheme, host, port) and session
//! (the representative flow's), at the first endpoint in plan order that
//! has them; later endpoints skip them [`SkipReason::AmbientCovered`],
//! naming the endpoint that covers them. In `thorough` they run at every
//! endpoint.
//!
//! A check with [`CheckSpec::last_segment`] (bn-36jp) is planned only at
//! the endpoint's last path segment, the one point where it acts. With
//! [`CheckSpec::per_directory`] it is also planned once per directory of an
//! origin, session and exact kept request bytes ([`send_context`]: the
//! target outside its path, the version, the headers, the trailers and the
//! body): a later `GET` endpoint with the same of all four skips it
//! [`SkipReason::DirectoryCovered`] (bn-8ejx), naming the endpoint that
//! covers it. A path that is not plain (a `;` parameter, an empty, `.` or
//! `..` segment, past the point bounds, a directory that is not valid
//! UTF-8) neither claims a directory nor is covered.
//!
//! A check with [`CheckSpec::foreign_host`] is skipped
//! [`SkipReason::ForeignHost`] on a flow whose destination the pass names by
//! host name ([`FlowMeta::name_restricted`]): the gate would refuse the
//! request, and refused sends are not work.
//!
//! The points and the work are bounded: at most [`MAX_WORK`] (point, check)
//! pairs are planned; a point past that is skipped [`SkipReason::WorkCap`].
//! At most [`MAX_SKIPS_LISTED`] skips are listed; the counts per reason are
//! exact ([`ScanPlan::skipped_counts`]).
//!
//! # The estimate
//!
//! Requests by stage (each a [`Bound`]: exact when no probe reacts and no
//! check suspects or finds anything; at most otherwise):
//!
//! * baselines: [`Options::baseline_requests`] per endpoint with work
//!   (exact), and each check's own [`CheckSpec::baselines`] per work item
//!   (upper bound only: the scan gives a check the endpoint's baseline, so
//!   its own are sent only when the scan had none to give, bn-8gw9);
//! * probes: [`Options::probe_requests`] per planned point (every profile);
//! * payloads: the check's count for the profile per work item. In `quick`
//!   and `standard` a check with [`CheckSpec::needs_reaction`] sends its
//!   payloads (and its baselines) only where the probe saw a reaction: they
//!   count in the upper bound only. In `thorough` every payload is sent;
//! * timing confirmations: [`CheckSpec::timing`] per work item, upper bound
//!   only;
//! * reproductions: [`Options::repro_max`] per work item (each can give one
//!   finding, minimised at scan end, bn-zjj3), upper bound only;
//! * read-backs (bn-3bhm): [`CheckSpec::readback`] per work item of a
//!   second-order check, upper bound only (the pages a run reads are
//!   chosen when it runs, and the scan as a whole reads at most
//!   [`READBACK_PER_SCAN`]).
//!
//! Lead decision (one rule for every job): [`Estimate::units`] is the
//! sends that count against a pass ceiling, whether or not the pass has
//! one; it is the upper bound and the estimate says so
//! ([`Estimate::describe`]). When the pass leaves less, [`Estimate::over_pass`]
//! gives the advice [`ADVICE_OVER_PASS`] (`budget-over-pass`, the word
//! bn-32pm gave the crawl) with both numbers, at one of two levels (lead,
//! bn-8gw9): [`OverLevel::Warn`] when even the exact count of a silent
//! scan is more than the pass has left (the scan cannot finish; `scan
//! start` refuses it whole), [`OverLevel::Info`] when only the upper bound
//! is (it may end early if many checks react). The points' extraction notes
//! (`body-too-large`, `cap`, ...) are counted per endpoint in
//! [`Estimate::notes`].
//!
//! Deterministic: the same flows, checks and options give the same plan in
//! the same order (property test).
//!
//! Owner: bn-z0m3 (M5, notes/m5-layout.md).

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::points::{Extraction, Location, Note, PointClass, PointId};
use crate::shape::{Shape, ShapeKey};

/// Probe requests per planned point when not set (bn-2x8g's harmless
/// probes: a canary, a canary with quote and angle characters, a
/// type-changing value).
pub const PROBE_REQUESTS: u32 = 3;

/// Baseline requests per endpoint with work when not set: the unmodified
/// request [`crate::baseline::RECOMMENDED_SAMPLES`] times (a test holds the
/// two equal).
pub const BASELINE_REQUESTS: u32 = 3;

/// Reproduction requests per finding when not set (`[scan] repro-max`,
/// bn-zjj3; notes/m5-plan-fixes.md question 6).
pub const REPRO_MAX_DEFAULT: u32 = 32;

/// Most (point, check) pairs one plan holds; points past it are skipped
/// [`SkipReason::WorkCap`].
pub const MAX_WORK: usize = 100_000;

/// Most skips listed in [`ScanPlan::skipped`]; the counts stay exact.
pub const MAX_SKIPS_LISTED: usize = 10_000;

/// The advice type when the pass has fewer units left than the scan may
/// spend (the same word as the crawl's, bn-32pm).
pub const ADVICE_OVER_PASS: &str = "budget-over-pass";

/// bn-3bhm: the most pages one run of a second-order check reads back
/// (`ctx:readback`): its submissions at one point are looked for on at most
/// this many pages. docs/limits.md.
pub const READBACK_PER_RUN: u32 = 8;

/// bn-3bhm: the most read-back pages one scan fetches, over all its runs.
/// A page past it is not read and its run is unevaluated. docs/limits.md.
pub const READBACK_PER_SCAN: u32 = 256;

/// How much a scan tries (`--profile`, `[scan] profile`).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Query, body and path points; heavy payloads only where the probe
    /// saw a reaction.
    Quick,
    /// Every class, ambient points once per origin and session; heavy
    /// payloads only where the probe saw a reaction.
    #[default]
    Standard,
    /// Every class at every endpoint, ambient points included; every
    /// payload sent.
    Thorough,
}

impl Profile {
    /// Every profile, in help order.
    pub const ALL: &'static [Self] = &[Self::Quick, Self::Standard, Self::Thorough];

    /// The name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Thorough => "thorough",
        }
    }

    /// The classes scanned when `--points` is not given.
    #[must_use]
    pub const fn classes(self) -> &'static [PointClass] {
        match self {
            Self::Quick => &[PointClass::Query, PointClass::Body, PointClass::Path],
            Self::Standard | Self::Thorough => PointClass::ALL,
        }
    }

    /// Whether ambient points run at every endpoint (else once per origin
    /// and session).
    #[must_use]
    pub const fn ambient_per_endpoint(self) -> bool {
        matches!(self, Self::Thorough)
    }

    /// Whether a check that [`CheckSpec::needs_reaction`] sends its payloads
    /// only where the probe saw a reaction.
    #[must_use]
    pub const fn gates_on_probe(self) -> bool {
        !matches!(self, Self::Thorough)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Not a profile name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown scan profile {0:?} (one of quick, standard, thorough)")]
pub struct UnknownProfile(pub String);

impl FromStr for Profile {
    type Err = UnknownProfile;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.as_str().eq_ignore_ascii_case(text.trim()))
            .ok_or_else(|| UnknownProfile(crate::redact::cut_for_message(text, 64)))
    }
}

/// Which endpoint methods are scanned (`--methods`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Methods {
    /// `GET` and `HEAD` only.
    #[default]
    Get,
    /// Every method (`--methods all --yes`, level 2): state-changing
    /// requests are repeated once per payload.
    All,
}

/// Payloads a check sends at one point, per profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Payloads {
    /// In `quick`.
    pub quick: u32,
    /// In `standard`.
    pub standard: u32,
    /// In `thorough`.
    pub thorough: u32,
}

impl Payloads {
    /// The same count in every profile.
    #[must_use]
    pub const fn flat(n: u32) -> Self {
        Self {
            quick: n,
            standard: n,
            thorough: n,
        }
    }

    /// The count for `profile`.
    #[must_use]
    pub const fn of(self, profile: Profile) -> u32 {
        match profile {
            Profile::Quick => self.quick,
            Profile::Standard => self.standard,
            Profile::Thorough => self.thorough,
        }
    }
}

/// Where a check runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    /// Once per planned insertion point of its classes.
    #[default]
    Point,
    /// Once per endpoint (the built-in `authz.idor`, bn-3twn): no point,
    /// no probe stage.
    Endpoint,
}

/// What the planner knows of one active check: the seam with the check
/// registry (module doc). Plain data, so the registry, a Lua `t.check` and
/// a test give it the same way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "plain data: one flag per boolean key of the check registration"
)]
pub struct CheckSpec {
    /// The check id (`xss.reflected`).
    pub id: String,
    /// Per point or once per endpoint.
    #[serde(default)]
    pub target: Target,
    /// The point classes it runs at; empty: every class. Ignored for
    /// [`Target::Endpoint`].
    #[serde(default)]
    pub classes: Vec<PointClass>,
    /// Payload requests per run, by profile.
    pub payloads: Payloads,
    /// Its own baseline requests per run (`ctx:baseline`), beside the
    /// endpoint's.
    #[serde(default)]
    pub baselines: u32,
    /// Its payloads go only where the probe stage saw a reaction (in
    /// `quick` and `standard`).
    #[serde(default)]
    pub needs_reaction: bool,
    /// Requests of one timing confirmation (`ctx:timing`: a control, two
    /// delays, and the one repeat), sent only when a delay is suspected.
    #[serde(default)]
    pub timing: u32,
    /// It writes a `Host` that is not the destination's (host header
    /// checks): refused by a pass that names the destination by host name.
    #[serde(default)]
    pub foreign_host: bool,
    /// bn-36jp: a path check that acts only at the endpoint's last path
    /// segment (`exposed.files` writes its file names there): it is planned
    /// at that point alone, so the estimate does not count it at the
    /// segments where it would send nothing.
    #[serde(default)]
    pub last_segment: bool,
    /// bn-8ejx: with `last_segment`, the check's run depends only on the
    /// directory it writes in (`exposed.files`: the same list in every
    /// endpoint of a directory), so it is planned once per origin, session,
    /// kept request bytes ([`send_context`]) and concrete send directory;
    /// later endpoints are `directory-covered`.
    /// Opt-in: a `last_segment` check without it runs at every endpoint, as
    /// its run may read the endpoint's own name, query or headers.
    #[serde(default)]
    pub per_directory: bool,
    /// bn-3bhm: a second-order check's read-back pages per run
    /// ([`READBACK_PER_RUN`] for a check that declares `stored = true`, else
    /// 0): GET requests to pages that may show what the run submitted. An
    /// upper bound only: how many pages the site knows is read when the run
    /// starts.
    #[serde(default)]
    pub readback: u32,
    /// bn-76hd: a blind check's path-fetch control sends per run (1 for a
    /// check that declares `oob = true`, else 0): the endpoint's request as
    /// captured, with a second label in parameters the target ignores, sent
    /// before the run's first payload. Counted with the payloads.
    #[serde(default)]
    pub controls: u32,
}

impl CheckSpec {
    /// A per-point check of every class with `payloads` and nothing else.
    #[must_use]
    pub fn new(id: impl Into<String>, payloads: Payloads) -> Self {
        Self {
            id: id.into(),
            target: Target::Point,
            classes: Vec::new(),
            payloads,
            baselines: 0,
            needs_reaction: false,
            timing: 0,
            foreign_host: false,
            last_segment: false,
            per_directory: false,
            readback: 0,
            controls: 0,
        }
    }

    fn takes(&self, class: PointClass) -> bool {
        self.classes.is_empty() || self.classes.contains(&class)
    }

    /// It runs at `point`, `last` being the endpoint's last path segment.
    fn takes_point(&self, point: &crate::points::Point, last: Option<&PointId>) -> bool {
        self.target == Target::Point
            && self.takes(point.class)
            && (!self.last_segment || last == Some(&point.id))
    }
}

/// What the planner needs of one selected flow, without its points.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "plain data: one independent fact per flag about a recorded flow"
)]
pub struct FlowMeta {
    /// The flow id; a higher id is newer.
    pub id: u64,
    /// Its endpoint shape (`Shape::of`).
    pub shape: Shape,
    /// It has a complete response.
    pub answered: bool,
    /// Its destination is in scope now.
    pub in_scope: bool,
    /// The session it was recorded with (ambient points are per session).
    pub session: Option<String>,
    /// The pass names its destination by host name, so a request with a
    /// foreign `Host` is refused.
    pub name_restricted: bool,
    /// bn-36jp: its response was an error answer (4xx or 5xx). A probe
    /// marker that gets the same error answer shows nothing (a file name
    /// that was already missing, a query that already failed), so at its
    /// endpoint no check waits for a reaction ([`PlannedEndpoint::error_answer`]).
    pub error_answer: bool,
    /// bn-8ejx: the concrete directory a `last_segment` check sends its
    /// names to from this request ([`send_directory`]), or `None` where it
    /// sends nothing or the path is not plain. Only a representative's is read.
    pub send_dir: Option<String>,
    /// bn-8ejx: every byte of the representative request that a
    /// `last_segment` check keeps when it writes a name, exactly
    /// ([`send_context`]): the start line but the path, the header block,
    /// the trailers and the body. The check sends an edit of that request
    /// with all of it kept, so two endpoints of one directory share a run
    /// only when it is identical (the same credentials, tenant and routing
    /// headers, query, body and version). `None` when it is over
    /// [`MAX_SEND_CONTEXT`]: the endpoint then neither claims a directory
    /// nor is covered, so planning holds no copy of a large body.
    pub send_context: Option<Vec<u8>>,
}

/// bn-8ejx: the most kept request bytes a directory key holds.
///
/// A request whose [`send_context`] is larger (a big body, say) is planned at its own
/// endpoint: planning then copies at most this many bytes per
/// representative, whatever the bodies are.
pub const MAX_SEND_CONTEXT: usize = 64 * 1024;

/// bn-8ejx: the body of a request as the scan holds it, for
/// [`send_context`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendBody<'a> {
    /// The request has no body section.
    Absent,
    /// A body section, possibly empty.
    Kept {
        /// The body with any content-coding removed (what the points read).
        decoded: &'a [u8],
        /// The body as captured, when a content-coding was removed.
        raw: Option<&'a [u8]>,
    },
}

/// bn-8ejx: a directory run's request context: the exact bytes a path edit
/// of the last segment keeps.
///
/// That is the method, the target outside its path (an
/// absolute-form target's scheme and authority; the query and fragment),
/// the version, each header name and value in order, the trailers, and the
/// body, with whether there is one at all. No case or whitespace is folded,
/// and every part is length-prefixed, so parts cannot run together. Any
/// difference keeps two endpoints apart. The path itself is not here: the
/// key holds its directory ([`send_directory`]), and the last segment is
/// what the check writes.
///
/// `None` when the context is over [`MAX_SEND_CONTEXT`] bytes; the body is
/// measured first, so a large one is never copied.
#[must_use]
pub fn send_context(
    line: &crate::flow::RequestLine,
    headers: &crate::flow::Headers,
    trailers: Option<&crate::flow::Headers>,
    body: SendBody<'_>,
) -> Option<Vec<u8>> {
    fn part(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    fn fields(out: &mut Vec<u8>, headers: &crate::flow::Headers) {
        out.extend_from_slice(&(headers.iter().len() as u64).to_be_bytes());
        for h in headers {
            part(out, h.name());
            part(out, h.value());
        }
    }
    fn optional(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
        match bytes {
            None => out.push(0),
            Some(bytes) => {
                out.push(1);
                part(out, bytes);
            }
        }
    }
    if let SendBody::Kept { decoded, raw } = body
        && decoded.len() + raw.map_or(0, <[u8]>::len) > MAX_SEND_CONTEXT
    {
        return None;
    }
    let mut out = Vec::new();
    let target = line.target.as_bytes();
    let (start, end) = path_span(target);
    part(&mut out, line.method.as_bytes());
    part(&mut out, &target[..start]);
    part(&mut out, &target[end..]);
    part(&mut out, line.version.as_bytes());
    fields(&mut out, headers);
    match trailers {
        None => out.push(0),
        Some(trailers) => {
            out.push(1);
            fields(&mut out, trailers);
        }
    }
    match body {
        SendBody::Absent => out.push(0),
        SendBody::Kept { decoded, raw } => {
            out.push(1);
            part(&mut out, decoded);
            optional(&mut out, raw);
        }
    }
    (out.len() <= MAX_SEND_CONTEXT).then_some(out)
}

/// bn-8ejx: where `target`'s path is (start, end), as the path editor
/// reads it: up to the first `?` or `#`, and after a leading `http://` or
/// `https://` (any case) and its authority. An absolute-form target with
/// no path has an empty one.
fn path_span(target: &[u8]) -> (usize, usize) {
    let end = target
        .iter()
        .position(|b| *b == b'?' || *b == b'#')
        .unwrap_or(target.len());
    let path = &target[..end];
    for scheme in [&b"http://"[..], b"https://"] {
        if path.len() >= scheme.len() && path[..scheme.len()].eq_ignore_ascii_case(scheme) {
            let start = path[scheme.len()..]
                .iter()
                .position(|b| *b == b'/')
                .map_or(end, |i| scheme.len() + i);
            return (start, end);
        }
    }
    (0, end)
}

/// bn-8ejx: the directory `active-exposed.lua` writes its names in.
///
/// For a request of `method` to `target`, read the way that check reads it: the
/// raw path (no query or fragment; an absolute-form target's own path) up to
/// and including its last `/`. `None` where the check sends nothing (not
/// `GET`, a path that ends in `/`) and where the raw path is not plain
/// (an empty, `.` or `..` segment, or no leading `/`): such a path's
/// directory may be spelled two ways, so it neither claims nor is covered.
/// `None` too where the directory is not valid UTF-8: the key is the exact
/// bytes, never a lossy text that two directories could share.
#[must_use]
pub fn send_directory(method: &[u8], target: &[u8]) -> Option<String> {
    if method != b"GET" {
        return None;
    }
    // Only a leading `http://` or `https://` is an absolute-form target, as
    // the path editor reads one; `://` anywhere else is part of the path
    // and makes it ambiguous: no directory.
    let (start, end) = path_span(target);
    let path = &target[start..end];
    // A `;` (a `;jsessionid=` the point writer keeps after the name it
    // writes, or any other matrix parameter) and a path past the point
    // extractor's bounds (its last point is then not the last segment) are
    // not plain either: the check's targets there are not `<dir><name>`.
    if path.first() != Some(&b'/')
        || path.last() == Some(&b'/')
        || path.windows(3).any(|w| w == b"://")
        || path.contains(&b';')
        || path.len() > crate::points::MAX_POINT_PATH
    {
        return None;
    }
    let segments: Vec<&[u8]> = path[1..].split(|b| *b == b'/').collect();
    if segments.len() > crate::points::MAX_POINT_SEGMENTS
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == b"." || *s == b"..")
    {
        return None;
    }
    let cut = path.iter().rposition(|b| *b == b'/')?;
    String::from_utf8(path[..=cut].to_vec()).ok()
}

/// One selected flow: its metadata and, for a representative, its points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowInput {
    /// The metadata.
    pub meta: FlowMeta,
    /// Its insertion points and notes (`points::extract`). Only a
    /// representative's are read: a caller may leave the others empty
    /// ([`representatives`]).
    pub extraction: Extraction,
}

/// Plan options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--profile` (or `[scan] profile`).
    pub profile: Profile,
    /// `--points`: the classes scanned; `None`: the profile's.
    pub points: Option<Vec<PointClass>>,
    /// `--methods`.
    pub methods: Methods,
    /// Probe requests per planned point.
    pub probe_requests: u32,
    /// Baseline requests per endpoint with work.
    pub baseline_requests: u32,
    /// Reproduction requests per finding (`[scan] repro-max`).
    pub repro_max: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            profile: Profile::Standard,
            points: None,
            methods: Methods::Get,
            probe_requests: PROBE_REQUESTS,
            baseline_requests: BASELINE_REQUESTS,
            repro_max: REPRO_MAX_DEFAULT,
        }
    }
}

/// Why something was not planned.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// No selected flow of the shape is in scope (endpoint).
    OutOfScope,
    /// No in-scope flow of the shape has a complete response (endpoint).
    Unanswered,
    /// The endpoint's method is not `GET` or `HEAD` and `--methods all` was
    /// not given (each point).
    Method,
    /// The point's class is not selected.
    Class,
    /// An ambient point already planned at another endpoint of the same
    /// origin and session ([`Skip::covered_by`]).
    AmbientCovered,
    /// bn-8ejx: a `last_segment` check (`exposed.files`) already planned in
    /// the same directory of the same origin at another endpoint
    /// ([`Skip::covered_by`]): its file list is the same there.
    DirectoryCovered,
    /// A foreign-Host check on a destination the pass names by host name
    /// (one check at one point or endpoint).
    ForeignHost,
    /// No check runs at the point's class.
    NoCheck,
    /// The plan holds [`MAX_WORK`] (point, check) pairs already.
    WorkCap,
}

impl SkipReason {
    /// The name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutOfScope => "out-of-scope",
            Self::Unanswered => "unanswered",
            Self::Method => "method",
            Self::Class => "class",
            Self::AmbientCovered => "ambient-covered",
            Self::DirectoryCovered => "directory-covered",
            Self::ForeignHost => "foreign-host",
            Self::NoCheck => "no-check",
            Self::WorkCap => "work-cap",
        }
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One thing not planned, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Skip {
    /// Why.
    pub reason: SkipReason,
    /// The endpoint's shape key.
    pub shape: ShapeKey,
    /// Its method.
    pub method: String,
    /// Its host.
    pub host: String,
    /// Its path template.
    pub template: String,
    /// The point, when the skip is of one point (or of one check there).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub point: Option<PointId>,
    /// The point's name for people.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub point_name: Option<String>,
    /// The check, when the skip is of one check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// For [`SkipReason::AmbientCovered`] and [`SkipReason::DirectoryCovered`]:
    /// the endpoint that tests it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub covered_by: Option<ShapeKey>,
}

/// Requests of a stage: exact when nothing reacts, at most otherwise.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Bound {
    /// Exact when no probe reacts and no check suspects or finds anything.
    pub exact_if_silent: u64,
    /// The most it can be (an upper bound).
    pub at_most: u64,
}

impl Bound {
    const fn exact(n: u64) -> Self {
        Self {
            exact_if_silent: n,
            at_most: n,
        }
    }

    const fn upper(n: u64) -> Self {
        Self {
            exact_if_silent: 0,
            at_most: n,
        }
    }

    const fn add(self, other: Self) -> Self {
        Self {
            exact_if_silent: self.exact_if_silent.saturating_add(other.exact_if_silent),
            at_most: self.at_most.saturating_add(other.at_most),
        }
    }

    const fn minus(self, other: Self) -> Self {
        Self {
            exact_if_silent: self.exact_if_silent.saturating_sub(other.exact_if_silent),
            at_most: self.at_most.saturating_sub(other.at_most),
        }
    }

    /// Nothing in either bound (a stage that does not run).
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.exact_if_silent == 0 && self.at_most == 0
    }
}

/// Requests by stage (module doc, "The estimate").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Stages {
    /// Baselines: the endpoints' and the checks' own.
    pub baselines: Bound,
    /// The probe stage.
    pub probes: Bound,
    /// Payloads.
    pub payloads: Bound,
    /// Timing confirmations.
    pub timing: Bound,
    /// Reproductions at scan end.
    pub reproductions: Bound,
    /// `scan start --macro NAME --step N` (bn-3w0b): the steps before step
    /// N, and the controls and retries of an expired value
    /// ([`ScanPlan::add_macro_steps`]). Absent (zero) for every other scan.
    #[serde(default, skip_serializing_if = "Bound::is_zero")]
    pub macro_steps: Bound,
    /// bn-3bhm: the read-back pages of second-order checks
    /// ([`CheckSpec::readback`]), an upper bound only. Absent (zero) for a
    /// scan without them.
    #[serde(default, skip_serializing_if = "Bound::is_zero")]
    pub readback: Bound,
}

impl Stages {
    /// Every stage added up.
    #[must_use]
    pub const fn total(&self) -> Bound {
        self.baselines
            .add(self.probes)
            .add(self.payloads)
            .add(self.timing)
            .add(self.reproductions)
            .add(self.macro_steps)
            .add(self.readback)
    }

    const fn add(self, o: Self) -> Self {
        Self {
            baselines: self.baselines.add(o.baselines),
            probes: self.probes.add(o.probes),
            payloads: self.payloads.add(o.payloads),
            timing: self.timing.add(o.timing),
            reproductions: self.reproductions.add(o.reproductions),
            macro_steps: self.macro_steps.add(o.macro_steps),
            readback: self.readback.add(o.readback),
        }
    }
}

/// A planned insertion point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlannedPoint {
    /// The point id (`p1:query:id`).
    pub id: PointId,
    /// Its name for people.
    pub name: String,
    /// Where it is.
    pub location: Location,
    /// Its class.
    pub class: PointClass,
    /// False for a configured header the request does not send.
    pub present: bool,
    /// An ambient point planned here for its origin and session.
    pub ambient: bool,
    /// The checks that run here, by id, in id order.
    pub checks: Vec<String>,
}

/// A planned endpoint: one shape and its representative flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlannedEndpoint {
    /// The shape key.
    pub shape: ShapeKey,
    /// Upper-case method.
    pub method: String,
    /// Scheme.
    pub scheme: String,
    /// Canonical host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Path template.
    pub template: String,
    /// The representative flow: the newest in-scope answered one.
    pub flow: u64,
    /// How many selected flows of this shape it stands for.
    pub flows: u64,
    /// The representative's session.
    pub session: Option<String>,
    /// What limits left out of the representative's points.
    pub notes: Vec<Note>,
    /// bn-36jp: the representative's response was an error answer (4xx or
    /// 5xx). Silence against an error answer proves nothing, so here the
    /// checks that need a reaction are not gated: their payloads go to
    /// every point and count in `exact_if_silent`.
    pub error_answer: bool,
    /// The planned points, in the request's point order.
    pub points: Vec<PlannedPoint>,
    /// The [`Target::Endpoint`] checks that run here, in id order.
    pub checks: Vec<String>,
    /// This endpoint's requests by stage.
    pub requests: Stages,
}

impl PlannedEndpoint {
    /// `GET` or `HEAD`.
    #[must_use]
    pub fn is_safe(&self) -> bool {
        safe(&self.method)
    }
}

const fn safe(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

/// How many endpoints carry one extraction note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct NoteCount {
    /// The note (`body-too-large`, ...).
    pub note: Note,
    /// Endpoints whose representative carries it.
    pub endpoints: u64,
}

/// The estimate of a plan (module doc, "The estimate").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Estimate {
    /// Planned endpoints.
    pub endpoints: u64,
    /// Selected flows they stand for.
    pub flows: u64,
    /// Planned points.
    pub points: u64,
    /// Work items: (point, check) pairs and endpoint checks.
    pub work: u64,
    /// Requests by stage.
    pub stages: Stages,
    /// Every stage added up.
    pub requests: Bound,
    /// The units the scan may spend: [`Bound::at_most`] of
    /// [`Estimate::requests`] (lead: one rule for every job).
    pub units: u64,
    /// Always true: the units are an upper bound, not a count.
    pub upper_bound: bool,
    /// The share of [`Estimate::requests`] sent to endpoints that are not
    /// `GET` or `HEAD` (non-zero only with `--methods all`).
    pub state_changing: Bound,
    /// What `--methods all` would add (zero with `--methods all`).
    pub methods_all_adds: Bound,
    /// Points skipped for their method.
    pub skipped_for_method: u64,
    /// Extraction notes, by note.
    pub notes: Vec<NoteCount>,
}

/// How far over the pass a scan is ([`OverPass`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OverLevel {
    /// Even a scan where nothing reacts sends more than the pass has left:
    /// it cannot finish (`scan start` refuses it whole).
    Warn,
    /// Only the upper bound is over: it may end early if many checks react.
    Info,
}

/// The pass has fewer units left than the scan may spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct OverPass {
    /// Which number was over what is left.
    pub level: OverLevel,
    /// What the scan sends when nothing reacts, capped by its request
    /// budget.
    pub exact: u64,
    /// What the scan may spend: its upper bound capped by its request
    /// budget.
    pub units: u64,
    /// What the pass's ceiling has left.
    pub left: u64,
}

impl OverPass {
    /// The advice text, the numbers and what was compared in it.
    #[must_use]
    pub fn message(&self) -> String {
        match self.level {
            OverLevel::Warn => format!(
                "the scan sends {} request(s) even if nothing reacts (at most {}) and the pass has \
                 {} unit(s) left: it cannot finish, so it is refused whole; lower --max-requests \
                 to scan part of it",
                self.exact, self.units, self.left
            ),
            OverLevel::Info => format!(
                "the scan sends {} request(s) if nothing reacts and at most {} (an upper bound) if \
                 checks react; the pass has {} unit(s) left: it may end early, when the pass's \
                 ceiling does",
                self.exact, self.units, self.left
            ),
        }
    }
}

impl Estimate {
    /// The units the scan may spend under a request budget of
    /// `max_requests` and `left` units of the pass (`None`: not metered).
    #[must_use]
    pub fn units_under(&self, max_requests: u64, left: Option<u64>) -> u64 {
        let budget = self.units.min(max_requests);
        left.map_or(budget, |left| budget.min(left))
    }

    /// `Some` when the scan may spend more than the pass has `left`
    /// (advice [`ADVICE_OVER_PASS`]): [`OverLevel::Warn`] when the exact
    /// count of a silent scan is over, [`OverLevel::Info`] when only the
    /// upper bound is; `None` when it fits or the pass meters nothing. Both
    /// numbers are capped by the request budget first.
    #[must_use]
    pub fn over_pass(&self, max_requests: u64, left: Option<u64>) -> Option<OverPass> {
        let units = self.units.min(max_requests);
        let exact = self.requests.exact_if_silent.min(max_requests);
        let left = left?;
        let level = if exact > left {
            OverLevel::Warn
        } else if units > left {
            OverLevel::Info
        } else {
            return None;
        };
        Some(OverPass {
            level,
            exact,
            units,
            left,
        })
    }

    /// One line for `--dry-run`: the upper bound, and the exact count when
    /// nothing reacts.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "nothing was sent; the scan sends at most {} request(s) to {} endpoint(s) and \
             spends a unit for each (an upper bound: {} if no probe reacts and nothing is found)",
            self.units, self.endpoints, self.requests.exact_if_silent
        )
    }
}

/// The scan plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ScanPlan {
    /// The profile.
    pub profile: Profile,
    /// The methods.
    pub methods: Methods,
    /// The classes scanned.
    pub classes: Vec<PointClass>,
    /// The checks, in id order, each id once.
    pub checks: Vec<CheckSpec>,
    /// The planned endpoints, in plan order.
    pub endpoints: Vec<PlannedEndpoint>,
    /// What was not planned, in plan order, at most [`MAX_SKIPS_LISTED`].
    pub skipped: Vec<Skip>,
    /// Skips by reason: exact, also past the listed ones.
    pub skipped_counts: BTreeMap<SkipReason, u64>,
    /// Endpoints left out whole for their method (not GET or HEAD under
    /// `--methods get`), with or without points. Not part of the plan's
    /// JSON: the scan's report carries it (`methods.endpoints`).
    #[serde(skip)]
    #[schemars(skip)]
    pub skipped_method_endpoints: u64,
    /// The estimate.
    pub estimate: Estimate,
}

/// One unit of work: a check at a point (or at an endpoint).
#[derive(Debug, Clone, Copy)]
pub struct Work<'a> {
    /// The endpoint.
    pub endpoint: &'a PlannedEndpoint,
    /// The point; `None` for a [`Target::Endpoint`] check.
    pub point: Option<&'a PlannedPoint>,
    /// The check.
    pub check: &'a CheckSpec,
    /// Its payload count for the plan's profile.
    pub payloads: u32,
    /// The payloads wait for the probe stage to see a reaction here.
    pub gated: bool,
}

/// The representative flow id of each shape: the newest in-scope answered
/// flow, in shape key order. Flows not listed need no points.
#[must_use]
pub fn representatives(flows: &[FlowMeta]) -> Vec<u64> {
    let mut best: BTreeMap<&ShapeKey, u64> = BTreeMap::new();
    for flow in flows.iter().filter(|f| f.in_scope && f.answered) {
        let id = best.entry(flow.shape.key()).or_insert(flow.id);
        *id = (*id).max(flow.id);
    }
    best.into_values().collect()
}

impl ScanPlan {
    /// Plans `flows` against `checks` (module doc). A check id given twice
    /// keeps the first.
    #[must_use]
    pub fn build(flows: &[FlowInput], checks: &[CheckSpec], options: &Options) -> Self {
        let checks = sorted_checks(checks);
        let mut plan = Builder::new(&checks, options, options.methods).run(flows);
        if options.methods == Methods::Get {
            let all = Builder::new(&checks, options, Methods::All).run(flows);
            plan.estimate.methods_all_adds = all.estimate.requests.minus(plan.estimate.requests);
        }
        plan
    }

    /// The estimate.
    #[must_use]
    pub const fn estimate(&self) -> &Estimate {
        &self.estimate
    }

    /// `scan start --macro NAME --step N` (bn-3w0b): adds the steps before
    /// step N to the estimate as the stage [`Stages::macro_steps`]. `earlier`
    /// is their number (`N - 1`); the scan's other requests all go to step N.
    ///
    /// - `each_request` (`--macro-each request`): the earlier steps run
    ///   before every request, so `earlier` times each bound.
    /// - otherwise (`once`): `earlier` once, exactly; and as an allowance in
    ///   the upper bound, for every request to step N, one control (step N
    ///   unmodified), the earlier steps again and one retry, which is what an
    ///   expired value costs at most (`earlier + 2`).
    ///
    /// The bound of the whole plan and its units grow by the same amount;
    /// the reproductions' share stays inside `repro_max` (the scan charges a
    /// reproduction's earlier steps to it).
    pub fn add_macro_steps(&mut self, earlier: u64, each_request: bool) {
        let to_step = self.estimate.requests;
        let stage = if each_request {
            Bound {
                exact_if_silent: earlier.saturating_mul(to_step.exact_if_silent),
                at_most: earlier.saturating_mul(to_step.at_most),
            }
        } else {
            Bound {
                exact_if_silent: earlier,
                at_most: earlier
                    .saturating_add(to_step.at_most.saturating_mul(earlier.saturating_add(2))),
            }
        };
        let e = &mut self.estimate;
        e.stages.macro_steps = stage;
        e.requests = e.stages.total();
        e.units = e.requests.at_most;
        if let Some(endpoint) = self.endpoints.first_mut() {
            endpoint.requests.macro_steps = stage;
        }
    }

    /// Points skipped for their method.
    #[must_use]
    pub fn skipped_for_method(&self) -> u64 {
        self.skipped_counts
            .get(&SkipReason::Method)
            .copied()
            .unwrap_or(0)
    }

    /// The work list, in plan order: each endpoint's points in order with
    /// their checks in id order, then its endpoint checks.
    pub fn work(&self) -> impl Iterator<Item = Work<'_>> {
        self.endpoints.iter().flat_map(move |endpoint| {
            let at_points = endpoint.points.iter().flat_map(move |point| {
                point
                    .checks
                    .iter()
                    .filter_map(move |id| self.work_item(endpoint, Some(point), id))
            });
            let at_endpoint = endpoint
                .checks
                .iter()
                .filter_map(move |id| self.work_item(endpoint, None, id));
            at_points.chain(at_endpoint)
        })
    }

    fn work_item<'a>(
        &'a self,
        endpoint: &'a PlannedEndpoint,
        point: Option<&'a PlannedPoint>,
        id: &str,
    ) -> Option<Work<'a>> {
        let check = self.check(id)?;
        Some(Work {
            endpoint,
            point,
            check,
            payloads: check.payloads.of(self.profile),
            gated: gated(check, self.profile, endpoint),
        })
    }

    /// The check of this id.
    #[must_use]
    pub fn check(&self, id: &str) -> Option<&CheckSpec> {
        self.checks
            .binary_search_by(|c| c.id.as_str().cmp(id))
            .ok()
            .and_then(|i| self.checks.get(i))
    }
}

fn sorted_checks(checks: &[CheckSpec]) -> Vec<CheckSpec> {
    let mut out: Vec<CheckSpec> = checks.to_vec();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|later, first| later.id == first.id);
    out
}

fn gated(check: &CheckSpec, profile: Profile, endpoint: &PlannedEndpoint) -> bool {
    check.target == Target::Point
        && check.needs_reaction
        && profile.gates_on_probe()
        && !endpoint.error_answer
}

/// The requests of one run of `check` at `endpoint`.
fn run_cost(check: &CheckSpec, options: &Options, endpoint: &PlannedEndpoint) -> Stages {
    // bn-76hd: a blind check's control goes with its payloads.
    let payloads =
        u64::from(check.payloads.of(options.profile)).saturating_add(u64::from(check.controls));
    // bn-8gw9: a check's own baselines are sent only when the scan has no
    // baseline to give it (the probe stage gives every planned endpoint
    // one), so they are an upper bound only.
    let baselines = Bound::upper(u64::from(check.baselines));
    let payloads = if gated(check, options.profile, endpoint) {
        Bound::upper(payloads)
    } else {
        Bound::exact(payloads)
    };
    Stages {
        baselines,
        probes: Bound::default(),
        payloads,
        timing: Bound::upper(u64::from(check.timing)),
        reproductions: Bound::upper(u64::from(options.repro_max)),
        macro_steps: Bound::default(),
        readback: Bound::upper(u64::from(check.readback)),
    }
}

/// One shape's flows.
struct Group<'a> {
    flows: u64,
    any_in_scope: bool,
    best: Option<&'a FlowInput>,
    first: &'a FlowInput,
}

/// Endpoint order key (module doc, "Endpoints").
fn order_key(shape: &Shape) -> (&str, u16, &str, &str, &str, &ShapeKey) {
    (
        shape.host(),
        shape.port(),
        shape.scheme(),
        shape.template(),
        shape.method(),
        shape.key(),
    )
}

/// Scheme, host, port, session, request context ([`FlowMeta::send_context`]),
/// concrete send directory and check id. Per session and per kept request
/// bytes: two sessions, two credentials or tenants of one session, or two
/// queries, bodies or versions, may see different files in one directory.
type DirectoryKey = (String, String, u16, Option<String>, Vec<u8>, String, String);

/// bn-8ejx: the concrete directory a `last_segment` check writes its names
/// in at this endpoint: the representative request's own
/// ([`FlowMeta::send_dir`]), never the template (`/users/1` and `/users/2`
/// share `/users/{id}` and are two directories). `None` where the check
/// sends nothing or the path is not plain: that endpoint neither claims a
/// directory nor is covered by another.
fn directory_key(meta: &FlowMeta, check: &CheckSpec) -> Option<DirectoryKey> {
    let shape = &meta.shape;
    if shape.method() != "GET" {
        return None;
    }
    let dir = meta.send_dir.clone()?;
    Some((
        shape.scheme().to_owned(),
        shape.host().to_owned(),
        shape.port(),
        meta.session.clone(),
        meta.send_context.clone()?,
        dir,
        check.id.clone(),
    ))
}

struct Builder<'a> {
    checks: &'a [CheckSpec],
    options: &'a Options,
    methods: Methods,
    classes: Vec<PointClass>,
    ambient_seen: BTreeMap<(String, String, u16, Option<String>, PointId), ShapeKey>,
    /// bn-8ejx: (origin, directory, check) of a `last_segment` check already
    /// planned, and the endpoint that has it.
    directory_seen: BTreeMap<DirectoryKey, ShapeKey>,
    work: usize,
    skipped: Vec<Skip>,
    counts: BTreeMap<SkipReason, u64>,
    method_endpoints: u64,
}

impl<'a> Builder<'a> {
    fn new(checks: &'a [CheckSpec], options: &'a Options, methods: Methods) -> Self {
        let classes = options
            .points
            .clone()
            .unwrap_or_else(|| options.profile.classes().to_vec());
        Self {
            checks,
            options,
            methods,
            classes,
            ambient_seen: BTreeMap::new(),
            directory_seen: BTreeMap::new(),
            work: 0,
            skipped: Vec::new(),
            counts: BTreeMap::new(),
            method_endpoints: 0,
        }
    }

    fn skip(&mut self, skip: Skip) {
        *self.counts.entry(skip.reason).or_insert(0) += 1;
        if self.skipped.len() < MAX_SKIPS_LISTED {
            self.skipped.push(skip);
        }
    }

    fn run(mut self, flows: &'a [FlowInput]) -> ScanPlan {
        let mut groups: BTreeMap<&ShapeKey, Group<'a>> = BTreeMap::new();
        for flow in flows {
            let meta = &flow.meta;
            let group = groups.entry(meta.shape.key()).or_insert(Group {
                flows: 0,
                any_in_scope: false,
                best: None,
                first: flow,
            });
            group.flows += 1;
            group.any_in_scope |= meta.in_scope;
            // The lowest id stands for the group in a skip (any fixed rule).
            if meta.id < group.first.meta.id {
                group.first = flow;
            }
            if meta.in_scope && meta.answered && group.best.is_none_or(|b| meta.id > b.meta.id) {
                group.best = Some(flow);
            }
        }
        let mut ordered: Vec<&Group<'a>> = groups.values().collect();
        ordered.sort_by(|a, b| order_key(&a.first.meta.shape).cmp(&order_key(&b.first.meta.shape)));
        let mut endpoints = Vec::new();
        for group in ordered {
            match group.best {
                None => {
                    let reason = if group.any_in_scope {
                        SkipReason::Unanswered
                    } else {
                        SkipReason::OutOfScope
                    };
                    self.skip(skip_of(&group.first.meta.shape, reason));
                }
                Some(flow) => {
                    if let Some(endpoint) = self.endpoint(flow, group.flows) {
                        endpoints.push(endpoint);
                    }
                }
            }
        }
        let estimate = estimate_of(&endpoints, self.counts.get(&SkipReason::Method).copied());
        ScanPlan {
            profile: self.options.profile,
            methods: self.methods,
            classes: self.classes,
            checks: self.checks.to_vec(),
            endpoints,
            skipped: self.skipped,
            skipped_counts: self.counts,
            skipped_method_endpoints: self.method_endpoints,
            estimate,
        }
    }

    /// Plans one endpoint; `None` when it is skipped whole for its method.
    fn endpoint(&mut self, flow: &FlowInput, flows: u64) -> Option<PlannedEndpoint> {
        let meta = &flow.meta;
        let shape = &meta.shape;
        if self.methods == Methods::Get && !safe(shape.method()) {
            self.method_endpoints += 1;
            for point in &flow.extraction.points {
                let mut skip = skip_of(shape, SkipReason::Method);
                skip.point = Some(point.id.clone());
                skip.point_name = Some(point.name.clone());
                self.skip(skip);
            }
            return None;
        }
        let mut endpoint = PlannedEndpoint {
            shape: shape.key().clone(),
            method: shape.method().to_owned(),
            scheme: shape.scheme().to_owned(),
            host: shape.host().to_owned(),
            port: shape.port(),
            template: shape.template().to_owned(),
            flow: meta.id,
            flows,
            session: meta.session.clone(),
            notes: flow.extraction.notes.clone(),
            error_answer: meta.error_answer,
            points: Vec::new(),
            checks: Vec::new(),
            requests: Stages::default(),
        };
        let last = last_segment(&flow.extraction.points);
        let mut seen: BTreeSet<&PointId> = BTreeSet::new();
        for point in &flow.extraction.points {
            if seen.insert(&point.id)
                && let Some(planned) = self.point(meta, point, last)
            {
                endpoint.points.push(planned);
            }
        }
        for check in self.checks.iter().filter(|c| c.target == Target::Endpoint) {
            if check.foreign_host && meta.name_restricted {
                let mut skip = skip_of(shape, SkipReason::ForeignHost);
                skip.check = Some(check.id.clone());
                self.skip(skip);
            } else {
                endpoint.checks.push(check.id.clone());
            }
        }
        endpoint.requests = self.cost(&endpoint);
        Some(endpoint)
    }

    /// Plans one point of `meta`'s endpoint; `None` when it is skipped.
    fn point(
        &mut self,
        meta: &FlowMeta,
        point: &crate::points::Point,
        last: Option<&PointId>,
    ) -> Option<PlannedPoint> {
        let shape = &meta.shape;
        let point_skip = |reason| {
            let mut skip = skip_of(shape, reason);
            skip.point = Some(point.id.clone());
            skip.point_name = Some(point.name.clone());
            skip
        };
        if !self.classes.contains(&point.class) {
            self.skip(point_skip(SkipReason::Class));
            return None;
        }
        let ambient = point.class == PointClass::Ambient;
        let ambient_key = (ambient && !self.options.profile.ambient_per_endpoint()).then(|| {
            (
                shape.scheme().to_owned(),
                shape.host().to_owned(),
                shape.port(),
                meta.session.clone(),
                point.id.clone(),
            )
        });
        if let Some(by) = ambient_key.as_ref().and_then(|k| self.ambient_seen.get(k)) {
            let mut skip = point_skip(SkipReason::AmbientCovered);
            skip.covered_by = Some(by.clone());
            self.skip(skip);
            return None;
        }
        let mut checks = Vec::new();
        let mut claimed: Vec<DirectoryKey> = Vec::new();
        let mut covered = false;
        let point_checks = self.checks.iter().filter(|c| c.takes_point(point, last));
        for check in point_checks {
            let dir = if check.last_segment && check.per_directory {
                directory_key(meta, check)
            } else {
                None
            };
            if let Some(by) = dir.as_ref().and_then(|k| self.directory_seen.get(k)) {
                let mut skip = point_skip(SkipReason::DirectoryCovered);
                skip.check = Some(check.id.clone());
                skip.covered_by = Some(by.clone());
                self.skip(skip);
                covered = true;
            } else if check.foreign_host && meta.name_restricted {
                let mut skip = point_skip(SkipReason::ForeignHost);
                skip.check = Some(check.id.clone());
                self.skip(skip);
            } else {
                claimed.extend(dir);
                checks.push(check.id.clone());
            }
        }
        if checks.is_empty() {
            // A point whose only check was covered is already skipped for it.
            if !covered {
                self.skip(point_skip(SkipReason::NoCheck));
            }
            return None;
        }
        if self.work + checks.len() > MAX_WORK {
            self.skip(point_skip(SkipReason::WorkCap));
            return None;
        }
        self.work += checks.len();
        for key in claimed {
            self.directory_seen.insert(key, shape.key().clone());
        }
        let for_origin = ambient_key.is_some();
        if let Some(key) = ambient_key {
            self.ambient_seen.insert(key, shape.key().clone());
        }
        Some(PlannedPoint {
            id: point.id.clone(),
            name: point.name.clone(),
            location: point.location,
            class: point.class,
            present: point.present,
            ambient: for_origin,
            checks,
        })
    }

    /// The requests of one planned endpoint.
    fn cost(&self, endpoint: &PlannedEndpoint) -> Stages {
        let mut stages = Stages::default();
        let ids = endpoint
            .points
            .iter()
            .flat_map(|p| p.checks.iter())
            .chain(endpoint.checks.iter());
        let mut any = false;
        for id in ids {
            if let Ok(i) = self.checks.binary_search_by(|c| c.id.as_str().cmp(id))
                && let Some(check) = self.checks.get(i)
            {
                stages = stages.add(run_cost(check, self.options, endpoint));
                any = true;
            }
        }
        if any {
            stages.baselines = stages
                .baselines
                .add(Bound::exact(u64::from(self.options.baseline_requests)));
        }
        let points = endpoint.points.len() as u64;
        stages.probes = Bound::exact(points.saturating_mul(u64::from(self.options.probe_requests)));
        stages
    }
}

/// bn-36jp: the id of the last path segment's point (the highest segment
/// number), if the request has a path point.
fn last_segment(points: &[crate::points::Point]) -> Option<&PointId> {
    points
        .iter()
        .filter_map(|p| match p.address {
            crate::points::Address::Segment { number } if p.location == Location::Path => {
                Some((number, &p.id))
            }
            _ => None,
        })
        .max_by_key(|(number, _)| *number)
        .map(|(_, id)| id)
}

fn skip_of(shape: &Shape, reason: SkipReason) -> Skip {
    Skip {
        reason,
        shape: shape.key().clone(),
        method: shape.method().to_owned(),
        host: shape.host().to_owned(),
        template: shape.template().to_owned(),
        point: None,
        point_name: None,
        check: None,
        covered_by: None,
    }
}

fn estimate_of(endpoints: &[PlannedEndpoint], skipped_for_method: Option<u64>) -> Estimate {
    let mut stages = Stages::default();
    let mut state_changing = Bound::default();
    let mut notes: BTreeMap<Note, u64> = BTreeMap::new();
    let (mut flows, mut points, mut work) = (0u64, 0u64, 0u64);
    for endpoint in endpoints {
        stages = stages.add(endpoint.requests);
        if !endpoint.is_safe() {
            state_changing = state_changing.add(endpoint.requests.total());
        }
        for note in &endpoint.notes {
            *notes.entry(*note).or_insert(0) += 1;
        }
        flows = flows.saturating_add(endpoint.flows);
        points = points.saturating_add(endpoint.points.len() as u64);
        let at_points: usize = endpoint.points.iter().map(|p| p.checks.len()).sum();
        work = work.saturating_add((at_points + endpoint.checks.len()) as u64);
    }
    let requests = stages.total();
    Estimate {
        endpoints: endpoints.len() as u64,
        flows,
        points,
        work,
        stages,
        requests,
        units: requests.at_most,
        upper_bound: true,
        state_changing,
        methods_all_adds: Bound::default(),
        skipped_for_method: skipped_for_method.unwrap_or(0),
        notes: notes
            .into_iter()
            .map(|(note, endpoints)| NoteCount { note, endpoints })
            .collect(),
    }
}
