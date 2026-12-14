//! `teapot baselines diff A B` (plan 9.15): what is new, gone, unchanged and
//! unevaluated between two sealed baselines.
//!
//! Owner: bn-3rkk (M6.5, notes/m6-5-layout.md). The command is
//! `teapot-engine::commands::baselines_diff`; bn-3ba1's `scan start
//! --baseline NAME --fail-on new` compares a finished scan with a baseline
//! through [`diff`] too.
//!
//! # Matching
//!
//! Items match by their versioned identities only, never by a row ID: an
//! endpoint by its shape key, a point by its endpoint's shape key and its
//! point ID, a finding by its fingerprint. Two baselines whose identities
//! are of other versions cannot be matched: every item the change touches
//! is `unevaluated` with the reason `identity-changed`.
//!
//! # Evaluated
//!
//! A run evaluated an item only when its baseline holds committed, clean
//! evidence for it: for a finding, the same check listed as evaluated at the
//! same endpoint and point; for an endpoint or a point, at least one check
//! evaluated there. Evidence on a host the run saw challenged or blocked
//! and did not clear ([`super::Challenged`]) is not an evaluation. Nothing
//! else counts: a check that was skipped, refused, errored or cut, an
//! endpoint never reached, and what another run evaluated (a baseline holds
//! one job's evidence) leave no evaluation.
//!
//! # Classes
//!
//! - **unchanged**: both baselines hold it (both found the finding, both
//!   evaluated the endpoint or point).
//! - **new**: B holds it and A does not. `reason` says why A gave no
//!   comparable evaluation of it, when it did not: such a finding may be
//!   older than A, not a regression.
//! - **gone**: a finding A found that B evaluated comparably and did not
//!   find. Only a finding can be gone: a baseline holds what its scan
//!   evaluated, not what it looked for, so an endpoint or a point missing
//!   from B looks the same as one B skipped or never reached.
//! - **unevaluated**: anything else. `reason` says why B gives no comparable
//!   evaluation of it. It never says an earlier finding is gone.
//!
//! A finding of A counts as comparably evaluated by B only when the two runs
//! had the same scope, the same teapot version (the nearest record of the
//! checks' versions a baseline has), the same profile, the same session
//! (bn-3ba1), and the finding's
//! check is a member of both runs' recorded check sets, each of them whole
//! (review th-3kjdw9): a check that only one run planned, or that a run's
//! partial list cannot show it planned, is never compared.
//!
//! # Bounds
//!
//! Every list is indexed once in hash maps of references by identity, and
//! the two baselines are within the reader's limits ([`super::Limits`]).
//! Each item is classed from those references and counted; only the first
//! `shown` of each list, by class and identity, are kept, in an ordered map
//! that drops its greatest entry when it grows past `shown`, and only those
//! are copied into the diff (review th-fsdlg1). So the memory past the two
//! baselines is the indexes and the listed items, whatever the counts are.
//! The same two baselines give the same diff, byte for byte.
//!
//! Every string a diff holds comes from one of the two sealed baselines or
//! is fixed words of this module.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::Serialize;

use super::{Endpoint, Finding, Point, Run, RunBaseline, Sealed};
use crate::findings::Severity;

/// What a diff says of one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// In B, not in A.
    New,
    /// A finding of A that B evaluated comparably and did not find.
    Gone,
    /// Not comparably evaluated by B; never a sign that it is gone.
    Unevaluated,
    /// In both.
    Unchanged,
}

impl Class {
    /// Its word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Gone => "gone",
            Self::Unevaluated => "unevaluated",
            Self::Unchanged => "unchanged",
        }
    }

    /// Its mark in text.
    const fn mark(self) -> char {
        match self {
            Self::New => '+',
            Self::Gone => '-',
            Self::Unevaluated => '?',
            Self::Unchanged => '=',
        }
    }
}

/// Why a run gave no comparable evaluation of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// The baselines use other versions of the item's identity.
    IdentityChanged,
    /// The runs had other scopes.
    ScopeChanged,
    /// Other teapot versions saved them, so the checks may differ.
    TeapotChanged,
    /// The runs used other scan profiles.
    ProfileChanged,
    /// The runs sent as other sessions: what one
    /// identity did not find another may not reach.
    SessionChanged,
    /// The finding's check is not a member of both runs' check sets.
    CheckSetChanged,
    /// A run recorded only part of its check set (a scan of an older
    /// teapot), so no check is known to be in it.
    CheckSetUnknown,
    /// The item's host challenged or blocked the run and was not cleared.
    Challenged,
    /// The run holds no evidence for it: skipped, never reached, out of its
    /// plan, or evaluated by another run.
    NoEvidence,
    /// The run's check there did not finish cleanly: an error, a stop or a
    /// refused request.
    Unfinished,
}

impl Reason {
    /// Its code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentityChanged => "identity-changed",
            Self::ScopeChanged => "scope-changed",
            Self::TeapotChanged => "teapot-changed",
            Self::ProfileChanged => "profile-changed",
            Self::SessionChanged => "session-changed",
            Self::CheckSetChanged => "check-set-changed",
            Self::CheckSetUnknown => "check-set-unknown",
            Self::Challenged => "challenged",
            Self::NoEvidence => "no-evidence",
            Self::Unfinished => "unfinished",
        }
    }

    /// One phrase, fixed words.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::IdentityChanged => "the baselines use other versions of its identity",
            Self::ScopeChanged => "the runs had other scopes",
            Self::TeapotChanged => "other teapot versions saved them, so the checks may differ",
            Self::ProfileChanged => "the runs used other scan profiles",
            Self::SessionChanged => "the runs sent as other sessions",
            Self::CheckSetChanged => "its check is not in both runs' recorded check sets",
            Self::CheckSetUnknown => {
                "a run recorded only part of its check set, so its check may not have been planned"
            }
            Self::Challenged => "its host challenged or blocked the run and was not cleared",
            Self::NoEvidence => {
                "the run holds no evidence for it (skipped, never reached, or tested by another run)"
            }
            Self::Unfinished => {
                "its check did not finish cleanly there (an error, a stop or a refused request)"
            }
        }
    }
}

/// A way the two runs differ that makes them not comparable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Difference {
    /// The versions of their identities.
    Identities,
    /// Their scopes.
    Scope,
    /// The teapot versions that saved them.
    Teapot,
    /// Their scan profiles.
    Profile,
    /// Their check sets, or a run recorded only part of its own.
    CheckSet,
    /// The point classes they tested.
    Classes,
    /// The methods they tested (`get` or `all`).
    Methods,
    /// Whether the passive checks ran.
    Passive,
    /// The job kind.
    Kind,
    /// Whether the active checks ran.
    Active,
    /// The session they sent as.
    Session,
}

impl Difference {
    /// Its code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identities => "identities",
            Self::Scope => "scope",
            Self::Teapot => "teapot",
            Self::Profile => "profile",
            Self::CheckSet => "check-set",
            Self::Classes => "classes",
            Self::Methods => "methods",
            Self::Passive => "passive",
            Self::Kind => "kind",
            Self::Active => "active",
            Self::Session => "session",
        }
    }
}

/// What the comparison can stand for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// The runs are comparable and B evaluated every insertion point it
    /// planned.
    Comparable,
    /// B ended incomplete, or left a planned insertion point unevaluated
    /// (notes/m6-5-layout.md, owner question 4).
    Incomplete,
    /// The runs differ in a way listed in `differences`.
    Incomparable,
}

impl Status {
    /// Its word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Comparable => "comparable",
            Self::Incomplete => "incomplete",
            Self::Incomparable => "incomparable",
        }
    }
}

/// One side of a diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Side {
    /// The baseline's name.
    pub name: String,
    /// `sha256:` of its content.
    pub digest: String,
    /// The teapot that saved it.
    pub teapot: String,
    /// Its scan's end state.
    pub state: String,
    /// Its scan ran its plan to the end.
    pub complete: bool,
    /// Why it is not complete; null when it is.
    pub incomplete: Option<String>,
    /// Its scan profile.
    pub profile: String,
}

/// How many items fell in each class.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Counts {
    /// New.
    pub new: u64,
    /// Gone (findings only).
    pub gone: u64,
    /// Unchanged.
    pub unchanged: u64,
    /// Unevaluated.
    pub unevaluated: u64,
}

impl Counts {
    const fn add(&mut self, class: Class) {
        let slot = match class {
            Class::New => &mut self.new,
            Class::Gone => &mut self.gone,
            Class::Unchanged => &mut self.unchanged,
            Class::Unevaluated => &mut self.unevaluated,
        };
        *slot += 1;
    }
}

/// The counts of each kind of item.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Tally {
    /// Endpoints.
    pub endpoints: Counts,
    /// Insertion points.
    pub points: Counts,
    /// Findings.
    pub findings: Counts,
}

/// Items past the ones listed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Omitted {
    /// Endpoints.
    pub endpoints: u64,
    /// Insertion points.
    pub points: u64,
    /// Findings.
    pub findings: u64,
}

/// How much of what B planned it evaluated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Coverage {
    /// Insertion points B's scan planned.
    pub planned_points: u64,
    /// Insertion points B evaluated (a check finished cleanly there, on a
    /// host that was not challenged).
    pub evaluated_points: u64,
}

/// Where an endpoint is, as its baseline names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Place {
    /// The method.
    pub method: String,
    /// `scheme://host:port`. Target text.
    pub origin: String,
    /// The path template (redacted). Target text.
    pub template: String,
}

impl Place {
    fn of(e: &Endpoint) -> Self {
        Self {
            method: e.method.clone(),
            origin: e.origin.clone(),
            template: e.template.clone(),
        }
    }
}

/// One endpoint of the diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct EndpointItem {
    /// What the diff says of it.
    pub class: Class,
    /// Its shape key.
    pub key: String,
    /// Where it is (from B when B holds it).
    #[serde(flatten)]
    pub place: Place,
    /// For `unevaluated`, why B gives no comparable evaluation; for `new`,
    /// why A gave none, or null when A evaluated it.
    pub reason: Option<Reason>,
}

/// One insertion point of the diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PointItem {
    /// What the diff says of it.
    pub class: Class,
    /// Its endpoint's shape key.
    pub endpoint: String,
    /// Its point ID.
    pub point: String,
    /// Where its endpoint is.
    #[serde(flatten)]
    pub place: Place,
    /// As for an endpoint.
    pub reason: Option<Reason>,
}

/// One finding of the diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FindingItem {
    /// What the diff says of it.
    pub class: Class,
    /// Its fingerprint.
    pub fingerprint: String,
    /// Its check.
    pub check: String,
    /// Its severity (from B when B found it).
    pub severity: Severity,
    /// Its endpoint's shape key.
    pub endpoint: String,
    /// Its point ID; null for the endpoint as a whole.
    pub point: Option<String>,
    /// Where its endpoint is; null when neither baseline evaluated it (a
    /// passive finding).
    pub place: Option<Place>,
    /// One line (redacted). Target text.
    pub title: String,
    /// For `unevaluated`, why B gives no comparable evaluation of its check
    /// there; for `new`, why A gave none, or null when A evaluated it and
    /// did not find it.
    pub reason: Option<Reason>,
}

/// Two baselines compared (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Diff {
    /// The earlier baseline.
    pub a: Side,
    /// The later baseline.
    pub b: Side,
    /// What the comparison can stand for.
    pub status: Status,
    /// How the runs differ; empty when they are comparable.
    pub differences: Vec<Difference>,
    /// How much of its plan B evaluated.
    pub coverage: Coverage,
    /// How many items fell in each class.
    pub counts: Tally,
    /// The endpoints, by class (new, gone, unevaluated, unchanged) and
    /// shape key: the first `shown`.
    pub endpoints: Vec<EndpointItem>,
    /// The insertion points, by class, shape key and point ID.
    pub points: Vec<PointItem>,
    /// The findings, by class and fingerprint.
    pub findings: Vec<FindingItem>,
    /// Items past the ones listed.
    pub omitted: Omitted,
}

/// Compares two sealed baselines: `a` the earlier, `b` the later (module
/// docs). Each list holds at most `shown` items.
#[must_use]
pub fn diff(a: &Sealed, b: &Sealed, shown: usize) -> Diff {
    compare(a.baseline(), b.baseline(), shown)
}

/// One baseline indexed by identity.
struct View<'a> {
    baseline: &'a RunBaseline,
    endpoints: HashMap<&'a str, &'a Endpoint>,
    points: HashMap<(&'a str, &'a str), &'a Point>,
    findings: HashMap<&'a str, &'a Finding>,
}

impl<'a> View<'a> {
    fn new(baseline: &'a RunBaseline) -> Self {
        let endpoints = baseline
            .endpoints
            .iter()
            .map(|e| (e.key.as_str(), e))
            .collect();
        let points = baseline
            .endpoints
            .iter()
            .flat_map(|e| {
                e.points
                    .iter()
                    .map(move |p| ((e.key.as_str(), p.id.as_str()), p))
            })
            .collect();
        let findings = baseline
            .findings
            .iter()
            .map(|f| (f.fingerprint.as_str(), f))
            .collect();
        Self {
            baseline,
            endpoints,
            points,
            findings,
        }
    }

    /// The endpoint, if the run holds it and its host was not challenged.
    /// An endpoint the run does not hold is `challenged` when its host (as
    /// `other` names it) is one this run saw challenged: a challenge skips
    /// the host's later work, which leaves no row.
    fn reached(&self, key: &str, other: &View<'_>) -> Result<&'a Endpoint, Reason> {
        let challenged = &self.baseline.run.challenged;
        let Some(e) = self.endpoints.get(key) else {
            let there = other.endpoints.get(key);
            return Err(if there.is_some_and(|e| challenged.covers(&e.origin)) {
                Reason::Challenged
            } else {
                Reason::NoEvidence
            });
        };
        if challenged.covers(&e.origin) {
            return Err(Reason::Challenged);
        }
        Ok(e)
    }

    /// Whether the run evaluated the endpoint: a check finished cleanly at
    /// it or at one of its points.
    fn endpoint(&self, key: &str, other: &View<'_>) -> Result<(), Reason> {
        let e = self.reached(key, other)?;
        if e.checks.is_empty() && e.points.iter().all(|p| p.checks.is_empty()) {
            return Err(Reason::Unfinished);
        }
        Ok(())
    }

    /// Whether the run evaluated the point: a check finished cleanly there.
    fn point(&self, key: &str, id: &str, other: &View<'_>) -> Result<(), Reason> {
        self.reached(key, other)?;
        let p = self.points.get(&(key, id)).ok_or(Reason::NoEvidence)?;
        if p.checks.is_empty() {
            return Err(Reason::Unfinished);
        }
        Ok(())
    }

    /// Whether the run evaluated `check` at the endpoint or point.
    fn check(
        &self,
        key: &str,
        point: Option<&str>,
        check: &str,
        other: &View<'_>,
    ) -> Result<(), Reason> {
        let e = self.reached(key, other)?;
        let (checks, unfinished) = match point {
            None => (&e.checks, &e.unfinished),
            Some(id) => {
                let p = self.points.get(&(key, id)).ok_or(Reason::NoEvidence)?;
                (&p.checks, &p.unfinished)
            }
        };
        if checks.binary_search_by(|c| c.as_str().cmp(check)).is_ok() {
            Ok(())
        } else if unfinished
            .binary_search_by(|c| c.as_str().cmp(check))
            .is_ok()
        {
            Err(Reason::Unfinished)
        } else {
            Err(Reason::NoEvidence)
        }
    }

    fn place(&self, key: &str) -> Option<Place> {
        self.endpoints.get(key).map(|e| Place::of(e))
    }

    fn in_check_set(&self, check: &str) -> bool {
        self.baseline
            .run
            .checks
            .binary_search_by(|c| c.as_str().cmp(check))
            .is_ok()
    }

    /// Insertion points evaluated.
    fn evaluated_points(&self) -> u64 {
        self.baseline
            .endpoints
            .iter()
            .filter(|e| !self.baseline.run.challenged.covers(&e.origin))
            .map(|e| e.points.iter().filter(|p| !p.checks.is_empty()).count() as u64)
            .sum()
    }
}

/// Which identity versions differ.
struct Ids {
    shape: bool,
    point: bool,
    fingerprint: bool,
}

/// The run-level differences that decide comparability.
struct Gap {
    ids: Ids,
    scope: bool,
    /// Another teapot version, profile or session, the first in that
    /// order: what keeps every finding from being compared once the scopes
    /// match.
    unlike: Option<Reason>,
}

impl Gap {
    fn of(a: &RunBaseline, b: &RunBaseline) -> Self {
        Self {
            ids: Ids {
                shape: a.identities.shape_key != b.identities.shape_key,
                point: a.identities.point_id != b.identities.point_id,
                fingerprint: a.identities.fingerprint != b.identities.fingerprint,
            },
            scope: a.run.scope != b.run.scope,
            unlike: [
                (a.teapot != b.teapot, Reason::TeapotChanged),
                (a.run.profile != b.run.profile, Reason::ProfileChanged),
                (a.run.session != b.run.session, Reason::SessionChanged),
            ]
            .into_iter()
            .find_map(|(differs, why)| differs.then_some(why)),
        }
    }

    fn differences(&self, a: &RunBaseline, b: &RunBaseline) -> Vec<Difference> {
        let mut out = Vec::new();
        if self.ids.shape || self.ids.point || self.ids.fingerprint {
            out.push(Difference::Identities);
        }
        if a.teapot != b.teapot {
            out.push(Difference::Teapot);
        }
        out.extend(run_differences(&a.run, &b.run));
        out.sort_unstable();
        out
    }

    /// What keeps a finding of `check` from being compared, whoever
    /// evaluated it.
    fn finding(&self, a: &View<'_>, b: &View<'_>, check: &str) -> Option<Reason> {
        if self.scope {
            Some(Reason::ScopeChanged)
        } else if self.unlike.is_some() {
            self.unlike
        } else if !a.baseline.run.checks_whole() || !b.baseline.run.checks_whole() {
            Some(Reason::CheckSetUnknown)
        } else if !(a.in_check_set(check) && b.in_check_set(check)) {
            // Membership of both, not the same answer from both: a check in
            // neither set evaluated nothing either run planned (th-3kjdw9).
            Some(Reason::CheckSetChanged)
        } else {
            None
        }
    }
}

/// How two runs' [`Run`]s differ in what they were asked to do (bn-3ba1,
/// review th-vhtyz3).
///
/// Fail closed: every field of `Run` is compared unless it is listed below
/// as an outcome. `Run` is destructured whole, so a field added to it later
/// does not compile here until it is put on one side or the other.
///
/// Not compared, because they say how the run went, not what it tested;
/// the CI gate judges them as completeness and coverage, and the diff
/// reads them per item: `state`, `end_reason`, `complete`, `incomplete`,
/// `planned`, `progress` and `challenged`. `checks_partial` is compared with
/// `checks` (a partial set is never the same set). `teapot` and the
/// identity versions are fields of [`RunBaseline`], compared by [`Gap`].
fn run_differences(a: &Run, b: &Run) -> Vec<Difference> {
    let Run {
        kind,
        state: _,
        end_reason: _,
        complete: _,
        incomplete: _,
        profile,
        active,
        passive,
        checks,
        checks_partial: _,
        classes,
        methods,
        session,
        scope,
        planned: _,
        progress: _,
        challenged: _,
    } = a;
    [
        (*kind != b.kind, Difference::Kind),
        (*scope != b.scope, Difference::Scope),
        (*profile != b.profile, Difference::Profile),
        (
            *checks != b.checks || !a.checks_whole() || !b.checks_whole(),
            Difference::CheckSet,
        ),
        (*classes != b.classes, Difference::Classes),
        (*methods != b.methods, Difference::Methods),
        (*passive != b.passive, Difference::Passive),
        (*active != b.active, Difference::Active),
        (*session != b.session, Difference::Session),
    ]
    .into_iter()
    .filter_map(|(differs, d)| differs.then_some(d))
    .collect()
}

/// The class of an item from whether each run evaluated it: new, unchanged
/// or unevaluated (endpoints and points are never gone, module docs).
fn present(
    in_a: Result<(), Reason>,
    in_b: Result<(), Reason>,
    scope: bool,
) -> (Class, Option<Reason>) {
    let gap = scope.then_some(Reason::ScopeChanged);
    match (in_b, in_a) {
        (Ok(()), Ok(())) => (Class::Unchanged, None),
        (Ok(()), Err(why)) => (Class::New, gap.or(Some(why))),
        (Err(why), _) => (Class::Unevaluated, gap.or(Some(why))),
    }
}

/// One list of a diff while it is built: the counts of every item offered,
/// and the first `cap` by class and identity, kept as references.
struct Shown<K, V> {
    cap: usize,
    kept: BTreeMap<(Class, K), V>,
    counts: Counts,
    offered: u64,
}

impl<K: Ord, V> Shown<K, V> {
    const fn new(cap: usize) -> Self {
        Self {
            cap,
            kept: BTreeMap::new(),
            counts: Counts {
                new: 0,
                gone: 0,
                unchanged: 0,
                unevaluated: 0,
            },
            offered: 0,
        }
    }

    /// Counts the item, and keeps it while it is among the first `cap`.
    fn offer(&mut self, class: Class, key: K, value: V) {
        self.counts.add(class);
        self.offered += 1;
        if self.cap == 0 {
            return;
        }
        let entry = (class, key);
        if self.kept.len() >= self.cap
            && self
                .kept
                .last_key_value()
                .is_some_and(|(last, _)| entry >= *last)
        {
            return;
        }
        self.kept.insert(entry, value);
        #[cfg(test)]
        probe::held(self.kept.len());
        if self.kept.len() > self.cap {
            self.kept.pop_last();
        }
    }

    /// The kept items, in order, made by `make`; the counts; how many were
    /// not kept.
    fn finish<T>(self, mut make: impl FnMut(Class, K, V) -> T) -> (Vec<T>, Counts, u64) {
        let omitted = self.offered - self.kept.len() as u64;
        let items = self
            .kept
            .into_iter()
            .map(|((class, key), value)| {
                #[cfg(test)]
                probe::made();
                make(class, key, value)
            })
            .collect();
        (items, self.counts, omitted)
    }
}

/// Test-only counts of what building a diff holds (review th-fsdlg1).
#[cfg(test)]
mod probe {
    use std::cell::Cell;

    thread_local! {
        static MADE: Cell<usize> = const { Cell::new(0) };
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    /// An item copied into the diff.
    pub(super) fn made() {
        MADE.with(|m| m.set(m.get() + 1));
    }

    /// A list held `len` items.
    pub(super) fn held(len: usize) {
        PEAK.with(|p| p.set(p.get().max(len)));
    }

    /// The items made and the most one list held, since the last call.
    pub(super) fn take() -> (usize, usize) {
        (MADE.with(|m| m.replace(0)), PEAK.with(|p| p.replace(0)))
    }
}

fn side(b: &RunBaseline) -> Side {
    Side {
        name: b.name.clone(),
        digest: b.digest.clone(),
        teapot: b.teapot.clone(),
        state: b.run.state.clone(),
        complete: b.run.complete,
        incomplete: b.run.incomplete.clone(),
        profile: b.run.profile.clone(),
    }
}

/// A list of a diff: the items listed, the counts, how many are past them.
type Listed<T> = (Vec<T>, Counts, u64);

fn endpoints(va: &View<'_>, vb: &View<'_>, gap: &Gap, shown: usize) -> Listed<EndpointItem> {
    let keys = va.baseline.endpoints.iter().map(|e| e.key.as_str()).chain(
        vb.baseline
            .endpoints
            .iter()
            .map(|e| e.key.as_str())
            .filter(|k| !va.endpoints.contains_key(k)),
    );
    let mut list = Shown::new(shown);
    for key in keys {
        let (class, reason) = if gap.ids.shape {
            (Class::Unevaluated, Some(Reason::IdentityChanged))
        } else {
            present(va.endpoint(key, vb), vb.endpoint(key, va), gap.scope)
        };
        list.offer(class, key, reason);
    }
    list.finish(|class, key, reason| EndpointItem {
        class,
        key: key.to_owned(),
        place: vb
            .place(key)
            .or_else(|| va.place(key))
            .unwrap_or_else(|| unreachable!("a key of either baseline")),
        reason,
    })
}

fn points(va: &View<'_>, vb: &View<'_>, gap: &Gap, shown: usize) -> Listed<PointItem> {
    let keys = point_keys(va.baseline)
        .chain(point_keys(vb.baseline).filter(|k| !va.points.contains_key(k)));
    let mut list = Shown::new(shown);
    for (key, id) in keys {
        let (class, reason) = if gap.ids.shape || gap.ids.point {
            (Class::Unevaluated, Some(Reason::IdentityChanged))
        } else {
            present(va.point(key, id, vb), vb.point(key, id, va), gap.scope)
        };
        list.offer(class, (key, id), reason);
    }
    list.finish(|class, (key, id), reason| PointItem {
        class,
        endpoint: key.to_owned(),
        point: id.to_owned(),
        place: vb
            .place(key)
            .or_else(|| va.place(key))
            .unwrap_or_else(|| unreachable!("a point's endpoint is in its baseline")),
        reason,
    })
}

/// Every point of `b`, by its endpoint's shape key and its ID.
fn point_keys(b: &RunBaseline) -> impl Iterator<Item = (&str, &str)> {
    b.endpoints.iter().flat_map(|e| {
        e.points
            .iter()
            .map(move |p| (e.key.as_str(), p.id.as_str()))
    })
}

fn findings(va: &View<'_>, vb: &View<'_>, gap: &Gap, shown: usize) -> Listed<FindingItem> {
    let all = va.baseline.findings.iter().chain(
        vb.baseline
            .findings
            .iter()
            .filter(|f| !va.findings.contains_key(f.fingerprint.as_str())),
    );
    let mut list = Shown::new(shown);
    for seen in all {
        let fp = seen.fingerprint.as_str();
        let (fa, fb) = (va.findings.get(fp), vb.findings.get(fp));
        // B's copy when B found it (its severity and title are the later).
        let f: &Finding = fb.copied().unwrap_or(seen);
        let point = f.point.as_deref();
        let ids = &gap.ids;
        let (class, reason) = if ids.fingerprint || ids.shape || (point.is_some() && ids.point) {
            (Class::Unevaluated, Some(Reason::IdentityChanged))
        } else {
            let held = gap.finding(va, vb, &f.check);
            match (fa, fb) {
                (Some(_), Some(_)) => (Class::Unchanged, None),
                (None, Some(_)) => (
                    Class::New,
                    held.or_else(|| va.check(&f.endpoint, point, &f.check, vb).err()),
                ),
                (Some(_), None) => {
                    match held.map_or_else(|| vb.check(&f.endpoint, point, &f.check, va), Err) {
                        Ok(()) => (Class::Gone, None),
                        Err(why) => (Class::Unevaluated, Some(why)),
                    }
                }
                (None, None) => unreachable!("a finding of either baseline"),
            }
        };
        list.offer(class, fp, (f, reason));
    }
    list.finish(|class, _, (f, reason)| FindingItem {
        class,
        fingerprint: f.fingerprint.clone(),
        check: f.check.clone(),
        severity: f.severity,
        endpoint: f.endpoint.clone(),
        point: f.point.clone(),
        place: vb.place(&f.endpoint).or_else(|| va.place(&f.endpoint)),
        title: f.title.clone(),
        reason,
    })
}

/// [`diff`] of two baselines (module docs).
fn compare(a: &RunBaseline, b: &RunBaseline, shown: usize) -> Diff {
    let (va, vb) = (View::new(a), View::new(b));
    let gap = Gap::of(a, b);
    let (endpoints, e_counts, e_omitted) = endpoints(&va, &vb, &gap, shown);
    let (points, p_counts, p_omitted) = points(&va, &vb, &gap, shown);
    let (findings, f_counts, f_omitted) = findings(&va, &vb, &gap, shown);

    let differences = gap.differences(a, b);
    let coverage = Coverage {
        planned_points: b.run.planned.points,
        evaluated_points: vb.evaluated_points(),
    };
    let status = if !differences.is_empty() {
        Status::Incomparable
    } else if !b.run.complete || coverage.evaluated_points < coverage.planned_points {
        Status::Incomplete
    } else {
        Status::Comparable
    };
    Diff {
        a: side(a),
        b: side(b),
        status,
        differences,
        coverage,
        counts: Tally {
            endpoints: e_counts,
            points: p_counts,
            findings: f_counts,
        },
        endpoints,
        points,
        findings,
        omitted: Omitted {
            endpoints: e_omitted,
            points: p_omitted,
            findings: f_omitted,
        },
    }
}

impl Diff {
    /// The diff as text for people: both sides, the status, the counts, then
    /// one line per listed item that is not unchanged, `+` new, `-` gone and
    /// `?` unevaluated, with the reason. The same diff gives the same text.
    /// Holds target text (templates, titles); the CLI escapes it.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = String::new();
        for (label, s) in [("a", &self.a), ("b", &self.b)] {
            let how = if s.complete {
                "complete".to_owned()
            } else {
                format!(
                    "incomplete: {}",
                    s.incomplete.as_deref().unwrap_or(&s.state)
                )
            };
            let _ = writeln!(
                out,
                "{label}  {}  {}, {how}; {} profile; teapot {}; {}",
                s.name, s.state, s.profile, s.teapot, s.digest
            );
        }
        let _ = writeln!(out, "status  {}", self.status.as_str());
        if !self.differences.is_empty() {
            let list: Vec<&str> = self.differences.iter().map(|d| d.as_str()).collect();
            let _ = writeln!(out, "differ  {}", list.join(", "));
        }
        let _ = writeln!(
            out,
            "coverage  b evaluated {} of {} planned insertion points",
            self.coverage.evaluated_points, self.coverage.planned_points
        );
        out.push('\n');
        let _ = writeln!(
            out,
            "{:<10}{:>5}{:>6}{:>11}{:>13}",
            "", "new", "gone", "unchanged", "unevaluated"
        );
        for (label, c) in [
            ("endpoints", &self.counts.endpoints),
            ("points", &self.counts.points),
            ("findings", &self.counts.findings),
        ] {
            let _ = writeln!(
                out,
                "{label:<10}{:>5}{:>6}{:>11}{:>13}",
                c.new, c.gone, c.unchanged, c.unevaluated
            );
        }
        let mut lines = Vec::new();
        for e in &self.endpoints {
            if e.class != Class::Unchanged {
                lines.push(line(
                    e.class,
                    "endpoint",
                    &e.key,
                    &at(Some(&e.place)),
                    e.reason,
                ));
            }
        }
        for p in &self.points {
            if p.class != Class::Unchanged {
                let what = format!("{} {}", p.point, at(Some(&p.place)));
                lines.push(line(p.class, "point", &p.endpoint, &what, p.reason));
            }
        }
        for f in &self.findings {
            if f.class != Class::Unchanged {
                let mut what = format!("{} {}", f.check, f.severity.as_str());
                let _ = write!(what, " {}", at(f.place.as_ref()));
                if let Some(p) = &f.point {
                    let _ = write!(what, " {p}");
                }
                let _ = write!(what, ": {}", f.title);
                lines.push(line(f.class, "finding", &f.fingerprint, &what, f.reason));
            }
        }
        if !lines.is_empty() {
            out.push('\n');
            for l in lines {
                out.push_str(&l);
                out.push('\n');
            }
        }
        let o = &self.omitted;
        if o.endpoints + o.points + o.findings > 0 {
            let _ = writeln!(
                out,
                "\n{} endpoints, {} points and {} findings are past the ones listed",
                o.endpoints, o.points, o.findings
            );
        }
        out
    }
}

fn at(place: Option<&Place>) -> String {
    place.map_or_else(
        || "(no endpoint evaluated)".to_owned(),
        |p| format!("{} {}{}", p.method, p.origin, p.template),
    )
}

fn line(class: Class, kind: &str, id: &str, what: &str, reason: Option<Reason>) -> String {
    let mut l = format!("{} {kind:<8} {id}  {what}", class.mark());
    if let Some(r) = reason {
        let who = if class == Class::New { "a" } else { "b" };
        let _ = write!(l, "  [{}: {}: {}]", who, r.as_str(), r.words());
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{Confidence, FindingState, fingerprint};
    use crate::redact::Redactor;
    use crate::run_baseline::{
        Challenged, Identities, Limits, Planned, Progress, Run, Source, parse_origin,
    };

    const E1: &str = "s1-0123456789abcdef0123456789abcdef";
    const E2: &str = "s1-fedcba9876543210fedcba9876543210";
    const P: &str = "p1:query:page";
    const Q: &str = "p1:query:q";
    const CHECK: &str = "lab.report";
    const OTHER: &str = "lab.other";

    fn run() -> Run {
        Run {
            kind: "scan".to_owned(),
            state: "completed".to_owned(),
            end_reason: None,
            complete: true,
            incomplete: None,
            profile: "standard".to_owned(),
            active: true,
            passive: false,
            checks: vec![OTHER.to_owned(), CHECK.to_owned()],
            checks_partial: Some(false),
            classes: vec!["query".to_owned()],
            methods: "get".to_owned(),
            session: None,
            scope: vec!["127.0.0.1".to_owned()],
            planned: Planned {
                endpoints: 2,
                points: 3,
                work: 6,
            },
            progress: Progress::default(),
            challenged: Challenged::default(),
        }
    }

    fn point(id: &str, checks: &[&str], unfinished: &[&str]) -> Point {
        Point {
            id: id.to_owned(),
            checks: checks.iter().map(|c| (*c).to_owned()).collect(),
            unfinished: unfinished.iter().map(|c| (*c).to_owned()).collect(),
        }
    }

    fn endpoint(key: &str, host: &str, path: &str, points: Vec<Point>) -> Endpoint {
        Endpoint {
            key: key.to_owned(),
            method: "GET".to_owned(),
            origin: format!("http://{host}:8080"),
            template: path.to_owned(),
            checks: Vec::new(),
            unfinished: Vec::new(),
            points,
        }
    }

    fn finding(check: &str, key: &str, point: Option<&str>) -> Finding {
        Finding {
            fingerprint: fingerprint(check, key, point).as_str().to_owned(),
            check: check.to_owned(),
            endpoint: key.to_owned(),
            point: point.map(str::to_owned),
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            state: FindingState::Open,
            title: format!("{check} at {}", point.unwrap_or("the endpoint")),
        }
    }

    fn baseline(name: &str, endpoints: Vec<Endpoint>, findings: Vec<Finding>) -> RunBaseline {
        RunBaseline {
            name: name.to_owned(),
            saved: "2026-12-14T00:00:00Z".to_owned(),
            teapot: "0.1.0".to_owned(),
            digest: String::new(),
            source: Source::default(),
            run: run(),
            identities: Identities::CURRENT,
            endpoints,
            findings,
        }
    }

    fn sealed(b: RunBaseline) -> Sealed {
        b.seal(&Redactor::standard(), &Limits::DEFAULT)
            .expect("seals")
    }

    /// A: E1 with points P and Q (both checks clean), E2 with P; findings of
    /// `lab.report` at E1 P, E1 Q and E2 P.
    fn a() -> RunBaseline {
        baseline(
            "a",
            vec![
                endpoint(
                    E1,
                    "127.0.0.1",
                    "/one",
                    vec![
                        point(P, &[CHECK, OTHER], &[]),
                        point(Q, &[CHECK, OTHER], &[]),
                    ],
                ),
                endpoint(
                    E2,
                    "127.0.0.1",
                    "/two",
                    vec![point(P, &[CHECK, OTHER], &[])],
                ),
            ],
            vec![
                finding(CHECK, E1, Some(P)),
                finding(CHECK, E1, Some(Q)),
                finding(CHECK, E2, Some(P)),
            ],
        )
    }

    fn class_of<'d>(d: &'d Diff, check: &str, key: &str, p: Option<&str>) -> &'d FindingItem {
        let fp = fingerprint(check, key, p);
        d.findings
            .iter()
            .find(|f| f.fingerprint == fp.as_str())
            .unwrap_or_else(|| panic!("no finding {check} {key} {p:?} in {d:#?}"))
    }

    fn run_diff(a: RunBaseline, b: RunBaseline) -> Diff {
        diff(&sealed(a), &sealed(b), 1000)
    }

    #[test]
    fn each_class_new_gone_unchanged_and_unevaluated() {
        let mut b = a();
        b.name = "b".to_owned();
        b.run.planned.points = 2;
        // E1 Q: evaluated cleanly, not found: gone. E1 P: found again:
        // unchanged. E2: not in B at all: unevaluated. E1 at OTHER: new.
        b.endpoints.truncate(1);
        b.findings = vec![finding(CHECK, E1, Some(P)), finding(OTHER, E1, Some(Q))];
        let d = run_diff(a(), b);
        assert_eq!(class_of(&d, CHECK, E1, Some(P)).class, Class::Unchanged);
        let gone = class_of(&d, CHECK, E1, Some(Q));
        assert_eq!((gone.class, gone.reason), (Class::Gone, None));
        let missing = class_of(&d, CHECK, E2, Some(P));
        assert_eq!(
            (missing.class, missing.reason),
            (Class::Unevaluated, Some(Reason::NoEvidence))
        );
        let new = class_of(&d, OTHER, E1, Some(Q));
        assert_eq!((new.class, new.reason), (Class::New, None));
        assert_eq!(
            d.counts.findings,
            Counts {
                new: 1,
                gone: 1,
                unchanged: 1,
                unevaluated: 1
            }
        );
        // E2 is not in B: unevaluated, never gone; E1 is in both.
        assert_eq!(
            d.counts.endpoints,
            Counts {
                unchanged: 1,
                unevaluated: 1,
                ..Counts::default()
            }
        );
        assert_eq!(d.endpoints[0].key, E2, "unevaluated before unchanged");
        assert_eq!(d.endpoints[0].reason, Some(Reason::NoEvidence));
        assert_eq!(d.counts.points.gone, 0);
        assert_eq!(d.status, Status::Comparable);
        assert_eq!(d.differences, []);
    }

    #[test]
    fn an_endpoint_or_point_only_b_evaluated_is_new_with_a_reason() {
        let mut b = a();
        b.endpoints[1].points.push(point(Q, &[CHECK], &[]));
        b.endpoints.push(endpoint(
            "s1-00000000000000000000000000000000",
            "127.0.0.1",
            "/three",
            vec![point(P, &[CHECK], &[])],
        ));
        let d = run_diff(a(), b);
        assert_eq!(d.counts.endpoints.new, 1);
        assert_eq!(d.endpoints[0].class, Class::New);
        assert_eq!(d.endpoints[0].reason, Some(Reason::NoEvidence));
        assert_eq!(d.counts.points.new, 2);
        assert_eq!(d.counts.points.unchanged, 3);
    }

    #[test]
    fn an_unfinished_check_never_marks_a_finding_gone() {
        // B ran the check at E1 Q, and it did not finish cleanly (an error,
        // a refusal, a cut run: the baseline keeps all three as unfinished).
        let mut b = a();
        b.endpoints[0].points[1] = point(Q, &[OTHER], &[CHECK]);
        b.findings.retain(|f| f.point.as_deref() != Some(Q));
        let d = run_diff(a(), b);
        let f = class_of(&d, CHECK, E1, Some(Q));
        assert_eq!(
            (f.class, f.reason),
            (Class::Unevaluated, Some(Reason::Unfinished))
        );
        // The point is still evaluated: OTHER finished there.
        assert_eq!(d.counts.points.unchanged, 3);
    }

    #[test]
    fn a_point_with_only_unfinished_checks_is_unevaluated() {
        let mut b = a();
        b.endpoints[0].points[1] = point(Q, &[], &[CHECK, OTHER]);
        b.findings.retain(|f| f.point.as_deref() != Some(Q));
        let d = run_diff(a(), b);
        let q = d
            .points
            .iter()
            .find(|p| p.point == Q && p.endpoint == E1)
            .expect("Q");
        assert_eq!(
            (q.class, q.reason),
            (Class::Unevaluated, Some(Reason::Unfinished))
        );
        assert_eq!(
            class_of(&d, CHECK, E1, Some(Q)).reason,
            Some(Reason::Unfinished)
        );
        assert_eq!(d.coverage.evaluated_points, 2);
        assert_eq!(
            d.status,
            Status::Incomplete,
            "3 points planned, 2 evaluated"
        );
    }

    #[test]
    fn a_skipped_point_has_no_evidence() {
        // A skip leaves no row: the point is not in B's endpoint.
        let mut b = a();
        b.endpoints[0].points.truncate(1);
        b.findings.retain(|f| f.point.as_deref() != Some(Q));
        let d = run_diff(a(), b);
        assert_eq!(
            class_of(&d, CHECK, E1, Some(Q)).reason,
            Some(Reason::NoEvidence)
        );
        assert_eq!(class_of(&d, CHECK, E1, Some(Q)).class, Class::Unevaluated);
    }

    #[test]
    fn a_challenged_host_is_not_evaluated_even_with_clean_rows() {
        let mut b = a();
        b.endpoints[1].origin = "http://blocked.example:443".to_owned();
        b.run.challenged.hosts = vec!["blocked.example".to_owned()];
        b.findings.retain(|f| f.endpoint != E2);
        let d = run_diff(a(), b);
        let f = class_of(&d, CHECK, E2, Some(P));
        assert_eq!(
            (f.class, f.reason),
            (Class::Unevaluated, Some(Reason::Challenged))
        );
        let e2 = d.endpoints.iter().find(|e| e.key == E2).expect("E2");
        assert_eq!(
            (e2.class, e2.reason),
            (Class::Unevaluated, Some(Reason::Challenged))
        );
        // E1 on another host still compares.
        assert_eq!(class_of(&d, CHECK, E1, Some(P)).class, Class::Unchanged);
    }

    #[test]
    fn an_endpoint_a_challenge_left_untested_is_challenged_not_missing() {
        // The host challenged B before E2's work: B holds no row for E2.
        let mut b = a();
        b.endpoints.truncate(1);
        b.run.challenged.hosts = vec!["127.0.0.2".to_owned()];
        let mut a = a();
        a.endpoints[1].origin = "http://127.0.0.2:8080".to_owned();
        b.findings.retain(|f| f.endpoint != E2);
        let d = run_diff(a, b);
        let f = class_of(&d, CHECK, E2, Some(P));
        assert_eq!(
            (f.class, f.reason),
            (Class::Unevaluated, Some(Reason::Challenged))
        );
        let e2 = d.endpoints.iter().find(|e| e.key == E2).expect("E2");
        assert_eq!(e2.reason, Some(Reason::Challenged));
    }

    #[test]
    fn a_partial_challenged_list_leaves_no_host_clear() {
        let mut b = a();
        b.run.challenged.partial = true;
        b.findings.clear();
        let d = run_diff(a(), b);
        assert!(
            d.findings
                .iter()
                .all(|f| f.reason == Some(Reason::Challenged))
        );
        assert_eq!(d.counts.findings.gone, 0);
        assert_eq!(d.coverage.evaluated_points, 0);
    }

    #[test]
    fn a_changed_scope_profile_or_teapot_marks_nothing_gone() {
        type Change = fn(&mut RunBaseline);
        let cases: [(Change, Reason, Difference); 4] = [
            (
                |b| b.run.scope.push("10.0.0.1".to_owned()),
                Reason::ScopeChanged,
                Difference::Scope,
            ),
            (
                |b| "thorough".clone_into(&mut b.run.profile),
                Reason::ProfileChanged,
                Difference::Profile,
            ),
            (
                |b| "0.2.0".clone_into(&mut b.teapot),
                Reason::TeapotChanged,
                Difference::Teapot,
            ),
            // bn-3ba1 (review th-vhtyz3): another identity.
            (
                |b| b.run.session = Some("anon".to_owned()),
                Reason::SessionChanged,
                Difference::Session,
            ),
        ];
        for (change, reason, difference) in cases {
            let mut b = a();
            change(&mut b);
            b.findings.truncate(1);
            b.findings.push(finding(OTHER, E1, Some(P)));
            let d = run_diff(a(), b);
            assert_eq!(d.status, Status::Incomparable, "{reason:?}");
            assert_eq!(d.differences, [difference]);
            assert_eq!(d.counts.findings.gone, 0, "{reason:?}");
            let f = class_of(&d, CHECK, E1, Some(Q));
            assert_eq!((f.class, f.reason), (Class::Unevaluated, Some(reason)));
            // What B found that A did not is still new, with the reason.
            let n = class_of(&d, OTHER, E1, Some(P));
            assert_eq!((n.class, n.reason), (Class::New, Some(reason)));
            assert_eq!(class_of(&d, CHECK, E1, Some(P)).class, Class::Unchanged);
        }
    }

    /// bn-3ba1 (review th-vhtyz3): every field of `Run` that says what the
    /// run was asked to do gives its own difference; the outcome fields give
    /// none. A field added to `Run` does not compile in `run_differences`
    /// until it is classed.
    #[test]
    fn each_compared_run_field_gives_its_difference_and_outcomes_give_none() {
        type Change = fn(&mut Run);
        let compared: [(Change, Difference); 9] = [
            (|r| "fuzz".clone_into(&mut r.kind), Difference::Kind),
            (|r| r.scope.push("10.0.0.1".to_owned()), Difference::Scope),
            (|r| "quick".clone_into(&mut r.profile), Difference::Profile),
            (|r| r.checks.retain(|c| c == CHECK), Difference::CheckSet),
            (|r| r.classes.push("body".to_owned()), Difference::Classes),
            (|r| "all".clone_into(&mut r.methods), Difference::Methods),
            (|r| r.passive = true, Difference::Passive),
            // The reviewer's reproducers: `--passive` without `--active`,
            // and another `--session`.
            (|r| r.active = false, Difference::Active),
            (
                |r| r.session = Some("member".to_owned()),
                Difference::Session,
            ),
        ];
        for (change, difference) in compared {
            let mut b = run();
            change(&mut b);
            assert_eq!(run_differences(&run(), &b), [difference], "{difference:?}");
            assert_eq!(run_differences(&b, &run()), [difference], "{difference:?}");
        }
        let partial = Run {
            checks_partial: Some(true),
            ..run()
        };
        assert_eq!(run_differences(&run(), &partial), [Difference::CheckSet]);
        let outcomes = Run {
            state: "stopped".to_owned(),
            end_reason: Some("operator".to_owned()),
            complete: false,
            incomplete: Some("stopped".to_owned()),
            planned: Planned {
                endpoints: 9,
                points: 9,
                work: 9,
            },
            progress: Progress {
                work_ran: 3,
                ..Progress::default()
            },
            challenged: Challenged {
                hosts: vec!["127.0.0.1".to_owned()],
                partial: false,
            },
            ..run()
        };
        assert_eq!(run_differences(&run(), &outcomes), []);
    }

    /// bn-3ba1: a passive-only rerun of an active baseline is incomparable,
    /// and another session marks no finding gone.
    #[test]
    fn another_session_or_no_active_checks_is_incomparable_and_marks_nothing_gone() {
        let mut b = a();
        b.run.session = Some("anon".to_owned());
        b.findings.clear();
        let d = run_diff(a(), b);
        assert_eq!(d.status, Status::Incomparable);
        assert_eq!(d.differences, [Difference::Session]);
        assert_eq!(d.counts.findings.gone, 0);
        let mut b = a();
        b.run.active = false;
        b.run.passive = true;
        let d = run_diff(a(), b);
        assert_eq!(d.status, Status::Incomparable);
        assert_eq!(d.differences, [Difference::Passive, Difference::Active]);
    }

    #[test]
    fn a_check_in_one_check_set_only_is_not_compared() {
        let mut b = a();
        b.run.checks.retain(|c| c == OTHER);
        for e in &mut b.endpoints {
            for p in &mut e.points {
                p.checks.retain(|c| c == OTHER);
            }
        }
        b.findings.clear();
        let d = run_diff(a(), b);
        assert_eq!(d.differences, [Difference::CheckSet]);
        assert!(
            d.findings
                .iter()
                .all(|f| (f.class, f.reason) == (Class::Unevaluated, Some(Reason::CheckSetChanged)))
        );
        // The points were still evaluated by OTHER.
        assert_eq!(d.counts.points.unchanged, 3);
    }

    #[test]
    fn changed_identity_versions_make_the_items_unevaluated() {
        // A sealed baseline always has this build's versions; another
        // version can only come from a later build, so the baselines are
        // built here without the seal.
        let a = a();
        let mut b = a.clone();
        b.identities.point_id += 1;
        let d = compare(&a, &b, 1000);
        assert_eq!(d.differences, [Difference::Identities]);
        assert!(
            d.points
                .iter()
                .all(|p| p.reason == Some(Reason::IdentityChanged))
        );
        assert!(
            d.findings
                .iter()
                .all(|f| f.reason == Some(Reason::IdentityChanged))
        );
        assert!(d.endpoints.iter().all(|e| e.class == Class::Unchanged));
        let mut b = a.clone();
        b.identities.shape_key += 1;
        let d = compare(&a, &b, 1000);
        assert!(
            d.endpoints
                .iter()
                .all(|e| e.reason == Some(Reason::IdentityChanged))
        );
        let mut b = a.clone();
        b.identities.fingerprint += 1;
        let d = compare(&a, &b, 1000);
        assert_eq!(d.counts.findings.unevaluated, 3);
        assert_eq!(d.counts.points.unchanged, 3);
    }

    #[test]
    fn row_ids_and_local_sources_do_not_matter() {
        // Another project: other job, other times, the same identities.
        let mut b = a();
        b.name = "b".to_owned();
        b.source = Source {
            job: 912,
            accounting_run: Some("nightly".to_owned()),
            started: Some("2026-12-13T01:00:00Z".to_owned()),
            ended: Some("2026-12-13T01:05:00Z".to_owned()),
        };
        let d = run_diff(a(), b);
        assert_eq!(d.status, Status::Comparable);
        assert_eq!(d.counts.findings.unchanged, 3);
        assert_eq!(d.counts.endpoints.unchanged, 2);
        assert_eq!(d.counts.points.unchanged, 3);
        assert_eq!(d.a.digest, d.b.digest);
    }

    #[test]
    fn the_same_baselines_give_the_same_bytes_and_lists_are_cut_by_class() {
        let mut b = a();
        b.endpoints.truncate(1);
        b.findings = vec![finding(OTHER, E1, Some(Q))];
        let one = run_diff(a(), b.clone());
        let two = run_diff(a(), b.clone());
        assert_eq!(
            serde_json::to_vec(&one).expect("json"),
            serde_json::to_vec(&two).expect("json")
        );
        assert_eq!(one.text(), two.text());
        let classes: Vec<Class> = one.findings.iter().map(|f| f.class).collect();
        let mut sorted = classes.clone();
        sorted.sort();
        assert_eq!(classes, sorted);
        let cut = diff(&sealed(a()), &sealed(b), 1);
        assert_eq!(cut.findings.len(), 1);
        assert_eq!(cut.findings[0].class, Class::New, "new first");
        assert_eq!(cut.omitted.findings, 3);
        assert_eq!(cut.counts, one.counts, "counts are whole");
    }

    #[test]
    fn the_text_has_a_line_per_change_and_none_per_unchanged_item() {
        let mut b = a();
        b.endpoints.truncate(1);
        b.findings = vec![finding(CHECK, E1, Some(P)), finding(OTHER, E1, Some(Q))];
        let text = run_diff(a(), b).text();
        let marks: Vec<char> = text
            .lines()
            .filter_map(|l| l.chars().next().filter(|c| "+-?=".contains(*c)))
            .collect();
        assert_eq!(marks, ['?', '?', '+', '-', '?'], "{text}");
        assert!(text.contains("status  incomplete"), "{text}");
        assert!(
            text.contains("[b: no-evidence: the run holds no evidence for it"),
            "{text}"
        );
    }

    #[test]
    fn challenged_hosts_are_sealed_as_fixed_syntax() {
        let mut b = a();
        b.run.challenged.hosts = vec!["zeta.example".to_owned(), "::1".to_owned()];
        let sealed = sealed(b);
        assert_eq!(
            sealed.baseline().run.challenged.hosts,
            ["::1", "zeta.example"]
        );
        let text = String::from_utf8(sealed.bytes().to_vec()).expect("utf-8");
        assert!(
            text.contains(r#""challenged":{"hosts":["::1","zeta.example"]}"#),
            "{text}"
        );
        // None and not partial: the key is left out, so older files read.
        let plain = String::from_utf8(sealed_bytes(a())).expect("utf-8");
        assert!(!plain.contains("challenged"), "{plain}");
        // Nothing is rewritten: upper case would hide a secret's shape from
        // the export rules, and a host is spelled as the proxy spells it.
        for bad in [
            "a host",
            "AKIAIOSFODNN7EXAMPLE",
            "Zeta.Example",
            "xoxb-1234567890-abcdefghij",
            "zeta.example.",
            "[::1]",
            "0:0:0:0:0:0:0:1",
        ] {
            let mut b = a();
            b.run.challenged.hosts = vec![bad.to_owned()];
            let e = b
                .seal(&Redactor::standard(), &Limits::DEFAULT)
                .expect_err(bad);
            assert!(
                e.to_string().contains("$.run.challenged.hosts[0]"),
                "{bad}: {e}"
            );
        }
    }

    fn sealed_bytes(b: RunBaseline) -> Vec<u8> {
        sealed(b).bytes().to_vec()
    }

    #[test]
    fn an_origin_is_exactly_scheme_host_and_port() {
        let o = parse_origin("https://[::1]:8443").expect("v6");
        assert_eq!((o.scheme, o.host, o.port), ("https", "::1", Some(8443)));
        let o = parse_origin("http://127.0.0.1").expect("no port");
        assert_eq!((o.host, o.port), ("127.0.0.1", None));
        assert_eq!(
            parse_origin("http://zeta.example:65535").map(|o| o.host),
            Some("zeta.example")
        );
        for bad in [
            "http://blocked.example:80:90",
            "http://::1",
            "http://[::1",
            "http://[127.0.0.1]:80",
            "http://Blocked.Example:80",
            "http://blocked.example.:80",
            "http://blocked.example:0",
            "http://blocked.example:080",
            "http://blocked.example:65536",
            "http://blocked.example:",
            "http://blocked.example:+80",
            "http://user@blocked.example:80",
            "http://blocked.example:80/",
            "http://blocked.example:80?q",
            "http://blocked.example:80#f",
            "ftp://blocked.example:21",
            "HTTP://blocked.example:80",
            "http:/blocked.example",
            "http://",
            "not an origin",
        ] {
            assert_eq!(parse_origin(bad), None, "{bad}");
        }
        let c = Challenged {
            hosts: vec!["::1".to_owned()],
            partial: false,
        };
        assert!(c.covers("https://[::1]:8443"));
        assert!(!c.covers("http://127.0.0.1:1"));
        assert!(c.covers("not an origin"), "fail closed");
        assert!(
            Challenged::default().covers("http://blocked.example:80:90"),
            "an origin no host can be read from is never clear"
        );
    }

    /// th-25w5f0: an origin the strict parser does not read is refused by
    /// the seal, and a diff of unsealed baselines holding one counts it as
    /// challenged: never gone, whatever the challenged list says.
    #[test]
    fn an_unreadable_origin_is_refused_and_never_gone() {
        for origin in [
            "http://blocked.example:80:90",
            "http://::1",
            "http://Blocked.Example:8080",
        ] {
            let mut b = a();
            b.endpoints[1].origin = origin.to_owned();
            let e = b
                .clone()
                .seal(&Redactor::standard(), &Limits::DEFAULT)
                .expect_err(origin);
            assert!(
                e.to_string().contains("$.endpoints[1].origin"),
                "{origin}: {e}"
            );
            b.findings.retain(|f| f.endpoint != E2);
            let d = compare(&a(), &b, 1000);
            let f = class_of(&d, CHECK, E2, Some(P));
            assert_eq!(
                (f.class, f.reason),
                (Class::Unevaluated, Some(Reason::Challenged)),
                "{origin}"
            );
            assert_eq!(d.counts.findings.gone, 0, "{origin}");
        }
    }

    #[test]
    fn a_bracketed_v6_origin_matches_its_challenged_host() {
        let mut a = a();
        a.endpoints[1].origin = "http://[::1]:8080".to_owned();
        let mut b = a.clone();
        b.run.challenged.hosts = vec!["::1".to_owned()];
        b.findings.retain(|f| f.endpoint != E2);
        let d = run_diff(a, b);
        let f = class_of(&d, CHECK, E2, Some(P));
        assert_eq!(
            (f.class, f.reason),
            (Class::Unevaluated, Some(Reason::Challenged))
        );
        assert_eq!(d.counts.findings.gone, 0);
    }

    /// th-3kjdw9: clean rows for a check that neither run's check set holds
    /// are not evaluations of it. The seal refuses them; a diff of unsealed
    /// baselines does not call the finding gone.
    #[test]
    fn a_check_in_neither_check_set_is_not_compared() {
        let drop_check = |b: &mut RunBaseline| b.run.checks.retain(|c| c != CHECK);
        let mut earlier = a();
        drop_check(&mut earlier);
        let mut b = earlier.clone();
        b.findings.retain(|f| f.point.as_deref() != Some(Q));
        let d = compare(&earlier, &b, 1000);
        let f = class_of(&d, CHECK, E1, Some(Q));
        assert_eq!(
            (f.class, f.reason),
            (Class::Unevaluated, Some(Reason::CheckSetChanged))
        );
        assert_eq!(d.counts.findings.gone, 0);
        let e = b
            .seal(&Redactor::standard(), &Limits::DEFAULT)
            .expect_err("a row outside the check set");
        let e = e.to_string();
        assert!(e.contains("$.endpoints[0].points[0].checks["), "{e}");
        assert!(e.contains("not in $.run.checks"), "{e}");
    }

    #[test]
    fn an_endpoint_row_outside_the_check_set_is_refused_too() {
        let mut b = a();
        b.endpoints[0].checks = vec!["lab.endpoint".to_owned()];
        let e = b
            .clone()
            .seal(&Redactor::standard(), &Limits::DEFAULT)
            .expect_err("an endpoint row outside the check set");
        assert!(e.to_string().contains("$.endpoints[0].checks[0]"), "{e}");
        b.endpoints[0].unfinished = vec!["lab.endpoint".to_owned()];
        b.endpoints[0].checks.clear();
        let e = b
            .seal(&Redactor::standard(), &Limits::DEFAULT)
            .expect_err("an unfinished row outside the check set");
        assert!(
            e.to_string().contains("$.endpoints[0].unfinished[0]"),
            "{e}"
        );
    }

    #[test]
    fn an_endpoint_finding_is_gone_only_when_both_check_sets_hold_its_check() {
        const WHOLE: &str = "lab.whole";
        let with = |b: &mut RunBaseline, set: bool| {
            b.endpoints[0].checks = vec![WHOLE.to_owned()];
            if set {
                b.run.checks.push(WHOLE.to_owned());
            }
        };
        let mut a = a();
        with(&mut a, true);
        a.findings.push(finding(WHOLE, E1, None));
        let mut b = a.clone();
        b.findings.retain(|f| f.check != WHOLE);
        let d = run_diff(a.clone(), b.clone());
        assert_eq!(class_of(&d, WHOLE, E1, None).class, Class::Gone);
        // Partial check sets: the rows seal, nothing is gone.
        // Partial (`true`) or unknown (absent: a file of an older teapot).
        let not_whole = [Some(true), None];
        let pairs = not_whole
            .iter()
            .flat_map(|&p| [(p, Some(false)), (Some(false), p), (p, p)]);
        for (pa, pb) in pairs {
            let (mut a, mut b) = (a.clone(), b.clone());
            a.run.checks_partial = pa;
            b.run.checks_partial = pb;
            let d = run_diff(a, b);
            let f = class_of(&d, WHOLE, E1, None);
            assert_eq!(
                (f.class, f.reason),
                (Class::Unevaluated, Some(Reason::CheckSetUnknown)),
                "{pa:?} {pb:?}"
            );
            assert_eq!(d.counts.findings.gone, 0);
            assert!(d.differences.contains(&Difference::CheckSet));
        }
    }

    #[test]
    fn a_partial_check_set_seals_rows_outside_it_and_marks_nothing_gone() {
        let mut a = a();
        a.run.checks = vec![OTHER.to_owned()];
        a.run.checks_partial = Some(true);
        let mut b = a.clone();
        b.findings.clear();
        let d = run_diff(a, b);
        assert_eq!(d.counts.findings.gone, 0);
        assert!(
            d.findings
                .iter()
                .all(|f| f.reason == Some(Reason::CheckSetUnknown))
        );
        assert_eq!(d.status, Status::Incomparable);
        assert_eq!(d.differences, [Difference::CheckSet]);
    }

    /// th-2ch40b: a file written before teapot recorded the whole check set
    /// has no `checks_partial`. It is read as partial, not refused: its
    /// evidence for checks outside `run.checks` stands, it keeps its bytes
    /// and digest through read, seal and export, and none of its findings
    /// is ever gone.
    #[test]
    fn a_file_older_than_the_check_set_record_reads_as_partial_and_keeps_its_bytes() {
        use crate::run_baseline::read;
        // As an older build saved a scan of more checks than it listed:
        // CHECK ran and is in the rows, but not in `run.checks`.
        let mut old = a();
        old.run.checks = vec![OTHER.to_owned()];
        old.run.checks_partial = None;
        let bytes = sealed_bytes(old.clone());
        let text = String::from_utf8(bytes.clone()).expect("utf-8");
        assert!(!text.contains("checks_partial"), "{text}");
        let back = read(&bytes, &Limits::DEFAULT).expect("reads");
        assert_eq!(back.run.checks_partial, None);
        assert!(!back.run.checks_whole());
        let again = sealed(back);
        assert_eq!(again.bytes(), bytes.as_slice(), "the same bytes");
        assert_eq!(
            again.baseline().digest,
            sealed(old.clone()).baseline().digest
        );
        // Against a newer run with the whole set: unknown, never gone.
        let mut b = a();
        b.findings.clear();
        let d = run_diff(old, b);
        assert_eq!(d.counts.findings.gone, 0);
        assert!(
            d.findings
                .iter()
                .all(|f| (f.class, f.reason) == (Class::Unevaluated, Some(Reason::CheckSetUnknown))),
            "{d:#?}"
        );
        assert!(d.differences.contains(&Difference::CheckSet));
        // `null` is not a third spelling of unknown.
        let null = text.replacen(
            r#""checks":["lab.other"]"#,
            r#""checks":["lab.other"],"checks_partial":null"#,
            1,
        );
        assert_ne!(null, text);
        read(null.as_bytes(), &Limits::DEFAULT).expect_err("null is refused");
    }

    #[test]
    fn a_new_file_writes_its_check_set_flag_and_a_whole_set_still_refuses_rows_outside_it() {
        let text = String::from_utf8(sealed_bytes(a())).expect("utf-8");
        assert!(text.contains(r#""checks_partial":false"#), "{text}");
        let mut partial = a();
        partial.run.checks_partial = Some(true);
        let text = String::from_utf8(sealed_bytes(partial)).expect("utf-8");
        assert!(text.contains(r#""checks_partial":true"#), "{text}");
        let mut b = a();
        b.run.checks = vec![OTHER.to_owned()];
        let e = b
            .seal(&Redactor::standard(), &Limits::DEFAULT)
            .expect_err("a whole set refuses a row outside it");
        assert!(e.to_string().contains("not in $.run.checks"), "{e}");
    }

    /// th-fsdlg1: every item is counted, and only the listed ones are made.
    #[test]
    fn a_large_diff_counts_every_item_and_makes_only_the_listed_ones() {
        const ENDPOINTS: usize = 400;
        const POINTS: usize = 1000;
        const SHOWN: usize = 50;
        let template = format!("/{}", "t".repeat(4095));
        let endpoints = (0..ENDPOINTS)
            .map(|i| Endpoint {
                key: format!("s1-{i:032x}"),
                method: "GET".to_owned(),
                origin: "http://127.0.0.1:8080".to_owned(),
                template: template.clone(),
                checks: Vec::new(),
                unfinished: Vec::new(),
                points: (0..POINTS)
                    .map(|j| point(&format!("p1:query:p{j:04}"), &[CHECK], &[]))
                    .collect(),
            })
            .collect();
        let a = baseline("a", endpoints, Vec::new());
        let mut b = a.clone();
        // Half the endpoints' points get other IDs: those are new in B, and
        // A's are unevaluated.
        for e in b.endpoints.iter_mut().skip(1).step_by(2) {
            for p in &mut e.points {
                p.id = p.id.replace(":p", ":r");
            }
        }
        let _ = probe::take();
        let d = compare(&a, &b, SHOWN);
        let (made, peak) = probe::take();
        let half = (ENDPOINTS / 2 * POINTS) as u64;
        assert_eq!(
            d.counts.points,
            Counts {
                new: half,
                gone: 0,
                unchanged: half,
                unevaluated: half,
            }
        );
        assert_eq!(d.counts.endpoints.unchanged, ENDPOINTS as u64);
        assert_eq!(d.omitted.points, 3 * half - SHOWN as u64);
        assert_eq!(d.points.len(), SHOWN);
        assert!(made <= 2 * SHOWN, "made {made}");
        assert!(peak <= SHOWN + 1, "held {peak}");
        // The first listed are the least new points, in identity order.
        assert!(d.points.iter().all(|p| p.class == Class::New));
        assert_eq!(d.points[0].endpoint, format!("s1-{:032x}", 1));
        assert_eq!(d.points[0].point, "p1:query:r0000");
        assert!(
            d.points
                .windows(2)
                .all(|w| (&w[0].endpoint, &w[0].point) < (&w[1].endpoint, &w[1].point))
        );
    }
}
