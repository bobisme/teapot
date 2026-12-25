//! The leads engine (plan 9.6).
//!
//! It takes leads from per-flow Lua rules
//! (`t.lead`, bn-3jf5) and cross-flow rules (`cross`), merges by rule,
//! shape and point, ranks with `teapot_core::leads`, re-ranks when
//! `endpoint_tests` change, applies dismissals, and promotes a lead to the
//! findings recorder (`crate::findings`) with the note and its evidence.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | merge, rank, dismiss, promote | bn-2l53 |
//! | `cross.rs` | cross-flow rules in the engine | bn-mnn6 |
//! | `oauth.rs` | OAuth and `OpenID` Connect flows, recognised passively | bn-33mr9 |
//!
//! # From a `LeadOut` to a stored lead
//!
//! A lead rule returns a [`teapot_lua::api::lead::LeadOut`] (title, detail,
//! point, follow-up) per in-scope flow. [`new_lead`] turns one, with the
//! endpoint and the rule's id, weight and source, into a
//! `teapot_store::leads::NewLead`: it redacts the title, the endpoint host
//! and template, and the detail (wrapped as `{"text": ...}` by
//! `LeadOut::detail_json`) through the same `clean::Cleaner` the findings
//! recorder uses, so no lead row holds a credential value. The point is kept
//! as `<class>:<name>` (its id and its display JSON); the follow-up is a
//! `teapot ...` line that `t.lead` has already shell-quoted. The store
//! merges by the lead key (rule, shape key, point id): the same lead on the
//! same endpoint and point is one row with a higher `seen`, never a
//! duplicate.
//!
//! # Rank, and re-rank
//!
//! Each lead's `leads.rank` is `teapot_core::leads::rank` of its weight, how
//! many endpoints its rule has leads on, and whether its endpoint has been
//! tested ([`teapot_store::findings::last_tested`]). [`Leads::raise`]
//! re-ranks the rules it touched (a new endpoint changes the rule's
//! rarity); [`Leads::rerank`] re-ranks every open lead and is called when
//! `endpoint_tests` change (a scan, fuzz, race or minimise ends): "scanning
//! an endpoint lowers its leads".
//!
//! # Dismiss and promote
//!
//! [`Leads::dismiss`] stores a dismissal in one of the three scopes
//! (`lead`, `endpoint`, `rule`) and hides the open leads it covers; a
//! dismissal outlives the lead, so a lead raised again stays hidden, and a
//! second dismiss of the same scope is a no-op (idempotent).
//! [`Leads::promote`] turns a lead into a finding: it builds a `lead`-source
//! finding from the lead (the rule as the check id, the lead's title,
//! detail, point and flows as evidence) and writes it with the person's
//! note through `teapot_store::leads::promote`, atomically with marking the
//! lead `promoted`. The finding merges by its fingerprint, so promoting the
//! same lead twice is one finding.
//!
//! The promoted finding's **source** is `lead`, its **confidence**
//! [`PROMOTED_CONFIDENCE`] (`tentative`: a person chose to track a hint, not
//! a proven bug), and its **severity** [`PROMOTED_SEVERITY`] (`info`: a lead
//! carries a weight, not a severity; the person's note carries the
//! judgement, and the finding can be re-graded later). The endpoint's scheme
//! is not kept on a lead row, so it is read from the lead's evidence: the
//! scheme of its lowest-id linked flow. Only a lead with no flow left falls
//! back to the port (`http` on 80, `https` otherwise). After the write the
//! recorder's open counts are
//! refreshed and an `EngineEvent::FindingRecorded` is published, so the TUI
//! header stays right.
//!
//! # The cap
//!
//! At most [`MAX_LEADS`] open leads are kept. Past the cap a *new* distinct
//! lead is dropped (counted as `capped`); a merge of an existing lead always
//! applies, so a kept lead never stops gaining `seen`. A closed lead that
//! would open again counts as a new one: at the cap it stays closed
//! ([`store::opens_again`]). The store keeps no
//! lead delete, so the cap is a stop on growth, not an eviction; ranking and
//! paging keep the list usable below it.
//!
//! Owner: bn-2l53. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

use std::collections::{HashMap, HashSet};

use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, PointRef, Severity,
};
use teapot_core::flow::FlowId;
use teapot_lua::api::lead::{LeadOut, LeadPoint};
use teapot_store::annotate::Connection;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobStore;
use teapot_store::budget::{CaptureHandle, GcError};
use teapot_store::findings::{self as sfindings, MAX_ENDPOINT_TEXT, MAX_JSON, MAX_TITLE};
use teapot_store::leads::{self as store, Dismissal, LeadRow, NewLead};
use time::OffsetDateTime;

use crate::capture::bus::{EngineEvent, EventBus};
use crate::clock::SharedClock;
use crate::findings::Recorder;
use crate::findings::clean::Cleaner;

pub mod cross;
pub mod oauth;
pub mod progress;
mod unended;

pub use teapot_core::findings::{DismissScope, LeadSource};

/// The most open leads kept (module docs, "The cap").
pub const MAX_LEADS: usize = 1_000;

/// bn-2nmj: flows one lead-mark event names at most; a change that touches
/// more leaves the rest (the oldest) to the next read of the rows.
pub const MAX_MARK_FLOWS: usize = 1_000;

/// The confidence of a finding made by promoting a lead: a person chose to
/// track a hint, not a proven bug.
pub const PROMOTED_CONFIDENCE: Confidence = Confidence::Tentative;

/// The severity of a finding made by promoting a lead: a lead carries a
/// weight, not a severity, and the person's note carries the judgement.
pub const PROMOTED_SEVERITY: Severity = Severity::Info;

/// The most bytes of a lead point name kept in its id and display JSON.
const MAX_POINT_NAME: usize = 256;

/// What a leads operation refused. No variant holds a value from a flow.
#[derive(Debug, thiserror::Error)]
pub enum LeadsError {
    /// No lead has this id.
    #[error("no lead {0}")]
    NotFound(i64),
    /// Capture is off: the writer is not running.
    #[error("the store writer is not running")]
    WriterGone,
    /// The writer is busy or did not answer in time.
    #[error("the store writer did not take the lead in time")]
    WriterBusy,
    /// The store refused or failed (its message names a field or a SQLite
    /// condition, never a value).
    #[error("the lead store failed: {0}")]
    Store(String),
}

impl LeadsError {
    /// A short word for the error, for `reason` fields and logs.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "not-found",
            Self::WriterGone => "writer-gone",
            Self::WriterBusy => "writer-busy",
            Self::Store(_) => "store",
        }
    }
}

impl From<store::LeadError> for LeadsError {
    fn from(e: store::LeadError) -> Self {
        match e {
            store::LeadError::NotFound(id) => Self::NotFound(id),
            other => Self::Store(other.to_string()),
        }
    }
}

fn writer_error(e: &GcError) -> LeadsError {
    match e {
        GcError::WriterGone => LeadsError::WriterGone,
        GcError::Busy | GcError::Timeout => LeadsError::WriterBusy,
        GcError::Blob(_) => LeadsError::Store("the writer failed".to_owned()),
    }
}

/// The rule and endpoint a lead comes from: the fixed context [`new_lead`]
/// needs beside each `LeadOut`.
#[derive(Debug, Clone, Copy)]
pub struct LeadOrigin<'a> {
    /// The endpoint the flow is on.
    pub endpoint: &'a Endpoint,
    /// The rule's id (`lead.reflection`, `cross.session-diff`).
    pub rule: &'a str,
    /// The rule's weight, 1 to 10.
    pub weight: u8,
    /// What raised it (`lua` or `cross`).
    pub source: LeadSource,
}

/// One rule's leads raised on one flow (what the passive follower hands the
/// engine per in-scope flow and rule).
#[derive(Debug, Clone, Copy)]
pub struct RaiseInput<'a> {
    /// The rule and endpoint the leads came from.
    pub origin: LeadOrigin<'a>,
    /// The leads the rule returned for this flow.
    pub leads: &'a [LeadOut],
    /// The flows the leads were raised on (their evidence).
    pub flows: &'a [FlowId],
}

/// What [`Leads::raise`] did.
#[derive(Debug, Clone, Default)]
pub struct RaiseOutcome {
    /// Each lead the store raised or merged, in input order.
    pub raised: Vec<store::Raised>,
    /// New distinct leads dropped, and closed ones left closed, because the
    /// cap ([`MAX_LEADS`]) was full.
    pub capped: usize,
}

/// The leads engine. Cheap to share (`Arc<Leads>`); one per engine.
pub struct Leads {
    capture: CaptureHandle,
    clock: SharedClock,
    bus: EventBus,
    recorder: std::sync::Arc<Recorder>,
    cleaner: Cleaner,
}

impl std::fmt::Debug for Leads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leads").finish_non_exhaustive()
    }
}

/// The point a lead stores: its id and display JSON are `<class>:<name>`,
/// redacted (a name is not a credential, but it may echo a page).
fn lead_point(cleaner: &Cleaner, p: &LeadPoint) -> PointRef {
    let (name, _) = cleaner.text(&p.name, MAX_POINT_NAME);
    PointRef {
        id: format!("{}:{name}", p.class.as_str()),
        point: serde_json::json!({ "class": p.class.as_str(), "name": name }),
    }
}

/// Turns one `LeadOut` from `origin` into a stored lead, redacted (module
/// docs, "From a `LeadOut` to a stored lead").
///
/// `flows` are the flows the lead was raised on (its evidence and the Flows
/// view marker); `at` is the engine clock's time.
#[must_use]
pub fn new_lead(
    cleaner: &Cleaner,
    origin: &LeadOrigin<'_>,
    out: &LeadOut,
    flows: Vec<FlowId>,
    at: OffsetDateTime,
) -> NewLead {
    let endpoint = origin.endpoint;
    let (title, _) = cleaner.text(&out.title, MAX_TITLE);
    let title = title.replace(['\n', '\r'], " ");
    let title = if title.trim().is_empty() {
        origin.rule.to_owned()
    } else {
        title
    };
    let (host, _) = cleaner.text(&endpoint.host, MAX_ENDPOINT_TEXT);
    let (template, _) = cleaner.text(&endpoint.template, MAX_ENDPOINT_TEXT);
    let (detail, _) = cleaner.object(&out.detail_json(), MAX_JSON);
    NewLead {
        rule: origin.rule.to_owned(),
        shape_key: endpoint.shape_key.clone(),
        host,
        port: endpoint.port,
        method: endpoint.method.clone(),
        template,
        point: out.point.as_ref().map(|p| lead_point(cleaner, p)),
        title,
        detail,
        weight: origin.weight,
        follow_up: out.follow_up.clone(),
        source: origin.source,
        flows,
        at,
    }
}

/// Open leads, past which a new distinct lead is dropped.
fn open_lead_count(conn: &teapot_store::annotate::Connection) -> Result<usize, store::LeadError> {
    let n: i64 = conn.query_row("SELECT count(*) FROM leads WHERE state = 'open'", [], |r| {
        r.get(0)
    })?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

/// Re-ranks `leads` (all of them, or all of one rule), reading how recently
/// each endpoint was tested and counting each rule's endpoints among these
/// rows. Returns how many ranks were written.
fn rerank_leads(
    conn: &mut teapot_store::annotate::Connection,
    leads: &[LeadRow],
) -> Result<usize, store::LeadError> {
    if leads.is_empty() {
        return Ok(0);
    }
    let mut endpoints: HashMap<&str, HashSet<&str>> = HashMap::new();
    for l in leads {
        endpoints
            .entry(l.rule.as_str())
            .or_default()
            .insert(l.shape_key.as_str());
    }
    let mut tested: HashMap<&str, bool> = HashMap::new();
    let mut ranks: Vec<(i64, f64)> = Vec::with_capacity(leads.len());
    for l in leads {
        let is_tested = if let Some(&t) = tested.get(l.shape_key.as_str()) {
            t
        } else {
            let t = sfindings::last_tested(conn, &l.shape_key, &[])?.is_some();
            tested.insert(l.shape_key.as_str(), t);
            t
        };
        let n = u64::try_from(endpoints[l.rule.as_str()].len()).unwrap_or(u64::MAX);
        ranks.push((l.id, teapot_core::leads::rank(l.weight, n, is_tested)));
    }
    store::set_ranks(conn, &ranks)
}

/// Every open lead, newest-ranked first, up to [`MAX_LEADS`].
fn open_leads(conn: &teapot_store::annotate::Connection) -> Result<Vec<LeadRow>, store::LeadError> {
    Ok(store::list(
        conn,
        &store::LeadQuery {
            states: &[teapot_core::findings::LeadState::Open],
            limit: MAX_LEADS,
            ..store::LeadQuery::default()
        },
    )?)
}

/// Raises `news` on `conn` (module docs, "The cap"): merges each by its key,
/// drops one that would be newly open past [`MAX_LEADS`], and re-ranks every open
/// lead of each rule in `rules`. Adds to `marked` the flows whose lead mark
/// changed (bn-2nmj), also when it fails part way (each raise commits on
/// its own), for the caller to publish. bn-3907: `api diff` raises its
/// built rows through this too.
///
/// # Errors
///
/// [`store::LeadError`].
pub(crate) fn raise_rows(
    conn: &mut teapot_store::annotate::Connection,
    news: &[NewLead],
    rules: &[&str],
    marked: &mut Vec<FlowId>,
) -> Result<RaiseOutcome, store::LeadError> {
    let mut open = open_lead_count(conn)?;
    let mut out = RaiseOutcome::default();
    // bn-2nmj: flows newly linked to a lead that is open.
    for nl in news {
        let existing = store::get_by_key(conn, &nl.key())?;
        let opens = match &existing {
            Some(row) => store::opens_again(conn, row)?,
            None => true,
        };
        if opens && open >= MAX_LEADS {
            out.capped += 1;
            continue;
        }
        let linked_before = match &existing {
            Some(row) => store::flows_of(conn, row.id)?,
            None => Vec::new(),
        };
        let raised = store::raise(conn, nl)?;
        let was_open = existing
            .as_ref()
            .is_some_and(|lead| lead.state == teapot_core::findings::LeadState::Open);
        if !was_open && raised.state == teapot_core::findings::LeadState::Open {
            open += 1;
            // Those of a lead that opens again get their mark back.
            marked.extend(linked_before.iter().copied());
        }
        if existing
            .as_ref()
            .is_some_and(|lead| lead.state == teapot_core::findings::LeadState::Open)
            && raised.state != teapot_core::findings::LeadState::Open
        {
            marked.extend(linked_before.iter().copied());
        }
        if raised.state == teapot_core::findings::LeadState::Open && raised.flows_linked > 0 {
            let start = marked.len();
            marked.extend(
                nl.flows
                    .iter()
                    .copied()
                    .filter(|f| !linked_before.contains(f)),
            );
            let linked_after = store::flows_of(conn, raised.id)?;
            marked.truncate(start);
            marked.extend(
                linked_after
                    .into_iter()
                    .filter(|f| !linked_before.contains(f)),
            );
        }
        out.raised.push(raised);
    }
    // The rule's rarity changed if a new endpoint appeared; re-rank every
    // open lead of the rule.
    for rule in rules {
        let rule_leads = store::list(
            conn,
            &store::LeadQuery {
                states: &[teapot_core::findings::LeadState::Open],
                rule: Some(rule),
                limit: MAX_LEADS,
                ..store::LeadQuery::default()
            },
        )?;
        rerank_leads(conn, &rule_leads)?;
    }
    Ok(out)
}

/// What became of one lead of [`Leads::raise_discovered_async`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredLead {
    /// The lead's row id.
    pub id: i64,
    /// This call made the row.
    pub new: bool,
    /// Its state now (a dismissed lead stays dismissed).
    pub state: teapot_core::findings::LeadState,
    /// Times raised, this one included.
    pub seen: u64,
}

/// bn-1m2s: raises `news` as [`raise_rows`] does, then gives each lead that
/// was kept the evidence of `news` in place of what it had (a repeated run,
/// or the same name found again, leaves the latest job's flows and detail,
/// never a second lead). `None` is a lead the cap dropped.
fn raise_discovered_rows(
    conn: &mut teapot_store::annotate::Connection,
    news: &[NewLead],
    marked: &mut Vec<FlowId>,
) -> Result<Vec<Option<DiscoveredLead>>, store::LeadError> {
    let outcome = raise_rows(conn, news, &teapot_core::leads::params::KINDS, marked)?;
    let mut out = Vec::with_capacity(news.len());
    for nl in news {
        let key = nl.key();
        let Some(row) = store::get_by_key(conn, &key)? else {
            out.push(None);
            continue;
        };
        let before = store::replace_evidence(conn, row.id, &nl.detail, &nl.flows)?;
        if row.state == teapot_core::findings::LeadState::Open {
            marked.extend(before);
            marked.extend(nl.flows.iter().copied());
        }
        let raised = outcome.raised.iter().find(|r| r.key == key);
        out.push(Some(DiscoveredLead {
            id: row.id,
            new: raised.is_some_and(|r| r.new),
            state: row.state,
            seen: raised.map_or(row.seen, |r| r.seen),
        }));
    }
    Ok(out)
}

/// Builds the same writer operation for synchronous and async callers.
fn raise_job(
    news: Vec<NewLead>,
    rule: String,
    bus: EventBus,
) -> impl FnOnce(
    &mut teapot_store::annotate::Connection,
    Option<&mut teapot_store::blob::BlobStore>,
    &teapot_store::backup::GcGate,
    u32,
) -> teapot_store::writer::WriterJobOutcome<Result<RaiseOutcome, store::LeadError>>
+ Send
+ 'static {
    move |conn, _, _, _| {
        let mut marked: Vec<FlowId> = Vec::new();
        let result = raise_rows(conn, &news, &[rule.as_str()], &mut marked);
        Leads::publish_lead_flows(&bus, marked.clone());
        teapot_store::writer::WriterJobOutcome::changed(result, marked)
    }
}

impl Leads {
    /// A leads engine writing through `capture`, stamping rows with `clock`,
    /// announcing on `bus`, and refreshing `recorder`'s counts on a promote.
    #[must_use]
    pub fn new(
        capture: CaptureHandle,
        clock: SharedClock,
        bus: EventBus,
        recorder: std::sync::Arc<Recorder>,
    ) -> Self {
        Self {
            capture,
            clock,
            bus,
            recorder,
            cleaner: Cleaner::standard(),
        }
    }

    /// Raises the leads of one rule on one flow (module docs): builds the
    /// rows, merges each by its key, applies the cap, and re-ranks the rule.
    ///
    /// # Errors
    ///
    /// [`LeadsError`]; nothing is written on an error.
    pub fn raise(&self, input: &RaiseInput<'_>) -> Result<RaiseOutcome, LeadsError> {
        if input.leads.is_empty() {
            return Ok(RaiseOutcome::default());
        }
        let at = self.clock.now_utc();
        let flows = input.flows.to_vec();
        let news: Vec<NewLead> = input
            .leads
            .iter()
            .map(|o| new_lead(&self.cleaner, &input.origin, o, flows.clone(), at))
            .collect();
        let rule = input.origin.rule.to_owned();
        let outcome = self
            .capture
            .run_on_writer(raise_job(news, rule, self.bus.clone()))
            .map_err(|e| writer_error(&e))??;
        tracing::debug!(
            rule = %input.origin.rule,
            raised = outcome.raised.len(),
            capped = outcome.capped,
            "leads raised"
        );
        Ok(outcome)
    }

    /// Async variant for runtime callers.
    ///
    /// # Errors
    ///
    /// Returns an error when the write fails or the writer is unavailable.
    pub async fn raise_async(
        &self,
        cx: &asupersync::Cx,
        input: &RaiseInput<'_>,
    ) -> Result<RaiseOutcome, LeadsError> {
        if input.leads.is_empty() {
            return Ok(RaiseOutcome::default());
        }
        let at = self.clock.now_utc();
        let flows = input.flows.to_vec();
        let news: Vec<NewLead> = input
            .leads
            .iter()
            .map(|o| new_lead(&self.cleaner, &input.origin, o, flows.clone(), at))
            .collect();
        let rule = input.origin.rule.to_owned();
        let outcome = crate::capture::writer_wait(
            cx,
            self.capture
                .run_on_writer_async(raise_job(news, rule, self.bus.clone())),
        )
        .await
        .map_err(|e| writer_error(&e))??;
        tracing::debug!(
            rule = %input.origin.rule,
            raised = outcome.raised.len(),
            capped = outcome.capped,
            "leads raised"
        );
        Ok(outcome)
    }

    /// bn-1m2s: raises the leads of a `params discover` run: one for each
    /// stable (endpoint shape, point, name), merged when it is there
    /// already, its evidence the latest run's. Returns one entry for each of
    /// `news`, `None` for a lead the cap dropped.
    ///
    /// # Errors
    ///
    /// [`LeadsError`] when the write fails or the writer is unavailable.
    pub async fn raise_discovered_async(
        &self,
        cx: &asupersync::Cx,
        news: Vec<NewLead>,
    ) -> Result<Vec<Option<DiscoveredLead>>, LeadsError> {
        if news.is_empty() {
            return Ok(Vec::new());
        }
        let bus = self.bus.clone();
        let result = crate::capture::writer_wait(
            cx,
            self.capture.run_on_writer_async(move |conn, _, _, _| {
                let mut marked: Vec<FlowId> = Vec::new();
                let result = raise_discovered_rows(conn, &news, &mut marked);
                Self::publish_lead_flows(&bus, marked.clone());
                teapot_store::writer::WriterJobOutcome::changed(result, marked)
            }),
        )
        .await
        .map_err(|e| writer_error(&e))??;
        Ok(result)
    }

    /// bn-2nmj: tells the bus the lead mark of `flows` may have changed (the
    /// tail turns it into `lead` items). At most [`MAX_MARK_FLOWS`] go, the
    /// newest flows first; the rest are counted in a debug line and left to
    /// the next read of the rows. Call it after the write committed.
    pub(crate) fn publish_lead_flows(bus: &EventBus, mut flows: Vec<FlowId>) {
        flows.sort_unstable_by(|a, b| b.cmp(a));
        flows.dedup();
        if flows.len() > MAX_MARK_FLOWS {
            tracing::debug!(
                left_out = flows.len() - MAX_MARK_FLOWS,
                "lead mark change: flows left to the next read"
            );
            flows.truncate(MAX_MARK_FLOWS);
        }
        if !flows.is_empty() {
            bus.publish_engine(EngineEvent::LeadFlows { flows });
        }
    }

    /// Re-ranks every open lead. Call it when `endpoint_tests` change (a
    /// scan, fuzz, race or minimise ends), so a tested endpoint's leads
    /// fall. Returns how many ranks were written.
    ///
    /// # Errors
    ///
    /// [`LeadsError`].
    pub fn rerank(&self) -> Result<usize, LeadsError> {
        let n = self
            .capture
            .run_on_writer(move |conn, _, _, _| {
                let result = (|| -> Result<usize, store::LeadError> {
                    let leads = open_leads(conn)?;
                    rerank_leads(conn, &leads)
                })();
                teapot_store::writer::WriterJobOutcome::no_flow_change(result)
            })
            .map_err(|e| writer_error(&e))??;
        Ok(n)
    }

    /// Dismisses lead `id` in `scope` with `reason`, hiding the open leads
    /// the dismissal covers. Idempotent: a second dismiss of the same scope
    /// hides nothing new.
    ///
    /// # Errors
    ///
    /// [`LeadsError::NotFound`] when there is no such lead; other
    /// [`LeadsError`].
    pub fn dismiss(
        &self,
        id: i64,
        scope: DismissScope,
        reason: impl Into<String>,
    ) -> Result<store::Dismissed, LeadsError> {
        self.capture
            .run_on_writer(self.dismiss_job(id, scope, reason.into()))
            .map_err(|e| writer_error(&e))?
            .map_err(Into::into)
    }

    pub(crate) async fn dismiss_async(
        &self,
        cx: &asupersync::Cx,
        id: i64,
        scope: DismissScope,
        reason: String,
    ) -> Result<store::Dismissed, LeadsError> {
        crate::capture::writer_wait(
            cx,
            self.capture
                .run_on_writer_async(self.dismiss_job(id, scope, reason)),
        )
        .await
        .map_err(|e| writer_error(&e))?
        .map_err(Into::into)
    }

    fn dismiss_job(
        &self,
        id: i64,
        scope: DismissScope,
        reason: String,
    ) -> impl FnOnce(
        &mut Connection,
        Option<&mut BlobStore>,
        &GcGate,
        u32,
    ) -> teapot_store::writer::WriterJobOutcome<
        Result<store::Dismissed, store::LeadError>,
    > + Send
    + 'static {
        let at = self.clock.now_utc();
        let bus = self.bus.clone();
        move |conn, _, _, _| {
            let mut flows = Vec::new();
            let result = (|| {
                let lead = store::get(conn, id)?.ok_or(store::LeadError::NotFound(id))?;
                let dismissal = Dismissal::of_lead(&lead, scope, reason, at);
                // The flows of the leads hidden by this dismissal can lose their mark.
                let before = open_leads(conn)?;
                let before_flows: Vec<_> = before
                    .iter()
                    .map(|lead| store::flows_of(conn, lead.id).map(|flows| (lead.id, flows)))
                    .collect::<Result<_, _>>()?;
                let done = store::dismiss(conn, &dismissal)?;
                if done.hidden > 0 {
                    // Preserve all candidates if a later read fails after commit.
                    flows = before_flows
                        .iter()
                        .flat_map(|(_, flows)| flows.iter().copied())
                        .collect();
                    let after: Vec<i64> = open_leads(conn)?.iter().map(|l| l.id).collect();
                    flows = before_flows
                        .into_iter()
                        .filter(|(id, _)| !after.contains(id))
                        .flat_map(|(_, flows)| flows)
                        .collect();
                }
                Ok(done)
            })();
            Self::publish_lead_flows(&bus, flows.clone());
            teapot_store::writer::WriterJobOutcome::changed(result, flows)
        }
    }

    /// Promotes lead `id` to a finding with `note` (module docs). The
    /// finding merges by its fingerprint, so promoting twice is one finding.
    ///
    /// # Errors
    ///
    /// [`LeadsError::NotFound`] when there is no such lead; other
    /// [`LeadsError`].
    pub fn promote(&self, id: i64, note: Option<&str>) -> Result<store::Promoted, LeadsError> {
        self.capture
            .run_on_writer(self.promote_job(id, note.map(ToOwned::to_owned)))
            .map_err(|e| writer_error(&e))?
            .map_err(Into::into)
    }

    pub(crate) async fn promote_async(
        &self,
        cx: &asupersync::Cx,
        id: i64,
        note: Option<String>,
    ) -> Result<store::Promoted, LeadsError> {
        crate::capture::writer_wait(
            cx,
            self.capture.run_on_writer_async(self.promote_job(id, note)),
        )
        .await
        .map_err(|e| writer_error(&e))?
        .map_err(Into::into)
    }

    fn promote_job(
        &self,
        id: i64,
        note: Option<String>,
    ) -> impl FnOnce(
        &mut Connection,
        Option<&mut BlobStore>,
        &GcGate,
        u32,
    ) -> teapot_store::writer::WriterJobOutcome<
        Result<store::Promoted, store::LeadError>,
    > + Send
    + 'static {
        let at = self.clock.now_utc();
        let bus = self.bus.clone();
        let recorder = self.recorder.clone();
        move |conn, _, _, _| {
            let mut changed = Vec::new();
            let result = (|| {
                let lead = store::get(conn, id)?.ok_or(store::LeadError::NotFound(id))?;
                let flows = store::flows_of(conn, id)?;
                let scheme = store::scheme_of(conn, id)?;
                let finding = finding_of_lead(&lead, &flows, scheme);
                let report = sfindings::Report {
                    finding: &finding,
                    job: None,
                    at,
                };
                let promoted = store::promote(conn, id, &report, note.as_deref())?;
                // Promotion also adds finding evidence, even for a non-open lead.
                changed = flows;
                let counts = recorder
                    .refresh_counts_from(conn)
                    .unwrap_or_else(|_| recorder.counts());
                bus.publish_engine(EngineEvent::FindingRecorded {
                    id: promoted.finding.id,
                    new: promoted.finding.new,
                    severity: PROMOTED_SEVERITY,
                    counts,
                });
                tracing::debug!(
                    lead = id,
                    finding = promoted.finding.id,
                    new = promoted.finding.new,
                    "lead promoted"
                );
                Ok(promoted)
            })();
            Self::publish_lead_flows(&bus, changed.clone());
            teapot_store::writer::WriterJobOutcome::changed(result, changed)
        }
    }

    /// Lead `id`, if there is one (reads on the writer).
    ///
    /// # Errors
    ///
    /// [`LeadsError`].
    pub fn get(&self, id: i64) -> Result<Option<LeadRow>, LeadsError> {
        self.capture
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(store::get(conn, id))
            })
            .map_err(|e| writer_error(&e))?
            .map_err(|e| LeadsError::Store(e.to_string()))
    }

    pub(crate) async fn get_async(
        &self,
        cx: &asupersync::Cx,
        id: i64,
    ) -> Result<Option<LeadRow>, LeadsError> {
        crate::capture::writer_wait(
            cx,
            self.capture.run_on_writer_async(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(store::get(conn, id))
            }),
        )
        .await
        .map_err(|e| writer_error(&e))?
        .map_err(|e| LeadsError::Store(e.to_string()))
    }

    /// The leads `query` selects, ranked (reads on the writer).
    ///
    /// # Errors
    ///
    /// [`LeadsError`].
    pub fn list(&self, query: store::LeadQuery<'_>) -> Result<Vec<LeadRow>, LeadsError> {
        let owned = OwnedQuery::from(&query);
        self.capture
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(store::list(
                    conn,
                    &owned.as_query(),
                ))
            })
            .map_err(|e| writer_error(&e))?
            .map_err(|e| LeadsError::Store(e.to_string()))
    }
}

/// An owned copy of a [`store::LeadQuery`], so a read can move into the
/// writer job (the borrowed form cannot cross the closure boundary).
struct OwnedQuery {
    states: Vec<teapot_core::findings::LeadState>,
    rule: Option<String>,
    host: Option<String>,
    shape_key: Option<String>,
    after: Option<store::LeadCursor>,
    limit: usize,
}

impl From<&store::LeadQuery<'_>> for OwnedQuery {
    fn from(q: &store::LeadQuery<'_>) -> Self {
        Self {
            states: q.states.to_vec(),
            rule: q.rule.map(ToOwned::to_owned),
            host: q.host.map(ToOwned::to_owned),
            shape_key: q.shape_key.map(ToOwned::to_owned),
            after: q.after,
            limit: q.limit,
        }
    }
}

impl OwnedQuery {
    fn as_query(&self) -> store::LeadQuery<'_> {
        store::LeadQuery {
            states: &self.states,
            rule: self.rule.as_deref(),
            host: self.host.as_deref(),
            shape_key: self.shape_key.as_deref(),
            after: self.after,
            limit: self.limit,
        }
    }
}

/// The finding a promotion writes: a `lead`-source finding from `lead`, with
/// `flows` as its evidence (module docs, "Dismiss and promote"). The lead's
/// text is already redacted; this only re-shapes it.
///
/// `scheme` is the scheme of the lead's lowest-id linked flow
/// (`teapot_store::leads::scheme_of`). Only when the lead has no flow left
/// is it guessed from the port ([`fallback_scheme`]).
fn finding_of_lead(lead: &LeadRow, flows: &[FlowId], scheme: Option<String>) -> Finding {
    let description = lead
        .detail
        .get("text")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let scheme = scheme.unwrap_or_else(|| fallback_scheme(lead.port).to_owned());
    let endpoint = Endpoint {
        shape_key: lead.shape_key.clone(),
        scheme,
        host: lead.host.clone(),
        port: lead.port,
        method: lead.method.clone(),
        template: lead.template.clone(),
    };
    let evidence = flows
        .iter()
        .map(|&flow| Evidence {
            flow: Some(flow),
            role: EvidenceRole::Evidence,
            note: serde_json::json!({ "from_lead": lead.id }),
        })
        .collect();
    let group_key = crate::findings::group_key(&lead.rule, lead.point.as_ref());
    Finding {
        check_id: lead.rule.clone(),
        severity: PROMOTED_SEVERITY,
        confidence: PROMOTED_CONFIDENCE,
        source: FindingSource::Lead,
        endpoint,
        point: lead.point.clone(),
        title: lead.title.clone(),
        description,
        remediation: String::new(),
        detail: lead.detail.clone(),
        group_key: Some(group_key),
        session: None,
        evidence,
    }
}

/// The scheme of a promoted lead that has no flow left to read it from:
/// `http` on port 80, `https` on any other. A guess, used only then.
const fn fallback_scheme(port: u16) -> &'static str {
    if port == 80 { "http" } else { "https" }
}
