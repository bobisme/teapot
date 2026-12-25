//! The built-in active check `authz.idor` (plan 3.3, 9.3).
//!
//! With `scan start --sessions a,b`, M4's per-flow comparison
//! (`crate::authz::compare_flow_with`) runs inside the scan job, once per
//! planned endpoint: the endpoint's request as captured is sent as its
//! owner (the session the flow was recorded as) and as each other named
//! session, plus once with no credentials (`anon`, the control). A `same`
//! answer of another session is a finding when the control holds, with the
//! flows as evidence. Registered in the check registry (`super::BUILTIN`)
//! as a Rust check (origin `builtin`). Without `--sessions` (or with fewer
//! than two usable sessions) it does not run, and the scan says so in its
//! plan and its advice (notes/m5-plan-fixes.md question 15).
//!
//! # What is sent
//!
//! Only the endpoint's own request (the planned representative, as
//! captured): never another identifier, never a walk of ids. Every credential
//! header is removed and the session sender applies the sending session's
//! own (`crate::authz`, "One send"), so a candidate never carries the
//! owner's credentials. Each send is the scan job's: `JobRef::admit` first,
//! then the session sender, origin `scan`, tags `scan` and `check:authz.idor`;
//! the job's budget, stop and per-host limits apply, and a refused send costs
//! no unit. A state-changing endpoint reaches the check only under the
//! scan's own `--methods all --yes` (the planner skips it otherwise and
//! counts it, as for every check).
//!
//! # Requests (the planner's [`spec`])
//!
//! With `n` usable named sessions (at least 2), per planned endpoint:
//! [`REFERENCES`] (3) answers of the owner, one of each other named session
//! (`n - 1`) and one anonymous: `n + 3` exact when nothing differs; plus at
//! most [`CONFIRMING`] (1) more answer of the owner when a cell is a small
//! `different` (lead, bn-22hg): `n + 4` at most. The scan's own endpoint
//! baseline (`BASELINE_REQUESTS`, 3) comes on top, as for every check, and
//! the planner counts it. So `--sessions alice,bob` costs 5 requests per
//! endpoint, 6 at most, beside the scan's 3.
//!
//! An endpoint whose flow was recorded with no session, or as a session the
//! operator did not name, is skipped before anything is sent
//! ([`skips::NO_OWNER`], [`skips::OWNER_NOT_NAMED`]): the check never picks an
//! owner the flow does not show.
//!
//! # A finding
//!
//! For each named session other than the owner whose cell is `same` (the
//! comparison `authz compare` makes: references masked by the baseline of
//! [`REFERENCES`] answers, ids and clocks by name, a confirming answer on a
//! small difference) or `own-data` (the same once each viewer's identity is
//! masked: that explains the cell, it never clears it, so it is reported as
//! a `same` is, with `detail.reason` `own-data` and `detail.why` saying
//! what is not proven; review cr-uxh733 of bn-28z2; an `own-data` cell
//! that structured owner evidence cleared, reason `owner-evidence`, is no
//! finding and no control: bn-2xgm), and only when a
//! control holds: the anonymous cell, or another named session's, is
//! `denied` or `different` (never `own-data`, never a cell with the reason
//! `other-identity`). A cell whose identity pass was cut
//! (`identity_partial`, review cr-2htawl of bn-28z2) is still a control:
//! the flag is an annotation beside the class, never in its place, so a
//! truncated owner identity never turns a finding off. A cell with the reason
//! `other-identity` (the owner's identity in another session's answer,
//! anonymous too, whatever its class: a `denied` 403 that names the owner)
//! is a finding with or without a control, `detail.reason`
//! `other-identity`; its `detail.control` is null when none holds. A cell
//! flagged `identity_partial` is a finding only when the rules above make
//! it one; a finding whose cell or control is flagged says so
//! (`detail.identity_partial`, and `detail.identity_note` what it means): a
//! flag for review, never a leak claim. Each cell in `detail.cells`
//! carries its `owner` check (bn-2xgm: the evidence's paths and counts, or
//! why there is none), and `detail.owner_gap` says why the finding's own
//! cell has no owner evidence, when the question arose. When the
//! anonymous answer is the same too, the endpoint is public by design and
//! nothing is reported. A challenged, refused or skipped answer is never
//! evidence (`blocked` and `skipped` cells are not `same`). One finding per
//! endpoint shape and session pair: its point is the pair
//! (`sessions:<owner>:<other>`), so the fingerprint (check, shape, point)
//! merges re-scans of one pair and keeps two pairs apart. Confidence:
//! `firm` (the answers were masked by the reference baseline), `tentative`
//! when they could not be (binary bodies). Severity `high`.
//!
//! Evidence: the other session's flow (`evidence`), the owner's reference
//! flows (`baseline`), and the control's flow (`control`), each noted with
//! its session's name. The detail holds names, the class words, statuses,
//! sizes and the similarity: never a credential and never the page's
//! content.
//!
//! # No `detail.verify`
//!
//! There is no honest response rule for this class: the proof is that two
//! sessions got the same answer while a third did not, not a property of one
//! answer (a status or a marker in the page would either prove nothing or
//! put the protected content into the finding). So the finding records no
//! `detail.verify`, and says so in `detail.retest`: `findings repro
//! --verify` then judges the replay against the recorded answer of the other
//! session's flow and answers `reproduces` or `changed`, never `fixed`.
//!
//! # Identities
//!
//! Review cr-uxh733 of bn-28z2: the scan masks each session's identity as
//! `authz compare` does, with the same derivation
//! (`crate::authz::identity::derive`, [`identities_of`]): each named
//! session's declared identity (`sessions set NAME --identity`), then the
//! values derived from what the project already holds (the JWT claims of
//! its tokens, its login macro's literal user-name fields, its stored
//! "who am I" answers). The derivation sends nothing: no "who am I" page is
//! fetched for the scan. It runs once per scan, with its own caps; then
//! each session's identity follows the session (review cr-2htawl of
//! bn-28z2: a send that learns a cookie or logs in again has its tokens
//! read again, and the identity is the union of old and new,
//! `crate::authz::identity::Live`). No value reaches a finding, a result
//! row or a log.
//!
//! # Cells
//!
//! Every cell (owner excluded) is stored in `authz_results` under the scan's
//! job, as `authz compare` stores its own, so `authz matrix` reads a scan's
//! comparisons too.
//!
//! Owner: bn-3twn (M5, notes/m5-layout.md).

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use asupersync::Cx;
use serde_json::{Value, json};
use teapot_api::commands::crawl::ReasonCount;
use teapot_api::commands::scan::{LISTED, ScanPlanned};
use teapot_api::registry::{Advice, AdviceLevel, CommandError};
use teapot_core::findings::{
    Confidence, Evidence, EvidenceRole, FindingSource, PointRef, Severity, TestKind,
};
use teapot_core::flow::{FlowId, Origin};
use teapot_core::scan::{CheckSpec, Payloads, Target as PlanTarget};
use teapot_core::session::{SessionRef, SessionState};
use teapot_lua::api::check::{CheckKind, CheckReg, Profile};
use teapot_lua::ops::JobId;
use teapot_store::config::Config;
use teapot_store::config::authz::Authz;

use crate::authz::identity::Live;
use crate::authz::{Cell, CompareEnv, FlowOutcome, Sending, StoreSink, Target, compare_flow_with};
use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport};
use crate::jobs::backend_refusals::is_backend_refusal;
use crate::lua::ops::check::{ActiveOutcome, ActiveRun};
use crate::replay::Message;
use crate::scan::run::ScanCheck;
use crate::upstream::connector::RefusedFor;

/// The check's id (`teapot_lua::api::check::BUILT_IN`).
pub const ID: &str = "authz.idor";

/// Answers of the owner taken before any other session
/// (`baseline::RECOMMENDED_SAMPLES`; lead, bn-bwr2 and bn-22hg).
pub const REFERENCES: u32 = 3;

/// At most this many more answers of the owner per endpoint: the
/// confirming sample of a small `different` (lead, bn-22hg).
pub const CONFIRMING: u32 = 1;

/// Most sessions `--sessions` takes.
pub const MAX_SESSIONS: usize = 16;

/// Why the check did not run (the scan's plan) or skipped an endpoint (its
/// progress): stable kebab-case words.
pub mod skips {
    /// No `--sessions`: nothing to compare (a plan skip).
    pub const NO_SESSIONS: &str = "authz-no-sessions";
    /// Fewer than two usable sessions named (a plan skip).
    pub const ONE_SESSION: &str = "authz-one-session";
    /// The endpoint's flow was recorded with no session: no owner.
    pub const NO_OWNER: &str = "authz-no-owner";
    /// The endpoint's flow was recorded as a session `--sessions` does not
    /// name.
    pub const OWNER_NOT_NAMED: &str = "authz-owner-not-named";
}

/// The check's registration (`super::BUILTIN`).
#[must_use]
pub fn registration() -> CheckReg {
    CheckReg {
        id: ID.to_owned(),
        kind: CheckKind::Active,
        title: "Another session reads the owner's resource (IDOR)".to_owned(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        description: Some(
            "A request one session made was sent again as another stored session, with that \
             session's own credentials, and the answer was the same as the owner's while an \
             anonymous or unrelated request was refused or answered differently: the endpoint \
             checks that a caller is logged in but not that the resource is theirs."
                .to_owned(),
        ),
        remediation: Some(
            "Check on the server that the resource belongs to the caller (or that the caller's \
             role may read it) on every request, not only that the caller is logged in."
                .to_owned(),
        ),
        profile: Profile::Quick,
        methods: Vec::new(),
        points: Vec::new(),
        timing: false,
        // Declared for `checks list`; the planner reads [`spec`] instead.
        payloads: Payloads::flat(REFERENCES + 2),
        baselines: CONFIRMING,
        needs_reaction: false,
        foreign_host: false,
        last_segment: false,
        per_directory: false,
        stored: false,
        oob: false,
        line: None,
    }
}

/// Requests per planned endpoint with `sessions` usable named sessions:
/// `(exact when nothing differs, at most)` (module docs).
#[must_use]
pub const fn requests_per_endpoint(sessions: u32) -> (u32, u32) {
    let exact = REFERENCES + sessions.saturating_sub(1) + 1;
    (exact, exact + CONFIRMING)
}

/// What the planner knows of the check with `sessions` usable named
/// sessions: once per endpoint, the exact sends as payloads, the
/// confirming sample as its own baseline (an upper bound only).
#[must_use]
pub fn spec(sessions: u32) -> CheckSpec {
    let (exact, _) = requests_per_endpoint(sessions);
    CheckSpec {
        id: ID.to_owned(),
        target: PlanTarget::Endpoint,
        classes: Vec::new(),
        payloads: Payloads::flat(exact),
        baselines: CONFIRMING,
        needs_reaction: false,
        timing: 0,
        foreign_host: false,
        last_segment: false,
        per_directory: false,
        readback: 0,
        controls: 0,
    }
}

/// Why the check is not in a scan's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// [`skips::NO_SESSIONS`] or [`skips::ONE_SESSION`].
    pub reason: &'static str,
    /// What the advice says.
    pub message: String,
}

impl Skipped {
    /// The advice the scan answers with.
    #[must_use]
    pub fn advice(&self) -> Advice {
        Advice::new(AdviceLevel::Warn, "authz-not-run", self.message.clone())
    }
}

/// `planned` with the check's skip listed, counted once per planned
/// endpoint (each would have run it once).
#[must_use]
pub fn with_skip(mut planned: ScanPlanned, skipped: Option<&Skipped>) -> ScanPlanned {
    if let Some(s) = skipped {
        if planned.skipped.len() < LISTED {
            planned.skipped.push(ReasonCount {
                reason: s.reason.to_owned(),
                count: planned.endpoints,
            });
        } else {
            planned.skipped_omitted = planned.skipped_omitted.saturating_add(1);
        }
    }
    planned
}

fn usage(reason: &'static str, message: impl Into<String>) -> CommandError {
    CommandError::usage(reason, message).with_fix("teapot scan start --help")
}

/// The names of `--sessions`, each once, in order.
fn names(text: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for name in text.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Whether `--checks` (`wanted`) takes the check: no `--checks`, its id, or
/// its family.
fn selected(wanted: Option<&str>) -> bool {
    wanted.is_none_or(|w| {
        w.split(',')
            .map(str::trim)
            .any(|word| word == ID || ID.strip_prefix(word).is_some_and(|r| r.starts_with('.')))
    })
}

/// The scan command's side (`crate::commands::scan::prepare`).
///
/// Checks `--sessions` and, when the check is in the scan (the profile,
/// `--checks`, `--active`), adds it to the planner's checks and the job's,
/// or says why it does not run.
///
/// # Errors
///
/// A `--sessions` name that is not a session's (`bad-session-name`), that
/// no stored session has (`no-such-session`), `anon` or `none`
/// (`bad-sessions`), or more than [`MAX_SESSIONS`] names.
pub fn plan(
    ctx: &EngineCtx,
    sessions: Option<&str>,
    wanted: Option<&str>,
    active: bool,
    specs: &mut Vec<CheckSpec>,
    checks: &mut BTreeMap<String, ScanCheck>,
) -> Result<Option<Skipped>, CommandError> {
    let given = sessions.map_or_else(Vec::new, names);
    if given.len() > MAX_SESSIONS {
        return Err(usage(
            "bad-sessions",
            format!(
                "--sessions takes at most {MAX_SESSIONS} sessions, not {}",
                given.len()
            ),
        ));
    }
    let store = ctx.sessions.sessions();
    let mut usable = 0u32;
    let mut paused = Vec::new();
    for name in &given {
        if name.eq_ignore_ascii_case("none") || *name == teapot_core::session::ANON {
            return Err(usage(
                "bad-sessions",
                format!(
                    "--sessions names stored sessions to compare; `{name}` is not one (the \
                     check always sends an anonymous control request of its own)"
                ),
            ));
        }
        let chosen = crate::commands::session_flag::choose(store, Some(name), false)?;
        if let Some(SessionRef::Named(session)) = chosen.reference {
            match store.with(&session, |s| matches!(s.state, SessionState::Paused { .. })) {
                Some(true) => paused.push(session.as_str().to_owned()),
                Some(false) => usable += 1,
                None => {}
            }
        }
    }
    let registry = ctx.checks.registry(&ctx.lua.scripts());
    let Some(entry) = registry.get(ID) else {
        return Ok(None);
    };
    if !active || !selected(wanted) {
        return Ok(None);
    }
    if usable < 2 {
        let paused_note = if paused.is_empty() {
            String::new()
        } else {
            format!(" ({} paused)", paused.join(", "))
        };
        let (reason, message) = if given.is_empty() {
            (
                skips::NO_SESSIONS,
                format!(
                    "{ID} did not run: it compares the answers of two stored sessions and \
                     --sessions named none; give --sessions with two or more sessions to run it; \
                     nothing was sent for it"
                ),
            )
        } else {
            (
                skips::ONE_SESSION,
                format!(
                    "{ID} did not run: it needs two sessions that can send and --sessions gave \
                     {usable}{paused_note}; nothing was sent for it"
                ),
            )
        };
        return Ok(Some(Skipped { reason, message }));
    }
    specs.push(spec(usable));
    checks.insert(
        ID.to_owned(),
        ScanCheck {
            reg: entry.check.clone(),
            // A built-in check has no script (`is_builtin`).
            script: String::new(),
        },
    );
    Ok(None)
}

/// Whether the scan's work item runs this check (the job's side,
/// `crate::scan::run`): a built-in check has no script.
#[must_use]
pub fn is_builtin(check: &ScanCheck) -> bool {
    check.script.is_empty() && check.reg.id == ID
}

/// `[authz] same-similarity`, the default when the file does not say or
/// cannot be read now (the command read it before the job started).
fn same_similarity(engine: &EngineCtx) -> f64 {
    Config::load(&engine.project.config_path())
        .and_then(|c| c.section::<Authz>())
        .ok()
        .and_then(|a| a.resolve().ok())
        .map_or(teapot_core::authz::DEFAULT_SAME_SIMILARITY, |c| {
            c.same_similarity
        })
}

/// The owner and the sessions to send as, or why the endpoint is skipped.
fn sessions_of(
    recorded: Option<&str>,
    named: &[String],
) -> Result<(SessionRef, Vec<SessionRef>), &'static str> {
    let owner = match recorded.map(SessionRef::parse) {
        Some(Ok(SessionRef::Named(name))) => SessionRef::Named(name),
        _ => return Err(skips::NO_OWNER),
    };
    let named: Vec<SessionRef> = named
        .iter()
        .filter_map(|n| SessionRef::parse(n).ok())
        .filter(|s| matches!(s, SessionRef::Named(_)))
        .collect();
    if !named.contains(&owner) {
        return Err(skips::OWNER_NOT_NAMED);
    }
    let mut candidates: Vec<SessionRef> = named.into_iter().filter(|s| *s != owner).collect();
    candidates.push(SessionRef::Anon);
    Ok((owner, candidates))
}

/// The identities of a scan's named sessions, derived once per scan and
/// then kept in step with each session ([`identities_of`]).
pub type ScanIdentities = Arc<OnceLock<Arc<Live>>>;

/// Review cr-uxh733 of bn-28z2: the identities `authz.idor` masks, as
/// `authz compare` derives them (`crate::authz::identity::derive`): each
/// named session's declared identity, then what is derived from what the
/// project already holds (its tokens, its login macro's literals, its
/// stored "who am I" answers). The derivation sends nothing. Derived once
/// per scan (`cache`), with the derivation's own caps, then kept in step
/// with each session's generation (review cr-2htawl of bn-28z2: a send
/// that learns a cookie or logs in again changes a session; `Live`);
/// never shown.
fn identities_of(engine: &EngineCtx, named: &[String], cache: &OnceLock<Arc<Live>>) -> Arc<Live> {
    Arc::clone(cache.get_or_init(|| {
        let sessions: Vec<SessionRef> = named
            .iter()
            .filter_map(|n| SessionRef::parse(n).ok())
            .filter(|s| matches!(s, SessionRef::Named(_)))
            .collect();
        let reader = crate::commands::flows::open_reader(engine).ok();
        crate::authz::identity::derive(
            engine.sessions.sessions(),
            &engine.project,
            reader.as_ref(),
            &sessions,
        )
        .live
    }))
}

/// One work item of the scan: the comparison at one endpoint (module docs).
///
/// `named` is `--sessions` (the report's settings); `identities` the
/// scan's [`ScanIdentities`]. `Err` is the skip word of an endpoint skipped
/// before anything was sent.
///
/// # Errors
///
/// [`skips::NO_OWNER`] or [`skips::OWNER_NOT_NAMED`].
pub async fn run(
    cx: &Cx,
    engine: &Arc<EngineCtx>,
    run: &ActiveRun,
    named: &[String],
    identities: &OnceLock<Arc<Live>>,
) -> Result<ActiveOutcome, &'static str> {
    let active = &run.target;
    let (owner, candidates) = sessions_of(active.flow.flow.annotations.session.as_deref(), named)?;
    let endpoint = &active.endpoint;
    let body = active
        .raw_body
        .clone()
        .or_else(|| (!active.body.is_empty()).then(|| active.body.clone()));
    let target = Target {
        flow: active.flow.flow.id,
        shape_key: endpoint.shape_key.clone(),
        method: endpoint.method.clone(),
        path: endpoint.template.clone(),
        reference: Some(owner.clone()),
        request: Ok((
            Message::Request {
                request: Box::new(active.request.clone()),
                body,
            },
            active.destination.clone(),
        )),
    };
    let live = identities_of(engine, named, identities);
    let env = CompareEnv {
        sender: &engine.sessions,
        matcher: engine.challenges.matcher(),
        same_similarity: same_similarity(engine),
        // Review cr-uxh733 of bn-28z2: the compare's identities.
        identities: Arc::clone(&live),
    };
    let how = Sending {
        origin: Origin::Scan,
        tags: vec!["scan".to_owned(), format!("check:{ID}")],
        label: format!("scan {ID}"),
        references: REFERENCES,
        confirm: true,
    };
    let flow = Box::pin(compare_flow_with(
        cx,
        &env,
        &how,
        &run.job,
        &target,
        &candidates,
    ))
    .await;
    // The flows the rows and the evidence name are readable first.
    engine.sessions.committed().await;
    let rows = crate::authz::rows_of(&run.job, &target, &flow, &engine.clock);
    if let Err(error) = StoreSink::new(engine.capture.clone()).write(cx, rows).await {
        tracing::warn!(job = run.job.id().0, flow = target.flow.0, %error, "authz.idor: result rows not stored");
    }
    let mut findings = Vec::new();
    // bn-1u5ys: the sessions whose tokens the shared token reader refused,
    // read after the compare (a send may have learnt a token).
    let refused = live.refused();
    for report in reports(&owner, &flow, &active.endpoint, run.job.id().0, &refused) {
        // bn-1b46: the run's sink hears the id from the writer at commit.
        match engine
            .findings
            .record_with(cx, &info(&run.check), report, run.on_finding.clone())
            .await
        {
            Ok(outcome) => findings.push(outcome.recorded.id),
            Err(error) => {
                tracing::warn!(job = run.job.id().0, reason = error.reason(), %error, "authz.idor: a finding was not recorded");
            }
        }
    }
    let references = u32::try_from(flow.references.len()).unwrap_or(u32::MAX);
    let sent = u32::try_from(flow.sent).unwrap_or(u32::MAX);
    let refused = flow
        .cells
        .iter()
        .filter(|c| c.class == "blocked" && c.candidate.is_none())
        .count();
    Ok(ActiveOutcome {
        // No Lua job: the check runs in Rust.
        lua_job: JobId(0),
        result: Ok(Value::Null),
        submission_refused: false,
        sent: sent.saturating_sub(references),
        baselines: references,
        refused: u32::try_from(refused).unwrap_or(u32::MAX),
        findings,
        ended: flow.ended,
        target_down: false,
        // A cell keeps the code only.
        backend_refused: flow
            .cells
            .iter()
            .any(|c| c.reason.as_deref().is_some_and(is_backend_refusal))
            .then(RefusedFor::unnamed)
            .into_iter()
            .collect(),
        readbacks: 0,
        unread: 0,
        unread_reasons: Vec::new(),
        oob: None,
    })
}

/// What the recorder files the check's findings under.
fn info(check: &CheckReg) -> CheckInfo {
    CheckInfo {
        id: check.id.clone(),
        title: check.title.clone(),
        description: check.description.clone().unwrap_or_default(),
        remediation: check.remediation.clone().unwrap_or_default(),
        severity: check.severity,
        confidence: check.confidence,
        source: FindingSource::Builtin,
    }
}

/// A cell's facts for a detail: names, words and sizes only.
fn facts(cell: &Cell) -> Value {
    json!({
        "session": cell.session,
        "class": cell.class,
        "reason": cell.reason,
        "identity_partial": cell.identity_partial,
        "status": cell.status,
        "length": cell.length,
        "similarity": cell.similarity,
        // bn-2xgm: the owner evidence (paths and counts) or why none.
        "owner": cell.owner,
    })
}

/// The control of `other`'s `same`: the anonymous cell, else another named
/// session's, that is `denied` or `different` and holds no other session's
/// identity. `None` when no control holds (anonymous got the same answer
/// too: public by design; or no control was judged).
fn control<'a>(cells: &'a [Cell], other: &Cell) -> Option<&'a Cell> {
    // Review cr-uxh733 of bn-28z2: `own-data` is never a control (masking
    // explains a cell, it never clears one), and neither is a cell that
    // holds another session's identity (a leak, whatever its class). Review
    // cr-2htawl: a cell whose identity check was partial still is: the
    // flag only adds a review signal, and an owner whose identity the
    // target cut must not turn every control off.
    let refused_or_other = |c: &&Cell| {
        use teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY;
        matches!(c.class, "denied" | "different") && c.reason.as_deref() != Some(OTHER_IDENTITY)
    };
    let anon = cells
        .iter()
        .find(|c| c.session == teapot_core::session::ANON);
    if anon.is_some_and(|c| c.class == "same") {
        return None;
    }
    anon.filter(refused_or_other).or_else(|| {
        cells
            .iter()
            .filter(|c| c.session != other.session && c.session != teapot_core::session::ANON)
            .find(refused_or_other)
    })
}

/// bn-1u5ys: the reader's word for each session of a finding (its owner,
/// cell and control) whose token the shared token reader refused; `None`
/// when none was.
fn refused_of(
    owner: &str,
    cell: &Cell,
    control: Option<&Cell>,
    refused: &BTreeMap<String, teapot_core::codec_text::jwt::Refusal>,
) -> Option<BTreeMap<String, &'static str>> {
    let named: BTreeMap<String, &'static str> = [Some(owner), Some(cell.session.as_str())]
        .into_iter()
        .chain([control.map(|c| c.session.as_str())])
        .flatten()
        .filter_map(|name| Some((name.to_owned(), refused.get(name)?.reason())))
        .collect();
    (!named.is_empty()).then_some(named)
}

/// The findings of one compared endpoint (module docs, "A finding").
/// `refused` is each session whose token the shared token reader refused
/// (`Live::refused`): a finding names the reader's word for each of its
/// sessions there (`detail.identity_refused`, bn-1u5ys).
fn reports(
    owner: &SessionRef,
    flow: &FlowOutcome,
    endpoint: &teapot_core::findings::Endpoint,
    job: u64,
    refused: &BTreeMap<String, teapot_core::codec_text::jwt::Refusal>,
) -> Vec<CheckReport> {
    // The word `authz compare` prints on each cell (`check`, `public`).
    let words = crate::authz::notes(Some(owner), &flow.cells, None);
    let owner = owner.as_str();
    let mut out = Vec::new();
    for (cell, word) in flow.cells.iter().zip(words) {
        // bn-2xgm: an `own-data` cell with structured owner evidence is
        // cleared: no finding (and never a control: it is not `denied` or
        // `different`).
        let cleared = cell.reason.as_deref()
            == Some(teapot_api::commands::authz_compare::reasons::OWNER_EVIDENCE);
        let own_data = cell.class == "own-data" && !cleared;
        // Review cr-uxh733: the reference session's identity in this
        // answer reached another session (anonymous too), whatever the
        // class: a finding with or without a control.
        let leak = cell.reason.as_deref()
            == Some(teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY);
        if !leak
            && (!(cell.class == "same" || own_data) || cell.session == teapot_core::session::ANON)
        {
            // A cleared `own-data` cell lands here too.
            continue;
        }
        let control = control(&flow.cells, cell);
        if control.is_none() && !leak {
            continue;
        }
        let owner_gap = cell
            .owner
            .as_ref()
            .and_then(teapot_core::authz::OwnerCheck::gap);
        let (reason, why) = if leak {
            (
                Some(teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY),
                Some(teapot_core::authz::Surprise::OtherIdentity.compare_note()),
            )
        } else if own_data {
            (Some("own-data"), Some(teapot_core::authz::OWN_DATA_NOTE))
        } else {
            (None, None)
        };
        // Review cr-2htawl: a partial identity check is a note beside the
        // finding (the cell's own or its control's), never in its place.
        let partial = cell.identity_partial || control.is_some_and(|c| c.identity_partial);
        let mut report = CheckReport::new(endpoint.clone());
        report.point = Some(PointRef {
            id: format!("sessions:{owner}:{}", cell.session),
            point: json!({
                "name": format!("{} as {owner}", cell.session),
                "location": "sessions",
                "owner": owner,
                "as": cell.session,
            }),
        });
        report.confidence = Some(if cell.masked {
            Confidence::Firm
        } else {
            Confidence::Tentative
        });
        report.detail = json!({
            "owner": owner,
            "as": cell.session,
            "class": cell.class,
            "note": word.map(teapot_core::authz::Surprise::as_str),
            "reason": reason,
            "why": why,
            "identity_partial": partial,
            "identity_note": partial.then_some(teapot_core::authz::IDENTITY_PARTIAL_NOTE),
            "identity_refused": refused_of(owner, cell, control, refused),
            // bn-2xgm: why no owner evidence cleared the cell, when the
            // question arose.
            "owner_gap": owner_gap,
            "status": cell.status,
            "length": cell.length,
            "masked": cell.masked,
            "references": flow.references.len(),
            "confirmed": flow.confirmed,
            "control": control.map(facts),
            "cells": flow.cells.iter().map(facts).collect::<Vec<_>>(),
            "retest": "no response rule: the proof is two sessions' answers compared, so findings \
                       repro --verify judges the replay against this session's recorded answer \
                       and answers reproduces or changed, never fixed",
        });
        let mut evidence = Vec::new();
        if let Some(id) = cell.candidate {
            evidence.push(evidence_of(
                id,
                EvidenceRole::Evidence,
                &cell.session,
                cell.class,
            ));
        }
        for id in &flow.references {
            evidence.push(evidence_of(*id, EvidenceRole::Baseline, owner, "reference"));
        }
        if let Some(control) = control
            && let Some(id) = control.candidate
        {
            evidence.push(evidence_of(
                id,
                EvidenceRole::Control,
                &control.session,
                control.class,
            ));
        }
        report.evidence = evidence;
        report.session = Some(cell.session.clone());
        report.job = Some(job);
        report.tested = Some(TestKind::Scanned);
        out.push(report);
    }
    out
}

fn evidence_of(flow: FlowId, role: EvidenceRole, session: &str, class: &str) -> Evidence {
    Evidence {
        flow: Some(flow),
        role,
        note: json!({"session": session, "class": class}),
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::authz::{Class, Context, Reply, classify};
    use teapot_core::flow::Headers;
    use teapot_testbed::endpoints::app::race::record;

    use super::*;

    fn cell(session: &str, class: &'static str) -> Cell {
        Cell {
            session: session.to_owned(),
            class,
            reason: None,
            status: Some(200),
            length: Some(10),
            similarity: None,
            masked: true,
            identity_partial: false,
            owner: None,
            candidate: Some(FlowId(7)),
        }
    }

    fn outcome(cells: Vec<Cell>) -> FlowOutcome {
        FlowOutcome {
            references: vec![FlowId(1), FlowId(2), FlowId(3)],
            cells,
            sent: 5,
            ended: None,
            confirmed: false,
        }
    }

    fn endpoint() -> teapot_core::findings::Endpoint {
        teapot_core::findings::Endpoint {
            shape_key: "s1-x".to_owned(),
            scheme: "http".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: 80,
            method: "GET".to_owned(),
            template: "/app/api/orders/{id}".to_owned(),
        }
    }

    fn alice() -> SessionRef {
        SessionRef::parse("alice").expect("name")
    }

    #[test]
    fn the_formula_is_references_others_and_the_control_then_one_confirmation() {
        assert_eq!(requests_per_endpoint(2), (5, 6));
        assert_eq!(requests_per_endpoint(3), (6, 7));
        let s = spec(2);
        assert_eq!(s.target, PlanTarget::Endpoint);
        assert_eq!(s.payloads, Payloads::flat(5));
        assert_eq!(s.baselines, 1);
        assert!(!s.needs_reaction);
    }

    #[test]
    fn the_registration_is_a_builtin_active_id() {
        let reg = registration();
        assert_eq!(reg.id, ID);
        assert!(teapot_lua::api::check::BUILT_IN.contains(&reg.id.as_str()));
        assert_eq!(reg.kind, CheckKind::Active);
        assert!(reg.methods.is_empty(), "the scan's --methods decides");
    }

    #[test]
    fn checks_narrowing_takes_the_id_and_the_family_only() {
        assert!(selected(None));
        assert!(selected(Some("authz.idor")));
        assert!(selected(Some("xss, authz")));
        assert!(!selected(Some("authz.id")));
        assert!(!selected(Some("xss")));
    }

    #[test]
    fn the_owner_must_be_a_named_session_and_anon_is_always_the_control() {
        let named = ["alice".to_owned(), "bob".to_owned()];
        let (owner, candidates) = sessions_of(Some("alice"), &named).expect("owner");
        assert_eq!(owner, alice());
        let as_sent: Vec<&str> = candidates.iter().map(SessionRef::as_str).collect();
        assert_eq!(as_sent, ["bob", "anon"]);
        assert_eq!(sessions_of(None, &named).err(), Some(skips::NO_OWNER));
        assert_eq!(
            sessions_of(Some("anon"), &named).err(),
            Some(skips::NO_OWNER)
        );
        assert_eq!(
            sessions_of(Some("carol"), &named).err(),
            Some(skips::OWNER_NOT_NAMED)
        );
    }

    #[test]
    fn same_with_a_denied_control_is_one_finding_per_pair() {
        let flow = outcome(vec![
            cell("bob", "same"),
            cell("carol", "same"),
            cell("anon", "denied"),
        ]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        assert_eq!(found.len(), 2, "one per session pair");
        let ids: Vec<&str> = found
            .iter()
            .filter_map(|r| r.point.as_ref().map(|p| p.id.as_str()))
            .collect();
        assert_eq!(ids, ["sessions:alice:bob", "sessions:alice:carol"]);
        let first = &found[0];
        assert_eq!(first.confidence, Some(Confidence::Firm));
        assert_eq!(first.session.as_deref(), Some("bob"));
        assert!(first.detail.get("verify").is_none(), "no honest rule");
        let roles: Vec<EvidenceRole> = first.evidence.iter().map(|e| e.role).collect();
        assert_eq!(roles.first(), Some(&EvidenceRole::Evidence));
        assert_eq!(roles.last(), Some(&EvidenceRole::Control));
        assert_eq!(
            roles
                .iter()
                .filter(|r| **r == EvidenceRole::Baseline)
                .count(),
            3
        );
    }

    #[test]
    fn public_blocked_and_unjudged_answers_give_nothing() {
        // Anonymous got it too: public by design.
        let public = outcome(vec![cell("bob", "same"), cell("anon", "same")]);
        assert!(reports(&alice(), &public, &endpoint(), 9, &BTreeMap::new()).is_empty());
        // No control was judged (a challenge, a skip).
        let unjudged = outcome(vec![cell("bob", "same"), cell("anon", "blocked")]);
        assert!(reports(&alice(), &unjudged, &endpoint(), 9, &BTreeMap::new()).is_empty());
        // A blocked or different answer of the other session is not `same`.
        let blocked = outcome(vec![cell("bob", "blocked"), cell("anon", "denied")]);
        assert!(reports(&alice(), &blocked, &endpoint(), 9, &BTreeMap::new()).is_empty());
        let other = outcome(vec![cell("bob", "different"), cell("anon", "denied")]);
        assert!(reports(&alice(), &other, &endpoint(), 9, &BTreeMap::new()).is_empty());
        // An unrelated session that is refused is a control too.
        let unrelated = outcome(vec![
            cell("bob", "same"),
            cell("carol", "denied"),
            cell("anon", "skipped"),
        ]);
        let found = reports(&alice(), &unrelated, &endpoint(), 9, &BTreeMap::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].detail["control"]["session"], "carol");
    }

    /// Review cr-uxh733 of bn-28z2: masking explains a cell, it never
    /// clears one. Two `own-data` cases (a viewer envelope around another
    /// user's balance and secret, an HTML "Signed in as" banner around a
    /// constant payload) are classified `own-data` with declared
    /// identities, and each is a finding as a `same` would be, with the
    /// reason `own-data`. An `own-data` cell is never a control.
    #[test]
    fn own_data_is_a_finding_like_same_and_never_a_control() {
        use teapot_core::authz::{Identities, Identity};
        fn at<'a>(headers: &'a Headers, body: &'a str) -> Reply<'a> {
            Reply {
                status: Some(200),
                headers,
                body: body.as_bytes(),
            }
        }
        let declared = |v: &str| Identity::of([v], Vec::<&str>::new());
        let (alice_id, bob_id) = (declared("alice"), declared("bobby"));
        let json =
            |viewer: &str| format!(r#"{{"viewer":"{viewer}","balance":100000,"secret":"victim"}}"#);
        let html = |viewer: &str| {
            format!(
                "<html><body><p>Signed in as {viewer}</p><h1>Account 4111</h1>\
                 <p>Balance 100000, secret victim</p></body></html>"
            )
        };
        for (kind, body) in [
            ("application/json", &json as &dyn Fn(&str) -> String),
            ("text/html", &html),
        ] {
            let mut h = Headers::default();
            h.push("content-type", kind);
            let (r, c) = (body("alice"), body("bobby"));
            let verdict = classify(
                at(&h, &r),
                at(&h, &c),
                &Context {
                    second_reference: Some(at(&h, &r)),
                    identities: Some(Identities {
                        reference: &alice_id,
                        candidate: &bob_id,
                    }),
                    ..Context::default()
                },
            );
            assert!(
                matches!(verdict.class, Class::OwnData { .. }),
                "{kind}: {verdict:?}"
            );
            let flow = outcome(vec![cell("bob", "own-data"), cell("anon", "denied")]);
            let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
            assert_eq!(found.len(), 1, "{kind}: a finding");
            assert_eq!(found[0].detail["reason"], "own-data");
            assert_eq!(found[0].detail["note"], "own-data");
            assert!(
                found[0].detail["why"]
                    .as_str()
                    .is_some_and(|w| w.contains("not proven")),
                "{:?}",
                found[0].detail
            );
        }
        // An `own-data` cell is no control for another session's `same`
        // (nor a `same` for it): no control holds, nothing is reported.
        let flow = outcome(vec![cell("bob", "same"), cell("carol", "own-data")]);
        assert!(reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new()).is_empty());
    }

    /// Review cr-uxh733 of bn-28z2: a cell whose answer holds the owner's
    /// identity is a finding whatever its class (a `denied` 403 that names
    /// alice), anonymous too, with or without a control.
    #[test]
    fn another_sessions_identity_is_a_finding_whatever_the_class() {
        let leak = |session: &str, class: &'static str| {
            let mut c = cell(session, class);
            c.reason =
                Some(teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY.to_owned());
            c
        };
        let flow = outcome(vec![leak("bob", "denied"), leak("anon", "different")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        let ids: Vec<&str> = found
            .iter()
            .filter_map(|r| r.point.as_ref().map(|p| p.id.as_str()))
            .collect();
        assert_eq!(ids, ["sessions:alice:bob", "sessions:alice:anon"]);
        for f in &found {
            assert_eq!(f.detail["reason"], "other-identity", "{:?}", f.detail);
            assert!(f.detail["control"].is_null(), "no control: {:?}", f.detail);
        }
        // The same classes without the leak are no finding.
        let flow = outcome(vec![cell("bob", "denied"), cell("anon", "different")]);
        assert!(reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new()).is_empty());
    }

    /// Review cr-2htawl of bn-28z2 (round 20): a cut identity pass is an
    /// annotation beside the class, never in its place. A cut `denied` anon
    /// is still the control of bob's `same`; the finding is reported with
    /// the partial note. A cut cell is no finding of its own.
    #[test]
    fn a_cut_identity_pass_is_a_note_beside_the_class_never_in_its_place() {
        let partial = |session: &str, class: &'static str| {
            let mut c = cell(session, class);
            c.identity_partial = true;
            c
        };
        let flow = outcome(vec![cell("bob", "same"), partial("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].detail["control"]["session"], "anon");
        assert_eq!(found[0].detail["identity_partial"], true);
        assert_eq!(
            found[0].detail["identity_note"],
            teapot_core::authz::IDENTITY_PARTIAL_NOTE
        );
        assert!(found[0].detail["reason"].is_null(), "{:?}", found[0].detail);
        let flow = outcome(vec![partial("bob", "denied"), partial("anon", "different")]);
        assert!(reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new()).is_empty());
        // A cut `same` with a whole control is a finding with the note.
        let flow = outcome(vec![partial("bob", "same"), cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].detail["identity_partial"], true);
        assert!(found[0].detail["reason"].is_null(), "{:?}", found[0].detail);
        // Whole on both sides: no note.
        let flow = outcome(vec![cell("bob", "same"), cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        assert_eq!(found[0].detail["identity_partial"], false);
        assert!(found[0].detail["identity_note"].is_null());
        assert!(found[0].detail["identity_refused"].is_null());
    }

    /// bn-1u5ys: a finding whose owner, cell or control session sent a
    /// token the shared token reader refused names each with the reader's
    /// word beside `identity_partial`; a refused session not in the
    /// finding is not named.
    #[test]
    fn a_finding_names_the_refused_token_of_its_sessions_beside_identity_partial() {
        use teapot_core::codec_text::jwt::Refusal;
        use teapot_core::token::Part;
        use teapot_core::token::sign::json::JsonError;
        let partial = |session: &str, class: &'static str| {
            let mut c = cell(session, class);
            c.identity_partial = true;
            c
        };
        let dup = Refusal {
            part: Part::Payload,
            error: JsonError::Duplicate,
        };
        let refused = BTreeMap::from([("bob".to_owned(), dup), ("carol".to_owned(), dup)]);
        let flow = outcome(vec![partial("bob", "same"), cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &refused);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].detail["identity_partial"], true);
        assert_eq!(
            found[0].detail["identity_refused"],
            json!({"bob": "jwt-refused-duplicate-key"}),
            "{:?}",
            found[0].detail
        );
        // The owner's token refused: named too.
        let owner = BTreeMap::from([("alice".to_owned(), dup)]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &owner);
        assert_eq!(
            found[0].detail["identity_refused"],
            json!({"alice": "jwt-refused-duplicate-key"})
        );
    }

    /// Review cr-2htawl of bn-28z2: a binary owner sample (the third, or
    /// the second) never turns the identity pass off. bob's text answer
    /// that holds alice's identity, declared or derived, denied or
    /// different, is `other-identity` and an `authz.idor` finding. A binary
    /// candidate is flagged `identity_partial`: never a silent drop.
    #[test]
    fn a_binary_owner_sample_never_hides_a_leak_from_the_scan() {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY;
        use teapot_core::authz::Identity;
        let json = "application/json";
        let octets = "application/octet-stream";
        let text: &[u8] = br#"{"email":"alice@shop.test","orders":[1001,1002],"total_cents":2500}"#;
        let mut octet_body = vec![0_u8, 1, 2, 0, 0, 7];
        octet_body.extend_from_slice(b"alice@shop.test");
        octet_body.extend_from_slice(&[0, 9, 0, 0]);
        let denied: &[u8] = br#"{"error":"not yours","owner":"alice@shop.test"}"#;
        let different: &[u8] = br#"{"kind":"audit","entries":[{"by":"alice@shop.test","at":"x"},{"by":"system","at":"y"}],"page":3,"of":9}"#;
        let bob = Identity::of(["bobby@shop.test"], Vec::<&str>::new());
        let declared = Identity::of(["alice@shop.test"], Vec::<&str>::new());
        let derived = Identity::of(Vec::<&str>::new(), ["alice@shop.test"]);
        for (who, owner) in [("declared", declared), ("derived", derived)] {
            let ids: crate::authz::identity::Identities = Arc::new(BTreeMap::from([
                ("alice".to_owned(), owner),
                ("bob".to_owned(), bob.clone()),
            ]));
            for (status, body, class) in [(403, denied, "denied"), (200, different, "different")] {
                for (where_, refs) in [
                    (
                        "third",
                        [
                            (200, json, text),
                            (200, json, text),
                            (200, octets, &octet_body[..]),
                        ],
                    ),
                    (
                        "second",
                        [
                            (200, json, text),
                            (200, octets, &octet_body[..]),
                            (200, json, text),
                        ],
                    ),
                ] {
                    let what = format!("{who} {class} binary {where_}");
                    let leak = crate::authz::judged_for_test(&refs, (status, json, body), &ids);
                    assert_eq!(leak.class, class, "{what}");
                    assert_eq!(leak.reason.as_deref(), Some(OTHER_IDENTITY), "{what}");
                    let flow = outcome(vec![leak, cell("anon", "denied")]);
                    let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
                    assert_eq!(found.len(), 1, "{what}");
                    assert_eq!(found[0].detail["reason"], "other-identity", "{what}");
                }
            }
            // A binary candidate cannot be judged: partial, never nothing.
            let refs = [(200, json, text), (200, json, text), (200, json, text)];
            let cut = crate::authz::judged_for_test(&refs, (200, octets, &octet_body), &ids);
            assert_eq!(cut.class, "different", "{who}");
            assert!(cut.identity_partial, "{who}");
            assert_eq!(cut.reason, None, "{who}");
        }
    }

    /// Review cr-2htawl of bn-28z2: a cell that involves a session whose
    /// identity is truncated (here only the candidate's: a token's claims
    /// past the cap) is flagged `identity_partial` beside its own reason and
    /// is review-worthy, whether its class is `different` or `denied`; a
    /// `same` one is a finding as `same` is, with the partial note.
    #[test]
    fn a_truncated_identity_makes_the_cell_partial_and_review_worthy() {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY;
        use teapot_core::authz::{Added, Identity, Surprise};
        let json = "application/json";
        let text: &[u8] = br#"{"email":"alice@shop.test","orders":[1001,1002],"total_cents":2500}"#;
        let mut crowded = Identity::new(
            (0..teapot_core::authz::identity::MAX_VALUES).map(|n| format!("decoy-{n}@x.test")),
        );
        assert_eq!(crowded.push("bobby@shop.test"), Added::Capped);
        let ids: crate::authz::identity::Identities = Arc::new(BTreeMap::from([
            (
                "alice".to_owned(),
                Identity::of(["alice@shop.test"], Vec::<&str>::new()),
            ),
            ("bob".to_owned(), crowded),
        ]));
        let refs = [(200, json, text), (200, json, text), (200, json, text)];
        let owner = alice();
        for (status, body, class) in [
            (
                200,
                &br#"{"orders":[7,8],"note":"nothing to see"}"#[..],
                "different",
            ),
            (403, &br#"{"error":"forbidden"}"#[..], "denied"),
        ] {
            let got = crate::authz::judged_for_test(&refs, (status, json, body), &ids);
            assert_eq!(got.class, class);
            assert!(got.identity_partial, "{class}");
            assert_ne!(got.reason.as_deref(), Some(OTHER_IDENTITY), "{class}");
            assert_eq!(
                crate::authz::notes(Some(&owner), std::slice::from_ref(&got), None),
                vec![Some(Surprise::IdentityPartial)],
                "{class}"
            );
        }
        // A `same` answer that names nobody: the truncated identity still
        // makes it partial, and it is a finding as `same` is.
        let plain: &[u8] = br#"{"orders":[1001,1002],"total_cents":2500}"#;
        let refs = [(200, json, plain), (200, json, plain), (200, json, plain)];
        let same = crate::authz::judged_for_test(&refs, (200, json, plain), &ids);
        assert_eq!(same.class, "same");
        assert!(same.identity_partial);
        assert_eq!(same.reason, None);
        let flow = outcome(vec![same, cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        assert_eq!(found.len(), 1);
        assert!(found[0].detail["reason"].is_null());
        assert_eq!(found[0].detail["identity_partial"], true);
        assert_eq!(
            found[0].detail["identity_note"],
            teapot_core::authz::IDENTITY_PARTIAL_NOTE
        );
    }

    /// Review cr-2htawl of bn-28z2 (decision 1): bob's token holds his
    /// e-mail one object past the depth limit, so his identity is
    /// truncated; a `denied` cell with him is flagged `identity_partial`
    /// and review-worthy, and keeps its class and reason.
    #[test]
    fn a_value_past_the_depth_limit_makes_the_scans_cell_partial() {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY;
        use teapot_core::authz::{Identity, Surprise};
        let deep = crate::authz::identity::derived_from_token_for_test(
            &serde_json::json!({"a": {"b": {"c": {"email": "bobby@shop.test"}}}}),
        );
        assert!(deep.truncated() && deep.is_empty(), "{deep:?}");
        let ids: crate::authz::identity::Identities = Arc::new(BTreeMap::from([
            (
                "alice".to_owned(),
                Identity::of(["alice@shop.test"], Vec::<&str>::new()),
            ),
            ("bob".to_owned(), deep),
        ]));
        let json = "application/json";
        let text: &[u8] = br#"{"orders":[1001,1002],"total_cents":2500}"#;
        let refs = [(200, json, text), (200, json, text), (200, json, text)];
        let got = crate::authz::judged_for_test(&refs, (403, json, br#"{"error":"no"}"#), &ids);
        assert_eq!(got.class, "denied");
        assert!(got.identity_partial);
        assert_ne!(got.reason.as_deref(), Some(OTHER_IDENTITY));
        assert_eq!(
            crate::authz::notes(Some(&alice()), std::slice::from_ref(&got), None),
            vec![Some(Surprise::IdentityPartial)]
        );
    }

    /// Review cr-2htawl of bn-28z2 (round 20, decision 1): the owner
    /// alice's identity is truncated, by each bound that stops reading a
    /// source; bob gets her answer (`same`) and anonymous is `denied`. Both
    /// cells are flagged partial, neither loses its class: anon is still
    /// the control, and bob's `same` is an `authz.idor` finding with the
    /// partial note. Some kinds leave alice no value at all.
    #[test]
    fn an_owner_whose_identity_is_truncated_still_has_a_control_and_a_finding() {
        use crate::authz::identity::{derived_from_token_for_test, whoami_for_test};
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use teapot_core::authz::Identity;
        // 20 identity-named decoy claims, the real e-mail last.
        let decoys = ["a", "b", "c", "d"]
            .into_iter()
            .map(|p| {
                let decoy = json!({
                    "email": format!("{p}-1@decoy.test"),
                    "username": format!("{p}-user"),
                    "login": format!("{p}-login"),
                    "upn": format!("{p}-upn"),
                    "nickname": format!("{p}-nick"),
                });
                (p.to_owned(), decoy)
            })
            .chain([("zz".to_owned(), json!({"email": "alice@shop.test"}))])
            .collect::<serde_json::Map<_, _>>();
        let answer = br#"{"email":"alice@shop.test"}"#;
        let kinds: [(&str, Identity, bool); 6] = [
            (
                "value cap",
                derived_from_token_for_test(&serde_json::Value::Object(decoys)),
                false,
            ),
            (
                "depth limit",
                derived_from_token_for_test(
                    &json!({"a": {"b": {"c": {"email": "alice@shop.test"}}}}),
                ),
                true,
            ),
            (
                "oversized token",
                derived_from_token_for_test(&json!({
                    "email": "alice@shop.test",
                    "pad": "x".repeat(crate::authz::identity::MAX_TOKEN),
                })),
                true,
            ),
            ("unread who-am-I", whoami_for_test(&[None], false), true),
            (
                "cut who-am-I",
                whoami_for_test(&[Some((&answer[..], false))], false),
                true,
            ),
            (
                "full window",
                whoami_for_test(&[Some((&answer[..], true))], true),
                false,
            ),
        ];
        let json = "application/json";
        let text: &[u8] = br#"{"orders":[1001,1002],"total_cents":2500}"#;
        let refs = [(200, json, text), (200, json, text), (200, json, text)];
        for (kind, owner, empty) in kinds {
            assert!(owner.truncated(), "{kind}: {owner:?}");
            assert_eq!(owner.is_empty(), empty, "{kind}: {owner:?}");
            let ids: crate::authz::identity::Identities = Arc::new(BTreeMap::from([
                ("alice".to_owned(), owner),
                (
                    "bob".to_owned(),
                    Identity::of(["bobby@shop.test"], Vec::<&str>::new()),
                ),
            ]));
            let bob = crate::authz::judged_for_test(&refs, (200, json, text), &ids);
            assert_eq!(bob.class, "same", "{kind}");
            assert!(bob.identity_partial, "{kind}");
            assert_eq!(bob.reason, None, "{kind}");
            let anon = crate::authz::judged_as_for_test(
                "anon",
                &refs,
                (403, json, br#"{"error":"login first"}"#),
                &ids,
            );
            assert_eq!(anon.class, "denied", "{kind}");
            assert!(anon.identity_partial, "{kind}");
            let flow = outcome(vec![bob, anon]);
            let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
            assert_eq!(found.len(), 1, "{kind}");
            let detail = &found[0].detail;
            assert_eq!(detail["as"], "bob", "{kind}");
            assert_eq!(detail["class"], "same", "{kind}");
            assert_eq!(detail["control"]["session"], "anon", "{kind}");
            assert_eq!(detail["control"]["class"], "denied", "{kind}");
            assert_eq!(detail["identity_partial"], true, "{kind}");
            assert_eq!(
                detail["identity_note"],
                teapot_core::authz::IDENTITY_PARTIAL_NOTE,
                "{kind}"
            );
        }
    }

    #[test]
    fn an_unmasked_same_is_tentative() {
        let mut bob = cell("bob", "same");
        bob.masked = false;
        let flow = outcome(vec![bob, cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        assert_eq!(found[0].confidence, Some(Confidence::Tentative));
    }

    #[test]
    fn a_report_holds_names_words_and_sizes_only() {
        let flow = outcome(vec![cell("bob", "same"), cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9, &BTreeMap::new());
        let text = format!("{:?}", found[0]);
        for word in ["Cookie", "cookie", "sid=", "Authorization", "Bearer"] {
            assert!(!text.contains(word), "{word} in {text}");
        }
    }

    /// The testbed's record at `step` as a reply's parts.
    fn record_at(user: &str, step: u64) -> (Headers, Vec<u8>) {
        let (body, date) = record(user, step).expect("a record");
        let mut headers = Headers::default();
        headers.push("content-type", "application/json");
        headers.push("date", date.as_bytes());
        (headers, body.to_string().into_bytes())
    }

    fn reply((headers, body): &(Headers, Vec<u8>)) -> Reply<'_> {
        Reply {
            status: Some(200),
            headers,
            body,
        }
    }

    fn judge(samples: &[(Headers, Vec<u8>)], candidate: &(Headers, Vec<u8>)) -> Class {
        let more: Vec<Reply<'_>> = samples.iter().skip(2).map(reply).collect();
        classify(
            reply(&samples[0]),
            reply(candidate),
            &Context {
                second_reference: Some(reply(&samples[1])),
                more_references: &more,
                ..Context::default()
            },
        )
        .class
    }

    /// Lead, bn-22hg: the testbed's KNOWN WEAKNESS rows (`race::BASELINE`
    /// `record-same-user` and `record-idor`: samples at steps 0, 1, 2 and
    /// the candidate at 3, where `ref` agreed by luck) read `different`
    /// with three references and `same` once the confirming reference (step
    /// 4) has seen `ref` vary; `record-other-user` stays `different`.
    #[test]
    fn a_confirming_reference_turns_the_by_luck_rows_same_and_not_another_user() {
        let three: Vec<_> = (0..3).map(|s| record_at("alice", s)).collect();
        let mut four = three.clone();
        four.push(record_at("alice", 4));
        let same_user = record_at("alice", 3);
        let other_user = record_at("bob", 3);
        assert!(
            matches!(judge(&three, &same_user), Class::Different { .. }),
            "the weakness the confirmation is for"
        );
        assert_eq!(judge(&four, &same_user), Class::Same);
        assert!(matches!(judge(&four, &other_user), Class::Different { .. }));
    }
}
