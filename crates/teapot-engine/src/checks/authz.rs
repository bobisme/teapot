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
//! small difference), and only when a control holds: the anonymous cell,
//! or another named session's, is `denied` or `different`. When the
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
//! # Cells
//!
//! Every cell (owner excluded) is stored in `authz_results` under the scan's
//! job, as `authz compare` stores its own, so `authz matrix` reads a scan's
//! comparisons too.
//!
//! Owner: bn-3twn (M5, notes/m5-layout.md).

use std::collections::BTreeMap;
use std::sync::Arc;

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

use crate::authz::{Cell, CompareEnv, FlowOutcome, Sending, StoreSink, Target, compare_flow_with};
use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport};
use crate::lua::ops::check::{ActiveOutcome, ActiveRun};
use crate::replay::Message;
use crate::scan::run::ScanCheck;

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
    if let Some(s) = skipped
        && planned.skipped.len() < LISTED
    {
        planned.skipped.push(ReasonCount {
            reason: s.reason.to_owned(),
            count: planned.endpoints,
        });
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

/// One work item of the scan: the comparison at one endpoint (module
/// docs). `named` is `--sessions` (the report's settings). `Err` is the
/// skip word of an endpoint skipped before anything was sent.
///
/// # Errors
///
/// [`skips::NO_OWNER`] or [`skips::OWNER_NOT_NAMED`].
pub async fn run(
    cx: &Cx,
    engine: &Arc<EngineCtx>,
    run: &ActiveRun,
    named: &[String],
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
        request: Some((
            Message::Request {
                request: Box::new(active.request.clone()),
                body,
            },
            active.destination.clone(),
        )),
    };
    let env = CompareEnv {
        sender: &engine.sessions,
        matcher: engine.challenges.matcher(),
        same_similarity: same_similarity(engine),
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
    for report in reports(&owner, &flow, &active.endpoint, run.job.id().0) {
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
        "status": cell.status,
        "length": cell.length,
        "similarity": cell.similarity,
    })
}

/// The control of `other`'s `same`: the anonymous cell, else another named
/// session's, that is `denied` or `different`. `None` when no control
/// holds (anonymous got the same answer too: public by design; or no
/// control was judged).
fn control<'a>(cells: &'a [Cell], other: &Cell) -> Option<&'a Cell> {
    let refused_or_other = |c: &&Cell| c.class == "denied" || c.class == "different";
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

/// The findings of one compared endpoint (module docs, "A finding").
fn reports(
    owner: &SessionRef,
    flow: &FlowOutcome,
    endpoint: &teapot_core::findings::Endpoint,
    job: u64,
) -> Vec<CheckReport> {
    // The word `authz compare` prints on each cell (`check`, `public`).
    let words = crate::authz::notes(Some(owner), &flow.cells, None);
    let owner = owner.as_str();
    let mut out = Vec::new();
    for (cell, word) in flow.cells.iter().zip(words) {
        if cell.class != "same" || cell.session == teapot_core::session::ANON {
            continue;
        }
        let Some(control) = control(&flow.cells, cell) else {
            continue;
        };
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
            "status": cell.status,
            "length": cell.length,
            "masked": cell.masked,
            "references": flow.references.len(),
            "confirmed": flow.confirmed,
            "control": facts(control),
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
        if let Some(id) = control.candidate {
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
        let found = reports(&alice(), &flow, &endpoint(), 9);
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
        assert!(reports(&alice(), &public, &endpoint(), 9).is_empty());
        // No control was judged (a challenge, a skip).
        let unjudged = outcome(vec![cell("bob", "same"), cell("anon", "blocked")]);
        assert!(reports(&alice(), &unjudged, &endpoint(), 9).is_empty());
        // A blocked or different answer of the other session is not `same`.
        let blocked = outcome(vec![cell("bob", "blocked"), cell("anon", "denied")]);
        assert!(reports(&alice(), &blocked, &endpoint(), 9).is_empty());
        let other = outcome(vec![cell("bob", "different"), cell("anon", "denied")]);
        assert!(reports(&alice(), &other, &endpoint(), 9).is_empty());
        // An unrelated session that is refused is a control too.
        let unrelated = outcome(vec![
            cell("bob", "same"),
            cell("carol", "denied"),
            cell("anon", "skipped"),
        ]);
        let found = reports(&alice(), &unrelated, &endpoint(), 9);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].detail["control"]["session"], "carol");
    }

    #[test]
    fn an_unmasked_same_is_tentative() {
        let mut bob = cell("bob", "same");
        bob.masked = false;
        let flow = outcome(vec![bob, cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9);
        assert_eq!(found[0].confidence, Some(Confidence::Tentative));
    }

    #[test]
    fn a_report_holds_names_words_and_sizes_only() {
        let flow = outcome(vec![cell("bob", "same"), cell("anon", "denied")]);
        let found = reports(&alice(), &flow, &endpoint(), 9);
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
