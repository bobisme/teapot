//! Handler of `params discover` over `crate::params_discover`.
//!
//! Job kind `params-discover`. Owner: bn-2bvs (M6.5, notes/m6-5-layout.md).
//! Types: `teapot_api::commands::params_discover`; its module doc is the
//! contract.
//!
//! 1. The arguments: classes (`query`, `body`, `header`, `cookie`), batch
//!    size, depth, candidate cap.
//! 2. The flow (`@last` waits for the store as `flows replay` does), its
//!    request whole (`body-incomplete` otherwise) as a new send starts from
//!    it (`Target::of`: a clearance-provenance flow without its captured
//!    cookie and browser identity), its method (not GET or HEAD needs
//!    `--methods all`), the session.
//! 3. The candidates (`teapot_core::param_candidates`): the bundled list,
//!    the inventory's names (one bounded `GROUP BY` of `params`, at most
//!    `Budget::max_observed` rows) and captured scripts (flows whose answer
//!    is JavaScript, not teapot's own active traffic, in flow id order, at
//!    most `Budget::max_scripts`, each read at most one byte past
//!    `Budget::max_script_bytes`, so an oversized one is never loaded
//!    whole).
//! 4. Each class: its slot (`body` refused unless the flow has a urlencoded
//!    or JSON object body that decodes whole; `cookie` refused when a named
//!    or anonymous session, or a live clearance of the host, supplies the
//!    cookies), the names it skips (already there, the session's, framing
//!    headers, clearance identity, too large), its batches, and one probe
//!    built as a run builds it (`params_discover::build`; a class whose
//!    probe cannot be built is refused, `uneditable-body` for a body, before
//!    anything is sent).
//! 5. The estimate (the worst case) is the job's request budget. `--dry-run`
//!    stops here.
//! 6. A job of kind `params-discover` runs [`crate::params_discover::run`]
//!    here; the command waits for it, then for the store.
//!
//! 7. Each name found raises one lead (`params_discover_leads`, bn-1m2s);
//!    the lists of the result hold at most [`MAX_LISTED`] names and lead IDs
//!    with the whole counts, and the stored result of the job names the
//!    names found with their leads.
//!
//! Engine-only: it sends.

use std::collections::BTreeSet;
use std::future::Future;

use asupersync::Cx;
use serde_json::json;
use teapot_api::commands::jobs::MAX_STORED_FOUND;
use teapot_api::commands::params_discover::{
    CandidateSources, ClassResult, Evidence, Found, Inconclusive, JOB_KIND, MAX_LISTED, Methods,
    ParamsDiscover, ParamsDiscoverArgs, ParamsDiscovered, Skipped, TraceStep, reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, CommandLine, Failure as _, Handler, Reply, reason,
};
use teapot_core::decode::decode_body;
use teapot_core::edit::ApplyOptions;
use teapot_core::flow::{BodyPresence, FlowId, Origin};
use teapot_core::param_candidates::{
    Budget, CandidateSet, Harvest, Script, ScriptOutcome, Sources, WORD_LIST,
};
use teapot_core::points::PointClass;
use teapot_core::session::SessionRef;
use teapot_core::shape::Location;
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;

use super::flows::{open_reader, written};
use super::flows_minimise::{item_options, request_body};
use super::flows_replay::{destination, resolve};
use super::jobs::challenge_result;
use super::params_discover_leads as leads;
use super::session_flag::{Chosen, choose};
use crate::authz::is_safe_method;
use crate::engine::EngineCtx;
use crate::jobs::{JobOutcome, JobSpec, StartError};
use crate::params_discover::plan::{self, Outcome, Reason};
use crate::params_discover::probe::{self, Slot};
use crate::params_discover::{ClassPlan, Env, RunOutcome, Stop, Target, build, run};
use crate::replay::{body_note, noted};

/// Most characters of the path shown.
const PATH_SHOWN: usize = 200;

/// Names listed in one skipped or inconclusive row.
const NAMES_SHOWN: usize = 8;

/// `--max-candidates` when not given, and its bounds.
const DEFAULT_MAX_CANDIDATES: u64 = 2000;
const MAX_CANDIDATES: u64 = 10_000;

/// Scripts' response media types (any case, a substring).
const SCRIPT_TYPES: &str = "javascript";

fn shown(text: &str, max: usize) -> String {
    // Recorded before it is cut (bn-13yf), as `flows minimise` does.
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// One class, planned, with what the result says about it.
struct PlannedClass {
    plan: ClassPlan,
    /// The sources of each name.
    sources: Vec<Sources>,
    skipped: Vec<Skipped>,
    estimate: u64,
}

/// Everything decided before a send, shared by the run and the dry run.
struct Planned {
    id: FlowId,
    /// What to say of the stored request ([`body_note`]).
    notes: Vec<Advice>,
    target: Target,
    method: String,
    path: String,
    chosen: Chosen,
    classes: Vec<PlannedClass>,
    set: CandidateSet,
    unread: Unread,
    batch_size: u32,
    max_depth: u32,
    seed: u64,
    seed_source: &'static str,
    marker: String,
    estimate: u64,
    units_left: Option<u64>,
}

fn usage(reason: &'static str, message: String, id: Option<FlowId>) -> CommandError {
    let error = CommandError::usage(reason, message);
    match id {
        Some(id) => error.with_fix(CommandLine::with_ids(
            "teapot params discover {} --class query --dry-run",
            &[&id],
        )),
        None => error.with_fix("teapot params discover --help"),
    }
}

fn classes_of(text: &str) -> Result<Vec<PointClass>, CommandError> {
    let classes = PointClass::parse_list(text)
        .map_err(|e| usage(reasons::BAD_CLASS, format!("--class: {e}"), None))?;
    if let Some(bad) = classes
        .iter()
        .find(|c| matches!(c, PointClass::Path | PointClass::Ambient))
    {
        return Err(usage(
            reasons::BAD_CLASS,
            format!("--class {bad} takes no hidden names: give query, body, header or cookie"),
            None,
        ));
    }
    Ok(classes)
}

fn bounded(
    value: Option<u64>,
    default: u64,
    (low, high): (u64, u64),
    reason: &'static str,
    flag: &str,
) -> Result<u64, CommandError> {
    let v = value.unwrap_or(default);
    if (low..=high).contains(&v) {
        Ok(v)
    } else {
        Err(usage(
            reason,
            format!("{flag} {v} is out of range: give {low} to {high}"),
            None,
        ))
    }
}

/// A store read's error, as a system error.
fn sql_failed<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> CommandError + Copy {
    move |e| CommandError::system(reason::INTERNAL, format!("{what}: {e}"))
}

/// The inventory's names, at most `max + 1` (so a cut shows), in a fixed
/// order: one bounded read of the covering index.
fn observe(reader: &FlowReader, harvest: &mut Harvest, max: usize) -> Result<(), CommandError> {
    let conn = reader.connection();
    let failed = sql_failed("reading the parameter inventory");
    let mut stmt = conn
        .prepare(
            "SELECT location, name FROM params GROUP BY location, name \
             ORDER BY location, name LIMIT ?1",
        )
        .map_err(failed)?;
    let limit = i64::try_from(max.saturating_add(1)).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map([limit], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(failed)?;
    for row in rows {
        let (location, name) = row.map_err(failed)?;
        if let Ok(location) = location.parse::<Location>() {
            harvest.observe(location, &name);
        }
    }
    Ok(())
}

/// The captured scripts' flow ids, in id order, at most `max + 1`; teapot's
/// own active traffic left out.
fn script_flows(reader: &FlowReader, max: usize) -> Result<Vec<FlowId>, CommandError> {
    let conn = reader.connection();
    let failed = sql_failed("listing captured scripts");
    let active: Vec<String> = Origin::ACTIVE
        .iter()
        .map(|o| format!("'{}'", o.as_str()))
        .collect();
    let sql = format!(
        "SELECT id FROM flows WHERE instr(lower(res_content_type), '{SCRIPT_TYPES}') > 0 \
         AND origin NOT IN ({}) ORDER BY id LIMIT ?1",
        active.join(", ")
    );
    let mut stmt = conn.prepare(&sql).map_err(failed)?;
    let limit = i64::try_from(max.saturating_add(1)).unwrap_or(i64::MAX);
    let ids = stmt
        .query_map([limit], |r| r.get::<_, i64>(0))
        .map_err(failed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    Ok(ids
        .into_iter()
        .filter_map(|id| u64::try_from(id).ok().map(FlowId))
        .collect())
}

/// Captured scripts whose body the store does not hold (bn-31z5n).
#[derive(Debug, Clone, Copy, Default)]
struct Unread {
    /// They had not ended.
    open: u64,
    /// Their flow broke off.
    lost: u64,
}

/// The candidates (module doc, step 3), and the scripts not there to read.
fn harvest(
    reader: &FlowReader,
    classes: &[PointClass],
    budget: Budget,
) -> Result<(CandidateSet, Unread), CommandError> {
    let mut harvest = Harvest::new(classes, budget)
        .map_err(|e| usage(reasons::BAD_CLASS, e.to_string(), None))?;
    observe(reader, &mut harvest, budget.max_observed)?;
    let mut scripts = harvest.scripts();
    let mut unread = Unread::default();
    for id in script_flows(reader, budget.max_scripts)? {
        let Ok(Some(flow)) = reader.get(id) else {
            continue;
        };
        let Some(response) = flow.response.as_ref() else {
            continue;
        };
        // A script that is not there whole is not one without names.
        match flow.response_body_presence() {
            BodyPresence::Open => {
                unread.open += 1;
                continue;
            }
            BodyPresence::Lost if response.body.is_none() => {
                unread.lost += 1;
                continue;
            }
            _ => {}
        }
        let read = BodyRead {
            decode: false,
            max_bytes: budget.max_script_bytes.saturating_add(1),
        };
        let Ok(Some(got)) = reader.read_body(id, MessageKind::Response, read) else {
            continue;
        };
        scripts.script(Script {
            flow: id,
            headers: &response.headers,
            body: &got.bytes,
            capture_complete: got.completeness == teapot_core::flow::Completeness::Complete,
        });
    }
    Ok((scripts.finish(), unread))
}

/// The reference body as the edit language reads it (decoded, with the
/// limits a probe is built with), for finding its slot and the names it
/// has; `Err` says why it cannot be read whole. Never the coded bytes in
/// place of the decoded ones: the build of a probe is the final word
/// ([`plan_class`]).
fn readable_body(target: &Target) -> Result<Option<Vec<u8>>, String> {
    let Some(wire) = target.body.as_deref() else {
        return Ok(None);
    };
    let headers = &target.request.headers;
    if !headers.contains(b"content-encoding") {
        return Ok(Some(wire.to_vec()));
    }
    let decoded = decode_body(headers, wire, &ApplyOptions::default().decode)
        .map_err(|e| format!("its Content-Encoding does not decode: {e}"))?;
    if decoded.codings.is_empty() {
        return Ok(Some(wire.to_vec()));
    }
    if !decoded.is_complete() {
        return Err(
            "its Content-Encoding decodes only in part (a limit cut it), so it cannot be edited whole"
                .to_owned(),
        );
    }
    Ok(Some(decoded.data))
}

/// What the session sends in `slot`: its header names, or its cookies'.
fn session_names(ctx: &EngineCtx, slot: Slot, session: Option<&SessionRef>) -> Vec<String> {
    match slot {
        Slot::Header => item_options(ctx, session).fixed_headers,
        Slot::Cookie => match session {
            Some(SessionRef::Named(name)) => ctx
                .sessions
                .sessions()
                .with(name, |s| s.jar.iter().map(|c| c.name.clone()).collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

struct SkipList {
    rows: Vec<Skipped>,
}

impl SkipList {
    fn add(&mut self, reason: &str, name: &str) {
        if let Some(row) = self.rows.iter_mut().find(|r| r.reason == reason) {
            row.count += 1;
            if row.names.len() < NAMES_SHOWN {
                row.names.push(name.to_owned());
            }
        } else {
            self.rows.push(Skipped {
                reason: reason.to_owned(),
                count: 1,
                names: vec![name.to_owned()],
            });
        }
    }
}

/// What every class of one plan is planned with.
struct ClassInputs<'a> {
    ctx: &'a EngineCtx,
    id: FlowId,
    target: &'a Target,
    /// [`readable_body`].
    body: &'a Result<Option<Vec<u8>>, String>,
    set: &'a CandidateSet,
    chosen: &'a Chosen,
    batch_size: u32,
    max_depth: u32,
    marker: &'a str,
}

/// Refuses `class` before a send when its candidates could not reach the
/// target as sent: the cookie class when the session or a clearance
/// supplies the cookies.
fn owns_cookies(inputs: &ClassInputs<'_>, class: PointClass) -> Result<(), CommandError> {
    let id = inputs.id;
    if class != PointClass::Cookie {
        return Ok(());
    }
    if inputs.chosen.reference.is_some() {
        return Err(usage(
            probe::refusals::SESSION_OWNS_COOKIES,
            format!(
                "--class cookie on flow {id}: the session sends its own Cookie field in place of the request's, so no candidate cookie would reach the target (--session none sends the request's)"
            ),
            Some(id),
        ));
    }
    if inputs
        .ctx
        .clearances
        .is_candidate(&inputs.target.destination)
    {
        return Err(usage(
            probe::refusals::CLEARANCE_OWNS_COOKIES,
            format!(
                "--class cookie on flow {id}: a clearance is active for its host and sets cookies of its own names on every send there, so a candidate's value could be replaced"
            ),
            Some(id),
        ));
    }
    Ok(())
}

/// One class (module doc, step 4).
fn plan_class(inputs: &ClassInputs<'_>, class: PointClass) -> Result<PlannedClass, CommandError> {
    let (ctx, id, target) = (inputs.ctx, inputs.id, inputs.target);
    let session = inputs.chosen.reference.as_ref();
    let request = &target.request;
    owns_cookies(inputs, class)?;
    let body = match (class, inputs.body) {
        (PointClass::Body, Err(why)) => {
            return Err(usage(
                probe::refusals::UNEDITABLE_BODY,
                format!("--class body on flow {id}: the body cannot be edited: {why}"),
                Some(id),
            ));
        }
        (_, Ok(body)) => body.as_deref(),
        (_, Err(_)) => None,
    };
    let slot = probe::slot(class, request, body).map_err(|r| {
        usage(
            r.reason,
            format!("--class {class} on flow {id}: {}", r.message),
            Some(id),
        )
    })?;
    let have = probe::existing(slot, request, body, &session_names(ctx, slot, session));
    let (room, per_batch) = probe::room(slot, request, inputs.batch_size as usize);
    let fixed: BTreeSet<String> = session_names(ctx, slot, session)
        .into_iter()
        .map(|n| {
            if slot == Slot::Header {
                n.to_ascii_lowercase()
            } else {
                n
            }
        })
        .collect();
    let screened = probe::screen(slot, inputs.set.of(class), &have, &fixed, room);
    let mut skipped = SkipList { rows: Vec::new() };
    for (reason, name) in &screened.skipped {
        skipped.add(reason, name);
    }
    let names: Vec<String> = screened.kept.iter().map(|c| c.name.clone()).collect();
    let sources: Vec<Sources> = screened.kept.iter().map(|c| c.sources).collect();
    let costs = screened.costs;
    let too_large = skipped
        .rows
        .iter()
        .any(|r| r.reason == probe::skips::TOO_LARGE);
    if per_batch == 0 || (names.is_empty() && too_large) {
        return Err(usage(
            probe::refusals::NO_ROOM,
            format!(
                "--class {class} on flow {id}: the request is too close to the codec's start-line or head limit to add a name there"
            ),
            Some(id),
        ));
    }
    if names.is_empty() {
        return Err(usage(
            reasons::NO_CANDIDATES,
            format!(
                "--class {class} on flow {id}: no candidate name is left to send (each is already there, the session's, or a framing header)"
            ),
            Some(id),
        ));
    }
    let batches = plan::batches(&costs, per_batch, room);
    buildable(inputs, class, slot, &names, &costs, &batches)?;
    let estimate = plan::estimate([batches.as_slice()], inputs.max_depth) - plan::CONTROLS;
    Ok(PlannedClass {
        plan: ClassPlan {
            class,
            slot,
            names,
            batches,
        },
        sources,
        skipped: skipped.rows,
        estimate,
    })
}

/// Builds the largest batch of a class as a run builds it (`build`), and
/// sends nothing: a class whose probes cannot be built is refused here, so
/// a run never spends its controls on a class it cannot probe.
fn buildable(
    inputs: &ClassInputs<'_>,
    class: PointClass,
    slot: Slot,
    names: &[String],
    costs: &[usize],
    batches: &[plan::Batch],
) -> Result<(), CommandError> {
    let id = inputs.id;
    let largest = batches
        .iter()
        .max_by_key(|b| costs[b.start..b.start + b.len].iter().sum::<usize>());
    let Some(batch) = largest else {
        return Ok(());
    };
    let batch_names = names[batch.start..batch.start + batch.len]
        .iter()
        .map(String::as_str);
    let why = match probe::edits(slot, batch_names, inputs.marker) {
        None => "a candidate name the edit language does not take".to_owned(),
        Some(edits) => match build(inputs.target, &edits) {
            Ok(_) => return Ok(()),
            Err(e) => e.kind.to_string(),
        },
    };
    let reason = if matches!(slot, Slot::Form | Slot::Json) {
        probe::refusals::UNEDITABLE_BODY
    } else {
        probe::refusals::UNBUILDABLE
    };
    Err(usage(
        reason,
        format!("--class {class} on flow {id}: a probe cannot be built: {why}"),
        Some(id),
    ))
}

#[allow(clippy::too_many_lines, reason = "the checks of one plan, in order")]
async fn plan(ctx: &EngineCtx, args: &ParamsDiscoverArgs) -> Result<Planned, CommandError> {
    let classes = classes_of(&args.class)?;
    let batch_size = bounded(
        args.batch_size.map(u64::from),
        u64::from(plan::DEFAULT_BATCH),
        (1, u64::from(plan::MAX_BATCH)),
        reasons::BAD_BATCH_SIZE,
        "--batch-size",
    )?;
    let max_depth = bounded(
        args.max_depth.map(u64::from),
        u64::from(plan::DEFAULT_MAX_DEPTH),
        (0, u64::from(plan::MAX_DEPTH)),
        reasons::BAD_MAX_DEPTH,
        "--max-depth",
    )?;
    let max_candidates = bounded(
        args.max_candidates,
        DEFAULT_MAX_CANDIDATES,
        (1, MAX_CANDIDATES),
        reasons::BAD_MAX_CANDIDATES,
        "--max-candidates",
    )?;
    let (batch_size, max_depth) = (
        u32::try_from(batch_size).unwrap_or(plan::DEFAULT_BATCH),
        u32::try_from(max_depth).unwrap_or(plan::DEFAULT_MAX_DEPTH),
    );
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let (id, flow, _) = resolve(&reader, &written, &args.flow)?;
    let body = request_body(&reader, id, &flow)?;
    let (method, target_text) = flow.request.line.as_ref().map_or_else(
        || (String::new(), String::new()),
        |l| {
            (
                String::from_utf8_lossy(l.method.as_bytes()).into_owned(),
                String::from_utf8_lossy(l.target.as_bytes()).into_owned(),
            )
        },
    );
    if args.methods == Methods::Get && !is_safe_method(&method) {
        return Err(CommandError::usage(
            reasons::STATE_CHANGING,
            format!(
                "flow {id} is a {} request: every probe would repeat it, and a method other than GET or HEAD may change state on the target each time",
                shown(&method, 16)
            ),
        )
        .with_fix(CommandLine::with_ids(
            "teapot params discover {} --class body --methods all --yes",
            &[&id],
        )));
    }
    let chosen = choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    let destination = destination(id, &flow)?;
    let budget = Budget {
        max_candidates: usize::try_from(max_candidates).unwrap_or(usize::MAX),
        ..Budget::default()
    };
    let (set, unread) = harvest(&reader, &classes, budget)?;
    drop(reader);
    let (seed, seed_source) = if let Some(seed) = args.seed {
        (seed, "flag")
    } else {
        let mut bytes = [0_u8; 8];
        getrandom::fill(&mut bytes).map_err(|e| {
            CommandError::system(
                reason::INTERNAL,
                format!("no random seed for the marker: {e}"),
            )
        })?;
        (u64::from_le_bytes(bytes), "random")
    };
    let marker = plan::marker(seed);
    let listed = format!("{} {}", shown(&method, 16), shown(&target_text, PATH_SHOWN));
    let target = Target::of(&flow, body, destination, listed)?;
    let body = readable_body(&target);
    let inputs = ClassInputs {
        ctx,
        id,
        target: &target,
        body: &body,
        set: &set,
        chosen: &chosen,
        batch_size,
        max_depth,
        marker: &marker,
    };
    let planned = classes
        .into_iter()
        .map(|class| plan_class(&inputs, class))
        .collect::<Result<Vec<_>, _>>()?;
    let estimate = plan::estimate(planned.iter().map(|c| c.plan.batches.as_slice()), max_depth);
    let units_left = ctx.jobs.plan(estimate, Some(estimate)).ceiling_left;
    Ok(Planned {
        id,
        notes: body_note(&flow).into_iter().collect(),
        path: shown(&target_text, PATH_SHOWN),
        method,
        target,
        chosen,
        classes: planned,
        set,
        unread,
        batch_size,
        max_depth,
        seed,
        seed_source,
        marker,
        estimate,
        units_left,
    })
}

fn sources_of(s: Sources) -> Vec<String> {
    [
        (s.bundled, "bundled"),
        (s.observed, "observed"),
        (s.script, "script"),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, w)| w.to_owned())
    .collect()
}

fn candidate_sources(set: &CandidateSet, unread: Unread) -> CandidateSources {
    let read = set
        .scripts
        .iter()
        .filter(|s| matches!(s.outcome, ScriptOutcome::Read { .. }))
        .count() as u64;
    CandidateSources {
        word_list: format!("{} v{}", WORD_LIST.name, WORD_LIST.version),
        total: set.candidates.len() as u64,
        capped: set.capped,
        observed_read: set.observed_read as u64,
        observed_cut: set.observed_cut,
        scripts_read: read,
        scripts_skipped: set.scripts.len() as u64 - read + set.scripts_unlisted + unread.lost,
        scripts_open: unread.open,
        refused: set.refused.iter().map(|r| r.count).sum(),
    }
}

fn base(p: &Planned) -> ParamsDiscovered {
    ParamsDiscovered {
        job: None,
        state: "planned".to_owned(),
        dry_run: false,
        flow: p.id.0,
        method: shown(&p.method, 16),
        path: p.path.clone(),
        session: p.chosen.used.clone(),
        seed: p.seed,
        seed_source: p.seed_source.to_owned(),
        marker: p.marker.clone(),
        batch_size: p.batch_size,
        max_depth: p.max_depth,
        controls: plan::CONTROLS,
        estimate: p.estimate,
        units: p.estimate,
        units_left: p.units_left,
        within_ceiling: p.units_left.map(|left| p.estimate <= left),
        sent: 0,
        end: None,
        baseline: None,
        classes: p
            .classes
            .iter()
            .map(|c| ClassResult {
                class: c.plan.class.as_str().to_owned(),
                slot: c.plan.slot.as_str().to_owned(),
                outcome: "planned".to_owned(),
                candidates: c.plan.names.len() as u64,
                batches: c.plan.batches.len() as u64,
                estimate: c.estimate,
                skipped: c.skipped.clone(),
                found: Vec::new(),
                found_total: 0,
                inconclusive: Vec::new(),
            })
            .collect(),
        candidates: candidate_sources(&p.set, p.unread),
        trace: Vec::new(),
        evidence: Vec::new(),
        leads: Vec::new(),
        leads_total: 0,
        leads_not_raised: 0,
        summary: String::new(),
    }
}

fn dry_summary(out: &ParamsDiscovered) -> String {
    out.classes
        .iter()
        .map(|c| {
            format!(
                "{}: {} names in {} batches",
                c.class, c.candidates, c.batches
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// bn-31z5n: the scripts whose names were not tried, as they had not ended.
fn open_scripts(out: &ParamsDiscovered) -> Option<Advice> {
    let open = out.candidates.scripts_open;
    (open > 0).then(|| {
        Advice::new(
            AdviceLevel::Info,
            "params-open-scripts",
            format!(
                "{open} captured script(s) had not ended, so the names in them are not among the candidates; run this again when they have ended (teapot flows list state:live)"
            ),
        )
    })
}

/// `--dry-run`: the estimate beside what is left.
fn dry_run(mut out: ParamsDiscovered) -> Reply<ParamsDiscovered> {
    out.dry_run = true;
    out.summary = dry_summary(&out);
    let words = format!(
        "nothing was sent: at most {} requests (the worst case: {} controls, then every batch halved down to single names with a confirmation each); {} units left of the pass ceiling",
        out.estimate,
        out.controls,
        out.units_left
            .map_or_else(|| "unmetered".to_owned(), |n| n.to_string()),
    );
    let over = out.units_left.filter(|left| out.estimate > *left);
    let bound = out.estimate;
    let open = open_scripts(&out);
    let mut reply = Reply::new(out).advise(Advice::new(AdviceLevel::Info, "dry-run", words));
    if let Some(open) = open {
        reply = reply.advise(open);
    }
    if let Some(left) = over {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-over-pass",
            format!(
                "the worst case of {bound} requests is over the {left} units the pass has left: a run that changes many batches may end at the ceiling (pass-stop) with names not judged; a smaller --max-candidates or --max-depth lowers it"
            ),
        ));
    }
    reply
}

fn start_error(e: &StartError) -> CommandError {
    CommandError::new(e.class(), e.reason(), e.to_string()).with_failure_fix(&e)
}

fn spec(args: &ParamsDiscoverArgs, p: &Planned) -> JobSpec {
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            "flow": p.id.0,
            "classes": p.classes.iter().map(|c| c.plan.class.as_str()).collect::<Vec<_>>(),
            "batch_size": p.batch_size,
            "max_depth": p.max_depth,
            "methods": args.methods,
            "seed": p.seed,
            "estimate": p.estimate,
        }),
    )
    .max_requests(p.estimate);
    if let Some(SessionRef::Named(name)) = &p.chosen.reference {
        spec = spec.session(name.as_str());
    }
    spec
}

/// The names of `class` at `start..start + len`, at most [`NAMES_SHOWN`].
fn names_at(c: &ClassPlan, start: usize, len: usize, room: usize) -> Vec<String> {
    c.names
        .iter()
        .skip(start)
        .take(len.min(room))
        .cloned()
        .collect()
}

fn fill(out: &mut ParamsDiscovered, p: &Planned, done: &RunOutcome) {
    for (i, c) in p.classes.iter().enumerate() {
        let row = &mut out.classes[i];
        for f in done.found.iter().filter(|f| f.class == i) {
            row.found.push(Found {
                name: c.plan.names[f.index].clone(),
                sources: sources_of(c.sources[f.index]),
                flows: f.flows.iter().map(|id| id.0).collect(),
                point: leads::point_of(c.plan.slot, &c.plan.names[f.index])
                    .as_str()
                    .to_owned(),
                lead: None,
                not_raised: None,
            });
        }
        for o in &done.outcomes {
            let Outcome::Inconclusive {
                class,
                start,
                len,
                reason,
            } = *o
            else {
                continue;
            };
            if class != i {
                continue;
            }
            let word = reason.as_str();
            if let Some(g) = row.inconclusive.iter_mut().find(|g| g.reason == word) {
                g.count += len as u64;
                let room = NAMES_SHOWN.saturating_sub(g.names.len());
                g.names.extend(names_at(&c.plan, start, len, room));
            } else {
                row.inconclusive.push(Inconclusive {
                    reason: word.to_owned(),
                    count: len as u64,
                    names: names_at(&c.plan, start, len, NAMES_SHOWN),
                });
            }
        }
        row.found_total = row.found.len() as u64;
        let outcome = if !row.found.is_empty() {
            "found"
        } else if !row.inconclusive.is_empty() {
            "inconclusive"
        } else {
            "none"
        };
        outcome.clone_into(&mut row.outcome);
    }
    out.trace = done
        .trace
        .iter()
        .enumerate()
        .map(|(n, s)| TraceStep {
            n: n as u64 + 1,
            kind: s.kind.to_owned(),
            class: s.class.map(|c| p.classes[c].plan.class.as_str().to_owned()),
            depth: s.depth,
            first: s.first as u64,
            count: s.count as u64,
            verdict: s.verdict.to_owned(),
        })
        .collect();
    out.evidence = done
        .found
        .iter()
        .map(|f| {
            let c = &p.classes[f.class].plan;
            Evidence {
                class: c.class.as_str().to_owned(),
                name: c.names[f.index].clone(),
                status: f.status,
                changes: f.changes.clone(),
                more: f.more,
            }
        })
        .collect();
    out.baseline.clone_from(&done.baseline);
    out.sent = done.sent;
    out.units = done.sent;
    out.end = Some(
        done.stop
            .as_ref()
            .map_or("completed", |s| s.reason().as_str())
            .to_owned(),
    );
    out.summary = summary(out);
}

/// `query: found debug; header: none; body: inconclusive (interaction)`.
fn summary(out: &ParamsDiscovered) -> String {
    out.classes
        .iter()
        .map(|c| match c.outcome.as_str() {
            "found" => {
                let shown = c
                    .found
                    .iter()
                    .take(NAMES_SHOWN)
                    .map(|f| f.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = c.found_total.saturating_sub(NAMES_SHOWN as u64);
                if more > 0 {
                    format!("{}: found {shown} and {more} more", c.class)
                } else {
                    format!("{}: found {shown}", c.class)
                }
            }
            "inconclusive" => format!(
                "{}: inconclusive ({})",
                c.class,
                c.inconclusive
                    .iter()
                    .map(|g| g.reason.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            other => format!("{}: {other}", c.class),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Gives each name found its lead, and caps the lists (module doc, step 7).
fn attach(out: &mut ParamsDiscovered, done: &RunOutcome, raised: &leads::Raised) {
    let mut next = vec![0_usize; out.classes.len()];
    for ((f, lead), why) in done.found.iter().zip(&raised.leads).zip(&raised.why) {
        if let Some(found) = out.classes[f.class].found.get_mut(next[f.class]) {
            found.lead = *lead;
            found.not_raised = why.map(str::to_owned);
        }
        next[f.class] += 1;
    }
    let all: Vec<u64> = raised.leads.iter().flatten().copied().collect();
    out.leads_total = all.len() as u64;
    out.leads = all.into_iter().take(MAX_LISTED).collect();
    out.leads_not_raised = raised.dropped;
    for c in &mut out.classes {
        cap(&mut c.found);
    }
    cap(&mut out.evidence);
}

/// `list` held to [`MAX_LISTED`] entries (a list, not a text).
fn cap<T>(list: &mut Vec<T>) {
    list.drain(MAX_LISTED.min(list.len())..);
}

/// The job's stored result: names, lead ids and counts, never a value.
fn stored(out: &ParamsDiscovered) -> serde_json::Value {
    let found_total: u64 = out.classes.iter().map(|c| c.found_total).sum();
    let found: Vec<serde_json::Value> = out
        .classes
        .iter()
        .flat_map(|c| {
            c.found
                .iter()
                .map(|f| json!({"class": c.class, "name": f.name, "lead": f.lead, "not_raised": f.not_raised}))
        })
        .take(MAX_STORED_FOUND)
        .collect();
    let inconclusive: Vec<serde_json::Value> = out
        .classes
        .iter()
        .flat_map(|c| {
            c.inconclusive
                .iter()
                .map(|g| json!({"class": c.class, "reason": g.reason, "count": g.count}))
        })
        .collect();
    json!({
        "flow": out.flow,
        "sent": out.sent,
        "estimate": out.estimate,
        "seed": out.seed,
        "end": out.end,
        "found_total": found_total,
        "found": found,
        "inconclusive": inconclusive,
        "leads_total": out.leads_total,
        "leads_not_raised": out.leads_not_raised,
        "classes": out.classes.iter().map(|c| json!({
            "class": c.class,
            "outcome": c.outcome,
            "found_total": c.found_total,
        })).collect::<Vec<_>>(),
    })
}

fn end_job(job: crate::jobs::JobHandle, out: &ParamsDiscovered, done: &RunOutcome) -> JobOutcome {
    let result = stored(out);
    match &done.stop {
        Some(Stop::Blocked { .. }) => job.fail("challenged", "a challenge answered", result),
        Some(Stop::Unknown { .. }) => {
            job.fail("outcome-unknown", "an answer did not come whole", result)
        }
        Some(Stop::Unbuildable(_)) => job.fail("unbuildable", "a probe could not be built", result),
        _ => job.finish(result),
    }
}

/// Why the run ended early, in words.
fn early(stop: &Stop) -> String {
    match stop {
        Stop::Refused(e) => format!("a send was refused: {} ({})", e.message(), e.reason()),
        Stop::Blocked { flow } => format!(
            "{}: the host is challenged and not cleared, nothing more is judged",
            flow.map_or_else(
                || "the job stopped work on the host after challenges".to_owned(),
                |f| format!("flow {f} was a challenge")
            )
        ),
        Stop::Unknown { flow } => format!(
            "{} was written and no whole answer came; it is not sent again",
            flow.map_or_else(|| "a request".to_owned(), |f| format!("flow {f}"))
        ),
        Stop::Paused => {
            "the session is paused (logged out again after a login), so its answers are not its own"
                .to_owned()
        }
        Stop::Unbuildable(why) => format!("a probe could not be built: {why}"),
        Stop::Ended(ended) => format!(
            "job {} ended {} ({})",
            ended.id,
            ended.state.as_str(),
            ended.reason
        ),
    }
}

fn finished(
    mut out: ParamsDiscovered,
    done: &RunOutcome,
    ended: &JobOutcome,
    late: Option<Advice>,
    lead_failed: Option<&str>,
) -> Reply<ParamsDiscovered> {
    out.job = Some(ended.id);
    ended.state.as_str().clone_into(&mut out.state);
    out.within_ceiling = out.units_left.map(|_| true);
    let first_found = out
        .classes
        .iter()
        .flat_map(|c| c.found.iter())
        .find_map(|f| f.flows.last().copied());
    let unstable = out.classes.iter().any(|c| {
        c.inconclusive
            .iter()
            .any(|g| g.reason == Reason::UnstableBaseline.as_str())
    });
    let mut reply = Reply::new(out.clone()).advise(Advice::new(
        AdviceLevel::Info,
        "discovered",
        format!(
            "job {} ended {}: {} requests sent of at most {}; {}",
            ended.id,
            ended.state.as_str(),
            out.sent,
            out.estimate,
            out.summary
        ),
    ));
    if let Some(open) = open_scripts(&out) {
        reply = reply.advise(open);
    }
    if let Some(late) = late {
        reply = reply.advise(late);
    }
    if out.leads_total > 0 {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "leads",
                format!(
                    "{} leads record the names found (one for each endpoint, point and name; a name found again updates its lead): teapot leads list --rule {}",
                    out.leads_total,
                    teapot_api::commands::params_discover::LEAD_RULE
                ),
            )
            .with_command(CommandLine::fixed(
                "teapot leads list --rule params.discovered",
            )),
        );
    }
    if out.leads_not_raised > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "leads-not-raised",
            format!(
                "{} names found have no lead: a run raises at most {}, the open leads are capped, a request the shape reading did not take whole has no trusted identity (shape-incomplete), and a name that holds a secret raises none; each is still listed as found, with its reason",
                out.leads_not_raised,
                teapot_api::commands::params_discover::MAX_LEADS_RAISED
            ),
        ));
    }
    if unstable {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "unstable-baseline",
            "the unmodified request's answers did not agree, so no change could be told from noise: no batch was sent",
        ));
    }
    if let Some(why) = lead_failed {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            reasons::LEADS_FAILED,
            format!("the names found were not recorded as leads ({why})"),
        ));
    }
    if let Some(stop) = &done.stop {
        return reply.fail_gate(
            reasons::INCOMPLETE,
            format!(
                "the run ended early: {}; every name not judged is inconclusive ({})",
                early(stop),
                stop.reason()
            ),
        );
    }
    if let Some(why) = lead_failed {
        return reply.fail_gate(
            reasons::LEADS_FAILED,
            format!(
                "the names found were not recorded as leads ({why}); the result lists them, and a run again records them"
            ),
        );
    }
    match first_found {
        Some(f) => reply.next(CommandLine::with_ids("teapot flows show {}", &[&f])),
        None => reply,
    }
}

async fn discover(
    ctx: &EngineCtx,
    args: ParamsDiscoverArgs,
) -> Result<Reply<ParamsDiscovered>, CommandError> {
    let planned = plan(ctx, &args).await?;
    let out = base(&planned);
    if args.dry_run {
        return Ok(noted(dry_run(out), &planned.notes));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "params discover has no runtime context")
    })?;
    let job = ctx
        .jobs
        .start(&cx, spec(&args, &planned))
        .await
        .map_err(|e| start_error(&e))?;
    let env = Env {
        sender: &ctx.sessions,
        matcher: ctx.challenges.matcher(),
        session: planned.chosen.reference.clone(),
    };
    let classes: Vec<ClassPlan> = planned.classes.iter().map(|c| c.plan.clone()).collect();
    let done = Box::pin(run(
        &cx,
        &env,
        &job.job_ref(),
        &planned.target,
        &classes,
        planned.max_depth,
        &planned.marker,
    ))
    .await;
    // Return only once the new flows are readable.
    if done.sent > 0 {
        ctx.replay.committed().await;
    }
    let mut out = out;
    fill(&mut out, &planned, &done);
    // The leads are written before the job ends, so its stored result names
    // them, and the writer has committed them when the command returns.
    let raised = leads::raise(
        &leads::Run {
            ctx,
            cx: &cx,
            job: job.job_ref().id().0,
            target: &planned.target,
            classes: &classes,
            marker: &planned.marker,
            done: &done,
        },
        &|f| sources_of(planned.classes[f.class].sources[f.index]),
    )
    .await;
    attach(&mut out, &done, &raised);
    out.units_left = ctx.jobs.plan(0, None).ceiling_left;
    let ended = end_job(job, &out, &done);
    let late = ctx.jobs.end_written(&cx, ended.id).await.advice(ended.id);
    challenge_result(
        ctx,
        ended.id,
        Ok(noted(
            finished(out, &done, &ended, late, raised.failed.as_deref()),
            &planned.notes,
        )),
    )
}

impl Handler<EngineCtx> for ParamsDiscover {
    fn run(
        ctx: &EngineCtx,
        args: ParamsDiscoverArgs,
    ) -> impl Future<Output = Result<Reply<ParamsDiscovered>, CommandError>> + Send {
        discover(ctx, args)
    }

    fn confirm_detail(_ctx: &EngineCtx, args: &ParamsDiscoverArgs) -> Option<String> {
        if args.methods != Methods::All || args.dry_run {
            return None;
        }
        Some(format!(
            "params discover --methods all sends flow {}'s request again for every batch (at most the estimate --dry-run prints): a method other than GET or HEAD repeats its action on the target each time",
            args.flow
        ))
    }
}

#[cfg(test)]
mod tests;
