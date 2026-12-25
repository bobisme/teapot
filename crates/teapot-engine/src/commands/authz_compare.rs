//! Handler of `authz compare` (`crate::authz`, a job).
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::authz_compare`; its module doc is the contract.
//!
//! 1. The arguments: `--sessions` (each name as `--session` would choose it,
//!    `commands::session_flag::choose`; `none` is refused: a comparison
//!    always names who it sends as), `--reference`, the filter (checked
//!    with the words `flows list` uses for a bad one), `[authz]
//!    same-similarity` read from `config.toml` now.
//! 2. The selection ([`crate::authz::select`]) through a read-only store
//!    connection, and the units: 2 per flow plus one per candidate.
//!    `--dry-run` stops here with the count beside the pass ceiling left
//!    and the job's budget (`Jobs::plan`).
//! 3. A job of kind `authz-compare` (settings: the sessions, the reference,
//!    the methods, the flow count, the units; never a value). It runs on
//!    the engine runtime and outlives the command. With `--wait`, the
//!    command waits for the job and reads its stored rows.
//!
//! Level 2 only with `--methods all`: [`Handler::confirm_detail`] says how
//! many state-changing requests go out per session.
//!
//! Engine-only: it sends. The sending is `crate::authz`'s; this file only
//! starts and reports it.

use std::collections::BTreeMap;
use std::future::Future;
use teapot_api::registry::CommandLine;

use asupersync::Cx;
use asupersync::channel::oneshot;
use serde_json::json;
use teapot_api::commands::authz_compare::{
    AuthzCompare, AuthzCompareArgs, AuthzCompared, ClassCounts, CompareRow, JOB_KIND, MAX_ROWS,
    MAX_SESSIONS, Methods, reasons,
};
use teapot_api::commands::crawl::ReasonCount;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Failure as _, Handler, Reply, reason,
};
use teapot_core::filter::Filter;
use teapot_core::session::SessionRef;
use teapot_store::authz::{MAX_PAGE, ResultRow, by_job_after};
use teapot_store::config::Config;
use teapot_store::config::authz::Authz;

use super::flows::{filter_error, open_reader, written};
use super::jobs::{challenge_error, challenge_result};
use super::session_flag::choose;
use crate::authz::identity::{self, Derived, Live, MacroFields};
use crate::authz::{
    Cell, CompareEnv, RunOutcome, SelectOptions, Selection, StoreSink, Target, notes, run, select,
};
use crate::discovery::{SITEMAP_WAIT, behind_notice};
use crate::engine::EngineCtx;
use crate::jobs::{JobHandle, JobOutcome, JobSpec, StartError};
use crate::replay::noted;

/// The reason (and the exit-2 error code) of a comparison whose result
/// rows could not be stored.
const ROWS_UNSTORED: &str = "rows-unstored";

/// The sessions of `--sessions`, each chosen as `--session` would be.
fn candidates(ctx: &EngineCtx, text: &str) -> Result<Vec<SessionRef>, CommandError> {
    let fix = "teapot authz compare --help";
    let mut out: Vec<SessionRef> = Vec::new();
    for word in text.split(',').map(str::trim).filter(|w| !w.is_empty()) {
        let chosen = choose(ctx.sessions.sessions(), Some(word), false)?;
        let Some(session) = chosen.reference else {
            return Err(CommandError::usage(
                "bad-session-name",
                "`none` cannot be compared: name sessions, or `anon` for no credentials",
            )
            .with_fix(fix));
        };
        if !out.contains(&session) {
            out.push(session);
        }
    }
    if out.is_empty() {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "--sessions names no session: give the sessions to compare as, comma-separated (`bob,anon`)",
        )
        .with_fix(fix));
    }
    if out.len() > MAX_SESSIONS {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!(
                "--sessions names {} sessions, at most {MAX_SESSIONS}",
                out.len()
            ),
        )
        .with_fix(fix));
    }
    Ok(out)
}

fn reference(ctx: &EngineCtx, given: Option<&str>) -> Result<Option<SessionRef>, CommandError> {
    let Some(text) = given else {
        return Ok(None);
    };
    let chosen = choose(ctx.sessions.sessions(), Some(text), false)?;
    chosen.reference.map(Some).ok_or_else(|| {
        CommandError::usage(
            "bad-session-name",
            "--reference none: leave --reference out to use each flow's own session",
        )
        .with_fix("teapot authz compare --help")
    })
}

fn same_similarity(ctx: &EngineCtx) -> Result<f64, CommandError> {
    Config::load(&ctx.project.config_path())
        .and_then(|c| c.section::<Authz>())
        .map_err(|e| CommandError::usage("config-invalid", e.to_string()))?
        .resolve()
        .map(|c| c.same_similarity)
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string())
                .with_fix("teapot config set authz.same-similarity 0.95")
        })
}

/// The argument checks and the selection, shared by the run and the
/// confirmation.
struct Planned {
    candidates: Vec<SessionRef>,
    reference: Option<SessionRef>,
    selection: Selection,
    units: u64,
}

fn plan(ctx: &EngineCtx, args: &AuthzCompareArgs) -> Result<Planned, CommandError> {
    let candidates = candidates(ctx, &args.sessions)?;
    let reference = reference(ctx, args.reference.as_deref())?;
    let source = args.filter.join(" ");
    Filter::parse(&source).map_err(|e| filter_error(&source, &e, "authz compare"))?;
    let reader = open_reader(ctx)?;
    let selection = select(
        &reader,
        ctx.sessions.sessions(),
        &SelectOptions {
            filter: &source,
            methods: args.methods,
            all: args.all,
            reference: reference.as_ref(),
            all_origins: args.all_origins,
        },
    )
    .map_err(|e| CommandError::system(reason::INTERNAL, e))?;
    drop(reader);
    let units = selection.targets.iter().map(|t| t.units(&candidates)).sum();
    Ok(Planned {
        candidates,
        reference,
        selection,
        units,
    })
}

fn summary(c: &ClassCounts) -> String {
    // bn-28z2: `own-data` is named when there is one.
    let own = if c.own_data > 0 {
        format!("{} own-data, ", c.own_data)
    } else {
        String::new()
    };
    // Review cr-2htawl: a partial identity check is named too.
    let partial = if c.identity_partial > 0 {
        format!(" ({} identity-partial)", c.identity_partial)
    } else {
        String::new()
    };
    format!(
        "{} same, {own}{} different, {} denied, {} blocked, {} skipped{partial}",
        c.same, c.different, c.denied, c.blocked, c.skipped
    )
}

fn base(args: &AuthzCompareArgs, p: &Planned, ctx: &EngineCtx) -> AuthzCompared {
    let job_plan = ctx.jobs.plan(p.units, args.max_requests);
    let changing_per_session = if args.methods == Methods::All {
        p.selection.state_changing
    } else {
        0
    };
    AuthzCompared {
        job: None,
        state: "planned".to_owned(),
        dry_run: false,
        sessions: p.candidates.iter().map(|s| s.as_str().to_owned()).collect(),
        reference: p.reference.as_ref().map(|r| r.as_str().to_owned()),
        methods: args.methods,
        matched: p.selection.matched,
        flows: p.selection.targets.len() as u64,
        not_taken: p.selection.not_taken,
        skipped_state_changing: p.selection.skipped_state_changing,
        skipped_no_reference: p
            .selection
            .targets
            .iter()
            .filter(|t| t.reference.is_none())
            .count() as u64,
        skipped_body_unknown: p.selection.skipped_body_unknown,
        body_not_known: p.selection.body_not_known,
        state_changing_per_session: changing_per_session,
        units: p.units,
        units_left: job_plan.ceiling_left,
        max_requests: job_plan.max_requests,
        within_ceiling: job_plan.within_ceiling,
        sent: 0,
        counts: ClassCounts::default(),
        skipped_reasons: Vec::new(),
        summary: summary(&ClassCounts::default()),
        rows: Vec::new(),
    }
}

/// The words of the confirmation for `--methods all`.
fn will_send(args: &AuthzCompareArgs, p: &Planned) -> String {
    let names: Vec<&str> = p.candidates.iter().map(SessionRef::as_str).collect();
    format!(
        "authz compare --methods all will send {} state-changing request{} per session (as {}), each also sent twice as its reference session: \
         methods other than GET and HEAD go out again and may change state on the target; {} requests in all over {} flow{}",
        p.selection.state_changing,
        if p.selection.state_changing == 1 { "" } else { "s" },
        names.join(", "),
        p.units,
        p.selection.targets.len(),
        if p.selection.targets.len() == 1 { "" } else { "s" },
    )
    .replace("  ", " ")
        + if args.all { "" } else { " (one flow per endpoint shape)" }
}

fn start_error(e: &StartError) -> CommandError {
    let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
    error = error.with_failure_fix(&e);
    error
}

fn spec(ctx: &EngineCtx, args: &AuthzCompareArgs, p: &Planned) -> JobSpec {
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            "sessions": p.candidates.iter().map(SessionRef::as_str).collect::<Vec<_>>(),
            "reference": p.reference.as_ref().map(SessionRef::as_str),
            "methods": args.methods,
            "all": args.all,
            "all_origins": args.all_origins,
            "flows": p.selection.targets.len(),
            "units": p.units,
        }),
    );
    if let Some(n) = args.max_requests {
        spec = spec.max_requests(n);
    }
    if let Some(reference) = &args.job_reference {
        spec = spec.reference(ctx.project_id.to_string(), reference);
    }
    if let Some(run) = &args.run {
        spec = spec.run(run);
    }
    spec
}

/// The site map's sessions seen per shape key (bn-32pm), the facts the
/// matrix marks `seen-only-as` from; a shape with no node is absent.
type Seen = std::collections::HashMap<String, Vec<String>>;

/// [`Seen`] for the targets. Unreadable: empty, and the cells read as the
/// matrix reads a shape with no node (`public` or `check`).
fn seen_in(ctx: &EngineCtx, targets: &[Target]) -> Seen {
    let Ok(reader) = open_reader(ctx) else {
        return Seen::new();
    };
    let mut out = Seen::new();
    for t in targets {
        if out.contains_key(&t.shape_key) {
            continue;
        }
        if let Ok(Some(sessions)) = teapot_store::authz::seen_in(reader.connection(), &t.shape_key)
        {
            out.insert(t.shape_key.clone(), sessions);
        }
    }
    out
}

/// The newest flow in the store (bn-1ohf), 0 when unreadable.
fn newest_flow(ctx: &EngineCtx) -> u64 {
    open_reader(ctx)
        .ok()
        .and_then(|r| teapot_store::sitemap::newest_flow(r.connection()).ok())
        .unwrap_or(0)
}

/// Read the comparison's durable rows. The end waits for the row writer, so
/// a short read means evidence was removed or could not be read.
fn read_rows(ctx: &EngineCtx, job: u64, expected: u64) -> Result<Vec<ResultRow>, CommandError> {
    if expected == 0 {
        return Ok(Vec::new());
    }
    let reader = open_reader(ctx)?;
    let mut rows = Vec::new();
    let mut after = 0;
    while (rows.len() as u64) < expected {
        let page = by_job_after(reader.connection(), job, after, MAX_PAGE).map_err(|error| {
            CommandError::system(
                "rows-unreadable",
                format!("could not read comparison job {job}'s rows: {error}"),
            )
        })?;
        let Some(last) = page.last() else {
            return Err(CommandError::system(
                "rows-unreadable",
                format!(
                    "comparison job {job} stored {expected} rows but only {} can be read",
                    rows.len()
                ),
            ));
        };
        after = last.id;
        rows.extend(page);
    }
    Ok(rows)
}

/// The counts of the full run, including rows past the display limit.
fn counts(run: &RunOutcome) -> ClassCounts {
    let mut counts = ClassCounts::default();
    for cell in run.flows.iter().flat_map(|flow| &flow.cells) {
        match cell.class {
            "same" => counts.same += 1,
            "own-data" => counts.own_data += 1,
            "different" => counts.different += 1,
            "denied" => counts.denied += 1,
            "blocked" => counts.blocked += 1,
            _ => counts.skipped += 1,
        }
        if cell.identity_partial {
            counts.identity_partial += 1;
        }
    }
    counts
}

/// The skipped cells by reason, the commonest first.
fn skipped_reasons(run: &RunOutcome) -> Vec<ReasonCount> {
    let mut by: BTreeMap<&str, u64> = BTreeMap::new();
    for cell in run.flows.iter().flat_map(|flow| &flow.cells) {
        if cell.class == "skipped" {
            *by.entry(cell.reason.as_deref().unwrap_or("skipped"))
                .or_default() += 1;
        }
    }
    let mut out: Vec<ReasonCount> = by
        .into_iter()
        .map(|(reason, count)| ReasonCount {
            reason: reason.to_owned(),
            count,
        })
        .collect();
    out.sort_by_key(|r| std::cmp::Reverse(r.count));
    out
}

/// What the selection says of request bodies the store does not hold.
fn body_notes(out: &AuthzCompared) -> Vec<Advice> {
    let mut notes = Vec::new();
    if out.skipped_body_unknown > 0 {
        notes.push(Advice::new(
            AdviceLevel::Warn,
            "body-incomplete",
            format!(
                "{} flow(s) were left out: the request had not ended, or its body is not stored",
                out.skipped_body_unknown
            ),
        ));
    }
    if out.body_not_known > 0 {
        notes.push(Advice::new(
            AdviceLevel::Info,
            "body-not-known",
            format!(
                "{} flow(s) broke off and do not say whether the request had a body; each is sent without one",
                out.body_not_known
            ),
        ));
    }
    notes
}

/// Decorate each stored row with its target's presentation and the run's
/// masking flag. The writer stores rows in target and candidate order.
fn rows(
    targets: &[Target],
    seen: &Seen,
    run: &RunOutcome,
    records: Vec<ResultRow>,
) -> (Vec<CompareRow>, Option<CommandLine>) {
    let mut out = Vec::new();
    let mut first_check = None;
    let mut records = records.into_iter();
    for (target, flow) in targets.iter().zip(&run.flows) {
        let marks = notes(
            target.reference.as_ref(),
            &flow.cells,
            seen.get(&target.shape_key).map(Vec::as_slice),
        );
        for ((cell, mark), record) in flow.cells.iter().zip(marks).zip(&mut records) {
            let diff = match (
                record.class.as_str(),
                record.reference_flows.first(),
                record.candidate_flow,
            ) {
                ("same" | "different" | "own-data", Some(r), Some(c)) => {
                    Some(CommandLine::with_ids("teapot flows diff {} {}", &[r, &c]))
                }
                _ => None,
            };
            if first_check.is_none()
                && mark.is_some_and(|m| m != teapot_core::authz::Surprise::Public)
                && let Some(d) = &diff
            {
                first_check = Some(d.clone());
            }
            if out.len() < MAX_ROWS {
                out.push(row(target, record, cell, mark, diff));
            }
        }
    }
    (out, first_check)
}

fn row(
    target: &Target,
    record: ResultRow,
    cell: &Cell,
    surprise: Option<teapot_core::authz::Surprise>,
    diff: Option<CommandLine>,
) -> CompareRow {
    let masked = cell.masked;
    CompareRow {
        flow: record.flow.unwrap_or(target.flow.0),
        shape_key: record.shape_key,
        method: target.method.clone(),
        path: target.path.clone(),
        reference: target.reference.as_ref().map(|r| r.as_str().to_owned()),
        session: record.session,
        class: record.class,
        reason: record.reason,
        identity_partial: record.identity_partial,
        status: record.status,
        length: record.length,
        similarity: record.similarity,
        masked,
        references: record.reference_flows,
        candidate: record.candidate_flow,
        diff,
        note: surprise.map(|mark| mark.compare_note().to_owned()),
        surprise,
        owner: cell.owner.clone(),
    }
}

/// The job's stored result: counts and codes, never a value.
fn stored(run: &RunOutcome, counts: &ClassCounts, flows: usize) -> serde_json::Value {
    json!({
        "flows": flows,
        "flows_done": run.flows.iter().filter(|f| f.ended.is_none()).count(),
        "sent": run.sent,
        "counts": counts,
        "rows_stored": run.stored,
        "rows_unstored": run.unstored,
        "ended_by": run.ended.as_ref().map(|e| e.reason.clone()),
    })
}

/// Ends the job: `failed` with [`ROWS_UNSTORED`] when result rows could
/// not be stored (a comparison `authz matrix` cannot show is no result,
/// lead, bn-2tqj), else as it ended.
fn end_job(job: JobHandle, targets: &[Target], run: &RunOutcome) -> JobOutcome {
    let result = stored(run, &counts(run), targets.len());
    if run.unstored > 0 {
        let message = format!(
            "{} result rows could not be stored, so authz matrix cannot show them",
            run.unstored
        );
        job.fail(ROWS_UNSTORED, &message, result)
    } else {
        job.finish(result)
    }
}

/// The exit-2 error of a run, if it is one: result rows not stored
/// (whatever the job's state), or a job that did not finish.
fn run_error(done: &str, run: &RunOutcome, ended: &JobOutcome) -> Option<CommandError> {
    if run.unstored > 0 {
        return Some(CommandError::system(
            ROWS_UNSTORED,
            format!(
                "{done}; {} result rows could not be stored (capture is not running?), so authz matrix cannot show them: the job ended {}",
                run.unstored,
                ended.state.as_str()
            ),
        ));
    }
    match ended.state.as_str() {
        "completed" | "budget" | "refused-limit" => None,
        _ => Some(CommandError::system(
            "job-stopped",
            format!(
                "{done}; the job did not finish ({})",
                ended.reason.as_deref().unwrap_or("stopped")
            ),
        )),
    }
}

/// What a finished run says, as the reply or the exit-2 error; `notices`
/// are the warning when the job's end row is not readable yet and (bn-1ohf)
/// the one when the site map was behind the words read from it.
fn finished(
    mut out: AuthzCompared,
    targets: &[Target],
    seen: &Seen,
    run: &RunOutcome,
    ended: &JobOutcome,
    read: impl FnOnce() -> Result<Vec<ResultRow>, CommandError>,
    notices: [Option<Advice>; 2],
) -> Result<Reply<AuthzCompared>, CommandError> {
    out.job = Some(ended.id);
    ended.state.as_str().clone_into(&mut out.state);
    out.sent = run.sent;
    // bn-2umc: one rule in every job report: the sends made that count
    // against a pass ceiling, ceiling or not (the need is the dry run's).
    out.units = ended.counters.units;
    out.counts = counts(run);
    out.summary = summary(&out.counts);
    out.skipped_reasons = skipped_reasons(run);
    if !out.skipped_reasons.is_empty() {
        let reasons = (out.skipped_reasons.iter()).map(|r| format!("{} {}", r.count, r.reason));
        let reasons = reasons.collect::<Vec<_>>().join(", ");
        out.summary = format!("{} (skipped: {reasons})", out.summary);
    }
    let done = format!(
        "job {} ended {}: {} requests sent; {}; {} rows stored for authz matrix",
        ended.id,
        ended.state.as_str(),
        run.sent,
        out.summary,
        run.stored
    );
    if let Some(mut error) = run_error(&done, run, ended) {
        for notice in notices.into_iter().flatten() {
            error = error.with_advice(notice);
        }
        return Err(error.with_advice(Advice::next("teapot jobs list")));
    }
    let (rows, first_check) = rows(targets, seen, run, read()?);
    out.rows = rows;
    let mut reply =
        Reply::new(out.clone()).advise(Advice::new(AdviceLevel::Info, "compared", done));
    reply = noted(reply, &body_notes(&out));
    for notice in notices.into_iter().flatten() {
        reply = reply.advise(notice);
    }
    if ended.state.as_str() != "completed" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "job-ended",
            format!(
                "job {} ended {} before every flow was compared ({}); the rest are `skipped` with `job-ended`",
                ended.id,
                ended.state.as_str(),
                ended.reason.as_deref().unwrap_or("a budget")
            ),
        ));
    }
    if out.counts.same > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "same",
            "a `same` marked public, seen-only-as or check (the word authz matrix shows for the cell) means another session got the reference's answer: read the diff, then decide",
        ));
    }
    // Review cr-uxh733: masking explains a cell, it never clears one.
    // bn-2xgm: owner evidence does; the advice is for the rest (and for
    // rows past the listed ones, which this reply does not show).
    let c = &out.counts;
    let cells = c.same + c.own_data + c.different + c.denied + c.blocked + c.skipped;
    let unproven = out
        .rows
        .iter()
        .any(|r| r.surprise == Some(teapot_core::authz::Surprise::OwnData))
        || (out.rows.len() as u64) < cells;
    if out.counts.own_data > 0 && unproven {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "own-data",
            "an `own-data` cell got the reference's answer once each viewer's own identity is masked; that the rest is the viewer's own is not proven: read the diff, then decide",
        ));
    }
    // Review cr-2htawl: a partial identity check clears nothing.
    if out.counts.identity_partial > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "identity-partial",
            "an `identity_partial` cell's identity check was cut (a cap, a cut answer, or a session identity cut while it was derived): what it did not read may name another user, so review it; its class and reason still stand; declare the values that matter with `teapot sessions set NAME --identity VALUES`",
        ));
    }
    Ok(reply.next(first_check.unwrap_or_else(|| CommandLine::fixed("teapot jobs list"))))
}

/// Review cr-uxh733 of bn-28z2: once per session with no declared
/// identity, when a cell was own data that only derived values (a token, a
/// "who am I" answer, the login macro's literals) showed, or when its login
/// macro sends a literal user-name field (th-15oyzi), the reply says what
/// proves it. Session and field names only, never a value; at most
/// `identity::MAX_NOTICE_FIELDS` field names, then a count (th-254jsq).
fn undeclared_notice(
    mut reply: Reply<AuthzCompared>,
    undeclared: &[String],
    macro_fields: &BTreeMap<String, MacroFields>,
) -> Reply<AuthzCompared> {
    let mut named: Vec<&str> = undeclared
        .iter()
        .filter(|u| macro_fields.contains_key(u.as_str()))
        .map(String::as_str)
        .collect();
    for row in &reply.value.rows {
        if row.reason.as_deref() != Some(reasons::IDENTITY_UNDECLARED) {
            continue;
        }
        for name in [row.reference.as_deref(), Some(row.session.as_str())]
            .into_iter()
            .flatten()
        {
            if undeclared.iter().any(|u| u == name) && !named.contains(&name) {
                named.push(name);
            }
        }
    }
    let advice: Vec<Advice> = named
        .iter()
        .map(|name| {
            let word = teapot_api::shell::word(name);
            let message = macro_fields
                .get(*name)
                .and_then(fields_words)
                .map_or_else(
                    || format!(
                        "own-data needs a declared identity for {name} (until then such a page keeps its class); declare it with `teapot sessions set {word} --identity NAME,EMAIL,ID`"
                    ),
                    |(fields, one)| {
                        let (it, values) = if one {
                            ("it", "<value>")
                        } else {
                            ("them", "<value>,<value>")
                        };
                        format!(
                            "own-data needs a declared identity for {name} (until then such a page keeps its class); the login macro sends {fields}, so declare {it} with `teapot sessions set {word} --identity {values}`"
                        )
                    },
                );
            Advice::new(AdviceLevel::Info, "identity-undeclared", message)
        })
        .collect();
    reply.advice.extend(advice);
    reply
}

/// bn-1yzh: once per session one of whose tokens the shared token reader
/// refused (a key twice, nesting too deep; the refusal of `token decode`):
/// that token gave no identity value, never one of two keys, and every
/// cell judged with the session is `identity_partial`. Session names and
/// the refusal only, never a byte of the token.
fn refused_notice(
    mut reply: Reply<AuthzCompared>,
    refused: &BTreeMap<String, teapot_core::codec_text::jwt::Refusal>,
) -> Reply<AuthzCompared> {
    for (name, refusal) in refused {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "identity-token-refused",
            format!(
                "the identity of {name} is partial: a token it sends is not read: {refusal} ({}); no value of it is taken, so every cell with {name} is identity_partial",
                refusal.reason()
            ),
        ));
    }
    reply
}

/// Past this many, the notice's count reads `many`.
const MAX_SHOWN_COUNT: usize = 999;

/// The words for a login macro's user-name fields in the notice, and
/// whether it is one field; `None` with none. At most
/// `identity::MAX_NOTICE_FIELDS` names, then `and N more` (`many` past
/// [`MAX_SHOWN_COUNT`]).
fn fields_words(fields: &MacroFields) -> Option<(String, bool)> {
    let count = |n: usize| {
        if n > MAX_SHOWN_COUNT {
            "many".to_owned()
        } else {
            n.to_string()
        }
    };
    let mut names = String::new();
    for (i, name) in fields.names.iter().enumerate() {
        if i > 0 {
            names.push_str(", ");
        }
        names.push('`');
        names.push_str(name);
        names.push('`');
    }
    match (fields.names.len(), fields.more) {
        (0, 0) => None,
        (1, 0) => Some((format!("a user-name field {names}"), true)),
        (0, more) => Some((
            format!("{} user-name fields whose names are not shown", count(more)),
            false,
        )),
        (_, 0) => Some((format!("the user-name fields {names}"), false)),
        (_, more) => Some((
            format!("the user-name fields {names} and {} more", count(more)),
            false,
        )),
    }
}

/// `--dry-run`: the count beside what is left.
fn dry_run(out: AuthzCompared) -> Reply<AuthzCompared> {
    let words = format!(
        "nothing was sent: {} requests for {} flows (2 each for the reference, plus one per other session); {} units left of the pass ceiling; job budget {}",
        out.units,
        out.flows,
        out.units_left
            .map_or_else(|| "unmetered".to_owned(), |n| n.to_string()),
        out.max_requests
    );
    let short_ceiling = out.within_ceiling == Some(false);
    let short_budget = out.units > out.max_requests;
    let notes = body_notes(&out);
    let reply = Reply::new(out).advise(Advice::new(AdviceLevel::Info, "dry-run", words));
    let mut reply = noted(reply, &notes);
    if short_ceiling {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "ceiling-short",
            "the pass's requests ceiling has fewer units left than the comparison needs",
        ));
    }
    if short_budget {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-short",
            "the job's request budget is smaller than the comparison needs: raise --max-requests or narrow the filter",
        ));
    }
    reply
}

async fn compare(
    ctx: &EngineCtx,
    args: AuthzCompareArgs,
) -> Result<Reply<AuthzCompared>, CommandError> {
    // bn-1ohf: the flows the engine had captured when the command arrived
    // are in the store (the barrier a flow reference waits on), and the
    // newest of them is what the site map is waited up to before a word is
    // read from it.
    let _written = written(ctx).await?;
    let newest = newest_flow(ctx);
    let planned = plan(ctx, &args)?;
    let threshold = same_similarity(ctx)?;
    let mut out = base(&args, &planned, ctx);
    if args.dry_run {
        out.dry_run = true;
        return Ok(dry_run(out));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "authz compare has no runtime context")
    })?;
    preflight(ctx, &planned)?;
    let job_spec = spec(ctx, &args, &planned);
    let Planned {
        candidates,
        selection,
        ..
    } = planned;
    let targets = selection.targets;
    let Derived {
        identities,
        live,
        macro_user_fields,
    } = identities(ctx, &targets, &candidates);
    // Review cr-uxh733: the sessions nothing declared proves own data for.
    let undeclared: Vec<String> = identities
        .iter()
        .filter(|(_, id)| id.declared() == 0)
        .map(|(name, _)| name.clone())
        .collect();
    // bn-1yzh: kept to say which sessions' tokens were refused, at the
    // start and (with --wait) after every send's re-read.
    let kept = std::sync::Arc::clone(&live);
    let (completion, mut finished_run) = oneshot::channel();
    let id = in_background(
        ctx,
        &cx,
        job_spec,
        targets,
        candidates,
        Judging {
            threshold,
            identities: live,
        },
        args.wait.then_some(completion),
    )
    .await?;
    if args.wait {
        let Completed { targets, run, end } = finished_run.recv(&cx).await.map_err(|_| {
            challenge_error(
                ctx,
                id,
                CommandError::system(
                    reason::INTERNAL,
                    format!("comparison job {id}'s task ended without a result"),
                )
                .with_advice(Advice::next("teapot jobs list")),
            )
        })?;
        // bn-2tqj: `jobs list` shows the end once this answers.
        let late = ctx.jobs.end_written(&cx, id).await.advice(id);
        // bn-1ohf: the site map folds behind the writer: wait for it to
        // reach the newest flow written when the command started, then
        // read; past the bound the words are the map's as it is, and the
        // answer says so.
        let notice = behind_notice(ctx.discovery.progress(), newest, SITEMAP_WAIT).await;
        let seen = seen_in(ctx, &targets);
        return challenge_result(
            ctx,
            id,
            finished(
                out,
                &targets,
                &seen,
                &run,
                &end,
                || read_rows(ctx, id, run.stored),
                [late, notice],
            )
            .map(|reply| undeclared_notice(reply, &undeclared, &macro_user_fields))
            .map(|reply| refused_notice(reply, &kept.refused())),
        );
    }
    out.job = Some(id);
    "running".clone_into(&mut out.state);
    challenge_result(ctx, id, Ok(refused_notice(noted(Reply::new(out.clone()), &body_notes(&out)), &kept.refused())
        .advise(Advice::new(
            AdviceLevel::Info,
            "running",
            format!(
                "job {id} runs in the engine; its rows are stored one flow at a time; `teapot jobs list` shows when it ends, `--wait` waits for it"
            ),
        ))
        .next("teapot jobs list")))
}

/// bn-e3up: before the job starts, every destination it would send to is
/// checked for the stop, window, scope and pass as a send is. A refusal ends
/// the command at once, no job exists, and its `requests-sent` advice says 0.
/// The job keeps its own handling of refusals that come later.
fn preflight(ctx: &EngineCtx, planned: &Planned) -> Result<(), CommandError> {
    let mut seen = std::collections::BTreeSet::new();
    for target in &planned.selection.targets {
        let (Some(_), Ok((message, destination))) = (&target.reference, &target.request) else {
            continue;
        };
        let key = format!(
            "{}://{}:{}",
            destination.scheme.as_str(),
            destination.host,
            destination.port
        );
        if !seen.insert(key) {
            continue;
        }
        let send = crate::replay::Send::replay(message.clone(), destination.clone(), None);
        ctx.sessions
            .preflight_send(&send)
            .map_err(|refused| refused.command())?;
    }
    Ok(())
}

/// bn-28z2: the identities of every session the run sends as, references
/// included (`crate::authz::identity`). Never shown.
fn identities(ctx: &EngineCtx, targets: &[Target], candidates: &[SessionRef]) -> Derived {
    let mut sessions: Vec<SessionRef> = candidates.to_vec();
    for t in targets {
        if let Some(r) = &t.reference
            && !sessions.contains(r)
        {
            sessions.push(r.clone());
        }
    }
    let reader = open_reader(ctx).ok();
    identity::derive(
        ctx.sessions.sessions(),
        &ctx.project,
        reader.as_ref(),
        &sessions,
    )
}

/// How the run judges: `[authz] same-similarity` and the identities, kept
/// in step with each session (review cr-2htawl of bn-28z2).
struct Judging {
    threshold: f64,
    identities: std::sync::Arc<Live>,
}

struct Completed {
    targets: Vec<Target>,
    run: RunOutcome,
    end: JobOutcome,
}

/// The engine task owns the job across both acknowledgements. A waiter
/// dropping either receiver has no effect on the comparison.
async fn in_background(
    ctx: &EngineCtx,
    cx: &Cx,
    job_spec: JobSpec,
    targets: Vec<Target>,
    candidates: Vec<SessionRef>,
    judging: Judging,
    completion: Option<oneshot::Sender<Completed>>,
) -> Result<u64, CommandError> {
    let (tx, mut rx) = oneshot::channel::<Result<u64, CommandError>>();
    let jobs = ctx.jobs.clone();
    let sender = ctx.sessions.clone();
    let matcher = ctx.challenges.matcher();
    let sink = StoreSink::new(ctx.capture.clone());
    let clock = ctx.clock.clone();
    let spawned = ctx.tasks.0.try_spawn_with_cx(move |tcx| async move {
        let job = match jobs.start(&tcx, job_spec).await {
            Ok(job) => job,
            Err(e) => {
                let _ = tx.send_blocking(Err(start_error(&e)));
                return;
            }
        };
        let _ = tx.send_blocking(Ok(job.id().0));
        let env = CompareEnv {
            sender: &sender,
            matcher,
            same_similarity: judging.threshold,
            identities: judging.identities,
        };
        let done = Box::pin(run(
            &tcx,
            &env,
            &job.job_ref(),
            &targets,
            &candidates,
            Some(&sink),
            &clock,
        ))
        .await;
        let ended = end_job(job, &targets, &done);
        tracing::info!(
            job = ended.id,
            state = ended.state.as_str(),
            sent = done.sent,
            "authz compare ended"
        );
        if let Some(completion) = completion {
            let _ = completion.send_blocking(Completed {
                targets,
                run: done,
                end: ended,
            });
        }
    });
    if let Err(e) = spawned {
        return Err(CommandError::system(
            reason::INTERNAL,
            format!("the comparison's task did not start: {e}"),
        ));
    }
    rx.recv(cx).await.map_err(|_| {
        CommandError::system(
            reason::INTERNAL,
            "the comparison's task ended before it started its job",
        )
    })?
}

impl Handler<EngineCtx> for AuthzCompare {
    fn run(
        ctx: &EngineCtx,
        args: AuthzCompareArgs,
    ) -> impl Future<Output = Result<Reply<AuthzCompared>, CommandError>> + Send {
        let checked = teapot_api::commands::requests::check_run_ref(
            args.run.as_deref(),
            args.job_reference.as_deref(),
        );
        async move {
            checked?;
            compare(ctx, args).await
        }
    }

    fn confirm_detail(ctx: &EngineCtx, args: &AuthzCompareArgs) -> Option<String> {
        if args.methods != Methods::All {
            return None;
        }
        let planned = plan(ctx, args).ok()?;
        Some(will_send(args, &planned))
    }
}

#[cfg(test)]
mod tests {
    use teapot_api::registry::ErrorClass;
    use teapot_store::jobs::{JobCounters, JobState};

    use super::*;

    fn ended(state: JobState, reason: Option<&str>) -> JobOutcome {
        JobOutcome {
            id: 7,
            kind: JOB_KIND.to_owned(),
            state,
            reason: reason.map(str::to_owned),
            counters: JobCounters::default(),
            result: json!({}),
        }
    }

    /// bn-2tqj (lead): result rows not stored are an error (exit 2), not a
    /// warning, whatever ended the job; without them a run ends as before.
    #[test]
    fn rows_not_stored_are_an_exit_2_error_whatever_ended_the_job() {
        let unstored = RunOutcome {
            unstored: 2,
            stored: 1,
            ..RunOutcome::default()
        };
        for (state, reason) in [
            (JobState::Failed, Some(ROWS_UNSTORED)),
            (JobState::Budget, Some("budget-requests")),
            (JobState::Stopped, Some("operator")),
        ] {
            let error = run_error("done", &unstored, &ended(state, reason)).expect("an error");
            assert_eq!(error.reason(), ROWS_UNSTORED, "{state}");
            assert_eq!(error.class(), ErrorClass::System, "{state}");
            assert!(
                error.message().contains("2 result rows"),
                "{}",
                error.message()
            );
        }
        let stored = RunOutcome::default();
        assert!(run_error("done", &stored, &ended(JobState::Completed, None)).is_none());
        assert!(
            run_error(
                "done",
                &stored,
                &ended(JobState::Budget, Some("budget-requests"))
            )
            .is_none()
        );
        let stopped = run_error("done", &stored, &ended(JobState::Stopped, Some("operator")))
            .expect("an error");
        assert_eq!(stopped.reason(), "job-stopped");
    }

    fn compared() -> AuthzCompared {
        AuthzCompared {
            job: None,
            state: "planned".to_owned(),
            dry_run: false,
            sessions: vec!["alice".to_owned()],
            reference: None,
            methods: Methods::Get,
            matched: 0,
            flows: 0,
            not_taken: 0,
            skipped_state_changing: 0,
            skipped_no_reference: 0,
            skipped_body_unknown: 0,
            body_not_known: 0,
            state_changing_per_session: 0,
            units: 0,
            units_left: None,
            max_requests: 0,
            within_ceiling: None,
            sent: 0,
            counts: ClassCounts::default(),
            skipped_reasons: Vec::new(),
            summary: String::new(),
            rows: Vec::new(),
        }
    }

    fn kinds(advice: &[Advice]) -> Vec<String> {
        advice.iter().map(|a| a.kind.to_string()).collect()
    }

    /// bn-1ohf: the `sitemap-behind` notice reaches the person when the
    /// compare succeeds (in the reply) and when it fails (in the exit-2
    /// error), whichever slot of `notices` it is in, and with the other
    /// notice beside it.
    #[test]
    fn the_site_map_notice_is_in_the_reply_and_in_the_error_in_either_slot() {
        let behind = || {
            crate::discovery::behind_advice(&crate::discovery::Caught::Behind {
                watermark: 3,
                target: 9,
            })
        };
        let late = || Some(Advice::new(AdviceLevel::Warn, "job-row-late", "late"));
        let slots: [[Option<Advice>; 2]; 3] =
            [[late(), behind()], [behind(), late()], [behind(), None]];
        for notices in slots {
            let both = notices.iter().flatten().count() == 2;
            // Success: a completed job.
            let reply = finished(
                compared(),
                &[],
                &Seen::new(),
                &RunOutcome::default(),
                &ended(JobState::Completed, None),
                || Ok(Vec::new()),
                notices.clone(),
            )
            .expect("a reply");
            let got = kinds(&reply.advice);
            assert!(got.contains(&"sitemap-behind".to_owned()), "{got:?}");
            assert_eq!(got.contains(&"job-row-late".to_owned()), both, "{got:?}");
            // Failure: a job that did not finish.
            let error = finished(
                compared(),
                &[],
                &Seen::new(),
                &RunOutcome::default(),
                &ended(JobState::Stopped, Some("operator")),
                || panic!("a stopped run does not read its rows for the reply"),
                notices,
            )
            .expect_err("an error");
            assert_eq!(error.reason(), "job-stopped");
            let got = kinds(error.advice());
            assert!(got.contains(&"sitemap-behind".to_owned()), "{got:?}");
            assert_eq!(got.contains(&"job-row-late".to_owned()), both, "{got:?}");
        }
        // No notice, none in the answer.
        let reply = finished(
            compared(),
            &[],
            &Seen::new(),
            &RunOutcome::default(),
            &ended(JobState::Completed, None),
            || Ok(Vec::new()),
            [None, None],
        )
        .expect("a reply");
        assert!(!kinds(&reply.advice).contains(&"sitemap-behind".to_owned()));
    }

    /// th-15oyzi: a session with nothing declared whose login macro sends a
    /// literal user-name field gets the notice naming the field, even when
    /// no cell needed it; a declared session gets none. Only names reach
    /// the notice: it is given no value.
    #[test]
    fn a_macro_only_session_is_told_which_field_to_declare() {
        let named = |names: &[&str], more: usize| MacroFields {
            names: names.iter().map(|n| (*n).to_owned()).collect(),
            more,
        };
        let fields: BTreeMap<String, MacroFields> = [
            ("alice".to_owned(), named(&["login_hint"], 0)),
            ("carol".to_owned(), named(&["username", "email"], 0)),
            ("bob".to_owned(), named(&["username"], 0)),
            (
                "erin".to_owned(),
                named(&["user0", "user1", "user2", "user3"], 19_996),
            ),
            ("frank".to_owned(), named(&["login"], 12)),
            ("gina".to_owned(), named(&[], 3)),
        ]
        .into();
        // bob declared an identity: not in the undeclared list.
        let undeclared = [
            "alice".to_owned(),
            "carol".to_owned(),
            "dave".to_owned(),
            "erin".to_owned(),
            "frank".to_owned(),
            "gina".to_owned(),
        ];
        let reply = undeclared_notice(Reply::new(compared()), &undeclared, &fields);
        let notices: Vec<&str> = reply
            .advice
            .iter()
            .filter(|a| a.kind == "identity-undeclared")
            .map(|a| a.message.as_str())
            .collect();
        assert_eq!(
            notices,
            [
                "own-data needs a declared identity for alice (until then such a page keeps its class); the login macro sends a user-name field `login_hint`, so declare it with `teapot sessions set alice --identity <value>`",
                "own-data needs a declared identity for carol (until then such a page keeps its class); the login macro sends the user-name fields `username`, `email`, so declare them with `teapot sessions set carol --identity <value>,<value>`",
                "own-data needs a declared identity for erin (until then such a page keeps its class); the login macro sends the user-name fields `user0`, `user1`, `user2`, `user3` and many more, so declare them with `teapot sessions set erin --identity <value>,<value>`",
                "own-data needs a declared identity for frank (until then such a page keeps its class); the login macro sends the user-name fields `login` and 12 more, so declare them with `teapot sessions set frank --identity <value>,<value>`",
                "own-data needs a declared identity for gina (until then such a page keeps its class); the login macro sends 3 user-name fields whose names are not shown, so declare them with `teapot sessions set gina --identity <value>,<value>`",
            ],
            "{notices:#?}"
        );
    }
}
