//! `flows replay --macro NAME --step N` (plan 9.8): step N of a macro with a
//! value changed, while everything it depends on is fresh.
//!
//! Owner: bn-wyh7 (M4, notes/m4-layout.md). Arguments and result:
//! `teapot_api::commands::flows_replay` (`MacroReplay`).
//!
//! One job of kind `replay-macro` (settings `{macro, step, session}`, the
//! session on its row), and N units, one per step sent, through the macro
//! runner (`crate::macros::run`) and so through the session sender:
//!
//! 1. Steps `1..N-1` run fresh with `run_in_job` inside that job, so the
//!    runner's rules hold unchanged: one admission and one unit per sent
//!    step, redirects not followed, an unknown outcome stops the call and is
//!    never sent again, `extract-missing`, `blocked` and every refusal stop it
//!    before step N, and step N is then **not sent** (its report is
//!    `not-run`). The variables they bound come back in the outcome.
//! 2. Step N goes through `run_edited_step`, the runner's own step with a
//!    hook: the compute command, the origin rule (`session-origin` for a
//!    `{{secret:...}}` or `{{session.header...}}` toward a destination
//!    outside the session's origins), the rendering and the substitutions are
//!    the runner's, with the variables of step 1; then `--body`, each
//!    `--set` and each `--header` apply to the built request, in that order
//!    (the edit language of `flows replay`). An edit therefore wins over a
//!    substitution for the location it names, and the result lists the
//!    substitutions an edit replaced (their locations: names, not values).
//!    The names the macro substituted and the names the edits wrote are the
//!    send's `set_by_caller`, so the session's CSRF tracking leaves them.
//! 3. The request goes to the macro's destination and nowhere else: the
//!    step's scheme, host and port stay the file's. An edit that moves the
//!    destination is refused (`edit-moves-destination`); when the step
//!    carries a secret or session reference an edited `Host` header is
//!    refused too, so no edit can make a credential go where the origin rule
//!    did not look.
//! 4. `--dry-run` sends nothing and starts no job: it lists steps `1..N` with
//!    the ones that change state, the units and the substitutions the edits
//!    would replace. It cannot show the request (its values are what the
//!    steps before would extract).
//!
//! Values never print: the result, the errors, the job's row and the advice
//! hold step numbers, statuses, names and lengths. The step's extract rules
//! do not run (nothing follows it). The session is chosen as every sender
//! does (`commands::session_flag::choose`: `--session NAME`, `anon`, `none`,
//! else the project default); a macro that names a secret or a session
//! reference needs a named session (`macro-needs-session` otherwise). The
//! result names the session and its source, and the header names the origin
//! rule kept off step N (`withheld`, names only).

use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use serde_json::json;
use teapot_api::commands::flows_replay::{FlowReplayed, FlowsReplayArgs, MacroReplay};
use teapot_api::commands::macros_run::VariableSet;
use teapot_api::commands::sessions::{CsrfUsed, SessionUsed, WithheldHeaders};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Failure as _, Reply, reason};
use teapot_core::edit::{
    ApplyErrorKind, ApplyOptions, Edit, EditArgs, EditList, Location, Source, parse_edits,
};
use teapot_core::flow::Destination;
use teapot_core::flow::connection::HostEdit;
use teapot_core::macros::{Macro, Reference, Step, SubAt};
use teapot_core::session::SessionRef;
use teapot_store::export::redact::Redactor;
use teapot_store::macros::MacroDir;

use super::flows_replay::{origin_text, read_file};
use super::jobs::{challenge_error, challenge_result};
use super::macros_run::{planned_step, step_run};
use super::session_flag::{Chosen, choose, csrf_used, withheld_advice, withheld_headers};
use crate::engine::EngineCtx;
use crate::jobs::JobSpec;
use crate::macros::run::{
    Built, MacroEnv, MacroOutcome, StepRefresh, StoreSecrets, Variables, check,
    literal_destination, run_edited_step, run_in_job,
};
use crate::replay::{Message, SendError};
use crate::sessions::history_refresh as refresh;

/// The kind of the job a macro replay is (`jobs.kind`).
pub const JOB_KIND: &str = "replay-macro";

fn usage(message: impl Into<String>) -> CommandError {
    CommandError::usage(reason::INVALID_ARGUMENTS, message).with_fix("teapot flows replay --help")
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The arguments that make sense for a macro step, and the step number
/// (from 1) checked against the macro.
fn check_args(args: &FlowsReplayArgs) -> Result<(String, u32), CommandError> {
    let Some(name) = args.macro_name.clone() else {
        return Err(usage("--step needs --macro NAME"));
    };
    if args.flow.is_some() {
        return Err(usage(
            "give a flow or --macro NAME --step N, not both: the request is step N of the macro",
        ));
    }
    let Some(step) = args.step else {
        return Err(usage("--macro NAME needs --step N (from 1)").with_fix(
            CommandLine::with_classed("teapot macros show {}", &[(ArgClass::Filter, &name)]),
        ));
    };
    if args.headed && !args.solve {
        return Err(usage("--headed needs --solve for a macro replay"));
    }
    if args.http1 && args.http2 {
        return Err(CommandError::usage(
            "http-version-conflict",
            "--http1 and --http2 are alternatives: give at most one",
        )
        .with_fix("teapot flows replay --help"));
    }
    for (given, flag) in [
        (args.as_sent, "--as-sent"),
        (args.raw_file.is_some(), "--raw-file"),
        (args.request.is_some(), "--request"),
        (args.times != 1, "--times"),
        (args.follow > 0, "--follow"),
    ] {
        if given {
            return Err(usage(format!(
                "{flag} does not apply to a macro step: it is rendered by the runner and sent once, redirects not followed; use --set, --header and --body"
            )));
        }
    }
    Ok((name, step))
}

/// The edits of the call, parsed (`--body` first, then each `--set`, then
/// each `--header`).
fn parse(args: &FlowsReplayArgs) -> Result<EditList, CommandError> {
    let mut files = |source: &Source| match source {
        Source::File(path) => read_file(path),
        Source::Stdin => Err(
            "standard input is read by the CLI (`--body -`); write @/absolute/path for a file"
                .to_owned(),
        ),
    };
    parse_edits(
        &EditArgs {
            sets: &args.set,
            headers: &args.header,
            body: args.body.as_deref(),
        },
        &mut files,
    )
    .map_err(|e| {
        CommandError::usage("invalid-edit", e.to_string()).with_fix("teapot flows replay --help")
    })
}

/// True when the step has a `{{secret:...}}` or `{{session.header...}}`.
fn carries_credentials(index: usize, step: &Step) -> bool {
    step.templates(index).iter().any(|(_, template)| {
        template
            .references()
            .any(|r| matches!(r, Reference::Secret { .. } | Reference::SessionHeader(_)))
    })
}

/// True when `edit` writes the location of substitution `at`.
fn replaces(edit: &Edit, at: &SubAt) -> bool {
    let path = at.path();
    match (edit, at.location()) {
        (
            Edit::Json { path: p, .. }
            | Edit::JsonAdd { path: p, .. }
            | Edit::JsonRemove { path: p },
            Location::Json | Location::JsonAdd,
        ) => p.to_string() == path,
        (Edit::Form { name, .. } | Edit::FormRemove { name }, Location::Form)
        | (Edit::Query { name, .. } | Edit::QueryRemove { name }, Location::Query)
        | (Edit::Cookie { name, .. } | Edit::CookieRemove { name }, Location::Cookie) => {
            name == path
        }
        // bn-3pn5: `form#<n>:` writes one field of the name; `form:name` and
        // `form#1:name` both write the first.
        (Edit::FormNth { name, nth, .. }, Location::Form)
        | (Edit::QueryNth { name, nth, .. }, Location::Query) => {
            name == path && at.nth().map_or_else(|| nth.get() == 1, |n| n == *nth)
        }
        (Edit::Header { name, .. }, Location::Header) => name.eq_ignore_ascii_case(path),
        // A new body replaces everything the body substitutions wrote.
        (Edit::Path { .. }, Location::Path)
        | (Edit::Body { .. }, Location::Json | Location::JsonAdd | Location::Form) => true,
        _ => false,
    }
}

/// The substitutions of `locations` some edit of `list` replaces, once each.
fn replaced_by(list: &EditList, locations: &[SubAt]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for at in locations {
        if list.iter().any(|e| replaces(e, at)) && !out.iter().any(|o| o == at.as_str()) {
            out.push(at.as_str().to_owned());
        }
    }
    out
}

/// What the hook leaves for the result.
#[derive(Default)]
struct Applied {
    replaced: Vec<String>,
    notes: Vec<String>,
}

/// Applies `list` to the built request of step `index` (module docs, 2 and
/// 3). The destination and, with credentials, the `Host` header stay the
/// macro's.
fn apply_edits(
    list: &EditList,
    credentials: bool,
    mut built: Built,
    applied: &mut Applied,
) -> Result<Built, CommandError> {
    let before = built.request.clone();
    let edited = list
        .apply(&before, None, &ApplyOptions::default())
        .map_err(|e| match &e.kind {
            ApplyErrorKind::Incomplete(body) => {
                CommandError::from(&SendError::BodyIncomplete(body.completeness))
            }
            _ => CommandError::usage("invalid-edit", e.to_string())
                .with_fix("teapot flows replay --help"),
        })?;
    let destination = Destination::edited(
        &built.url.destination,
        &before,
        &edited.request,
        HostEdit::HeaderOnly,
    );
    let host_moved = before.headers.get(b"host") != edited.request.headers.get(b"host");
    if destination != built.url.destination || (credentials && host_moved) {
        return Err(CommandError::refused(
            "edit-moves-destination",
            format!(
                "an edit changes where the step goes ({}); a macro step keeps its scheme, host and port{}: replay the step without that edit; nothing was sent",
                if destination == built.url.destination {
                    "the Host header"
                } else {
                    "the request target"
                },
                if credentials {
                    ", and a step with a secret or session reference goes only to the session's origins"
                } else {
                    ""
                }
            ),
        )
        // bn-slr6: a fix runs as printed (the message says to leave the edit out).
        .with_fix("teapot flows replay --help"));
    }
    applied.replaced = replaced_by(list, &built.substitutions);
    applied.notes = edited.notes.iter().map(ToString::to_string).collect();
    for edit in list {
        built.caller_set.insert_edit(edit);
    }
    built.body = edited.body().map(<[u8]>::to_vec);
    built.request = edited.request;
    Ok(built)
}

/// bn-3nsj: whether step N is refreshed from history: no named session (a
/// session tracks its own tokens; `anon` sends none), no `--no-refresh`, and
/// no `--body` (it writes the whole body).
const fn refreshes(args: &FlowsReplayArgs, session: Option<&SessionRef>) -> bool {
    !args.no_refresh && session.is_none() && args.body.is_none()
}

/// The run's variables, names and lengths, with how each was set.
fn variables_of(outcome: &MacroOutcome) -> Vec<VariableSet> {
    outcome
        .variables
        .lengths()
        .into_iter()
        .map(|(name, len)| {
            let by = outcome
                .steps
                .iter()
                .flat_map(|s| s.set.iter())
                .rfind(|(n, _, _)| *n == name)
                .map_or("given", |(_, _, by)| by.as_str());
            VariableSet {
                name,
                len: len as u64,
                by: by.to_owned(),
            }
        })
        .collect()
}

fn state_changing_upto(mac: &Macro, step: usize) -> Vec<u32> {
    mac.state_changing_steps()
        .into_iter()
        .filter(|&s| s <= step)
        .map(count)
        .collect()
}

/// One line per step: number, outcome, status, flow, variables set.
fn text_of(replay: &MacroReplay, used: &SessionUsed, ran: bool) -> String {
    let mut out = String::new();
    let state = if ran {
        "ran"
    } else {
        "dry run: nothing was sent"
    };
    let _ = writeln!(
        out,
        "macro {} step {} of {} ({state})",
        replay.name, replay.step, replay.steps_in_macro,
    );
    let _ = writeln!(out, "{}", used.line());
    for row in replay.preparatory.iter().chain([&replay.replayed]) {
        let _ = write!(
            out,
            "step {}  {}  {}  {}",
            row.step,
            row.outcome,
            row.status.map_or_else(|| "-".to_owned(), |s| s.to_string()),
            row.flow
                .map_or_else(|| "-".to_owned(), |f| format!("flow {f}")),
        );
        if row.state_changing {
            out.push_str("  changes state");
        }
        for set in &row.set {
            let _ = write!(out, "  {}({} bytes)", set.name, set.len);
        }
        if let Some(why) = &row.reason {
            let _ = write!(out, "  {why}");
        }
        out.push('\n');
    }
    if !replay.replaced.is_empty() {
        let _ = writeln!(
            out,
            "an edit replaced the substitution of {}",
            replay.replaced.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "units {} {}",
        replay.units,
        if ran { "spent" } else { "needed" }
    );
    out
}

fn base(mac: &Macro, step: usize) -> MacroReplay {
    MacroReplay {
        name: mac.name.clone(),
        step: count(step),
        steps_in_macro: count(mac.steps.len()),
        job: None,
        state_changing: state_changing_upto(mac, step),
        units: 0,
        units_left: None,
        preparatory: Vec::new(),
        replayed: planned_step(mac, step - 1, false),
        replaced: Vec::new(),
        variables: Vec::new(),
    }
}

/// What a send of step N held back and tracked, as the result says it.
#[derive(Default)]
struct Sent {
    withheld: Option<WithheldHeaders>,
    csrf: Option<CsrfUsed>,
}

fn reply_of(
    destination: String,
    flow: Option<u64>,
    replay: MacroReplay,
    (used, sent): (SessionUsed, Sent),
    ran: bool,
) -> Reply<FlowReplayed> {
    let mut text = text_of(&replay, &used, ran);
    if let Some(w) = &sent.withheld {
        let _ = writeln!(text, "withheld  {} ({})", w.names.join(", "), w.reason);
    }
    let status = replay.replayed.status;
    // bn-z8rh: the steps' flows in the order sent, the replayed step last.
    let flow_ids = replay
        .preparatory
        .iter()
        .chain([&replay.replayed])
        .filter_map(|s| s.flow)
        .collect();
    Reply::new(FlowReplayed {
        id: flow,
        parent: 0,
        status,
        length: None,
        time_ms: None,
        diff: None,
        dry_run: !ran,
        destination,
        notes: Vec::new(),
        flows: Vec::new(),
        flow_ids,
        ended_by: None,
        plan: None,
        session: used,
        withheld: sent.withheld,
        csrf: sent.csrf,
        // bn-k64x: each step's row in `macro_replay` says it.
        relogin: None,
        macro_replay: Some(replay),
        text,
    })
}

/// `--dry-run`: the steps, the units and what the edits would replace.
fn dry_run(
    ctx: &EngineCtx,
    (mac, step): (&Macro, usize),
    list: &EditList,
    chosen: &Chosen,
    args: &FlowsReplayArgs,
) -> Result<Reply<FlowReplayed>, CommandError> {
    check(
        mac,
        chosen.reference.as_ref(),
        ctx.sessions.sessions(),
        &StoreSecrets(ctx.project.clone()),
    )
    .map_err(|f| f.error)?;
    let mut replay = base(mac, step);
    replay.preparatory = (0..step - 1).map(|i| planned_step(mac, i, true)).collect();
    replay.replayed = planned_step(mac, step - 1, true);
    let subs: Vec<SubAt> = mac.steps[step - 1]
        .substitute
        .iter()
        .map(|s| s.at.clone())
        .collect();
    replay.replaced = replaced_by(list, &subs);
    let plan = ctx.jobs.plan(step as u64, None);
    replay.units = plan.would_send;
    replay.units_left = plan.ceiling_left;
    let destination = literal_destination(&mac.steps[step - 1])
        .map_or_else(String::new, |u| origin_text(&u.destination));
    let changing = replay.state_changing.len();
    let used = (chosen.used.clone(), Sent::default());
    let mut planned = reply_of(destination, None, replay, used, false).advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        format!(
            "nothing was sent; a call sends {step} step{} ({changing} changing state) and spends a unit for each",
            if step == 1 { "" } else { "s" },
        ),
    ));
    if refreshes(args, chosen.reference.as_ref()) {
        // The step is rendered from what the steps before it extract, so a
        // dry run cannot name its page.
        planned = planned.advise(Advice::new(
            AdviceLevel::Info,
            "csrf-refresh",
            format!(
                "with no named session, step {step} is checked against history when it runs: a field whose value a recorded page of its origin held is refreshed first (one more GET in the job and one more unit); --no-refresh sends it as rendered"
            ),
        ));
    }
    if plan.within_ceiling == Some(false) {
        planned = planned.advise(Advice::new(
            AdviceLevel::Warn,
            "ceiling-short",
            "the pass's requests ceiling has fewer units left than the call needs",
        ));
    }
    Ok(planned)
}

/// Ends the job `failed` with the runner's reason and answers its error,
/// once the end row is readable (bn-2tqj).
async fn failed(
    (ctx, cx): (&EngineCtx, &Cx),
    job: crate::jobs::JobHandle,
    failure: &crate::macros::run::RunFailure,
    stored: serde_json::Value,
    (sent, step): (u64, usize),
) -> CommandError {
    let ended = job.fail(failure.reason(), failure.error.message(), stored);
    let row = ctx.jobs.end_written(cx, ended.id).await;
    let at = failure
        .step
        .map_or_else(String::new, |s| format!(" at step {s}"));
    let held = if failure.step.is_some_and(|s| s < step) {
        format!("; step {step} was not sent")
    } else {
        String::new()
    };
    let error = failure.error.clone().with_advice(Advice::new(
        AdviceLevel::Info,
        "replay-macro-ended",
        format!(
            "job {} ended {}{at}; {sent} of {step} steps sent{held}",
            ended.id, ended.state
        ),
    ));
    let error = match row.advice(ended.id) {
        Some(late) => error.with_advice(late),
        None => error,
    };
    challenge_error(ctx, ended.id, error)
}

/// The words of the confirmation (`Handler::confirm_detail`): the steps
/// that will run, which change state, and the sends. `None` for a flow
/// replay or a macro that cannot be read.
pub(super) fn confirm_detail(ctx: &EngineCtx, args: &FlowsReplayArgs) -> Option<String> {
    let name = args.macro_name.as_deref()?;
    let mac = MacroDir::of(&ctx.project)
        .load(name, &Redactor::standard())
        .ok()?
        .mac;
    let step = args.step? as usize;
    (1..=mac.steps.len())
        .contains(&step)
        .then(|| super::macros_run::run_words(&mac, step))
}

/// `flows replay --macro NAME --step N` (module docs).
#[allow(
    clippy::too_many_lines,
    reason = "the parts of a call in their order (module docs): load, job, earlier steps, step N, result"
)]
pub(super) async fn replay_macro(
    ctx: &EngineCtx,
    args: FlowsReplayArgs,
) -> Result<Reply<FlowReplayed>, CommandError> {
    let (name, step_no) = check_args(&args)?;
    let name = name.as_str();
    let mac = MacroDir::of(&ctx.project)
        .load(name, &Redactor::standard())
        .map_err(|e| super::macros::load_error(name, &e))?
        .mac;
    let n = mac.steps.len();
    let step = step_no as usize;
    if step < 1 || step > n {
        return Err(CommandError::usage(
            "bad-step",
            format!("--step {step_no}: macro {name} has steps 1 to {n}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot macros show {}",
            &[(ArgClass::Filter, &name)],
        )));
    }
    let list = parse(&args)?;
    // bn-2ife: `--session NAME|anon|none`, else the project default.
    let chosen = choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    let session = chosen.reference.clone();
    if args.dry_run {
        return dry_run(ctx, (&mac, step), &list, &chosen, &args);
    }
    let secrets = StoreSecrets(ctx.project.clone());
    // The load checks before the job: a refused macro starts no job.
    let checked =
        check(&mac, session.as_ref(), ctx.sessions.sessions(), &secrets).map_err(|f| f.error)?;
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "flows replay has no runtime context")
    })?;
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({ "macro": mac.name, "step": step_no, "session": session.as_ref().map(SessionRef::as_str) }),
    );
    if let Some(s) = &session {
        spec = spec.session(s.as_str());
    }
    if args.solve {
        spec = spec.solve().headed_solve(args.headed);
    }
    let job = ctx.jobs.start(&cx, spec).await.map_err(|e| {
        let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
        error = error.with_failure_fix(&e);
        error
    })?;
    let env = MacroEnv {
        sender: &ctx.sessions,
        clock: &ctx.clock,
        secrets: &secrets,
        lua: Some(&ctx.lua),
    };
    let mut replay = base(&mac, step);
    replay.job = Some(job.id().0);

    // 1. The steps before it, fresh, in this job. Boxed: a run's future
    //    holds a whole send.
    let mut variables = Variables::new();
    let mut sent = 0;
    if step > 1 {
        let prep = Box::pin(run_in_job(
            &cx,
            &env,
            &job.job_ref(),
            &mac,
            session.as_ref(),
            Variables::new(),
            Some(step - 1),
        ))
        .await;
        sent = prep.sent;
        replay.variables = variables_of(&prep);
        replay.preparatory = prep
            .steps
            .iter()
            .take(step - 1)
            .map(|r| step_run(&mac, r))
            .collect();
        if let Some(failure) = &prep.failure {
            ctx.sessions.committed().await;
            replay.units = sent;
            replay.units_left = ctx.allocator.left();
            let stored = serde_json::to_value(&replay).unwrap_or_else(|_| json!({}));
            return Err(failed((ctx, &cx), job, failure, stored, (sent, step)).await);
        }
        variables = prep.variables;
    }

    // 2. Step N, edited.
    let credentials = carries_credentials(step - 1, &mac.steps[step - 1]);
    let mut applied = Applied::default();
    let force_http1 = args.http1;
    let force_http2 = args.http2;
    let mut hook = |mut built: Built| {
        if force_http1 {
            built.http2 = false;
            if let Some(line) = built.request.line.as_mut() {
                line.version = teapot_core::flow::HttpVersion::Http11;
            }
        } else if force_http2 {
            built.http2 = true;
            if let Some(line) = built.request.line.as_mut() {
                line.version = teapot_core::flow::HttpVersion::Http11;
            }
        }
        apply_edits(&list, credentials, built, &mut applied)
    };
    // bn-3nsj: without a named session, step N is refreshed from history
    // as any replay is (`crate::sessions::history_refresh`): the names the
    // macro substituted and the edits wrote are its own and stay.
    let reader = if refreshes(&args, session.as_ref()) {
        Some(super::flows::open_reader(ctx)?)
    } else {
        None
    };
    let pages_open: Arc<OnceLock<String>> = Arc::default();
    let seen_open = Arc::clone(&pages_open);
    let mut find = move |built: &Built| {
        let reader = reader.as_ref()?;
        let skip = built.caller_set.clone();
        let message = Message::Request {
            request: Box::new(built.request.clone()),
            body: built.body.clone(),
        };
        let looked = refresh::find(reader, &built.url.destination, &message, &skip);
        if let Some(note) = looked.note() {
            let _ = seen_open.set(note);
        }
        (looked.found).map(|found| refresh::Refresh::new(found, skip, None))
    };
    let mut refreshed: Option<refresh::Refresh> = None;
    let edited = Box::pin(run_edited_step(
        &cx,
        &env,
        &job.job_ref(),
        &mac,
        step - 1,
        session.as_ref(),
        &checked,
        variables,
        &mut hook,
        Some(StepRefresh {
            find: &mut find,
            done: &mut refreshed,
        }),
    ))
    .await;
    // The flows can be read at once (`flows show`).
    ctx.sessions.committed().await;
    sent += edited.sent;
    for row in &edited.steps {
        replay.replayed = step_run(&mac, row);
    }
    let mut by_name: Vec<VariableSet> = replay.variables.clone();
    for set in edited.steps.iter().flat_map(|s| s.set.iter()) {
        by_name.push(VariableSet {
            name: set.0.clone(),
            len: set.1 as u64,
            by: set.2.as_str().to_owned(),
        });
    }
    replay.variables = by_name;
    replay.replaced = applied.replaced;
    replay.units = sent;
    replay.units_left = ctx.allocator.left();
    let stored = serde_json::to_value(&replay).unwrap_or_else(|_| json!({}));
    if let Some(failure) = &edited.failure {
        return Err(failed((ctx, &cx), job, failure, stored, (sent, step)).await);
    }
    let ended = job.finish(stored);
    let row = ctx.jobs.end_written(&cx, ended.id).await;
    let flow = replay.replayed.flow;
    let destination = literal_destination(&mac.steps[step - 1])
        .map_or_else(String::new, |u| origin_text(&u.destination));
    let changing = replay.state_changing.clone();
    let report = edited.steps.first();
    let withheld = report
        .and_then(|r| r.withheld.clone())
        .map(withheld_headers);
    let csrf = report
        .and_then(|r| r.csrf.as_ref())
        .and_then(csrf_used)
        .or_else(|| refreshed.as_ref().map(refresh::Refresh::used));
    let sent_by = Sent {
        withheld: withheld.clone(),
        csrf,
    };
    let mut answer = reply_of(
        destination.clone(),
        flow,
        replay,
        (chosen.used.clone(), sent_by),
        true,
    );
    if let Some(line) = answer.value.csrf.as_ref().and_then(refresh::line) {
        let _ = writeln!(answer.value.text, "{line}");
    }
    if let Some(note) = pages_open.get() {
        answer = answer.advise(Advice::new(
            AdviceLevel::Info,
            "csrf-page-open",
            note.clone(),
        ));
    }
    if let Some(w) = &withheld {
        answer = answer.advise(withheld_advice(&chosen.used, w, &destination));
    }
    if ended.state.as_str() != "completed" {
        answer = answer.advise(Advice::new(
            AdviceLevel::Warn,
            "job-ended",
            format!("job {} ended {}", ended.id, ended.state),
        ));
    }
    if let Some(late) = row.advice(ended.id) {
        answer = answer.advise(late);
    }
    for note in applied.notes {
        answer = answer.advise(Advice::new(AdviceLevel::Info, "edit-note", note));
    }
    if !changing.is_empty() {
        let numbers: Vec<String> = changing.iter().map(ToString::to_string).collect();
        answer = answer.advise(Advice::new(
            AdviceLevel::Info,
            "state-changing",
            format!(
                "step{} {} changed state on the target and ran",
                if changing.len() == 1 { "" } else { "s" },
                numbers.join(", ")
            ),
        ));
    }
    challenge_result(
        ctx,
        ended.id,
        Ok(match flow {
            Some(flow) => answer.next(CommandLine::with_ids("teapot flows show {}", &[&flow])),
            None => answer.next("teapot jobs list"),
        }),
    )
}

#[cfg(test)]
mod tests {
    use teapot_core::edit::parse::parse_set;

    use super::*;

    fn at(text: &str) -> SubAt {
        SubAt::parse(text).expect("location")
    }

    fn edit(text: &str) -> Edit {
        parse_set(text, &mut teapot_core::edit::NoSources).expect("edit")
    }

    #[test]
    fn an_edit_replaces_the_substitution_of_its_location_and_no_other() {
        let subs = [at("json:qty"), at("json:token"), at("header:X-CSRF")];
        assert!(replaces(&edit("json:qty=-1"), &subs[0]));
        assert!(!replaces(&edit("json:qty=-1"), &subs[1]));
        assert!(!replaces(&edit("form:qty=1"), &subs[0]));
        assert!(replaces(&edit("header:x-csrf=1"), &subs[2]));
    }

    #[test]
    fn the_names_an_edit_writes_are_the_last_segment() {
        use teapot_core::session::csrf::{CallerSet, Carried, TokenLocation};
        let written = |text: &str| {
            let mut set = CallerSet::default();
            let named = set.insert_edit(&edit(text));
            (named, set)
        };
        let csrf = |location| Carried {
            name: "csrf".to_owned(),
            key: "csrf".to_owned(),
            location,
        };
        assert!(written("json:a.b=1").1.writes_name("b"));
        assert!(written("form:csrf=x").1.writes_name("CSRF"));
        assert!(!written("path:=/x").0);
        // bn-2maao: a numbered edit writes its one field.
        let (named, second) = written("form#2:csrf=x");
        assert!(named);
        assert!(!second.writes_name("csrf"));
        assert!(second.skips(&csrf(TokenLocation::Form), 1));
        assert!(!second.skips(&csrf(TokenLocation::Form), 0));
        assert!(!second.skips(&csrf(TokenLocation::Query), 1));
    }

    #[test]
    fn macro_replay_requires_solve_before_headed_and_accepts_explicit_opt_in() {
        let mut args = FlowsReplayArgs {
            macro_name: Some("login".to_owned()),
            step: Some(1),
            times: 1,
            headed: true,
            ..FlowsReplayArgs::default()
        };
        let error = check_args(&args).expect_err("headed is subordinate to solve");
        assert!(error.message().contains("--headed needs --solve"));

        args.solve = true;
        assert_eq!(
            check_args(&args).expect("explicit solve controls"),
            ("login".to_owned(), 1)
        );
    }
}
