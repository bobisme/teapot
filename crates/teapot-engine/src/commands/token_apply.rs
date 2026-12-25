//! `token edit|sign --apply FLOW` (plan 9.14) over [`crate::token_apply`].
//!
//! Job kind `token-apply`. Owner: bn-2r2w (M6.5, notes/m6-5-layout.md).
//! Types and the contract: the module doc of
//! `teapot_api::commands::token_edit`. Every check before the send is
//! `token attack`'s own (`super::token_attack`): no second copy.
//!
//! 1. The flow (`@last` waits for the store), its request whole, as a new
//!    send starts from it (`replay_source`). `--from`, if given, names the
//!    same flow; a TOKEN given as text is refused.
//! 2. The token, as `token decode --from FLOW --occurrence N` takes it
//!    (`super::token::take`). No answer shows it from here on, nor the key
//!    ([`Withheld`]).
//! 3. The token made (`teapot_core::token::sign::make`), nor this one.
//! 4. Its exact text in one header value or the target, once
//!    (`attack::place`); once that range is replaced, the same search over
//!    the request finds no other copy in any view and reads every part
//!    whole (`super::token_attack::refuse_left`).
//! 5. Every `jku` and `x5u` of the made token in scope. `--plan` stops
//!    here.
//!    A call without `--yes` is asked for it only once these checks, and
//!    those of [`check`], have passed (bn-2tajq).
//! 6. Both tokens, their claims and signatures on their own, and the key are
//!    registered with the literal masker (`super::token_attack::hold`): only
//!    now, as they stay there (cr-3b3odd). Then `--output` is written, which
//!    no plan does. A job of kind `token-apply` with
//!    a budget of one request runs [`crate::token_apply::run`]; the command
//!    waits for the store.
//!
//! Engine-only: it sends.

use std::path::PathBuf;

use asupersync::Cx;
use serde_json::{Value, json};
use teapot_api::commands::token::TokenInput;
use teapot_api::commands::token_edit::{
    Applying, JOB_KIND, MadeToken, TokenApplied, outcomes, reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, CommandLine, ErrorClass, Reply, Withheld, reason,
};
use teapot_core::flow::{ConnectionFacts, FlowId};
use teapot_core::token::attack;
use teapot_core::token::select;
use teapot_core::token::sign;
use teapot_store::export::check_private_file;

use super::flows::{open_reader, written};
use super::flows_minimise::request_body;
use super::flows_replay::{destination, resolve};
use super::jobs::challenge_result;
use super::token::{Origin as TokenOrigin, RequestView, take};
use super::token_attack::{
    Caller, Secrets, check_hold, hold, inherited_off_scope, is_pem, know, refuse_left, shown,
    start_error, token_secrets,
};
use super::token_edit::{Making, make_error, reply, write_failed, write_token};
use crate::engine::EngineCtx;
use crate::gate::scope::dry_check;
use crate::jobs::{JobOutcome, JobSpec};
use crate::replay::{Message, body_note, noted, replay_source};
use crate::token_apply::{Applied, Apply, ApplyOutcome, run};
use crate::token_attack::{Env, Target, url_in_scope};

/// Most characters of the path shown.
const PATH_SHOWN: usize = 200;

/// `token edit|sign --apply`, as the shared checks name it.
const fn caller(fix: &'static str) -> Caller {
    Caller {
        fix,
        sent: "the made token",
        carries: "the made token keeps it and carries it",
    }
}

/// What the confirmation tells the person, besides the command's name.
pub(crate) fn confirm_detail(applying: Applying<'_>, occurrence: Option<u32>) -> Option<String> {
    let flow = applying.flow.filter(|_| !applying.plan)?;
    let which = occurrence.map_or_else(
        || "its token".to_owned(),
        |n| format!("its token number {n}"),
    );
    Some(format!(
        "--apply sends flow {}'s request once to its own destination with the made token in place of {which} (--plan shows the destination and the changes): the request repeats whatever it does on the target",
        clipped(flow)
    ))
}

/// A selector as the operator gave it, fit for a message. No token is
/// taken yet, so none is known to withhold beyond any token's shape.
fn clipped(given: &str) -> String {
    teapot_api::registry::clipped_for_record(&select::withhold_text(given, &[]), 64)
}

fn usage(reason: &'static str, message: impl Into<String>, fix: &'static str) -> CommandError {
    CommandError::usage(reason, message.into()).with_fix(fix)
}

/// The flow `--apply` names, and `--from` naming the same one.
fn check_input(input: &TokenInput<'_>, fix: &'static str) -> Result<(), CommandError> {
    if input.token.is_some() {
        return Err(usage(
            reason::INVALID_ARGUMENTS,
            "--apply FLOW sends FLOW again with its own token changed, so the token is taken from FLOW: leave TOKEN out (and --from, or give it the same flow)",
            fix,
        ));
    }
    Ok(())
}

/// Everything decided before the send.
struct Planned {
    /// What [`hold`] registers before the send, and who asks.
    held: (Secrets, Caller),
    /// `--output`, and the token for it: written once the secrets are held.
    output: Option<(PathBuf, String)>,
    target: Target,
    apply: Apply,
    occurrence: u32,
    /// The reply as a plain call makes it (its advice kept), the token
    /// taken out.
    reply: Reply<MadeToken>,
}

/// The made token's key URLs, when every one is in scope; otherwise the
/// refusal: `inherited-key-url-off-scope` for one kept from the token
/// taken, `key-url-off-scope` for one the edit put there.
fn key_urls(
    id: FlowId,
    scope: &teapot_core::scope::Scope,
    taken: &str,
    made: &str,
    fix: &'static str,
) -> Result<(Vec<String>, Vec<String>), CommandError> {
    let urls = attack::key_urls(made).map_err(|f| inherited_off_scope(id, f, caller(fix)))?;
    let own = attack::key_urls(taken).unwrap_or_default();
    let mut inherited = Vec::new();
    for (field, url) in &urls {
        let kept = own.iter().any(|(f, u)| f == field && u == url);
        if !matches!(url_in_scope(scope, url), Ok(true)) {
            if kept {
                return Err(inherited_off_scope(id, field, caller(fix)));
            }
            return Err(usage(
                reasons::KEY_URL_OFF_SCOPE,
                format!(
                    "the made token's {field} is not an in-scope URL, and a verifier may fetch it, so nothing is sent (add the URL's host to the scope, or name another URL)"
                ),
                fix,
            ));
        }
        if kept {
            inherited.push(url.clone());
        }
    }
    Ok((urls.into_iter().map(|(_, u)| u).collect(), inherited))
}

#[allow(clippy::too_many_lines, reason = "the checks of one plan, in order")]
async fn plan(
    ctx: &EngineCtx,
    making: Making<'_>,
    known: &mut Withheld,
) -> Result<Planned, CommandError> {
    let fix = making.fix;
    let given = making.signing.as_ref().map(|signing| signing.key);
    let given = given.map(|key| ("--key".to_owned(), key.to_owned(), is_pem(key)));
    let mut key: Secrets = given.into_iter().collect();
    know(known, &key);
    check_input(&making.input, fix)?;
    let given = making.applying.flow.unwrap_or_default();
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let (id, flow, _) = resolve(&reader, &written, given)?;
    if let Some(from) = making.input.from {
        let (from_id, _, _) = resolve(&reader, &written, from)?;
        if from_id != id {
            return Err(usage(
                reason::INVALID_ARGUMENTS,
                format!(
                    "--from names flow {from_id} and --apply flow {id}: --apply sends again the flow its token is taken from, so give one of them"
                ),
                fix,
            ));
        }
    }
    let body = request_body(&reader, id, &flow)?;
    let view = RequestView::of(&reader, id, &flow)?;
    drop(reader);
    let from = id.0.to_string();
    let taken = take(
        ctx,
        TokenInput {
            token: None,
            from: Some(&from),
            occurrence: making.input.occurrence,
        },
    )
    .await?;
    let text = taken.text.as_str();
    // Held before the send: the token, its claims and signature on their
    // own, and the key.
    let mut held = token_secrets("the token", text);
    know(known, &held);
    held.append(&mut key);
    check_hold(&held, caller(fix))?;
    let made =
        sign::make(text, &making.changes, making.signing).map_err(|e| make_error(&e, fix))?;
    let mut made_secrets = token_secrets("the made token", &made.text);
    know(known, &made_secrets);
    held.append(&mut made_secrets);
    check_hold(&held, caller(fix))?;

    let TokenOrigin::Flow {
        occurrence,
        location,
        ..
    } = &taken.origin
    else {
        return Err(CommandError::system(
            reason::INTERNAL,
            "the token was not taken from the flow",
        ));
    };
    let (occurrence, location) = (*occurrence, known.text(location));
    if !location.starts_with("request ") {
        return Err(CommandError::usage(
            reasons::TOKEN_NOT_IN_REQUEST,
            format!(
                "token {occurrence} of flow {id} is in the answer ({location}), not the request: --apply replaces the token the request sends"
            ),
        )
        .with_fix(CommandLine::with_ids("teapot token decode --from {}", &[&id])));
    }
    let request = replay_source(&flow)?;
    let copies = attack::place(&request, text, text).count;
    if copies == 0 {
        return Err(usage(
            reasons::TOKEN_NOT_PLACED,
            format!(
                "token {occurrence} of flow {id} ({location}) is not in a header value or the request target as its exact text (it may be encoded, in the body or in a header name), so the made token could not take its place"
            ),
            fix,
        ));
    }
    if copies > 1 {
        return Err(usage(
            reasons::TOKEN_ELSEWHERE,
            format!(
                "flow {id}'s request holds the token's exact text {copies} times in header values and the target, and --apply changes one place only, so the old token would go beside the made one"
            ),
            fix,
        ));
    }
    // The one range replaced by a non-token, then every part searched as
    // `--from` did, as `token attack` does.
    let garbage = attack::non_token_control(text).ok_or_else(|| {
        CommandError::system(
            reason::INTERNAL,
            "the system gave no random bytes to check the request with",
        )
    })?;
    let cleared = attack::place(&request, text, &garbage).request;
    refuse_left(
        id,
        select::left_in(
            view.message(
                &cleared.headers,
                cleared.line.as_ref().map(|l| l.target.as_bytes()),
            ),
            text,
        ),
        caller(fix),
        known,
    )?;
    let scope = ctx.scope.current();
    let (urls, inherited) = key_urls(id, &scope, text, &made.text, fix)?;
    let destination = destination(id, &flow)?;
    let (method, target_text) = flow.request.line.as_ref().map_or_else(
        || (String::new(), String::new()),
        |l| {
            (
                String::from_utf8_lossy(l.method.as_bytes()).into_owned(),
                String::from_utf8_lossy(l.target.as_bytes()).into_owned(),
            )
        },
    );
    let path = shown(&target_text, PATH_SHOWN, known);
    let listed = format!("{} {path}", shown(&method, 16, known));
    let units_left = ctx.jobs.plan(1, Some(1)).ceiling_left;
    let applied = TokenApplied {
        outcome: outcomes::PLANNED.to_owned(),
        reason: None,
        job: None,
        state: outcomes::PLANNED.to_owned(),
        flow: id.0,
        destination: shown(
            &format!(
                "{}://{}:{}",
                destination.scheme.as_str(),
                destination.host,
                destination.port
            ),
            PATH_SHOWN,
            known,
        ),
        method: shown(&method, 16, known),
        path,
        occurrence,
        location,
        key_urls: urls.iter().map(|u| shown(u, PATH_SHOWN, known)).collect(),
        estimate: 1,
        units_left,
        within_ceiling: units_left.map(|left| left >= 1),
        sent: 0,
        sent_flow: None,
        status: None,
    };
    let message = Message::Request {
        request: Box::new(attack::place(&request, text, &made.text).request),
        body,
    };
    let withheld = vec![text.to_owned(), made.text.clone()];
    let mut out = reply(taken, &made, &making.changes);
    let shown = &mut out.value;
    // No token form in the reply of a send: not the token, its header or
    // its claims.
    shown.token = None;
    shown.header = Value::Null;
    shown.claims = Value::Null;
    shown.applied = Some(applied);
    Ok(Planned {
        held: (held, caller(fix)),
        output: making.path.map(|path| (path, made.text.clone())),
        target: Target {
            flow: id,
            destination,
            listed,
        },
        apply: Apply {
            message,
            key_urls: urls,
            inherited,
            withheld,
        },
        occurrence,
        reply: noted(out, body_note(&flow).as_slice()),
    })
}

/// The changes, by part and path, for the plan's words.
fn changed(out: &MadeToken) -> String {
    if out.changes.is_empty() {
        return "no field".to_owned();
    }
    out.changes
        .iter()
        .map(|c| format!("{} {} {}", c.op, c.part, c.path))
        .collect::<Vec<_>>()
        .join(", ")
}

fn planned_reply(reply: Reply<MadeToken>, output: Option<(PathBuf, String)>) -> Reply<MadeToken> {
    let out = &reply.value;
    let Some(a) = &out.applied else {
        return reply;
    };
    let words = format!(
        "nothing was sent: --apply would send flow {}'s request ({} {}) once to {} with token {} ({}) replaced by the made token ({}){}; {} units left of the pass ceiling",
        a.flow,
        a.method,
        a.path,
        a.destination,
        a.occurrence,
        a.location,
        changed(out),
        output.map_or_else(String::new, |(path, _)| {
            format!(" and write it to {}", path.display())
        }),
        a.units_left
            .map_or_else(|| "unmetered".to_owned(), |n| n.to_string()),
    );
    let over = a.units_left == Some(0);
    let mut reply = reply.advise(Advice::new(AdviceLevel::Info, "plan", words));
    if over {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-over-pass",
            "the pass has no unit left: the send would be refused (pass-stop)",
        ));
    }
    reply
}

/// The job's stored result: names and counts, never a token.
fn stored(out: &MadeToken, done: &ApplyOutcome) -> Value {
    let a = out.applied.as_ref();
    json!({
        "flow": a.map(|a| a.flow),
        "occurrence": a.map(|a| a.occurrence),
        "sent": done.sent,
        "outcome": a.map(|a| a.outcome.clone()),
        "reason": a.and_then(|a| a.reason.clone()),
        "sent_flow": a.and_then(|a| a.sent_flow),
        "status": a.and_then(|a| a.status),
    })
}

/// The send's result in the reply.
fn fill(out: &mut MadeToken, done: &ApplyOutcome) {
    let Some(a) = out.applied.as_mut() else {
        return;
    };
    a.sent = done.sent;
    match &done.applied {
        Applied::Answered { flow, status } => {
            outcomes::SENT.clone_into(&mut a.outcome);
            a.sent_flow = flow.map(|f| f.0);
            a.status = *status;
        }
        Applied::Inconclusive {
            reason,
            flow,
            status,
        } => {
            outcomes::INCONCLUSIVE.clone_into(&mut a.outcome);
            a.reason = Some((*reason).to_owned());
            a.sent_flow = flow.map(|f| f.0);
            a.status = *status;
        }
        Applied::Blocked { reason, .. } => {
            "blocked".clone_into(&mut a.outcome);
            a.reason = Some(reason.clone());
        }
    }
}

/// Runs the plan in a job of its own and answers.
async fn send(ctx: &EngineCtx, mut planned: Planned) -> Result<Reply<MadeToken>, CommandError> {
    hold(&planned.held.0, planned.held.1)?;
    // Not before: a token in a file but not held would be stored when it is used.
    if let Some((path, token)) = &planned.output {
        planned.reply = write_token(planned.reply, token, path)?;
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "token --apply has no runtime context")
    })?;
    let changes: Vec<String> = planned
        .reply
        .value
        .changes
        .iter()
        .map(|c| format!("{} {}", c.part, c.path))
        .collect();
    let spec = JobSpec::new(
        JOB_KIND,
        json!({
            "flow": planned.target.flow.0,
            "occurrence": planned.occurrence,
            "changes": changes,
        }),
    )
    .max_requests(1);
    let job = ctx
        .jobs
        .start(&cx, spec)
        .await
        .map_err(|e| start_error(&e))?;
    let env = Env {
        sender: &ctx.sessions,
        matcher: ctx.challenges.matcher(),
        scope: ctx.scope.clone(),
    };
    let done = Box::pin(run(
        &cx,
        &env,
        &job.job_ref(),
        &planned.target,
        &planned.apply,
    ))
    .await;
    if done.sent > 0 {
        ctx.replay.committed().await;
    }
    let mut reply = planned.reply;
    let out = &mut reply.value;
    fill(out, &done);
    if let Some(a) = out.applied.as_mut() {
        a.units_left = ctx.jobs.plan(0, None).ceiling_left;
        a.within_ceiling = a.units_left.map(|_| done.sent > 0);
    }
    let result = stored(out, &done);
    let ended = match &done.applied {
        Applied::Answered { .. } => job.finish(result),
        Applied::Inconclusive { reason, .. } => {
            job.fail(reason, "the answer tells nothing about the token", result)
        }
        Applied::Blocked { reason, .. } => job.fail(reason, "nothing was sent", result),
    };
    let late = ctx.jobs.end_written(&cx, ended.id).await.advice(ended.id);
    if let Some(a) = out.applied.as_mut() {
        a.job = Some(ended.id);
        ended.state.as_str().clone_into(&mut a.state);
    }
    let answer = answer(reply, &done.applied, &ended, late);
    challenge_result(ctx, ended.id, answer)
}

/// The command's answer once the job has ended: blocked is a refusal
/// (exit 4), sent and inconclusive are the reply, inconclusive failing its
/// gate (exit 3).
fn answer(
    reply: Reply<MadeToken>,
    applied: &Applied,
    ended: &JobOutcome,
    late: Option<Advice>,
) -> Result<Reply<MadeToken>, CommandError> {
    match applied {
        Applied::Blocked { reason, message } => Err(CommandError::with_reason(
            ErrorClass::Refused,
            reason.clone(),
            "send-refused",
            format!(
                "blocked: nothing was sent: {message}; job {}, reason {reason}",
                ended.id
            ),
        )
        .with_fix(CommandLine::with_ids("teapot jobs show {}", &[&ended.id]))),
        applied => {
            let a = reply.value.applied.as_ref();
            let flow = a.and_then(|a| a.sent_flow);
            let status = a
                .and_then(|a| a.status)
                .map_or_else(|| "no status".to_owned(), |s| format!("status {s}"));
            let mut reply = reply.advise(Advice::new(
                AdviceLevel::Info,
                "applied",
                format!(
                    "job {} ended {}: 1 request sent{}, {status}; whether the server took the token is for you to read",
                    ended.id,
                    ended.state.as_str(),
                    flow.map_or_else(String::new, |f| format!(" as flow {f}")),
                ),
            ));
            if let Some(late) = late {
                reply = reply.advise(late);
            }
            if let Applied::Inconclusive { reason, .. } = applied {
                reply = reply.fail_gate(
                    reasons::INCONCLUSIVE,
                    format!(
                        "the request was sent and its answer tells nothing about the token ({reason})"
                    ),
                );
            }
            Ok(match flow {
                Some(f) => reply.next(CommandLine::with_ids("teapot flows show {}", &[&f])),
                None => reply,
            })
        }
    }
}

/// Whether `--output` could be written. Writes nothing.
fn check_output(planned: &Planned) -> Result<(), CommandError> {
    planned.output.as_ref().map_or(Ok(()), |(path, _)| {
        check_private_file(path).map_err(|e| write_failed(path, &e))
    })
}

/// What would refuse the confirmed call before it sends, as far as that can be told
/// now: the plan, the file of `--output`, the scope, and whether a job may start. What
/// the pass allows is asked only for the send itself: it needs the address.
pub(crate) async fn check(
    ctx: &EngineCtx,
    making: Making<'_>,
    known: &mut Withheld,
) -> Result<(), CommandError> {
    let planned = plan(ctx, making, known).await?;
    check_output(&planned)?;
    if let Message::Request { request, .. } = &planned.apply.message {
        let (scope, facts) = (ctx.scope.current(), ConnectionFacts::default());
        dry_check(&scope, request, &facts, &planned.target.destination)
            .map_err(|refusal| CommandError::from(&refusal))?;
    }
    ctx.jobs.may_start().map_err(|e| start_error(&e))
}

/// `token edit|sign --apply FLOW` (module doc). Whatever it answers shows no token and
/// no key of it.
pub(crate) async fn apply(
    ctx: &EngineCtx,
    making: Making<'_>,
) -> Result<Reply<MadeToken>, CommandError> {
    let mut known = Withheld::default();
    let answer = apply_knowing(ctx, making, &mut known).await;
    known.answer(answer)
}

async fn apply_knowing(
    ctx: &EngineCtx,
    making: Making<'_>,
    known: &mut Withheld,
) -> Result<Reply<MadeToken>, CommandError> {
    let plan_only = making.applying.plan;
    let planned = plan(ctx, making, known).await?;
    if plan_only {
        check_output(&planned)?;
        return Ok(planned_reply(planned.reply, planned.output));
    }
    send(ctx, planned).await
}
