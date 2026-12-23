//! `t.http.send` in the engine (plan 8.2; bn-33ca).
//!
//! No second network path: builds a `Message::Request` and calls
//! `ctx.replay.send` (bn-2gv's replay client: stop, window, scope, pass,
//! allocator, ticket) with origin `script` and the script's name. One unit
//! per request and per redirect hop, as for `requests send`. The send lives
//! in the job's region, so cancelling the job cuts it. A refusal becomes a
//! `teapot_lua::ops::OpError` carrying the reason and the `scope add` fix.
//!
//! The request is built as `requests send` builds one (plan 6.2; the same
//! `parse_url` and `base_request`): `Host` from the URL, teapot's
//! `User-Agent`, then the script's headers in order (a script `Host` or
//! `User-Agent` replaces teapot's), and the serializer's `Content-Length`
//! for the body. The flow is tagged `script:<name>` on every hop, and its
//! work on the stop path is `send`, labelled `t.http.send (<name>)`, in the
//! job's stop-path job ([`crate::replay::Send::job`], bn-pba0), so `teapot
//! stop` cuts it like every other originated send and a job-scoped stop
//! cuts just that job's sends.
//!
//! What the script gets back: the last hop's flow, built from the messages
//! the replay client kept for it ([`crate::replay::Send::keep_answer`]),
//! not read back from the store. A send that does not end with a complete
//! response is an error, as for `requests send`: cut by a stop (exit 4, the
//! stop's reason) or an unknown outcome (exit 2 `outcome-unknown`), with
//! the flow named in the message. A refused redirect hop is not an error:
//! the redirect itself is returned.
//!
//! `t.http.send_all` (bn-3adi) is [`send_all`]: the same [`send`] for each
//! request, at most `concurrency` at once, as fibers of the one operation's
//! task (`asupersync::cx::fiber::scope`: structured, they borrow the client
//! and the scope waits for every one). Nothing is sent another way, so the
//! window paces each send and the allocator spends one unit for each. The
//! task lives in the job's region: cancelling the job cancels every send in
//! flight (they await on the task's `Cx`) and no further send starts. A
//! `teapot stop` cuts the sends in flight through the stop path; it latches
//! nothing, so the batch is one piece of work as `requests send --times N`
//! is (bn-3e5): it reads the stop generation before its first send and
//! starts no send once it moved. Either way the batch answers with what
//! finished and an error entry for each of the rest: the stop's error
//! (exit 4, its reason) after a stop, [`super::cancelled`] after a cancel.
//!
//! A send the scope or the pass refuses is counted in the engine's
//! [`Refusals`] by the `_recorded` forms the engine's arms call (bn-17me):
//! a bounded audit record with the script, job, destination (scheme, host
//! and port only) and reason.
//!
//! bn-1vwh: the engine's arm sends through `ctx.sessions` (`SessionSend`,
//! [`send_with_sessions_recorded`]), the one path a CLI send takes, so
//! `session = "<name>"` gets the session's cookies, its headers only where
//! its origins allow (asked again on every hop), the flow's `session`
//! column, and the unknown / paused refusals with the sender's own reason
//! words. The answer then is [`OpValue::Sent`]: the flow, the session used
//! and the withheld header NAMES. The forms taking a bare `ReplayClient`
//! stay for tests; they refuse a `session`.
//!
//! Owner: bn-33ca; [`send_all`]: bn-3adi; the record of refusals: bn-17me.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use asupersync::Cx;
use asupersync::cx::fiber;
use teapot_api::registry::CommandError;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{
    Annotations, Completeness, ConnectionFacts, Flow, FlowId, Origin, Provenance,
};
use teapot_core::session::SessionRef;
use teapot_lua::handoff::{BodyState, FlowSnapshot};
use teapot_lua::ops::{HttpSend, HttpSendAll, JobId, OpError, OpResult, OpValue, SentFlow};

use crate::clock::SharedClock;
use crate::commands::requests::{base_request, parse_url};
use crate::gate::window::Window;
use crate::lua::refusals::{Refusals, Refused};
use crate::replay::{Hop, Message, Outcome, ReplayClient, Replayed, Send, SendError};
use crate::sessions::{SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::cut_group::{CutGroup, polled_on_cancel};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The tag on every flow a script sent: `script:<name>`.
pub const SCRIPT_TAG_PREFIX: &str = "script:";

/// The script name a send without one is recorded under.
pub const UNNAMED: &str = "eval";

/// Sends `request` through `client` (module docs) and returns the last
/// hop's flow as [`OpValue::Flow`].
///
/// # Errors
///
/// The [`OpError`] of a refusal (scope, pass, window, stop, units), of a
/// failed connect, of a bad URL, or of a send that did not end with a
/// complete response.
pub async fn send<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    client: &ReplayClient<R, D>,
    clock: &SharedClock,
    job: JobId,
    request: HttpSend,
) -> OpResult {
    send_with(cx, Via::Plain(client), clock, (job, None), request).await
}

/// What sends a script's request: the replay client alone (no session can
/// be named), or the engine's session sender (bn-1vwh), the one path every
/// CLI send also takes.
enum Via<'a, R, D: Dial> {
    /// The replay client; `session = ...` is refused.
    Plain(&'a ReplayClient<R, D>),
    /// `ctx.sessions`.
    Sessions(&'a SessionSend<R, D>),
}

impl<R, D: Dial> Clone for Via<'_, R, D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R, D: Dial> Copy for Via<'_, R, D> {}

impl<R: Resolve + 'static, D: Dial> Via<'_, R, D> {
    const fn window(&self) -> &Window {
        match self {
            Self::Plain(client) => client.window(),
            Self::Sessions(sender) => sender.replay().window(),
        }
    }
}

/// [`send_recorded`] through the engine's session sender (bn-1vwh).
///
/// `engine.sessions` applies `session = "<name>"` exactly as a CLI send
/// does (origin rule, scope, pass, units, the job). A send with no session
/// goes through it too, as the session-less send it is.
///
/// # Errors
///
/// As [`send`], and the session's own refusals (`session-unknown`,
/// `session-paused`) with their reason words.
pub async fn send_with_sessions_recorded<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    sender: &SessionSend<R, D>,
    clock: &SharedClock,
    job: JobId,
    request: HttpSend,
    refusals: &Refusals,
) -> OpResult {
    send_with(
        cx,
        Via::Sessions(sender),
        clock,
        (job, Some(refusals)),
        request,
    )
    .await
}

/// [`send_all_recorded`] through the engine's session sender (bn-1vwh).
///
/// # Errors
///
/// As [`send_all`].
pub async fn send_all_with_sessions_recorded<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    sender: &SessionSend<R, D>,
    clock: &SharedClock,
    job: JobId,
    batch: HttpSendAll,
    refusals: &Refusals,
) -> OpResult {
    send_all_with(
        cx,
        Via::Sessions(sender),
        clock,
        (job, Some(refusals)),
        batch,
    )
    .await
}

/// [`send`], and a send the scope or the pass refuses is counted in
/// `refusals` (bn-17me: the engine's arm).
///
/// # Errors
///
/// As [`send`].
pub async fn send_recorded<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    client: &ReplayClient<R, D>,
    clock: &SharedClock,
    job: JobId,
    request: HttpSend,
    refusals: &Refusals,
) -> OpResult {
    send_with(
        cx,
        Via::Plain(client),
        clock,
        (job, Some(refusals)),
        request,
    )
    .await
}

/// Whether `error` is the engagement's refusal (the scope or the pass, at
/// the request or at connect): what [`Refusals`] records. A stop, the
/// window, the allocator and a failed connect are not.
const fn refused_by_gate(error: &SendError) -> bool {
    matches!(
        error,
        SendError::Gate(_) | SendError::AddressRefused { .. } | SendError::BackendRefused { .. }
    )
}

async fn send_with<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    via: Via<'_, R, D>,
    clock: &SharedClock,
    (job, refusals): (JobId, Option<&Refusals>),
    request: HttpSend,
) -> OpResult {
    let script = request.script.as_deref().unwrap_or(UNNAMED);
    let url = parse_url(&request.url).map_err(|e| {
        // The fix names `requests send`; a script gets the message only.
        OpError {
            fix: None,
            ..op_error(&e)
        }
    })?;
    let mut built = base_request(&request.method, &url, clock.now_utc());
    for name in [&b"host"[..], b"user-agent"] {
        if request
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            built.headers.remove_all(name);
        }
    }
    for (name, value) in request.headers {
        built.headers.push(name, value);
    }
    // bn-17me: only scheme, host and port are recorded of a refused send.
    let destination = refusals.map(|_| url.destination.clone());
    let mut send = Send::replay(
        Message::Request {
            request: Box::new(built),
            body: request.body,
        },
        url.destination,
        None,
    );
    send.origin = Origin::Script;
    send.kind = WorkKind::Send;
    send.label = format!("t.http.send ({})", label_safe(script));
    send.follow = request.follow;
    send.tags = vec![format!("{SCRIPT_TAG_PREFIX}{script}")];
    send.keep_answer = true;
    // bn-pba0: the send is the job's work on the stop path.
    send.job = Some(crate::lua::runner::stop_job(job));
    // bn-1vwh: `session = "<name>"` (or `"anon"`), checked again here.
    let session = request
        .session
        .as_deref()
        .map(SessionRef::parse)
        .transpose()
        .map_err(|e| {
            plain_error(
                2,
                "invalid-arguments",
                format!("t.http.send: `session`: {e}"),
            )
        })?;
    let result = dispatch(cx, via, send, session, request.timeout).await?;
    let (replayed, used) = match result {
        Ok(done) => done,
        Err(e) => {
            let error = CommandError::from(&e);
            if let (Some(refusals), Some(destination)) = (refusals, &destination)
                && matches!(&e, SessionSendError::Send(inner) if refused_by_gate(inner))
            {
                refusals.record(&Refused {
                    script,
                    job: Some(job),
                    destination,
                    reason: error.reason(),
                    at: clock.now_utc(),
                    monotonic: clock.monotonic(),
                });
            }
            return Err(op_error(&error));
        }
    };
    // bn-1vwh: sent as a session, the answer says which and what was left off.
    match (answer(&replayed)?, used) {
        (OpValue::Flow(flow), Some((session, withheld))) => Ok(OpValue::Sent(Box::new(SentFlow {
            flow: *flow,
            session,
            withheld,
        }))),
        (value, _) => Ok(value),
    }
}

/// The session a send went as, and the header names it left off.
type Used = Option<(String, Vec<String>)>;

/// Sends `send` through `via` (as `session` when named): the replayed hops,
/// and which session was used with what the origin rule withheld.
async fn dispatch<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    via: Via<'_, R, D>,
    send: Send,
    session: Option<SessionRef>,
    timeout: Option<std::time::Duration>,
) -> Result<Result<(Replayed, Used), SessionSendError>, OpError> {
    Ok(match (via, session) {
        (Via::Plain(client), None) => {
            let client =
                timeout.map_or_else(|| client.clone(), |wait| client.with_response_timeout(wait));
            client
                .send(cx, &send)
                .await
                .map(|replayed| (replayed, None))
                .map_err(SessionSendError::from)
        }
        (Via::Plain(_), Some(_)) => {
            return Err(plain_error(
                1,
                "not-available",
                "t.http.send: this engine has no sessions to send as",
            ));
        }
        (Via::Sessions(sender), session) => {
            let sender =
                timeout.map_or_else(|| sender.clone(), |wait| sender.with_response_timeout(wait));
            sender
                .send(cx, SessionRequest::new(send, session))
                .await
                .map(|sent| {
                    let used = sent
                        .session
                        .map(|name| (name, sent.withheld.map_or_else(Vec::new, |w| w.names)));
                    (sent.replayed, used)
                })
        }
    })
}

/// The error of a send that cannot be made, as a script's table.
fn plain_error(code: i32, reason: &str, message: impl Into<String>) -> OpError {
    OpError {
        code,
        reason: reason.to_owned(),
        message: message.into(),
        fix: None,
    }
}

/// Sends every request of `batch` with [`send`], at most
/// `batch.concurrency` in flight (module docs), and answers
/// [`OpValue::Batch`]: one outcome per request, in request order.
///
/// # Errors
///
/// None of its own: a refused or failed send is an `Err` entry of the
/// batch. A request the batch never sent (its job was cancelled first) is
/// the stop's error after a stop, else the [`super::cancelled`] error.
pub async fn send_all<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    client: &ReplayClient<R, D>,
    clock: &SharedClock,
    job: JobId,
    batch: HttpSendAll,
) -> OpResult {
    send_all_with(cx, Via::Plain(client), clock, (job, None), batch).await
}

/// [`send_all`], each refused send counted in `refusals` as
/// [`send_recorded`] counts it (bn-17me: the engine's arm).
///
/// # Errors
///
/// As [`send_all`].
pub async fn send_all_recorded<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    client: &ReplayClient<R, D>,
    clock: &SharedClock,
    job: JobId,
    batch: HttpSendAll,
    refusals: &Refusals,
) -> OpResult {
    send_all_with(cx, Via::Plain(client), clock, (job, Some(refusals)), batch).await
}

async fn send_all_with<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    via: Via<'_, R, D>,
    clock: &SharedClock,
    (job, refusals): (JobId, Option<&Refusals>),
    batch: HttpSendAll,
) -> OpResult {
    let HttpSendAll {
        requests,
        concurrency,
    } = batch;
    let total = requests.len();
    let workers = usize::from(concurrency.clamp(1, HttpSendAll::MAX_CONCURRENCY)).min(total);
    let window = via.window();
    let generation = window.generation();
    // The requests not yet started, taken in order by whichever worker is
    // free; none once the job is cancelled or a stop came.
    let queue = Mutex::new(requests.into_iter().enumerate());
    let queue = &queue;
    let next = move || {
        if cx.is_cancel_requested() || window.stopped_since(generation).is_some() {
            return None;
        }
        queue.lock().unwrap_or_else(PoisonError::into_inner).next()
    };
    // bn-20hlw: a batch that is cancelled or dropped ends its sends one after
    // the other; none that still waits is sent by that.
    let together = CutGroup::default();
    let sends = fiber::scope(|scope| async move {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(polled_on_cancel(async move {
                    let mut out = Vec::new();
                    while let Some((at, request)) = next() {
                        out.push((
                            at,
                            send_with(cx, via, clock, (job, refusals), request).await,
                        ));
                    }
                    out
                }))
            })
            .collect();
        let mut finished = Vec::with_capacity(total);
        for handle in handles {
            // A worker that panicked loses its entries: they are filled below.
            if let Ok(out) = handle.await {
                finished.extend(out);
            }
        }
        finished
    });
    let finished: Vec<(usize, OpResult)> = together.run(cx, sends).await;
    let mut results: Vec<Option<OpResult>> = vec![None; total];
    for (at, result) in finished {
        if let Some(slot) = results.get_mut(at) {
            *slot = Some(result);
        }
    }
    let unsent = window
        .stopped_since(generation)
        .map_or_else(super::cancelled, |stop| {
            let mut error = op_error(&CommandError::from(&SendError::Stopped(Box::new(stop))));
            error.message = format!("{} (not sent)", error.message);
            error
        });
    Ok(OpValue::Batch(
        results
            .into_iter()
            .map(|r| r.unwrap_or_else(|| Err(unsent.clone())))
            .collect(),
    ))
}

/// The script name as a stop-path label: printable, bounded.
fn label_safe(script: &str) -> String {
    script
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect()
}

/// A command error as the Lua error table's fields.
fn op_error(error: &CommandError) -> OpError {
    OpError {
        code: i32::from(error.exit().code()),
        reason: error.reason().to_owned(),
        message: error.message().to_owned(),
        fix: super::fix_text(error),
    }
}

/// The flow a finished send gives the script, or the error of one that did
/// not end with a complete response.
fn answer(replayed: &Replayed) -> OpResult {
    if let Some(hop) = replayed.hops.iter().find(|h| !h.outcome.is_complete()) {
        let flow = hop.flow.map_or_else(
            || "no flow was recorded".to_owned(),
            |id| format!("flow {id}"),
        );
        let error = match &hop.outcome {
            Outcome::Stopped { interruption } => {
                CommandError::from(&SendError::Stopped(Box::new(interruption.clone())))
            }
            other => CommandError::system("outcome-unknown", other.to_string()),
        };
        let mut out = op_error(&error);
        out.message = format!("{} ({flow})", out.message);
        out.fix = hop.flow.map(|id| format!("teapot flows show {id}"));
        return Err(out);
    }
    if let Some(error @ SendError::Stopped(_)) = &replayed.follow_refused {
        return Err(op_error(&CommandError::from(error)));
    }
    let (at, hop) = replayed
        .hops
        .iter()
        .enumerate()
        .next_back()
        .ok_or_else(|| OpError {
            code: 2,
            reason: "internal".to_owned(),
            message: "the send recorded no request".to_owned(),
            fix: None,
        })?;
    let parent = at
        .checked_sub(1)
        .and_then(|i| replayed.hops.get(i))
        .and_then(|h| h.flow);
    snapshot(hop, parent).map(|s| OpValue::Flow(Box::new(s)))
}

/// The hop's flow as a script sees it: as `t.flows.get` gives the stored
/// flow (bn-gg6g, [`crate::replay::script_snapshot`]), with the provenance
/// the store records for it (`clearance` when a clearance was applied).
fn snapshot(hop: &Hop, parent: Option<FlowId>) -> Result<FlowSnapshot, OpError> {
    let answered = hop.answer.as_deref().ok_or_else(|| OpError {
        code: 2,
        reason: "internal".to_owned(),
        message: "the replay client kept no answer for t.http.send".to_owned(),
        fix: None,
    })?;
    let request_body = answered
        .request_body
        .as_ref()
        .map_or(BodyState::None, |body| BodyState::Buffered {
            decoded: body.clone(),
            raw: None,
        });
    let response_body = match (&answered.response, &answered.response_body) {
        (Some(_), None) | (None, _) => BodyState::None,
        (Some(_), Some(_)) if answered.response_complete != Completeness::Complete => {
            BodyState::TooLarge
        }
        (Some(response), Some(wire)) => {
            match decode_body(&response.headers, wire, &DecodeLimits::default()) {
                Ok(decoded) if decoded.is_complete() && !decoded.codings.is_empty() => {
                    BodyState::Buffered {
                        decoded: decoded.data,
                        raw: Some(wire.clone()),
                    }
                }
                // No coding, or one that cannot be undone whole: the bytes as
                // they came.
                _ => BodyState::Buffered {
                    decoded: wire.clone(),
                    raw: None,
                },
            }
        }
    };
    let flow = Flow {
        http_version: None,
        h2_stream: None,
        id: hop.flow.unwrap_or(FlowId(0)),
        state: hop.state,
        origin: Origin::Script,
        parent,
        provenance: if hop.clearance {
            Provenance::Clearance
        } else {
            Provenance::Originated
        },
        destination: Some(hop.destination.clone()),
        connection: ConnectionFacts::default(),
        request: answered.request.clone(),
        // A script reads no `request_sent` (`script_snapshot`).
        request_sent: None,
        response: answered.response.clone(),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations {
            tags: hop.tags.iter().cloned().collect::<BTreeSet<_>>(),
            ..Annotations::default()
        },
    };
    // It passed the scope check, or it would not have been sent.
    Ok(crate::replay::script_snapshot(
        flow,
        request_body,
        response_body,
        true,
    ))
}
