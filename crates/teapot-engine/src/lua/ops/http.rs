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
//! work on the stop path is `send`, labelled `t.http.send (<name>)`, so
//! `teapot stop` cuts it like every other originated send.
//!
//! What the script gets back: the last hop's flow, built from the messages
//! the replay client kept for it ([`crate::replay::Send::keep_answer`]),
//! not read back from the store. A send that does not end with a complete
//! response is an error, as for `requests send`: cut by a stop (exit 4, the
//! stop's reason) or an unknown outcome (exit 2 `outcome-unknown`), with
//! the flow named in the message. A refused redirect hop is not an error:
//! the redirect itself is returned.
//!
//! Owner: bn-33ca.

use std::collections::BTreeSet;

use asupersync::Cx;
use teapot_api::registry::CommandError;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{
    Annotations, Completeness, ConnectionFacts, Flow, FlowId, Origin, Provenance,
};
use teapot_lua::handoff::{BodyState, FlowSnapshot};
use teapot_lua::ops::{HttpSend, OpError, OpResult, OpValue};

use crate::clock::SharedClock;
use crate::commands::requests::{base_request, parse_url};
use crate::replay::{Hop, Message, Outcome, ReplayClient, Replayed, Send, SendError};
use crate::stop::WorkKind;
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
    let client = request
        .timeout
        .map_or_else(|| client.clone(), |wait| client.with_response_timeout(wait));
    let replayed = client
        .send(cx, &send)
        .await
        .map_err(|e| op_error(&CommandError::from(&e)))?;
    answer(&replayed)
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
        fix: error.fix().map(str::to_owned),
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

/// The hop's flow as a script sees it.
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
        id: hop.flow.unwrap_or(FlowId(0)),
        state: hop.state,
        origin: Origin::Script,
        parent,
        provenance: Provenance::Originated,
        destination: Some(hop.destination.clone()),
        connection: ConnectionFacts::default(),
        request: answered.request.clone(),
        request_sent: Some(answered.request_sent.clone()),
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
    Ok(FlowSnapshot {
        flow,
        request_body,
        response_body,
        // It passed the scope check, or it would not have been sent.
        in_scope: true,
    })
}
