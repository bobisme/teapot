//! A hook's `teapot_lua::handoff::FlowChange` as the engine's own change
//! types (plan 6.5, 8.2; bn-1plx).
//!
//! `RequestOut` into `crate::intercept::queue::RequestChange`, `ResponseOut`
//! into `ResponseChange`, `FlowAction` into a `StageOutcome` (drop: the same
//! local error as an intercept drop; respond: a local reply, nothing sent
//! upstream). `Content-Length` is corrected as rules do. An empty change
//! leaves the flow relayed and byte-identical. Edits to a response never
//! change the captured upstream form stored separately from the edit.
//!
//! # One edit model
//!
//! A Lua edit is applied exactly as an intercept resume is
//! (`driver::Exchange::apply_request_change`): the request line, headers,
//! trailers and body of the [`RequestChange`] replace the working ones, and
//! the destination is the change's, else the engine's one reading of an
//! edited request (`Destination::edited` with
//! [`HostEdit::MovesDestination`]: an absolute-form target or a changed
//! `Host` that names another server moves it). It goes through the stage's
//! [`RequestEdit`] handle, the only way a stage reaches the message, so the
//! pipeline compares the result with the request as received and decides
//! provenance itself: a content edit makes the flow originated (scope and
//! pass checked on the final request, no unit), a new destination is a new
//! request (one unit). Nothing here decides that; a hook cannot opt out.
//!
//! The same holds for a response: [`ResponseEdit`] edits the working copy,
//! and the driver keeps the captured upstream form apart and records both.
//! `Content-Length` is not this module's: the driver writes the real length
//! of the body when it serializes the message, as for rules and intercept.
//!
//! # Actions
//!
//! | action | request hook | response hook |
//! |---|---|---|
//! | `flow:drop()` | a local `502` of the intercept drop's shape naming the script ([`dropped_reply`], lead decision on bn-39op), nothing sent; tag [`DROPPED_TAG`], state `error` | both connections close, nothing written ([`StageOutcome::Abort`]) |
//! | `flow:respond{...}` | [`StageOutcome::Reply`]: nothing sent upstream | [`StageOutcome::Reply`]: replaces the server's answer |
//! | `flow:intercept()` | [`Applied::intercept`]: the stage asks the intercept queue (bn-39op) | the same |
//!
//! The driver's intercept resume puts its edited request in place with
//! [`put_request`] too: one implementation (bn-39op).
//!
//! Owner: bn-1plx (bn-39op: the script drop's reply, [`ScriptRef`]).

use teapot_core::flow::Destination;
use teapot_core::flow::connection::HostEdit;
use teapot_lua::handoff::{FlowAction, FlowChange, RequestOut, ResponseOut};

use crate::intercept::queue::{RequestChange, ResponseChange};
use crate::pipeline::stage::{LocalReply, RequestEdit, ResponseEdit, StageOutcome};
use crate::relay::local_reply::{self as reply, Problem};

/// Tag on a flow a hook dropped; also the problem code of its `502`.
pub const DROPPED_TAG: &str = "script-dropped";

/// The error text of a flow a hook dropped when the script is not known.
pub const DROPPED_TEXT: &str = "dropped by a script hook";

/// The script (and the line of its `t.on` call) whose hook set a change's
/// action: a drop names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRef {
    /// The script's name.
    pub name: String,
    /// The line of the hook's `t.on` call, when known.
    pub line: Option<u32>,
}

/// The error text of a flow `by` dropped: `dropped by script <name>` (and
/// the hook's line when known).
#[must_use]
pub fn dropped_text(by: Option<&ScriptRef>) -> String {
    match by {
        Some(ScriptRef {
            name,
            line: Some(line),
        }) => format!("dropped by script {name} (hook at line {line})"),
        Some(ScriptRef { name, line: None }) => format!("dropped by script {name}"),
        None => DROPPED_TEXT.to_owned(),
    }
}

/// The local `502` a request a script dropped gets.
///
/// The shape of an intercept drop (`crate::intercept::dropped_reply`), with
/// its own code and words (lead decision on bn-39op: a script drop does not
/// say "intercept queue").
#[must_use]
pub fn dropped_reply(by: Option<&ScriptRef>) -> LocalReply {
    let message = format!("the request was {}; nothing was sent", dropped_text(by));
    reply::reply(
        502,
        "Bad Gateway",
        &Problem {
            code: DROPPED_TAG,
            message: &message,
            fix: None,
        },
    )
}

/// What applying a change asks of the stage besides the edits already made
/// through the handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// What the stage answers the pipeline.
    pub outcome: StageOutcome,
    /// `flow.note = ...`: the stage records it on the flow (a stage handle
    /// has no note; bn-39op).
    pub note: Option<String>,
    /// `flow:intercept()`: pause the flow in the intercept queue (bn-39op
    /// holds it).
    pub intercept: bool,
}

/// A hook's request as the intercept resume's change type.
#[must_use]
pub fn request_change(out: RequestOut) -> RequestChange {
    let mut request = out.request;
    request.body = None;
    RequestChange {
        request,
        body: out.body,
        destination: out.destination,
    }
}

/// A hook's response as the intercept resume's change type.
#[must_use]
pub fn response_change(out: ResponseOut) -> ResponseChange {
    let mut response = out.response;
    response.body = None;
    ResponseChange {
        response,
        body: out.body,
    }
}

/// `flow:respond{...}` as a local reply. `Content-Length`, `Connection` and
/// `Transfer-Encoding` are the pipeline's to write, so a script's own are
/// left out.
#[must_use]
pub fn local_reply(out: &ResponseOut) -> LocalReply {
    let mut headers = out.response.headers.clone();
    headers.retain(|h| {
        !(h.is(b"content-length") || h.is(b"connection") || h.is(b"transfer-encoding"))
    });
    let (status, reason) = out
        .response
        .line
        .as_ref()
        .map_or((200, String::new()), |l| {
            (
                l.status,
                String::from_utf8_lossy(l.reason.as_bytes()).into_owned(),
            )
        });
    LocalReply {
        status,
        reason,
        headers,
        body: out.body.clone().unwrap_or_default(),
    }
}

/// Puts `change` in place of the working request, as an intercept resume
/// does (module docs). In a headers phase the handle has no body, and the
/// body is left as it is.
pub fn put_request(edit: &mut RequestEdit<'_>, change: RequestChange) {
    let to = change.destination.unwrap_or_else(|| {
        Destination::edited(
            edit.destination(),
            edit.request(),
            &change.request,
            HostEdit::MovesDestination,
        )
    });
    let request = change.request;
    edit.request.line = request.line;
    edit.request.headers = request.headers;
    edit.request.trailers = request.trailers;
    if let Some(body) = edit.body_mut() {
        *body = change.body;
    }
    edit.set_destination(to);
}

/// Puts `change` in place of the working response. The response as
/// received is the driver's and is not reachable from here.
pub fn put_response(edit: &mut ResponseEdit<'_>, change: ResponseChange) {
    let response = change.response;
    edit.response.line = response.line;
    edit.response.headers = response.headers;
    edit.response.trailers = response.trailers;
    if let Some(body) = edit.body_mut() {
        *body = change.body;
    }
}

/// Applies a request hook's change: tags, the edited request, the action.
/// An empty change touches nothing. `by` is the script that set the action,
/// when known (a drop names it).
pub fn apply_request(
    change: FlowChange,
    edit: &mut RequestEdit<'_>,
    by: Option<&ScriptRef>,
) -> Applied {
    for tag in &change.tags {
        edit.tag(tag);
    }
    if let Some(out) = change.request {
        put_request(edit, request_change(out));
    }
    let (outcome, intercept) = match change.action {
        Some(FlowAction::Drop) => {
            edit.tag(DROPPED_TAG);
            (
                StageOutcome::Refuse(dropped_reply(by), dropped_text(by)),
                false,
            )
        }
        Some(FlowAction::Respond(out)) => (StageOutcome::Reply(local_reply(&out)), false),
        Some(FlowAction::Intercept) => (StageOutcome::Continue, true),
        Some(FlowAction::Stream) => {
            // bn-s57n: only a headers phase can stream; in a body phase the
            // handle says no and nothing changes.
            edit.stream_body();
            (StageOutcome::Continue, false)
        }
        Some(_) | None => (StageOutcome::Continue, false),
    };
    Applied {
        outcome,
        note: change.note,
        intercept,
    }
}

/// Applies a response hook's change. As [`apply_request`]; a drop closes
/// both connections without writing, as an intercept drop of a response
/// does.
pub fn apply_response(
    change: FlowChange,
    edit: &mut ResponseEdit<'_>,
    by: Option<&ScriptRef>,
) -> Applied {
    for tag in &change.tags {
        edit.tag(tag);
    }
    if let Some(out) = change.response {
        put_response(edit, response_change(out));
    }
    let (outcome, intercept) = match change.action {
        Some(FlowAction::Drop) => {
            edit.tag(DROPPED_TAG);
            (StageOutcome::Abort(dropped_text(by)), false)
        }
        Some(FlowAction::Respond(out)) => (StageOutcome::Reply(local_reply(&out)), false),
        Some(FlowAction::Intercept) => (StageOutcome::Continue, true),
        Some(FlowAction::Stream) => {
            edit.stream_body();
            (StageOutcome::Continue, false)
        }
        Some(_) | None => (StageOutcome::Continue, false),
    };
    Applied {
        outcome,
        note: change.note,
        intercept,
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::connection::Scheme;
    use teapot_core::flow::{
        ConnectionFacts, Headers, HttpVersion, Request, RequestLine, Timing, WireBytes,
    };
    use teapot_core::scope::{Scope, ScopeEntry};

    use super::*;
    use crate::gate::scope::dry_check;

    /// `Destination::edited` as it was before bn-2476 (no skip for an
    /// unchanged authority), for a proxied request: the oracle for "as
    /// before the change".
    fn before_bn_2476(current: &Destination, before: &Request, after: &Request) -> Destination {
        let target = |r: &Request| r.line.as_ref().map(|l| l.target.as_bytes().to_vec());
        let of = |t: Option<Vec<u8>>| t.and_then(|t| Destination::of_absolute_target(&t));
        if let Some(to) = of(target(after)).filter(|to| of(target(before)).as_ref() != Some(to)) {
            return to;
        }
        let was = before.headers.get(b"host");
        after
            .headers
            .get(b"host")
            .filter(|&a| Some(a) != was)
            .and_then(|a| Destination::of_authority(a, current.scheme))
            .unwrap_or_else(|| current.clone())
    }

    fn request(target: &str, headers: &[(&str, &str)]) -> Request {
        let mut h = Headers::default();
        for (name, value) in headers {
            h.push(*name, *value);
        }
        Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from(target),
                version: HttpVersion::Http11,
            }),
            headers: h,
            body: None,
            trailers: None,
            raw_head: WireBytes::from(""),
            anomalies: Vec::new(),
            timing: Timing::starting(time::macros::datetime!(2026-11-21 12:00 UTC)),
        }
    }

    /// bn-2476: the request-edit path's destination and the gate's scope
    /// decision on it are what they were before the skip, for the edits the
    /// lead named: the path, a header, the host's case, an IDN, the port,
    /// and unchanged hosts that are not canonical as written.
    #[test]
    fn edits_go_where_they_went_and_the_gate_decides_as_it_did() {
        let current = Destination {
            scheme: Scheme::Http,
            host: "app.test".to_owned(),
            port: 80,
        };
        let mut scope = Scope::default();
        assert_eq!(
            scope.add(ScopeEntry::parse("app.test").expect("entry")),
            Ok(true)
        );
        let facts = ConnectionFacts::default();
        let h = |v: &'static str| vec![("Host", v)];
        let cases: Vec<(&str, Request, Request)> = vec![
            (
                "path only",
                request("http://app.test/a", &h("app.test")),
                request("http://app.test/b?x", &h("app.test")),
            ),
            (
                "a header only",
                request("http://app.test/a", &h("app.test")),
                request("http://app.test/a", &[("Host", "app.test"), ("X-A", "1")]),
            ),
            (
                "the host's case",
                request("http://app.test/a", &h("app.test")),
                request("http://APP.Test/a", &h("app.test")),
            ),
            (
                "the host to an IDN",
                request("http://app.test/a", &h("app.test")),
                request("http://b\u{fc}cher.test/a", &h("app.test")),
            ),
            (
                "the port",
                request("http://app.test/a", &h("app.test")),
                request("http://app.test:8080/a", &h("app.test:8080")),
            ),
            (
                "the Host header to another host",
                request("/a", &h("app.test")),
                request("/a", &h("other.test")),
            ),
            (
                "unchanged, trailing dot",
                request("http://app.test./a", &h("app.test.")),
                request("http://app.test./b", &h("app.test.")),
            ),
            (
                "unchanged, upper case",
                request("http://APP.TEST/a", &h("APP.TEST")),
                request("http://APP.TEST/b", &h("APP.TEST")),
            ),
            (
                "unchanged, percent-encoded",
                request("http://app%2etest/a", &h("app.test")),
                request("http://app%2etest/b", &h("app.test")),
            ),
        ];
        let mut refused = 0;
        for (what, before, after) in cases {
            let was = before_bn_2476(&current, &before, &after);
            let now = Destination::edited(&current, &before, &after, HostEdit::MovesDestination);
            assert_eq!(now, was, "{what}: the same destination");
            let decision = dry_check(&scope, &after, &facts, &now);
            assert_eq!(
                decision,
                dry_check(&scope, &after, &facts, &was),
                "{what}: the same gate decision"
            );
            refused += usize::from(decision.is_err());
        }
        // Not vacuous: the IDN, the other host, the trailing dot and the
        // percent-encoding are refused, the rest allowed.
        assert!(refused >= 3, "{refused}");
    }
}
