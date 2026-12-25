//! `t.flows.list` and `t.flows.get` in the engine (plan 8.2; bn-2ps4).
//!
//! Store reads on the job's task (never on the hook thread), through the
//! code `teapot flows list` and `flows show` use (`commands::flows`: the
//! same reader, filter language, cursor, scope mark and error texts), so
//! there is one implementation of what a filter means. As the commands do
//! in a running engine, a read first waits for the records the store
//! writers have already accepted, so a flow whose client has its answer is
//! found.
//!
//! - `FlowsList`: at most `limit` rows (1 to [`MAX_LIMIT`]) newest first,
//!   each as a [`teapot_lua::handoff::FlowSnapshot`] with the record and
//!   its heads but no bodies ([`BodyState::NotRead`]); `cut` and `next`
//!   say when more matched (or a scan limit stopped the query), as the
//!   CLI's page does.
//! - `FlowsGet`: one flow with its bodies, decoded (and the wire bytes when
//!   a content-coding was removed), read through the store's bounded body
//!   reader; a body above the reader's limit is [`BodyState::TooLarge`], and
//!   one that is still to come [`BodyState::Pending`] (`no_bytes`).
//!
//! Both build each snapshot with [`crate::replay::script_snapshot`]
//! (bn-gg6g): a script sees a stored flow's request as a replay starts from
//! it, so a flow captured under a clearance shows no captured `Cookie`,
//! `User-Agent` or `Sec-CH-UA*`.
//!
//! Owner: bn-2ps4.

use asupersync::Cx;
use teapot_api::registry::CommandError;
use teapot_core::filter::Filter;
use teapot_core::flow::{BodyPresence, Flow, FlowId};
use teapot_lua::api::flows::MAX_LIMIT;
use teapot_lua::handoff::BodyState;
use teapot_lua::ops::{OpError, OpRequest, OpResult, OpValue};
use teapot_store::query::{
    BodyRead, Cursor, FlowReader, ListOptions, MAX_BODY_READ, Order, ScanLimits, SortKey,
};
use teapot_store::record::MessageKind;
use teapot_store::selector::SelectorError;

use crate::commands::flows::{Settle, filter_error, open_reader, query_error, selector_error};
use crate::commands::projects::ProjectCtx;
use crate::engine::EngineCtx;

/// Runs a `FlowsList` or `FlowsGet` request against the engine's project.
///
/// # Errors
///
/// The command's error as an [`OpError`] (bad filter, bad cursor, no such
/// flow, unreadable store), or not-available without an engine.
pub async fn run(_cx: &Cx, engine: Option<&EngineCtx>, request: OpRequest) -> OpResult {
    let Some(engine) = engine else {
        return Err(OpError {
            code: 2,
            reason: "not-available".to_owned(),
            message: "no engine is attached: the store cannot be read".to_owned(),
            fix: None,
        });
    };
    // The same wait `flows list` and `flows show` make in an engine.
    engine.settled().await;
    match request {
        OpRequest::FlowsList {
            filter,
            limit,
            after,
        } => list(engine, &filter, limit, after.as_deref()),
        OpRequest::FlowsGet { id } => get(engine, id),
        _ => Err(CommandError::usage(
            "not-available",
            "not a flows operation",
        )),
    }
    .map_err(|e| op_error(&e))
}

fn op_error(error: &CommandError) -> OpError {
    OpError {
        code: i32::from(error.exit().code()),
        reason: error.reason().to_owned(),
        message: error.message().to_owned(),
        fix: super::fix_text(error),
    }
}

/// `t.flows.list`: see the module doc.
///
/// # Errors
///
/// A bad filter, cursor or limit; an unreadable store.
pub fn list(
    ctx: &impl ProjectCtx,
    filter: &str,
    limit: u32,
    after: Option<&str>,
) -> Result<OpValue, CommandError> {
    if limit == 0 || limit > MAX_LIMIT {
        return Err(CommandError::usage(
            "invalid-arguments",
            format!("limit must be 1 to {MAX_LIMIT}"),
        ));
    }
    let parsed = Filter::parse(filter).map_err(|e| filter_error(filter, &e, "list"))?;
    let after = after
        .map(str::parse::<Cursor>)
        .transpose()
        .map_err(query_error)?;
    let reader = open_reader(ctx)?;
    let limit = limit as usize;
    let options = ListOptions {
        sort: SortKey::Id,
        order: Order::NewestFirst,
        after,
        // One more than asked, to know whether there is a next page.
        limit: limit + 1,
        scan: ScanLimits::default(),
        skip_origins: &[],
    };
    let mut page = reader.list(&parsed, &options).map_err(query_error)?;
    let more = page.flows.len() > limit;
    let (cut, next) = if more {
        page.flows.truncate(limit);
        let next = page.flows.last().and_then(|s| {
            Some(Cursor {
                key: s.id.to_rowid()?,
                id: s.id,
            })
        });
        (true, next.map(|c| c.to_string()))
    } else if page.scan.stopped.is_some() {
        (true, page.next.map(|c| c.to_string()))
    } else {
        (false, None)
    };
    let mut flows = Vec::with_capacity(page.flows.len());
    for summary in &page.flows {
        // A flow deleted between the list and the read is left out.
        let Some(flow) = reader.get(summary.id).map_err(query_error)? else {
            continue;
        };
        let in_scope = reader
            .id_in_scope(summary.id)
            .map_err(query_error)?
            .unwrap_or(false);
        flows.push(crate::replay::script_snapshot(
            flow,
            BodyState::NotRead,
            BodyState::NotRead,
            in_scope,
        ));
    }
    Ok(OpValue::Flows { flows, cut, next })
}

/// `t.flows.get`: see the module doc.
///
/// # Errors
///
/// No such flow; an unreadable store or body.
pub fn get(ctx: &impl ProjectCtx, id: FlowId) -> Result<OpValue, CommandError> {
    let reader = open_reader(ctx)?;
    let flow = reader
        .get(id)
        .map_err(query_error)?
        .ok_or_else(|| selector_error(&SelectorError::NoSuchFlow(id), "show"))?;
    let in_scope = reader
        .id_in_scope(id)
        .map_err(query_error)?
        .unwrap_or(false);
    let request_body = body_state(
        &reader,
        &flow,
        MessageKind::Request,
        flow.request.headers.contains(b"content-encoding"),
    )?;
    let response = flow.response.as_ref();
    let response_body = body_state(
        &reader,
        &flow,
        MessageKind::Response,
        response.is_some_and(|r| r.headers.contains(b"content-encoding")),
    )?;
    Ok(OpValue::Flow(Box::new(crate::replay::script_snapshot(
        flow,
        request_body,
        response_body,
        in_scope,
    ))))
}

/// What the record can say of a message's body.
pub(crate) fn presence(flow: &Flow, kind: MessageKind) -> BodyPresence {
    match kind {
        MessageKind::Request => flow.request_body_presence(),
        _ => flow.response_body_presence(),
    }
}

/// The state of a message the store holds no bytes of, `None` when it holds
/// some (bn-3k31k). No bytes is no body only when the message ended without
/// one: a flow in progress may still bring it ([`BodyState::Pending`]), and
/// one that broke off may have had one ([`BodyState::NotRead`]). Every read
/// of a stored body for a script goes through here.
pub(crate) fn no_bytes(flow: &Flow, kind: MessageKind) -> Option<BodyState> {
    let stored = match kind {
        MessageKind::Request => flow.request.body.is_some(),
        _ => flow.response.as_ref().is_some_and(|r| r.body.is_some()),
    };
    if stored {
        return None;
    }
    Some(match presence(flow, kind) {
        BodyPresence::Open => BodyState::Pending,
        BodyPresence::Lost => BodyState::NotRead,
        BodyPresence::Absent | BodyPresence::Recorded => BodyState::None,
    })
}

/// One message's body for a script: decoded, plus the wire bytes when a
/// content-coding was removed.
fn body_state(
    reader: &FlowReader,
    flow: &Flow,
    kind: MessageKind,
    coded: bool,
) -> Result<BodyState, CommandError> {
    if let Some(state) = no_bytes(flow, kind) {
        return Ok(state);
    }
    let read = |decode: bool| {
        reader
            .read_body(
                flow.id,
                kind,
                BodyRead {
                    decode,
                    max_bytes: MAX_BODY_READ,
                },
            )
            .map_err(query_error)
    };
    let Some(decoded) = read(true)? else {
        return Ok(BodyState::NotRead);
    };
    if decoded.cut {
        return Ok(BodyState::TooLarge);
    }
    let raw = if coded {
        read(false)?
            .filter(|raw| !raw.cut && raw.bytes != decoded.bytes)
            .map(|raw| raw.bytes)
    } else {
        None
    };
    Ok(BodyState::Buffered {
        decoded: decoded.bytes,
        raw,
    })
}
