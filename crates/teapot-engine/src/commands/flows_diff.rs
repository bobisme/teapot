//! `flows diff` handler: load both flows (store query) and diff them
//! (`teapot_core::diff`). Runs offline.
//!
//! Owner: bn-1w9.
//!
//! Both flows are read through `FlowReader`, so the command works with or
//! without a running engine and never blocks the store writer. A body the
//! flow holds by hash comes through [`StoreBodies`], a `BodyResolver` over
//! the same reader: the engine of `teapot_core::diff` asks for the bytes it
//! needs (and none for two bodies it can compare by hash).
//!
//! The reply is the whole `FlowDiff` plus a `text` rendering ([`render`]).
//! `--part` and `--context` shape only the text. Context lines for a text
//! body come from side A's decoded body, re-read here, and are used only when
//! their line count matches the diff's.

mod render;

use std::future::Future;
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::flows::{Part, RequestRepresentation, ResponseRepresentation};
use teapot_api::commands::flows_diff::{
    FlowsDiff, FlowsDiffArgs, FlowsDiffed, MAX_CONTEXT, RequestForm,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply, reason};
use teapot_core::diff::{
    BodyDetail, BodyResolver, DiffOptions, FlowDiff, IncompleteReason, MessageDiff, diff_flows,
};
use teapot_core::flow::{BodyHash, BodyRef, Flow, FlowId};
use teapot_store::query::{BodyRead, FlowReader, MAX_BODY_READ};
use teapot_store::record::MessageKind;
use teapot_store::selector::{Selector, SelectorError};

use super::Offline;
use super::flows::{Written, open_reader, query_error, selector_error, written};
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;
use render::Context;

/// Bodies of two stored flows, by hash.
///
/// The store reads a body by flow and message, not by hash, so the resolver
/// is told which hash belongs to which message. A body that is cut by the
/// read limit, or shorter than what was captured, is "not available": the
/// diff then says so rather than judge a prefix.
pub(super) struct StoreBodies<'a> {
    reader: &'a FlowReader,
    known: Vec<(BodyHash, FlowId, MessageKind)>,
}

/// Whether `flow`'s request was edited after it arrived: a stage changed
/// its content or its destination (the provenance tags), and a sent form
/// was stored.
pub(super) fn is_edited(flow: &Flow) -> bool {
    flow.request_sent.as_ref().is_some_and(|sent| {
        sent.timing.headers_done.is_some()
            && sent.body.as_ref().map_or_else(
                || flow.request.body.is_none(),
                |body| body.completeness == teapot_core::flow::Completeness::Complete,
            )
    }) && flow.annotations.tags.iter().any(|t| {
        t == crate::pipeline::provenance::EDITED_CONTENT_TAG
            || t == crate::pipeline::provenance::EDITED_DESTINATION_TAG
    })
}

/// `flow` with its request replaced by its captured sent form, when it was
/// edited and `original` is not asked for. The body hashes then belong to the
/// `RequestSent` message ([`StoreBodies::new_for`]).
fn compared(flow: &Flow, original: bool) -> (Flow, bool) {
    let sent = !original && is_edited(flow);
    let mut out = flow.clone();
    if sent && let Some(request) = &flow.request_sent {
        out.request.clone_from(request);
    }
    let clearance = if sent {
        flow.provenance.clearance_on_sent()
    } else {
        flow.provenance.clearance_on_received()
    };
    if flow.provenance.is_clearance() {
        // Diff has no credential-value opt-in. Mask the cookie on either
        // request form. Real originated sends record both Request and
        // RequestSent after hook application, while job-listener captures
        // mark only RequestSent. Ordinary received User-Agent stays evidence.
        let redactor = teapot_store::export::Redactor::standard();
        let redactor = if clearance {
            redactor.with_clearance_identity()
        } else {
            redactor
        };
        redactor.headers(&mut out.request.headers);
        if let Some(trailers) = &mut out.request.trailers {
            redactor.headers(trailers);
        }
    }
    (out, sent)
}

const fn request_representation(flow: &Flow, sent: bool) -> RequestRepresentation {
    if !sent {
        return RequestRepresentation::ClientReceived;
    }
    if flow.connection.upstream_request_rebuilt {
        RequestRepresentation::LogicalChecked
    } else {
        RequestRepresentation::PhysicalUpstream
    }
}

fn response_representation(flow: &Flow) -> ResponseRepresentation {
    if flow.response.is_none() {
        ResponseRepresentation::Unknown
    } else {
        flow.connection.response_representation()
    }
}

fn response_note(flows: [(FlowId, &Flow, ResponseRepresentation); 2]) -> Option<String> {
    let mut notes = Vec::new();
    for (id, flow, representation) in flows {
        if flow.response.is_none() {
            continue;
        }
        match representation {
            ResponseRepresentation::ParsedRebuilt => notes.push(format!(
                "flow {id} uses a parsed/rebuilt response (physical origin response unavailable)"
            )),
            ResponseRepresentation::Unknown => notes.push(format!(
                "flow {id}'s response representation is unknown (not physical origin evidence)"
            )),
            ResponseRepresentation::PhysicalUpstream | ResponseRepresentation::ClientSent => {}
        }
    }
    (!notes.is_empty()).then(|| notes.join("; "))
}

impl<'a> StoreBodies<'a> {
    pub(super) fn new(reader: &'a FlowReader, flows: [(FlowId, &Flow); 2]) -> Self {
        Self::new_for(reader, flows.map(|f| (f.0, f.1, false)))
    }

    /// Like [`Self::new`]; `true` marks a flow whose request is the sent one.
    pub(super) fn new_for(reader: &'a FlowReader, flows: [(FlowId, &Flow, bool); 2]) -> Self {
        let mut known = Vec::new();
        for (id, flow, sent) in flows {
            let mut add = |body: Option<&BodyRef>, kind| {
                if let Some(BodyRef::Hash(hash)) = body {
                    known.push((*hash, id, kind));
                }
            };
            add(
                flow.request.body.as_ref().map(|b| &b.content),
                if sent {
                    MessageKind::RequestSent
                } else {
                    MessageKind::Request
                },
            );
            add(
                flow.response
                    .as_ref()
                    .and_then(|r| r.body.as_ref())
                    .map(|b| &b.content),
                MessageKind::Response,
            );
        }
        Self { reader, known }
    }
}

impl BodyResolver for StoreBodies<'_> {
    fn resolve(&self, hash: &BodyHash) -> Option<Vec<u8>> {
        let (_, id, kind) = self.known.iter().find(|(h, _, _)| h == hash)?;
        let got = self
            .reader
            .read_body(
                *id,
                *kind,
                BodyRead {
                    decode: false,
                    max_bytes: MAX_BODY_READ,
                },
            )
            .ok()??;
        // Never hand over a prefix as if it were the body.
        (!got.cut && got.bytes.len() as u64 == got.stored_len).then_some(got.bytes)
    }
}

fn resolve_flow(
    reader: &FlowReader,
    written: &Written,
    given: &str,
) -> Result<(FlowId, Flow, Selector), CommandError> {
    let invalid = |e: &SelectorError| {
        let error = selector_error(e, "diff");
        if matches!(e, SelectorError::Invalid(_)) {
            error.with_fix("teapot flows diff @-2 @last")
        } else {
            error
        }
    };
    let selector: Selector = given.parse().map_err(|e| invalid(&e))?;
    let id = written.resolve(reader, selector).map_err(|e| invalid(&e))?;
    let flow = reader
        .get(id)
        .map_err(query_error)?
        .ok_or_else(|| invalid(&SelectorError::NoSuchFlow(id)))?;
    Ok((id, flow, selector))
}

/// Side A's decoded body split into lines, when the diff compared it as text
/// and the lines agree with the diff's own count.
fn context_lines(
    reader: &FlowReader,
    id: FlowId,
    kind: MessageKind,
    diff: &MessageDiff,
) -> Option<Vec<String>> {
    let BodyDetail::Text(text) = &diff.body.detail else {
        return None;
    };
    if !text.aligned || text.hunks.is_empty() {
        return None;
    }
    let got = reader
        .read_body(
            id,
            kind,
            BodyRead {
                decode: true,
                max_bytes: MAX_BODY_READ,
            },
        )
        .ok()??;
    if got.cut {
        return None;
    }
    let body = String::from_utf8_lossy(&got.bytes);
    let lines: Vec<String> = body
        .split_inclusive('\n')
        .map(|l| {
            let l = l.strip_suffix('\n').unwrap_or(l);
            let mut shown: String = l.chars().take(render::CLIP).collect();
            if l.chars().nth(render::CLIP).is_some() {
                shown.push('\u{2026}');
            }
            shown
        })
        .collect();
    (u64::try_from(lines.len()).ok()? == text.lines_a).then_some(lines)
}

fn warnings(diff: &FlowDiff, a: FlowId, b: FlowId) -> Vec<Advice> {
    let mut advice = Vec::new();
    for item in &diff.summary.incomplete {
        let id = match item.side {
            teapot_core::diff::Side::A => a,
            teapot_core::diff::Side::B => b,
        };
        let (kind, fix) = match item.reason {
            IncompleteReason::Unavailable => ("body-unavailable", "teapot projects verify"),
            _ => ("body-incomplete", "teapot flows show"),
        };
        let message = format!(
            "flow {id}: a {} body is not whole, so it cannot be called equal ({:?})",
            match item.message {
                teapot_core::diff::MessageKind::Request => "request",
                teapot_core::diff::MessageKind::Response => "response",
            },
            item.reason
        );
        let command = if fix == "teapot flows show" {
            CommandLine::with_ids("teapot flows show {}", &[&id])
        } else {
            CommandLine::fixed("teapot projects verify")
        };
        advice.push(Advice::new(AdviceLevel::Warn, kind, message).with_command(command));
    }
    advice
}

/// The one label for an edited flow: which form of the request was
/// compared and how to see the other. `None` when neither was edited.
pub(crate) fn request_note(
    args: &FlowsDiffArgs,
    flows: [(FlowId, bool, RequestRepresentation); 2],
) -> Option<String> {
    let edited: Vec<String> = flows
        .iter()
        .filter(|f| f.1)
        .map(|f| f.0.to_string())
        .collect();
    if edited.is_empty() {
        return None;
    }
    let edited_flows = format!("flow {}", edited.join(" and "));
    let (a, b) = (
        teapot_api::shell::word(&args.a),
        teapot_api::shell::word(&args.b),
    );
    let sent_label = |representation| match representation {
        RequestRepresentation::PhysicalUpstream => "physical upstream request",
        RequestRepresentation::LogicalChecked => {
            "logical checked request (physical form unavailable)"
        }
        _ => "captured request form (physical upstream representation unknown)",
    };
    Some(if args.original {
        format!(
            "client-received requests; {edited_flows} was edited, compare its captured sent form: teapot flows diff {a} {b}"
        )
    } else if edited.len() == 1 {
        let representation = flows
            .iter()
            .find(|flow| flow.1)
            .map_or(RequestRepresentation::Unknown, |flow| flow.2);
        format!(
            "flow {} uses the {}; the other uses the client-received request: teapot flows diff {a} {b} --original",
            edited[0],
            sent_label(representation)
        )
    } else {
        let labels: Vec<&str> = flows
            .iter()
            .filter(|flow| flow.1)
            .map(|flow| sent_label(flow.2))
            .collect();
        let description = if labels.windows(2).all(|pair| pair[0] == pair[1]) {
            labels[0].to_owned()
        } else {
            "captured sent forms with per-side representations in JSON".to_owned()
        };
        format!(
            "requests use the {description}; {edited_flows} was edited and the client-received original differs: teapot flows diff {a} {b} --original"
        )
    })
}

fn diff(
    ctx: &impl ProjectCtx,
    written: &Written,
    args: &FlowsDiffArgs,
) -> Result<Reply<FlowsDiffed>, CommandError> {
    if args.context > MAX_CONTEXT {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--context must be 0 to {MAX_CONTEXT}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot flows diff {} {} --context 3",
            &[(ArgClass::Filter, &args.a), (ArgClass::Filter, &args.b)],
        )));
    }
    let reader = open_reader(ctx)?;
    let (a_id, a, a_sel) = resolve_flow(&reader, written, &args.a)?;
    let (b_id, b, b_sel) = resolve_flow(&reader, written, &args.b)?;
    let (a_edited, b_edited) = (is_edited(&a), is_edited(&b));
    let (a_cmp, a_sent) = compared(&a, args.original);
    let (b_cmp, b_sent) = compared(&b, args.original);
    let a_request_representation = request_representation(&a, a_sent);
    let b_request_representation = request_representation(&b, b_sent);
    let a_response_representation = response_representation(&a);
    let b_response_representation = response_representation(&b);
    let resolver = StoreBodies::new_for(&reader, [(a_id, &a_cmp, a_sent), (b_id, &b_cmp, b_sent)]);
    let flow_diff = diff_flows(&a_cmp, &b_cmp, &resolver, &DiffOptions::default());
    let request_note = request_note(
        args,
        [
            (a_id, a_edited, a_request_representation),
            (b_id, b_edited, b_request_representation),
        ],
    );
    let response_note = response_note([
        (a_id, &a, a_response_representation),
        (b_id, &b, b_response_representation),
    ]);
    let request_kind = if a_sent {
        MessageKind::RequestSent
    } else {
        MessageKind::Request
    };

    let wants_context = args.context > 0 && !matches!(args.part, Part::Headers);
    let context = Context {
        lines: args.context as usize,
        request: wants_context
            .then(|| context_lines(&reader, a_id, request_kind, &flow_diff.request))
            .flatten(),
        response: wants_context
            .then(|| {
                flow_diff
                    .response
                    .diff
                    .as_ref()
                    .and_then(|d| context_lines(&reader, a_id, MessageKind::Response, d))
            })
            .flatten(),
    };
    let mut text = render::render(&flow_diff, a_id.0, b_id.0, args.part, &context);
    if let Some(note) = &request_note {
        text = format!("{note}\n{text}");
    }
    if let Some(note) = &response_note {
        text = format!("{note}\n{text}");
    }
    let advice = warnings(&flow_diff, a_id, b_id);
    let mut reply = Reply::new(FlowsDiffed {
        a: a_id.0,
        b: b_id.0,
        request_form: if args.original {
            RequestForm::Original
        } else {
            RequestForm::Sent
        },
        a_edited,
        b_edited,
        a_request_representation,
        b_request_representation,
        a_response_representation,
        b_response_representation,
        request_note,
        response_note,
        diff: flow_diff,
        text,
    });
    for (sel, id) in [(a_sel, a_id), (b_sel, b_id)] {
        if !matches!(sel, Selector::Id(_)) {
            reply = reply.advise(Advice::new(
                AdviceLevel::Info,
                "resolved",
                format!("{sel} is flow {id}"),
            ));
        }
    }
    for item in advice {
        reply = reply.advise(item);
    }
    Ok(reply.next(CommandLine::with_ids("teapot flows show {}", &[&b_id])))
}

macro_rules! diff_handler {
    ($ctx:ty) => {
        impl Handler<$ctx> for FlowsDiff {
            fn run(
                ctx: &$ctx,
                args: FlowsDiffArgs,
            ) -> impl Future<Output = Result<Reply<FlowsDiffed>, CommandError>> + Send {
                async move {
                    let written = written(ctx).await?;
                    diff(ctx, &written, &args)
                }
            }
        }
    };
}

diff_handler!(Offline);
diff_handler!(EngineCtx);
