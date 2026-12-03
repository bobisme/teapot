//! Shared CLI and TUI handlers for WebSocket message commands (bn-2je8).

use std::io::Read as _;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use teapot_api::commands::flows_ws::{
    DEFAULT_LIST_LIMIT, FlowsWsList, FlowsWsListArgs, FlowsWsSend, FlowsWsSendArgs, FlowsWsShow,
    FlowsWsShowArgs, MAX_LIST_LIMIT, MAX_PAYLOAD_BYTES, WsMessageDetail, WsMessageRow,
    WsSendResult, WsSendTarget,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, ErrorClass, Handler, Reply};
use teapot_core::flow::{FlowId, WsDirection, WsOpcode};
use teapot_store::selector::{self, Selector, SelectorError};

use super::Offline;
use super::flows::{open_reader, query_error, selector_error};
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;
use crate::websocket::inject::InjectError;

fn resolve(
    ctx: &impl ProjectCtx,
    given: &str,
    verb: &str,
) -> Result<(teapot_store::query::FlowReader, FlowId), CommandError> {
    let selector: Selector = given.parse().map_err(|e| selector_error(&e, verb))?;
    let reader = open_reader(ctx)?;
    let id =
        selector::resolve(reader.connection(), selector).map_err(|e| selector_error(&e, verb))?;
    Ok((reader, id))
}

fn timestamp(at: time::OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| at.to_string())
}

fn row(message: &teapot_core::flow::WsMessage) -> WsMessageRow {
    WsMessageRow {
        seq: message.seq,
        direction: message.direction.to_string(),
        opcode: message.opcode.to_string(),
        bytes: message
            .payload
            .observed_len
            .unwrap_or(message.payload.captured_len),
        captured: message.payload.captured_len,
        completeness: message.payload.completeness.to_string(),
        provenance: message.provenance.to_string(),
        at: timestamp(message.at),
        preview: None,
    }
}

fn list(
    ctx: &impl ProjectCtx,
    args: &FlowsWsListArgs,
) -> Result<Reply<Vec<WsMessageRow>>, CommandError> {
    if args.limit == 0 || args.limit > MAX_LIST_LIMIT {
        return Err(CommandError::usage(
            "bad-limit",
            format!("--limit must be 1 to {MAX_LIST_LIMIT}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot flows ws list {} --limit {}",
            &[
                (ArgClass::Filter, &args.flow),
                (ArgClass::Filter, &DEFAULT_LIST_LIMIT),
            ],
        )));
    }
    let (reader, id) = resolve(ctx, &args.flow, "ws list")?;
    let page = reader
        .websocket_messages(id, args.after, args.limit as usize)
        .map_err(query_error)?
        .ok_or_else(|| selector_error(&SelectorError::NoSuchFlow(id), "ws list"))?;
    if !page.websocket {
        return Err(CommandError::usage(
            "not-websocket",
            format!("flow {id} is not a WebSocket flow"),
        )
        .with_fix("teapot flows list is:websocket"));
    }
    let mut rows: Vec<_> = page.messages.iter().map(row).collect();
    if args.preview {
        for row in &mut rows {
            row.preview = preview(&reader, id, row).map_err(query_error)?;
        }
    }
    let mut reply = Reply::new(rows);
    if let Some(after) = page.next {
        let command = teapot_api::registry::call_command::<FlowsWsList>(&FlowsWsListArgs {
            after: Some(after),
            ..args.clone()
        })
        .unwrap_or_else(|| CommandLine::fixed("teapot flows ws list --help"));
        reply = reply.advise(
            Advice::new(AdviceLevel::Info, "next-page", format!("after {after}"))
                .with_command(command),
        );
    }
    if let Some(first) = page.messages.first() {
        reply = reply.next(CommandLine::with_classed(
            "teapot flows ws show {} {}",
            &[(ArgClass::Filter, &id), (ArgClass::Filter, &first.seq)],
        ));
    }
    Ok(reply)
}

fn preview(
    reader: &teapot_store::query::FlowReader,
    id: FlowId,
    row: &WsMessageRow,
) -> Result<Option<String>, teapot_store::query::QueryError> {
    const PREVIEW_BYTES: usize = 64;
    let Some(payload) = reader.read_websocket_payload(id, row.seq, false, PREVIEW_BYTES)? else {
        return Ok(None);
    };
    let mut text = if row.opcode == "text" {
        String::from_utf8_lossy(&payload.bytes).into_owned()
    } else {
        STANDARD.encode(&payload.bytes)
    };
    if payload.cut || row.captured < row.bytes {
        text.push('…');
    }
    Ok(Some(text))
}

fn payload_parts(opcode: WsOpcode, bytes: Vec<u8>) -> (Option<String>, Option<String>) {
    if opcode == WsOpcode::Text {
        match String::from_utf8(bytes) {
            Ok(text) => (Some(text), None),
            Err(error) => (None, Some(STANDARD.encode(error.into_bytes()))),
        }
    } else {
        (None, Some(STANDARD.encode(bytes)))
    }
}

fn show(
    ctx: &impl ProjectCtx,
    args: &FlowsWsShowArgs,
) -> Result<Reply<WsMessageDetail>, CommandError> {
    let (reader, id) = resolve(ctx, &args.flow, "ws show")?;
    let message = reader
        .websocket_message(id, args.seq)
        .map_err(query_error)?
        .ok_or_else(|| {
            CommandError::usage(
                "no-such-message",
                format!("flow {id} has no WebSocket message {}", args.seq),
            )
            .with_fix(CommandLine::with_ids("teapot flows ws list {}", &[&id]))
        })?;
    let payload = reader
        .read_websocket_payload(id, args.seq, false, MAX_PAYLOAD_BYTES)
        .map_err(query_error)?
        .ok_or_else(|| {
            CommandError::system(
                "payload-unreadable",
                format!("WebSocket payload {id}:{} is absent", args.seq),
            )
        })?;
    let received = reader
        .read_websocket_payload(id, args.seq, true, MAX_PAYLOAD_BYTES)
        .map_err(query_error)?;
    let (text, base64) = payload_parts(message.opcode, payload.bytes);
    let (received_text, received_base64) = received.as_ref().map_or((None, None), |body| {
        payload_parts(message.opcode, body.bytes.clone())
    });
    let cut = payload.cut || received.as_ref().is_some_and(|body| body.cut);
    let mut reply = Reply::new(WsMessageDetail {
        flow: id.0,
        seq: message.seq,
        direction: message.direction.to_string(),
        opcode: message.opcode.to_string(),
        bytes: message
            .payload
            .observed_len
            .unwrap_or(message.payload.captured_len),
        captured: message.payload.captured_len,
        completeness: message.payload.completeness.to_string(),
        provenance: message.provenance.to_string(),
        at: timestamp(message.at),
        payload: text,
        payload_base64: base64,
        received_payload: received_text,
        received_payload_base64: received_base64,
        cut,
    });
    if cut {
        reply = reply.advise(Advice::new(AdviceLevel::Warn, "payload-cut", format!("the payload is longer than {MAX_PAYLOAD_BYTES} bytes; only its bounded prefix is shown")));
    }
    Ok(reply)
}

impl Handler<Offline> for FlowsWsList {
    fn run(
        ctx: &Offline,
        args: FlowsWsListArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsMessageRow>>, CommandError>> {
        std::future::ready(list(ctx, &args))
    }
}
impl Handler<EngineCtx> for FlowsWsList {
    fn run(
        ctx: &EngineCtx,
        args: FlowsWsListArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsMessageRow>>, CommandError>> {
        std::future::ready(list(ctx, &args))
    }
}
impl Handler<Offline> for FlowsWsShow {
    fn run(
        ctx: &Offline,
        args: FlowsWsShowArgs,
    ) -> impl Future<Output = Result<Reply<WsMessageDetail>, CommandError>> {
        std::future::ready(show(ctx, &args))
    }
}
impl Handler<EngineCtx> for FlowsWsShow {
    fn run(
        ctx: &EngineCtx,
        args: FlowsWsShowArgs,
    ) -> impl Future<Output = Result<Reply<WsMessageDetail>, CommandError>> {
        std::future::ready(show(ctx, &args))
    }
}

fn input(args: &FlowsWsSendArgs) -> Result<(WsOpcode, Vec<u8>), CommandError> {
    match (&args.text, &args.file) {
        (Some(text), None) if text.len() <= MAX_PAYLOAD_BYTES => {
            Ok((WsOpcode::Text, text.as_bytes().to_vec()))
        }
        (None, Some(path)) => {
            let file = std::fs::File::open(path).map_err(|e| {
                CommandError::usage("input-unreadable", format!("cannot open {path}: {e}"))
            })?;
            let mut bytes = Vec::new();
            file.take(MAX_PAYLOAD_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| {
                    CommandError::usage("input-unreadable", format!("cannot read {path}: {e}"))
                })?;
            if bytes.len() > MAX_PAYLOAD_BYTES {
                return Err(CommandError::usage(
                    "input-too-large",
                    format!("{path} is longer than {MAX_PAYLOAD_BYTES} bytes"),
                ));
            }
            Ok((WsOpcode::Binary, bytes))
        }
        (Some(_), None) => Err(CommandError::usage(
            "input-too-large",
            format!("--text is longer than {MAX_PAYLOAD_BYTES} bytes"),
        )),
        (None, None) | (Some(_), Some(_)) => Err(CommandError::usage(
            "invalid-input",
            "give exactly one of --text and --file",
        )),
    }
}

fn inject_error(error: InjectError) -> CommandError {
    match error {
        InjectError::Refused(refusal) => CommandError::from(refusal.as_ref()),
        InjectError::Allocator(error) => error.into(),
        InjectError::Stopped(error) => error.into(),
        InjectError::IntentPassChanged => CommandError::with_reason(
            ErrorClass::Refused,
            "intent-pass-changed".to_owned(),
            "websocket-inject",
            "the pass changed after the injection intent was recorded",
        )
        .with_fix("inspect the current pass and retry the command"),
        other if other.reason() == "not-live" => CommandError::usage("not-live", other.to_string())
            .with_fix("teapot flows list is:websocket"),
        other => CommandError::with_reason(
            ErrorClass::System,
            other.reason().to_owned(),
            "websocket-inject",
            other.to_string(),
        ),
    }
}

impl Handler<Offline> for FlowsWsSend {
    fn run(
        _: &Offline,
        _: FlowsWsSendArgs,
    ) -> impl Future<Output = Result<Reply<WsSendResult>, CommandError>> {
        std::future::ready(Err(CommandError::system(
            "engine-not-running",
            "flows ws send needs a running engine",
        )
        .with_fix("teapot proxy start")))
    }
}

impl Handler<EngineCtx> for FlowsWsSend {
    fn run(
        _ctx: &EngineCtx,
        _args: FlowsWsSendArgs,
    ) -> impl Future<Output = Result<Reply<WsSendResult>, CommandError>> {
        std::future::ready(Err(CommandError::system(
            "invocation-required",
            "WebSocket injection requires invocation metadata",
        )))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "intent creation, send and verification form one ordered boundary"
    )]
    async fn run_with_request<'a>(
        ctx: &'a EngineCtx,
        args: FlowsWsSendArgs,
        request: &'a teapot_api::registry::Request,
    ) -> Result<Reply<WsSendResult>, CommandError> {
        let (reader, id) = resolve(ctx, &args.flow, "ws send")?;
        let (opcode, payload) = input(&args)?;
        let direction = match args.to {
            WsSendTarget::Server => WsDirection::ClientToServer,
            WsSendTarget::Client => WsDirection::ServerToClient,
        };
        if args.dry_run {
            ctx.websocket_inject
                .preflight(id, direction, opcode, &payload)
                .map_err(inject_error)?;
            return Ok(Reply::new(WsSendResult {
                flow: id.0,
                seq: None,
                to: args.to,
                opcode: opcode.to_string(),
                bytes: payload.len() as u64,
                status: "would-send".to_owned(),
            })
            .advise(Advice::new(
                AdviceLevel::Info,
                "dry-run",
                "the live connection and current policy accept this message; nothing was enqueued",
            )));
        }
        let cx = Cx::current().ok_or_else(|| {
            CommandError::system("runtime-unavailable", "no command runtime context")
        })?;
        let digest = crate::websocket::inject::payload_sha256(&payload);
        let client = serde_json::to_value(request.client.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let confirmation = serde_json::to_value(request.confirmation)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let pass = crate::policy_lock::pass_in_force(&ctx.gate).map(|p| (p.id, p.digest));
        let event = teapot_store::audit::Event {
            at_ns: i64::try_from(request.at.unix_timestamp_nanos()).unwrap_or(i64::MAX),
            command: "flows.ws.send.intent".to_owned(),
            client,
            client_id: request.client.id.clone(),
            args: serde_json::json!({"flow": id.0, "direction": direction.to_string(), "opcode": opcode.to_string(), "payload_sha256": &digest, "payload_bytes": payload.len()}).to_string(),
            destructive: if direction == WsDirection::ClientToServer { 2 } else { 1 },
            confirmation,
            pass: pass.clone(),
            exit_code: 0,
            reason: Some("pending".to_owned()),
        };
        let ledger =
            crate::websocket::inject::Intent::begin(&cx, ctx.capture.clone(), event, false)
                .await
                .map_err(|e| CommandError::system("intent-unavailable", e))?;
        let result = ctx
            .websocket_inject
            .inject_for_intent(
                &cx,
                id,
                direction,
                opcode,
                payload,
                pass.clone(),
                ledger.clone(),
            )
            .await
            .and_then(|receipt| {
                let row = reader.websocket_message(id, receipt.seq).ok().flatten();
                let body = reader
                    .read_websocket_payload(id, receipt.seq, false, MAX_PAYLOAD_BYTES)
                    .ok()
                    .flatten();
                let matches = row.is_some_and(|row| {
                    row.provenance == teapot_core::flow::WsProvenance::Injected
                        && row.direction == direction
                        && row.opcode == opcode
                }) && body.is_some_and(|body| {
                    !body.cut && crate::websocket::inject::payload_sha256(&body.bytes) == digest
                });
                if matches {
                    Ok(receipt)
                } else {
                    Err(InjectError::EvidenceUnavailable)
                }
            });
        if let Err(error) = &result {
            let _ = ledger
                .settle(&cx, format!("refused-or-unknown:{}", error.reason()), 2)
                .await;
        }
        let receipt = result.map_err(inject_error)?;
        Ok(Reply::new(WsSendResult {
            flow: receipt.flow.0,
            seq: Some(receipt.seq),
            to: args.to,
            opcode: opcode.to_string(),
            bytes: receipt.payload_bytes,
            status: "sent".to_owned(),
        })
        .next(CommandLine::with_classed(
            "teapot flows ws show {} {}",
            &[
                (ArgClass::Filter, &receipt.flow),
                (ArgClass::Filter, &receipt.seq),
            ],
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::{FlowId, InjectError, inject_error};

    #[test]
    fn closed_connection_advice_lists_recorded_websocket_flows() {
        let error = inject_error(InjectError::NotLive(FlowId(1)));
        assert_eq!(error.fix(), Some("teapot flows list is:websocket"));
    }
}
