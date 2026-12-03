//! WebSocket rules and queued-message decision handlers (bn-2je8).

use std::io::Read as _;
use teapot_api::registry::{ArgClass, CommandLine};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use teapot_api::commands::intercept_ws::{
    PausedWsDetail, PausedWsRow, WsDecision, WsDrop, WsEdit, WsEditArgs, WsForward, WsQueueList,
    WsQueueShow, WsQueueTargetArgs, WsRuleChange, WsRuleDirection, WsRuleOpcode, WsRuleRow,
    WsRulesAdd, WsRulesAddArgs, WsRulesList, WsRulesRemove, WsRulesRemoveArgs,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, ErrorClass, Handler, NoArgs, Reply};
use teapot_core::flow::WsOpcode;
use teapot_store::config::intercept::{
    MAX_RULES, WebSocketDirection, WebSocketOpcode, WebSocketRule,
};

use super::Offline;
use super::intercept::{InterceptCtx, changing, commit, load, read, stored_filter};
use crate::engine::EngineCtx;
use crate::intercept::queue::{HeldWebSocket, HoldId, PausedWebSocket, WebSocketQueueError};
use crate::websocket::intercept::{MAX_EDIT_BYTES, WebSocketEditError};

const IMPLICIT_FILTER: &str = "in:scope";

const fn store_direction(value: WsRuleDirection) -> WebSocketDirection {
    match value {
        WsRuleDirection::ClientToServer => WebSocketDirection::ClientToServer,
        WsRuleDirection::ServerToClient => WebSocketDirection::ServerToClient,
        WsRuleDirection::Both => WebSocketDirection::Both,
    }
}
const fn api_direction(value: WebSocketDirection) -> WsRuleDirection {
    match value {
        WebSocketDirection::ClientToServer => WsRuleDirection::ClientToServer,
        WebSocketDirection::ServerToClient => WsRuleDirection::ServerToClient,
        WebSocketDirection::Both => WsRuleDirection::Both,
    }
}
const fn store_opcode(value: WsRuleOpcode) -> WebSocketOpcode {
    match value {
        WsRuleOpcode::Text => WebSocketOpcode::Text,
        WsRuleOpcode::Binary => WebSocketOpcode::Binary,
        WsRuleOpcode::Both => WebSocketOpcode::Both,
    }
}
const fn api_opcode(value: WebSocketOpcode) -> WsRuleOpcode {
    match value {
        WebSocketOpcode::Text => WsRuleOpcode::Text,
        WebSocketOpcode::Binary => WsRuleOpcode::Binary,
        WebSocketOpcode::Both => WsRuleOpcode::Both,
    }
}

fn rule_row(n: usize, rule: &WebSocketRule) -> WsRuleRow {
    WsRuleRow {
        n: u32::try_from(n).unwrap_or(u32::MAX),
        name: rule.name.clone(),
        filter: rule
            .filter
            .clone()
            .unwrap_or_else(|| IMPLICIT_FILTER.to_owned()),
        direction: api_direction(rule.direction),
        opcode: api_opcode(rule.opcode),
        payload_contains: rule.payload_contains.clone(),
        enabled: rule.enabled,
    }
}
fn change(change: &str, n: usize, rule: &WebSocketRule) -> WsRuleChange {
    WsRuleChange {
        change: change.to_owned(),
        rule: rule_row(n, rule),
    }
}

fn fresh_name(section: &teapot_store::config::intercept::Intercept) -> String {
    for n in 1_u32.. {
        let name = format!("intercept-ws-{n}");
        if !section.rules.iter().any(|r| r.name == name)
            && !section.websocket_rules.iter().any(|r| r.name == name)
        {
            return name;
        }
    }
    unreachable!()
}

fn switch_advice<T>(reply: Reply<T>, enabled: bool) -> Reply<T> {
    if enabled {
        reply
    } else {
        reply.advise(Advice::new(
            AdviceLevel::Warn,
            "intercept-off",
            "intercepting is off, so no WebSocket rule pauses messages until `teapot intercept on`",
        ))
    }
}

fn add(
    ctx: &impl InterceptCtx,
    args: WsRulesAddArgs,
) -> Result<Reply<Vec<WsRuleChange>>, CommandError> {
    let filter = stored_filter(&args.filter);
    let direction = store_direction(args.direction);
    let opcode = store_opcode(args.opcode);
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    if let Some((index, existing)) = section
        .websocket_rules
        .iter()
        .enumerate()
        .find(|(_, rule)| {
            rule.filter == filter
                && rule.direction == direction
                && rule.opcode == opcode
                && rule.payload_contains == args.payload_contains
        })
        && args.name.as_ref().is_none_or(|name| *name == existing.name)
    {
        return Ok(switch_advice(
            Reply::new(vec![change("already-present", index + 1, existing)]),
            section.enabled,
        )
        .next("teapot intercept ws queue list"));
    }
    if section
        .rules
        .len()
        .saturating_add(section.websocket_rules.len())
        >= MAX_RULES
    {
        return Err(CommandError::usage(
            "too-many-rules",
            format!("at most {MAX_RULES} HTTP and WebSocket intercept rules are allowed in all"),
        )
        .with_fix("teapot intercept ws rules remove 1"));
    }
    let name = args.name.unwrap_or_else(|| fresh_name(&section));
    if section.rules.iter().any(|r| r.name == name)
        || section.websocket_rules.iter().any(|r| r.name == name)
    {
        return Err(CommandError::usage(
            "rule-name-taken",
            format!("an intercept rule named `{name}` exists already"),
        )
        .with_fix("teapot intercept ws rules list"));
    }
    let rule = WebSocketRule {
        name,
        filter,
        direction,
        opcode,
        payload_contains: args.payload_contains,
        enabled: true,
    };
    section.websocket_rules.push(rule.clone());
    commit(ctx, &mut config, &section)?;
    let mut reply = switch_advice(
        Reply::new(vec![change("added", section.websocket_rules.len(), &rule)]),
        section.enabled,
    )
    .next("teapot intercept ws queue list");
    if rule.filter.is_none() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "in-scope-only",
            "the rule has no filter, so it pauses in-scope WebSocket traffic only",
        ));
    }
    Ok(reply)
}

fn list_rules(ctx: &impl InterceptCtx) -> Result<Reply<Vec<WsRuleRow>>, CommandError> {
    let section = read(ctx)?;
    Ok(switch_advice(
        Reply::new(
            section
                .websocket_rules
                .iter()
                .enumerate()
                .map(|(i, rule)| rule_row(i + 1, rule))
                .collect(),
        ),
        section.enabled,
    ))
}

fn remove(
    ctx: &impl InterceptCtx,
    args: &WsRulesRemoveArgs,
) -> Result<Reply<Vec<WsRuleChange>>, CommandError> {
    let _guard = changing();
    let (mut config, mut section) = load(ctx)?;
    let index = args
        .rule
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .filter(|n| *n < section.websocket_rules.len())
        .or_else(|| {
            section
                .websocket_rules
                .iter()
                .position(|rule| rule.name == args.rule)
        })
        .ok_or_else(|| {
            CommandError::usage(
                "no-such-rule",
                format!("no WebSocket intercept rule `{}`", args.rule),
            )
            .with_fix("teapot intercept ws rules list")
        })?;
    let rule = section.websocket_rules.remove(index);
    commit(ctx, &mut config, &section)?;
    Ok(
        Reply::new(vec![change("removed", index + 1, &rule)])
            .next("teapot intercept ws rules list"),
    )
}

impl Handler<Offline> for WsRulesAdd {
    fn run(
        ctx: &Offline,
        args: WsRulesAddArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsRuleChange>>, CommandError>> {
        std::future::ready(add(ctx, args))
    }
}
impl Handler<EngineCtx> for WsRulesAdd {
    fn run(
        ctx: &EngineCtx,
        args: WsRulesAddArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsRuleChange>>, CommandError>> {
        std::future::ready(add(ctx, args))
    }
}
impl Handler<Offline> for WsRulesList {
    fn run(
        ctx: &Offline,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsRuleRow>>, CommandError>> {
        std::future::ready(list_rules(ctx))
    }
}
impl Handler<EngineCtx> for WsRulesList {
    fn run(
        ctx: &EngineCtx,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsRuleRow>>, CommandError>> {
        std::future::ready(list_rules(ctx))
    }
}
impl Handler<Offline> for WsRulesRemove {
    fn run(
        ctx: &Offline,
        args: WsRulesRemoveArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsRuleChange>>, CommandError>> {
        std::future::ready(remove(ctx, &args))
    }
}
impl Handler<EngineCtx> for WsRulesRemove {
    fn run(
        ctx: &EngineCtx,
        args: WsRulesRemoveArgs,
    ) -> impl Future<Output = Result<Reply<Vec<WsRuleChange>>, CommandError>> {
        std::future::ready(remove(ctx, &args))
    }
}

fn paused_row(ctx: &impl InterceptCtx, held: &PausedWebSocket) -> PausedWsRow {
    let waited_secs = ctx.now_utc().map_or(0, |now| {
        u64::try_from((now - held.held_at).whole_seconds().max(0)).unwrap_or(u64::MAX)
    });
    PausedWsRow {
        id: held.id.0,
        flow: held.flow.map(|f| f.0),
        seq: held.seq,
        direction: held.direction.to_string(),
        opcode: held.opcode.to_string(),
        rule: held.rule.clone(),
        held_at: held.held_at.to_string(),
        waited_secs,
        bytes: held.payload_len,
        retained_bytes: held.retained_bytes,
    }
}
fn engine_not_running(verb: &str) -> CommandError {
    CommandError::system(
        "engine-not-running",
        format!("intercept ws {verb} needs a running engine"),
    )
    .with_fix("teapot proxy start")
}
fn not_held(error: &WebSocketQueueError) -> CommandError {
    CommandError::usage("not-held", error.to_string()).with_fix("teapot intercept ws queue list")
}

impl Handler<Offline> for WsQueueList {
    fn run(
        _: &Offline,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<PausedWsRow>>, CommandError>> {
        std::future::ready(Ok(Reply::new(Vec::new()).advise(Advice::new(
            AdviceLevel::Info,
            "engine-not-running",
            "no engine runs, so no WebSocket message is paused",
        ))))
    }
}
impl Handler<EngineCtx> for WsQueueList {
    fn run(
        ctx: &EngineCtx,
        _: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<PausedWsRow>>, CommandError>> {
        let rows: Vec<_> = ctx
            .intercept
            .queue()
            .websocket_list()
            .iter()
            .map(|held| paused_row(ctx, held))
            .collect();
        let mut reply = Reply::new(rows);
        if let Some(first) = ctx.intercept.queue().websocket_list().first() {
            reply = reply.next(CommandLine::with_classed(
                "teapot intercept ws queue show {}",
                &[(ArgClass::Filter, &first.id)],
            ));
        }
        std::future::ready(Ok(reply))
    }
}

fn held(ctx: &EngineCtx, id: u64) -> Result<HeldWebSocket, CommandError> {
    ctx.intercept
        .queue()
        .websocket_get(HoldId(id))
        .ok_or_else(|| not_held(&WebSocketQueueError::NotHeld(HoldId(id))))
}
fn detail(ctx: &EngineCtx, held: &HeldWebSocket) -> PausedWsDetail {
    let (payload, payload_base64) = if held.snapshot.opcode == WsOpcode::Text {
        match String::from_utf8(held.snapshot.payload.clone()) {
            Ok(text) => (Some(text), None),
            Err(error) => (None, Some(STANDARD.encode(error.into_bytes()))),
        }
    } else {
        (None, Some(STANDARD.encode(&held.snapshot.payload)))
    };
    PausedWsDetail {
        row: paused_row(ctx, &held.summary()),
        payload,
        payload_base64,
    }
}
fn decision(held: &HeldWebSocket, action: &str) -> WsDecision {
    WsDecision {
        id: held.id.0,
        flow: held.flow.map(|f| f.0),
        seq: held.snapshot.seq,
        direction: held.snapshot.direction.to_string(),
        decision: action.to_owned(),
    }
}

impl Handler<Offline> for WsQueueShow {
    fn run(
        _: &Offline,
        _: WsQueueTargetArgs,
    ) -> impl Future<Output = Result<Reply<PausedWsDetail>, CommandError>> {
        std::future::ready(Err(engine_not_running("queue show")))
    }
}
impl Handler<EngineCtx> for WsQueueShow {
    fn run(
        ctx: &EngineCtx,
        args: WsQueueTargetArgs,
    ) -> impl Future<Output = Result<Reply<PausedWsDetail>, CommandError>> {
        let result = held(ctx, args.id).map(|held| {
            Reply::new(detail(ctx, &held)).next(CommandLine::with_classed(
                "teapot intercept ws forward {}",
                &[(ArgClass::Filter, &args.id)],
            ))
        });
        std::future::ready(result)
    }
}

impl Handler<Offline> for WsForward {
    fn run(
        _: &Offline,
        _: WsQueueTargetArgs,
    ) -> impl Future<Output = Result<Reply<WsDecision>, CommandError>> {
        std::future::ready(Err(engine_not_running("forward")))
    }
}
impl Handler<EngineCtx> for WsForward {
    fn run(
        ctx: &EngineCtx,
        args: WsQueueTargetArgs,
    ) -> impl Future<Output = Result<Reply<WsDecision>, CommandError>> {
        let result = held(ctx, args.id).and_then(|held| {
            ctx.intercept
                .websocket_forward(held.id)
                .map_err(|e| not_held(&e))?;
            Ok(Reply::new(decision(&held, "forwarded")).next("teapot intercept ws queue list"))
        });
        std::future::ready(result)
    }
}
impl Handler<Offline> for WsDrop {
    fn run(
        _: &Offline,
        _: WsQueueTargetArgs,
    ) -> impl Future<Output = Result<Reply<WsDecision>, CommandError>> {
        std::future::ready(Err(engine_not_running("drop")))
    }
}
impl Handler<EngineCtx> for WsDrop {
    fn run(
        ctx: &EngineCtx,
        args: WsQueueTargetArgs,
    ) -> impl Future<Output = Result<Reply<WsDecision>, CommandError>> {
        let result = held(ctx, args.id).and_then(|held| {
            ctx.intercept
                .websocket_drop(held.id)
                .map_err(|e| not_held(&e))?;
            Ok(Reply::new(decision(&held, "dropped")).next("teapot intercept ws queue list"))
        });
        std::future::ready(result)
    }
}

fn edit_input(args: &WsEditArgs) -> Result<Vec<u8>, CommandError> {
    match (&args.text, &args.file) {
        (Some(text), None) if text.len() <= MAX_EDIT_BYTES => Ok(text.as_bytes().to_vec()),
        (None, Some(path)) => {
            let file = std::fs::File::open(path).map_err(|e| {
                CommandError::usage("input-unreadable", format!("cannot open {path}: {e}"))
            })?;
            let mut bytes = Vec::new();
            file.take(MAX_EDIT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| {
                    CommandError::usage("input-unreadable", format!("cannot read {path}: {e}"))
                })?;
            if bytes.len() > MAX_EDIT_BYTES {
                return Err(CommandError::usage(
                    "input-too-large",
                    format!("{path} is longer than {MAX_EDIT_BYTES} bytes"),
                ));
            }
            Ok(bytes)
        }
        (Some(_), None) => Err(CommandError::usage(
            "input-too-large",
            format!("--text is longer than {MAX_EDIT_BYTES} bytes"),
        )),
        (None, None) | (Some(_), Some(_)) => Err(CommandError::usage(
            "invalid-input",
            "give exactly one of --text and --file",
        )),
    }
}
fn edit_error(error: WebSocketEditError) -> CommandError {
    match error {
        WebSocketEditError::Queue(WebSocketQueueError::Interrupted(error)) => {
            CommandError::with_reason(
                ErrorClass::Refused,
                error.reason.as_str().to_owned(),
                "websocket-edit",
                error.error(),
            )
            .with_fix("teapot resume")
        }
        WebSocketEditError::Queue(error) => not_held(&error),
        WebSocketEditError::Refused(refusal) => CommandError::from(refusal.as_ref()),
        WebSocketEditError::InvalidUtf8 => CommandError::usage("invalid-utf8", error.to_string()),
        WebSocketEditError::TooLarge => CommandError::usage("input-too-large", error.to_string()),
        WebSocketEditError::NoDestination => {
            CommandError::usage("no-destination", error.to_string())
        }
        WebSocketEditError::ConnectionEnded => {
            CommandError::usage("connection-ended", error.to_string())
        }
        WebSocketEditError::Stopped(error) => error.into(),
        WebSocketEditError::StopUnavailable => {
            CommandError::system("stop-unavailable", error.to_string())
        }
    }
}
impl Handler<Offline> for WsEdit {
    fn run(
        _: &Offline,
        _: WsEditArgs,
    ) -> impl Future<Output = Result<Reply<WsDecision>, CommandError>> {
        std::future::ready(Err(engine_not_running("edit")))
    }
}
impl Handler<EngineCtx> for WsEdit {
    fn run(
        ctx: &EngineCtx,
        args: WsEditArgs,
    ) -> impl Future<Output = Result<Reply<WsDecision>, CommandError>> {
        let result = held(ctx, args.id).and_then(|held| {
            let payload = edit_input(&args)?;
            ctx.intercept
                .websocket_edit(held.id, payload)
                .map_err(edit_error)?;
            Ok(Reply::new(decision(&held, "edited")).next("teapot intercept ws queue list"))
        });
        std::future::ready(result)
    }
}
