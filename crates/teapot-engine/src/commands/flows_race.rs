//! Handler of `flows race` over `crate::race` (job kind `race`). Owner:
//! bn-31fz (M5, notes/m5-layout.md). Types:
//! `teapot_api::commands::flows_race`; its module doc is the contract.
//!
//! 1. The requests. A flow race reads its flows (`@last` waits for the
//!    store as `flows replay` does), each request whole (a body only partly
//!    captured is refused), and builds one send for every copy and every
//!    `--with` flow. A macro race loads the macro and checks it as `macros
//!    run` does; step N is built later, from the variables the steps before
//!    it bind.
//! 2. The size and the units: 2 to 100 requests, and the units the call
//!    needs (the requests, plus the steps before a macro step). `--dry-run`
//!    stops here.
//! 3. A job of kind `race`. For a macro the whole count is reserved and
//!    remains owned by the call (a refusal then costs nothing and runs no
//!    earlier step). The earlier steps draw from it in the job, and step N
//!    is built by the runner's own step with a hook that keeps the built
//!    request and stops before the step is admitted: the runner builds it,
//!    the race sends it from the same reservation.
//! 4. [`crate::race::race`] sends. The command ends the job with the result
//!    and answers; `--once` records the finding through the recorder.
//!
//! Engine-only: it sends.

use std::future::Future;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use serde_json::{Value, json};
use teapot_api::commands::flows_race::{
    CHECK_ID, DEFAULT_TIMES, FlowRaced, FlowsRace, FlowsRaceArgs, JOB_KIND, REPRO_STATE,
    RaceFinding, RaceGroup, reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Failure as _, Handler, Reply, reason,
};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, Severity, TestKind,
};
use teapot_core::flow::{Destination, FlowHttpVersion, FlowId, RaceProtocol, Request};
use teapot_core::macros::Macro;
use teapot_core::session::SessionRef;
use teapot_core::session::logged_out::{CompiledRule, MAX_BODY_PREFIX};
use teapot_core::shape::{Input, Shape};
use teapot_store::export::redact::Redactor;
use teapot_store::macros::MacroDir;
use teapot_store::query::BodyRead;
use teapot_store::record::MessageKind;

use super::findings::FindingsHost;
use super::flows::{open_reader, written};
use super::flows_minimise::request_body;
use super::flows_replay::{destination, origin_text, resolve};
use super::jobs::{backend_refused, challenge_advice, challenge_error};
use super::session_flag::{Chosen, choose};
use crate::allocator::{Draw, ReservedUnits, UnitSource};
use crate::authz::is_safe_method;
use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport};
use crate::jobs::{JobHandle, JobOutcome, JobSpec, StartError};
use crate::macros::run::{
    Built, Checked, MacroEnv, StoreSecrets, TAG_PREFIX, Variables, check, literal_destination,
    run_edited_step, run_in_job_with_units,
};
use crate::race::{
    ItemState, MAX_RACE, MIN_RACE, RaceEnd, RaceError, RaceResult, RaceSpec, race, race_reserved,
    require_supported_transport,
};
use crate::replay::{Message, Send, body_note, noted, replay_source};
use crate::sessions::{SendOptions, SessionRequest};
use teapot_store::findings::Repro;

/// The tag on every flow a race sends.
const TAG: &str = "race";

/// Most characters of the path shown.
const PATH_SHOWN: usize = 200;

/// Most characters of a reason shown in a row.
const REASON_SHOWN: usize = 200;

/// Most successful flows kept as a finding's evidence.
const EVIDENCE: usize = 20;

fn shown(text: &str, max: usize) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

fn usage(message: impl Into<String>) -> CommandError {
    CommandError::usage(reason::INVALID_ARGUMENTS, message).with_fix("teapot flows race --help")
}

/// The macro and step raced.
struct MacroPlan {
    mac: Macro,
    /// From 1.
    step: usize,
    checked: Checked,
}

/// Everything decided before a send, shared by the run and the dry run.
struct Planned {
    /// What to say of the stored requests ([`body_note`]).
    notes: Vec<Advice>,
    flow: Option<FlowId>,
    with: Vec<FlowId>,
    mac: Option<MacroPlan>,
    times: u32,
    requested: usize,
    protocol: RaceProtocol,
    method: String,
    path: String,
    host: String,
    chosen: Chosen,
    state_changing: u64,
    earlier: u64,
    units: u64,
    units_left: Option<u64>,
    within_ceiling: Option<bool>,
    success: Option<CompiledRule>,
    /// The sends of a flow race, in order (empty for a macro).
    sends: Vec<SessionRequest>,
    /// The endpoint a finding is about (a flow race; a macro's is taken from
    /// the built step).
    endpoint: Option<Endpoint>,
}

/// The endpoint of a request: its shape.
fn endpoint_of(destination: &Destination, request: &Request) -> Option<Endpoint> {
    let shape = Shape::of(&Input::from_request(destination, request, &[])?);
    Some(Endpoint {
        shape_key: shape.key().as_str().to_owned(),
        scheme: shape.scheme().to_owned(),
        host: shape.host().to_owned(),
        port: shape.port(),
        method: shape.method().to_owned(),
        template: shape.template().to_owned(),
    })
}

fn size_error(requested: usize, line: CommandLine) -> CommandError {
    CommandError::usage(
        reasons::RACE_SIZE,
        format!(
            "a race needs {MIN_RACE} to {MAX_RACE} requests; {requested} were asked for; nothing was sent"
        ),
    )
    .with_fix(line)
}

fn race_protocol(args: &FlowsRaceArgs, recorded: Option<FlowHttpVersion>) -> RaceProtocol {
    if args.http2 || recorded == Some(FlowHttpVersion::Http2) {
        RaceProtocol::Http2SinglePacket
    } else {
        RaceProtocol::Http1LastByte
    }
}

/// A send of `request` (flow `parent`) as the session.
fn send_of(
    parent: Option<FlowId>,
    request: Request,
    body: Option<Vec<u8>>,
    destination: Destination,
    session: Option<&SessionRef>,
) -> SessionRequest {
    let mut send = Send::replay(
        Message::Request {
            request: Box::new(request),
            body,
        },
        destination,
        parent,
    );
    send.tags = vec![TAG.to_owned()];
    SessionRequest::new(send, session.cloned())
}

fn success_rule(args: &FlowsRaceArgs) -> Result<Option<CompiledRule>, CommandError> {
    match (&args.success, args.once) {
        (None, _) => Ok(None),
        (Some(_), false) => Err(usage(
            "--success says what --once counts as a success: give --once with it",
        )),
        (Some(text), true) => CompiledRule::parse(text).map(Some).map_err(|e| {
            CommandError::usage(reasons::BAD_SUCCESS, format!("--success: {e}"))
                .with_fix("teapot flows race --help")
        }),
    }
}

/// The units left and whether `units` fits.
fn ceiling(ctx: &EngineCtx, units: u64) -> (Option<u64>, Option<bool>) {
    let left = ctx.allocator.left();
    (left, left.map(|left| units <= left))
}

/// The race of flows: `flow` (and `--with`), the sends and what they cost.
async fn plan_flows(
    ctx: &EngineCtx,
    args: &FlowsRaceArgs,
    given: &str,
    chosen: Chosen,
    success: Option<CompiledRule>,
) -> Result<Planned, CommandError> {
    let times = args.times.unwrap_or(if args.with.is_empty() {
        DEFAULT_TIMES
    } else {
        1
    });
    let requested = times as usize + args.with.len();
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let (id, main, _) = resolve(&reader, &written, given)?;
    if !(MIN_RACE..=MAX_RACE).contains(&requested) {
        let line = CommandLine::with_ids("teapot flows race {} --times 20 --dry-run", &[&id]);
        return Err(size_error(requested, line));
    }
    let session = chosen.reference.as_ref();
    let mut sends = Vec::with_capacity(requested);
    let main_body = request_body(&reader, id, &main)?;
    let main_destination = destination(id, &main)?;
    let method_of = |flow: &teapot_core::flow::Flow| {
        flow.request
            .line
            .as_ref()
            .map_or_default(|l| String::from_utf8_lossy(l.method.as_bytes()).into_owned())
    };
    let method = method_of(&main);
    let protocol = race_protocol(args, main.http_version);
    require_supported_transport(protocol, &main_destination)
        .map_err(|error| CommandError::from(&error))?;
    let target = main.request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    });
    let mut state_changing = 0;
    let endpoint = endpoint_of(&main_destination, &main.request);
    // bn-2phr: every copy is a new send from a stored flow, so each starts
    // from its replay source.
    let main_source = replay_source(&main)?;
    let mut notes: Vec<Advice> = body_note(&main).into_iter().collect();
    for _ in 0..times {
        if !is_safe_method(&method) {
            state_changing += 1;
        }
        sends.push(send_of(
            Some(id),
            main_source.clone(),
            main_body.clone(),
            main_destination.clone(),
            session,
        ));
    }
    let mut with = Vec::with_capacity(args.with.len());
    for other in &args.with {
        let (wid, flow, _) = resolve(&reader, &written, other)?;
        let body = request_body(&reader, wid, &flow)?;
        let dest = destination(wid, &flow)?;
        if !is_safe_method(&method_of(&flow)) {
            state_changing += 1;
        }
        with.push(wid);
        notes.extend(body_note(&flow));
        sends.push(send_of(
            Some(wid),
            replay_source(&flow)?,
            body,
            dest,
            session,
        ));
    }
    drop(reader);
    let units = requested as u64;
    let (units_left, within_ceiling) = ceiling(ctx, units);
    Ok(Planned {
        notes,
        flow: Some(id),
        with,
        mac: None,
        times,
        requested,
        protocol,
        method: shown(&method, 16),
        path: shown(&target, PATH_SHOWN),
        host: origin_text(&main_destination),
        chosen,
        state_changing,
        earlier: 0,
        units,
        units_left,
        within_ceiling,
        success,
        sends,
        endpoint,
    })
}

/// The race of a macro step: the steps before it and the copies of it.
fn plan_macro(
    ctx: &EngineCtx,
    args: &FlowsRaceArgs,
    chosen: Chosen,
    success: Option<CompiledRule>,
) -> Result<Planned, CommandError> {
    let (Some(name), Some(step_no)) = (args.macro_name.as_deref(), args.step) else {
        return Err(usage("--macro NAME needs --step N (from 1)"));
    };
    if !args.with.is_empty() {
        return Err(usage(
            "--with races other flows; a macro step races its own copies: drop --with, or race flows without --macro",
        ));
    }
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
    let times = args.times.unwrap_or(DEFAULT_TIMES);
    let requested = times as usize;
    if !(MIN_RACE..=MAX_RACE).contains(&requested) {
        return Err(size_error(
            requested,
            CommandLine::with_classed(
                "teapot flows race --macro {} --step {} --times 20 --dry-run",
                &[(ArgClass::Filter, &name), (ArgClass::Filter, &step_no)],
            ),
        ));
    }
    let secrets = StoreSecrets(ctx.project.clone());
    let checked = check(
        &mac,
        chosen.reference.as_ref(),
        ctx.sessions.sessions(),
        &secrets,
    )
    .map_err(|f| f.error)?;
    let raced = &mac.steps[step - 1];
    let changing = mac.state_changing_steps();
    let earlier_changing = changing.iter().filter(|&&s| s < step).count() as u64;
    let raced_changes = changing.contains(&step);
    let earlier = (step - 1) as u64;
    let units = earlier + requested as u64;
    let (units_left, within_ceiling) = ceiling(ctx, units);
    let protocol = if args.http2 {
        RaceProtocol::Http2SinglePacket
    } else {
        RaceProtocol::Http1LastByte
    };
    let literal = literal_destination(raced);
    if let Some(url) = &literal {
        require_supported_transport(protocol, &url.destination)
            .map_err(|error| CommandError::from(&error))?;
    }
    Ok(Planned {
        notes: Vec::new(),
        flow: None,
        with: Vec::new(),
        times,
        requested,
        protocol,
        method: shown(&raced.request.method, 16),
        path: shown(raced.request.url.as_str(), PATH_SHOWN),
        host: literal.map_or_else(String::new, |url| origin_text(&url.destination)),
        chosen,
        state_changing: earlier_changing + if raced_changes { requested as u64 } else { 0 },
        earlier,
        units,
        units_left,
        within_ceiling,
        success,
        sends: Vec::new(),
        endpoint: None,
        mac: Some(MacroPlan { mac, step, checked }),
    })
}

async fn plan(ctx: &EngineCtx, args: &FlowsRaceArgs) -> Result<Planned, CommandError> {
    let success = success_rule(args)?;
    let chosen = choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    match (&args.flow, &args.macro_name) {
        (Some(_), Some(_)) => Err(usage(
            "give a flow or --macro NAME --step N, not both: the request is step N of the macro",
        )),
        (None, None) => Err(usage(
            "give the flow to race (`teapot flows race 412`), or --macro NAME --step N",
        )),
        (Some(flow), None) => {
            if args.step.is_some() {
                return Err(usage("--step needs --macro NAME"));
            }
            plan_flows(ctx, args, flow, chosen, success).await
        }
        (None, Some(_)) => plan_macro(ctx, args, chosen, success),
    }
}

const fn state_word(state: ItemState) -> &'static str {
    match state {
        ItemState::Answered => "answered",
        ItemState::OutcomeUnknown => "outcome-unknown",
        ItemState::Withheld => "withheld",
        ItemState::Stopped => "stopped",
        ItemState::Refused => "refused",
        ItemState::Failed => "failed",
    }
}

/// What the result says before a race ran (`--dry-run`) and the fields every
/// answer shares.
fn base(args: &FlowsRaceArgs, p: &Planned) -> FlowRaced {
    FlowRaced {
        job: None,
        state: "planned".to_owned(),
        dry_run: false,
        protocol: p.protocol.as_str().to_owned(),
        flow: p.flow.map(|f| f.0),
        with: p.with.iter().map(|f| f.0).collect(),
        macro_name: p.mac.as_ref().map(|m| m.mac.name.clone()),
        step: p.mac.as_ref().and_then(|m| u32::try_from(m.step).ok()),
        method: p.method.clone(),
        path: p.path.clone(),
        host: p.host.clone(),
        session: p.chosen.used.clone(),
        requested: p.requested as u64,
        state_changing: p.state_changing,
        earlier_steps: p.earlier,
        units: p.units,
        units_left: p.units_left,
        within_ceiling: p.within_ceiling,
        released: 0,
        final_frames_in_one_write: 0,
        release_ambiguous: 0,
        release_bytes_written: None,
        release_bytes_attempted: 0,
        release_spread_ns: None,
        relayed_during: 0,
        once: args.once,
        success_class: args
            .success
            .as_deref()
            .map_or_else(|| "2xx".to_owned(), |f| shown(f, PATH_SHOWN)),
        successes: 0,
        groups: Vec::new(),
        finding: None,
        backend_refused: Vec::new(),
        summary: String::new(),
    }
}

/// `--dry-run`: the requests, the units beside what is left, nothing sent.
fn dry_run(mut out: FlowRaced) -> Reply<FlowRaced> {
    out.dry_run = true;
    out.summary = format!(
        "would race {} requests ({} change state){}",
        out.requested,
        out.state_changing,
        if out.earlier_steps == 0 {
            String::new()
        } else {
            format!(" after {} earlier macro steps", out.earlier_steps)
        }
    );
    let words = format!(
        "nothing was sent: the call needs {} units ({} for the race{}); {} left of the pass ceiling",
        out.units,
        out.requested,
        if out.earlier_steps == 0 {
            String::new()
        } else {
            format!(", {} for the steps before it", out.earlier_steps)
        },
        out.units_left
            .map_or_else(|| "unmetered".to_owned(), |n| n.to_string()),
    );
    let over = out.units_left.filter(|left| out.units > *left);
    let needs = out.units;
    let mut reply = Reply::new(out).advise(Advice::new(AdviceLevel::Info, "dry-run", words));
    if let Some(left) = over {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "ceiling-short",
            format!(
                "the call needs {needs} units and the pass has {left} left: a race is refused whole (ceiling-reached) and sends nothing"
            ),
        ));
    }
    reply
}

fn start_error(e: &StartError) -> CommandError {
    let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
    error = error.with_failure_fix(&e);
    error
}

fn spec(ctx: &EngineCtx, args: &FlowsRaceArgs, p: &Planned) -> JobSpec {
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            "flow": p.flow.map(|f| f.0),
            "with": p.with.iter().map(|f| f.0).collect::<Vec<_>>(),
            "macro": p.mac.as_ref().map(|m| m.mac.name.clone()),
            "step": p.mac.as_ref().map(|m| m.step),
            "times": p.times,
            "once": args.once,
            "units": p.units,
            "protocol": p.protocol.as_str(),
        }),
    );
    if let Some(SessionRef::Named(name)) = &p.chosen.reference {
        spec = spec.session(name.as_str());
    }
    if let Some(reference) = &args.job_reference {
        spec = spec.reference(ctx.project_id.to_string(), reference);
    }
    if let Some(run) = &args.run {
        spec = spec.run(run);
    }
    spec
}

/// Which requests are in the success class: an answer (not a challenge)
/// with a 2xx status, or one the `--success` rule matches in the stored
/// flow.
fn success_flags(
    ctx: &EngineCtx,
    result: &RaceResult,
    rule: Option<&CompiledRule>,
) -> Result<Vec<bool>, CommandError> {
    let answered = |i: &crate::race::RaceItem| i.state == ItemState::Answered && !i.blocked;
    let Some(rule) = rule else {
        return Ok(result
            .items
            .iter()
            .map(|i| answered(i) && i.status.is_some_and(|s| (200..300).contains(&s)))
            .collect());
    };
    let reader = open_reader(ctx)?;
    let mut out = Vec::with_capacity(result.items.len());
    for item in &result.items {
        out.push(match item.flow {
            Some(id) if answered(item) => stored_matches(&reader, rule, id)?,
            _ => false,
        });
    }
    Ok(out)
}

/// Whether the stored answer of flow `id` matches `rule`.
fn stored_matches(
    reader: &teapot_store::query::FlowReader,
    rule: &CompiledRule,
    id: FlowId,
) -> Result<bool, CommandError> {
    let unreadable = |e: &dyn std::fmt::Display| {
        CommandError::system(
            reason::INTERNAL,
            format!("raced flow {id} cannot be read to judge --success: {e}"),
        )
    };
    let flow = reader.get(id).map_err(|e| unreadable(&e))?;
    let Some(response) = flow.as_ref().and_then(|f| f.response.as_ref()) else {
        return Ok(false);
    };
    let body = if rule.needs_body() && response.body.is_some() {
        reader
            .read_body(
                id,
                MessageKind::Response,
                BodyRead {
                    decode: true,
                    max_bytes: MAX_BODY_PREFIX,
                },
            )
            .map_err(|e| unreadable(&e))?
            .map_or_default(|got| got.bytes)
    } else {
        Vec::new()
    };
    Ok(rule.matches(response, &body, response.body.is_some()))
}

/// The responses grouped, the largest group last (an anomaly reads first).
fn groups_of(result: &RaceResult, success: &[bool]) -> Vec<RaceGroup> {
    let mut groups: Vec<RaceGroup> = Vec::new();
    for (item, &ok) in result.items.iter().zip(success) {
        let state = state_word(item.state);
        let at = groups
            .iter()
            .position(|g| {
                g.state == state
                    && g.status == item.status
                    && g.length == item.length
                    && g.success == ok
            })
            .unwrap_or_else(|| {
                groups.push(RaceGroup {
                    state: state.to_owned(),
                    status: item.status,
                    length: item.length,
                    success: ok,
                    count: 0,
                    flows: Vec::new(),
                });
                groups.len() - 1
            });
        groups[at].count += 1;
        groups[at].flows.extend(item.flow.map(|f| f.0));
    }
    groups.sort_by_key(|g| g.count);
    groups
}

/// `20 requests: 19 x 409, 1 x 200; 1 success`. Groups that would print the
/// same label (`11 x 200, 9 x 200`) say their body length, and their success
/// when even that is alike (`11 x 200 (31 bytes), 9 x 200 (40 bytes)`).
fn summary(requested: u64, groups: &[RaceGroup], successes: u64) -> String {
    let label = |g: &RaceGroup| g.status.map_or_else(|| g.state.clone(), |s| s.to_string());
    let parts: Vec<String> = groups
        .iter()
        .rev()
        .map(|g| {
            let same = |o: &&RaceGroup| label(o) == label(g);
            let twins = groups.iter().filter(same).count() > 1;
            let mut text = format!("{} x {}", g.count, label(g));
            if twins {
                let mut notes = Vec::new();
                match g.length {
                    Some(n) => notes.push(format!("{n} bytes")),
                    None => notes.push("no body length".to_owned()),
                }
                let alike = groups
                    .iter()
                    .filter(same)
                    .filter(|o| o.length == g.length)
                    .count()
                    > 1;
                if alike {
                    notes.push(if g.success { "success" } else { "not success" }.to_owned());
                }
                let _ =
                    std::fmt::Write::write_fmt(&mut text, format_args!(" ({})", notes.join(", ")));
            }
            text
        })
        .collect();
    format!(
        "{requested} requests: {}; {successes} success{}",
        parts.join(", "),
        if successes == 1 { "" } else { "es" }
    )
}

/// The job's stored result: counts and flows, never a value.
fn stored(out: &FlowRaced) -> Value {
    json!({
        "state": out.state,
        "requested": out.requested,
        "released": out.released,
        "protocol": out.protocol,
        "final_frames_in_one_write": out.final_frames_in_one_write,
        "release_ambiguous": out.release_ambiguous,
        "release_bytes_written": out.release_bytes_written,
        "release_bytes_attempted": out.release_bytes_attempted,
        "units": out.units,
        "successes": out.successes,
        "release_spread_ns": out.release_spread_ns,
        "groups": out.groups,
        "finding": out.finding,
    })
}

/// The finding `--once` records: more than one success of an action that
/// should happen once.
async fn record_finding(
    ctx: &EngineCtx,
    cx: &Cx,
    (p, args): (&Planned, &FlowsRaceArgs),
    endpoint: Endpoint,
    out: &FlowRaced,
    result: &RaceResult,
    success: &[bool],
) -> Result<RaceFinding, CommandError> {
    let info = CheckInfo {
        id: CHECK_ID.to_owned(),
        title: "A race condition: an action that should happen once succeeded more than once"
            .to_owned(),
        description: "Requests sent at the same moment (their last bytes written together) \
                      were answered successfully more than once, so a check made before the \
                      action took effect did not hold for them all."
            .to_owned(),
        remediation: "Make the check and the action one atomic step: a unique constraint, a \
                      conditional update that counts the rows it changed, a lock, or an \
                      idempotency key."
            .to_owned(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        source: FindingSource::Builtin,
    };
    let mut report = CheckReport::new(endpoint);
    report.detail = json!({
        "requested": out.requested,
        "successes": out.successes,
        "success_class": out.success_class,
        "released": out.released,
        "protocol": out.protocol,
        "final_frames_in_one_write": out.final_frames_in_one_write,
        "release_ambiguous": out.release_ambiguous,
        "release_bytes_written": out.release_bytes_written,
        "release_bytes_attempted": out.release_bytes_attempted,
        "release_spread_ns": out.release_spread_ns,
        "relayed_during": out.relayed_during,
        "groups": out.groups.iter().map(|g| json!({
            "state": g.state, "status": g.status, "length": g.length,
            "success": g.success, "count": g.count,
        })).collect::<Vec<_>>(),
    });
    report.evidence = result
        .items
        .iter()
        .zip(success)
        .filter(|(_, ok)| **ok)
        .take(EVIDENCE)
        .map(|(item, _)| Evidence {
            flow: item.flow,
            role: EvidenceRole::Evidence,
            note: json!({"status": item.status, "length": item.length, "request": item.index}),
        })
        .collect();
    report.session = match &p.chosen.reference {
        Some(SessionRef::Named(name)) => Some(name.as_str().to_owned()),
        _ => None,
    };
    report.job = Some(result.job);
    report.tested = Some(TestKind::Raced);
    let done = ctx.findings.record(cx, &info, report).await.map_err(|e| {
        CommandError::system(
            reason::INTERNAL,
            format!(
                "the race ran but its finding could not be recorded ({}); job {} holds the flows",
                e.reason(),
                result.job
            ),
        )
    })?;
    // bn-26qq: the reproduction is the race itself: the same flows, count and
    // session, so `findings repro` and the report can re-run it.
    let line = once_line(p, args);
    let line_redacted = line.is_redacted();
    let at = done.recorded.id;
    let stored = FindingsHost::write(ctx, move |conn| {
        let note = if line_redacted {
            json!({"command": line, "command_redacted": true})
        } else {
            json!({"command": line})
        };
        let repro = Repro {
            flow: None,
            state: REPRO_STATE,
            note: Some(&note),
        };
        teapot_store::findings::set_repro(conn, at, &repro)
            .map(|found| (found, false))
            .map_err(|e| CommandError::system(reason::INTERNAL, e.to_string()))
    })
    .await;
    if !matches!(stored, Ok(true)) {
        tracing::warn!("the race finding's reproduction was not stored");
    }
    Ok(RaceFinding {
        id: u64::try_from(done.recorded.id).unwrap_or_default(),
        new: done.recorded.new,
        check: CHECK_ID.to_owned(),
    })
}

/// `teapot flows race ... --once --yes`: the call again with `--once`.
///
/// `--success` is a filter, so it is written as the audit log
/// records a filter; the flag is `true` when that changed it (the line is
/// then not the call as typed).
fn once_line(p: &Planned, args: &FlowsRaceArgs) -> CommandLine {
    let mut line = CommandLine::fixed("teapot flows race");
    if let Some(m) = &p.mac {
        line = line
            .with_tail_classed("--macro {}", &[(ArgClass::Filter, &m.mac.name)])
            .with_tail_ids("--step {}", &[&m.step]);
    } else {
        if let Some(flow) = p.flow {
            line = line.with_tail_ids("{}", &[&flow]);
        }
        for with in &p.with {
            line = line.with_tail_ids("--with {}", &[with]);
        }
    }
    line = line.with_tail_ids("--times {}", &[&p.times]);
    if let Some(name) = &p.chosen.used.name {
        line = line.with_tail_classed("--session {}", &[(ArgClass::Filter, name)]);
    }
    // bn-26qq: what makes the race the same race.
    if args.http2 {
        line = line.with_tail("--http2");
    }
    if let Some(rule) = &args.success {
        line = line.with_tail_classed("--success {}", &[(ArgClass::Filter, rule)]);
    }
    line.with_tail("--once --yes")
}

fn error_of(e: &RaceError) -> CommandError {
    CommandError::from(e)
}

/// Ends the job `failed` and returns `error` with the job's end noted.
async fn failed(
    (ctx, cx): (&EngineCtx, &Cx),
    job: JobHandle,
    error: CommandError,
    stored: Value,
) -> CommandError {
    let ended: JobOutcome = job.fail(error.reason(), error.message(), stored);
    let row = ctx.jobs.end_written(cx, ended.id).await;
    let error = error.with_advice(Advice::new(
        AdviceLevel::Info,
        "race-ended",
        format!("job {} ended {}", ended.id, ended.state),
    ));
    let error = match row.advice(ended.id) {
        Some(late) => error.with_advice(late),
        None => error,
    };
    challenge_error(ctx, ended.id, error)
}

/// Runs the steps before step N, then builds step N and its copies.
async fn macro_sends(
    ctx: &EngineCtx,
    cx: &Cx,
    job: &JobHandle,
    p: &Planned,
    reserved: &ReservedUnits,
) -> Result<(Vec<SessionRequest>, Endpoint), CommandError> {
    let Some(plan) = &p.mac else {
        return Err(CommandError::system(reason::INTERNAL, "no macro to race"));
    };
    let session = p.chosen.reference.as_ref();
    let secrets = StoreSecrets(ctx.project.clone());
    let env = MacroEnv {
        sender: &ctx.sessions,
        clock: &ctx.clock,
        secrets: &secrets,
        lua: Some(&ctx.lua),
    };
    let variables = if plan.step > 1 {
        let prep = Box::pin(run_in_job_with_units(
            cx,
            &env,
            &job.job_ref(),
            &plan.mac,
            session,
            Variables::new(),
            Some(plan.step - 1),
            UnitSource::Reserved(reserved.clone()),
        ))
        .await;
        ctx.sessions.committed().await;
        if let Some(failure) = &prep.failure {
            return Err(failure.error.clone().with_advice(Advice::new(
                AdviceLevel::Info,
                reasons::EARLIER_STEP_FAILED,
                format!(
                    "a step before step {} failed after {} of {} steps were sent; nothing was raced",
                    plan.step,
                    prep.sent,
                    plan.step - 1
                ),
            )));
        }
        prep.variables
    } else {
        Variables::new()
    };
    // The runner builds the step (compute, origin rule, rendering,
    // substitutions); the hook keeps it and stops before it is admitted.
    let mut kept: Option<Built> = None;
    let mut hook = |built: Built| {
        kept = Some(built);
        Err(CommandError::system(
            "race-captured",
            "the step was built to be raced, not sent alone",
        ))
    };
    let edited = Box::pin(run_edited_step(
        cx,
        &env,
        &job.job_ref(),
        &plan.mac,
        plan.step - 1,
        session,
        &plan.checked,
        variables,
        &mut hook,
        None,
    ))
    .await;
    let Some(built) = kept else {
        return Err(edited.failure.map_or_else(
            || CommandError::system(reason::INTERNAL, "the macro step was not built"),
            |f| f.error,
        ));
    };
    let destination = built.url.destination.clone();
    let endpoint = endpoint_of(&destination, &built.request).ok_or_else(|| {
        CommandError::system(
            "step-unsendable",
            format!("step {} has no request line to race", plan.step),
        )
    })?;
    let mut send = Send::replay(
        Message::Request {
            request: Box::new(built.request),
            body: built.body,
        },
        destination,
        None,
    );
    send.tags = vec![TAG.to_owned(), format!("{TAG_PREFIX}{}", plan.mac.name)];
    let options = SendOptions::default().caller_set(built.caller_set);
    let request = SessionRequest::new(send, session.cloned()).with_options(options);
    Ok((vec![request; p.times as usize], endpoint))
}

#[allow(
    clippy::too_many_lines,
    reason = "the parts of a race in their order (module docs): job, units, sends, race, finding, answer"
)]
async fn race_flows(
    ctx: &EngineCtx,
    args: FlowsRaceArgs,
) -> Result<Reply<FlowRaced>, CommandError> {
    let planned = plan(ctx, &args).await?;
    let mut out = base(&args, &planned);
    if args.dry_run {
        return Ok(noted(dry_run(out), &planned.notes));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "flows race has no runtime context")
    })?;
    let job = ctx
        .jobs
        .start(&cx, spec(ctx, &args, &planned))
        .await
        .map_err(|e| start_error(&e))?;
    out.job = Some(job.id().0);
    let sofar = || json!({"requested": planned.requested, "units": planned.units});

    // A macro owns every unit before an earlier step runs and keeps them
    // through the final race. Shared jobs reserve one allocator slice;
    // referenced jobs atomically debit the complete distinct-reference
    // batch. With too little ceiling either path sends and charges nothing.
    let reserved = if planned.mac.is_some() {
        let held = match job.units() {
            UnitSource::Shared => {
                ctx.allocator
                    .reserve(&cx, Draw::units(planned.units).in_job(job.id()))
                    .await
            }
            UnitSource::Dedicated(dedicated) => {
                let count = usize::try_from(planned.units).map_err(|_| {
                    CommandError::system(reason::INTERNAL, "the macro race unit count is too large")
                })?;
                let destinations = vec![None; count];
                ctx.allocator
                    .dedicated_batch(&cx, &dedicated, &destinations)
                    .await
            }
            UnitSource::Reserved(reserved) => reserved.take(planned.units),
        };
        match held {
            Ok(held) => Some(ReservedUnits::new(held)),
            Err(e) => {
                let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
                error = error.with_failure_fix(&e);
                return Err(failed((ctx, &cx), job, error, sofar()).await);
            }
        }
    } else {
        None
    };
    let (sends, endpoint) = if planned.mac.is_some() {
        let reserved = reserved
            .as_ref()
            .expect("a macro race has a whole-call reservation");
        match macro_sends(ctx, &cx, &job, &planned, reserved).await {
            Ok(got) => got,
            Err(error) => return Err(failed((ctx, &cx), job, error, sofar()).await),
        }
    } else {
        let Some(endpoint) = planned.endpoint.clone() else {
            let error =
                CommandError::system(reason::INTERNAL, "the flow has no request line to race");
            return Err(failed((ctx, &cx), job, error, sofar()).await);
        };
        (planned.sends.clone(), endpoint)
    };

    let label = planned.flow.map_or_else(
        || {
            format!(
                "race of macro step {}",
                planned.mac.as_ref().map_or(0, |m| m.step)
            )
        },
        |f| format!("race of flow {f}"),
    );
    let mut race_spec = RaceSpec::of(sends, label);
    race_spec.protocol = planned.protocol;
    let raced = match reserved.as_ref() {
        Some(reserved) => {
            Box::pin(race_reserved(
                &cx,
                &ctx.sessions,
                ctx.jobs.allocator(),
                &job.job_ref(),
                race_spec,
                reserved,
            ))
            .await
        }
        None => {
            Box::pin(race(
                &cx,
                &ctx.sessions,
                ctx.jobs.allocator(),
                &job.job_ref(),
                race_spec,
            ))
            .await
        }
    };
    let result = match raced {
        Ok(result) => result,
        Err(e) => return Err(failed((ctx, &cx), job, error_of(&e), sofar()).await),
    };
    // Return only once the new flows are readable.
    ctx.sessions.committed().await;

    let flags = match success_flags(ctx, &result, planned.success.as_ref()) {
        Ok(flags) => flags,
        Err(error) => return Err(failed((ctx, &cx), job, error, sofar()).await),
    };
    match &result.end {
        RaceEnd::Released => "released",
        RaceEnd::Stopped { .. } => "stopped",
        RaceEnd::Aborted { .. } => "aborted",
        RaceEnd::Uncertain { .. } => "uncertain",
    }
    .clone_into(&mut out.state);
    out.released = result.released as u64;
    out.final_frames_in_one_write = result.final_frames_in_one_write as u64;
    out.release_ambiguous = result.release_ambiguous as u64;
    out.release_bytes_written = result.release_bytes_written.map(|n| n as u64);
    out.release_bytes_attempted = result.release_bytes_attempted as u64;
    out.release_spread_ns = result.release_spread_ns;
    out.relayed_during = result.relayed_during;
    out.successes = flags.iter().filter(|ok| **ok).count() as u64;
    out.groups = groups_of(&result, &flags);
    out.summary = summary(out.requested, &out.groups, out.successes);
    out.backend_refused = backend_refused(ctx, job.id().0, None);
    out.units_left = ctx.allocator.left();
    out.within_ceiling = out.units_left.map(|_| true);

    // The race ended before the release: no last byte was written.
    if let RaceEnd::Stopped { reason } | RaceEnd::Aborted { reason } = &result.end {
        let stopped = matches!(result.end, RaceEnd::Stopped { .. });
        let held = result
            .items
            .iter()
            .filter(|i| i.state == ItemState::Withheld)
            .count();
        let error = CommandError::system(
            if stopped {
                reasons::JOB_STOPPED
            } else {
                reasons::RACE_ABORTED
            },
            format!(
                "the race ended before the release ({}); no last byte was written, so the server did nothing; {held} of {} requests were held and closed",
                shown(reason, REASON_SHOWN),
                out.requested
            ),
        );
        return Err(failed((ctx, &cx), job, error, stored(&out)).await);
    }
    if let RaceEnd::Uncertain { reason } = &result.end {
        let error = CommandError::system(
            reasons::RACE_ABORTED,
            format!(
                "the HTTP/2 release outcome is uncertain ({}); {} terminal frames were definitely accepted, {} requests are ambiguous, and {}/{} release bytes were confirmed; no request is retried",
                shown(reason, REASON_SHOWN),
                out.final_frames_in_one_write,
                out.release_ambiguous,
                out.release_bytes_written
                    .map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
                out.release_bytes_attempted
            ),
        );
        return Err(failed((ctx, &cx), job, error, stored(&out)).await);
    }

    let tight = result.release_steps_apart.is_none_or(|s| s == 0);
    let mut advice = planned.notes.clone();
    if result
        .items
        .iter()
        .any(|i| i.state == ItemState::OutcomeUnknown)
    {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "outcome-unknown",
            "a request was written whole and no complete answer came: the server may have acted; it is not sent again",
        ));
    }
    if !tight {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "release-spread",
            "the last bytes were not all written in one step: the race was not as tight as it can be",
        ));
    }
    if result.relayed_during > 0 {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "relayed-during",
            format!(
                "{} requests of a relayed client reached the host while it was held: other traffic may have disturbed the race",
                result.relayed_during
            ),
        ));
    }
    let mut next = None;
    if args.once {
        match out.successes {
            0 => advice.push(Advice::new(
                AdviceLevel::Warn,
                "no-success",
                "no request was in the success class: the action may need a session (`--session`), a fresh one-time value, or `--success` says what a success is",
            )),
            1 => advice.push(Advice::new(
                AdviceLevel::Info,
                "handled-once",
                format!(
                    "exactly one of {} concurrent requests succeeded: the action held under the race",
                    out.requested
                ),
            )),
            _ => match record_finding(ctx, &cx, (&planned, &args), endpoint, &out, &result, &flags).await {
                Ok(finding) => {
                    next = Some(CommandLine::with_ids("teapot findings show {}", &[&finding.id]));
                    advice.push(Advice::new(
                        AdviceLevel::Warn,
                        "race-condition",
                        format!(
                            "{} of {} concurrent requests succeeded for an action that should happen once: a {CHECK_ID} finding was recorded",
                            out.successes, out.requested
                        ),
                    ));
                    out.finding = Some(finding);
                }
                Err(error) => return Err(failed((ctx, &cx), job, error, stored(&out)).await),
            },
        }
    } else if out.successes > 1 {
        next = Some(once_line(&planned, &args));
        advice.push(Advice::new(
            AdviceLevel::Info,
            "race-once",
            format!(
                "{} of {} requests succeeded: if the action should happen only once, say so with --once and the race is recorded as a finding",
                out.successes, out.requested
            ),
        ));
    }

    let ended = job.finish(stored(&out));
    let row = ctx.jobs.end_written(&cx, ended.id).await;
    let mut reply = Reply::new(out).advise(Advice::new(
        AdviceLevel::Info,
        "raced",
        format!(
            "job {} ended {}: {}",
            ended.id,
            ended.state.as_str(),
            ended_summary(&ended)
        ),
    ));
    for a in advice {
        reply = reply.advise(a);
    }
    if let Some(late) = row.advice(ended.id) {
        reply = reply.advise(late);
    }
    let reply = challenge_advice(ctx, ended.id, reply);
    Ok(match next {
        Some(line) => reply.next(line),
        None => reply,
    })
}

fn ended_summary(ended: &JobOutcome) -> String {
    format!("{} requests sent", ended.counters.sent)
}

impl Handler<EngineCtx> for FlowsRace {
    fn run(
        ctx: &EngineCtx,
        args: FlowsRaceArgs,
    ) -> impl Future<Output = Result<Reply<FlowRaced>, CommandError>> + std::marker::Send {
        let checked = teapot_api::commands::requests::check_run_ref(
            args.run.as_deref(),
            args.job_reference.as_deref(),
        );
        async move {
            checked?;
            race_flows(ctx, args).await
        }
    }

    fn confirm_detail(_ctx: &EngineCtx, args: &FlowsRaceArgs) -> Option<String> {
        if args.dry_run {
            return None;
        }
        let times = args.times.unwrap_or(if args.with.is_empty() {
            DEFAULT_TIMES
        } else {
            1
        });
        let raced = times as usize + args.with.len();
        let what = match (&args.flow, &args.macro_name) {
            (Some(flow), _) => format!("flow {flow}'s request"),
            (None, Some(name)) => format!(
                "step {} of macro {name} (and runs the steps before it once)",
                args.step.unwrap_or(0)
            ),
            (None, None) => return None,
        };
        Some(format!(
            "flows race sends {raced} requests at the same moment: {what}; a request that changes state on the target is carried out up to {raced} times at once"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::race::{RaceItem, RaceProtocol, RaceResult};

    fn item(index: usize, state: ItemState, status: Option<u16>, length: Option<u64>) -> RaceItem {
        RaceItem {
            index,
            state,
            flow: Some(FlowId(index as u64 + 10)),
            status,
            length,
            released_at_ns: None,
            release_ambiguous: false,
            first_byte_at_ns: None,
            answer_after_ns: None,
            release_step: None,
            sent_bytes: 0,
            sent_bytes_known: true,
            blocked: false,
            reason: None,
        }
    }

    #[test]
    fn race_item_json_exposes_physical_byte_count_knownness() {
        let mut item = item(0, ItemState::OutcomeUnknown, None, None);
        item.sent_bytes_known = false;
        let value = serde_json::to_value(item).expect("serialize race item");
        assert_eq!(value["sent_bytes"], 0);
        assert_eq!(value["sent_bytes_known"], false);
    }

    fn result(items: Vec<RaceItem>) -> RaceResult {
        RaceResult {
            protocol: RaceProtocol::default(),
            job: 1,
            host: "http://x:80".to_owned(),
            requested: items.len(),
            end: RaceEnd::Released,
            released: items.len(),
            final_frames_in_one_write: 0,
            release_ambiguous: 0,
            release_bytes_written: None,
            release_bytes_attempted: 0,
            items,
            release_at_ns: None,
            release_spread_ns: None,
            release_steps_apart: None,
            relayed_during: 0,
            units: 0,
        }
    }

    #[test]
    fn the_job_kind_is_the_engines() {
        assert_eq!(JOB_KIND, crate::race::JOB_KIND);
    }

    #[test]
    fn http2_is_explicit_or_inherited_from_the_recorded_flow() {
        let mut args = FlowsRaceArgs::default();
        assert_eq!(race_protocol(&args, None), RaceProtocol::Http1LastByte);
        assert_eq!(
            race_protocol(&args, Some(FlowHttpVersion::Http2)),
            RaceProtocol::Http2SinglePacket
        );
        args.http2 = true;
        assert_eq!(
            race_protocol(&args, Some(FlowHttpVersion::Http1_1)),
            RaceProtocol::Http2SinglePacket
        );
    }

    #[test]
    fn groups_put_the_anomaly_first_and_name_the_flows() {
        let mut items = vec![item(0, ItemState::Answered, Some(200), Some(31))];
        items.extend((1..20).map(|i| item(i, ItemState::Answered, Some(409), Some(40))));
        let r = result(items);
        let flags: Vec<bool> = r
            .items
            .iter()
            .map(|i| i.status.is_some_and(|s| s == 200))
            .collect();
        let groups = groups_of(&r, &flags);
        assert_eq!(groups.len(), 2);
        assert_eq!((groups[0].status, groups[0].count), (Some(200), 1));
        assert_eq!((groups[1].status, groups[1].count), (Some(409), 19));
        assert_eq!(groups[1].flows.len(), 19);
        assert_eq!(
            summary(20, &groups, 1),
            "20 requests: 19 x 409, 1 x 200; 1 success"
        );
    }

    fn group(status: u16, length: Option<u64>, success: bool, count: u64) -> RaceGroup {
        RaceGroup {
            state: "answered".to_owned(),
            status: Some(status),
            length,
            success,
            count,
            flows: Vec::new(),
        }
    }

    #[test]
    fn summary_tells_equal_status_groups_apart() {
        let groups = vec![
            group(200, Some(40), true, 9),
            group(200, Some(31), true, 11),
        ];
        assert_eq!(
            summary(20, &groups, 20),
            "20 requests: 11 x 200 (31 bytes), 9 x 200 (40 bytes); 20 successes"
        );
        let same_length = vec![
            group(200, Some(31), false, 9),
            group(200, Some(31), true, 11),
        ];
        assert_eq!(
            summary(20, &same_length, 11),
            "20 requests: 11 x 200 (31 bytes, success), 9 x 200 (31 bytes, not success); 11 successes"
        );
        let mixed = vec![group(200, None, true, 1), group(409, Some(5), false, 3)];
        assert_eq!(
            summary(4, &mixed, 1),
            "4 requests: 3 x 409, 1 x 200; 1 success"
        );
    }
}
