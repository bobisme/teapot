//! `flows replay` handler over the replay client (`crate::replay`, bn-2gv).
//!
//! Owner: bn-21q.
//!
//! 1. The flow is read through `FlowReader` (with its request body when the
//!    store holds it by hash), resolved from an ID, `@last`, `@-n` or `@sel`.
//! 2. What to send is built: the stored request with the edits applied
//!    (`teapot_core::edit`: `--request`, then `--body`, each `--set`, each
//!    `--header`), the stored bytes exactly (`--as-sent`, from the request as
//!    written upstream when there is one), or a file's bytes (`--raw-file`).
//!    It goes to the flow's destination, unless `--request` or `--raw-file`
//!    writes an absolute-form target naming another (scheme, host, port):
//!    then it goes there, and scope and the pass judge it there
//!    (`Destination::edited`, the reading an intercept edit uses; lead
//!    decision 2026-11-20, bn-19hu). An edited `Host` (`--header Host:`, or
//!    in the text) only changes the header: it is still scope-checked, and
//!    its refusal says where the request would have gone.
//! 3. `--dry-run` stops here and reports the refusal the send would give
//!    before the pass is asked (`gate::scope::dry_check`: names that
//!    disagree, spelling, then scope in force, bn-19hu; nothing is counted) and the units needed against the units left as last read
//!    (nothing reserved). The pass, the window and the stop are not
//!    consulted, and the output says so (lead decision 2026-11-20). Nothing
//!    is resolved or dialled.
//! 4. Otherwise the replay client sends it ([`crate::replay::ReplayClient`]),
//!    once or `--times` times; its refusals come back as `CommandError`s
//!    (exit 4 with the reason and the fix, exit 2 when the connection failed).
//! 5. The command waits until the store has committed the new flows
//!    ([`crate::replay::ReplayClient::committed`]), so `flows show` sees them at once; the first
//!    hop that did not complete decides the exit (module docs of
//!    `teapot_api::commands::flows_replay`). The first new flow is diffed
//!    against its parent (`teapot_core::diff`, the summary of
//!    `flows diff`). The reply ends with `Next: teapot flows diff <parent>
//!    <new>`.
//!
//! Imported flows: a HAR carries no head bytes, so `--raw` refuses them
//! (`--as-sent`: the bytes are not exact); a truncated imported request body is the
//! `incomplete` mark the replay client refuses on.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use asupersync::Cx;
use teapot_api::commands::flows_replay::{
    FlowReplayed, FlowsReplay, FlowsReplayArgs, MAX_FOLLOW, MAX_INPUT_BYTES, MAX_TIMES, ReplayDiff,
    ReplayPlan, ReplayedFlow, WouldRefuse,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, ErrorClass, Failure as _, Handler, Reply, reason,
};
use teapot_core::codec::raw::exact_request;
use teapot_core::codec::serialize::{Message as WireMessage, NextHop, Persistence, write_buffered};
use teapot_core::diff::{Change, DiffOptions, diff_flows};
use teapot_core::edit::parse::parse_request_text;
use teapot_core::edit::{ApplyErrorKind, ApplyOptions, EditArgs, EditList, Source, parse_edits};
use teapot_core::flow::connection::HostEdit;
use teapot_core::flow::{
    BodyRef, Completeness, ConnectionFacts, Destination, Flow, FlowHttpVersion, FlowId, HttpVersion,
};
use teapot_store::query::{BodyRead, FlowReader, MAX_BODY_READ};
use teapot_store::record::MessageKind;
use teapot_store::selector::{Selector, SelectorError};

use super::flows::{Written, open_reader, query_error, selector_error, shell_word, written};
use super::flows_diff::StoreBodies;
use super::session_flag::{Chosen, choose, csrf_used, withheld_advice, withheld_headers};
use crate::allocator::{Draw, ReservedUnits, UnitSource};
use crate::engine::EngineCtx;
use crate::replay::{Batch, Hop, Message, Outcome, Send as ReplaySend, SendError};
use crate::sessions::history_refresh as refresh;
use teapot_api::commands::sessions::{SessionSource, SessionUsed};

/// Most bytes of the request text a dry run shows.
const SHOWN_REQUEST: usize = 64 * 1024;

fn usage_fix(e: CommandError) -> CommandError {
    e.with_fix("teapot flows replay --help")
}

fn check_args(args: &FlowsReplayArgs) -> Result<(), CommandError> {
    if args.flow.is_none() {
        return Err(usage_fix(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "give the flow to replay, or --macro NAME --step N to replay a macro's step",
        )));
    }
    if args.solve || args.headed {
        return Err(usage_fix(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "--solve and --headed apply only to --macro replay jobs; a plain flow replay has no job and never solves challenges",
        )));
    }
    if args.times == 0 || args.times > MAX_TIMES {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--times must be 1 to {MAX_TIMES}"),
        )
        .with_fix(format!(
            "teapot flows replay {} --times 3",
            shell_word(args.flow.as_deref().unwrap_or_default())
        )));
    }
    if args.follow > MAX_FOLLOW {
        return Err(usage_fix(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--follow must be 0 to {MAX_FOLLOW}"),
        )));
    }
    let edits = !args.set.is_empty()
        || !args.header.is_empty()
        || args.body.is_some()
        || args.request.is_some();
    let raw = args.as_sent || args.raw_file.is_some();
    if args.http1 && args.http2 {
        return Err(usage_fix(CommandError::usage(
            "http-version-conflict",
            "--http1 and --http2 are alternatives: give at most one",
        )));
    }
    if raw && args.http2 {
        return Err(usage_fix(CommandError::usage(
            "raw-http2-conflict",
            "--http2 requires a structured request; raw bytes are HTTP/1",
        )));
    }
    if args.as_sent && args.raw_file.is_some() {
        return Err(usage_fix(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "--as-sent sends the stored bytes and --raw-file a file's: give one",
        )));
    }
    if raw && edits {
        return Err(usage_fix(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "raw bytes are sent exactly, so they take no edits: drop --set, --header, --body and --request, or the raw flag",
        )));
    }
    if raw && args.follow > 0 {
        return Err(usage_fix(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "raw bytes are never followed through redirects: drop --follow",
        )));
    }
    Ok(())
}

/// Apply one protocol choice to both the request and its preview. Explicit
/// selectors come first, followed by a whole-request edit, then the recording.
fn apply_protocol(
    message: &mut Message,
    recorded: Option<FlowHttpVersion>,
    args: &FlowsReplayArgs,
) -> (bool, &'static str) {
    let Message::Request { request, .. } = message else {
        return (false, "HTTP/1 (raw bytes)");
    };
    let request_line = request.line.as_mut();
    let line_version = request_line
        .as_ref()
        .and_then(|line| FlowHttpVersion::from_start_line(&line.version));
    let selected = if args.http1 {
        Some(FlowHttpVersion::Http1_1)
    } else if args.http2 {
        Some(FlowHttpVersion::Http2)
    } else if args.request.is_some() {
        line_version
    } else {
        recorded.or(line_version)
    };
    let (http2, label, fallback) = match selected {
        Some(FlowHttpVersion::Http1_0) => (false, "HTTP/1.0", HttpVersion::Http10),
        Some(FlowHttpVersion::Http1_1) => (false, "HTTP/1.1", HttpVersion::Http11),
        Some(FlowHttpVersion::Http2) => (true, "HTTP/2 (HTTP/1.1 fallback)", HttpVersion::Http11),
        _ => return (false, "HTTP/1"),
    };
    if let Some(line) = request_line {
        line.version = fallback;
    }
    (http2, label)
}

/// The flow `given` names, read whole. bn-ouj1: `flows minimise` too.
pub(crate) fn resolve(
    reader: &FlowReader,
    written: &Written,
    given: &str,
) -> Result<(FlowId, Flow, Selector), CommandError> {
    let invalid = |e: &SelectorError| selector_error(e, "replay");
    let selector: Selector = given.parse().map_err(|e| invalid(&e))?;
    let id = written.resolve(reader, selector).map_err(|e| invalid(&e))?;
    let flow = reader
        .get(id)
        .map_err(query_error)?
        .ok_or_else(|| invalid(&SelectorError::NoSuchFlow(id)))?;
    Ok((id, flow, selector))
}

/// The stored body of `kind`, whole, or an error when it is larger than one
/// read.
pub(crate) fn stored_body(
    reader: &FlowReader,
    id: FlowId,
    kind: MessageKind,
) -> Result<Option<Vec<u8>>, CommandError> {
    let read = BodyRead {
        decode: false,
        max_bytes: MAX_BODY_READ,
    };
    match reader.read_body(id, kind, read).map_err(query_error)? {
        None => Ok(None),
        Some(got) if got.cut || got.bytes.len() as u64 != got.stored_len => {
            Err(CommandError::usage(
                "body-too-large",
                format!(
                    "flow {id}'s request body is {} bytes, more than one replay reads ({MAX_BODY_READ})",
                    got.stored_len
                ),
            )
            .with_fix(format!("teapot flows replay {id} --body @/absolute/path")))
        }
        Some(got) => Ok(Some(got.bytes)),
    }
}

/// Reads an `@FILE` (or `--raw-file`) the engine can see: an absolute path,
/// at most [`MAX_INPUT_BYTES`].
pub(super) fn read_file(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    if !Path::new(path).is_absolute() {
        return Err(format!(
            "the engine reads absolute paths only (its working directory is not yours): write @/absolute/path/to/{path}"
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(format!("{path} is longer than {MAX_INPUT_BYTES} bytes"));
    }
    Ok(bytes)
}

/// What one replay sends. bn-yur1: `authz compare` builds its requests
/// with [`build`] too (no edits), so a comparison sends what a replay would.
pub(crate) struct Built {
    pub(crate) message: Message,
    pub(crate) destination: Destination,
    /// The source flow's request body completeness, for raw stored bytes.
    source_body: Option<Completeness>,
    operator_edited: bool,
    notes: Vec<String>,
    /// Names (lower case) the operator's own edits write: never refreshed.
    written: std::collections::BTreeSet<String>,
}

pub(crate) fn incomplete(completeness: Completeness) -> CommandError {
    CommandError::from(&SendError::BodyIncomplete(completeness))
}

/// The stored bytes exactly (`--as-sent`): the request as written upstream when
/// the flow has it, else as received.
fn raw_stored(reader: &FlowReader, id: FlowId, flow: &Flow) -> Result<Built, CommandError> {
    let (request, kind) = flow
        .request_sent
        .as_ref()
        .map_or((&flow.request, MessageKind::Request), |sent| {
            (sent, MessageKind::RequestSent)
        });
    let mut source_body = None;
    let body = match &request.body {
        None => None,
        Some(body) => {
            if body.completeness != Completeness::Complete {
                return Err(incomplete(body.completeness));
            }
            source_body = Some(body.completeness);
            match &body.content {
                BodyRef::Bytes(held) => Some(held.as_bytes().to_vec()),
                _ => match stored_body(reader, id, kind)? {
                    Some(bytes) => Some(bytes),
                    // The request as written may share the received body.
                    None => stored_body(reader, id, MessageKind::Request)?,
                },
            }
        }
    };
    let bytes = exact_request(request, body.as_deref()).map_err(|e| {
        CommandError::usage(
            "raw-not-exact",
            format!(
                "flow {id} keeps no exact bytes to send: {e}; an imported flow has none (a HAR carries no head bytes)"
            ),
        )
        .with_fix(format!("teapot flows replay {id}"))
    })?;
    Ok(Built {
        message: Message::Raw(bytes),
        destination: destination(id, flow)?,
        source_body,
        operator_edited: false,
        notes: Vec::new(),
        written: std::collections::BTreeSet::new(),
    })
}

/// The request target of raw bytes: the second word of the first line.
fn raw_target(bytes: &[u8]) -> Option<&[u8]> {
    let line = bytes.split(|&b| b == b'\n').next()?;
    line.split(|&b| b == b' ').filter(|w| !w.is_empty()).nth(1)
}

/// Where the flow went: the destination a replay keeps unless an edited
/// absolute-form target names another (`Destination::edited` with
/// `HostEdit::HeaderOnly`, the reading intercept edits share; an edited
/// `Host` alone only changes the header, lead decision 2026-11-20).
pub(crate) fn destination(id: FlowId, flow: &Flow) -> Result<Destination, CommandError> {
    flow.destination.clone().ok_or_else(|| {
        CommandError::usage(
            "no-destination",
            format!("flow {id} never had a destination (its head named none), so there is nowhere to send it"),
        )
        .with_fix("teapot requests send --help")
    })
}

const fn has_clearance_provenance(flow: &Flow) -> bool {
    flow.provenance.is_clearance()
}

/// The parsed replay base. Clearance-tagged captures are credentials from a
/// previous send, not input identity for a new send, so live managers rebuild
/// them after edits.
pub(crate) fn replay_source(flow: &Flow) -> teapot_core::flow::Request {
    let mut source = flow.request.clone();
    if has_clearance_provenance(flow) {
        teapot_core::session::strip_clearance_identity(&mut source.headers);
    }
    source
}

/// Refuses exact stored bytes when they contain a prior clearance identity;
/// parsed replay is the only path that can re-run current lifecycle checks.
pub(crate) fn check_as_sent_clearance(id: FlowId, flow: &Flow) -> Result<(), CommandError> {
    if !has_clearance_provenance(flow) {
        return Ok(());
    }
    Err(CommandError::usage(
        "clearance-as-sent",
        format!(
            "flow {id} is clearance-bound, so its stored bytes cannot be replayed without bypassing current expiry, revocation and egress checks"
        ),
    )
    .with_fix(format!("teapot flows replay {id}")))
}

/// The stored request with the edits applied.
fn edited(
    reader: &FlowReader,
    id: FlowId,
    flow: &Flow,
    args: &FlowsReplayArgs,
) -> Result<Built, CommandError> {
    let invalid =
        |e: &dyn std::fmt::Display| usage_fix(CommandError::usage("invalid-edit", e.to_string()));
    let mut list = EditList::new();
    if let Some(text) = &args.request {
        list.push(parse_request_text(text.as_bytes()).map_err(|e| invalid(&e))?)
            .map_err(|e| invalid(&e))?;
    }
    let mut files = |source: &Source| match source {
        Source::File(path) => read_file(path),
        Source::Stdin => Err(
            "standard input is read by the CLI (`--body -`); write @/absolute/path for a file"
                .to_owned(),
        ),
    };
    let rest = parse_edits(
        &EditArgs {
            sets: &args.set,
            headers: &args.header,
            body: args.body.as_deref(),
        },
        &mut files,
    )
    .map_err(|e| invalid(&e))?;
    for edit in &rest {
        list.push(edit.clone()).map_err(|e| invalid(&e))?;
    }
    let stored = match flow.request.body.as_ref().map(|b| &b.content) {
        Some(BodyRef::Hash(_)) => stored_body(reader, id, MessageKind::Request)?,
        _ => None,
    };
    // A clearance-tagged originated flow contains the identity that was
    // applied on its old send. Never use those captured values as replay
    // input: revocation, expiry, GC or a restart may mean there is no current
    // record to overwrite them. Strip first, then let explicit command edits
    // add ordinary values and let SessionSend re-resolve live session and
    // clearance state immediately before every hop.
    let source = replay_source(flow);
    let edited = list
        .apply(&source, stored.as_deref(), &ApplyOptions::default())
        .map_err(|e| match &e.kind {
            ApplyErrorKind::Incomplete(body) => incomplete(body.completeness),
            _ => invalid(&e),
        })?;
    // Check the explicit edit before session and clearance hooks can change
    // the request. The persisted tag is evidence for the demo tour, not a
    // claim based on a later comparison of automatically normalised traffic.
    let source_bytes = source.body.as_ref().and_then(|body| match &body.content {
        BodyRef::Bytes(bytes) => Some(bytes.as_bytes()),
        _ => stored.as_deref(),
    });
    let operator_edited = edited.is_edited()
        && crate::operator_edit::request_changed(
            &source,
            source_bytes,
            &edited.request,
            edited.body(),
        );
    let notes = edited.notes.iter().map(ToString::to_string).collect();
    let destination = Destination::edited(
        &destination(id, flow)?,
        &source,
        &edited.request,
        HostEdit::HeaderOnly,
    );
    Ok(Built {
        message: Message::Request {
            body: edited.body().map(<[u8]>::to_vec),
            request: Box::new(edited.request),
        },
        destination,
        source_body: None,
        operator_edited,
        notes,
        written: refresh::written_names(&list),
    })
}

pub(crate) fn build(
    reader: &FlowReader,
    id: FlowId,
    flow: &Flow,
    args: &FlowsReplayArgs,
) -> Result<Built, CommandError> {
    if let Some(path) = &args.raw_file {
        let bytes = read_file(path).map_err(|m| {
            CommandError::usage("input-unreadable", m).with_fix(format!(
                "teapot flows replay {id} --raw-file /absolute/path"
            ))
        })?;
        let stored = flow.request.line.as_ref().map(|l| l.target.as_bytes());
        let destination = match Destination::retargeted(stored, raw_target(&bytes)) {
            Some(to) => to,
            None => destination(id, flow)?,
        };
        return Ok(Built {
            message: Message::Raw(bytes),
            destination,
            source_body: None,
            operator_edited: false,
            notes: Vec::new(),
            written: std::collections::BTreeSet::new(),
        });
    }
    if args.as_sent {
        check_as_sent_clearance(id, flow)?;
        return raw_stored(reader, id, flow);
    }
    edited(reader, id, flow, args)
}

pub(super) fn origin_text(d: &Destination) -> String {
    if d.host.contains(':') {
        format!("{}://[{}]:{}", d.scheme.as_str(), d.host, d.port)
    } else {
        format!("{}://{}:{}", d.scheme.as_str(), d.host, d.port)
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn row(hop: &Hop, parent: Option<FlowId>, kind: &str) -> ReplayedFlow {
    ReplayedFlow {
        id: hop.flow.map(|f| f.0),
        parent: parent.map(|p| p.0),
        kind: kind.to_owned(),
        destination: origin_text(&hop.destination),
        outcome: match hop.outcome {
            Outcome::Complete => "complete",
            Outcome::Unknown { .. } => "unknown",
            Outcome::Stopped { .. } => "stopped",
        }
        .to_owned(),
        state: hop.state.as_str().to_owned(),
        status: hop.status,
        length: hop.length,
        time_ms: millis(hop.elapsed),
        sent_bytes: hop.sent_bytes,
        sent_bytes_known: hop.sent_bytes_known,
        tags: hop.tags.clone(),
        location: hop.location.clone(),
    }
}

/// Every flow of the batch, in order, with its parent.
fn rows(batch: &Batch, parent: FlowId) -> Vec<ReplayedFlow> {
    let mut out = Vec::new();
    for (i, replayed) in batch.sent.iter().enumerate() {
        let mut previous = Some(parent);
        for (j, hop) in replayed.hops.iter().enumerate() {
            let kind = match (i, j) {
                (_, 1..) => "redirect",
                (0, 0) => "replay",
                _ => "repeat",
            };
            out.push(row(hop, previous, kind));
            previous = hop.flow.or(previous);
        }
    }
    out
}

/// The error of the first hop that did not complete, if one did not: exit 2
/// `outcome-unknown`, or exit 4 with the stop's reason. Its advice names
/// every new flow, and its fix is `teapot flows show` for that hop's flow.
fn unfinished(batch: &Batch, flows: &[ReplayedFlow]) -> Option<CommandError> {
    let hop = batch
        .sent
        .iter()
        .flat_map(|r| r.hops.iter())
        .find(|h| !h.outcome.is_complete())?;
    let at = format!(
        "{}, {}, state {}",
        hop.flow.map_or_else(
            || "a request (not captured)".to_owned(),
            |f| format!("flow {f}")
        ),
        crate::replay::physical_sent_description(hop.sent_bytes, hop.sent_bytes_known),
        hop.state.as_str()
    );
    let sent = flows.iter().filter(|f| f.id.is_some()).count();
    let mut error = match &hop.outcome {
        Outcome::Stopped { interruption } => CommandError::new(
            ErrorClass::Refused,
            interruption.reason.as_str(),
            format!("{at}: {}; {}", hop.outcome, sent_summary(flows, sent)),
        ),
        _ => CommandError::new(
            ErrorClass::System,
            "outcome-unknown",
            format!("{at}: {}", hop.outcome),
        ),
    };
    let ids: Vec<String> = flows
        .iter()
        .filter_map(|f| f.id.map(|i| i.to_string()))
        .collect();
    if !ids.is_empty() {
        error = error.with_advice(Advice::new(
            AdviceLevel::Info,
            "flows-recorded",
            format!("recorded as flow {}", ids.join(", ")),
        ));
    }
    if let Some(shown) = hop.flow {
        // bn-32pm: what an unknown outcome means, as `flows show` says it.
        if !matches!(hop.outcome, Outcome::Stopped { .. }) {
            error = error.with_advice(super::flows::outcome_unknown_advice(shown.0));
        }
        let show = format!("teapot flows show {shown}");
        error = error.with_fix(show.clone()).with_advice(Advice::next(show));
    }
    Some(error)
}

/// How many requests were sent and which flows hold them.
fn sent_summary(flows: &[ReplayedFlow], sent: usize) -> String {
    let ids: Vec<String> = flows
        .iter()
        .filter_map(|f| f.id.map(|i| i.to_string()))
        .collect();
    let noun = if sent == 1 { "request" } else { "requests" };
    if ids.is_empty() {
        format!("{sent} {noun} sent")
    } else {
        format!("{sent} {noun} sent (flow {})", ids.join(", "))
    }
}

/// Lead decision (bn-11ry): a batch or redirect chain a stop ended, whether
/// the stop cut a request or fell between two, exits 4 with the stop's
/// reason. This is the second case; the first is [`unfinished`]. A later
/// copy refused for another reason is only a warning.
fn stopped_between(ended_by: Option<&SendError>, flows: &[ReplayedFlow]) -> Option<CommandError> {
    let Some(SendError::Stopped(interruption)) = ended_by else {
        return None;
    };
    let sent = flows.iter().filter(|f| f.id.is_some()).count();
    let mut error = CommandError::new(
        ErrorClass::Refused,
        interruption.reason.as_str(),
        format!(
            "not every request was sent: {}; {}",
            interruption.error(),
            sent_summary(flows, sent)
        ),
    );
    let ids: Vec<String> = flows
        .iter()
        .filter_map(|f| f.id.map(|i| i.to_string()))
        .collect();
    if let Some(last) = ids.last() {
        error = error
            .with_advice(Advice::new(
                AdviceLevel::Info,
                "flows-recorded",
                format!("recorded as flow {}", ids.join(", ")),
            ))
            .with_fix(format!("teapot flows show {last}"));
    }
    Some(error)
}

/// The diff summary of `new` against `parent`, read back from the store.
fn summary(ctx: &EngineCtx, parent: FlowId, new: FlowId) -> Option<ReplayDiff> {
    let reader = open_reader(ctx).ok()?;
    let a = reader.get(parent).ok()??;
    let b = reader.get(new).ok()??;
    let resolver = StoreBodies::new(&reader, [(parent, &a), (new, &b)]);
    let diff = diff_flows(&a, &b, &resolver, &DiffOptions::default());
    Some(ReplayDiff {
        status: match diff.summary.status {
            Change::Same => "same",
            Change::Changed => "changed",
        }
        .to_owned(),
        body_similarity: diff.summary.body_similarity,
        identical: diff.summary.identical,
    })
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

fn flow_lines(flows: &[ReplayedFlow]) -> String {
    let mut out = String::new();
    for f in flows {
        let _ = write!(
            out,
            "{}  {}  {}  {}ms",
            opt(f.id),
            opt(f.status),
            opt(f.length),
            f.time_ms
        );
        if f.kind != "replay" {
            let _ = write!(out, "  {}", f.kind);
        }
        if f.outcome != "complete" {
            let _ = write!(out, "  outcome {}", f.outcome);
        }
        if let Some(location) = &f.location {
            let _ = write!(out, "  -> {location}");
        }
        out.push('\n');
    }
    out
}

/// The text of a send: one line per flow, then the diff summary.
fn sent_text(flows: &[ReplayedFlow], diff: Option<&ReplayDiff>) -> String {
    let mut out = flow_lines(flows);
    if let Some(d) = diff {
        let _ = writeln!(
            out,
            "diff  status {}  body_similarity {:.2}  identical {}",
            d.status,
            d.body_similarity,
            if d.identical { "yes" } else { "no" }
        );
    }
    out
}

/// The wire bytes a [`Message`] writes, as the replay client writes them.
fn wire_bytes(message: &Message) -> Result<Vec<u8>, CommandError> {
    match message {
        Message::Raw(bytes) => Ok(bytes.clone()),
        Message::Request { request, body } => {
            let unsendable = |e: &dyn std::fmt::Display| {
                CommandError::from(&SendError::Unsendable(e.to_string()))
            };
            let wire = WireMessage::of_request(request).map_err(|e| unsendable(&e))?;
            let mut bytes = Vec::new();
            write_buffered(
                &wire,
                body.as_deref(),
                NextHop::Origin,
                Persistence::KeepAlive,
                &mut bytes,
            )
            .map_err(|e| unsendable(&e))?;
            Ok(bytes)
        }
    }
}

/// What a dry run does not check.
const NOT_CHECKED: &str = "the pass (names and addresses), the window and the stop are checked when it is sent, not here: see teapot pass check";

/// `--dry-run`: the request and the scope verdict, nothing counted (module
/// docs, step 3).
fn plan(
    ctx: &EngineCtx,
    built: &Built,
    args: &FlowsReplayArgs,
    (version, refresh_fetch): (&str, bool),
) -> Result<ReplayPlan, CommandError> {
    let bytes = wire_bytes(&built.message)?;
    let scope = ctx.scope.current();
    let facts = ConnectionFacts::default();
    // The checks the send makes before the pass (bn-19hu): the names
    // (disagreeing `Host`s), spelling, scope.
    let verdict = match &built.message {
        Message::Request { request, .. } => {
            crate::gate::scope::dry_check(&scope, request, &facts, &built.destination)
        }
        Message::Raw(raw) => crate::gate::scope::dry_check_raw(
            &scope,
            raw,
            &facts,
            &built.destination,
            ctx.clock.now_utc(),
        ),
    };
    let would_refuse = verdict.err().map(|refusal| {
        let e = CommandError::from(&refusal);
        WouldRefuse {
            reason: e.reason().to_owned(),
            message: e.message().to_owned(),
            fix: e.fix().map(str::to_owned),
        }
    });
    let mut shown: Vec<u8> = bytes.iter().copied().take(SHOWN_REQUEST).collect();
    if bytes.len() > SHOWN_REQUEST {
        shown.extend_from_slice("\u{2026}".as_bytes());
    }
    Ok(ReplayPlan {
        request: String::from_utf8_lossy(&shown).into_owned(),
        request_bytes: bytes.len() as u64,
        raw: matches!(built.message, Message::Raw(_)),
        version: version.to_owned(),
        would_refuse,
        not_checked: NOT_CHECKED.to_owned(),
        units_needed: u64::from(args.times) + u64::from(refresh_fetch),
        units_left: ctx.allocator.left(),
    })
}

fn plan_text(destination: &str, plan: &ReplayPlan) -> String {
    let mut out = String::from("dry run: nothing was sent\n");
    let _ = writeln!(out, "destination  {destination}");
    let _ = writeln!(out, "version      {}", plan.version);
    match &plan.would_refuse {
        None => out.push_str("scope        allows it\n"),
        Some(r) => {
            let _ = writeln!(
                out,
                "scope        would refuse ({}): {}",
                r.reason, r.message
            );
        }
    }
    let _ = writeln!(out, "not checked  {}", plan.not_checked);
    let left = plan
        .units_left
        .map_or_else(|| "unmetered".to_owned(), |n| format!("{n} left"));
    let _ = writeln!(out, "units        {} needed, {left}", plan.units_needed);
    let _ = writeln!(
        out,
        "request {} bytes{}:",
        plan.request_bytes,
        if plan.raw { ", raw" } else { "" }
    );
    for line in plan.request.split_inclusive('\n') {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let _ = writeln!(out, "  {line}");
    }
    out
}

fn resolved_advice(reply: Reply<FlowReplayed>, sel: Selector, id: FlowId) -> Reply<FlowReplayed> {
    if matches!(sel, Selector::Id(_)) {
        reply
    } else {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "resolved",
            format!("{sel} is flow {id}"),
        ))
    }
}

/// The reply of `--dry-run` (module docs, step 3).
fn dry_run(
    ctx: &EngineCtx,
    built: Built,
    (id, sel): (FlowId, Selector),
    args: &FlowsReplayArgs,
    chosen: &Chosen,
    (version, history): (&str, Option<&refresh::Found>),
) -> Result<Reply<FlowReplayed>, CommandError> {
    let destination = origin_text(&built.destination);
    let refresh_fetch = history.is_some_and(refresh::Found::will_fetch);
    let plan = plan(ctx, &built, args, (version, refresh_fetch))?;
    let mut text = plan_text(&destination, &plan);
    let _ = writeln!(text, "{}", chosen.used.line());
    let csrf = history.map(refresh::Found::would);
    if let Some(line) = csrf.as_ref().and_then(refresh::line) {
        let _ = writeln!(text, "{line}");
    }
    let fix = plan.would_refuse.as_ref().and_then(|r| r.fix.clone());
    let reply = Reply::new(FlowReplayed {
        id: None,
        parent: id.0,
        status: None,
        length: None,
        time_ms: None,
        diff: None,
        dry_run: true,
        destination,
        notes: built.notes,
        flows: Vec::new(),
        flow_ids: Vec::new(),
        ended_by: None,
        plan: Some(plan),
        macro_replay: None,
        text,
        session: chosen.used.clone(),
        withheld: None,
        csrf,
        relogin: None,
    });
    let reply = default_replaces_cookie(reply, request_has_cookie(&built.message), &chosen.used);
    let reply = resolved_advice(reply, sel, id);
    if let Some(fix) = fix {
        return Ok(reply
            .advise(
                Advice::new(
                    AdviceLevel::Warn,
                    "would-refuse",
                    "scope would refuse the send; this fixes it",
                )
                .with_command(fix.clone()),
            )
            .next(fix));
    }
    // Whole-request input has already been localized into request text. A
    // Next command cannot carry the source file or standard input forward.
    if args.request.is_some() {
        return Ok(reply);
    }
    let mut again = format!(
        "teapot flows replay {}",
        shell_word(args.flow.as_deref().unwrap_or_default())
    );
    for set in &args.set {
        let _ = write!(again, " --set {}", shell_word(set));
    }
    for header in &args.header {
        let _ = write!(again, " --header {}", shell_word(header));
    }
    if args.as_sent {
        again.push_str(" --as-sent");
    }
    if let Some(path) = &args.raw_file {
        let _ = write!(again, " --raw-file {}", shell_word(path));
    }
    if args.http1 {
        again.push_str(" --http1");
    }
    if args.http2 {
        again.push_str(" --http2");
    }
    if args.times > 1 {
        let _ = write!(again, " --times {}", args.times);
    }
    if let Some(session) = &args.session {
        let _ = write!(again, " --session {}", shell_word(session));
    }
    // The opt-out is part of the command: the next run must not fetch.
    if args.no_refresh {
        again.push_str(" --no-refresh");
    }
    Ok(reply.next(again))
}

/// The advice of a send: edit notes, an early end, an unknown outcome, a
/// missing diff, and `Next:`.
fn send_advice(
    mut reply: Reply<FlowReplayed>,
    ended_by: Option<&SendError>,
    parent: FlowId,
) -> Reply<FlowReplayed> {
    let notes = reply.value.notes.clone();
    for note in notes {
        reply = reply.advise(Advice::new(AdviceLevel::Info, "edit-note", note));
    }
    if let Some(error) = ended_by {
        let e = CommandError::from(error);
        let mut advice = Advice::new(
            AdviceLevel::Warn,
            "ended-by-refusal",
            format!("not every request was sent: {}", e.message()),
        );
        if let Some(fix) = e.fix() {
            advice = advice.with_command(fix);
        }
        reply = reply.advise(advice);
    }
    match reply.value.id {
        Some(new) => {
            if reply.value.diff.is_none() {
                reply = reply.advise(Advice::new(
                    AdviceLevel::Warn,
                    "diff-unavailable",
                    "the new flow could not be read back yet, so there is no diff summary",
                ));
            }
            reply.next(format!("teapot flows diff {parent} {new}"))
        }
        None => reply.next("teapot proxy status"),
    }
}

/// What a send through the session sender gave the replay.
type SentParts = (
    Batch,
    Option<crate::sessions::Withheld>,
    crate::sessions::CsrfReport,
    Option<teapot_api::commands::sessions::ReloginUsed>,
);

/// The send (`--times N` or one), through `ctx.sessions`. bn-k64x: with
/// `relogin`, what the sender did about a logged-out answer.
async fn send_through(
    ctx: &EngineCtx,
    cx: &Cx,
    request: crate::sessions::SessionRequest,
    times: u32,
) -> Result<SentParts, CommandError> {
    if times > 1 {
        return ctx
            .sessions
            .send_times(cx, request, times)
            .await
            .map(|sent| (sent.batch, sent.withheld, sent.csrf, sent.relogin))
            .map_err(|e| CommandError::from(&e));
    }
    // bn-e3up: `send` in its two halves; a refusal of the first wrote
    // nothing (its checks run before any helper request), and says so.
    let prepared = Box::pin(ctx.sessions.prepare(cx, request))
        .await
        .map_err(|e| e.command())?;
    let sent = Box::pin(ctx.sessions.send_prepared(cx, prepared))
        .await
        .map_err(|e| CommandError::from(&e))?;
    Ok((
        Batch {
            sent: vec![sent.replayed],
            ended_by: None,
        },
        sent.withheld,
        sent.csrf,
        sent.relogin,
    ))
}

/// bn-k64x: the relogin line and its advice (`crate::sessions::sender`).
fn relogin_advice(mut reply: Reply<FlowReplayed>, used: &SessionUsed) -> Reply<FlowReplayed> {
    let Some(relogin) = reply.value.relogin.clone() else {
        return reply;
    };
    let _ = writeln!(reply.value.text, "{}", relogin.line());
    if let Some(name) = &used.name {
        for advice in crate::sessions::sender::advice(&relogin, name) {
            reply = reply.advise(advice);
        }
    }
    reply
}

#[allow(
    clippy::too_many_lines,
    reason = "one handler: build, choose the session, refresh from history, send, report"
)]
async fn replay(
    ctx: &EngineCtx,
    args: FlowsReplayArgs,
) -> Result<Reply<FlowReplayed>, CommandError> {
    check_args(&args)?;
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let (id, flow, sel) = resolve(&reader, &written, args.flow.as_deref().unwrap_or_default())?;
    let mut built = build(&reader, id, &flow, &args)?;
    let (http2, version) = apply_protocol(&mut built.message, flow.request_http_version(), &args);
    // bn-2ife: `--session`, else the project default, else none; raw bytes
    // take no default.
    let chosen = choose(
        ctx.sessions.sessions(),
        args.session.as_deref(),
        matches!(built.message, Message::Raw(_)),
    )?;
    // bn-1vrq: without a named session, the project's history is where a
    // stale CSRF token's page is found.
    let skip = built.written.clone();
    let history_source = if refresh::wanted(&args, &built.message, chosen.reference.is_some()) {
        refresh::find(&reader, &built.destination, &built.message, &skip)
    } else {
        None
    };
    drop(reader);
    if args.dry_run {
        return dry_run(
            ctx,
            built,
            (id, sel),
            &args,
            &chosen,
            (version, history_source.as_ref()),
        );
    }
    let destination = origin_text(&built.destination);
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(
            reason::INTERNAL,
            "the replay handler has no runtime context",
        )
    })?;
    // bn-1vrq: a refresh costs one more unit. Every unit of the call, the
    // source request and the `--times` copies, is reserved in one
    // all-or-none step before anything is sent, and both sends draw from
    // it: too few units sends nothing, and success spends exactly times+1.
    let held = match &history_source {
        Some(found) if found.will_fetch() => {
            // The replay's own admission (the stop, the window, scope with
            // its path, the pass) is decided first, on the request as it
            // stands, with nothing sent or spent: the source request never
            // goes out for a replay that would be refused.
            let probe = ReplaySend {
                follow: args.follow,
                http2,
                ..ReplaySend::replay(built.message.clone(), built.destination.clone(), Some(id))
            };
            ctx.sessions
                .check_held(crate::sessions::SessionRequest::new(
                    probe,
                    chosen.reference.clone(),
                ))
                .map_err(|e| CommandError::from(&e))?;
            let units = u64::from(args.times) + 1;
            let held = ctx
                .allocator
                .reserve(&cx, Draw::units(units))
                .await
                .map_err(|e| {
                    let error = CommandError::new(e.class(), e.reason(), e.to_string());
                    match e.fix() {
                        Some(fix) => error.with_fix(fix),
                        None => error,
                    }
                })?;
            Some(ReservedUnits::new(held).then_shared())
        }
        _ => None,
    };
    let units = held
        .as_ref()
        .map_or(UnitSource::Shared, |h| UnitSource::Reserved(h.clone()));
    let refreshed = match history_source {
        Some(found) => {
            refresh::apply(
                ctx,
                &cx,
                id,
                found,
                &mut built.message,
                &built.destination,
                (&skip, &units),
            )
            .await
        }
        None => None,
    };
    let mut tags = if built.operator_edited {
        vec!["replay-edited".to_owned()]
    } else {
        Vec::new()
    };
    if let Some(r) = &refreshed {
        tags.extend(r.tags.iter().cloned());
    }
    let send = ReplaySend {
        source_body: built.source_body,
        follow: args.follow,
        tags,
        http2,
        units,
        ..ReplaySend::replay(built.message, built.destination, Some(id))
    };
    // bn-wef0: through `SessionSend`; a raw replay goes as written.
    let had_cookie = request_has_cookie(&send.message);
    let request = crate::sessions::SessionRequest::new(send, chosen.reference.clone());
    let (batch, withheld, csrf, relogin) = send_through(ctx, &cx, request, args.times).await?;
    let withheld = withheld.map(withheld_headers);
    let csrf = csrf_used(&csrf).or_else(|| refreshed.map(|r| r.used));

    let flows = rows(&batch, id);
    let ended_by = batch
        .ended_by
        .as_ref()
        .or_else(|| batch.sent.iter().find_map(|r| r.follow_refused.as_ref()));
    let first = flows.first();
    let new = first.and_then(|f| f.id).map(FlowId);
    // Return only once the new flows are readable (lead decision).
    let readable = flows.iter().any(|f| f.id.is_some());
    if readable {
        ctx.replay.committed().await;
    }
    if let Some(error) = unfinished(&batch, &flows) {
        return Err(error);
    }
    if let Some(error) = stopped_between(ended_by, &flows) {
        return Err(error);
    }
    let diff = match new {
        Some(new) if readable => summary(ctx, id, new),
        _ => None,
    };
    let mut text = sent_text(&flows, diff.as_ref());
    let _ = writeln!(text, "{}", chosen.used.line());
    if let Some(line) = csrf.as_ref().and_then(refresh::line) {
        let _ = writeln!(text, "{line}");
    }
    if let Some(w) = &withheld {
        let _ = writeln!(text, "withheld  {} ({})", w.names.join(", "), w.reason);
    }
    let reply = Reply::new(FlowReplayed {
        id: new.map(|n| n.0),
        parent: id.0,
        status: first.and_then(|f| f.status),
        length: first.and_then(|f| f.length),
        time_ms: first.map(|f| f.time_ms),
        text,
        diff,
        session: chosen.used.clone(),
        withheld: withheld.clone(),
        csrf,
        relogin,
        dry_run: false,
        destination: destination.clone(),
        notes: built.notes,
        ended_by: ended_by.map(ToString::to_string),
        plan: None,
        macro_replay: None,
        flow_ids: teapot_api::commands::flows_replay::replayed_flow_ids(&flows),
        flows,
    });
    let mut reply = default_replaces_cookie(reply, had_cookie, &chosen.used);
    if let Some(w) = &withheld {
        reply = reply.advise(withheld_advice(&chosen.used, w, &destination));
    }
    let reply = relogin_advice(reply, &chosen.used);
    let reply = challenge_advice(&ctx.challenges, &batch, resolved_advice(reply, sel, id));
    Ok(send_advice(reply, ended_by, id))
}

/// Whether the request carries its own `Cookie` header.
fn request_has_cookie(message: &Message) -> bool {
    match message {
        Message::Request { request, .. } => request.headers.contains(b"cookie"),
        Message::Raw(_) => false,
    }
}

/// The surprise a default causes: the request had its own `Cookie` (the
/// flow's, as recorded) and the project default session replaces it. One
/// advice line with the way back.
fn default_replaces_cookie(
    reply: Reply<FlowReplayed>,
    had_cookie: bool,
    used: &SessionUsed,
) -> Reply<FlowReplayed> {
    let parent = reply.value.parent;
    match (&used.name, used.source) {
        (Some(name), SessionSource::Default) if had_cookie => reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "session-default",
                format!(
                    "the flow's own Cookie header is replaced: this was sent as session {name} (the project default); `--session none` sends the flow as recorded, `--session anon` sends it with no credentials"
                ),
            )
            .with_command(format!("teapot flows replay {parent} --session none")),
        ),
        _ => reply,
    }
}

/// bn-1mm4: show the first-challenge backend action in the same command
/// envelope the CLI and TUI render.
fn challenge_advice(
    challenges: &crate::challenge::Challenges,
    batch: &Batch,
    mut reply: Reply<FlowReplayed>,
) -> Reply<FlowReplayed> {
    for advice in batch_challenge_advices(challenges, batch) {
        reply = reply.advise(advice);
    }
    reply
}

/// Backend-action advice for eligible job sends, or the original first-host
/// detection-only advice for ordinary replay sends. Detection never calls the
/// switcher and therefore cannot mutate backend state.
fn batch_challenge_advices(
    challenges: &crate::challenge::Challenges,
    batch: &Batch,
) -> Vec<Advice> {
    let mut advice = Vec::new();
    for hop in batch.sent.iter().flat_map(|r| r.hops.iter()) {
        if let Some(notice) = &hop.challenge_notice {
            advice.push(crate::challenge::switch_advice(notice));
        } else if let Some(crate::challenge::Blocked::Challenge { vendor, .. }) = &hop.blocked
            && challenges.first_from(&hop.destination.host)
        {
            advice.push(Advice::new(
                AdviceLevel::Warn,
                "challenge",
                crate::challenge::first_challenge_advice(&hop.destination.host, vendor),
            ));
        }
    }
    advice
}

impl Handler<EngineCtx> for FlowsReplay {
    async fn run(
        ctx: &EngineCtx,
        args: FlowsReplayArgs,
    ) -> Result<Reply<FlowReplayed>, CommandError> {
        if args.macro_name.is_some() || args.step.is_some() {
            // A macro step: the earlier steps run, then the edited step.
            super::flows_replay_macro::replay_macro(ctx, args).await
        } else {
            replay(ctx, args).await
        }
    }

    fn confirm_detail(ctx: &EngineCtx, args: &FlowsReplayArgs) -> Option<String> {
        super::flows_replay_macro::confirm_detail(ctx, args)
    }
}

#[cfg(test)]
mod wire_evidence_tests {
    use super::*;

    fn unknown_wire_hop() -> Hop {
        Hop {
            flow: Some(FlowId(8)),
            destination: teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Http,
                host: "app.example.test".to_owned(),
                port: 80,
            },
            outcome: Outcome::Unknown {
                reason: "control cut after dispatch".to_owned(),
            },
            state: teapot_core::flow::FlowState::Interrupted,
            status: None,
            length: None,
            sent_bytes: 0,
            sent_bytes_known: false,
            elapsed: std::time::Duration::ZERO,
            tags: vec![crate::replay::WIRE_UNKNOWN_TAG.to_owned()],
            upstream_backend: None,
            challenge_notice: None,
            clearance: false,
            blocked: None,
            location: None,
            released_at: None,
            released_step: None,
            release_ambiguous: false,
            first_byte_at: None,
            answer: None,
        }
    }

    #[test]
    fn rebuilt_replay_evidence_is_described_as_unknown_not_zero() {
        assert_eq!(
            crate::replay::physical_sent_description(0, false),
            "physical byte count unknown"
        );
        let hop = unknown_wire_hop();
        let json = serde_json::to_value(row(&hop, Some(FlowId(7)), "replay"))
            .expect("serialize replay row");
        assert_eq!(json["sent_bytes_known"], false);
        let batch = Batch {
            sent: vec![crate::replay::Replayed {
                hops: vec![hop],
                follow_refused: None,
            }],
            ended_by: None,
        };
        let error = unfinished(&batch, &[]).expect("unknown outcome exits nonzero");
        assert!(error.message().contains("physical byte count unknown"));
        assert!(!error.message().contains("0 bytes"), "{error:?}");
    }

    #[test]
    fn ordinary_replay_keeps_first_detection_advice_without_a_switch_notice() {
        let mut hop = unknown_wire_hop();
        hop.blocked = Some(crate::challenge::Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: "cf-mitigated".to_owned(),
        });
        let batch = Batch {
            sent: vec![crate::replay::Replayed {
                hops: vec![hop],
                follow_refused: None,
            }],
            ended_by: None,
        };
        let challenges = crate::challenge::Challenges::bundled(
            teapot_store::config::challenge::ChallengeConfig::default(),
        );

        let advice = batch_challenge_advices(&challenges, &batch);
        assert_eq!(advice.len(), 1);
        assert_eq!(advice[0].kind, "challenge");
        assert!(advice[0].message.contains("behind cloudflare"));
        assert_eq!(advice[0].command, None, "detection is not a mutation");
        assert!(
            batch.sent[0].hops[0].challenge_notice.is_none(),
            "ordinary replay must not gain switch authority"
        );
        assert!(
            batch_challenge_advices(&challenges, &batch).is_empty(),
            "detection advice remains first-per-host"
        );
    }

    #[test]
    fn plain_replay_rejects_clearance_solver_controls() {
        let mut args = FlowsReplayArgs {
            flow: Some("1".to_owned()),
            times: 1,
            solve: true,
            ..FlowsReplayArgs::default()
        };
        let error = check_args(&args).expect_err("plain replay has no solve job");
        assert!(error.message().contains("apply only to --macro"));

        args.solve = false;
        args.headed = true;
        let error = check_args(&args).expect_err("plain replay has no headed solve");
        assert!(error.message().contains("apply only to --macro"));
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;

    fn args() -> FlowsReplayArgs {
        FlowsReplayArgs {
            flow: Some("1".to_owned()),
            times: 1,
            ..FlowsReplayArgs::default()
        }
    }

    #[test]
    fn recorded_version_is_the_default_and_explicit_flags_override_it() {
        let mut given = args();
        let mut message = Message::Request {
            request: Box::new(teapot_core::flow::Request {
                line: Some(teapot_core::flow::RequestLine {
                    method: teapot_core::flow::WireBytes::from("GET"),
                    target: teapot_core::flow::WireBytes::from("/"),
                    version: teapot_core::flow::HttpVersion::from_bytes(b"HTTP/2"),
                }),
                headers: teapot_core::flow::Headers::default(),
                body: None,
                trailers: None,
                raw_head: teapot_core::flow::WireBytes::default(),
                anomalies: Vec::new(),
                timing: teapot_core::flow::Timing::starting(time::macros::datetime!(
                    2026-11-25 00:00 UTC
                )),
            }),
            body: None,
        };
        assert_eq!(
            apply_protocol(&mut message, Some(FlowHttpVersion::Http2), &given),
            (true, "HTTP/2 (HTTP/1.1 fallback)")
        );
        given.http1 = true;
        assert_eq!(
            apply_protocol(&mut message, Some(FlowHttpVersion::Http2), &given),
            (false, "HTTP/1.1")
        );
        let Message::Request { request, .. } = message else {
            unreachable!()
        };
        assert_eq!(request.line.expect("line").version, HttpVersion::Http11);
    }

    #[test]
    fn conflicting_and_raw_http2_flags_are_typed_refusals() {
        let mut given = args();
        given.http1 = true;
        given.http2 = true;
        assert_eq!(
            check_args(&given).expect_err("alternatives").reason(),
            "http-version-conflict"
        );

        given.http1 = false;
        given.as_sent = true;
        assert_eq!(
            check_args(&given).expect_err("raw HTTP/2").reason(),
            "raw-http2-conflict"
        );
    }
}
