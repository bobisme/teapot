//! `flows list|show|tail|export` handlers, usable with no engine running (the CLI
//! calls them with a read-only store).
//!
//! Owner: bn-30v.
//!
//! Every handler reads through `teapot_store::query::FlowReader` on its own
//! read-only WAL connection, one short read transaction per call, so a reader
//! never blocks the store writer and never pins the WAL across a wait (plan
//! 5.4). `list`, `show` and `export` take [`ProjectCtx`], so the same code runs
//! in the CLI's process ([`Offline`]) and in the engine ([`EngineCtx`]).
//!
//! # `flows tail`
//!
//! The handler subscribes to the engine's event bus (`capture::bus`) before it
//! reads anything, then:
//!
//! - with `--since N`, sends the finished flows after `N` from the store (at
//!   most [`REPLAY_MAX`]; past that, a `gap` item with the `flows list`
//!   command that continues);
//! - on each `Finished` event of a stored flow, reads the flow from the store
//!   (the bus delivers flow events only once the store shows them), checks
//!   the filter against it, and sends its row;
//! - with `--intercept` (bn-s1oc), on each intercept queue event, sends an
//!   `intercept` notice: the hold, the flow, held or released, and for a
//!   held flow that matches the filter its row in state `intercepted` (the
//!   bus delivers the event after that state is committed). No head or
//!   body of the paused message is ever on the stream; the client re-reads
//!   `intercept queue list`. Notices are not counted by `--max`. The tail
//!   starts with a `held` notice for each flow already paused when it
//!   subscribed (after the `--since` replay), so a reader that listed the
//!   store before it subscribed still has every paused flow (bn-1mdh);
//! - on a bus gap (the handler fell behind, its ring overflowed), re-reads the
//!   finished flows of the gap's ID range from the store (at most
//!   [`RECOVER_MAX`]) and sends the ones it has not sent; what it cannot
//!   re-read becomes a `gap` item;
//! - ends cleanly when the bus closes (the engine stops: the writer has
//!   drained, so every event is out), when `--max` flows were sent, or when
//!   the client goes.
//!
//! A slow client on the control socket is the socket server's business: its
//! outbox drops items and sends a `gap` frame (the client's final envelope
//! carries `stream-gap`), and the handler never waits for it. Sent flow IDs
//! are remembered (the last [`REMEMBER`]) so a flow is not sent twice when a
//! replay or a recovery overlaps the live events.
//!
//! # Hostile data
//!
//! Results carry captured bytes as JSON strings; the CLI escapes them for a
//! terminal. Binary bodies are left out unless `--binary`, and then are
//! base64. Bodies are bounded ([`MAX_SHOW_BODY`]), header values in a head
//! are cut at [`MAX_HEADER_VALUE`] and a head at [`MAX_HEAD`], each with a
//! marker, so one hostile flow cannot make a reply too large for the socket.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::future::{Future, ready};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Poll, Waker};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use teapot_api::commands::decode::JwtSummary;
use teapot_api::commands::flows::{
    BodyInfo, DEFAULT_EXPORT_LIMIT, DEFAULT_MAX_BODY, ExportFormat, ExportPart, ExportResult,
    FlowCount, FlowDetail, FlowRow, FlowsExport, FlowsExportArgs, FlowsList, FlowsListArgs,
    FlowsListed, FlowsShow, FlowsShowArgs, FlowsTail, FlowsTailArgs, HeaderJwt, MAX_CHANGE_BATCH,
    MAX_EXPORT_LIMIT, MAX_LIST_LIMIT, MAX_SHOW_BODY, Order, Part, RefusedJwt,
    RequestRepresentation, ResponseRepresentation, SortBy, TailEnd, TailGap, TailIntercept,
    TailItem, TailLead,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Handler, Items, Reply, StreamHandler, reason,
};
use teapot_core::codec_text;
use teapot_core::decode::{Coding, Status};
use teapot_core::filter::eval::{
    BodySide, BodyText, FlowContext, Matcher, Scratch, inline_body_text,
};
use teapot_core::filter::fields::REFUSED_PREFIX;
use teapot_core::filter::{Filter, ParseError};
use teapot_core::flow::{
    Annotations, Body, BodyRef, Completeness, ConnectionFacts, Flow, FlowId, FlowState, Headers,
    Origin, Provenance, Request, Response, Timing, Verification, WireBytes,
};
use teapot_core::scope::Scope;
use teapot_core::sniff;
use teapot_store::export::{
    self, BodyPolicy, ExportError, ExportItem, ExportOptions, RawPart, write_private_file,
};
use teapot_store::project::ProjectDir;
use teapot_store::query::{
    BodyRead, Cursor, DecodedBodyCache, Decoding, FlowReader, ListOptions, MAX_BODY_READ,
    QueryError, ScanLimits, SortKey, Stop, Summary,
};
use teapot_store::queue::{CommitMark, CommitWatch, Sender};
use teapot_store::record::MessageKind;
use teapot_store::selector::{self, Selector, SelectorError};
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::projects::{ProjectCtx, existing};
use crate::capture::bus::{
    EngineEvent, EventBus, EventKind, FlowEvent, FlowRef, FlowTransition, Gap, InterceptChange,
    InterceptEvent, Item,
};
use crate::engine::EngineCtx;
use crate::intercept::queue::InterceptQueue;
use crate::sessions::offer;

/// Most finished flows `tail --since` sends from the store before the live
/// ones.
pub const REPLAY_MAX: usize = 1000;
/// Most flows one bus gap makes `tail` re-read from the store.
pub const RECOVER_MAX: usize = 1000;
/// Sent flow IDs `tail` remembers, to send each flow once.
pub const REMEMBER: usize = 8192;
/// Longest header value a head shows; a longer one is cut with a marker.
pub const MAX_HEADER_VALUE: usize = 8 * 1024;
/// Longest head `flows show` returns; past it the head is cut with a marker.
pub const MAX_HEAD: usize = 256 * 1024;

/// The fields of [`FlowRow`], which `--fields` may name.
const ROW_FIELDS: &[&str] = &[
    "id",
    "method",
    "host",
    "path",
    "graphql",
    "status",
    "size",
    "type",
    "time",
    "length",
    "time_ms",
    "state",
    "scheme",
    "port",
    "query",
    "content_type",
    "request_length",
    "started_at",
    "error",
    "refused",
    "websocket",
    "proto",
    "parent",
    "origin",
    "in_scope",
    "noise",
    "has_lead",
];

// ---- Errors -------------------------------------------------------------------

pub(crate) fn query_error(error: QueryError) -> CommandError {
    match error {
        QueryError::BadCursor(_) => CommandError::usage("invalid-cursor", error.to_string())
            .with_fix("teapot flows list --json"),
        QueryError::BadOption(_) => {
            CommandError::usage(reason::INVALID_ARGUMENTS, error.to_string())
        }
        QueryError::Open(teapot_store::open::OpenError::NotFound { .. }) => {
            CommandError::usage("no-project", error.to_string()).with_fix("teapot projects init")
        }
        QueryError::Open(teapot_store::open::OpenError::Schema(_)) => {
            CommandError::system("store-needs-migration", error.to_string())
                .with_fix("teapot proxy start")
        }
        other => CommandError::system("store-unreadable", other.to_string())
            .with_fix("teapot projects verify"),
    }
}

pub(crate) fn selector_error(error: &SelectorError, verb: &str) -> CommandError {
    match error {
        SelectorError::Invalid(_) => {
            CommandError::usage("invalid-selector", error.to_string()).with_fix(
                CommandLine::with_classed("teapot flows {} @last", &[(ArgClass::Filter, &verb)]),
            )
        }
        SelectorError::NoSuchFlow(_) | SelectorError::NotEnoughFlows { .. } => {
            CommandError::usage("no-such-flow", error.to_string()).with_fix("teapot flows list")
        }
        SelectorError::NeedsTui => {
            CommandError::usage("needs-tui", error.to_string()).with_fix("teapot flows list")
        }
        SelectorError::Sqlite(_) => CommandError::system("store-unreadable", error.to_string()),
    }
}

pub(crate) fn open_reader(ctx: &impl ProjectCtx) -> Result<FlowReader, CommandError> {
    let dir = existing(ctx)?;
    let mut reader = FlowReader::open(&dir).map_err(query_error)?;
    // bn-3hf: `in:scope` answers from the scope in force.
    reader.set_scope(super::scope::scope_in_force(ctx));
    Ok(reader)
}

/// Parses the filter words. A parse error is a usage error that names the
/// column, the offending text, the nearest valid name, and shows the filter
/// with the offending text marked `»…«` (error messages are one line).
fn parse_filter(terms: &[String], verb: &str) -> Result<Filter, CommandError> {
    let source = terms.join(" ");
    Filter::parse(&source).map_err(|e| filter_error(&source, &e, verb))
}

pub(crate) fn filter_error(source: &str, error: &ParseError, verb: &str) -> CommandError {
    let report = error.report(source);
    let mut message = format!(
        "invalid filter at column {}: {}",
        report.column, report.message
    );
    if let Some(suggestion) = &report.suggestion {
        let _ = write!(message, "; did you mean `{suggestion}`?");
    }
    let (start, end) = (
        error.span.start.min(source.len()),
        error.span.end.min(source.len()),
    );
    if source.is_char_boundary(start) && source.is_char_boundary(end) && start <= end {
        let _ = write!(
            message,
            " in: {}»{}«{}",
            &source[..start],
            &source[start..end],
            &source[end..]
        );
    }
    if let Some(help) = &report.help {
        let _ = write!(message, " ({help})");
    }
    // bn-3o32: the message and the fix show the filter as the audit log
    // records a filter (user information, sensitive and secret-formatted
    // values masked); a fix whose filter recording changed is no fix.
    let message = teapot_api::registry::redaction::filter_for_record(&message);
    let fixed = match &report.suggestion {
        Some(suggestion)
            if start < end && source.is_char_boundary(start) && source.is_char_boundary(end) =>
        {
            Some(format!(
                "{}{suggestion}{}",
                &source[..start],
                &source[end..]
            ))
        }
        _ => None,
    };
    let error = CommandError::usage("invalid-filter", message);
    match fixed {
        Some(fixed) => error.with_fix(CommandLine::with_classed(
            "teapot flows {} {}",
            &[(ArgClass::Filter, &verb), (ArgClass::Filter, &fixed)],
        )),
        None => error.with_fix(CommandLine::with_classed(
            "teapot flows {} --help",
            &[(ArgClass::Filter, &verb)],
        )),
    }
}

fn check_fields(fields: &[String], verb: &str) -> Result<(), CommandError> {
    if let Some(bad) = fields.iter().find(|f| !ROW_FIELDS.contains(&f.as_str())) {
        return Err(CommandError::usage(
            "unknown-field",
            format!(
                "flows {verb} has no field `{}`; it has: {}",
                teapot_api::registry::clipped_for_record(bad, 64),
                ROW_FIELDS.join(", ")
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot flows {} --fields id,method,host,path,status",
            &[(ArgClass::Filter, &verb)],
        )));
    }
    Ok(())
}

// ---- Rows ---------------------------------------------------------------------

/// A size for people: `0` to `1023`, then `1.2kb`, `3.4mb`, `1.1gb`.
#[must_use]
pub fn human_size(bytes: u64) -> String {
    const UNITS: [(u64, &str); 3] = [(1 << 30, "gb"), (1 << 20, "mb"), (1 << 10, "kb")];
    for (unit, name) in UNITS {
        if bytes >= unit {
            let tenths = (u128::from(bytes) * 10 + u128::from(unit) / 2) / u128::from(unit);
            return format!("{}.{}{name}", tenths / 10, tenths % 10);
        }
    }
    bytes.to_string()
}

/// A duration for people: `83ms`, `1.5s`, `30s`, `2m5s`.
#[must_use]
pub fn human_time(ms: u64) -> String {
    if ms < 1000 {
        return format!("{ms}ms");
    }
    if ms < 60_000 {
        let tenths = (ms + 50) / 100;
        return if tenths.is_multiple_of(10) {
            format!("{}s", tenths / 10)
        } else {
            format!("{}.{}s", tenths / 10, tenths % 10)
        };
    }
    let s = ms / 1000;
    format!("{}m{}s", s / 60, s % 60)
}

/// The short type of a media type: `application/json` is `json`,
/// `application/vnd.api+json` is `json`, `text/html` is `html`.
#[must_use]
pub fn short_type(content_type: &str) -> String {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let sub = essence.split_once('/').map_or(essence.as_str(), |(_, s)| s);
    let sub = sub.rsplit_once('+').map_or(sub, |(_, suffix)| suffix);
    let sub = sub
        .strip_prefix("x-")
        .or_else(|| sub.strip_prefix("vnd."))
        .unwrap_or(sub);
    let short = match sub {
        "javascript" | "ecmascript" => "js",
        "x-www-form-urlencoded" | "www-form-urlencoded" => "form",
        "plain" => "text",
        "form-data" => "multipart",
        "octet-stream" => "bin",
        other => other,
    };
    short.chars().take(16).collect()
}

fn rfc3339(at: time::OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

/// The refusal code in a flow's error text (`refused (<code>): <message>`),
/// when the flow was refused rather than failed.
fn refused_code(error: &str) -> Option<String> {
    let rest = error.strip_prefix(REFUSED_PREFIX)?;
    let (code, _) = rest.split_once(')')?;
    (!code.is_empty() && code.len() <= 64).then(|| code.to_owned())
}

fn row(s: &Summary, in_scope: Option<bool>) -> FlowRow {
    let time_ms = s.time_ns.map(|ns| ns / 1_000_000);
    FlowRow {
        id: s.id.0,
        method: s.method.clone(),
        host: s.host.clone(),
        path: s.path.clone(),
        // bn-drg4: set by `mark_graphql`, which reads the request bodies.
        graphql: None,
        status: s.status,
        size: s.res_size.map(human_size),
        kind: s.content_type.as_deref().map(short_type),
        time: time_ms.map(human_time),
        length: s.res_size,
        time_ms,
        state: s.state.clone(),
        scheme: s.scheme.clone(),
        port: s.port,
        query: s.query.clone(),
        content_type: s.content_type.clone(),
        request_length: s.req_size,
        started_at: rfc3339(s.started_at),
        error: s.error.clone(),
        refused: s.error.as_deref().and_then(refused_code),
        websocket: s.websocket,
        proto: s.proto,
        parent: s.parent.map(|p| p.0),
        origin: s.origin.clone(),
        in_scope,
        noise: s.noise,
        // bn-2nmj: set by `mark_leads`, which reads the leads for the page.
        has_lead: false,
    }
}

/// Largest request body read to find a GraphQL operation for the list.
const GRAPHQL_PEEK: usize = 64 * 1024;

/// bn-drg4: sets `graphql` on `rows`, the flows of one page: the operation
/// of a request body that sniffs as GraphQL. Only a flow with a request body
/// of at most [`GRAPHQL_PEEK`] bytes (and whose method can carry one) is
/// read, so a page of GETs costs nothing. A body that cannot be read leaves
/// the field empty: the list never fails for it.
fn mark_graphql(reader: &FlowReader, rows: &mut [FlowRow]) {
    for row in rows {
        let sized = row
            .request_length
            .is_some_and(|n| n > 0 && n <= GRAPHQL_PEEK as u64);
        let method = row
            .method
            .as_deref()
            .is_some_and(|m| !matches!(m, "GET" | "HEAD" | "OPTIONS" | "TRACE" | "CONNECT"));
        if !sized || !method {
            continue;
        }
        let read = reader.read_body(
            FlowId(row.id),
            MessageKind::Request,
            BodyRead {
                decode: true,
                max_bytes: GRAPHQL_PEEK,
            },
        );
        if let Ok(Some(body)) = read {
            row.graphql = teapot_core::sniff::sniff(None, &body.bytes)
                .kind
                .graphql_label();
        }
    }
}

/// bn-2nmj: sets `has_lead` on `rows`, the flows of one page, from the
/// leads that are open now: one statement for the page, not one per row.
fn mark_leads(reader: &FlowReader, rows: &mut [FlowRow]) -> Result<(), CommandError> {
    let ids: Vec<FlowId> = rows.iter().map(|r| FlowId(r.id)).collect();
    let marked =
        teapot_store::leads::flows_with_open_lead(reader.connection(), &ids).map_err(|e| {
            CommandError::system("store-unreadable", e.to_string())
                .with_fix("teapot projects verify")
        })?;
    for row in rows {
        row.has_lead = marked.contains(&FlowId(row.id));
    }
    Ok(())
}

const fn sort_key(sort: SortBy) -> SortKey {
    match sort {
        SortBy::Id => SortKey::Id,
        SortBy::Time => SortKey::Time,
        SortBy::Size => SortKey::Size,
        SortBy::Status => SortKey::Status,
    }
}

const fn store_order(order: Order) -> teapot_store::query::Order {
    match order {
        Order::Newest => teapot_store::query::Order::NewestFirst,
        Order::Oldest => teapot_store::query::Order::OldestFirst,
    }
}

/// `teapot flows list ...` with the same filter, sort, order and limit, built
/// from the call as the audit log records it.
fn list_command(args: &FlowsListArgs, after: Option<&Cursor>) -> CommandLine {
    teapot_api::registry::call_command::<FlowsList>(&FlowsListArgs {
        after: after.map(ToString::to_string),
        ..args.clone()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot flows list --help"))
}

const fn stop_text(stop: Stop) -> &'static str {
    match stop {
        Stop::FlowLimit => "the limit of flows checked one by one",
        Stop::BodyBudget => "the limit of body bytes read",
    }
}

// ---- list -----------------------------------------------------------------------

fn list(ctx: &impl ProjectCtx, args: &FlowsListArgs) -> Result<Reply<FlowsListed>, CommandError> {
    check_fields(&args.fields, "list")?;
    if args.limit == 0 || args.limit > MAX_LIST_LIMIT {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--limit must be 1 to {MAX_LIST_LIMIT}"),
        )
        .with_fix("teapot flows list --limit 50"));
    }
    let filter = parse_filter(&args.filter, "list")?;
    if !args.ids.is_empty() {
        return list_ids(ctx, args, &filter);
    }
    let after = args
        .after
        .as_deref()
        .map(str::parse::<Cursor>)
        .transpose()
        .map_err(query_error)?;
    let reader = open_reader(ctx)?;
    if args.count {
        return count(&reader, &filter, args);
    }
    let limit = args.limit as usize;
    let opts = ListOptions {
        sort: sort_key(args.sort),
        order: store_order(args.order),
        after,
        // One more than asked, to know whether there is a next page.
        limit: limit + 1,
        ..ListOptions::default()
    };
    let mut page = reader.list(&filter, &opts).map_err(query_error)?;
    let more = page.flows.len() > limit;
    let next = if more {
        page.flows.truncate(limit);
        // The store's key for the row (a flow in flight has its own).
        page.flows.last().map(|s| s.cursor(opts.sort, opts.order))
    } else if page.scan.stopped.is_some() {
        page.next
    } else {
        None
    };
    let mut rows: Vec<FlowRow> = Vec::with_capacity(page.flows.len());
    for s in &page.flows {
        let marked = reader.id_in_scope(s.id).map_err(query_error)?;
        rows.push(row(s, marked));
    }
    mark_leads(&reader, &mut rows)?;
    mark_graphql(&reader, &mut rows);
    let first = rows.first().map(|r| r.id);
    let advised = rows_advice(&reader, args, &rows);
    let mut reply = Reply::new(FlowsListed::Rows(rows));
    for advice in advised.into_iter().chain(switched_advice(ctx)) {
        reply = reply.advise(advice);
    }
    if let Some(stop) = page.scan.stopped {
        let message = format!(
            "this page stopped early at {} ({} flows checked); more flows may match",
            stop_text(stop),
            page.scan.checked_in_memory
        );
        let advice = Advice::new(AdviceLevel::Warn, "scan-stopped", message);
        reply = reply.advise(match &next {
            Some(c) => advice.with_command(list_command(args, Some(c))),
            None => advice,
        });
    }
    if page.scan.unreadable > 0 {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "unreadable-flows",
                format!(
                    "{} flows could not be read back and were left out",
                    page.scan.unreadable
                ),
            )
            .with_command("teapot projects verify"),
        );
    }
    if let Some(c) = &next {
        reply = reply.advise(
            Advice::new(AdviceLevel::Info, "next-page", format!("after {c}"))
                .with_command(list_command(args, Some(c))),
        );
    }
    if let Some(id) = first {
        return Ok(reply.next(CommandLine::with_ids("teapot flows show {}", &[&id])));
    }
    let reply = reply.advise(Advice::new(
        AdviceLevel::Info,
        "no-flows",
        if args.filter.is_empty() && after.is_none() {
            "no flows are captured yet; send traffic through the proxy"
        } else {
            "no flow matches"
        },
    ));
    Ok(match bare_word_advice(args) {
        Some(advice) => reply.advise(advice),
        None => reply,
    })
}

/// bn-zir9: a host the engine passes through by itself records no requests;
/// the list says so, with the command that keeps it so.
fn switched_advice(ctx: &impl ProjectCtx) -> Vec<Advice> {
    ctx.passthrough()
        .map_or_else(Vec::new, |p| p.advice(&[crate::passthrough::SWITCHED_CODE]))
}

/// The advice a page of rows raises: hidden noise, then (bn-oy72) an
/// in-scope login or bearer token no session holds.
fn rows_advice(reader: &FlowReader, args: &FlowsListArgs, rows: &[FlowRow]) -> Vec<Advice> {
    noise_advice(args, rows)
        .into_iter()
        .chain(session_offers(reader, rows))
        .collect()
}

/// bn-oy72: the session offers (`crate::sessions::offer`) among the
/// in-scope rows of a page, newest subject first as the page orders them,
/// at most `offer::MAX_OFFERS`.
fn session_offers(reader: &FlowReader, rows: &[FlowRow]) -> Vec<Advice> {
    let mut scanner = offer::Scanner::new();
    let mut out = Vec::new();
    for row in rows
        .iter()
        .filter(|r| r.in_scope == Some(true))
        .take(offer::MAX_ROWS)
    {
        if out.len() >= offer::MAX_OFFERS {
            break;
        }
        if let Ok(Some(flow)) = reader.get(FlowId(row.id))
            && let Some(found) = scanner.check(reader, &flow)
        {
            out.push(found.advice());
        }
    }
    out
}

fn list_ids(
    ctx: &impl ProjectCtx,
    args: &FlowsListArgs,
    filter: &Filter,
) -> Result<Reply<FlowsListed>, CommandError> {
    if args.ids.len() > 64 || args.count || args.after.is_some() {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "flow ID lookup accepts at most 64 IDs and no cursor or count",
        ));
    }
    let reader = open_reader(ctx)?;
    let ids: Vec<_> = args.ids.iter().copied().map(FlowId).collect();
    let mut rows: Vec<_> = reader
        .lookup_summaries(&ids, filter)
        .map_err(query_error)?
        .into_iter()
        .map(|(summary, marked)| row(&summary, marked))
        .collect();
    mark_leads(&reader, &mut rows)?;
    mark_graphql(&reader, &mut rows);
    Ok(Reply::new(FlowsListed::Rows(rows)))
}

/// bn-32pm: a filter that is one bare word matched nothing, and the word
/// is an `is:` value or a filter key: what was probably meant. A bare word
/// still matches what it always did (the URL); this only says.
fn bare_word_advice(args: &FlowsListArgs) -> Option<Advice> {
    let [word] = args.filter.as_slice() else {
        return None;
    };
    let word = word.trim();
    if word.is_empty() || !word.chars().all(|c| c.is_ascii_alphabetic() || c == '-') {
        return None;
    }
    let lower = word.to_ascii_lowercase();
    if teapot_core::filter::fields::IS_FLAGS
        .iter()
        .any(|(name, _)| *name == lower)
    {
        let meant = FlowsListArgs {
            filter: vec![format!("is:{lower}")],
            after: None,
            ..args.clone()
        };
        return Some(
            Advice::new(
                AdviceLevel::Info,
                "bare-word",
                format!(
                    "`{word}` is a bare word, matched against the URL; did you mean is:{lower}"
                ),
            )
            .with_command(list_command(&meant, None)),
        );
    }
    teapot_core::filter::fields::lookup(&lower).map(|_| {
        Advice::new(
            AdviceLevel::Info,
            "bare-word",
            format!(
                "`{word}` is a bare word, matched against the URL; the key {lower}: takes a \
                 value ({lower}:VALUE; the keys and values are in the help)"
            ),
        )
        .with_command("teapot flows list --help")
    })
}

/// The `noise-shown` advice: how many of the rows shown are noise, and the
/// list that leaves them out. The CLI never hides noise itself (plan 4, M3
/// decision); this only tells. None when no row is noise, or the filter
/// already says something about noise.
fn noise_advice(args: &FlowsListArgs, rows: &[FlowRow]) -> Option<Advice> {
    let noisy = rows.iter().filter(|r| r.noise.is_noise()).count();
    if noisy == 0 || args.filter.iter().any(|t| t.contains("noise")) {
        return None;
    }
    let mut hiding = args.clone();
    hiding.after = None;
    hiding.filter = if args.filter.is_empty() {
        vec!["noise:none".to_owned()]
    } else {
        // Parentheses keep an `or` in the filter from binding to the new term.
        vec![
            format!("({})", args.filter.join(" ")),
            "noise:none".to_owned(),
        ]
    };
    Some(
        Advice::new(
            AdviceLevel::Info,
            "noise-shown",
            format!(
                "{noisy} of the {} flows shown are noise (static assets, telemetry, the browser's own calls); nothing is hidden",
                rows.len()
            ),
        )
        .with_command(list_command(&hiding, None)),
    )
}

fn count(
    reader: &FlowReader,
    filter: &Filter,
    args: &FlowsListArgs,
) -> Result<Reply<FlowsListed>, CommandError> {
    let c = reader
        .count(filter, ScanLimits::default())
        .map_err(query_error)?;
    let reply = Reply::new(FlowsListed::Count(FlowCount {
        matched: c.matched,
        at_most: c.at_most,
        complete: c.complete,
    }));
    Ok(if c.complete {
        reply
    } else {
        let why = c.scan.stopped.map_or("a limit", stop_text);
        reply.advise(
            Advice::new(
                AdviceLevel::Warn,
                "count-incomplete",
                format!(
                    "at least {} and at most {} flows match: the count stopped at {why}",
                    c.matched, c.at_most
                ),
            )
            .with_command(list_command(
                &FlowsListArgs {
                    count: false,
                    ..args.clone()
                },
                None,
            )),
        )
    })
}

// ---- show -----------------------------------------------------------------------

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// One header value for a head, cut at [`MAX_HEADER_VALUE`] with a marker.
fn head_value(value: &[u8]) -> Cow<'_, str> {
    if value.len() <= MAX_HEADER_VALUE {
        return String::from_utf8_lossy(value);
    }
    let shown = String::from_utf8_lossy(&value[..MAX_HEADER_VALUE]);
    Cow::Owned(format!(
        "{shown}…[cut: {} of {} bytes shown]",
        MAX_HEADER_VALUE,
        value.len()
    ))
}

/// A head as text: the first line, then `Name: value` lines. Bounded by
/// [`MAX_HEAD`]; `cut` is set when something was left out.
fn head_text(first: String, headers: &Headers, cut: &mut bool) -> String {
    let mut out = first;
    for h in headers {
        if out.len() >= MAX_HEAD {
            *cut = true;
            let _ = write!(out, "\n…[cut: the head is longer than {MAX_HEAD} bytes]");
            break;
        }
        let value = head_value(h.value());
        *cut |= h.value().len() > MAX_HEADER_VALUE;
        let _ = write!(out, "\n{}: {value}", String::from_utf8_lossy(h.name()));
    }
    out
}

/// Request headers as `flows show` may expose them. Clearance provenance is
/// a per-flow fact: mask its cookie and browser-identity values while leaving
/// ordinary User-Agent evidence on every untagged flow unchanged.
fn shown_request_headers<'a>(flow: &Flow, headers: &'a Headers, sent: bool) -> Cow<'a, Headers> {
    let clearance = if sent {
        flow.provenance.clearance_on_sent()
    } else {
        flow.provenance.clearance_on_received()
    };
    if !flow.provenance.is_clearance() {
        return Cow::Borrowed(headers);
    }
    let mut masked = headers.clone();
    let redactor = teapot_store::export::Redactor::standard();
    if clearance {
        redactor.with_clearance_identity().headers(&mut masked);
    } else {
        redactor.headers(&mut masked);
    }
    Cow::Owned(masked)
}

fn request_head_text(
    flow: &Flow,
    first: String,
    headers: &Headers,
    sent: bool,
    cut: &mut bool,
) -> String {
    head_text(first, &shown_request_headers(flow, headers, sent), cut)
}

fn recorded_request_head(flow: &Flow, cut: &mut bool) -> String {
    request_head_text(
        flow,
        request_first_line(&flow.request),
        &flow.request.headers,
        false,
        cut,
    )
}

fn request_first_line(r: &Request) -> String {
    r.line.as_ref().map_or_else(
        || "(no request line)".to_owned(),
        |l| {
            format!(
                "{} {} {}",
                lossy(l.method.as_bytes()),
                lossy(l.target.as_bytes()),
                lossy(l.version.as_bytes())
            )
        },
    )
}

fn response_first_line(r: &Response) -> String {
    r.line.as_ref().map_or_else(
        || "(no status line)".to_owned(),
        |l| {
            format!(
                "{} {} {}",
                lossy(l.version.as_bytes()),
                l.status,
                lossy(l.reason.as_bytes())
            )
        },
    )
}

/// The URL of the request: the destination and the origin-form target, or
/// the target as sent when it is already absolute.
fn url_of(flow: &Flow) -> Option<String> {
    let target = flow
        .request
        .line
        .as_ref()
        .map(|l| lossy(l.target.as_bytes()));
    let Some(d) = &flow.destination else {
        return target;
    };
    let default_port = match d.scheme.as_str() {
        "https" => 443,
        _ => 80,
    };
    let host = if d.host.contains(':') {
        format!("[{}]", d.host)
    } else {
        d.host.clone()
    };
    let authority = if d.port == default_port {
        host
    } else {
        format!("{host}:{}", d.port)
    };
    match target {
        Some(t) if t.starts_with('/') => Some(format!("{}://{authority}{t}", d.scheme)),
        Some(t) if t.contains("://") => Some(t),
        _ => Some(format!("{}://{authority}/", d.scheme)),
    }
}

fn duration_ms(flow: &Flow) -> Option<u64> {
    let end = flow.response.as_ref()?.timing.body_done?;
    let d = end - flow.request.timing.start;
    u64::try_from(d.whole_milliseconds()).ok()
}

const fn coding_name(c: Coding) -> &'static str {
    match c {
        Coding::Gzip => "gzip",
        Coding::Deflate => "deflate",
        Coding::Brotli => "br",
        Coding::Zstd => "zstd",
    }
}

fn decoding_text(d: &Decoding) -> String {
    match d {
        Decoding::AsStored => "as-stored".to_owned(),
        Decoding::Decoded { status, codings } => {
            let names: Vec<&str> = codings.iter().map(|c| coding_name(*c)).collect();
            match status {
                Status::Complete | Status::Truncated { .. } => {
                    format!("decoded:{}", names.join(","))
                }
                Status::Malformed { coding, .. } => {
                    format!("decode-stopped:malformed-{}", coding_name(*coding))
                }
                Status::WindowTooLarge { coding, .. } => {
                    format!("decode-stopped:window-too-large-{}", coding_name(*coding))
                }
            }
        }
        Decoding::Unsupported { reason } => {
            format!(
                "unsupported:{}",
                reason.chars().take(120).collect::<String>()
            )
        }
    }
}

/// The warnings for a body that was not captured whole.
fn capture_advice(id: FlowId, side: &str, body: &Body) -> Vec<Advice> {
    let mut advice = Vec::new();
    match body.completeness {
        Completeness::Complete => {}
        Completeness::Truncated => advice.push(Advice::new(
            AdviceLevel::Warn,
            "body-truncated",
            format!(
                "flow {id}: the {side} body was cut at capture: {} bytes were kept of {}",
                body.captured_len,
                body.observed_len
                    .map_or_else(|| "more".to_owned(), |n| n.to_string())
            ),
        )),
        Completeness::Interrupted => advice.push(Advice::new(
            AdviceLevel::Warn,
            "body-interrupted",
            format!(
                "flow {id}: the {side} body ended early: {} bytes were received",
                body.captured_len
            ),
        )),
        // bn-2xer: read while it streams.
        Completeness::Partial => advice.push(
            Advice::new(
                AdviceLevel::Info,
                "body-partial",
                format!(
                    "flow {id}: the {side} body is still arriving: {} bytes so far",
                    body.captured_len
                ),
            )
            .with_command(CommandLine::with_classed(
                "teapot flows show {} --part {}",
                &[(ArgClass::Filter, &id), (ArgClass::Filter, &side)],
            )),
        ),
    }
    advice
}

/// The command for the rest of a cut body, and the warning that says so.
fn cut_advice(
    id: FlowId,
    side: &str,
    args: &FlowsShowArgs,
    got: &teapot_store::query::BodyBytes,
    decoding: &str,
) -> (CommandLine, Advice) {
    let rest = if args.offset > 0 {
        // bn-1ti: a window of a long body; the next one follows it.
        CommandLine::with_classed(
            "teapot flows show {} --part {}",
            &[(ArgClass::Filter, &id), (ArgClass::Filter, &side)],
        )
        .with_tail_ids(
            "--offset {} --max-body {}",
            &[
                &args.offset.saturating_add(got.bytes.len() as u64),
                &args.max_body,
            ],
        )
    } else if args.max_body < MAX_SHOW_BODY && got.stored_len <= MAX_SHOW_BODY {
        CommandLine::with_classed(
            "teapot flows show {} --part {}",
            &[(ArgClass::Filter, &id), (ArgClass::Filter, &side)],
        )
        .with_tail_ids("--max-body {}", &[&MAX_SHOW_BODY])
    } else {
        CommandLine::with_classed(
            "teapot flows export {} --as raw --part {} --output /tmp/flow-{}.http",
            &[
                (ArgClass::Filter, &id),
                (ArgClass::Filter, &side),
                (ArgClass::Filter, &id),
            ],
        )
    };
    let warning = Advice::new(
        AdviceLevel::Warn,
        "body-cut",
        format!(
            "flow {id}: the {side} body is cut: {} bytes shown of {} captured ({decoding})",
            got.bytes.len(),
            got.stored_len,
        ),
    )
    .with_command(rest.clone());
    (rest, warning)
}

/// What a body view gives back: its text or base64, its info, and advice.
struct BodyView {
    text: Option<String>,
    base64: Option<String>,
    info: BodyInfo,
    advice: Vec<Advice>,
}

/// Which message, for the words of a command.
const fn part_word(kind: MessageKind) -> &'static str {
    match kind {
        MessageKind::Request | MessageKind::RequestSent => "request",
        MessageKind::Response | MessageKind::ResponseSent => "response",
    }
}

/// bn-35lx: the flow (`body`, so the info shown) and its bytes are two reads,
/// each its own read transaction; a body still arriving can have grown
/// between them. Its pieces are only ever appended, so the bytes as of the
/// flow's read are a prefix of what was read: cut them there, so the body
/// shown and its `captured` come from the same commit.
fn as_the_flow_saw_it(got: &mut teapot_store::query::BodyBytes, body: &Body, offset: u64) {
    if body.completeness == Completeness::Partial && matches!(got.decoding, Decoding::AsStored) {
        let upto = usize::try_from(body.captured_len.saturating_sub(offset)).unwrap_or(usize::MAX);
        got.bytes.truncate(upto);
        got.stored_len = got.stored_len.min(body.captured_len);
        got.cut = offset.saturating_add(got.bytes.len() as u64) < got.stored_len;
    }
}

fn body_view(
    reader: &FlowReader,
    id: FlowId,
    kind: MessageKind,
    headers: &Headers,
    body: &Body,
    args: &FlowsShowArgs,
) -> Result<BodyView, CommandError> {
    let side = part_word(kind);
    let content_type = headers.get(b"content-type").map(lossy);
    let capture = body.completeness.as_str().to_owned();
    let mut info = BodyInfo {
        kind: "unknown".to_owned(),
        content_type,
        captured: body.captured_len,
        observed: body.observed_len,
        shown: 0,
        capture,
        decoding: "as-stored".to_owned(),
        whole: false,
        binary: false,
        omitted: None,
        rest: None,
    };
    let mut advice = capture_advice(id, side, body);
    let max = usize::try_from(args.max_body).unwrap_or(MAX_BODY_READ);
    // bn-1ti: `--offset` reads a window of a long body.
    let Some(mut got) = reader
        .read_body_at(
            id,
            kind,
            BodyRead {
                decode: !args.stored,
                max_bytes: max,
            },
            args.offset,
        )
        .map_err(query_error)?
    else {
        info.omitted = Some("the body is not in the store".to_owned());
        return Ok(BodyView {
            text: None,
            base64: None,
            info,
            advice,
        });
    };
    as_the_flow_saw_it(&mut got, body, args.offset);
    info.decoding = decoding_text(&got.decoding);
    let verdict = sniff::sniff_message(headers, &got.bytes);
    verdict.kind.name().clone_into(&mut info.kind);
    let empty = got.bytes.is_empty();
    info.binary = !empty && !verdict.kind.is_text();
    let mut text = None;
    let mut base64 = None;
    let mut included = true;
    if args.base64 {
        // bn-1ti: every body as bytes, for a byte view.
        base64 = Some(STANDARD.encode(&got.bytes));
    } else if info.binary {
        if args.binary {
            base64 = Some(STANDARD.encode(&got.bytes));
        } else {
            included = false;
            let rest = CommandLine::with_classed(
                "teapot flows show {} --part {} --binary --json",
                &[(ArgClass::Filter, &id), (ArgClass::Filter, &side)],
            );
            info.omitted = Some(format!(
                "binary ({}) body: left out of text; --binary includes it as base64",
                info.kind
            ));
            advice.push(
                Advice::new(
                    AdviceLevel::Info,
                    "body-binary",
                    format!(
                        "flow {id}: the {side} body is binary ({}, {} bytes) and is not shown",
                        info.kind, got.stored_len
                    ),
                )
                .with_command(rest.clone()),
            );
            info.rest = Some(rest);
        }
    } else {
        // Text: in its charset, without a byte order mark. A charset
        // decode can only grow by a bounded factor.
        let limit = got.bytes.len().saturating_mul(3).saturating_add(4);
        let decoded = verdict
            .text(&got.bytes, limit)
            .map_or_else(|| lossy(&got.bytes), |t| t.text);
        text = Some(decoded);
    }
    if included {
        info.shown = got.bytes.len() as u64;
    }
    info.whole =
        included && !got.cut && args.offset == 0 && body.completeness == Completeness::Complete;
    if included && got.cut {
        let (rest, warning) = cut_advice(id, side, args, &got, &info.decoding);
        advice.push(warning);
        info.rest = Some(rest);
    }
    Ok(BodyView {
        text,
        base64,
        info,
        advice,
    })
}

/// bn-3ior: whether a request is expected to carry a body: its framing
/// headers say so (`Content-Length` above 0, or `Transfer-Encoding`), or,
/// with neither, its method is one that sends one (`POST`, `PUT`, `PATCH`).
/// An ordinary `GET` is not, so the missing body is no finding.
fn request_body_expected(request: &Request) -> bool {
    if request.announces_body() {
        return true;
    }
    if request.headers.contains(b"content-length") {
        return false;
    }
    request.line.as_ref().is_some_and(|l| {
        [&b"POST"[..], b"PUT", b"PATCH"]
            .iter()
            .any(|m| l.method.as_bytes().eq_ignore_ascii_case(m))
    })
}

/// What `flows show` says about a message with no captured body: an info
/// that says `captured` is 0 and why, so the absence is stated, not silent.
/// A request that expects no body (bn-3ior) gets the same info with no
/// advice: an ordinary `GET` has nothing to report.
fn absent_body(flow: &Flow, id: FlowId, kind: MessageKind) -> BodyView {
    let side = part_word(kind);
    let response = side == "response";
    let state = flow.state.as_str();
    // bn-16iwi: a request with a body teapot does not hold is not one
    // without a body.
    let request = match kind {
        MessageKind::RequestSent => flow.request_sent.as_ref().unwrap_or(&flow.request),
        _ => &flow.request,
    };
    let capture = match crate::replay::check_body(flow, request) {
        Err(crate::replay::SendError::BodyNotKnown(gap)) if !response => match gap {
            crate::replay::BodyGap::Open => "partial",
            crate::replay::BodyGap::Lost => "interrupted",
            crate::replay::BodyGap::NotStored => "missing",
        },
        _ => "none",
    };
    let why = if flow.state == FlowState::Passthrough {
        format!(
            "state {state}: the connection was relayed as a tunnel without interception, so only its summary was recorded"
        )
    } else if let Some(code) = flow.error.as_deref().and_then(refused_code) {
        format!(
            "state {state}: teapot refused to send this flow ({code}), so nothing was exchanged"
        )
    } else if response && flow.response.is_none() {
        let cause = flow.error.as_deref().map_or_else(
            || "it had not finished or got no reply".to_owned(),
            |e| format!("error: {}", teapot_core::redact::cut_for_message(e, 120)),
        );
        format!("state {state}: no response was received ({cause})")
    } else if response
        && let Some(status) = flow.response.as_ref().and_then(Response::status)
        && (status == 204 || status == 304 || status < 200)
    {
        format!("state {state}: a {status} response has no body")
    } else if response
        && flow
            .request
            .line
            .as_ref()
            .is_some_and(|l| l.method.as_bytes().eq_ignore_ascii_case(b"HEAD"))
    {
        format!("state {state}: the response to a HEAD request has no body")
    } else if capture == "missing" {
        format!("state {state}: the head announces a body, and it is not stored")
    } else {
        format!("state {state}: the {side} carried no body bytes")
    };
    let message = format!("flow {id}: no {side} body captured ({why})");
    let expected = response || request_body_expected(&flow.request);
    BodyView {
        text: None,
        base64: None,
        info: BodyInfo {
            kind: "none".to_owned(),
            content_type: None,
            captured: 0,
            observed: None,
            shown: 0,
            capture: capture.to_owned(),
            decoding: "as-stored".to_owned(),
            whole: false,
            binary: false,
            omitted: Some(if expected {
                format!("no body captured ({why})")
            } else {
                "the request has no body".to_owned()
            }),
            rest: None,
        },
        advice: if expected {
            vec![Advice::new(AdviceLevel::Info, "no-body", message)]
        } else {
            Vec::new()
        },
    }
}

/// The advice on a flow whose outcome is unknown, in one line.
///
/// bn-32pm: the server may have acted; look at the target first; the
/// command that sends it again. `flows show` of such a flow and the
/// `outcome-unknown` errors of `requests send` and `flows replay` carry it.
#[must_use]
pub fn outcome_unknown_advice(flow: u64) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "outcome-unknown",
        format!(
            "flow {flow}'s outcome is unknown: the server may have acted on it; look at the \
             target before sending it again"
        ),
    )
    .with_command(CommandLine::with_ids("teapot flows replay {}", &[&flow]))
}

/// bn-32pm: [`outcome_unknown_advice`] for a flow whose outcome is unknown
/// and that was not sent again (one that was says so by its `retried_as`
/// link).
fn not_sent_again(detail: &FlowDetail) -> Option<Advice> {
    let unknown = detail
        .tags
        .iter()
        .any(|t| t == crate::replay::OUTCOME_UNKNOWN_TAG);
    (unknown && detail.retried_as.is_none()).then(|| outcome_unknown_advice(detail.id))
}

/// bn-jo96: the job's one resend of `id`'s unknown outcome, by its link.
fn with_retry_link(
    reader: &FlowReader,
    id: FlowId,
    mut detail: FlowDetail,
) -> Result<FlowDetail, CommandError> {
    let tag = crate::sessions::sender::RETRY_UNKNOWN_TAG;
    detail.retried_as = reader
        .child_tagged(id, tag)
        .map_err(query_error)?
        .map(|f| f.0);
    detail.sent_again = detail
        .retried_as
        .map(|r| format!("sent again as flow {r} ({tag})"));
    Ok(detail)
}

/// The summary part of `flows show`, with no heads or bodies yet.
fn summary_detail(flow: &Flow, id: FlowId, selector: Selector) -> FlowDetail {
    FlowDetail {
        id: id.0,
        selector: (!matches!(selector, Selector::Id(_))).then(|| selector.to_string()),
        state: flow.state.as_str().to_owned(),
        origin: flow.origin.as_str().to_owned(),
        http_version: flow.request_http_version(),
        h2_stream: flow.h2_stream,
        parent: flow.parent.map(|p| p.0),
        retried_as: None,
        sent_again: None,
        method: flow
            .request
            .line
            .as_ref()
            .map(|l| lossy(l.method.as_bytes())),
        url: url_of(flow),
        status: flow
            .response
            .as_ref()
            .and_then(|r| r.line.as_ref())
            .map(|l| l.status),
        reason: flow
            .response
            .as_ref()
            .and_then(|r| r.line.as_ref())
            .map(|l| lossy(l.reason.as_bytes()))
            .or_else(|| flow.error.as_deref().and_then(refused_code)),
        refused: flow.error.as_deref().and_then(refused_code),
        started_at: rfc3339(flow.request.timing.start),
        time_ms: duration_ms(flow),
        error: flow.error.clone(),
        tags: flow.annotations.tags.iter().cloned().collect(),
        note: flow.annotations.note.clone(),
        websocket_messages: flow.websocket.as_ref().map(|m| m.len() as u64),
        request_head: None,
        request_body: None,
        request_body_base64: None,
        request_body_info: None,
        response_head: None,
        response_body: None,
        response_body_base64: None,
        response_body_info: None,
        response_representation: flow
            .response
            .as_ref()
            .map_or(ResponseRepresentation::Unknown, |_| {
                flow.connection.response_representation()
            }),
        provenance: Some(flow.provenance.as_str().to_owned()),
        request_sent_head: None,
        request_sent_representation: None,
        request_sent_body: None,
        request_sent_body_base64: None,
        request_sent_body_info: None,
        response_sent_head: None,
        response_sent_body: None,
        response_sent_body_base64: None,
        response_sent_body_info: None,
        login: None,
        jwts: Vec::new(),
        refused_jwts: Vec::new(),
    }
}

/// bn-drg4: the JWTs in the request and response headers of `flow`, decoded
/// from the stored heads, with one `jwt` advice line each for the text form.
/// bn-1yzh: then the tokens the shared reader refuses, each with its
/// reason and a warning line, never dropped. bn-1d8ix: found by the search
/// the token commands use (`codec_text::jwt::find_in_headers`), behind an
/// encoding too, with a warning when it stopped at a bound.
fn header_jwts(
    flow: &Flow,
    want_request: bool,
    want_response: bool,
    advice: &mut Vec<Advice>,
) -> (Vec<HeaderJwt>, Vec<RefusedJwt>) {
    let started = flow.request.timing.start.unix_timestamp();
    let mut found = Vec::new();
    let mut cut = false;
    let mut add = |(listed, was_cut): (Vec<codec_text::jwt::FoundJwt>, bool)| {
        found.extend(listed);
        cut |= was_cut;
    };
    if want_request {
        add(codec_text::jwt::find_in_headers(
            &flow.request.headers,
            "request",
        ));
    }
    if want_response && let Some(response) = &flow.response {
        add(codec_text::jwt::find_in_headers(
            &response.headers,
            "response",
        ));
    }
    if cut {
        // bn-1d8ix: the listing stopped at a bound; say so, never drop it.
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "jwt-search-cut",
            format!(
                "the header JWT listing stopped at a bound (more than {} tokens in a message, a header value over {} KiB, or more decoding than the search allows), so a token may not be listed",
                codec_text::jwt::MAX_FOUND,
                codec_text::jwt::MAX_VALUE >> 10
            ),
        ));
    }
    let mut out = Vec::with_capacity(found.len());
    let mut refused = Vec::new();
    for f in found {
        let t = match &f.token {
            Ok(t) => t,
            Err(refusal) => {
                advice.push(Advice::new(
                    AdviceLevel::Warn,
                    "jwt-refused",
                    format!(
                        "{}: JWT not decoded: {refusal} ({}); no value of it is shown",
                        f.at,
                        refusal.reason()
                    ),
                ));
                refused.push(RefusedJwt {
                    at: f.at,
                    reason: refusal.kind().to_owned(),
                    message: refusal.to_string(),
                });
                continue;
            }
        };
        let expired = t.exp().map(|exp| exp < started);
        let summary = JwtSummary {
            alg: t.alg().map(str::to_owned),
            typ: t.typ().map(str::to_owned),
            exp: t.exp(),
            expires_at: t.time("exp"),
            issued_at: t.time("iat"),
            not_before: t.time("nbf"),
            signature_bytes: t.signature_len,
            verified: false,
        };
        let compact = |m: &serde_json::Map<String, serde_json::Value>| {
            serde_json::to_string(m).unwrap_or_default()
        };
        let expiry = match (&summary.expires_at, expired) {
            (Some(at), Some(true)) => format!("; expires {at} (expired when sent)"),
            (Some(at), _) => format!("; expires {at}"),
            _ => String::new(),
        };
        advice.push(Advice::new(
            AdviceLevel::Info,
            "jwt",
            format!(
                "{}: JWT, decoded and not verified (signature {} bytes, not checked); header {}; claims {}{expiry}",
                f.at,
                t.signature_len,
                compact(&t.header),
                compact(&t.payload),
            ),
        ));
        out.push(HeaderJwt {
            at: f.at,
            header: serde_json::Value::Object(t.header.clone()),
            claims: serde_json::Value::Object(t.payload.clone()),
            summary,
            expired_when_sent: expired,
            note: "decoded only; the signature was not checked, so no claim is trusted".to_owned(),
        });
    }
    (out, refused)
}

/// The warning for a head shown in part.
fn head_cut_advice(id: FlowId) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "head-cut",
        format!("flow {id}: a header value or head is too long to show whole"),
    )
    .with_command(CommandLine::with_ids(
        "teapot flows export {} --as raw --output /tmp/flow-{}.http",
        &[&id, &id],
    ))
}

/// `--max-body` within 1 to [`MAX_SHOW_BODY`].
fn check_max_body(args: &FlowsShowArgs) -> Result<(), CommandError> {
    if args.max_body == 0 || args.max_body > MAX_SHOW_BODY {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--max-body must be 1 to {MAX_SHOW_BODY}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot flows show {} --max-body {}",
            &[
                (ArgClass::Filter, &args.flow),
                (ArgClass::Filter, &DEFAULT_MAX_BODY),
            ],
        )));
    }
    Ok(())
}

/// The sent forms `flows show` adds (bn-2un). An alternate transport's
/// request is the logical checked form, not a claim about physical bytes.
/// Each part is included only where it differs from what was received. Adds
/// to `advice`; returns whether a head was cut.
fn sent_forms(
    reader: &FlowReader,
    flow: &Flow,
    id: FlowId,
    args: &FlowsShowArgs,
    detail: &mut FlowDetail,
    advice: &mut Vec<Advice>,
) -> Result<bool, CommandError> {
    let heads = matches!(
        args.part,
        Part::All | Part::Request | Part::Response | Part::Headers
    );
    let bodies = matches!(
        args.part,
        Part::All | Part::Request | Part::Response | Part::Body
    );
    let want_request = !matches!(args.part, Part::Response);
    let want_response = !matches!(args.part, Part::Request);
    let mut head_cut = false;
    if want_request && let Some(sent) = &flow.request_sent {
        detail.request_sent_representation = Some(if flow.connection.upstream_request_rebuilt {
            RequestRepresentation::LogicalChecked
        } else {
            RequestRepresentation::PhysicalUpstream
        });
        if heads {
            let head = request_head_text(
                flow,
                request_first_line(sent),
                &sent.headers,
                true,
                &mut head_cut,
            );
            if detail.request_head.as_ref() != Some(&head) {
                detail.request_sent_head = Some(head);
            }
        }
        // Missing capture is not proof of removal, even on a final flow.
        if bodies && sent.body.is_none() && flow.request.body.is_some() {
            let mut info = absent_body(flow, id, MessageKind::RequestSent).info;
            "unknown".clone_into(&mut info.kind);
            info.omitted = Some("sent body unavailable: capture did not record it".to_owned());
            detail.request_sent_body_info = Some(info);
        }
        if bodies
            && let Some(body) = &sent.body
            && !same_body(flow.request.body.as_ref(), body)
        {
            let v = body_view(
                reader,
                id,
                MessageKind::RequestSent,
                &sent.headers,
                body,
                args,
            )?;
            detail.request_sent_body = v.text;
            detail.request_sent_body_base64 = v.base64;
            detail.request_sent_body_info = Some(v.info);
            advice.extend(v.advice);
        }
    }
    if want_response
        && let Some(sent) = &flow.response_sent
        && let Some(received) = &flow.response
    {
        if heads {
            let first = response_first_line(sent);
            let head = head_text(first, &sent.headers, &mut head_cut);
            let mut ignored = false;
            let got = head_text(
                response_first_line(received),
                &received.headers,
                &mut ignored,
            );
            if got != head {
                detail.response_sent_head = Some(head);
            }
        }
        if bodies
            && let Some(body) = &sent.body
            && !same_body(received.body.as_ref(), body)
        {
            let v = body_view(
                reader,
                id,
                MessageKind::ResponseSent,
                &sent.headers,
                body,
                args,
            )?;
            detail.response_sent_body = v.text;
            detail.response_sent_body_base64 = v.base64;
            detail.response_sent_body_info = Some(v.info);
            advice.extend(v.advice);
        }
    }
    Ok(head_cut)
}

/// Whether teapot's form of a body (`sent`) is the one it received: the
/// same stored bytes, or (bn-2xer) a body still arriving. A streamed body is
/// written to both forms from the same bytes, but each form's pieces are
/// committed on their own, so a live read can find one a piece ahead of the
/// other (or already stored whole): a prefix of the other, never a change.
fn same_body(received: Option<&Body>, sent: &Body) -> bool {
    let Some(received) = received else {
        return false;
    };
    if received.content == sent.content {
        return true;
    }
    let live = |b: &Body| b.completeness == Completeness::Partial;
    if !live(received) && !live(sent) {
        return false;
    }
    match (&received.content, &sent.content) {
        (BodyRef::Bytes(a), BodyRef::Bytes(b)) => {
            let (a, b) = (a.as_bytes(), b.as_bytes());
            a.starts_with(b) || b.starts_with(a)
        }
        // One form already stored whole, the other still in pieces: the
        // same stream, a commit apart.
        _ => true,
    }
}

/// Says which body is which when teapot changed a message, so the client's
/// is not read as the one sent (bn-3akz), and what to do before sending
/// again a flow whose outcome is unknown (bn-32pm).
fn changed_advice(flow: &Flow, detail: &FlowDetail, id: FlowId, advice: &mut Vec<Advice>) {
    advice.extend(not_sent_again(detail));
    if let Some(tls) = &flow.connection.server_tls
        && let Verification::Failed {
            reason,
            overridden: true,
        } = &tls.verification
    {
        advice.push(Advice::new(
            AdviceLevel::Warn,
            "upstream-tls-verification-overridden",
            format!(
                "flow {id}: upstream certificate verification failed and was overridden ({reason})"
            ),
        ));
    }
    match detail.response_representation {
        ResponseRepresentation::ParsedRebuilt => advice.push(Advice::new(
            AdviceLevel::Warn,
            "response-parsed-rebuilt",
            format!(
                "flow {id}: `response_head` and `response_body` are a parsed/rebuilt logical response; the alternate transport did not expose the physical origin response"
            ),
        )),
        ResponseRepresentation::Unknown
            if detail.response_head.is_some() || detail.response_body_info.is_some() =>
        {
            advice.push(Advice::new(
                AdviceLevel::Warn,
                "response-representation-unknown",
                format!(
                    "flow {id}: whether `response_head` and `response_body` are physical origin evidence is unknown"
                ),
            ));
        }
        ResponseRepresentation::Unknown
        | ResponseRepresentation::PhysicalUpstream
        | ResponseRepresentation::ClientSent => {}
    }
    if detail.request_sent_body_info.is_some() || detail.request_sent_head.is_some() {
        let change = if flow.provenance == Provenance::Relayed {
            "Teapot relayed the request with HTTP forwarding changes"
        } else if super::flows_diff::is_edited(flow) {
            "Teapot recorded a request edit"
        } else {
            "the sent request differs from the received request"
        };
        let sent = match detail.request_sent_representation {
            Some(RequestRepresentation::PhysicalUpstream) => {
                "physical upstream bytes captured from the connection"
            }
            Some(RequestRepresentation::LogicalChecked) => {
                "the logical checked request; its physical upstream representation is unavailable"
            }
            _ => "a captured sent form; its physical upstream representation is unknown",
        };
        advice.push(Advice::new(
            AdviceLevel::Info,
            "request-changed",
            format!(
                "flow {id}: {change}. `request_sent_head` and `request_sent_body` are {sent} (when they differ), `request_head` and `request_body` are the client-received form"
            ),
        ));
    }
    if detail.response_sent_body_info.is_some() || detail.response_sent_head.is_some() {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "response-changed",
            format!(
                "flow {id}: the response sent to the client differs from the captured upstream response. `response_sent_head` and `response_sent_body` are what the client received (when they differ), `response_head` and `response_body` are the captured upstream form qualified by `response_representation`"
            ),
        ));
    }
}

// bn-3o32: the command lines are typed `CommandLine`s, which takes lines.
#[allow(clippy::too_many_lines)]
fn show(
    ctx: &impl ProjectCtx,
    written: &Written,
    args: &FlowsShowArgs,
    cache: Option<&Arc<DecodedBodyCache>>,
) -> Result<Reply<FlowDetail>, CommandError> {
    check_max_body(args)?;
    let selector: Selector = args.flow.parse().map_err(|e| selector_error(&e, "show"))?;
    let reader = open_reader(ctx)?.with_decoded_body_cache(cache.cloned());
    let shown = |e: &SelectorError| selector_error(e, "show");
    let id = written.resolve(&reader, selector).map_err(|e| shown(&e))?;
    let flow = reader
        .get(id)
        .map_err(query_error)?
        .ok_or_else(|| shown(&SelectorError::NoSuchFlow(id)))?;
    let heads = matches!(
        args.part,
        Part::All | Part::Request | Part::Response | Part::Headers
    );
    let bodies = matches!(
        args.part,
        Part::All | Part::Request | Part::Response | Part::Body
    );
    let want_request = !matches!(args.part, Part::Response);
    let want_response = !matches!(args.part, Part::Request);

    let mut detail = with_retry_link(&reader, id, summary_detail(&flow, id, selector))?;
    let mut advice = super::sessions_capture::login_seen(&reader, &flow, &mut detail); // bn-17hn
    let mut head_cut = false;
    if want_request && heads {
        detail.request_head = Some(recorded_request_head(&flow, &mut head_cut));
    }
    if want_request && bodies {
        let v = match &flow.request.body {
            Some(body) => body_view(
                &reader,
                id,
                MessageKind::Request,
                &flow.request.headers,
                body,
                args,
            )?,
            None => absent_body(&flow, id, MessageKind::Request),
        };
        detail.request_body = v.text;
        detail.request_body_base64 = v.base64;
        detail.request_body_info = Some(v.info);
        advice.extend(v.advice);
    }
    if heads {
        (detail.jwts, detail.refused_jwts) =
            header_jwts(&flow, want_request, want_response, &mut advice);
    }
    // bn-2un: what went upstream (or back to the client), where it differs.
    head_cut |= sent_forms(&reader, &flow, id, args, &mut detail, &mut advice)?;
    changed_advice(&flow, &detail, id, &mut advice);
    if let Some(response) = &flow.response {
        if want_response && heads {
            detail.response_head = Some(head_text(
                response_first_line(response),
                &response.headers,
                &mut head_cut,
            ));
        }
        if want_response && bodies {
            let v = match &response.body {
                Some(body) => body_view(
                    &reader,
                    id,
                    MessageKind::Response,
                    &response.headers,
                    body,
                    args,
                )?,
                None => absent_body(&flow, id, MessageKind::Response),
            };
            detail.response_body = v.text;
            detail.response_body_base64 = v.base64;
            detail.response_body_info = Some(v.info);
            advice.extend(v.advice);
        }
    } else if want_response {
        advice.push(Advice::new(
            AdviceLevel::Info,
            "no-response",
            format!("flow {id} has no response ({})", flow.state),
        ));
        if bodies {
            let v = absent_body(&flow, id, MessageKind::Response);
            detail.response_body_info = Some(v.info);
            advice.extend(v.advice);
        }
    }
    if head_cut {
        advice.push(head_cut_advice(id));
    }
    let mut reply = Reply::new(detail);
    if !matches!(selector, Selector::Id(_)) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "resolved",
            format!("{selector} is flow {id}"),
        ));
    }
    for a in advice {
        reply = reply.advise(a);
    }
    // bn-3akz: the next step is the redacted export; curl keeps credentials.
    Ok(reply.next(CommandLine::with_ids(
        "teapot flows export {} --as har",
        &[&id],
    )))
}

// ---- export ---------------------------------------------------------------------

/// A path argument: relative to the caller's directory offline; a running
/// engine (whose working directory is not the caller's) takes absolute paths
/// only.
fn output_path(ctx: &impl ProjectCtx, arg: &str) -> Result<PathBuf, CommandError> {
    let path = Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!(
                "`{}` is relative, and the engine runs in another directory",
                teapot_api::registry::clipped_for_record(arg, 256)
            ),
        )
        .with_fix("teapot flows export <flow> --output /absolute/path"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

fn export_error(error: &ExportError) -> CommandError {
    match error {
        ExportError::NoFlows => CommandError::usage("nothing-to-export", error.to_string())
            .with_fix("teapot flows list"),
        ExportError::OneFlowOnly(_) => CommandError::usage("one-flow-only", error.to_string())
            .with_fix("teapot flows export @last --as raw"),
        ExportError::NoSuchPart { flow, .. } => {
            CommandError::usage("no-such-part", error.to_string()).with_fix(CommandLine::with_ids(
                "teapot flows show {} --part headers",
                &[&flow],
            ))
        }
        _ => CommandError::system("export-failed", error.to_string()),
    }
}

/// The flows `flows export` names: selectors when every word is one,
/// otherwise a filter (newest first, at most `limit`).
fn export_ids(
    reader: &FlowReader,
    written: &Written,
    args: &FlowsExportArgs,
    reply_advice: &mut Vec<Advice>,
) -> Result<Vec<FlowId>, CommandError> {
    if args.all && !args.flows.is_empty() {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "--all exports every flow; it does not combine with flow IDs or a filter",
        )
        .with_fix("teapot flows export --all"));
    }
    let selectors: Option<Vec<Selector>> = args
        .flows
        .iter()
        .map(|w| w.parse::<Selector>().ok())
        .collect();
    match selectors {
        Some(selectors) if !selectors.is_empty() => {
            let mut ids = Vec::with_capacity(selectors.len());
            for s in selectors {
                let id = written
                    .resolve(reader, s)
                    .map_err(|e| selector_error(&e, "export"))?;
                if !matches!(s, Selector::Id(_)) {
                    reply_advice.push(Advice::new(
                        AdviceLevel::Info,
                        "resolved",
                        format!("{s} is flow {id}"),
                    ));
                }
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            if ids.len() > MAX_EXPORT_LIMIT as usize {
                return Err(CommandError::usage(
                    "too-many-flows",
                    format!("at most {MAX_EXPORT_LIMIT} flows per export"),
                ));
            }
            Ok(ids)
        }
        _ => {
            if args.flows.is_empty() && !args.all {
                return Err(CommandError::usage(
                    "nothing-to-export",
                    "name the flows to export: IDs, @last, @-n, a filter, or --all for every flow",
                )
                .with_fix("teapot flows export --all"));
            }
            let filter = parse_filter(&args.flows, "export")?;
            let page = reader
                .list(
                    &filter,
                    &ListOptions {
                        limit: args.limit as usize,
                        ..ListOptions::default()
                    },
                )
                .map_err(query_error)?;
            if page.scan.stopped.is_some() || page.next.is_some() {
                reply_advice.push(Advice::new(
                    AdviceLevel::Warn,
                    "export-partial",
                    format!(
                        "more flows may match than the {} exported (--limit, or the check stopped)",
                        page.flows.len()
                    ),
                ));
            }
            if page.flows.is_empty() {
                return Err(CommandError::usage(
                    "no-flow-matches",
                    "no flow matches the filter, so there is nothing to export",
                )
                .with_fix("teapot flows list"));
            }
            Ok(page.flows.iter().map(|s| s.id).collect())
        }
    }
}

/// How many times the redaction mask appears in `bytes`.
fn count_masks(bytes: &[u8]) -> usize {
    let mask = teapot_store::export::redact::MASK;
    bytes.windows(mask.len()).filter(|w| *w == mask).count()
}

/// Writes the export to `path` (mode 0600), or puts it in the result.
fn deliver(
    format: export::Format,
    ids: &[FlowId],
    redacted: bool,
    bytes: Vec<u8>,
    path: Option<PathBuf>,
    advice: &mut Vec<Advice>,
) -> Result<ExportResult, CommandError> {
    let mut result = ExportResult {
        format: format.as_str().to_owned(),
        flows: ids.iter().map(|id| id.0).collect(),
        redacted,
        bytes: bytes.len() as u64,
        path: None,
        mode: None,
        content: None,
        content_base64: None,
    };
    if let Some(path) = path {
        write_private_file(&path, &bytes).map_err(|e| {
            CommandError::system(
                "export-write-failed",
                format!("cannot write {}: {e}", path.display()),
            )
        })?;
        result.path = Some(path.display().to_string());
        result.mode = Some("0600".to_owned());
    } else {
        match String::from_utf8(bytes) {
            Ok(text) => result.content = Some(text),
            Err(e) => {
                result.content_base64 = Some(STANDARD.encode(e.as_bytes()));
                advice.push(
                    Advice::new(
                        AdviceLevel::Info,
                        "binary-export",
                        "the export is not text, so it is given as base64; write the bytes to a file with --output",
                    )
                    .with_command(CommandLine::with_classed("teapot flows export {} --as {} --output /tmp/export.bin", &[(ArgClass::Filter, &result.flows.first().copied().unwrap_or_default()), (ArgClass::Filter, &format.as_str())])),
                );
            }
        }
    }
    Ok(result)
}

fn export_flows(
    ctx: &impl ProjectCtx,
    written: &Written,
    args: &FlowsExportArgs,
) -> Result<Reply<ExportResult>, CommandError> {
    if args.limit == 0 || args.limit > MAX_EXPORT_LIMIT {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!("--limit must be 1 to {MAX_EXPORT_LIMIT}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot flows export --limit {}",
            &[(ArgClass::Filter, &DEFAULT_EXPORT_LIMIT)],
        )));
    }
    let path = args
        .output
        .as_deref()
        .map(|p| output_path(ctx, p))
        .transpose()?;
    let reader = open_reader(ctx)?;
    let mut advice = Vec::new();
    let ids = export_ids(&reader, written, args, &mut advice)?;
    let format = match args.format {
        ExportFormat::Har => export::Format::Har,
        ExportFormat::Curl => export::Format::Curl,
        ExportFormat::Httpie => export::Format::Httpie,
        ExportFormat::Raw => export::Format::Raw,
    };
    if format == export::Format::Raw && ids.len() > 1 {
        return Err(export_error(&ExportError::OneFlowOnly(format)));
    }
    let mut flows = Vec::with_capacity(ids.len());
    for id in &ids {
        let flow = reader
            .get(*id)
            .map_err(query_error)?
            .ok_or_else(|| selector_error(&SelectorError::NoSuchFlow(*id), "export"))?;
        let bodies = export::load_bodies(&reader, &flow).map_err(query_error)?;
        flows.push((flow, bodies));
    }
    let items: Vec<ExportItem<'_>> = flows
        .iter()
        .map(|(flow, bodies)| ExportItem { flow, bodies })
        .collect();
    let mut options = ExportOptions::for_format(format);
    if args.no_redact {
        options = options.no_redact();
    }
    if args.omit_bodies {
        options.har_bodies = BodyPolicy::Omit;
    }
    options.raw_part = match args.part {
        ExportPart::Request => RawPart::Best,
        ExportPart::RequestReceived => RawPart::Request,
        ExportPart::Response => RawPart::Response,
        ExportPart::ResponseSent => RawPart::ResponseSent,
    };
    let redacted = items.iter().any(|item| options.redacts(item.flow));
    let rendered = export::render(format, &items, &options).map_err(|e| export_error(&e))?;
    if redacted {
        let masked = count_masks(&rendered.bytes);
        advice.push(Advice::new(
            AdviceLevel::Info,
            "redacted",
            format!(
                "redacted: {masked} value(s) in the {} export of {} flow(s) are masked as [REDACTED] (the same value can be masked more than once); --no-redact keeps ordinary captured credentials, but clearance-bound identity stays masked",
                format.as_str(),
                ids.len()
            ),
        ));
    }
    if let Some(notice) = format.completeness_notice(redacted) {
        // The notice is written for a stderr line of its own ("note: ...");
        // advice already carries its level.
        let notice = notice.strip_prefix("note: ").unwrap_or(notice);
        advice.push(Advice::new(AdviceLevel::Warn, "not-redacted", notice));
    }
    for note in &rendered.notes {
        advice.push(Advice::new(AdviceLevel::Warn, "export-note", note.clone()));
    }
    let result = deliver(format, &ids, redacted, rendered.bytes, path, &mut advice)?;
    let mut reply = Reply::new(result);
    for a in advice {
        reply = reply.advise(a);
    }
    Ok(reply)
}

// ---- tail -----------------------------------------------------------------------

/// The filter's view of a stored flow: bodies are read from the store when a
/// term asks for one, the way the store's own residual check reads them.
struct StoredBodies<'a> {
    reader: &'a FlowReader,
    /// Per side: `None` until read.
    cache: RefCell<[Option<Stored>; 2]>,
}

/// What a stored body gave the matcher.
#[derive(Clone)]
enum Stored {
    Unavailable,
    Binary,
    Text(String),
}

impl FlowContext for StoredBodies<'_> {
    fn body_text<'b>(&'b self, flow: &'b Flow, side: BodySide, max: usize) -> BodyText<'b> {
        let (body, headers, kind) = match side {
            BodySide::Request => (
                flow.request.body.as_ref(),
                &flow.request.headers,
                MessageKind::Request,
            ),
            BodySide::Response => match &flow.response {
                Some(r) => (r.body.as_ref(), &r.headers, MessageKind::Response),
                None => return BodyText::Absent,
            },
        };
        let Some(body) = body else {
            return BodyText::Absent;
        };
        if let BodyRef::Bytes(_) = &body.content {
            return inline_body_text(flow, side, max);
        }
        let slot = usize::from(side == BodySide::Response);
        let cached = self.cache.borrow()[slot].clone();
        let stored = cached.unwrap_or_else(|| {
            // A coded body is decoded from all its stored bytes (the read
            // bound); a plain one is read up to `max`.
            let want = if headers.contains(b"content-encoding") {
                MAX_BODY_READ
            } else {
                max.min(MAX_BODY_READ)
            };
            let read = self.reader.read_body(
                flow.id,
                kind,
                BodyRead {
                    decode: false,
                    max_bytes: want,
                },
            );
            let stored = match read {
                Ok(Some(b)) => {
                    let scratch = scratch_flow(side, headers.clone(), b.bytes);
                    match inline_body_text(&scratch, side, max) {
                        BodyText::Text(t) => Stored::Text(t.into_owned()),
                        BodyText::Binary => Stored::Binary,
                        BodyText::Absent | BodyText::Unavailable => Stored::Unavailable,
                    }
                }
                _ => Stored::Unavailable,
            };
            self.cache.borrow_mut()[slot] = Some(stored.clone());
            stored
        });
        match stored {
            Stored::Unavailable => BodyText::Unavailable,
            Stored::Binary => BodyText::Binary,
            Stored::Text(t) => BodyText::Text(Cow::Owned(t)),
        }
    }
}

/// A flow holding one message's headers and body bytes, for
/// [`inline_body_text`].
fn scratch_flow(side: BodySide, headers: Headers, bytes: Vec<u8>) -> Flow {
    // A fixed instant, not a clock read: the scratch flow's timing is never
    // looked at.
    let timing = Timing::starting(time::OffsetDateTime::new_utc(
        time::Date::MIN,
        time::Time::MIDNIGHT,
    ));
    let body = Some(Body::complete_bytes(bytes));
    let mut request = Request {
        line: None,
        headers: Headers::default(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: timing.clone(),
    };
    let response = match side {
        BodySide::Request => {
            request.headers = headers;
            request.body = body;
            None
        }
        BodySide::Response => Some(Response {
            line: None,
            headers,
            body,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing,
        }),
    };
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: None,
        connection: ConnectionFacts::default(),
        request,
        request_sent: None,
        response,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// The state of one `flows tail`: what it filters on, and what it has sent.
struct Tail<'a> {
    reader: FlowReader,
    filter_words: &'a [String],
    matcher: Option<Matcher>,
    scratch: Scratch,
    sent_ids: HashSet<u64>,
    order: VecDeque<u64>,
    /// Flows handed to the sink: what `--max` counts. A slow reader's outbox
    /// may still drop one, so this is never reported as a count sent.
    sent: u64,
    recovered: u64,
    gaps: u64,
    last: Option<u64>,
    max: Option<u64>,
    /// bn-oy72: session offers, for a tail a person or agent reads (not the
    /// TUI's own change feed).
    offers: Option<offer::Scanner>,
}

/// Where `tail` sends its items: the registry's [`Items`], or a test's.
pub(crate) trait TailOut: Send {
    /// Sends one item; false when the receiver has gone.
    fn put(&mut self, item: &TailItem) -> bool;
}

impl TailOut for Items<'_, TailItem> {
    fn put(&mut self, item: &TailItem) -> bool {
        self.send(item).is_ok()
    }
}

/// The `flows list` that carries on after flow `after`, with the
/// filter as the audit log records it.
fn continue_line(filter_words: &[String], after: u64) -> CommandLine {
    teapot_api::registry::call_command::<FlowsList>(&FlowsListArgs {
        filter: filter_words.to_vec(),
        order: Order::Oldest,
        after: Some(after.to_string()),
        ..FlowsListArgs::default()
    })
    .unwrap_or_else(|| CommandLine::fixed("teapot flows list --help"))
}

/// What sending one item did.
enum Sent {
    Ok,
    Max,
    Gone,
}

fn send_tail_gap(items: &mut impl TailOut, gap: TailGap) -> Sent {
    if items.put(&TailItem::Gap(gap)) {
        Sent::Ok
    } else {
        Sent::Gone
    }
}

impl<'a> Tail<'a> {
    fn new(
        reader: FlowReader,
        filter_words: &'a [String],
        filter: &Filter,
        max: Option<u64>,
    ) -> Self {
        Self {
            reader,
            filter_words,
            matcher: filter.root.is_some().then(|| Matcher::new(filter)),
            scratch: Scratch::new(),
            sent_ids: HashSet::new(),
            order: VecDeque::new(),
            sent: 0,
            recovered: 0,
            gaps: 0,
            last: None,
            max,
            offers: None,
        }
    }

    fn remember(&mut self, id: u64) {
        if self.sent_ids.insert(id) {
            self.order.push_back(id);
            if self.order.len() > REMEMBER
                && let Some(old) = self.order.pop_front()
            {
                self.sent_ids.remove(&old);
            }
        }
    }

    /// The row of finished flow `id` when it matches and was not sent yet.
    fn matching_row(&mut self, id: FlowId) -> Result<Option<FlowRow>, CommandError> {
        self.last = Some(self.last.map_or(id.0, |l| l.max(id.0)));
        if self.sent_ids.contains(&id.0) {
            return Ok(None);
        }
        self.stored_row(id, true)
    }

    /// The row of stored flow `id` when it matches the filter (and, with
    /// `finished`, is final).
    fn stored_row(&mut self, id: FlowId, finished: bool) -> Result<Option<FlowRow>, CommandError> {
        let Some(flow) = self.reader.get(id).map_err(query_error)? else {
            return Ok(None);
        };
        if finished && !flow.state.is_final() {
            return Ok(None);
        }
        if let Some(matcher) = &self.matcher {
            let ctx = StoredBodies {
                reader: &self.reader,
                cache: RefCell::new([None, None]),
            };
            if !matcher.matches_with(&mut self.scratch, &flow, &ctx) {
                return Ok(None);
            }
        }
        self.row_for_flow(&flow, id)
    }

    fn row_for_flow(&self, flow: &Flow, id: FlowId) -> Result<Option<FlowRow>, CommandError> {
        let marked = self.reader.flow_in_scope(flow);
        let Some(s) = summary_of(&self.reader, id)? else {
            return Ok(None);
        };
        let mut rows = [row(&s, marked)];
        mark_leads(&self.reader, &mut rows)?;
        mark_graphql(&self.reader, &mut rows);
        let [row] = rows;
        Ok(Some(row))
    }

    fn send(&mut self, id: FlowId, items: &mut impl TailOut) -> Result<Sent, CommandError> {
        if self.max.is_some_and(|m| self.sent >= m) {
            return Ok(Sent::Max);
        }
        let Some(r) = self.matching_row(id)? else {
            return Ok(Sent::Ok);
        };
        let in_scope = r.in_scope == Some(true);
        if !items.put(&TailItem::Flow(Box::new(r))) {
            return Ok(Sent::Gone);
        }
        // bn-oy72: after the row, the offer it raises, once per subject.
        if in_scope
            && let Some(scanner) = self.offers.as_mut()
            && let Ok(Some(flow)) = self.reader.get(id)
            && let Some(found) = scanner.check(&self.reader, &flow)
            && !items.put(&TailItem::Advice(found.advice()))
        {
            return Ok(Sent::Gone);
        }
        self.remember(id.0);
        self.sent += 1;
        Ok(if self.max.is_some_and(|m| self.sent >= m) {
            Sent::Max
        } else {
            Sent::Ok
        })
    }

    /// The finished flows with IDs in `from..=to`, ascending, at most `cap`
    /// (and one more, to tell that there are more).
    fn finished_between(
        &self,
        from: u64,
        to: u64,
        cap: usize,
    ) -> Result<Vec<FlowId>, CommandError> {
        let to_i = i64::try_from(to).unwrap_or(i64::MAX);
        let from_i = i64::try_from(from).unwrap_or(i64::MAX);
        let cap_i = i64::try_from(cap + 1).unwrap_or(i64::MAX);
        let conn = self.reader.connection();
        let mut stmt = conn
            .prepare_cached(
                "SELECT id FROM flows WHERE id >= ?1 AND id <= ?2 \
                 AND state NOT IN ('live', 'intercepted') ORDER BY id LIMIT ?3",
            )
            .map_err(|e| query_error(QueryError::Sqlite(e)))?;
        let ids = stmt
            .query_map((from_i, to_i, cap_i), |r| r.get::<_, i64>(0))
            .map_err(|e| query_error(QueryError::Sqlite(e)))?
            .filter_map(Result::ok)
            .filter_map(FlowId::from_rowid)
            .collect();
        Ok(ids)
    }

    /// The command that lists what a gap missed, and whether recording the
    /// filter changed it.
    fn continue_command(&self, after: u64) -> (Option<CommandLine>, bool) {
        continue_line(self.filter_words, after).runnable()
    }

    /// Sends the finished flows in `from..=to` (at most `cap`); past the cap,
    /// a gap item. Counts them as recovered when `recovering`.
    fn catch_up(
        &mut self,
        from: u64,
        to: u64,
        cap: usize,
        recovering: bool,
        missed: u64,
        items: &mut impl TailOut,
    ) -> Result<Sent, CommandError> {
        let ids = self.finished_between(from, to, cap)?;
        let more = ids.len() > cap;
        for id in ids.iter().take(cap) {
            if recovering && !self.sent_ids.contains(&id.0) {
                self.recovered += 1;
            }
            match self.send(*id, items)? {
                Sent::Ok => {}
                other => return Ok(other),
            }
        }
        if more {
            let after = ids.get(cap - 1).map_or(from, |id| id.0);
            self.gaps += 1;
            let (command, command_redacted) = self.continue_command(after);
            let gap = TailGap {
                missed,
                first: Some(after + 1),
                last: (to != u64::MAX).then_some(to),
                command,
                command_redacted,
            };
            if !items.put(&TailItem::Gap(gap)) {
                return Ok(Sent::Gone);
            }
        }
        Ok(Sent::Ok)
    }

    /// A bus gap: re-read its flows, or report it.
    fn gap(
        &mut self,
        gap: &Gap,
        recover: bool,
        items: &mut impl TailOut,
    ) -> Result<Sent, CommandError> {
        let sent = self.gap_flows(gap, recover, items)?;
        if !matches!(sent, Sent::Ok) || !gap.lead_marks {
            return Ok(sent);
        }
        // bn-2nmj: a lead mark may have been dropped, and no flow range
        // says which row it was for: say so, so the reader reads its rows
        // again (the TUI does). A `gap` item with no flow range.
        self.gaps += 1;
        let (command, command_redacted) = self.continue_command(0);
        let item = TailItem::Gap(TailGap {
            missed: gap.missed,
            first: None,
            last: None,
            command,
            command_redacted,
        });
        Ok(if items.put(&item) {
            Sent::Ok
        } else {
            Sent::Gone
        })
    }

    /// The part of [`Self::gap`] about flows: re-read their range, or report
    /// it.
    fn gap_flows(
        &mut self,
        gap: &Gap,
        recover: bool,
        items: &mut impl TailOut,
    ) -> Result<Sent, CommandError> {
        let Some((lo, hi)) = gap.flows else {
            // No stored flow was in it: nothing a client could re-read.
            return Ok(Sent::Ok);
        };
        if recover {
            return self.catch_up(lo.0, hi.0, RECOVER_MAX, true, gap.missed, items);
        }
        self.gaps += 1;
        let (command, command_redacted) = self.continue_command(lo.0.saturating_sub(1));
        let item = TailItem::Gap(TailGap {
            missed: gap.missed,
            first: Some(lo.0),
            last: Some(hi.0),
            command,
            command_redacted,
        });
        Ok(if items.put(&item) {
            Sent::Ok
        } else {
            Sent::Gone
        })
    }

    /// An intercept queue change (`--intercept`): its notice, with the
    /// paused flow's row when it was held, is stored and matches.
    ///
    /// The bus delivers a `Held` event behind the flow's own events, which
    /// wait for their store commit, and the driver records the state
    /// `intercepted` before it hands the flow to the queue; so the row read
    /// here already says `intercepted` (the module docs of
    /// `crate::intercept`). Not counted by `--max`, not remembered: the flow
    /// is sent again as a `flow` item when it finishes.
    fn intercept(
        &mut self,
        event: &InterceptEvent,
        items: &mut impl TailOut,
    ) -> Result<Sent, CommandError> {
        let (change, direction, release) = match event.change {
            InterceptChange::Held(d) => ("held", Some(d.as_str()), None),
            InterceptChange::Released(r) => ("released", None, Some(r.as_str())),
        };
        let row = match (event.change, event.flow) {
            (InterceptChange::Held(_), Some(id)) => self.stored_row(id, false)?,
            _ => None,
        };
        let item = TailItem::Intercept(TailIntercept {
            hold: Some(event.hold.0),
            flow: event.flow.map(|f| f.0),
            change: change.to_owned(),
            direction: direction.map(str::to_owned),
            release: release.map(str::to_owned),
            row: row.map(Box::new),
        });
        Ok(if items.put(&item) {
            Sent::Ok
        } else {
            Sent::Gone
        })
    }

    /// bn-2nmj: the lead mark of `flows` may have changed (a lead was raised
    /// on them, or dismissed or promoted): sends one `lead` item for each
    /// that this tail's reader can hold, with `has_lead` as the store says
    /// now (one statement for the event). A flow this tail sent is held; so
    /// is any stored flow that matches the filter, since the reader may have
    /// it from the snapshot it started with. Items are not rows: `--max`
    /// does not count them.
    fn lead_flows(
        &mut self,
        flows: &[FlowId],
        items: &mut impl TailOut,
    ) -> Result<Sent, CommandError> {
        let marked = teapot_store::leads::flows_with_open_lead(self.reader.connection(), flows)
            .map_err(|e| {
                CommandError::system("store-unreadable", e.to_string())
                    .with_fix("teapot projects verify")
            })?;
        for &id in flows {
            let held = self.sent_ids.contains(&id.0)
                || (self.matcher.is_none() && self.stored(id)?)
                || (self.matcher.is_some() && self.stored_row(id, false)?.is_some());
            if !held {
                continue;
            }
            let item = TailItem::Lead(TailLead {
                flow: id.0,
                has_lead: marked.contains(&id),
            });
            if !items.put(&item) {
                return Ok(Sent::Gone);
            }
        }
        Ok(Sent::Ok)
    }

    /// Whether flow `id` is in the store.
    fn stored(&self, id: FlowId) -> Result<bool, CommandError> {
        Ok(self.reader.get(id).map_err(query_error)?.is_some())
    }

    /// A bus gap with `--intercept`: an intercept event may have been in it,
    /// so the client is told to re-read the queue.
    fn intercept_missed(items: &mut impl TailOut) -> Sent {
        let item = TailItem::Intercept(TailIntercept {
            hold: None,
            flow: None,
            change: "missed".to_owned(),
            direction: None,
            release: None,
            row: None,
        });
        if items.put(&item) {
            Sent::Ok
        } else {
            Sent::Gone
        }
    }

    fn end(&self, ended: &str) -> TailEnd {
        TailEnd {
            recovered: self.recovered,
            gaps: self.gaps,
            ended: ended.to_owned(),
            last: self.last,
        }
    }
}

/// The summary row of flow `id`: the newest row at or below it, with no
/// filter, is it (an index seek).
fn summary_of(reader: &FlowReader, id: FlowId) -> Result<Option<Summary>, CommandError> {
    let next = id.0.saturating_add(1);
    let page = reader
        .list(
            &Filter {
                source: String::new(),
                root: None,
            },
            &ListOptions {
                after: Some(Cursor {
                    key: i64::try_from(next).unwrap_or(i64::MAX),
                    id: FlowId(next),
                }),
                limit: 1,
                ..ListOptions::default()
            },
        )
        .map_err(query_error)?;
    Ok(page.flows.into_iter().next().filter(|s| s.id == id))
}

/// The events `tail` reads: the engine's bus subscription, or a test's.
pub(crate) trait TailSource: Send {
    /// The next item; `None` once the source has ended.
    fn next_item(&mut self) -> impl Future<Output = Option<Item>> + Send;
}

impl TailSource for crate::capture::notify::Subscription {
    fn next_item(&mut self) -> impl Future<Output = Option<Item>> + Send {
        self.recv()
    }
}

fn tail_args(args: &FlowsTailArgs) -> Result<(Filter, Option<u64>), CommandError> {
    check_fields(&args.fields, "tail")?;
    if args.max == Some(0) {
        return Err(
            CommandError::usage(reason::INVALID_ARGUMENTS, "--max must be at least 1")
                .with_fix("teapot flows tail --max 10"),
        );
    }
    let filter = parse_filter(&args.filter, "tail")?;
    let since = match args.since.as_deref() {
        None => None,
        // 0 is before every flow: replay from the first.
        Some("0") => Some(0),
        Some(text) => match text.parse::<Selector>() {
            Ok(Selector::Id(id)) => Some(id.0),
            _ => {
                return Err(CommandError::usage(
                    "invalid-since",
                    format!(
                        "--since takes a flow ID (or 0), not `{}`",
                        teapot_api::registry::clipped_for_record(text, 64)
                    ),
                )
                .with_fix("teapot flows tail --since 412"));
            }
        },
    };
    Ok((filter, since))
}

fn send_changes(items: &mut impl TailOut, seq: u64, ids: &[FlowId], batched: bool) -> Sent {
    let sent = if batched {
        ids.chunks(MAX_CHANGE_BATCH).all(|chunk| {
            items.put(&TailItem::Changes {
                seq,
                flows: chunk.iter().map(|id| id.0).collect(),
            })
        })
    } else {
        ids.iter()
            .all(|id| items.put(&TailItem::Change { seq, flow: id.0 }))
    };
    if sent { Sent::Ok } else { Sent::Gone }
}

/// Runs one `flows tail` over `source` (already subscribed) and the store;
/// `held` are the flows paused when it subscribed (sent with `--intercept`).
pub(crate) async fn run_tail<S: TailSource>(
    source: &mut S,
    reader: FlowReader,
    args: &FlowsTailArgs,
    filter: &Filter,
    since: Option<u64>,
    held: &[InterceptEvent],
    mut items: impl TailOut,
) -> Result<Reply<TailEnd>, CommandError> {
    let mut tail = Tail::new(reader, &args.filter, filter, args.max);
    if !args.watch_changes {
        tail.offers = Some(offer::Scanner::new());
    }
    if let Some(since) = since {
        match tail.catch_up(
            since.saturating_add(1),
            u64::MAX,
            REPLAY_MAX,
            false,
            0,
            &mut items,
        )? {
            Sent::Ok => {}
            Sent::Max => return Ok(finish(&tail, "max-reached")),
            Sent::Gone => return Ok(finish(&tail, "client-gone")),
        }
    }
    if args.intercept {
        for event in held {
            if matches!(tail.intercept(event, &mut items)?, Sent::Gone) {
                return Ok(finish(&tail, "client-gone"));
            }
        }
    }
    loop {
        let Some(item) = source.next_item().await else {
            return Ok(finish(&tail, "engine-stopped"));
        };
        let sent = match item {
            Item::Event(event) => match event.kind {
                EventKind::Flow(_) | EventKind::Engine(EngineEvent::LeadFlows { .. })
                    if args.watch_changes =>
                {
                    Sent::Ok
                }
                EventKind::Engine(EngineEvent::FlowChanged { flows }) if args.watch_changes => {
                    send_changes(&mut items, event.seq, &flows, args.batch_changes)
                }
                EventKind::Engine(EngineEvent::SnapshotFence { token }) if args.watch_changes => {
                    if items.put(&TailItem::Fence {
                        seq: event.seq,
                        token,
                    }) {
                        Sent::Ok
                    } else {
                        Sent::Gone
                    }
                }
                EventKind::Engine(EngineEvent::FlowReset) if args.watch_changes => send_tail_gap(
                    &mut items,
                    TailGap {
                        missed: 1,
                        first: None,
                        last: None,
                        command: None,
                        command_redacted: false,
                    },
                ),
                EventKind::Flow(FlowEvent {
                    flow: FlowRef::Stored(id),
                    transition: FlowTransition::Finished { .. },
                    ..
                }) => tail.send(id, &mut items)?,
                EventKind::Intercept(change) if args.intercept => {
                    tail.intercept(&change, &mut items)?
                }
                // bn-2nmj: a lead mark changed on flows already shown.
                EventKind::Engine(EngineEvent::LeadFlows { flows }) => {
                    tail.lead_flows(&flows, &mut items)?
                }
                _ => Sent::Ok,
            },
            Item::Gap(gap) if args.watch_changes => send_tail_gap(
                &mut items,
                TailGap {
                    missed: gap.missed,
                    first: gap.flows.map(|r| r.0.0),
                    last: gap.flows.map(|r| r.1.0),
                    command: None,
                    command_redacted: false,
                },
            ),
            Item::Gap(gap) => match tail.gap(&gap, args.recover, &mut items)? {
                Sent::Ok if args.intercept => Tail::intercept_missed(&mut items),
                other => other,
            },
        };
        match sent {
            Sent::Ok => {}
            Sent::Max => return Ok(finish(&tail, "max-reached")),
            Sent::Gone => return Ok(finish(&tail, "client-gone")),
        }
    }
}

fn finish(tail: &Tail<'_>, ended: &str) -> Reply<TailEnd> {
    let end = tail.end(ended);
    let next = end
        .last
        .map(|l| CommandLine::with_ids("teapot flows tail --since {}", &[&l]));
    let mut reply = Reply::new(end);
    if tail.gaps > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "tail-gap",
            format!(
                "{} gap(s): some flows were not sent; each gap item names the command that lists them",
                tail.gaps
            ),
        ));
    }
    match next {
        Some(n) => reply.next(n),
        None => reply,
    }
}

async fn tail_engine(
    ctx: &EngineCtx,
    args: FlowsTailArgs,
    items: Items<'_, TailItem>,
) -> Result<Reply<TailEnd>, CommandError> {
    tail_live(
        &ctx.bus,
        ctx.capture.commit_senders(),
        &ctx.project,
        Some(ctx.scope.current()),
        Some(ctx.intercept.queue()),
        args,
        items,
    )
    .await
}

/// `flows tail` against a live bus and the store `writers` fill (none when
/// no writer exists; several while a failed or replaced writer still commits
/// its last batch, bn-hg6e), answering `in:scope` from `scope`.
///
/// It subscribes first, so every flow event published from then on reaches
/// it. A flow that finished just before had its events published to nobody
/// (the bus keeps nothing while it has no subscribers), and its records may
/// still wait for the writer's next batch, so a `--since` replay read at once
/// would not see it either and the tail would never send it (bn-3g23). So
/// the replay waits until everything the writer had accepted when the tail
/// subscribed is committed ([`committed_so_far`], at most one batch window);
/// flows queued after that point are published after the subscription. A
/// flow seen both ways is sent once.
///
/// Without `--since` there is no replay, by design: the tail follows flows
/// that finish after it subscribed, and a flow that finished a moment before
/// is not sent (use `--since` to include it).
///
/// With `--intercept`, the flows `queue` holds once subscribed are sent as
/// `held` notices before the live events (bn-1mdh). A flow paused before
/// the subscription published its event to nobody, and a reader that listed
/// the store before it subscribed did not see it either: it would have no
/// row until it finished. Read after subscribing, every paused flow is in
/// the queue then or its event follows (a flow in both is noticed twice,
/// which a reader takes as one). The driver records `intercepted` before it
/// holds a flow, so the wait for the writer below makes the row say so.
async fn tail_live(
    bus: &EventBus,
    writers: Vec<Sender>,
    project: &ProjectDir,
    scope: Option<Arc<Scope>>,
    queue: Option<&InterceptQueue>,
    args: FlowsTailArgs,
    mut items: impl TailOut,
) -> Result<Reply<TailEnd>, CommandError> {
    let (filter, since) = tail_args(&args)?;
    for writer in &writers {
        bus.watch(writer);
    }
    let (mut subscription, watermark) = bus.subscribe_with_watermark(args.watch_changes);
    let held: Vec<InterceptEvent> = match queue {
        Some(queue) if args.intercept => queue
            .list()
            .into_iter()
            .map(|p| InterceptEvent {
                hold: p.id,
                flow: p.flow,
                change: InterceptChange::Held(p.direction),
            })
            .collect(),
        _ => Vec::new(),
    };
    if since.is_some() || !held.is_empty() || args.watch_changes {
        for writer in &writers {
            committed_so_far(writer).await;
        }
    }
    let mut reader = FlowReader::open(project).map_err(query_error)?;
    // bn-3hf: `in:scope` answers from the scope the engine enforces. A scope
    // changed while the tail runs applies to the next `flows tail`.
    if let Some(scope) = scope {
        reader.set_scope(scope);
    }
    if args.watch_changes && !items.put(&TailItem::Ready { watermark }) {
        return Ok(Reply::new(TailEnd {
            recovered: 0,
            gaps: 0,
            ended: "client-gone".to_owned(),
            last: None,
        }));
    }
    run_tail(
        &mut subscription,
        reader,
        &args,
        &filter,
        since,
        &held,
        items,
    )
    .await
}

/// Waits until every record `writer` has accepted so far is committed, or
/// never will be: the writer calls back after each commit, failure and
/// finish, so this waits at most one batch window, and (bn-2ybe: the mark is
/// hurried) usually one commit. A writer that failed
/// (capture paused by the budget) still commits the batch it was writing, so
/// the wait ends when the writer thread has ended, not at the failure
/// (bn-hg6e). Cancel-safe.
pub(crate) async fn committed_so_far(writer: &Sender) {
    let watch = Arc::new(MarkWatch {
        mark: writer.mark(),
        waker: Mutex::new(None),
    });
    let as_watch: Arc<dyn CommitWatch> = watch.clone();
    writer.watch_commits(&as_watch);
    // bn-2ybe: the open batch commits as soon as the mark is applied, not
    // at the end of its window (`[writer] batch-ms` is the upper bound).
    watch.mark.hurry();
    std::future::poll_fn(|cx| {
        if watch.settled() {
            return Poll::Ready(());
        }
        *watch.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
        // A commit between the first check and storing the waker found no
        // waker to wake; it is visible now.
        if watch.settled() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// Wakes [`committed_so_far`] once its mark is settled.
struct MarkWatch {
    mark: CommitMark,
    waker: Mutex<Option<Waker>>,
}

impl MarkWatch {
    fn settled(&self) -> bool {
        self.mark.settled()
    }
}

impl CommitWatch for MarkWatch {
    fn commits_changed(&self) {
        if self.settled()
            && let Some(waker) = self
                .waker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        {
            waker.wake();
        }
    }
}

/// How long a flow stream that finds no store waits for the engine to say
/// that it is gone: two looks, a second apart, with room.
const STORE_VERDICT: Duration = Duration::from_secs(3);

impl StreamHandler<EngineCtx> for FlowsTail {
    async fn run(
        ctx: &EngineCtx,
        args: FlowsTailArgs,
        items: Items<'_, TailItem>,
    ) -> Result<Reply<TailEnd>, CommandError> {
        let ended = tail_engine(ctx, args, items).await;
        // bn-2025i: an attached TUI learns here why the engine ends. A stream
        // begun when the store is already gone waits until the engine is sure:
        // the TUI would start it over until there is no engine to ask.
        if ended.is_err()
            && !ctx.project.exists()
            && let Some(cx) = Cx::current()
        {
            let until = ctx.clock.monotonic() + STORE_VERDICT;
            while ctx.shutdown.store_gone().is_none()
                && ctx.clock.monotonic() < until
                && !cx.is_cancel_requested()
            {
                asupersync::time::sleep(cx.now(), STORE_VERDICT / 60).await;
            }
        }
        let gone = ctx.shutdown.store_gone();
        gone.map_or(ended, |why| Err(super::proxy::store_gone_error(why)))
    }
}

// ---- Handlers ---------------------------------------------------------------------

macro_rules! flows_handlers {
    ($ctx:ty, $show_ctx:ident => $cache:expr) => {
        impl Handler<$ctx> for FlowsList {
            fn run(
                ctx: &$ctx,
                args: FlowsListArgs,
            ) -> impl Future<Output = Result<Reply<FlowsListed>, CommandError>> + Send {
                async move {
                    if args.fence.as_deref() == Some(teapot_api::commands::flows::ATTACH_CAPABILITY)
                    {
                        return Ok(Reply::new(FlowsListed::Rows(Vec::new()))
                            .advise(Advice::new(
                                AdviceLevel::Info,
                                "attach-protocol-v1",
                                "bounded attach change feed is supported",
                            ))
                            .advise(Advice::new(
                                AdviceLevel::Info,
                                teapot_api::commands::flows::ATTACH_BATCH_CAPABILITY,
                                "batched attach changes are supported",
                            )));
                    }
                    // Attach lookups originate in the committed change feed.
                    // Hurrying a new writer commit per batch also competes
                    // with the capture the follower is trying to keep up with.
                    if args.ids.is_empty() || args.fence.is_some() {
                        ctx.settled().await;
                    }
                    if let Some(token) = args.fence.as_deref() {
                        ctx.fence(token).await?;
                        return Ok(Reply::new(FlowsListed::Rows(Vec::new())));
                    }
                    list(ctx, &args)
                }
            }
        }
        impl Handler<$ctx> for FlowsShow {
            fn run(
                $show_ctx: &$ctx,
                args: FlowsShowArgs,
            ) -> impl Future<Output = Result<Reply<FlowDetail>, CommandError>> + Send {
                async move {
                    // bn-y9m6: the barrier `flows list` waits on, bounded.
                    let written = written($show_ctx).await?;
                    show($show_ctx, &written, &args, $cache)
                }
            }
        }
        impl Handler<$ctx> for FlowsExport {
            fn run(
                ctx: &$ctx,
                args: FlowsExportArgs,
            ) -> impl Future<Output = Result<Reply<ExportResult>, CommandError>> + Send {
                async move {
                    let written = written(ctx).await?;
                    export_flows(ctx, &written, &args)
                }
            }
        }
    };
}

/// What `flows list` and `flows show` wait for before they read (bn-3akz):
/// in a running engine, every record its store writers have accepted so far,
/// so a flow whose client already has its answer is listed (at most one
/// batch window). Offline there is nothing to wait for.
pub(crate) trait Settle {
    fn settled(&self) -> impl Future<Output = ()> + Send;
    fn fence(&self, token: &str) -> impl Future<Output = Result<(), CommandError>> + Send;

    /// bn-y9m6: the store writers [`Settle::settled`] waits for (none
    /// offline).
    fn writers(&self) -> Vec<Sender>;
}

impl Settle for Offline {
    fn fence(&self, _token: &str) -> impl Future<Output = Result<(), CommandError>> + Send {
        ready(Err(CommandError::system(
            "engine-unreachable",
            "attach fences require a running engine",
        )))
    }
    fn settled(&self) -> impl Future<Output = ()> + Send {
        ready(())
    }

    fn writers(&self) -> Vec<Sender> {
        Vec::new()
    }
}

impl Settle for EngineCtx {
    fn fence(&self, token: &str) -> impl Future<Output = Result<(), CommandError>> + Send {
        let token = token.to_owned();
        let capture = self.capture.clone();
        let bus = self.bus.clone();
        async move {
            if token.len() > 64 {
                return Err(CommandError::usage(
                    reason::INVALID_ARGUMENTS,
                    "attach fence token is too long",
                ));
            }
            let cx = super::writer::current_cx()?;
            let writer_bus = bus.clone();
            let writer_token = token.clone();
            let result = crate::capture::writer_wait(
                &cx,
                capture.run_on_writer_async(move |_, _, _, _| {
                    writer_bus.publish_engine(EngineEvent::SnapshotFence {
                        token: writer_token,
                    });
                    teapot_store::writer::WriterJobOutcome::no_flow_change(())
                }),
            )
            .await;
            if let Err(error) = result {
                for sender in capture.commit_senders() {
                    committed_so_far(&sender).await;
                }
                if !capture.fence_if_failed(|| {
                    bus.publish_engine(EngineEvent::SnapshotFence { token });
                }) {
                    return Err(CommandError::system(
                        "writer-unavailable",
                        error.to_string(),
                    ));
                }
            }
            Ok(())
        }
    }
    fn settled(&self) -> impl Future<Output = ()> + Send {
        let writers = self.writers();
        async move {
            for writer in &writers {
                committed_so_far(writer).await;
            }
        }
    }

    fn writers(&self) -> Vec<Sender> {
        // The same set `flows tail --since` waits for (bn-hg6e): every writer
        // that may still commit, also one that failed or is being replaced.
        self.capture.commit_senders()
    }
}

// ---- Flow references (bn-y9m6) ----------------------------------------------------

/// How long a command waits for the store writers before it resolves a flow
/// reference; as long as a job waits for its start row
/// ([`crate::jobs::START_ROW_WAIT`]).
pub const REFERENCE_WAIT: Duration = Duration::from_secs(5);

/// The writers did not commit, within [`REFERENCE_WAIT`], the flows the
/// engine had captured when the command arrived.
pub const FLOWS_NOT_WRITTEN: &str = "flows-not-written";

/// Proof that the store shows every flow the engine had captured when the
/// command arrived: every record its writers had accepted then is committed
/// ([`committed_so_far`], the barrier `flows list` and `flows show` wait
/// on). The proxy hands a flow's start, heads and bodies to the writer
/// before it writes the answer to the client, so a flow whose client has
/// its answer is covered, also when its end is not recorded yet; an
/// exchange still in flight is not waited for.
///
/// Only [`written`] makes one, and [`Written::resolve`] is the one place a
/// command resolves a flow reference (`@last`, `@-n`, an ID): `@last` never
/// names the flow before the one the client was just answered.
#[derive(Debug)]
pub(crate) struct Written(());

impl Written {
    /// The flow `selector` names in `reader`'s store.
    #[allow(
        clippy::unused_self,
        reason = "the proof is the point: no reference resolves without the barrier behind it"
    )]
    pub(crate) fn resolve(
        &self,
        reader: &FlowReader,
        selector: Selector,
    ) -> Result<FlowId, SelectorError> {
        selector::resolve(reader.connection(), selector)
    }
}

/// Waits, at most [`REFERENCE_WAIT`], until the store shows every flow the
/// engine had captured when this was called. Offline there is no writer and
/// no wait.
///
/// # Errors
///
/// [`FLOWS_NOT_WRITTEN`] past the bound: never a stale answer.
pub(crate) fn written<C: Settle>(
    ctx: &C,
) -> impl Future<Output = Result<Written, CommandError>> + Send + use<C> {
    let writers = ctx.writers();
    async move { written_within(&writers, REFERENCE_WAIT).await }
}

/// [`written`] over `writers`, at most `bound`.
pub(crate) async fn written_within(
    writers: &[Sender],
    bound: Duration,
) -> Result<Written, CommandError> {
    if writers.is_empty() {
        return Ok(Written(()));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "a flow reference has no runtime context")
    })?;
    let all = async {
        for writer in writers {
            committed_so_far(writer).await;
        }
    };
    match asupersync::time::timeout(cx.now(), bound, all).await {
        Ok(()) => Ok(Written(())),
        Err(_) => Err(CommandError::system(
            FLOWS_NOT_WRITTEN,
            format!(
                "the store writer did not commit the flows already captured within {} s, so a flow reference (@last, @-n, an ID) would be resolved against a store that is behind; nothing was done",
                bound.as_secs()
            ),
        )
        .with_fix("teapot doctor")),
    }
}

flows_handlers!(Offline, ctx => None);
flows_handlers!(EngineCtx, ctx => Some(&ctx.decoded_body_cache));

#[cfg(test)]
pub(crate) mod tests;
