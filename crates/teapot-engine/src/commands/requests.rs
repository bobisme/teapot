//! `requests send` handler (plan 3.2, 6.2, 7.1): builds a new request, or
//! reads raw bytes, and hands it to the replay client (`crate::replay`),
//! which does every check and records the flow.
//!
//! Owner: bn-2tc.
//!
//! Needs the engine: it spends units, checks the live scope and pass, and
//! writes the flow through the engine's store. The CLI makes file paths
//! absolute and reads standard input before the call (the engine's working
//! directory is not the caller's), so `@FILE` here is always absolute.
//!
//! The request is built the way plan 6.2 says: a minimal base (`Host` from
//! the URL, a `teapot/<version>` `User-Agent`), the edits of
//! `teapot_core::edit` applied to it, and the serializer's `Content-Length`.
//! The flow's origin is `replay` and it has no parent; its work kind on the
//! stop path is `send`.

use std::future::Future;
use std::io::Read as _;
use std::path::Path;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};
use teapot_core::session::csrf::CallerSet;

use asupersync::Cx;
use teapot_api::commands::flows::RequestRepresentation;
use teapot_api::commands::requests::{
    RequestSent, RequestsSend, RequestsSendArgs, SentHop, USER_AGENT_PREFIX, WouldRefuse,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, ErrorClass, Handler, Reply, reason};
use teapot_core::codec::serialize::{Message as WireMessage, NextHop, Persistence, write_buffered};
use teapot_core::edit::{
    ApplyError, ApplyOptions, EditArgs, MAX_VALUE_BYTES, ParseError, Source, parse_edits,
};
use teapot_core::flow::{
    Body, Destination, Headers, HttpVersion, Origin, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_core::scope::entry::explicit_port;

use super::session_flag::{Chosen, choose, csrf_used, withheld_advice, withheld_headers};
use crate::engine::EngineCtx;
use crate::gate::scope::check_originated;
use crate::replay::{Message, Replayed, Send as Sending};
use crate::sessions::history_refresh as refresh;
use crate::stop::WorkKind;
use teapot_api::commands::sessions::{SessionUsed, WithheldHeaders};

/// The work label on the stop path; never request bytes.
const LABEL: &str = "requests send";

/// A URL read for a send (also `t.http.send`'s, bn-33ca).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Url {
    pub(crate) destination: Destination,
    /// The authority as typed, userinfo-free: the `Host` value.
    pub(crate) authority: String,
    /// Path and query: the request target.
    pub(crate) target: String,
}

fn bad_url(url: &str, why: &str) -> CommandError {
    CommandError::usage(
        "invalid-url",
        format!(
            "`{}` is not a URL teapot can send to: {why}",
            teapot_api::registry::clipped_for_record(url, 200)
        ),
    )
    .with_fix("teapot requests send GET https://app.example.test/path")
}

/// Reads `scheme://host[:port][/path][?query]`. A fragment is dropped, user
/// information is refused.
pub(crate) fn parse_url(url: &str) -> Result<Url, CommandError> {
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(bad_url(url, "it has a space or a control character"));
    }
    let (scheme_text, rest) = url
        .split_once("://")
        .ok_or_else(|| bad_url(url, "it needs a scheme, http:// or https://"))?;
    let (scheme, default_port) = match scheme_text.to_ascii_lowercase().as_str() {
        "http" => (Scheme::Http, 80),
        "https" => (Scheme::Https, 443),
        _ => return Err(bad_url(url, "the scheme must be http or https")),
    };
    let rest = rest.split('#').next().unwrap_or_default();
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() {
        return Err(bad_url(url, "it has no host"));
    }
    if authority.contains('@') {
        return Err(bad_url(url, "user information (user@host) is not sent"));
    }
    let host =
        canonicalize_authority(authority.as_bytes()).map_err(|e| bad_url(url, &e.to_string()))?;
    let host = match host {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_string(),
        _ => return Err(bad_url(url, "the host is not a name or an address")),
    };
    let port = explicit_port(authority.as_bytes()).unwrap_or(default_port);
    let target = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };
    Ok(Url {
        destination: Destination { scheme, host, port },
        authority: authority.to_owned(),
        target,
    })
}

/// `scheme://host:port`, for results.
fn show(destination: &Destination) -> String {
    let host = if destination.host.contains(':') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    };
    format!(
        "{}://{host}:{}",
        destination.scheme.as_str(),
        destination.port
    )
}

fn read_error(path: &str, e: &std::io::Error) -> String {
    format!(
        "reading `{}`: {e}",
        teapot_api::registry::clipped_for_record(path, 200)
    )
}

/// Reads `path` (absolute), at most `limit` bytes.
fn read_file(path: &str, limit: usize) -> Result<Vec<u8>, String> {
    if !Path::new(path).is_absolute() {
        return Err(format!(
            "`{}` is relative; the engine runs in another directory, so give an absolute path",
            teapot_api::registry::clipped_for_record(path, 200)
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| read_error(path, &e))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| read_error(path, &e))?;
    if bytes.len() > limit {
        return Err(format!(
            "`{}` is over {limit} bytes",
            teapot_api::registry::clipped_for_record(path, 200)
        ));
    }
    Ok(bytes)
}

fn parse_error(e: &ParseError) -> CommandError {
    CommandError::usage("invalid-edit", e.to_string()).with_fix("teapot requests send --help")
}

fn apply_error(e: &ApplyError) -> CommandError {
    CommandError::usage("edit-failed", e.to_string()).with_fix("teapot requests send --help")
}

fn usage(reason: &'static str, message: &str) -> CommandError {
    CommandError::usage(reason, message).with_fix("teapot requests send --help")
}

/// The positional words, as the method and the URL. With `--raw-file` there
/// is no method, so one word is the URL.
fn words(args: &RequestsSendArgs) -> Result<(Option<&str>, &str), CommandError> {
    match (args.method.as_deref(), args.url.as_deref(), &args.raw_file) {
        (Some(method), Some(url), None) => Ok((Some(method), url)),
        (Some(_), Some(_), Some(_)) => Err(usage(
            "raw-has-no-method",
            "--raw-file sends the file's own request line, so give only the URL",
        )),
        (Some(url), None, Some(_)) | (None, Some(url), Some(_)) => Ok((None, url)),
        (_, _, Some(_)) => Err(usage(
            "url-missing",
            "give the URL the bytes go to: teapot requests send --raw-file FILE URL",
        )),
        (Some(_), None, None) => Err(usage(
            "url-missing",
            "give the method and the URL: teapot requests send GET https://app.example.test/",
        )),
        (None, _, None) => Err(usage(
            "method-missing",
            "give the method and the URL: teapot requests send GET https://app.example.test/",
        )),
    }
}

/// The request before any edit: the request line, `Host`, `User-Agent`.
pub(crate) fn base_request(method: &str, target: &Url, now: time::OffsetDateTime) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", target.authority.as_str());
    headers.push(
        "User-Agent",
        format!("{USER_AGENT_PREFIX}{}", env!("CARGO_PKG_VERSION")),
    );
    let raw = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        target.target, target.authority
    );
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target.target.as_str()),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None::<Body>,
        trailers: None,
        raw_head: WireBytes(raw.into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    }
}

/// A request built from the arguments, or the raw bytes, with where to send.
struct Built {
    message: Message,
    destination: Destination,
}

fn check_http_version(args: &RequestsSendArgs) -> Result<(), CommandError> {
    if args.http1 && args.http2 {
        return Err(usage(
            "http-version-conflict",
            "--http1 and --http2 are alternatives: give at most one",
        ));
    }
    if args.raw_file.is_some() && args.http2 {
        return Err(usage(
            "raw-http2-conflict",
            "--http2 requires a structured request",
        ));
    }
    Ok(())
}

fn build(ctx: &EngineCtx, args: &RequestsSendArgs) -> Result<Built, CommandError> {
    check_http_version(args)?;
    let (method, url) = words(args)?;
    let target = parse_url(url)?;
    if let Some(file) = &args.raw_file {
        if args.body.is_some() || !args.header.is_empty() || !args.set.is_empty() {
            return Err(usage(
                "raw-takes-no-edits",
                "--raw-file writes the bytes exactly, so --body, --header and --set do not apply",
            ));
        }
        let bytes =
            read_file(file, MAX_VALUE_BYTES).map_err(|m| usage("raw-file-unreadable", &m))?;
        if bytes.is_empty() {
            return Err(usage("raw-file-empty", "the raw file is empty"));
        }
        return Ok(Built {
            message: Message::Raw(bytes),
            destination: target.destination,
        });
    }
    let method = method.unwrap_or("GET");
    let request = base_request(method, &target, ctx.clock.now_utc());
    let edits = parse_edits(
        &EditArgs {
            sets: &args.set,
            headers: &args.header,
            body: args.body.as_deref(),
        },
        &mut |source: &Source| match source {
            Source::File(path) => read_file(path, MAX_VALUE_BYTES),
            Source::Stdin => Err(
                "standard input is read by the CLI; use `--body -` or `--body @FILE`".to_owned(),
            ),
        },
    )
    .map_err(|e| parse_error(&e))?;
    let edited = edits
        .apply(&request, None, &ApplyOptions::default())
        .map_err(|e| apply_error(&e))?;
    let body = edited.body().map(<[u8]>::to_vec);
    Ok(Built {
        message: Message::Request {
            request: Box::new(edited.request),
            body,
        },
        destination: target.destination,
    })
}

const fn version_offer(http2: bool) -> &'static str {
    if http2 {
        "HTTP/2 (HTTP/1.1 fallback)"
    } else {
        "HTTP/1.1"
    }
}

/// The bytes a dry run shows.
fn dry_bytes(message: &Message) -> Result<Vec<u8>, CommandError> {
    match message {
        Message::Raw(bytes) => Ok(bytes.clone()),
        Message::Request { request, body } => {
            let wire = WireMessage::of_request(request)
                .map_err(|e| CommandError::usage("request-unsendable", e.to_string()))?;
            let mut bytes = Vec::new();
            write_buffered(
                &wire,
                body.as_deref(),
                NextHop::Origin,
                Persistence::KeepAlive,
                &mut bytes,
            )
            .map_err(|e| CommandError::usage("request-unsendable", e.to_string()))?;
            Ok(bytes)
        }
    }
}

fn hop_of(hop: &crate::replay::Hop) -> SentHop {
    use crate::replay::Outcome;
    SentHop {
        flow: hop.flow.map(|id| id.0),
        destination: show(&hop.destination),
        outcome: match &hop.outcome {
            Outcome::Complete => "complete",
            Outcome::Unknown { .. } => "unknown",
            Outcome::Stopped { .. } => "stopped",
        }
        .to_owned(),
        state: hop.state.as_str().to_owned(),
        status: hop.status,
        length: hop.length,
        sent_bytes: hop.sent_bytes,
        sent_bytes_known: hop.sent_bytes_known,
        elapsed_ms: u64::try_from(hop.elapsed.as_millis()).unwrap_or(u64::MAX),
        location: hop.location.clone(),
        tags: hop.tags.clone(),
        backend: hop.upstream_backend.map(|b| b.to_string()),
    }
}

/// The scope's verdict on a request, without counting it: the refusal a send
/// would meet first, or `None`.
fn scope_verdict(ctx: &EngineCtx, built: &Built) -> Option<WouldRefuse> {
    let facts = teapot_core::flow::ConnectionFacts::default();
    let request = match &built.message {
        Message::Request { request, .. } => (**request).clone(),
        Message::Raw(bytes) => crate::replay::raw::record_of(bytes, ctx.clock.now_utc()).request,
    };
    let scope = ctx.scope.current();
    check_originated(&scope, &request, &facts, &built.destination)
        .err()
        .map(|refusal| {
            let error = CommandError::from(&refusal);
            WouldRefuse {
                reason: error.reason().to_owned(),
                message: error.message().to_owned(),
                fix: error.fix_line(),
            }
        })
}

/// The exit a finished send decides (lead decision 2026-11-20): an unknown
/// outcome exits 2 `outcome-unknown`, a send a stop cut exits 4 with the
/// stop's reason. The framework carries no result beside an error, so the
/// message holds the facts and the advice points at the flow, which is
/// recorded either way. A refused redirect hop is not an error.
fn outcome_exit(replayed: &Replayed) -> Result<(), CommandError> {
    use crate::replay::{Outcome, SendError};
    let Some(hop) = replayed.hops.iter().find(|h| !h.outcome.is_complete()) else {
        // bn-11ry: a stop that fell before a redirect hop ends the chain too.
        if let Some(SendError::Stopped(stopped)) = &replayed.follow_refused {
            let ids: Vec<String> = replayed
                .hops
                .iter()
                .filter_map(|h| h.flow.map(|f| f.0.to_string()))
                .collect();
            let mut error = CommandError::new(
                ErrorClass::Refused,
                stopped.reason.as_str(),
                format!(
                    "not every request was sent: {}; {} sent (flow {})",
                    stopped.error(),
                    ids.len(),
                    ids.join(", ")
                ),
            );
            if let Some(last) = ids.last() {
                error = error.with_advice(Advice::next(CommandLine::with_classed(
                    "teapot flows show {}",
                    &[(ArgClass::Filter, &last)],
                )));
            }
            return Err(error);
        }
        return Ok(());
    };
    let flow = hop.flow.map_or_else(
        || "no flow was recorded".to_owned(),
        |id| format!("flow {}", id.0),
    );
    let mut error = match &hop.outcome {
        Outcome::Stopped { interruption } => {
            CommandError::from(&SendError::Stopped(Box::new(interruption.clone())))
        }
        other => CommandError::system(
            "outcome-unknown",
            format!(
                "{other} ({flow}, {}, state {})",
                crate::replay::physical_sent_description(hop.sent_bytes, hop.sent_bytes_known,),
                hop.state.as_str()
            ),
        ),
    };
    if let Some(id) = hop.flow {
        // bn-32pm: what an unknown outcome means, as `flows show` says it.
        if !matches!(hop.outcome, Outcome::Stopped { .. }) {
            error = error.with_advice(super::flows::outcome_unknown_advice(id.0));
        }
        error = error.with_advice(Advice::next(CommandLine::with_ids(
            "teapot flows show {}",
            &[&id.0],
        )));
    }
    Err(error)
}

fn reply(
    destination: &Destination,
    request: &[u8],
    replayed: &Replayed,
    used: &SessionUsed,
    withheld: Option<&WithheldHeaders>,
    http2: bool,
) -> Reply<RequestSent> {
    let hops: Vec<SentHop> = replayed.hops.iter().map(hop_of).collect();
    let first = hops.first().and_then(|h| h.flow);
    let last = hops.last();
    let mut session_text = used.line();
    if let Some(w) = withheld {
        let _ = std::fmt::Write::write_fmt(
            &mut session_text,
            format_args!("; withheld {} ({})", w.names.join(", "), w.reason),
        );
    }
    let mut out = Reply::new(RequestSent {
        dry_run: false,
        destination: show(destination),
        request: String::from_utf8_lossy(request).into_owned(),
        request_bytes: request.len() as u64,
        request_representation: RequestRepresentation::CommandInput,
        version: version_offer(http2).to_owned(),
        flow: first,
        status: last.and_then(|h| h.status),
        flow_ids: teapot_api::commands::requests::hop_flow_ids(&hops),
        hops,
        would_refuse: None,
        session: used.clone(),
        withheld: withheld.cloned(),
        csrf: None,
        relogin: None,
        session_text,
    });
    if let Some(w) = withheld {
        out = out.advise(withheld_advice(used, w, &show(destination)));
    }
    for hop in &replayed.hops {
        if let Some(notice) = &hop.challenge_notice {
            out = out.advise(crate::challenge::switch_advice(notice));
        }
        if let crate::replay::Outcome::Unknown { .. } | crate::replay::Outcome::Stopped { .. } =
            &hop.outcome
        {
            out = out.advise(Advice::new(
                AdviceLevel::Warn,
                "outcome-unknown",
                hop.outcome.to_string(),
            ));
        }
    }
    if let Some(refused) = &replayed.follow_refused {
        out = out.advise(
            Advice::new(
                AdviceLevel::Warn,
                "follow-refused",
                format!("a redirect was not followed: {refused}"),
            )
            .with_command("teapot scope list"),
        );
    }
    if let Some(flow) = first {
        out = out.next(CommandLine::with_ids("teapot flows show {}", &[&flow]));
    }
    out
}

/// `--dry-run`: the request as it would be written and scope's verdict;
/// nothing is sent, counted or recorded (a reference is not used).
fn dry_run(
    ctx: &EngineCtx,
    built: &Built,
    chosen: &Chosen,
    (reference, http2): (Option<&str>, bool),
    history: Option<&refresh::Refresh>,
) -> Result<Reply<RequestSent>, CommandError> {
    let bytes = dry_bytes(&built.message)?;
    let would_refuse = scope_verdict(ctx, built);
    // bn-3nsj: the refresh it would make, named; nothing is fetched.
    let csrf = history.map(|h| h.would(1));
    let mut session_text = chosen.used.line();
    if let Some(line) = csrf.as_ref().and_then(refresh::line) {
        session_text.push('\n');
        session_text.push_str(&line);
    }
    let mut reply = Reply::new(RequestSent {
        dry_run: true,
        destination: show(&built.destination),
        request: String::from_utf8_lossy(&bytes).into_owned(),
        request_bytes: bytes.len() as u64,
        request_representation: RequestRepresentation::CommandInput,
        version: version_offer(http2).to_owned(),
        flow: None,
        status: None,
        hops: Vec::new(),
        flow_ids: Vec::new(),
        would_refuse: would_refuse.clone(),
        session_text,
        session: chosen.used.clone(),
        withheld: None,
        csrf,
        relogin: None,
    })
    .advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        "nothing was sent or counted; only scope was checked, the pass and the request ceiling are consulted when it is sent",
    ));
    if let Some(r) = reference {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "ref-not-recorded",
            format!("a dry run records nothing: reference `{r}` was not used"),
        ));
    }
    if let Some(refusal) = would_refuse {
        let mut advice = Advice::new(
            AdviceLevel::Warn,
            "would-refuse",
            format!("scope would refuse this send: {}", refusal.message),
        );
        if let Some(fix) = refusal.fix {
            advice = advice.with_command(fix);
        }
        reply = reply.advise(advice);
    }
    Ok(reply)
}

/// `SessionSend::send` in its two halves (`send` is exactly these), so a
/// referenced send (bn-1gah) records its admission between them, before the
/// dial; and each refusal (before admission, or a dial that wrote nothing)
/// is recorded with its reason. With no ledger it is `send` as it was.
async fn send_recorded(
    cx: &Cx,
    client: &crate::sessions::EngineSessionSend,
    request: crate::sessions::SessionRequest,
    ledger: Option<&super::requests_ref::Ledger>,
) -> Result<crate::sessions::SessionSent, CommandError> {
    let prepared = match Box::pin(client.prepare(cx, request)).await {
        Ok(prepared) => prepared,
        Err(e) => {
            // bn-e3up: the count `prepare` proves (0 before any helper).
            let error = e.command();
            return Err(match ledger {
                Some(ledger) => ledger.refused(cx, error).await,
                None => error,
            });
        }
    };
    if let Some(ledger) = ledger {
        // Not recorded: dropped unsent, its unit given back.
        ledger.dispatching(cx).await?;
    }
    match Box::pin(client.send_prepared(cx, prepared)).await {
        Ok(sent) => Ok(sent),
        Err(e) => {
            let error = CommandError::from(&e);
            Err(match (ledger, wrote_before_error(&e)) {
                (Some(ledger), true) => ledger.failed(cx, error).await,
                (Some(ledger), false) => ledger.refused(cx, error).await,
                (None, _) => error,
            })
        }
    }
}

/// True when `error` came after request bytes were written: only a raced
/// request aborted part-written (`SendError::RaceAborted`, bn-ubh3), which
/// `requests send` never makes. Every other error of `send_prepared` is
/// returned before the first byte (`SessionSend::send_prepared` docs).
const fn wrote_before_error(error: &crate::sessions::SessionSendError) -> bool {
    matches!(
        error,
        crate::sessions::SessionSendError::Send(crate::replay::SendError::RaceAborted {
            written: 1..,
            ..
        })
    )
}

/// bn-3nsj: the history refresh of a send (`crate::sessions::history_refresh`):
/// the send's own admission is checked first, on the request as it stands,
/// so a refused send never fetches its page; the units of both (the page and
/// the send) are reserved together unless a reference charges each request
/// as its own debit; then the page is fetched again and the send takes what
/// changed.
async fn refresh_send(
    (ctx, cx, client): (&EngineCtx, &Cx, &crate::sessions::EngineSessionSend),
    history: &mut refresh::Refresh,
    send: &mut Sending,
    (args, referenced): (&RequestsSendArgs, bool),
) -> Result<(), CommandError> {
    client
        .check_held(crate::sessions::SessionRequest::new(send.clone(), None))
        .map_err(|e| CommandError::from(&e))?;
    if !referenced {
        send.units = refresh::hold(ctx, cx, 1 + history.most_gets(1)).await?;
    }
    let tags = send.tags.clone();
    let charge = refresh::Charge {
        units: &send.units,
        job: None,
        tags: &tags,
        label: LABEL,
    };
    let destination = send.destination.clone();
    let fresh = history
        .before_copy(client, cx, &mut send.message, &destination, &charge)
        .await
        .map_err(|e| {
            // The way to send the fields as given, unless the refusal has
            // its own fix.
            if e.fix_line().is_some() {
                return e;
            }
            let again = teapot_api::registry::call_command::<RequestsSend>(&RequestsSendArgs {
                no_refresh: true,
                ..args.clone()
            });
            match again {
                Some(line) => e.with_fix(line),
                None => e,
            }
        })?;
    send.tags.extend(fresh);
    Ok(())
}

impl Handler<EngineCtx> for RequestsSend {
    #[allow(
        clippy::too_many_lines,
        reason = "one handler in its order: build, choose the session, refresh, record the reference, send, report"
    )]
    fn run(
        ctx: &EngineCtx,
        args: RequestsSendArgs,
    ) -> impl Future<Output = Result<Reply<RequestSent>, CommandError>> + Send {
        // bn-1gah: a malformed reference is refused before anything else.
        let reference = args.reference.clone();
        let run = args.run.clone();
        let checked =
            teapot_api::commands::requests::check_run_ref(run.as_deref(), reference.as_deref());
        let built = checked.and_then(|()| build(ctx, &args));
        async move {
            let built = built?;
            // bn-2ife: `--session`, else the project default, else none; raw
            // bytes take no default.
            let chosen: Chosen = choose(
                ctx.sessions.sessions(),
                args.session.as_deref(),
                matches!(built.message, Message::Raw(_)),
            )?;
            // bn-3nsj: without a named session, a field whose value a
            // recorded page held is refreshed from it first, as `flows
            // replay` does (`crate::sessions::history_refresh`). Every field
            // is the caller's here, so none is left out by name.
            let mut pages_open = None;
            let mut history = if !args.no_refresh
                && chosen.reference.is_none()
                && matches!(built.message, Message::Request { .. })
            {
                let reader = super::flows::open_reader(ctx)?;
                let looked = refresh::find(
                    &reader,
                    &built.destination,
                    &built.message,
                    &CallerSet::default(),
                );
                pages_open = (looked.note())
                    .map(|note| Advice::new(AdviceLevel::Info, "csrf-page-open", note));
                (looked.found).map(|found| refresh::Refresh::new(found, CallerSet::default(), None))
            } else {
                None
            };
            if args.dry_run {
                return dry_run(
                    ctx,
                    &built,
                    &chosen,
                    (reference.as_deref(), args.http2),
                    history.as_ref(),
                )
                .map(|reply| pages_open.into_iter().fold(reply, Reply::advise));
            }
            let cx = Cx::current().ok_or_else(|| {
                CommandError::system(
                    reason::INTERNAL,
                    "the requests handler has no runtime context",
                )
            })?;
            let client = args.timeout.map_or_else(
                || ctx.sessions.clone(),
                |secs| {
                    ctx.sessions
                        .with_response_timeout(Duration::from_secs(secs.max(1)))
                },
            );
            let mut send = Sending::replay(built.message, built.destination.clone(), None);
            send.origin = Origin::Replay;
            send.kind = WorkKind::Send;
            LABEL.clone_into(&mut send.label);
            send.follow = args.follow;
            send.http2 = args.http2;
            // bn-1gah: every flow of a referenced send carries its tag.
            if let Some(r) = &reference {
                send.tags.push(teapot_store::send_refs::tag_of(r));
            }
            if let (Some(run), Some(reference)) = (&run, &reference) {
                send.run = Some(crate::replay::RunAttribution {
                    project: ctx.project_id.to_string(),
                    run: run.clone(),
                    reference: reference.clone(),
                });
            }
            // The bytes as the command built them: a session's values are
            // never printed.
            let bytes = match &send.message {
                Message::Raw(bytes) => bytes.clone(),
                other @ Message::Request { .. } => dry_bytes(other)?,
            };
            // bn-1gah: the reference is recorded before anything is
            // admitted; a reference already recorded is refused here.
            let ledger = match reference.as_deref() {
                Some(r) => {
                    Some(super::requests_ref::Ledger::record(&cx, ctx, r, run.as_deref()).await?)
                }
                None => None,
            };
            // bn-6e58: each request of a referenced send is its own debit.
            if let Some(ledger) = &ledger {
                send.units = ledger.units();
            }
            // bn-3nsj: the refresh, before the send is prepared; a page that
            // cannot be fetched again sends nothing more.
            if let Some(history) = history.as_mut().filter(|h| h.fetches()) {
                let refreshed = Box::pin(refresh_send(
                    (ctx, &cx, &client),
                    history,
                    &mut send,
                    (&args, ledger.is_some()),
                ))
                .await;
                if let Err(error) = refreshed {
                    return Err(match &ledger {
                        Some(ledger) => ledger.refused(&cx, error).await,
                        None => error,
                    });
                }
            }
            // bn-wef0: through `SessionSend`; raw bytes go as written.
            let request = crate::sessions::SessionRequest::new(send, chosen.reference.clone());
            let answered = Box::pin(send_recorded(&cx, &client, request, ledger.as_ref())).await?;
            let withheld = answered.withheld.map(withheld_headers);
            let csrf =
                csrf_used(&answered.csrf).or_else(|| history.as_ref().map(refresh::Refresh::used));
            // bn-k64x: what the sender did about a logged-out answer.
            let relogin = answered.relogin;
            let replayed = answered.replayed;
            client.committed().await;
            // bn-1gah: the flows are committed, so their ids may be named.
            let unrecorded = match &ledger {
                Some(ledger) => ledger.completed(&cx, &replayed).await,
                None => None,
            };
            outcome_exit(&replayed).map_err(|e| match &unrecorded {
                Some(advice) => e.with_advice(advice.clone()),
                None => e,
            })?;
            let mut out = reply(
                &built.destination,
                &bytes,
                &replayed,
                &chosen.used,
                withheld.as_ref(),
                args.http2,
            );
            if let Some(line) = csrf.as_ref().and_then(refresh::line) {
                out.value.session_text.push('\n');
                out.value.session_text.push_str(&line);
            }
            out.value.csrf = csrf;
            if let Some(r) = &relogin {
                out.value.session_text.push('\n');
                out.value.session_text.push_str(&r.line());
                if let Some(name) = &chosen.used.name {
                    for advice in crate::sessions::sender::advice(r, name) {
                        out = out.advise(advice);
                    }
                }
            }
            out.value.relogin = relogin;
            for advice in pages_open.into_iter().chain(unrecorded) {
                out = out.advise(advice);
            }
            Ok(out)
        }
    }
}

/// Prepares the arguments of a `requests send` call in the CLI's process.
///
/// The engine runs elsewhere, so relative `@FILE` and `--raw-file` paths
/// become absolute against `cwd`, and `--body -` is replaced by the standard
/// input `stdin` reads, as literal text.
///
/// # Errors
///
/// Exit 1 when standard input is not UTF-8 (use `@FILE` for binary bodies)
/// or `--set` asks for it (`@-`).
pub fn localize(
    args: &mut serde_json::Map<String, serde_json::Value>,
    cwd: &Path,
    stdin: &mut dyn FnMut() -> std::io::Result<Vec<u8>>,
) -> Result<(), CommandError> {
    use serde_json::Value;
    // bn-1gah: a malformed reference is refused at parse, in the CLI's own
    // process, before the engine is asked.
    let run = args.get("run").and_then(Value::as_str);
    let reference = args.get("ref").and_then(Value::as_str);
    teapot_api::commands::requests::check_run_ref(run, reference)?;
    let absolute = |path: &str| cwd.join(path).to_string_lossy().into_owned();
    // `@x` is a file, `@@x` the text `@x`; anything else is itself.
    let file_ref = |text: &str| -> Option<String> {
        let path = text.strip_prefix('@')?;
        (!path.starts_with('@') && !Path::new(path).is_absolute())
            .then(|| format!("@{}", absolute(path)))
    };
    if let Some(Value::String(path)) = args.get_mut("raw_file") {
        *path = absolute(path);
    }
    if let Some(Value::String(body)) = args.get_mut("body") {
        if body == "-" || body == "@-" {
            let bytes = stdin().map_err(|e| {
                CommandError::system("stdin-unreadable", format!("reading standard input: {e}"))
            })?;
            let text = String::from_utf8(bytes).map_err(|_| {
                usage(
                    "stdin-not-text",
                    "standard input is not UTF-8 text; send a binary body with --body @FILE",
                )
            })?;
            *body = if text.starts_with('@') {
                format!("@{text}")
            } else {
                text
            };
        } else if let Some(local) = file_ref(body) {
            *body = local;
        }
    }
    if let Some(Value::Array(sets)) = args.get_mut("set") {
        for set in sets {
            let Value::String(text) = set else { continue };
            let Some((location, value)) = text.split_once('=') else {
                continue;
            };
            if value == "@-" {
                return Err(usage(
                    "stdin-in-set",
                    "--set cannot read standard input; use --body - or --set LOCATION=@FILE",
                ));
            }
            if let Some(local) = file_ref(value) {
                *text = format!("{location}={local}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    fn unknown_wire_hop() -> crate::replay::Hop {
        crate::replay::Hop {
            flow: None,
            destination: Destination {
                scheme: Scheme::Http,
                host: "app.example.test".to_owned(),
                port: 80,
            },
            outcome: crate::replay::Outcome::Unknown {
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
            browser: crate::challenge::BrowserFit::Usable,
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
    fn rebuilt_send_evidence_is_described_as_unknown_not_zero() {
        assert_eq!(
            crate::replay::physical_sent_description(0, false,),
            "physical byte count unknown"
        );
        let hop = unknown_wire_hop();
        let json = serde_json::to_value(hop_of(&hop)).expect("serialize command hop");
        assert_eq!(json["sent_bytes_known"], false);
        let error = outcome_exit(&crate::replay::Replayed {
            hops: vec![hop],
            follow_refused: None,
        })
        .expect_err("unknown outcome exits nonzero");
        assert!(error.message().contains("physical byte count unknown"));
        assert!(!error.message().contains("0 bytes"), "{error:?}");
    }

    fn target(url: &str) -> Url {
        parse_url(url).expect("parses")
    }

    #[test]
    fn urls_give_a_destination_a_host_value_and_a_target() {
        let t = target("HTTP://Example.COM/a/b?x=1#frag");
        assert_eq!(t.destination.scheme, Scheme::Http);
        assert_eq!(t.destination.host, "example.com");
        assert_eq!(t.destination.port, 80);
        assert_eq!(t.target, "/a/b?x=1");
        let t = target("https://[::1]:8443?q=1");
        assert_eq!(t.destination.host, "::1");
        assert_eq!(t.destination.port, 8443);
        assert_eq!(t.authority, "[::1]:8443");
        assert_eq!(t.target, "/?q=1");
        assert_eq!(show(&t.destination), "https://[::1]:8443");
        assert_eq!(target("http://127.0.0.1").target, "/");
        assert_eq!(target("https://a.test").destination.port, 443);
    }

    #[test]
    fn urls_that_cannot_be_sent_are_refused() {
        for bad in [
            "a.test/x",
            "ftp://a.test/",
            "http:///x",
            "http://user@a.test/",
            "http://a.test/a b",
            "http://a.test/\u{1}",
            "http://a b.test/",
        ] {
            let e = parse_url(bad).expect_err(bad);
            assert_eq!(e.reason(), "invalid-url", "{bad}");
        }
    }

    fn localized(args: Value, stdin: &[u8]) -> Result<Value, CommandError> {
        let Value::Object(mut map) = args else {
            panic!("an object")
        };
        let stdin = stdin.to_vec();
        localize(&mut map, Path::new("/work"), &mut || Ok(stdin.clone()))?;
        Ok(Value::Object(map))
    }

    #[test]
    fn localize_makes_paths_absolute_and_reads_stdin() {
        let out = localized(
            json!({
                "raw_file": "req.http",
                "body": "@item.json",
                "set": ["json:a=@v.json", "json:b=@@x", "json:c=1", "json:d=@/abs"],
            }),
            b"",
        )
        .expect("ok");
        assert_eq!(out["raw_file"], "/work/req.http");
        assert_eq!(out["body"], "@/work/item.json");
        assert_eq!(
            out["set"],
            json!([
                "json:a=@/work/v.json",
                "json:b=@@x",
                "json:c=1",
                "json:d=@/abs"
            ])
        );
        let out = localized(json!({"body": "-"}), b"hello").expect("ok");
        assert_eq!(out["body"], "hello");
        // Text that starts with @ stays text.
        let out = localized(json!({"body": "-"}), b"@at").expect("ok");
        assert_eq!(out["body"], "@@at");
        assert_eq!(
            localized(json!({"body": "-"}), &[0xff])
                .expect_err("binary")
                .reason(),
            "stdin-not-text"
        );
        assert_eq!(
            localized(json!({"set": ["json:a=@-"]}), b"")
                .expect_err("set")
                .reason(),
            "stdin-in-set"
        );
        let mut empty = Map::new();
        localize(&mut empty, Path::new("/work"), &mut || Ok(Vec::new())).expect("no args");
    }

    #[test]
    fn protocol_flags_fail_closed_before_a_send() {
        let both = RequestsSendArgs {
            http1: true,
            http2: true,
            ..RequestsSendArgs::default()
        };
        assert_eq!(
            check_http_version(&both)
                .expect_err("alternatives")
                .reason(),
            "http-version-conflict"
        );

        let raw_h2 = RequestsSendArgs {
            raw_file: Some("request.http".to_owned()),
            http2: true,
            ..RequestsSendArgs::default()
        };
        assert_eq!(
            check_http_version(&raw_h2)
                .expect_err("raw HTTP/2")
                .reason(),
            "raw-http2-conflict"
        );
    }
}
