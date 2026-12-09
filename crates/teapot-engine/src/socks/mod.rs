//! SOCKS5 listener front end.
//!
//! The dispatcher preserves its peek bytes and enters [`serve`] only on an
//! eligible main listener. This module reads exactly one bounded greeting and
//! request through the sans-I/O parser, offers no-authentication only, accepts
//! `CONNECT` only, and hands an admitted target to
//! [`crate::connect::serve_target`]. It contains no resolver or dial path of
//! its own.
//!
//! Owner: bn-rii2.

use std::time::Duration;

use asupersync::Cx;
use teapot_core::flow::{
    ConnectionFacts, Headers, HttpVersion, Provenance, Request, RequestLine, Timing, WireBytes,
};
use teapot_core::socks5::{
    self, Address, Command, Greeting, MAX_GREETING_LEN, MAX_REQUEST_LEN, Parse, ParseError,
};
use teapot_store::budget::CaptureHandle;
use teapot_store::queue::Sender;

use crate::connect::{self, ConnectEnv, ConnectRequest, ConnectTarget, InnerHttp, TunnelDial};
use crate::dispatch::{ConnContext, Ended, Failure, TimeoutKind};
use crate::pipeline::capture::CaptureSource;
use crate::relay::http1::Http1Loop;
use crate::stream::{ConnStream, read_some, write_all};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

const METHOD_NO_AUTH: &[u8] = &[socks5::VERSION, socks5::NO_AUTH];
const METHOD_NONE: &[u8] = &[socks5::VERSION, 0xff];

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

/// M6's success reply. The shared CONNECT path has not opened an origin
/// socket yet (it may intercept TLS), so there is no meaningful bound address.
const fn reply(code: u8) -> [u8; 10] {
    [socks5::VERSION, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// The store as the CONNECT capture source.
struct ContextCapture<'a>(Option<&'a CaptureHandle>);

impl CaptureSource for ContextCapture<'_> {
    type Sink = Sender;

    fn flow_sink(&self) -> Option<Self::Sink> {
        self.0.and_then(CaptureHandle::sender)
    }
}

#[derive(Debug)]
enum FrameError {
    Parse(ParseError),
    Ended(Ended),
    Bound,
}

/// Reads only the bytes the parser asks for. The dispatcher's preserved
/// prefix may contain coalesced request or tunnel bytes; `ConnStream` leaves
/// those unread when the slice passed to it is exact.
async fn read_frame<S, T>(
    cx: &Cx,
    stream: &mut S,
    timeout: Duration,
    max: usize,
    parse: fn(&[u8]) -> Parse<T>,
) -> Result<T, FrameError>
where
    S: ConnStream,
{
    let since = cx.now();
    let mut bytes = Vec::with_capacity(max);
    loop {
        let minimum = match parse(&bytes) {
            Parse::Complete { value, .. } => return Ok(value),
            Parse::Error(error) => return Err(FrameError::Parse(error)),
            Parse::NeedMore { minimum } if minimum <= max && minimum > bytes.len() => minimum,
            Parse::NeedMore { .. } => return Err(FrameError::Bound),
        };
        let elapsed = Duration::from_nanos(cx.now().duration_since(since));
        let Some(remaining) = timeout.checked_sub(elapsed).filter(|d| !d.is_zero()) else {
            return Err(FrameError::Ended(Ended::Timeout(TimeoutKind::Header)));
        };
        let old = bytes.len();
        bytes.resize(minimum, 0);
        match asupersync::time::timeout(
            cx.now(),
            remaining,
            read_some(stream, &mut bytes[old..minimum]),
        )
        .await
        {
            Err(_) if cx.is_cancel_requested() => {
                return Err(FrameError::Ended(Ended::Cancelled));
            }
            Err(_) => return Err(FrameError::Ended(Ended::Timeout(TimeoutKind::Header))),
            Ok(Ok(0)) if old == 0 => return Err(FrameError::Ended(Ended::Clean)),
            Ok(Ok(0)) => {
                return Err(FrameError::Ended(Ended::Failed(Failure::ClientInterrupted)));
            }
            Ok(Ok(n)) => bytes.truncate(old + n),
            Ok(Err(error)) if crate::stream::is_cancelled(&error) => {
                return Err(FrameError::Ended(Ended::Cancelled));
            }
            Ok(Err(error)) => {
                return Err(FrameError::Ended(Ended::Failed(Failure::ClientIo(
                    error.kind(),
                ))));
            }
        }
    }
}

async fn write_bounded<S: ConnStream>(
    cx: &Cx,
    stream: &mut S,
    timeout: Duration,
    bytes: &[u8],
) -> Result<(), Ended> {
    match asupersync::time::timeout(cx.now(), timeout, write_all(stream, bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) if crate::stream::is_cancelled(&error) => Err(Ended::Cancelled),
        Ok(Err(error)) => Err(Ended::Failed(Failure::ClientIo(error.kind()))),
        Err(_) if cx.is_cancel_requested() => Err(Ended::Cancelled),
        Err(_) => Err(Ended::Timeout(TimeoutKind::Header)),
    }
}

fn authority(request: &socks5::Request) -> Vec<u8> {
    let port = request.port.to_string();
    match &request.address {
        Address::Ipv4(ip) => format!("{ip}:{port}").into_bytes(),
        Address::Ipv6(ip) => format!("[{ip}]:{port}").into_bytes(),
        Address::Domain(name) => {
            let mut out = Vec::with_capacity(name.len() + 1 + port.len());
            out.extend_from_slice(name);
            out.push(b':');
            out.extend_from_slice(port.as_bytes());
            out
        }
    }
}

const fn command_name(command: Command) -> &'static str {
    match command {
        Command::Connect => "CONNECT",
        Command::Bind => "BIND",
        Command::UdpAssociate => "UDP ASSOCIATE",
        Command::Other(_) => "unknown command",
    }
}

fn synthetic_request(
    command: Command,
    target: WireBytes,
    facts: ConnectionFacts,
    now: time::OffsetDateTime,
) -> ConnectRequest {
    let method = command_name(command).as_bytes();
    let mut raw = Vec::with_capacity(method.len() + target.as_bytes().len() + 14);
    raw.extend_from_slice(method);
    raw.push(b' ');
    raw.extend_from_slice(target.as_bytes());
    raw.extend_from_slice(b" HTTP/1.1\r\n\r\n");
    let timing = Timing {
        start: now,
        headers_done: Some(now),
        body_done: Some(now),
    };
    ConnectRequest {
        request: Request {
            line: Some(RequestLine {
                method: WireBytes::from(method),
                target: target.clone(),
                version: HttpVersion::Http11,
            }),
            headers: Headers::default(),
            body: None,
            trailers: None,
            raw_head: WireBytes::from(raw),
            anomalies: Vec::new(),
            timing,
        },
        leftover: Vec::new(),
        facts: ConnectionFacts {
            connect_authority: Some(target),
            ..facts
        },
        provenance: Provenance::Relayed,
    }
}

/// Records a refusal; `Err` (nothing to reply) when the browser's sandbox
/// gate cut the task first and its cut was recorded instead (bn-23vf).
async fn record_refusal<C: CaptureSource>(
    cx: &Cx,
    clock: &crate::clock::SharedClock,
    capture: &C,
    req: &ConnectRequest,
    code: &str,
    message: &str,
) -> Result<(), Ended> {
    let cut = connect::record_target_refusal(
        cx,
        clock,
        capture,
        req,
        format!("refused ({code}); {message}"),
    )
    .await;
    if cut {
        return Err(Ended::Failed(Failure::Unusable(
            crate::browser::gate::SANDBOX_UNVERIFIED,
        )));
    }
    Ok(())
}

async fn reply_ended<S: ConnStream>(
    cx: &Cx,
    stream: &mut S,
    timeout: Duration,
    code: u8,
    ended: Ended,
) -> Ended {
    match write_bounded(cx, stream, timeout, &reply(code)).await {
        Ok(()) => ended,
        Err(write_ended) => write_ended,
    }
}

async fn negotiate<S: ConnStream>(
    cx: &Cx,
    stream: &mut S,
    timeout: Duration,
    facts: &ConnectionFacts,
) -> Result<(), Ended> {
    let greeting: Greeting = match read_frame(
        cx,
        stream,
        timeout,
        MAX_GREETING_LEN,
        socks5::parse_greeting,
    )
    .await
    {
        Ok(greeting) => greeting,
        Err(FrameError::Ended(ended)) => return Err(ended),
        Err(FrameError::Parse(error)) => {
            tracing::debug!(connection = ?facts.id, %error, "SOCKS greeting refused");
            let _ = write_bounded(cx, stream, timeout, METHOD_NONE).await;
            return Err(Ended::Failed(Failure::Unusable("socks-greeting")));
        }
        Err(FrameError::Bound) => {
            return Err(Ended::Failed(Failure::Unusable("socks-greeting-limit")));
        }
    };
    if !greeting.supports_no_auth() {
        return Err(
            match write_bounded(cx, stream, timeout, METHOD_NONE).await {
                Ok(()) => Ended::Failed(Failure::Unusable("socks-auth-method")),
                Err(ended) => ended,
            },
        );
    }
    write_bounded(cx, stream, timeout, METHOD_NO_AUTH).await
}

async fn read_request<S: ConnStream>(
    cx: &Cx,
    stream: &mut S,
    timeout: Duration,
    facts: &ConnectionFacts,
) -> Result<socks5::Request, Ended> {
    match read_frame(cx, stream, timeout, MAX_REQUEST_LEN, socks5::parse_request).await {
        Ok(request) => Ok(request),
        Err(FrameError::Ended(ended)) => Err(ended),
        Err(FrameError::Parse(error)) => {
            tracing::debug!(connection = ?facts.id, %error, "SOCKS request refused");
            let code = if matches!(error, ParseError::AddressType(_)) {
                REP_ADDRESS_NOT_SUPPORTED
            } else {
                REP_GENERAL_FAILURE
            };
            Err(reply_ended(
                cx,
                stream,
                timeout,
                code,
                Ended::Failed(Failure::Unusable("socks-request")),
            )
            .await)
        }
        Err(FrameError::Bound) => Err(Ended::Failed(Failure::Unusable("socks-request-limit"))),
    }
}

async fn admit_target<S, R, D, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    gate: &crate::gate::Gate,
    capture: &C,
    stream: &mut S,
    req: &ConnectRequest,
    target: &ConnectTarget,
) -> Result<connect::Admitted, Ended>
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    C: CaptureSource,
{
    if let Some((code, message)) = connect::own_listener_refusal(ctx, target) {
        record_refusal(cx, &ctx.clock, capture, req, code, &message).await?;
        return Err(reply_ended(
            cx,
            stream,
            ctx.settings.header_timeout,
            REP_NOT_ALLOWED,
            Ended::Clean,
        )
        .await);
    }

    match connect::admit(
        cx,
        ctx,
        gate,
        &req.request,
        &req.facts,
        target,
        Provenance::Relayed,
    )
    .await
    {
        Ok(admitted) => Ok(admitted),
        Err(connect::Denied::Refused(refusal)) => {
            let line = refusal.line();
            record_refusal(cx, &ctx.clock, capture, req, refusal.code(), &line).await?;
            Err(reply_ended(
                cx,
                stream,
                ctx.settings.header_timeout,
                REP_NOT_ALLOWED,
                Ended::Clean,
            )
            .await)
        }
        Err(connect::Denied::SandboxGate) => {
            // bn-23vf: the browser's sandbox gate cut the resolve. Recorded
            // as the gate's cut; no reply: the client's connection's writes
            // are the gate's too.
            let error = connect::cut_before_tunnel(target);
            connect::record_cut(cx, &ctx.clock, capture, req, None, error).await;
            Err(Ended::Failed(Failure::Unusable(
                crate::browser::gate::SANDBOX_UNVERIFIED,
            )))
        }
        Err(connect::Denied::Unresolved(message)) => {
            record_refusal(
                cx,
                &ctx.clock,
                capture,
                req,
                "socks-host-unreachable",
                &message,
            )
            .await?;
            Err(reply_ended(
                cx,
                stream,
                ctx.settings.header_timeout,
                REP_HOST_UNREACHABLE,
                Ended::Clean,
            )
            .await)
        }
    }
}

/// Production entry: context capture, connector and the HTTP/1 tunnel loop.
pub async fn serve<S, R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    stream: S,
    facts: ConnectionFacts,
) -> Ended
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    let capture = ContextCapture(ctx.capture.as_ref());
    let env = ConnectEnv {
        gate: &ctx.gate,
        tunnels: &*ctx.connector,
        interception: &ctx.interception,
        inner: &Http1Loop,
        capture: &capture,
    };
    serve_with(cx, ctx, &env, stream, facts).await
}

/// Serves one SOCKS5 connection with explicit CONNECT collaborators.
///
/// This public seam lets the deterministic lab use the production parser,
/// admission and relay with an in-memory capture sink.
pub async fn serve_with<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    mut stream: S,
    facts: ConnectionFacts,
) -> Ended
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: TunnelDial,
    H: InnerHttp,
    C: CaptureSource,
{
    if let Err(ended) = negotiate(cx, &mut stream, ctx.settings.header_timeout, &facts).await {
        return ended;
    }
    let request = match read_request(cx, &mut stream, ctx.settings.header_timeout, &facts).await {
        Ok(request) => request,
        Err(ended) => return ended,
    };

    // Preserve the complete wire authority for refusal capture before doing
    // CONNECT-only canonicalization. Unsupported commands must always receive
    // REP 07 and an audit record, even when their domain bytes are not UTF-8.
    let authority = authority(&request);
    let connect_req = synthetic_request(
        request.command,
        WireBytes::from(authority.clone()),
        facts,
        ctx.clock.now_utc(),
    );

    if !matches!(request.command, Command::Connect) {
        let name = command_name(request.command);
        let message = format!("SOCKS5 {name} is not supported; use CONNECT");
        if let Err(cut) = record_refusal(
            cx,
            &ctx.clock,
            env.capture,
            &connect_req,
            "socks-command-not-supported",
            &message,
        )
        .await
        {
            return cut;
        }
        return reply_ended(
            cx,
            &mut stream,
            ctx.settings.header_timeout,
            REP_COMMAND_NOT_SUPPORTED,
            Ended::Clean,
        )
        .await;
    }

    let target = match ConnectTarget::parse(&authority) {
        Ok(target) => target,
        Err(error) => {
            tracing::debug!(connection = ?connect_req.facts.id, %error, "SOCKS target refused");
            return match write_bounded(
                cx,
                &mut stream,
                ctx.settings.header_timeout,
                &reply(REP_ADDRESS_NOT_SUPPORTED),
            )
            .await
            {
                Ok(()) => Ended::Failed(Failure::Unusable("socks-target")),
                Err(ended) => ended,
            };
        }
    };

    let Some(admission) = ctx.intercept.queue().begin_flow() else {
        return Ended::Cancelled;
    };
    let admitted = match admit_target(
        cx,
        ctx,
        env.gate,
        env.capture,
        &mut stream,
        &connect_req,
        &target,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(ended) => return ended,
    };

    if let Err(ended) = write_bounded(
        cx,
        &mut stream,
        ctx.settings.header_timeout,
        &reply(REP_SUCCEEDED),
    )
    .await
    {
        // bn-23vf: a write the browser's sandbox gate refused is its cut.
        let cut = connect::cut_if_refused(cx, &ctx.clock, env.capture, &connect_req, &target).await;
        return cut.map_or(ended, |cut| cut.ended);
    }
    connect::serve_target(
        cx,
        ctx,
        env,
        stream,
        connect_req,
        target,
        admitted,
        admission,
    )
    .await
    .ended
}
