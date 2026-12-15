//! Checked browser-profile backend.
//!
//! The connector has already resolved and admitted the address. This module
//! translates only the final, normalized request into the transport crate's
//! exact authorization scope. Its synthetic duplex stream lets the existing
//! HTTP/1 request-write and response-read pipeline remain the wire owner.

use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use teapot_core::flow::Request;
use teapot_core::flow::connection::Scheme;
use teapot_core::names::canonical::WireHost;
#[cfg(feature = "test-hooks")]
use teapot_impersonate::WireDispatchPause;
use teapot_impersonate::{
    AddressEvidence, AuthorizationGate, BrowserProfile, ImpersonateClient, RequestCancellation,
    RequestScope, SendPermit, TransactionEvidence, profile_for_request,
};

use super::backend::{Backend, BackendOpen};
use super::connector::CheckedRequest;
use crate::clock::SharedClock;

const RESPONSE_QUEUE: usize = 4;

/// Engine-lifetime owner of the optional wreq worker and its authorization gate.
pub struct ImpersonateBackend {
    gate: AuthorizationGate,
    client: Arc<ImpersonateClient>,
    default_profile: BrowserProfile,
    #[cfg(feature = "test-hooks")]
    dispatch_pause: Option<DispatchPause>,
    #[cfg(feature = "test-hooks")]
    stream_pauses: StreamPauses,
}

#[cfg(feature = "test-hooks")]
#[derive(Default)]
struct PauseState {
    arrived: bool,
    released: bool,
}

/// One-shot test witness at the last point before a dormant backend stream
/// returns to relay or replay for their live-control acquisition.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct DispatchPause {
    shared: Arc<(Mutex<PauseState>, Condvar)>,
}

#[cfg(feature = "test-hooks")]
impl DispatchPause {
    fn arrive_and_wait(&self) {
        let (state, changed) = &*self.shared;
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        state.arrived = true;
        changed.notify_all();
        while !state.released {
            state = changed.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        drop(state);
    }

    /// Blocks until the backend has built, but not returned, its dormant stream.
    pub fn wait_until_arrived(&self) {
        let (state, changed) = &*self.shared;
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        while !state.arrived {
            state = changed.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        drop(state);
    }

    /// Lets the dormant stream return to the caller's final control checks.
    pub fn release(&self) {
        let (state, changed) = &*self.shared;
        state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .released = true;
        changed.notify_all();
    }
}

impl std::fmt::Debug for ImpersonateBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImpersonateBackend")
            .field("default_profile", &self.default_profile)
            .finish_non_exhaustive()
    }
}

impl ImpersonateBackend {
    /// Starts the private transport worker and validates the configured fallback.
    ///
    /// # Errors
    ///
    /// The profile is unavailable or the worker cannot start.
    pub fn spawn(default_profile: &str, trust_anchors: &[Vec<u8>]) -> Result<Arc<Self>, String> {
        let default_profile = BrowserProfile::parse_configured(default_profile)?;
        let gate = AuthorizationGate::new();
        let client = Arc::new(ImpersonateClient::spawn(gate.clone(), trust_anchors)?);
        Ok(Arc::new(Self {
            gate,
            client,
            default_profile,
            #[cfg(feature = "test-hooks")]
            dispatch_pause: None,
            #[cfg(feature = "test-hooks")]
            stream_pauses: StreamPauses::default(),
        }))
    }

    /// Starts a backend paused after construction of its dormant stream.
    ///
    /// # Errors
    ///
    /// The profile is unavailable or the worker cannot start.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spawn_paused_for_test(
        default_profile: &str,
    ) -> Result<(Arc<Self>, DispatchPause), String> {
        let default_profile = BrowserProfile::parse_configured(default_profile)?;
        let gate = AuthorizationGate::new();
        let client = Arc::new(ImpersonateClient::spawn(gate.clone(), &[])?);
        let pause = DispatchPause::default();
        Ok((
            Arc::new(Self {
                gate,
                client,
                default_profile,
                dispatch_pause: Some(pause.clone()),
                stream_pauses: StreamPauses::default(),
            }),
            pause,
        ))
    }

    /// Starts a backend whose worker pauses after receiving a request command
    /// but before the synchronized real-send decision.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spawn_wire_paused_for_test(
        default_profile: &str,
    ) -> Result<(Arc<Self>, WireDispatchPause), String> {
        let default_profile = BrowserProfile::parse_configured(default_profile)?;
        let gate = AuthorizationGate::new();
        let (client, pause) = ImpersonateClient::spawn_wire_paused_for_test(gate.clone())?;
        Ok((
            Arc::new(Self {
                gate,
                client: Arc::new(client),
                default_profile,
                dispatch_pause: None,
                stream_pauses: StreamPauses::default(),
            }),
            pause,
        ))
    }

    /// Starts a backend whose worker pauses after final validation but before
    /// the cancellation-vs-physical-send decision.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spawn_start_decision_paused_for_test(
        default_profile: &str,
    ) -> Result<(Arc<Self>, WireDispatchPause), String> {
        let default_profile = BrowserProfile::parse_configured(default_profile)?;
        let gate = AuthorizationGate::new();
        let (client, pause) =
            ImpersonateClient::spawn_start_decision_paused_for_test(gate.clone())?;
        Ok((
            Arc::new(Self {
                gate,
                client: Arc::new(client),
                default_profile,
                dispatch_pause: None,
                stream_pauses: StreamPauses::default(),
            }),
            pause,
        ))
    }

    /// Starts a backend whose worker pauses after publishing response-head
    /// evidence but before exposing the synthetic response.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn spawn_response_head_paused_for_test(
        default_profile: &str,
    ) -> Result<(Arc<Self>, WireDispatchPause), String> {
        let default_profile = BrowserProfile::parse_configured(default_profile)?;
        let gate = AuthorizationGate::new();
        let (client, pause) = ImpersonateClient::spawn_response_head_paused_for_test(gate.clone())?;
        Ok((
            Arc::new(Self {
                gate,
                client: Arc::new(client),
                default_profile,
                dispatch_pause: None,
                stream_pauses: StreamPauses::default(),
            }),
            pause,
        ))
    }
}

#[cfg(feature = "test-hooks")]
impl ImpersonateBackend {
    /// bn-3a3c: the same backend, its streams paused at `pauses`.
    ///
    /// # Panics
    ///
    /// The backend is already shared.
    #[doc(hidden)]
    #[must_use]
    pub fn with_stream_pauses_for_test(self: Arc<Self>, pauses: StreamPauses) -> Arc<Self> {
        let mut backend = Arc::into_inner(self).expect("an unshared backend");
        backend.stream_pauses = pauses;
        Arc::new(backend)
    }
}

impl<S> Backend<S> for ImpersonateBackend {
    fn open<'a>(&'a self, cx: &'a Cx, checked: CheckedRequest<'a>) -> BackendOpen<'a, S> {
        Box::pin(async move {
            let (scope, expected) = match checked_scope(&checked, self.default_profile) {
                Ok(value) => value,
                Err(reason) => return Err(checked.refused(cx, reason)),
            };
            let profile = scope.profile.label();
            let authorization = match self.gate.authorize_for(checked.remaining(cx), &scope) {
                Ok(authorization) => authorization,
                // bn-zpj2: the reason is the scope check's own (an IP-literal
                // host, a header the backend cannot rebuild), so a refusal
                // says what it is about.
                Err(why) => {
                    return Err(
                        checked.refused(cx, format!("the checked request scope is invalid: {why}"))
                    );
                }
            };
            let request = teapot_impersonate::Request {
                authorization,
                scope,
            };
            let Ok(permit) = self.client.try_reserve_owned() else {
                return Err(checked.refused(cx, "the impersonate backend is busy"));
            };
            #[cfg_attr(not(feature = "test-hooks"), allow(unused_mut))]
            let mut stream = ImpersonateStream::new(permit, request, expected);
            #[cfg(feature = "test-hooks")]
            {
                stream.pauses = self.stream_pauses.clone();
            }
            #[cfg(feature = "test-hooks")]
            if let Some(pause) = &self.dispatch_pause {
                pause.arrive_and_wait();
            }
            Ok(checked.connected_impersonate(cx, stream, profile))
        })
    }
}

fn checked_scope(
    checked: &CheckedRequest<'_>,
    default_profile: BrowserProfile,
) -> Result<(RequestScope, Vec<u8>), &'static str> {
    let request = checked
        .request()
        .ok_or("the selected backend requires a final HTTP request")?;
    strict_request(request)?;
    let line = request
        .line
        .as_ref()
        .ok_or("the request line is malformed")?;
    if !matches!(line.method.as_bytes(), b"GET" | b"HEAD") {
        return Err("only bodyless GET and HEAD requests are supported");
    }
    if request.headers.count(b"upgrade") > 0
        || header_has_token(request, b"connection", b"upgrade")
        || header_has_token(request, b"proxy-connection", b"upgrade")
    {
        return Err("Upgrade requests require the native upstream backend");
    }
    if request.body.is_some() || request.trailers.is_some() {
        return Err("request content cannot be represented without changing it");
    }
    let path_and_query = std::str::from_utf8(line.target.as_bytes())
        .map_err(|_| "the request target is not UTF-8")?;
    if !path_and_query.starts_with('/') {
        return Err("the request target is not origin form");
    }
    let host = one_text_header(request, b"host", "Host is missing or ambiguous")?;
    let user_agents: Vec<&[u8]> = request.headers.get_all(b"user-agent").collect();
    if user_agents.len() > 1 {
        return Err("User-Agent is ambiguous");
    }
    let user_agent = match user_agents.first() {
        Some(value) => std::str::from_utf8(value).map_err(|_| "User-Agent is not UTF-8")?,
        None => "",
    };
    let tls_server_name = match &checked.target().host {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(address) => address.to_canonical().to_string(),
        _ => return Err("the checked host form is unsupported"),
    };
    let mut headers = Vec::with_capacity(request.headers.len());
    let mut names = BTreeSet::new();
    for header in &request.headers {
        if [
            b"host".as_slice(),
            b"user-agent",
            b"connection",
            b"proxy-connection",
            b"keep-alive",
            b"trailer",
            b"upgrade",
            b"te",
        ]
        .iter()
        .any(|reserved| header.name().eq_ignore_ascii_case(reserved))
        {
            continue;
        }
        if !names.insert(header.name().to_ascii_lowercase()) {
            return Err("duplicate headers cannot be rebuilt without changing their order");
        }
        let name = std::str::from_utf8(header.name())
            .map_err(|_| "a header name is not UTF-8")?
            .to_owned();
        let value = std::str::from_utf8(header.value())
            .map_err(|_| "a header value is not UTF-8")?
            .to_owned();
        headers.push((name, value));
    }
    let profile = profile_for_request(user_agent, &headers, default_profile)
        .map_err(|_| "User-Agent or client hints name an unavailable browser profile")?;
    let scope = RequestScope {
        profile,
        head: line.method.as_bytes() == b"HEAD",
        scheme: match checked.target().scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
            _ => return Err("the checked scheme is unsupported"),
        }
        .to_owned(),
        tls_server_name,
        checked_addr: checked.addr(),
        host_header: host.to_owned(),
        path_and_query: path_and_query.to_owned(),
        user_agent: user_agent.to_owned(),
        headers,
        accept_invalid_certificate: checked.accept_invalid_certificate(),
    };
    Ok((scope, request.raw_head.as_bytes().to_vec()))
}

fn strict_request(request: &Request) -> Result<(), &'static str> {
    if !request.anomalies.is_empty() {
        return Err("an anomalous request cannot be rebuilt safely");
    }
    if request.headers.count(b"content-length") > 0
        || request.headers.count(b"transfer-encoding") > 0
    {
        return Err("request framing headers cannot be rebuilt safely");
    }
    Ok(())
}

fn header_has_token(request: &Request, name: &[u8], token: &[u8]) -> bool {
    request.headers.get_all(name).any(|value| {
        value.split(|byte| *byte == b',').any(|part| {
            part.trim_ascii_start()
                .trim_ascii_end()
                .eq_ignore_ascii_case(token)
        })
    })
}

fn one_text_header<'a>(
    request: &'a Request,
    name: &[u8],
    reason: &'static str,
) -> Result<&'a str, &'static str> {
    if request.headers.count(name) != 1 {
        return Err(reason);
    }
    std::str::from_utf8(request.headers.get(name).ok_or(reason)?).map_err(|_| reason)
}

struct ResponseState {
    queue: VecDeque<Vec<u8>>,
    done: bool,
    cancelled: bool,
    error: Option<String>,
    waker: Option<Waker>,
}

struct SharedResponse {
    state: Mutex<ResponseState>,
    space: Condvar,
}

struct DispatchState {
    result: Option<Result<(), String>>,
    waker: Option<Waker>,
}

struct SharedDispatch {
    state: Mutex<DispatchState>,
    response: Arc<SharedResponse>,
}

/// A duplex facade: writes prove the existing adapter emitted exactly the
/// authorized rebuilt head; reads carry the transport response back through
/// the existing response phases.
pub struct ImpersonateStream {
    expected: Vec<u8>,
    written: usize,
    permit: Option<SendPermit<'static>>,
    request: Option<teapot_impersonate::Request>,
    cancellation: RequestCancellation,
    dispatch_cancel: crate::stop::DispatchCancelHandle,
    dispatch: Option<Arc<SharedDispatch>>,
    dispatched: bool,
    dispatch_error: Option<String>,
    ticket_bound: bool,
    lease_bound: bool,
    response: Arc<SharedResponse>,
    current: Option<(Vec<u8>, usize)>,
    /// bn-3a3c: whether the sandbox gate was consulted, and the
    /// registration that cancels this transaction in the gate's close.
    gate_bound: GateBinding,
    #[cfg(feature = "test-hooks")]
    pauses: StreamPauses,
}

/// bn-3a3c: a stream's binding to the sandbox gate of the task polling it.
#[derive(Debug)]
enum GateBinding {
    /// The gate has not been consulted yet.
    Unchecked,
    /// Polled outside any gated task.
    Ungated,
    /// The gate's close cancels this transaction; held only so that the
    /// registration ends with the stream.
    Bound(#[allow(dead_code, reason = "held for its Drop")] crate::browser::gate::OnClose),
}

/// bn-3a3c test seams in a gated stream's dispatch (an ungated one never
/// pauses): before the bridge worker is spawned, after it is spawned (the
/// polling task still inside its poll), and on the worker before it hands
/// the request to the transport and after the transport returned.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct StreamPauses {
    /// After the sandbox gate was consulted, before the worker is spawned.
    pub before_spawn: Option<DispatchPause>,
    /// After the worker was spawned, still inside the poll.
    pub after_spawn: Option<DispatchPause>,
    /// On the worker, before it hands the request to the transport.
    pub worker: Option<DispatchPause>,
    /// On the worker, after the transport returned (started or not).
    pub worker_done: Option<DispatchPause>,
}

#[cfg(feature = "test-hooks")]
impl StreamPauses {
    /// The seams that apply to `stream`: none unless it is gated.
    fn for_stream(&self, stream: &ImpersonateStream) -> Self {
        if matches!(stream.gate_bound, GateBinding::Bound(_)) {
            self.clone()
        } else {
            Self::default()
        }
    }
}

impl std::fmt::Debug for ImpersonateStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImpersonateStream")
            .field("written", &self.written)
            .field("expected", &self.expected.len())
            .finish_non_exhaustive()
    }
}

impl ImpersonateStream {
    fn new(
        permit: SendPermit<'static>,
        request: teapot_impersonate::Request,
        expected: Vec<u8>,
    ) -> Self {
        let cancellation = RequestCancellation::new();
        let dispatch_cancel: crate::stop::DispatchCancelHandle = Arc::new(cancellation.clone());
        let response = Arc::new(SharedResponse {
            state: Mutex::new(ResponseState {
                queue: VecDeque::new(),
                done: false,
                cancelled: false,
                error: None,
                waker: None,
            }),
            space: Condvar::new(),
        });
        Self {
            expected,
            written: 0,
            permit: Some(permit),
            request: Some(request),
            cancellation,
            dispatch_cancel,
            dispatch: None,
            dispatched: false,
            dispatch_error: None,
            ticket_bound: false,
            lease_bound: false,
            response,
            current: None,
            gate_bound: GateBinding::Unchecked,
            #[cfg(feature = "test-hooks")]
            pauses: StreamPauses::default(),
        }
    }

    /// bn-3a3c: binds this transaction to the sandbox-gate ticket of the
    /// task polling it, before the worker exists. A close of that ticket's
    /// generation then cancels the transaction synchronously, under the
    /// same lock as the worker's start decision: one cancelled first never
    /// starts. A ticket already revoked refuses the request here. Outside a
    /// gated task nothing is bound.
    fn bind_sandbox_gate(&mut self) -> io::Result<()> {
        if !matches!(self.gate_bound, GateBinding::Unchecked) {
            return Ok(());
        }
        self.gate_bound = match crate::browser::gate::current_ticket() {
            None => GateBinding::Ungated,
            Some(ticket) => {
                // The census first (th-ipnd1r): a renderer not verified
                // closes the gate here, and the registration below fails.
                let _ = ticket.allowed();
                let cancellation = self.cancellation.clone();
                let registered = ticket.on_close(Arc::new(move || {
                    let _ = cancellation.cancel();
                }));
                let Some(registered) = registered else {
                    return Err(crate::browser::gate::refusal());
                };
                GateBinding::Bound(registered)
            }
        };
        Ok(())
    }

    fn begin_dispatch(&mut self) -> io::Result<()> {
        let permit = self
            .permit
            .take()
            .ok_or_else(|| io::Error::other("impersonate dispatch permit is unavailable"))?;
        let request = self
            .request
            .take()
            .ok_or_else(|| io::Error::other("impersonate dispatch request is unavailable"))?;
        let shared = Arc::new(SharedDispatch {
            state: Mutex::new(DispatchState {
                result: None,
                waker: None,
            }),
            response: Arc::clone(&self.response),
        });
        let worker = Arc::clone(&shared);
        let cancellation = self.cancellation.clone();
        #[cfg(feature = "test-hooks")]
        let pauses = self.pauses.for_stream(self);
        thread::Builder::new()
            .name("teapot-impersonate-bridge".to_owned())
            .spawn(move || {
                #[cfg(feature = "test-hooks")]
                if let Some(pause) = &pauses.worker {
                    pause.arrive_and_wait();
                }
                deliver(permit, request, &cancellation, &worker);
                #[cfg(feature = "test-hooks")]
                if let Some(pause) = &pauses.worker_done {
                    pause.arrive_and_wait();
                }
            })
            .map_err(|error| io::Error::other(format!("cannot start response bridge: {error}")))?;
        self.dispatch = Some(shared);
        Ok(())
    }

    pub(super) fn cancel_transaction(&self) -> TransactionEvidence {
        self.cancellation.cancel()
    }

    pub(super) fn transaction_evidence(&self) -> TransactionEvidence {
        self.cancellation.evidence()
    }

    pub(super) fn bind_transaction_controls(
        &mut self,
        ticket: Option<&crate::stop::Ticket>,
        lease: &crate::gate::lease::Lease,
    ) {
        if !self.ticket_bound
            && let Some(ticket) = ticket
        {
            bind_ticket_control(&self.dispatch_cancel, ticket);
            self.ticket_bound = true;
        }
        if !self.lease_bound {
            bind_lease_control(&self.dispatch_cancel, lease);
            self.lease_bound = true;
        }
    }

    pub(super) fn limit_transaction_until(
        &mut self,
        expires_at: time::OffsetDateTime,
        clock: &SharedClock,
    ) -> io::Result<()> {
        // Sample monotonic time first so work between the two readings can
        // only shorten, never extend, the translated calendar deadline.
        let monotonic_now = clock.monotonic();
        let remaining = expires_at - clock.now_utc();
        let remaining = match std::time::Duration::try_from(remaining) {
            Ok(remaining) => remaining,
            Err(_) if remaining.is_negative() => std::time::Duration::ZERO,
            Err(_) => std::time::Duration::MAX,
        };
        let valid_until = monotonic_now.saturating_add(remaining);
        self.request
            .as_mut()
            .ok_or_else(|| io::Error::other("impersonate request already entered dispatch"))?
            .authorization
            .limit_dispatch_until(valid_until, || clock.monotonic())
            .map_err(io::Error::other)
    }
}

impl crate::stop::DispatchCancel for RequestCancellation {
    fn cancel_dispatch(&self) -> bool {
        self.cancel().may_have_emitted()
    }
}

fn bind_ticket_control(cancel: &crate::stop::DispatchCancelHandle, ticket: &crate::stop::Ticket) {
    ticket.bind_dispatch_cancel(cancel);
}

fn bind_lease_control(
    cancel: &crate::stop::DispatchCancelHandle,
    lease: &crate::gate::lease::Lease,
) {
    lease.bind_dispatch_cancel(cancel);
}

impl AsyncWrite for ImpersonateStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let end = match self.written.checked_add(buf.len()) {
            Some(end) if end <= self.expected.len() => end,
            _ => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the HTTP adapter wrote bytes outside the authorized head",
                )));
            }
        };
        if self.expected[self.written..end] != *buf {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the HTTP adapter changed the authorized rebuilt head",
            )));
        }
        self.written = end;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.written == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.written != self.expected.len() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the rebuilt request head was not written completely",
            )));
        }
        if self.dispatched {
            return Poll::Ready(Ok(()));
        }
        // bn-23vf: the gate's close cancelled this transaction (or would
        // refuse it): a task draining after the close sees the gate's
        // refusal, not the cancellation's error.
        if let Some(refused) = crate::browser::gate::refusal_if_revoked() {
            return Poll::Ready(Err(refused));
        }
        if let Some(error) = &self.dispatch_error {
            return Poll::Ready(Err(io::Error::other(error.clone())));
        }
        if self.dispatch.is_none()
            && let Err(error) = self.bind_sandbox_gate()
        {
            self.dispatch_error = Some(error.to_string());
            return Poll::Ready(Err(error));
        }
        #[cfg(feature = "test-hooks")]
        if self.dispatch.is_none()
            && let Some(pause) = &self.pauses.for_stream(&self).before_spawn
        {
            pause.arrive_and_wait();
        }
        if self.dispatch.is_none() {
            if let Err(error) = self.begin_dispatch() {
                self.dispatch_error = Some(error.to_string());
                return Poll::Ready(Err(error));
            }
            #[cfg(feature = "test-hooks")]
            if let Some(pause) = &self.pauses.for_stream(&self).after_spawn {
                pause.arrive_and_wait();
            }
        }
        let result = {
            let mut state = self
                .dispatch
                .as_ref()
                .expect("dispatch was started")
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let result = state.result.take();
            if result.is_none() {
                state.waker = Some(cx.waker().clone());
            }
            result
        };
        match result {
            Some(Ok(())) => {
                self.dispatched = true;
                Poll::Ready(Ok(()))
            }
            Some(Err(error)) => {
                self.dispatch_error = Some(error.clone());
                Poll::Ready(Err(io::Error::other(error)))
            }
            None => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ImpersonateStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // bn-23vf: as a gate-checked stream's read.
        if let Some(refused) = crate::browser::gate::refusal_if_revoked() {
            return Poll::Ready(Err(refused));
        }
        if let Some((chunk, offset)) = &mut self.current {
            let len = (chunk.len() - *offset).min(buf.remaining());
            buf.put_slice(&chunk[*offset..*offset + len]);
            *offset += len;
            if *offset == chunk.len() {
                self.current = None;
                self.response.space.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        let next = {
            let mut state = self
                .response
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(chunk) = state.queue.pop_front() {
                Some(Ok(chunk))
            } else if let Some(error) = state.error.take() {
                Some(Err(io::Error::other(error)))
            } else if state.done {
                return Poll::Ready(Ok(()));
            } else {
                state.waker = Some(cx.waker().clone());
                None
            }
        };
        match next {
            Some(Ok(chunk)) => {
                self.current = Some((chunk, 0));
                self.poll_read(cx, buf)
            }
            Some(Err(error)) => Poll::Ready(Err(error)),
            None => Poll::Pending,
        }
    }
}

impl Drop for ImpersonateStream {
    fn drop(&mut self) {
        self.cancellation.cancel();
        let mut state = self
            .response
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.cancelled = true;
        drop(state);
        self.response.space.notify_all();
    }
}

fn deliver(
    permit: SendPermit<'static>,
    request: teapot_impersonate::Request,
    cancellation: &RequestCancellation,
    dispatch: &Arc<SharedDispatch>,
) {
    let response = permit.send_controlled(request, cancellation);
    let response = match response {
        Ok(response) => {
            match response.address_evidence {
                AddressEvidence::FreshCheckedDial | AddressEvidence::ReusedExactTransport => {}
            }
            response
        }
        Err(error) => {
            finish_dispatch(dispatch, Err(error.clone()));
            finish_response(dispatch, Some(error));
            return;
        }
    };
    if let Err(error) = push(
        &dispatch.response,
        rebuilt_response_head(response.status, &response.headers),
    ) {
        finish_dispatch(dispatch, Err(error.clone()));
        finish_response(dispatch, Some(error));
        return;
    }
    // A successful synthetic flush means the real transport has produced a
    // response head. Relay/replay therefore keep every live wire control
    // through the whole uncertain Command::Send-to-wreq interval.
    finish_dispatch(dispatch, Ok(()));
    let result = (|| {
        while let Some(chunk) = response.body.recv()? {
            push(&dispatch.response, chunk)?;
        }
        Ok::<(), String>(())
    })();
    finish_response(dispatch, result.err());
}

fn finish_dispatch(dispatch: &SharedDispatch, result: Result<(), String>) {
    let mut state = dispatch
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    state.result = Some(result);
    let waker = state.waker.take();
    drop(state);
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn finish_response(dispatch: &SharedDispatch, error: Option<String>) {
    let mut state = dispatch
        .response
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(error) = error
        && !state.cancelled
    {
        state.error = Some(error);
    }
    state.done = true;
    let waker = state.waker.take();
    drop(state);
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn push(shared: &SharedResponse, bytes: Vec<u8>) -> Result<(), String> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    while state.queue.len() >= RESPONSE_QUEUE && !state.cancelled {
        state = shared
            .space
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner);
    }
    if state.cancelled {
        return Err("response consumer stopped".to_owned());
    }
    state.queue.push_back(bytes);
    let waker = state.waker.take();
    drop(state);
    if let Some(waker) = waker {
        waker.wake();
    }
    Ok(())
}

fn rebuilt_response_head(status: u16, headers: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} \r\n").into_bytes();
    for (name, value) in headers {
        if [
            "connection",
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "content-length",
            "trailer",
            "upgrade",
        ]
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{RequestCancellation, TransactionEvidence, bind_ticket_control};
    use crate::clock::SystemClock;
    use crate::gate::{Gate, GateSettings, RelayPolicy};
    use crate::stop::{StopController, StopReason, Work, WorkKind};

    #[test]
    fn authoritative_ticket_stop_cancels_without_polling_an_engine_future() {
        let clock = SystemClock::shared();
        let gate = Gate::unbound(
            GateSettings {
                required: false,
                relay: RelayPolicy::Allow,
            },
            clock.clone(),
        );
        let stop = StopController::new(gate, clock);
        let ticket = stop
            .admit(Work::new(WorkKind::Replay, "dormant impersonate dispatch"))
            .expect("admit ticket");
        let cancellation = RequestCancellation::new();
        let cancel: crate::stop::DispatchCancelHandle = Arc::new(cancellation.clone());
        bind_ticket_control(&cancel, &ticket);

        stop.stop(
            StopReason::Operator,
            "stop while the engine task is deliberately unpolled",
        );

        assert!(
            ticket.interruption().is_some(),
            "ticket stop is authoritative"
        );
        assert!(
            cancellation.is_cancelled(),
            "the typed ticket registration reaches the worker under the authoritative lock"
        );
        assert_eq!(
            cancellation.evidence(),
            TransactionEvidence::Dormant,
            "the authoritative stop won before physical dispatch"
        );
    }
}
