//! Checked browser-profile backend.
//!
//! The connector has already resolved and admitted the address. This module
//! translates only the final, normalized request into the transport crate's
//! exact authorization scope. Its synthetic duplex stream lets the existing
//! HTTP/1 request-write and response-read pipeline remain the wire owner.
//! Upstream, the transport speaks HTTP/2 or HTTP/1.1 as the server's ALPN
//! choice says (bn-2xtfq); the synthetic exchange is HTTP/1 either way.

use std::collections::{BTreeSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{Headers, Request};
use teapot_core::names::canonical::WireHost;
#[cfg(feature = "test-hooks")]
use teapot_impersonate::WireDispatchPause;
use teapot_impersonate::{
    AddressEvidence, AlpnPolicy, AuthorizationGate, BodyFraming, BrowserProfile, Concurrency,
    ImpersonateClient, Method, NotSelected, Phase, PhaseLimits, Protocol, RequestCancellation,
    RequestScope, SendPermit, TransactionEvidence, named_profile, validate_headers,
};

use teapot_store::config::proxy::ProxySettings;

use super::backend::{Backend, BackendOpen};
use super::connector::CheckedRequest;
use super::connector::RefusalReason;
use crate::browser::gate::CloseStep;
use crate::challenge::MissingProfile;
use crate::clock::SharedClock;
use crate::pipeline::headers_phase::DEFAULT_BUFFER_LIMIT;

const RESPONSE_QUEUE: usize = 4;

/// bn-10k0i: the impersonate backend's body idle bound under `proxy`.
///
/// It is the longest silence the native path allows a response body, the
/// upstream idle timeout or the event-stream one, whichever is longer. With the
/// event stream's limit off (`0`) an event stream through this backend is
/// still cut after the upstream idle timeout: the transport's reads are
/// always bounded.
#[must_use]
pub fn native_body_idle(proxy: &ProxySettings) -> Duration {
    proxy
        .upstream_idle_timeout
        .max(proxy.event_stream_idle_timeout.unwrap_or_default())
}

/// The setting behind [`ImpersonateStream::limit_response`]'s limit.
pub(crate) const RESPONSE_SETTING: &str = "`upstream-response-timeout-secs`";

/// What a flush may take past the sum of its phases' limits: the transport
/// starts each count a little after the engine's.
const PHASE_GRACE: Duration = Duration::from_secs(5);

/// bn-26unk: the limits a response timeout gives; the connect has its own.
const fn response_limits(response: Duration) -> PhaseLimits {
    PhaseLimits {
        turn: response,
        connect: Duration::ZERO,
        give_way: Duration::ZERO,
        head: response,
    }
}

fn default_body_idle() -> Duration {
    native_body_idle(&ProxySettings::default())
}

/// Engine-lifetime owner of the optional wreq worker and its authorization gate.
pub struct ImpersonateBackend {
    gate: AuthorizationGate,
    client: Arc<ImpersonateClient>,
    default_profile: BrowserProfile,
    /// bn-1x3zm: the most body bytes one request may carry. The stream holds
    /// the whole body before the transport sends it.
    body_limit: u64,
    /// bn-10k0i: the longest a response body may go without a byte from
    /// the peer ([`native_body_idle`]). The engine's reader of the body
    /// applies its own idle timeout too; this bounds the transport's body
    /// for itself.
    body_idle: Duration,
    /// bn-ykgl9: the bodies still coming in, all requests together.
    uploads: Arc<Uploads>,
    #[cfg(feature = "test-hooks")]
    dispatch_pause: Option<DispatchPause>,
    #[cfg(feature = "test-hooks")]
    stream_pauses: StreamPauses,
}

/// bn-ykgl9: the memory allocated for the bodies of requests whose client is
/// still sending, counted by capacity and before it is allocated. (While a
/// buffer moves to a larger one, its old memory may briefly exist too.)
///
/// Such a request holds no place in the queue, so the queue does not bound
/// them. They get the room the queue's own bodies may take: a whole body for
/// each request that may wait.
struct Uploads {
    held: AtomicU64,
    most: u64,
}

impl Uploads {
    fn new(concurrency: Concurrency, body_limit: u64) -> Arc<Self> {
        Arc::new(Self {
            held: AtomicU64::new(0),
            most: body_limit.saturating_mul(concurrency.queue.max(1) as u64),
        })
    }
}

/// One request's part of [`Uploads`], given back when it drops.
struct Held {
    uploads: Arc<Uploads>,
    bytes: u64,
}

impl Held {
    /// Makes this request's part `bytes`; refused when there is no room.
    fn grow_to(&mut self, bytes: u64) -> Result<(), RefusalReason> {
        let more = bytes.saturating_sub(self.bytes);
        self.uploads
            .held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(more)
                    .filter(|held| *held <= self.uploads.most)
            })
            .map_err(|_| {
                RefusalReason::new(
                    "teapot holds too many request bodies that are still coming in; retry when one ends",
                    format!(
                        "teapot already holds as much of the request bodies still coming in as it may, {} bytes in all (`buffer-limit-bytes` for each request that may wait for a turn); retry when one ends",
                        self.uploads.most
                    ),
                )
            })?;
        self.bytes += more;
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.uploads.held.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// bn-ykgl9: what became of a piece of a request the client is still sending
/// ([`ImpersonateStream::collect`]).
pub(crate) enum Upload {
    /// Held; more of the body is to come.
    More,
    /// The request is whole and has its place: write the same piece to hand
    /// it over.
    Whole,
    /// Refused; nothing was sent.
    Refused(RefusalReason),
    /// A stop, a revocation, a scope change or the end of the task's group
    /// cancelled it; nothing was sent.
    Cut,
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

    /// Whether something is, or was, held here.
    #[must_use]
    pub fn has_arrived(&self) -> bool {
        self.shared
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .arrived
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
        Self::spawn_with_body_limit(default_profile, trust_anchors, DEFAULT_BUFFER_LIMIT)
    }

    /// [`Self::spawn`] with the request-body limit: the proxy's buffer limit
    /// (`buffer-limit-bytes`), so that a body the relay would hold whole is
    /// the largest this backend sends (bn-1x3zm).
    ///
    /// # Errors
    ///
    /// The profile is unavailable or the worker cannot start.
    pub fn spawn_with_body_limit(
        default_profile: &str,
        trust_anchors: &[Vec<u8>],
        body_limit: u64,
    ) -> Result<Arc<Self>, String> {
        Self::spawn_with_limits(
            default_profile,
            trust_anchors,
            body_limit,
            Concurrency::default(),
            default_body_idle(),
        )
    }

    /// [`Self::spawn_with_body_limit`] with the requests it runs at once
    /// (bn-8og9q): `per_host` is `[jobs] concurrency`, the engine's limit of
    /// requests at once to one host; past it a request waits for a turn,
    /// and past `queue` waiting requests one is refused. `body_idle` bounds
    /// each wait for a response body's next byte ([`native_body_idle`]).
    ///
    /// # Errors
    ///
    /// The profile is unavailable or the worker cannot start.
    pub fn spawn_with_limits(
        default_profile: &str,
        trust_anchors: &[Vec<u8>],
        body_limit: u64,
        concurrency: Concurrency,
        body_idle: Duration,
    ) -> Result<Arc<Self>, String> {
        let default_profile = BrowserProfile::parse_configured(default_profile)?;
        let gate = AuthorizationGate::new();
        let client = Arc::new(ImpersonateClient::spawn_with(
            gate.clone(),
            trust_anchors,
            concurrency,
        )?);
        Ok(Arc::new(Self {
            gate,
            client,
            default_profile,
            body_limit,
            body_idle,
            uploads: Uploads::new(concurrency, body_limit),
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
                body_limit: DEFAULT_BUFFER_LIMIT,
                body_idle: default_body_idle(),
                uploads: Uploads::new(Concurrency::default(), DEFAULT_BUFFER_LIMIT),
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
                body_limit: DEFAULT_BUFFER_LIMIT,
                body_idle: default_body_idle(),
                uploads: Uploads::new(Concurrency::default(), DEFAULT_BUFFER_LIMIT),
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
                body_limit: DEFAULT_BUFFER_LIMIT,
                body_idle: default_body_idle(),
                uploads: Uploads::new(Concurrency::default(), DEFAULT_BUFFER_LIMIT),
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
                body_limit: DEFAULT_BUFFER_LIMIT,
                body_idle: default_body_idle(),
                uploads: Uploads::new(Concurrency::default(), DEFAULT_BUFFER_LIMIT),
                dispatch_pause: None,
                stream_pauses: StreamPauses::default(),
            }),
            pause,
        ))
    }
}

#[cfg(feature = "test-hooks")]
impl ImpersonateBackend {
    /// bn-8og9q: waits at most `bound` until `count` requests wait for a
    /// turn on their host, and says whether they do.
    #[doc(hidden)]
    #[must_use]
    pub fn wait_until_waiting_for_turn(&self, count: usize, bound: Duration) -> bool {
        self.client.wait_until_waiting_for_turn(count, bound)
    }

    /// bn-10k0i: waits at most `bound` until no request is left in the
    /// transport: no wait registered on its revocation or stop signals and
    /// no place reserved on any host. Says whether that holds.
    #[doc(hidden)]
    #[must_use]
    pub fn wait_until_idle(&self, bound: Duration) -> bool {
        self.client.wait_until_idle(bound)
    }

    /// bn-ykgl9: the memory held for bodies whose clients are still sending.
    #[doc(hidden)]
    #[must_use]
    pub fn held_upload_bytes(&self) -> u64 {
        self.uploads.held.load(Ordering::Acquire)
    }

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
            // bn-1x3zm: the stream holds the whole body before the transport
            // sends it, so a body past the limit is refused before a dial. A
            // chunked one is stopped at the limit as it is written, still
            // before any byte is sent.
            if let BodyFraming::Length(length) = scope.framing
                && length > self.body_limit
            {
                return Err(checked.refused(
                    cx,
                    RefusalReason::new(
                        BODY_OVER_LIMIT,
                        format!(
                            "the request body ({length} bytes) is larger than the impersonate backend's request-body limit ({} bytes, `buffer-limit-bytes`)",
                            self.body_limit
                        ),
                    ),
                ));
            }
            let framing = scope.framing;
            let profile = scope.profile.label();
            let authorization = match self.gate.authorize_for(checked.remaining(cx), &scope) {
                Ok(authorization) => authorization,
                // bn-zpj2: the reason is the scope check's own (an IP-literal
                // host, a header the backend cannot rebuild), so a refusal
                // says what it is about.
                Err(why) => {
                    let chars = unsendable_chars(&scope);
                    let reason = if scope.tls_server_name.parse::<IpAddr>().is_ok() {
                        ADDRESS_HOST.into()
                    } else if chars.is_empty() {
                        invalid_scope(&why)
                    } else {
                        RefusalReason::url(&chars)
                    };
                    return Err(checked.refused(cx, reason));
                }
            };
            // bn-2xtfq: the profile's ALPN (h2 first) where the Host field
            // allows it; a clearance earned under http/1.1 narrows it before
            // dispatch (`ImpersonateStream::narrow_to_http1`).
            let request = teapot_impersonate::Request {
                authorization,
                scope,
                body: Vec::new(),
                alpn: AlpnPolicy::Profile,
                body_idle: self.body_idle,
                limits: PhaseLimits {
                    connect: checked.remaining(cx),
                    give_way: checked.connect_limit(),
                    ..response_limits(ProxySettings::default().upstream_response_timeout)
                },
            };
            let connect_limit = checked.connect_limit();
            // bn-8og9q: a place on the request's host, in flight or waiting
            // for a turn. Only a full queue refuses, here, before the final
            // spend and before any byte is sent.
            // bn-ykgl9: a request whose client still sends its body gets the
            // place once the body is whole, so slow clients cannot fill the
            // queue. A queue full now refuses it here too, before the client
            // sends a body for nothing.
            let permit = match self.client.reserve_owned(&request.scope) {
                Ok(permit) => permit,
                Err(why) => return Err(checked.refused(cx, queue_full(why))),
            };
            let uploading =
                checked.relayed() && !matches!(framing, BodyFraming::None | BodyFraming::Length(0));
            let permit = (!uploading).then_some(permit);
            // Any other request has its place already, so the queue bounds
            // what it reserves here for the length it declared.
            let body = if uploading {
                BodyIntake::uploading(framing, self.body_limit, &self.uploads)
            } else {
                BodyIntake::new(framing, self.body_limit)
            };
            let mut stream = ImpersonateStream::new(permit, request, expected, body, connect_limit);
            stream.upload = uploading.then(|| Uploading {
                client: Arc::clone(&self.client),
            });
            #[cfg(feature = "test-hooks")]
            {
                stream.pauses = self.stream_pauses.clone();
                if let Some(pause) = &stream.pauses.for_stream(&stream).before_scope_hold {
                    pause.arrive_and_wait();
                }
            }
            stream.scope = match checked.hold_scope(&stream.dispatch_cancel) {
                Ok(hold) => hold,
                Err(kind) => return Err(checked.failed_with(cx, kind)),
            };
            #[cfg(feature = "test-hooks")]
            if let Some(pause) = &self.dispatch_pause {
                pause.arrive_and_wait();
            }
            Ok(checked.connected_impersonate(cx, stream, profile))
        })
    }
}

/// What a job's client is told when its browser has no profile. The version
/// is request data, so only the operator's text has it (bn-16w2u).
const NO_PROFILE: &str = "User-Agent or client hints name an unavailable browser profile";

/// What it is told when they contradict each other or cannot be read.
const UNFIT_HEADERS: &str =
    "User-Agent and client hints do not fit together or name no usable version";

/// bn-2dm1e: the characters of a refused request's path and query that the
/// backend's own check does not take, each asked alone. Empty when the request
/// is refused for something else (its host, a header, the target's form).
fn unsendable_chars(scope: &RequestScope) -> BTreeSet<char> {
    let gate = AuthorizationGate::new();
    let refuses = |target: String| {
        let scope = RequestScope {
            path_and_query: target,
            ..scope.clone()
        };
        gate.authorize_for(Duration::ZERO, &scope).is_err()
    };
    if refuses("/".to_owned()) {
        return BTreeSet::new();
    }
    let (path, query) = scope
        .path_and_query
        .split_once('?')
        .unwrap_or((&scope.path_and_query, ""));
    let mut found = BTreeSet::new();
    for (part, before) in [(path, "/"), (query, "/?")] {
        let chars: BTreeSet<char> = part
            .chars()
            .filter(|c| !c.is_ascii_alphanumeric() && *c != '/')
            .collect();
        found.extend(
            chars
                .into_iter()
                .filter(|c| refuses(format!("{before}{c}"))),
        );
    }
    found
}

/// What anyone is told of a host that is an address.
const ADDRESS_HOST: &str = "it needs a host name, and the host is an IP address";

fn invalid_scope(why: &str) -> RefusalReason {
    RefusalReason::new(
        "the request has a host, header or target this backend cannot send unchanged",
        format!("the checked request scope is invalid: {why}"),
    )
}

/// The profile a request's headers name, and the headers as the transport
/// takes them.
type ProfiledHeaders = (Option<BrowserProfile>, Vec<(String, String)>);

/// Why the backend sends no request with a given set of headers.
pub(crate) enum Unfit {
    /// Their browser version has no profile.
    NoProfile(MissingProfile),
    /// Any other reason.
    Other(RefusalReason),
}

impl From<&'static str> for Unfit {
    fn from(reason: &'static str) -> Self {
        Self::Other(reason.into())
    }
}

impl From<Unfit> for RefusalReason {
    fn from(unfit: Unfit) -> Self {
        match unfit {
            Unfit::NoProfile(missing) => no_profile(&missing),
            Unfit::Other(reason) => reason,
        }
    }
}

/// th-35wfhd: the one answer to whether the backend sends a request with
/// these final headers. It gives them as the transport takes them, and the
/// profile of the browser they name (`None`: the configured default).
///
/// The dial sends what this returns, and an automatic switch happens only
/// for a request it accepts ([`crate::challenge::BrowserFit`]), so a host is
/// not switched for a client whose every request would then be refused. Host,
/// the target, the method and the body are one request's own and are checked
/// at the dial.
pub(crate) fn browser_headers(fields: &Headers) -> Result<ProfiledHeaders, Unfit> {
    let user_agents: Vec<&[u8]> = fields.get_all(b"user-agent").collect();
    let user_agent = match user_agents.as_slice() {
        [] => "",
        [value] => std::str::from_utf8(value).map_err(|_| "User-Agent is not UTF-8")?,
        _ => return Err("User-Agent is ambiguous".into()),
    };
    let mut headers = Vec::with_capacity(fields.len());
    for header in fields {
        // bn-2nl0c: the head is already written for the next hop, so the
        // fields the client's Connection named are gone and it says no more
        // than keep-alive.
        let keep_alive =
            header.is(b"connection") && header.value().eq_ignore_ascii_case(b"keep-alive");
        if !keep_alive
            && [
                b"host".as_slice(),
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
        let name = std::str::from_utf8(header.name())
            .map_err(|_| "a header name is not UTF-8")?
            .to_owned();
        let value = std::str::from_utf8(header.value())
            .map_err(|_| "a header value is not UTF-8")?
            .to_owned();
        headers.push((name, value));
    }
    let profile = named_profile(user_agent, &headers).map_err(|why| match why {
        NotSelected::Missing(missing) => Unfit::NoProfile(MissingProfile {
            browser: missing.named.name(),
            newest: missing.newest.name(),
        }),
        NotSelected::Unusable(why) => Unfit::Other(RefusalReason::new(
            UNFIT_HEADERS,
            format!("{UNFIT_HEADERS}: {why}"),
        )),
    })?;
    validate_headers(&headers).map_err(|why| Unfit::Other(invalid_scope(&why)))?;
    Ok((profile, headers))
}

fn no_profile(missing: &MissingProfile) -> RefusalReason {
    RefusalReason::new(
        NO_PROFILE,
        format!(
            "the User-Agent or client hints (the client's, or a stored clearance's) name {}, {}, \
             and teapot does not send another version's TLS hello under that name; use a browser \
             version that has a profile, or send the host with native",
            missing.browser,
            missing.why(),
        ),
    )
}

fn queue_full(why: String) -> RefusalReason {
    RefusalReason::new(
        "the backend's queue is full; retry when a request ends",
        why,
    )
}

/// bn-ykgl9: what a stream holds while the client sends the body.
struct Uploading {
    /// Gives the request its place once the body is whole.
    client: Arc<ImpersonateClient>,
}

fn checked_scope(
    checked: &CheckedRequest<'_>,
    default_profile: BrowserProfile,
) -> Result<(RequestScope, Vec<u8>), RefusalReason> {
    let request = checked
        .request()
        .ok_or("the selected backend requires a final HTTP request")?;
    if !request.anomalies.is_empty() {
        return Err("an anomalous request cannot be rebuilt safely".into());
    }
    let line = request
        .line
        .as_ref()
        .ok_or("the request line is malformed")?;
    let method = Method::parse(line.method.as_bytes())
        .ok_or("only GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS requests are supported")?;
    let framing = body_framing(request)?;
    if request.headers.count(b"upgrade") > 0
        || header_has_token(request, b"connection", b"upgrade")
        || header_has_token(request, b"proxy-connection", b"upgrade")
    {
        return Err("Upgrade requests require the native upstream backend".into());
    }
    // bn-1x3zm: the body itself is what the adapter writes after the head
    // (the stream reads it by `framing`); a request's trailers cannot be
    // sent unchanged.
    if request.trailers.is_some() {
        return Err("request trailers cannot be sent without changing them".into());
    }
    let path_and_query = std::str::from_utf8(line.target.as_bytes())
        .map_err(|_| "the request target is not UTF-8")?;
    let server_wide = method == Method::Options && path_and_query == "*";
    if !server_wide && !path_and_query.starts_with('/') {
        return Err("the request target is not origin form".into());
    }
    let host = one_text_header(request, b"host", "Host is missing or ambiguous")?;
    let tls_server_name = match &checked.target().host {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(address) => address.to_canonical().to_string(),
        _ => return Err("the checked host form is unsupported".into()),
    };
    let (profile, headers) = browser_headers(&request.headers)?;
    let scope = RequestScope {
        profile: profile.unwrap_or(default_profile),
        method,
        framing,
        scheme: match checked.target().scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
            _ => return Err("the checked scheme is unsupported".into()),
        }
        .to_owned(),
        tls_server_name,
        checked_addr: checked.addr(),
        host_header: host.to_owned(),
        path_and_query: path_and_query.to_owned(),
        headers,
        accept_invalid_certificate: checked.accept_invalid_certificate(),
    };
    Ok((scope, request.raw_head.as_bytes().to_vec()))
}

/// bn-1x3zm: the body framing the head declares, when the transport can send
/// it unchanged: one decimal `Content-Length`, or one `Transfer-Encoding:
/// chunked`. The header stays in the rebuilt request at its own place.
fn body_framing(request: &Request) -> Result<BodyFraming, &'static str> {
    let lengths: Vec<&[u8]> = request.headers.get_all(b"content-length").collect();
    let codings: Vec<&[u8]> = request.headers.get_all(b"transfer-encoding").collect();
    match (lengths.as_slice(), codings.as_slice()) {
        ([], []) => Ok(BodyFraming::None),
        ([length], []) => {
            if length.is_empty() || !length.iter().all(u8::is_ascii_digit) {
                return Err("Content-Length is not a decimal number");
            }
            std::str::from_utf8(length)
                .ok()
                .and_then(|length| length.parse().ok())
                .map(BodyFraming::Length)
                .ok_or("Content-Length is too large")
        }
        ([], [coding]) if coding.eq_ignore_ascii_case(b"chunked") => Ok(BodyFraming::Chunked),
        ([], [_]) => Err("only Transfer-Encoding: chunked can be sent without changing it"),
        _ => Err("the request body framing is ambiguous"),
    }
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
    /// bn-2xtfq: the protocol the response head came over.
    protocol: Option<Protocol>,
}

struct SharedDispatch {
    state: Mutex<DispatchState>,
    response: Arc<SharedResponse>,
}

/// A duplex facade: writes prove the existing adapter emitted exactly the
/// authorized rebuilt head; reads carry the transport response back through
/// the existing response phases.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent once-only steps of the dispatch"
)]
pub struct ImpersonateStream {
    expected: Vec<u8>,
    written: usize,
    /// bn-1x3zm: the body the adapter writes after the head.
    body: BodyIntake,
    permit: Option<SendPermit<'static>>,
    request: Option<teapot_impersonate::Request>,
    cancellation: RequestCancellation,
    dispatch_cancel: crate::stop::DispatchCancelHandle,
    dispatch: Option<Arc<SharedDispatch>>,
    dispatched: bool,
    /// bn-ykgl9: the client is still sending the body ([`Self::collect`]).
    upload: Option<Uploading>,
    /// Bytes that [`Self::collect`] took and that are written once more, to
    /// hand the request over.
    collected: usize,
    dispatch_error: Option<String>,
    /// bn-20hlw: joined the group of requests that end with its task.
    group_bound: bool,
    ticket_bound: bool,
    lease_bound: bool,
    /// bn-1wv04: a scope change withdraws the request until it starts.
    scope: Option<crate::gate::scope::ScopeHold>,
    /// bn-26unk: each phase's limit ([`Self::limit_response`]).
    limits: PhaseLimits,
    /// The whole connect timeout, of which `limits.connect` is what the
    /// look-up before it left.
    connect_limit: Duration,
    /// The setting `limits.turn` and `limits.head` come from.
    response_setting: &'static str,
    response: Arc<SharedResponse>,
    current: Option<(Vec<u8>, usize)>,
    /// bn-2xtfq: the TLS hello's ALPN offer (`Request::offers_http2`).
    offer: teapot_core::session::AlpnOffer,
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

/// bn-3a3c test seams in a gated stream's dispatch (an ungated one pauses
/// only with [`ungated`](Self::ungated)): before the bridge worker is spawned, after it is spawned (the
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
    /// On the worker, after the transport returned (started or not) and,
    /// for a response, its body ended.
    pub worker_done: Option<DispatchPause>,
    /// bn-1ek8s: inside a response read's poll, after the response head
    /// came, that finds nothing yet.
    pub empty_read: Option<DispatchPause>,
    /// bn-20hlw: before a request that has not started is cut by its own
    /// owner (dropped, or its wait ended), as opposed to by a control.
    pub before_unsent_cut: Option<DispatchPause>,
    /// bn-1wv04: after the last scope check on the way here, before the
    /// request is registered with the scope in force.
    pub before_scope_hold: Option<DispatchPause>,
    /// bn-1ek8s: an ungated stream pauses too.
    pub ungated: bool,
}

#[cfg(feature = "test-hooks")]
impl StreamPauses {
    /// The seams that apply to `stream`: none unless it is gated or the
    /// test asked for ungated ones.
    fn for_stream(&self, stream: &ImpersonateStream) -> Self {
        if self.ungated || matches!(stream.gate_bound, GateBinding::Bound(_)) {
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
        permit: Option<SendPermit<'static>>,
        request: teapot_impersonate::Request,
        expected: Vec<u8>,
        body: BodyIntake,
        connect_limit: Duration,
    ) -> Self {
        let limits = request.limits;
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
            body,
            permit,
            offer: alpn_offer(&request),
            request: Some(request),
            cancellation,
            dispatch_cancel,
            dispatch: None,
            dispatched: false,
            upload: None,
            collected: 0,
            dispatch_error: None,
            group_bound: false,
            ticket_bound: false,
            lease_bound: false,
            scope: None,
            limits,
            connect_limit,
            response_setting: RESPONSE_SETTING,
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
                let registered = ticket.on_close(Arc::new(move |step| match step {
                    CloseStep::Cancel => {
                        let _ = cancellation.decide_cancel();
                    }
                    CloseStep::Wake => cancellation.wake_cancelled(),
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
        let mut request = self
            .request
            .take()
            .ok_or_else(|| io::Error::other("impersonate dispatch request is unavailable"))?;
        request.body = self.body.take();
        let shared = Arc::new(SharedDispatch {
            state: Mutex::new(DispatchState {
                result: None,
                waker: None,
                protocol: None,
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

    /// bn-2xtfq: whether this transaction's TLS hello offers `h2`, then
    /// `http/1.1` (the browser profile's list), rather than `http/1.1` only.
    pub(super) const fn offers_http2(&self) -> bool {
        matches!(self.offer, teapot_core::session::AlpnOffer::H2Http1)
    }

    /// bn-2xtfq: makes the TLS hello offer `http/1.1` only, for a request
    /// that carries a clearance earned under that offer.
    ///
    /// # Errors
    ///
    /// The request already went to the transport.
    pub(super) fn narrow_to_http1(&mut self) -> io::Result<()> {
        let request = self
            .request
            .as_mut()
            .ok_or_else(|| io::Error::other("impersonate request already entered dispatch"))?;
        request.alpn = AlpnPolicy::Http1Only;
        self.offer = alpn_offer(request);
        Ok(())
    }

    /// bn-2xtfq: the ALPN id of the protocol the response head came over;
    /// `None` until it came.
    pub(super) fn negotiated_alpn(&self) -> Option<&'static [u8]> {
        let dispatch = self.dispatch.as_ref()?;
        let state = dispatch
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.protocol.map(Protocol::alpn_id)
    }

    pub(super) fn cancel_transaction(&self) -> TransactionEvidence {
        #[cfg(feature = "test-hooks")]
        if self.dispatch.is_some()
            && self.cancellation.evidence() == TransactionEvidence::Dormant
            && let Some(pause) = &self.pauses.for_stream(self).before_unsent_cut
        {
            pause.arrive_and_wait();
        }
        self.cancellation.cancel()
    }

    /// bn-26unk: gives the request the native response timeout, `limit`,
    /// twice, as native does: for the wait for a turn (native: for a stream
    /// of a full HTTP/2 connection), and for the response head once the
    /// connection is open. `setting` names it in a time-out's message.
    /// Returns how long the flush may take in all; the transport ends each
    /// phase itself, so only a transport that hangs reaches it.
    pub(super) const fn limit_response(
        &mut self,
        limit: Duration,
        setting: &'static str,
    ) -> Duration {
        if let Some(request) = self.request.as_mut() {
            self.limits = PhaseLimits {
                connect: self.limits.connect,
                give_way: self.limits.give_way,
                ..response_limits(limit)
            };
            request.limits = self.limits;
            self.response_setting = setting;
        }
        let PhaseLimits {
            turn,
            connect,
            head,
            give_way: _,
        } = self.limits;
        turn.saturating_add(connect)
            .saturating_add(head)
            .saturating_add(PHASE_GRACE)
    }

    /// bn-26unk: lets a clearance or backend change that waits for `lease`
    /// cut the request after the connect timeout. The lease lasts until the
    /// response head, which may take the response timeout, and while a change
    /// waits no other request with a clearance starts.
    pub(super) fn yield_to_change(&self, lease: &mut crate::clearance::EmissionLease) {
        let cancellation = self.cancellation.clone();
        lease.give_way(&crate::clearance::GiveWay(Arc::new(move || {
            cancellation.give_way();
        })));
    }

    /// bn-26unk: the phase that ran out of time, and what to say about it:
    /// the phase, its limit and the setting that changes it.
    pub(super) fn timed_out(&self) -> Option<(Phase, String)> {
        let phase = self.cancellation.timed_out()?;
        let limit = |limit| crate::replay::send::limit_text(limit);
        let text = match phase {
            Phase::Turn => format!(
                "the request waited {} ({}) for its turn on the host, whose requests in flight did not end; nothing was sent",
                limit(self.limits.turn),
                self.response_setting
            ),
            Phase::Connect => format!(
                "the connection was not open within {} (`upstream-connect-timeout-secs`); nothing was sent",
                limit(self.connect_limit)
            ),
            Phase::Head => format!(
                "the server sent no response head within {} ({}) of the open connection",
                limit(self.limits.head),
                self.response_setting
            ),
        };
        Some((phase, text))
    }

    /// bn-ykgl9: whether the client is still sending the request. Until it
    /// is whole, nothing is handed to the transport, and the request holds
    /// no place on its host.
    pub(crate) const fn is_uploading(&self) -> bool {
        self.upload.is_some()
    }

    /// bn-ykgl9: takes the next bytes of a request the client is still
    /// sending. The last ones give the request its place on the host and a
    /// fresh bound for the hand-over.
    ///
    /// The gate decided before the body came. What it decided is still
    /// watched here (each control cancels this transaction directly), and
    /// checked again by the transport when the request is handed over and
    /// when it starts.
    pub(super) fn collect(&mut self, bytes: &[u8]) -> Upload {
        if self.cancellation.is_cancelled() {
            return Upload::Cut;
        }
        let Some(upload) = self.upload.take() else {
            return Upload::Whole;
        };
        if let Err(reason) = self.take(bytes) {
            return Upload::Refused(reason);
        }
        if self.written < self.expected.len() || !self.body.is_complete() {
            self.upload = Some(upload);
            return Upload::More;
        }
        let Some(request) = self.request.as_mut() else {
            return Upload::Cut;
        };
        match upload.client.reserve_owned(&request.scope) {
            Ok(permit) => self.permit = Some(permit),
            Err(why) => return Upload::Refused(queue_full(why)),
        }
        // From here the queue bounds what the request holds.
        self.body.held = None;
        if let Err(why) = request.authorization.body_arrived(self.connect_limit) {
            self.dispatch_error = Some(why);
        }
        self.collected = bytes.len();
        Upload::Whole
    }

    /// Checks `bytes` against the authorized head, byte for byte, and reads
    /// what follows it as the body, by the head's own framing (bn-1x3zm).
    fn take(&mut self, bytes: &[u8]) -> Result<(), RefusalReason> {
        let (head, body) = bytes.split_at(bytes.len().min(self.expected.len() - self.written));
        let end = self.written + head.len();
        if self.expected[self.written..end] != *head {
            return Err("the HTTP adapter changed the authorized rebuilt head".into());
        }
        self.written = end;
        if body.is_empty() {
            return Ok(());
        }
        if self.dispatch.is_some() {
            return Err("the HTTP adapter wrote bytes after the request was dispatched".into());
        }
        self.body.write(body)
    }

    /// bn-1wv04: why a scope change withdrew the request, if one did.
    pub(super) fn scope_refusal(&self) -> Option<crate::gate::Refusal> {
        self.scope.as_ref()?.refusal()
    }

    pub(super) fn transaction_evidence(&self) -> TransactionEvidence {
        self.cancellation.evidence()
    }

    pub(super) fn bind_transaction_controls(
        &mut self,
        ticket: Option<&crate::stop::Ticket>,
        lease: &crate::gate::lease::Lease,
    ) {
        if !self.group_bound {
            super::cut_group::CutGroup::join_current(&self.dispatch_cancel);
            self.group_bound = true;
        }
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
        let remaining = match Duration::try_from(remaining) {
            Ok(remaining) => remaining,
            Err(_) if remaining.is_negative() => Duration::ZERO,
            Err(_) => Duration::MAX,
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

/// bn-1x3zm: the request body the HTTP adapter writes after the checked
/// head, read by the head's own framing and held whole, at most `limit`
/// bytes, until the transport sends it. A chunked body is kept de-chunked
/// (the transport chunks it again); chunk extensions and trailers cannot be
/// sent unchanged, so they are refused before anything is sent.
struct BodyIntake {
    limit: u64,
    bytes: Vec<u8>,
    state: Intake,
    /// bn-ykgl9: while the client sends the body, the room `bytes` takes of
    /// what such bodies share. After `bytes`, so it is given back last.
    held: Option<Held>,
}

enum Intake {
    /// Bodyless: any byte after the head is refused.
    None,
    /// So many bytes of a `Content-Length` body to go.
    Length(u64),
    /// A chunk-size line read so far, up to its LF.
    Size(Vec<u8>),
    /// So many data bytes of the current chunk to go.
    Data(u64),
    /// The CRLF after a chunk's data: how many of its bytes were read.
    DataEnd(usize),
    /// The CRLF after the last chunk: how many of its bytes were read.
    End(usize),
    /// The whole body was read.
    Done,
}

/// What a job's client is told of a body past the limit.
const BODY_OVER_LIMIT: &str =
    "the request body is larger than the impersonate backend's request-body limit";

/// The longest chunk-size line taken: 16 hex digits and its CRLF.
const MAX_SIZE_LINE: usize = 18;

impl BodyIntake {
    fn new(framing: BodyFraming, limit: u64) -> Self {
        let (state, capacity) = match framing {
            BodyFraming::None => (Intake::None, 0),
            BodyFraming::Length(length) => (
                Intake::Length(length),
                usize::try_from(length.min(limit)).unwrap_or(0),
            ),
            BodyFraming::Chunked => (Intake::Size(Vec::new()), 0),
        };
        Self {
            limit,
            bytes: Vec::with_capacity(capacity),
            state,
            held: None,
        }
    }

    /// The body of a client that is still sending: it reserves nothing for
    /// the length it declares, and takes its memory from `uploads`.
    fn uploading(framing: BodyFraming, limit: u64, uploads: &Arc<Uploads>) -> Self {
        let state = match framing {
            BodyFraming::None => Intake::None,
            BodyFraming::Length(length) => Intake::Length(length),
            BodyFraming::Chunked => Intake::Size(Vec::new()),
        };
        Self {
            limit,
            bytes: Vec::new(),
            state,
            held: Some(Held {
                uploads: Arc::clone(uploads),
                bytes: 0,
            }),
        }
    }

    /// Makes room for `more` bytes, of at most `left` the body may still
    /// bring. The buffer doubles, so a body is copied a few times only, but
    /// never grows past what the body can need.
    fn grow(&mut self, more: usize, left: u64) -> Result<(), RefusalReason> {
        let len = self.bytes.len();
        let need = len + more;
        let capacity = self.bytes.capacity();
        if need <= capacity {
            return Ok(());
        }
        let most = usize::try_from((len as u64).saturating_add(left)).unwrap_or(usize::MAX);
        let next = capacity.saturating_mul(2).min(most).max(need);
        if let Some(held) = &mut self.held {
            held.grow_to(next as u64)?;
        }
        self.bytes.reserve_exact(next - len);
        Ok(())
    }

    const fn is_complete(&self) -> bool {
        matches!(self.state, Intake::None | Intake::Length(0) | Intake::Done)
    }

    /// The body read so far (all of it once complete).
    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }

    fn write(&mut self, mut buf: &[u8]) -> Result<(), RefusalReason> {
        while let Some((&byte, rest)) = buf.split_first() {
            match &mut self.state {
                Intake::None => {
                    return Err("the HTTP adapter wrote bytes outside the authorized head".into());
                }
                Intake::Length(0) | Intake::Done => {
                    return Err("the HTTP adapter wrote bytes after the request body".into());
                }
                Intake::Length(left) => {
                    let n = buf.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                    let whole = *left;
                    *left -= n as u64;
                    self.grow(n, whole)?;
                    self.bytes.extend_from_slice(&buf[..n]);
                    buf = &buf[n..];
                    continue;
                }
                Intake::Data(left) => {
                    let n = buf.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                    *left -= n as u64;
                    if *left == 0 {
                        self.state = Intake::DataEnd(0);
                    }
                    // More chunks may follow, up to the limit.
                    self.grow(n, self.limit.saturating_sub(self.bytes.len() as u64))?;
                    self.bytes.extend_from_slice(&buf[..n]);
                    buf = &buf[n..];
                    continue;
                }
                Intake::Size(line) if byte == b'\n' => {
                    let digits = line
                        .strip_suffix(b"\r")
                        .filter(|digits| !digits.is_empty())
                        .ok_or("the chunked request body is malformed")?;
                    if digits.contains(&b';') {
                        return Err("chunk extensions cannot be sent without changing them".into());
                    }
                    let size = std::str::from_utf8(digits)
                        .ok()
                        .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                        .ok_or("the chunked request body is malformed")?;
                    let total = (self.bytes.len() as u64).saturating_add(size);
                    if total > self.limit {
                        return Err(RefusalReason::new(
                            BODY_OVER_LIMIT,
                            "the chunked request body is larger than the impersonate backend's request-body limit (`buffer-limit-bytes`)",
                        ));
                    }
                    self.state = if size == 0 {
                        Intake::End(0)
                    } else {
                        Intake::Data(size)
                    };
                }
                Intake::Size(line) => {
                    if line.len() >= MAX_SIZE_LINE {
                        return Err(RefusalReason::from(if line.contains(&b';') {
                            "chunk extensions cannot be sent without changing them"
                        } else {
                            "the chunked request body is malformed"
                        }));
                    }
                    line.push(byte);
                }
                Intake::DataEnd(seen) | Intake::End(seen) => {
                    let at = *seen;
                    let end = matches!(self.state, Intake::End(_));
                    if byte != b"\r\n"[at] {
                        return Err(RefusalReason::from(if end && at == 0 {
                            "request trailers cannot be sent without changing them"
                        } else {
                            "the chunked request body is malformed"
                        }));
                    }
                    self.state = match (end, at) {
                        (true, 0) => Intake::End(1),
                        (false, 0) => Intake::DataEnd(1),
                        (true, _) => Intake::Done,
                        (false, _) => Intake::Size(Vec::new()),
                    };
                }
            }
            buf = rest;
        }
        Ok(())
    }
}

impl crate::stop::DispatchCancel for RequestCancellation {
    fn cancel_dispatch(&self) -> bool {
        self.decide_cancel().may_have_emitted()
    }

    fn wake_dispatch(&self) {
        self.wake_cancelled();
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

/// bn-20hlw: the error of a wait on the transport once its task is
/// cancelled, as asupersync's `TcpStream` gives it (`crate::stream`). A
/// timeout around the wait does not end on a cancel, so without this a
/// cancelled request goes on to its own deadline.
fn task_cancelled() -> Option<io::Error> {
    Cx::with_current(|cx| cx.checkpoint().is_err())
        .unwrap_or(false)
        .then(|| io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
}

impl AsyncWrite for ImpersonateStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // bn-ykgl9: [`Self::collect`] has read these.
        if self.collected > 0 {
            let written = buf.len().min(self.collected);
            self.collected -= written;
            return Poll::Ready(Ok(written));
        }
        if let Err(why) = self.take(buf) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                why.to_string(),
            )));
        }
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
        // bn-1x3zm: the transport sends the body whole, so a flush before
        // its last byte holds what was written and dispatches nothing.
        if self.dispatch.is_none() && !self.body.is_complete() {
            return Poll::Ready(Ok(()));
        }
        // bn-23vf: the gate's close cancelled this transaction (or would
        // refuse it): a task draining after the close sees the gate's
        // refusal, not the cancellation's error.
        if let Some(refused) = crate::browser::gate::refusal_if_revoked() {
            return Poll::Ready(Err(refused));
        }
        if let Some(cancelled) = task_cancelled() {
            return Poll::Ready(Err(cancelled));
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
                // bn-1ek8s: the gate may have closed since the check above.
                Poll::Ready(Err(crate::browser::gate::refusal_behind_failure()
                    .unwrap_or_else(|| io::Error::other(error))))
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
        if let Some(cancelled) = task_cancelled() {
            return Poll::Ready(Err(cancelled));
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
        #[cfg(feature = "test-hooks")]
        if let Some(pause) = &self.pauses.for_stream(&self).empty_read {
            let empty = {
                let state = self
                    .response
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                state.queue.is_empty() && !state.done
            };
            if empty && self.dispatched {
                pause.arrive_and_wait();
            }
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
            // bn-1ek8s: the gate may have closed since the check above.
            Some(Err(error)) => Poll::Ready(Err(
                crate::browser::gate::refusal_behind_failure().unwrap_or(error)
            )),
            None => Poll::Pending,
        }
    }
}

impl Drop for ImpersonateStream {
    fn drop(&mut self) {
        let _ = self.cancel_transaction();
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
    let mut response = match response {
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
    dispatch
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .protocol = Some(response.protocol);
    finish_dispatch(dispatch, Ok(()));
    // bn-10k0i: the body has no total time limit. It streams through to the
    // reader of this stream, which reads it as a native upstream's body:
    // under the native idle timeout between reads and the native body
    // limits. The reader's drop cancels the request, which ends this loop.
    let result = (|| {
        while let Some(chunk) = response.body.recv()? {
            push(&dispatch.response, chunk)?;
        }
        Ok::<(), String>(())
    })();
    finish_response(dispatch, result.err());
}

/// The ALPN offer `request`'s TLS hello makes.
fn alpn_offer(request: &teapot_impersonate::Request) -> teapot_core::session::AlpnOffer {
    if request.offers_http2() {
        teapot_core::session::AlpnOffer::H2Http1
    } else {
        teapot_core::session::AlpnOffer::Http1
    }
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
    use std::time::Duration;

    use proptest::strategy::Strategy as _;

    use super::{
        BodyFraming, BodyIntake, MissingProfile, NO_PROFILE, PhaseLimits, RequestCancellation,
        TransactionEvidence, bind_ticket_control, no_profile,
    };

    /// Feeds `wire` one byte at a time and then whole, so a split anywhere
    /// reads the same.
    fn intake(framing: BodyFraming, limit: u64, wire: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut whole = BodyIntake::new(framing, limit);
        let mut bytewise = BodyIntake::new(framing, limit);
        let one = whole.write(wire);
        let each = wire.iter().try_for_each(|byte| bytewise.write(&[*byte]));
        assert_eq!(one, each, "{:?}", String::from_utf8_lossy(wire));
        one.map_err(|why| why.client())?;
        assert_eq!(whole.is_complete(), bytewise.is_complete());
        if !whole.is_complete() {
            return Err("incomplete");
        }
        let body = whole.take();
        assert_eq!(body, bytewise.take());
        Ok(body)
    }

    /// th-xl1jzq: the transport's own guard refuses every hop-by-hop field
    /// that the serializer removes, so neither list can miss one alone.
    #[test]
    fn the_transport_reserves_every_hop_by_hop_field_of_the_serializer() {
        for name in teapot_core::codec::serialize::HOP_BY_HOP {
            let name = std::str::from_utf8(name).expect("a text name");
            assert!(
                teapot_impersonate::RESERVED_HEADERS.contains(&name),
                "{name}"
            );
        }
    }

    /// bn-1x3zm with bn-11fnb: repeated header names are sent, but a
    /// repeated framing header is still refused (exactly one, or none).
    #[test]
    fn a_repeated_framing_header_is_refused_though_other_names_may_repeat() {
        use teapot_core::flow::{Headers, Request, Timing, WireBytes};
        let framing = |fields: &[(&str, &str)]| {
            let mut headers = Headers::default();
            headers.push("cookie", "a=1");
            headers.push("cookie", "b=2");
            for (name, value) in fields {
                headers.push(*name, value.as_bytes());
            }
            super::body_framing(&Request {
                line: None,
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: Vec::new(),
                timing: Timing::starting(time::macros::datetime!(2030-01-01 0:00 UTC)),
            })
        };
        assert_eq!(framing(&[]), Ok(BodyFraming::None));
        assert_eq!(
            framing(&[("content-length", "5")]),
            Ok(BodyFraming::Length(5))
        );
        assert_eq!(
            framing(&[("transfer-encoding", "Chunked")]),
            Ok(BodyFraming::Chunked)
        );
        let ambiguous = Err("the request body framing is ambiguous");
        for fields in [
            [("content-length", "5"), ("content-length", "5")],
            [
                ("transfer-encoding", "chunked"),
                ("transfer-encoding", "chunked"),
            ],
            [("content-length", "5"), ("transfer-encoding", "chunked")],
        ] {
            assert_eq!(framing(&fields), ambiguous, "{fields:?}");
        }
        assert_eq!(
            framing(&[("content-length", "05x")]),
            Err("Content-Length is not a decimal number")
        );
        assert_eq!(
            framing(&[("transfer-encoding", "gzip, chunked")]),
            Err("only Transfer-Encoding: chunked can be sent without changing it")
        );
    }

    #[test]
    fn a_body_is_read_by_its_framing_and_nothing_past_it_is_taken() {
        assert_eq!(
            intake(BodyFraming::Length(5), 64, b"hello"),
            Ok(b"hello".to_vec())
        );
        assert_eq!(
            intake(BodyFraming::Length(5), 64, b"hell"),
            Err("incomplete")
        );
        assert_eq!(
            intake(BodyFraming::Length(5), 64, b"hello!"),
            Err("the HTTP adapter wrote bytes after the request body")
        );
        assert_eq!(
            intake(BodyFraming::None, 64, b"x"),
            Err("the HTTP adapter wrote bytes outside the authorized head")
        );
        assert_eq!(
            intake(
                BodyFraming::Chunked,
                64,
                b"5\r\nhello\r\nA\r\n0123456789\r\n0\r\n\r\n"
            ),
            Ok(b"hello0123456789".to_vec())
        );
        assert_eq!(
            intake(BodyFraming::Chunked, 64, b"0\r\n\r\n"),
            Ok(Vec::new())
        );
        assert_eq!(
            intake(BodyFraming::Chunked, 64, b"5\r\nhello\r\n"),
            Err("incomplete")
        );
        assert_eq!(
            intake(BodyFraming::Chunked, 64, b"0\r\n\r\nGET"),
            Err("the HTTP adapter wrote bytes after the request body")
        );
    }

    const MIB: usize = 1024 * 1024;

    /// The shared room of `queue` bodies of at most `limit` bytes.
    fn uploads(queue: usize, limit: u64) -> Arc<super::Uploads> {
        super::Uploads::new(super::Concurrency { per_host: 4, queue }, limit)
    }

    fn held(uploads: &super::Uploads) -> u64 {
        uploads.held.load(super::Ordering::Acquire)
    }

    /// th-2i6ot7: a declared length is a claim, not a body. 65 requests that
    /// declare the limit are one more than the room for whole bodies.
    #[test]
    fn a_declared_length_takes_no_memory_until_the_body_comes() {
        let shared = uploads(64, 4096);
        let mut waiting: Vec<_> = (0..65)
            .map(|_| BodyIntake::uploading(BodyFraming::Length(4096), 4096, &shared))
            .collect();
        let allocated: usize = waiting.iter().map(|body| body.bytes.capacity()).sum();
        assert_eq!((allocated, held(&shared)), (0, 0));
        for body in &mut waiting {
            assert_eq!(body.write(b"x"), Ok(()), "none is refused");
        }
        drop(waiting);
        assert_eq!(held(&shared), 0);
    }

    /// Several bodies grow in turn in small pieces: what is charged is what
    /// is allocated, and it never passes the bound; each end gives its room
    /// back.
    #[test]
    fn the_memory_of_growing_bodies_is_charged_whole_and_stays_in_the_bound() {
        const LIMIT: u64 = 1000;
        let shared = uploads(3, LIMIT);
        let mut bodies: Vec<_> = (0..8)
            .map(|n| {
                let (framing, piece) = if n % 2 == 0 {
                    (BodyFraming::Length(LIMIT), b"abcdefg".as_slice())
                } else {
                    (BodyFraming::Chunked, b"7\r\nabcdefg\r\n".as_slice())
                };
                (piece, BodyIntake::uploading(framing, LIMIT, &shared))
            })
            .collect();
        let mut most = 0;
        for _ in 0..140 {
            bodies.retain_mut(|(piece, body)| body.write(piece).is_ok());
            let allocated: usize = bodies.iter().map(|(_, body)| body.bytes.capacity()).sum();
            assert_eq!(allocated as u64, held(&shared));
            most = most.max(held(&shared));
        }
        assert!(most <= 3 * LIMIT, "{most}");
        assert_eq!(bodies.len(), 3, "three whole bodies fit, the rest do not");
        while bodies.pop().is_some() {
            let allocated: usize = bodies.iter().map(|(_, body)| body.bytes.capacity()).sum();
            assert_eq!(allocated as u64, held(&shared));
        }
        assert_eq!(held(&shared), 0);
    }

    /// A body that comes whole with its head takes exactly its length, and
    /// a large one in small pieces is moved a few times only.
    #[test]
    fn an_upload_takes_what_it_needs_and_is_seldom_moved() {
        let shared = uploads(1, 5);
        let mut body = BodyIntake::uploading(BodyFraming::Length(5), 5, &shared);
        assert_eq!(body.write(b"hello"), Ok(()));
        assert_eq!((body.bytes.capacity(), held(&shared)), (5, 5));

        let shared = uploads(1, 8 * MIB as u64);
        for framing in [BodyFraming::Length(8 * MIB as u64), BodyFraming::Chunked] {
            let mut body = BodyIntake::uploading(framing, 8 * MIB as u64, &shared);
            let mut piece = vec![b'x'; 16 * 1024];
            if framing == BodyFraming::Chunked {
                piece = [b"4000\r\n".as_slice(), &piece, b"\r\n"].concat();
            }
            let (mut moves, mut capacity) = (0, 0);
            for _ in 0..512 {
                assert_eq!(body.write(&piece), Ok(()));
                if body.bytes.capacity() != capacity {
                    capacity = body.bytes.capacity();
                    moves += 1;
                }
            }
            assert_eq!((body.bytes.len(), capacity), (8 * MIB, 8 * MIB));
            assert_eq!(held(&shared), 8 * MIB as u64);
            assert_eq!(moves, 10);
        }
    }

    #[test]
    fn a_chunked_body_that_cannot_be_sent_unchanged_is_refused() {
        let malformed = Err("the chunked request body is malformed");
        for wire in [
            b"\r\n".as_slice(),
            b"x\r\n",
            b"5\nhello\r\n0\r\n\r\n",
            b"5\r\nhelloXY0\r\n\r\n",
            b" 5\r\nhello\r\n0\r\n\r\n",
            b"+5\r\nhello\r\n0\r\n\r\n",
            b"00000000000000000005\r\nhello\r\n0\r\n\r\n",
        ] {
            assert_eq!(
                intake(BodyFraming::Chunked, 64, wire),
                malformed,
                "{:?}",
                String::from_utf8_lossy(wire)
            );
        }
        assert_eq!(
            intake(
                BodyFraming::Chunked,
                64,
                b"5;name=value\r\nhello\r\n0\r\n\r\n"
            ),
            Err("chunk extensions cannot be sent without changing them")
        );
        assert_eq!(
            intake(
                BodyFraming::Chunked,
                64,
                b"5;a-longer-extension\r\nhello\r\n0\r\n\r\n"
            ),
            Err("chunk extensions cannot be sent without changing them")
        );
        assert_eq!(
            intake(
                BodyFraming::Chunked,
                64,
                b"5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n"
            ),
            Err("request trailers cannot be sent without changing them")
        );
        let limit = Err(super::BODY_OVER_LIMIT);
        assert_eq!(intake(BodyFraming::Chunked, 8, b"9\r\n"), limit);
        assert_eq!(
            intake(BodyFraming::Chunked, 8, b"5\r\nhello\r\n4\r\n"),
            limit
        );
        assert_eq!(
            intake(BodyFraming::Chunked, 8, b"ffffffffffffffff\r\n"),
            limit
        );
        assert_eq!(
            intake(
                BodyFraming::Chunked,
                8,
                b"5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n"
            ),
            Ok(b"helloabc".to_vec())
        );
    }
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

    /// One plain request to `address` through the transport.
    fn transport_request(
        gate: &teapot_impersonate::AuthorizationGate,
        address: std::net::SocketAddr,
    ) -> teapot_impersonate::Request {
        let scope = teapot_impersonate::RequestScope {
            profile: teapot_impersonate::BrowserProfile::parse_configured("chrome-149")
                .expect("profile"),
            method: teapot_impersonate::Method::Get,
            framing: BodyFraming::None,
            scheme: "http".to_owned(),
            tls_server_name: "turns.example.test".to_owned(),
            checked_addr: address,
            host_header: "turns.example.test".to_owned(),
            path_and_query: "/".to_owned(),
            headers: Vec::new(),
            accept_invalid_certificate: false,
        };
        teapot_impersonate::Request {
            authorization: gate.authorize_for(HANG_GUARD, &scope).expect("authorize"),
            scope,
            body: Vec::new(),
            alpn: teapot_impersonate::AlpnPolicy::Profile,
            body_idle: HANG_GUARD,
            limits: PhaseLimits {
                turn: HANG_GUARD,
                connect: HANG_GUARD,
                give_way: HANG_GUARD,
                head: HANG_GUARD,
            },
        }
    }

    const HANG_GUARD: Duration = Duration::from_secs(30);

    /// A host that counts the requests it reads; it answers them, or holds
    /// them until its test ends.
    fn lab_host(
        answers: bool,
    ) -> (
        std::net::SocketAddr,
        std::sync::mpsc::Receiver<std::net::TcpStream>,
    ) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind lab host");
        let address = listener.local_addr().expect("lab address");
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.expect("a connection");
                let mut stream = teapot_test_support::sock::bounded_within(stream, HANG_GUARD);
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).expect("read the head") == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                if answers {
                    let ok = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                    stream.write_all(ok).expect("answer");
                }
                if seen_tx.send(stream.into_inner()).is_err() {
                    return;
                }
            }
        });
        (address, seen_rx)
    }

    /// Work a stop reaches between two others. While the stop cancels it,
    /// the transport's one thread runs whole exchanges with another host, so
    /// whatever the stop already let go on there has gone on.
    struct TransportCatchesUp {
        gate: teapot_impersonate::AuthorizationGate,
        client: Arc<teapot_impersonate::ImpersonateClient>,
        elsewhere: std::net::SocketAddr,
    }

    impl crate::stop::DispatchCancel for TransportCatchesUp {
        fn cancel_dispatch(&self) -> bool {
            for _ in 0..3 {
                let request = transport_request(&self.gate, self.elsewhere);
                let answer = self
                    .client
                    .reserve_owned(&request.scope)
                    .and_then(|permit| permit.send_controlled(request, &RequestCancellation::new()))
                    .expect("an exchange with another host");
                assert_eq!(answer.status, 204);
            }
            false
        }

        fn wake_dispatch(&self) {}
    }

    /// bn-1ek8s: a stop reaches the request that holds its host's one turn,
    /// then other work, then the request waiting for that turn. The first
    /// must not give its turn to the last while the stop is on its way:
    /// that request would be sent by the stop itself.
    #[test]
    fn a_stop_never_starts_the_request_waiting_for_a_turn_it_frees() {
        let clock = SystemClock::shared();
        let settings = GateSettings {
            required: false,
            relay: RelayPolicy::Allow,
        };
        let stop = StopController::new(Gate::unbound(settings, clock.clone()), clock);
        let admit = |label: &str| {
            stop.admit(Work::new(WorkKind::Replay, label))
                .expect("admit ticket")
        };
        let gate = teapot_impersonate::AuthorizationGate::new();
        let client = Arc::new(
            teapot_impersonate::ImpersonateClient::spawn_with(
                gate.clone(),
                &[],
                teapot_impersonate::Concurrency {
                    per_host: 1,
                    // Room for the waiting request and for an exchange that
                    // starts while the one before it is still ending.
                    queue: 8,
                },
            )
            .expect("transport"),
        );
        let (held_host, seen) = lab_host(false);
        let (elsewhere, _answered) = lab_host(true);

        let start = |label: &str| {
            let ticket = admit(label);
            let cancellation = RequestCancellation::new();
            let cancel: crate::stop::DispatchCancelHandle = Arc::new(cancellation.clone());
            bind_ticket_control(&cancel, &ticket);
            let (client, control) = (Arc::clone(&client), cancellation.clone());
            let request = transport_request(&gate, held_host);
            let sender = std::thread::spawn(move || {
                client
                    .reserve_owned(&request.scope)
                    .and_then(|permit| permit.send_controlled(request, &control))
                    .map(|response| response.status)
            });
            (ticket, cancel, cancellation, sender)
        };
        let first = start("holds the turn");
        let _held = seen.recv_timeout(HANG_GUARD).expect("the first request");
        let between = admit("between the two");
        let catches_up: crate::stop::DispatchCancelHandle = Arc::new(TransportCatchesUp {
            gate: gate.clone(),
            client: Arc::clone(&client),
            elsewhere,
        });
        bind_ticket_control(&catches_up, &between);
        let second = start("waits for the turn");
        assert!(
            client.wait_until_waiting_for_turn(1, HANG_GUARD),
            "the second request waits for the host's one turn"
        );

        let stopped = stop.stop(StopReason::Operator, "stop with a request in line");

        let known: Vec<_> = stopped
            .cancelled
            .iter()
            .map(|cancelled| cancelled.sent_before_stop_known)
            .collect();
        assert_eq!(known, [false, true, true], "only the first was sent");
        first.3.join().expect("first sender").expect_err("stopped");
        let error = second.3.join().expect("second sender");
        let error = error.expect_err("the waiting request is stopped");
        assert!(error.contains("waited for a turn"), "{error}");
        assert_eq!(first.2.evidence(), TransactionEvidence::Started);
        assert_eq!(second.2.evidence(), TransactionEvidence::Dormant);
        assert!(seen.try_recv().is_err(), "the host saw one request");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        /// th-35wfhd: headers that would switch a host are ones the
        /// transport's own gate authorizes, whatever they are.
        #[test]
        fn headers_that_would_switch_are_authorized(
            fields in proptest::collection::vec((
                proptest::sample::select(vec![
                    "User-Agent", "sec-ch-ua", "Connection", "TE", "x-a", "bad name",
                    "proxy-authorization",
                ]),
                proptest::prop_oneof![
                    proptest::sample::select(vec![
                        &b"Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36"[..],
                        b"Mozilla/5.0 Firefox/151.0",
                        b"Mozilla/5.0 Version/26.0 Safari/605.1.15",
                        b"Mozilla/5.0 Chrome/70000.0",
                        br#""Chromium";v="149""#,
                        br#""Chromium";v="160""#,
                        b"keep-alive",
                    ]).prop_map(<[u8]>::to_vec),
                    proptest::collection::vec(proptest::prelude::any::<u8>(), 0..12),
                ],
            ), 0..5),
        ) {
            let mut headers = teapot_core::flow::Headers::new();
            for (name, value) in fields {
                headers.push(name, value);
            }
            let switches = crate::challenge::BrowserFit::of_headers(&headers)
                == crate::challenge::BrowserFit::Usable;
            let sent = super::browser_headers(&headers);
            proptest::prop_assert_eq!(switches, sent.is_ok());
            if let Ok((profile, headers)) = sent {
                let gate = teapot_impersonate::AuthorizationGate::new();
                let address = "127.0.0.1:80".parse().expect("address");
                let mut scope = transport_request(&gate, address).scope;
                scope.profile = profile.unwrap_or(scope.profile);
                scope.headers = headers;
                proptest::prop_assert_eq!(gate.authorize_for(HANG_GUARD, &scope).err(), None);
            }
        }
    }

    /// bn-z11rw, bn-16w2u: a job's client can be a hostile page, so the
    /// version is in the operator's text only.
    #[test]
    fn a_missing_profile_is_named_to_the_operator_and_not_to_the_client() {
        let reason = no_profile(&MissingProfile {
            browser: "Chrome 999".to_owned(),
            newest: "Chrome 149".to_owned(),
        });
        assert_eq!(reason.client(), NO_PROFILE);
        assert!(!reason.client().contains(|c: char| c.is_ascii_digit()));
        let told = reason.to_string();
        for part in ["name Chrome 999", "the newest is Chrome 149", "with native"] {
            assert!(told.contains(part), "{part}: {told}");
        }
    }
}
