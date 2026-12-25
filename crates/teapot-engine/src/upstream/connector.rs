//! Resolve, ask the gate, connect to that exact socket address, use the name only
//! as TLS server name and Host.
//!
//! [`Connector::connect`] is the one place teapot opens an upstream
//! connection (plan 9.5, "The gate"). For a [`Target`] (scheme, canonical wire
//! host, port):
//!
//! 1. **Candidates.** An IP literal ([`WireHost::Address`]) is its own only
//!    candidate, dialled as the `IpAddr` it parsed to; nothing is resolved. A
//!    name is resolved through [`Resolve`] (in the engine: `[hosts]` pins
//!    first, then the system resolver). Every address is put in canonical
//!    form ([`IpAddr::to_canonical`]: an IPv4-mapped IPv6 answer becomes
//!    IPv4), duplicates are dropped, and at most
//!    [`ConnectorSettings::max_candidates`] are kept.
//! 2. **Admission.** Every candidate socket address goes to the gate
//!    ([`Admit`]) with the name and where the address came from. Refused
//!    candidates are recorded and never dialled. If none is allowed the
//!    connect fails with [`ConnectErrorKind::Refused`]: a refusal to report,
//!    never something to route around.
//! 3. **Pool.** Only now, and only under the key of an address just admitted
//!    (with the destination that admitted it and the TLS parameters), is an
//!    idle connection taken from the pool. A pooled connection therefore
//!    serves only the address and name it was checked for, and every request
//!    is resolved and admitted again: a name whose answer changes between two
//!    requests (DNS rebinding) is caught at the second request.
//! 4. **Dial.** Allowed addresses are dialled in order through [`Dial`],
//!    which takes the `SocketAddr` and nothing that could be resolved again,
//!    each attempt bounded by [`ConnectorSettings::attempt_timeout`] and the
//!    whole connect by [`ConnectorSettings::overall_timeout`]. Under
//!    enforcement `EHOSTUNREACH`, `ENETUNREACH` and `EPERM` are
//!    `egress-blocked` (`super::egress`).
//! 5. **TLS** for `https`: a per-connection rustls config from
//!    [`UpstreamTls`] through asupersync's `TlsConnector::new`; the server
//!    name is the canonical name, or the IP literal (no SNI is sent for an
//!    address). The verifier records the presented chain and the verdict on
//!    the [`ConnectRecord`] whether or not the handshake goes on. A failed TLS
//!    handshake is not retried on the next address.
//!
//! Between admission and the dial nothing is resolved: the address dialled is
//! a value taken from the admitted list.
//!
//! In upstream mode (bn-24i0, [`Connector::with_proxy`], `super::proxy`)
//! steps 1 to 3 are the same, plus: the proxy's own addresses (checked and
//! pinned at start) are admitted again after the target's, as originated
//! traffic, and the pool key carries the proxy address. Step 4 dials the
//! proxy instead and asks it with `CONNECT <admitted address>` for one
//! tunnel to the first admitted target address; the proxy's answer is final
//! (no other address is tried after it). Step 5 runs TLS for the target's
//! name inside the tunnel.
//!
//! The returned [`Connected`] carries the stream and the [`ConnectRecord`]:
//! candidates and their source, each admission, every dial attempt with its
//! timing, the address connected, whether it came from the pool, and the TLS
//! record. The proxy loop (bn-2g9) gives a finished keep-alive connection back
//! with [`Connector::release`]. A TLS peer that closes without `close_notify`
//! reads as `UnexpectedEof`, which `crate::stream::classify_read_error` treats
//! as a clean end between messages (spike 1).
//!
//! Owner: bn-3as.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::tls::{TlsConnector, TlsError, TlsStream};
use asupersync::types::Time;
use teapot_core::codec::serialize::{Forwarding, Message, write_head};
use teapot_core::flow::connection::{
    CertificateDer as FlowCert, Scheme, ServerTls, TlsFacts, UpstreamBackend, Verification,
};
use teapot_core::flow::{HttpVersion, Request, WireBytes};
use teapot_core::names::canonical::{CanonicalName, WireHost};

use super::backend::{Backend, BackendChoice, BackendOpen, Purpose, Route, RouteSource};
use super::dial::{Dial, DialError};
use super::egress::{Egress, classify_dial, resolve_message};
use super::gate_hook::{Admission, Admit, Candidate, CandidateSource};
use super::pool::{Pool, PoolKey, PoolLimits, ProxyHop, TlsParams};
use super::proxy::{UpstreamProxy, open_tunnel};
use super::resolve::{Resolve, ResolveError, Resolved};
use crate::clock::SharedClock;
use crate::demo_containment::{DemoEgressPolicy, DemoEgressRefusal, REFUSAL_CODE};
use crate::gate::decide::Permit;
use crate::h2::{driver::Limits as H2Limits, upstream as h2};
use crate::stop::Ticket;
use crate::tls::client_config::UpstreamTls;
use crate::tls::verify::InsecurePolicy;

/// Default bound on one dial attempt.
pub const DEFAULT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default bound on a whole connect: lookup, every attempt and TLS.
pub const DEFAULT_OVERALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Default number of candidate addresses kept from one answer.
pub const DEFAULT_MAX_CANDIDATES: usize = 16;

/// Where to connect.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    /// `http` or `https`.
    pub scheme: Scheme,
    /// The canonical wire host (`teapot_core::names`).
    pub host: WireHost,
    /// The port.
    pub port: u16,
}

impl Target {
    /// A target.
    #[must_use]
    pub const fn new(scheme: Scheme, host: WireHost, port: u16) -> Self {
        Self { scheme, host, port }
    }

    const fn needs_tls(&self) -> bool {
        matches!(self.scheme, Scheme::Https)
    }

    const fn name(&self) -> Option<&CanonicalName> {
        match &self.host {
            WireHost::Name(name) => Some(name),
            _ => None,
        }
    }

    /// The TLS server name: the canonical name, or the address text (for
    /// which rustls sends no SNI).
    fn server_name(&self) -> Option<String> {
        match &self.host {
            WireHost::Name(name) => Some(name.as_str().to_owned()),
            WireHost::Address(ip) => Some(ip.to_canonical().to_string()),
            _ => None,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            WireHost::Name(name) => write!(f, "{}://{name}:{}", self.scheme, self.port),
            WireHost::Address(ip @ IpAddr::V6(_)) => {
                write!(f, "{}://[{ip}]:{}", self.scheme, self.port)
            }
            WireHost::Address(ip) => write!(f, "{}://{ip}:{}", self.scheme, self.port),
            other => write!(f, "{}://{other:?}:{}", self.scheme, self.port),
        }
    }
}

/// Timeouts and bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorSettings {
    /// Bound on one dial attempt.
    pub attempt_timeout: Duration,
    /// Bound on the whole connect (lookup, every attempt, TLS handshake).
    pub overall_timeout: Duration,
    /// The engine runs under playpen: sandbox refusals are `egress-blocked`.
    pub enforced: bool,
    /// Candidate addresses kept from one answer.
    pub max_candidates: usize,
    /// Pool bounds.
    pub pool: PoolLimits,
    /// The immutable demo-only egress boundary. Disabled for ordinary engines.
    pub demo_egress: DemoEgressPolicy,
    /// The limits of its HTTP/2 connections.
    pub h2: H2Limits,
}

impl Default for ConnectorSettings {
    fn default() -> Self {
        Self {
            attempt_timeout: DEFAULT_ATTEMPT_TIMEOUT,
            overall_timeout: DEFAULT_OVERALL_TIMEOUT,
            enforced: false,
            max_candidates: DEFAULT_MAX_CANDIDATES,
            pool: PoolLimits::default(),
            demo_egress: DemoEgressPolicy::default(),
            h2: H2Limits::default(),
        }
    }
}

/// One candidate and what the gate said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRecord {
    /// The socket address, canonical.
    pub addr: SocketAddr,
    /// Where it came from.
    pub source: CandidateSource,
    /// The gate's answer.
    pub admission: Admission,
}

/// How one dial attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// Connected.
    Connected,
    /// Nothing listens there (`ECONNREFUSED`).
    Refused,
    /// No answer within the attempt's bound.
    TimedOut,
    /// The sandbox refused it (`egress-blocked`, enforcement only).
    EgressBlocked,
    /// Any other failure, with the error text.
    Failed(String),
}

/// One dial attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The address dialled.
    pub addr: SocketAddr,
    /// When it started, from the start of the connect.
    pub at: Duration,
    /// How long it took.
    pub took: Duration,
    /// How it ended.
    pub outcome: AttemptOutcome,
}

/// The TLS part of a connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRecord {
    /// The SNI sent (`None` for an IP literal).
    pub sni: Option<String>,
    /// The certificates the server presented, leaf first, DER.
    pub chain: Vec<FlowCert>,
    /// The verification verdict, recorded even when overridden.
    pub verification: Verification,
    /// The negotiated parameters, when the handshake finished.
    pub negotiated: Option<TlsFacts>,
    /// Why the handshake failed, when it did.
    pub error: Option<String>,
}

impl TlsRecord {
    /// The flow's `ServerTls`, when the handshake finished.
    #[must_use]
    pub fn server_tls(&self) -> Option<ServerTls> {
        self.negotiated.as_ref().map(|facts| ServerTls {
            facts: facts.clone(),
            chain: self.chain.clone(),
            verification: self.verification.clone(),
        })
    }
}

/// What happened during one connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRecord {
    /// The target.
    pub target: Target,
    /// When the lookup answered, from the start (`None`: no lookup, or it
    /// failed).
    pub resolved_at: Option<Duration>,
    /// Every candidate and the gate's answer, in order.
    pub candidates: Vec<CandidateRecord>,
    /// Candidates left out past [`ConnectorSettings::max_candidates`].
    pub dropped_candidates: usize,
    /// Every dial attempt, in order. Empty for a pooled connection.
    pub attempts: Vec<Attempt>,
    /// The address connected to (the one admitted).
    pub connected: Option<SocketAddr>,
    /// The pass destination that admitted it.
    pub destination: Option<String>,
    /// The connection came from the pool.
    pub reused: bool,
    /// TLS, for `https`.
    pub tls: Option<TlsRecord>,
    /// Browser profile selected by the impersonate backend.
    pub impersonate_profile: Option<String>,
    /// Application protocol used by the alternate TLS transaction.
    pub negotiated_alpn: Option<Vec<u8>>,
    /// Time from the start to the end of the connect.
    pub elapsed: Duration,
    /// bn-24i0: the upstream proxy hop, in upstream mode (`super::proxy`).
    /// `attempts` then lists the dials of the proxy's addresses, and
    /// `connected` is still the target address the gate allowed: the one
    /// named in `CONNECT`.
    pub via: Option<ProxyRecord>,
}

/// bn-24i0: the upstream proxy part of a connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRecord {
    /// `http://host:port` (never credentials).
    pub proxy: String,
    /// Each of the proxy's addresses and the gate's answer.
    pub candidates: Vec<CandidateRecord>,
    /// The proxy address the tunnel went through.
    pub used: Option<SocketAddr>,
    /// The status the proxy answered `CONNECT` with, when it answered.
    pub status: Option<u16>,
}

impl ConnectRecord {
    const fn new(target: Target) -> Self {
        Self {
            target,
            resolved_at: None,
            candidates: Vec::new(),
            dropped_candidates: 0,
            attempts: Vec::new(),
            connected: None,
            destination: None,
            reused: false,
            tls: None,
            impersonate_profile: None,
            negotiated_alpn: None,
            elapsed: Duration::ZERO,
            via: None,
        }
    }

    /// The candidates the gate refused, with its message.
    pub fn refused(&self) -> impl Iterator<Item = (SocketAddr, &str, &str)> {
        self.candidates.iter().filter_map(|c| match &c.admission {
            Admission::Refuse { code, message } => Some((c.addr, code.as_str(), message.as_str())),
            Admission::Allow { .. } => None,
        })
    }

    /// The refusal consumers should publish as the request's stable reason.
    ///
    /// Demo containment takes priority over resolver order: an earlier pass
    /// or loop-guard refusal must not hide a later candidate that proves the
    /// immutable demo boundary stopped an alternate backend. Other refusals
    /// retain their existing target-then-proxy candidate order.
    #[must_use]
    pub fn reported_refusal(&self) -> Option<(&str, &str)> {
        let candidates = || {
            self.candidates
                .iter()
                .chain(self.via.iter().flat_map(|via| via.candidates.iter()))
        };
        candidates()
            .find_map(|candidate| match &candidate.admission {
                Admission::Refuse { code, message } if code == REFUSAL_CODE => {
                    Some((code.as_str(), message.as_str()))
                }
                Admission::Refuse { .. } | Admission::Allow { .. } => None,
            })
            .or_else(|| {
                candidates().find_map(|candidate| match &candidate.admission {
                    Admission::Refuse { code, message } => Some((code.as_str(), message.as_str())),
                    Admission::Allow { .. } => None,
                })
            })
    }
}

/// bn-16w2u: why a backend refused a request, in two texts.
///
/// A job's client is told `client`, and it may be a hostile page. The text
/// is fixed, so no setting, address, command or request data can enter it;
/// write none of them there. Whatever varies or helps only the operator goes
/// in `operator`, which the error's message (`Display`) has instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalReason {
    client: &'static str,
    operator: Option<Cow<'static, str>>,
    /// bn-2dm1e: the characters of the request's URL that the backend cannot
    /// send, when they are why.
    url_chars: Box<str>,
}

impl RefusalReason {
    /// `client` for a page to read, `operator` for the operator's messages.
    #[must_use]
    pub fn new(client: &'static str, operator: impl Into<Cow<'static, str>>) -> Self {
        Self {
            client,
            operator: Some(operator.into()),
            url_chars: Box::default(),
        }
    }

    /// bn-2dm1e: the URL has these characters, which the backend cannot send.
    #[must_use]
    pub fn url(chars: &BTreeSet<char>) -> Self {
        Self {
            client: "the request's URL has a character this backend cannot send unchanged",
            operator: Some(format!("it cannot send {} in a URL", char_words(chars)).into()),
            url_chars: chars.iter().collect(),
        }
    }

    /// What a job's client may read.
    #[must_use]
    pub const fn client(&self) -> &'static str {
        self.client
    }
}

/// One text for both: only a fixed one.
impl From<&'static str> for RefusalReason {
    fn from(client: &'static str) -> Self {
        Self {
            client,
            operator: None,
            url_chars: Box::default(),
        }
    }
}

/// The operator's text.
impl std::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.operator.as_deref().unwrap_or(self.client))
    }
}

/// The most characters [`char_words`] names.
const CHARS_NAMED: usize = 8;

/// `` `<`, `>` or a backslash ``: characters as a message names them.
fn char_words(chars: &BTreeSet<char>) -> String {
    let mut words: Vec<String> = chars
        .iter()
        .take(CHARS_NAMED)
        .map(|c| match c {
            '\\' => "a backslash".to_owned(),
            '`' => "a backquote".to_owned(),
            ' ' => "a space".to_owned(),
            c if c.is_ascii_graphic() => format!("`{c}`"),
            c => format!("U+{:04X}", u32::from(*c)),
        })
        .collect();
    if chars.len() > CHARS_NAMED {
        words.push("some others".to_owned());
    }
    match words.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, before)) => format!("{} or {last}", before.join(", ")),
        None => String::new(),
    }
}

/// bn-2dm1e: why a backend refused a request, as a report groups it.
///
/// It holds the backend and a fixed text, never request data but for the
/// characters of a URL. Those are apart: refusals of different ones are one
/// reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedFor {
    backend: String,
    why: &'static str,
    chars: BTreeSet<char>,
}

/// What a client is told of a backend that this teapot does not have.
pub(crate) const NOT_PART: &str = "the selected upstream backend is not part of this teapot";

impl RefusedFor {
    /// Some backend, for a caller that kept only the refusal's code.
    pub(crate) fn unnamed() -> Self {
        Self {
            backend: "selected upstream".to_owned(),
            why: "see `backend_refused`",
            chars: BTreeSet::new(),
        }
    }

    pub(crate) fn new(backend: UpstreamBackend, why: &'static str) -> Self {
        Self {
            backend: backend.to_string(),
            why,
            chars: BTreeSet::new(),
        }
    }

    pub(crate) fn of(backend: UpstreamBackend, reason: &RefusalReason) -> Self {
        Self {
            chars: reason.url_chars.chars().collect(),
            ..Self::new(backend, reason.client)
        }
    }

    /// Whether `other` is the same reason, perhaps for other characters.
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        (&self.backend, self.why) == (&other.backend, other.why)
    }

    /// Takes the characters of `other`, the [same](Self::same) reason.
    pub fn join(&mut self, other: &Self) {
        self.chars.extend(&other.chars);
    }
}

/// The reason in a sentence: what the backend cannot do.
impl std::fmt::Display for RefusedFor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            backend,
            why,
            chars,
        } = self;
        if *why == NOT_PART {
            write!(f, "this teapot does not have the {backend} backend")
        } else if chars.is_empty() {
            write!(f, "the {backend} backend refused requests ({why})")
        } else {
            let chars = char_words(chars);
            write!(f, "the {backend} backend cannot send {chars} in a URL")
        }
    }
}

/// Why a connect failed.
#[derive(Debug, thiserror::Error)]
pub enum ConnectErrorKind {
    /// The name did not resolve.
    #[error("{}", resolve_message(.0))]
    Unresolved(ResolveError),
    /// The gate refused every candidate. Nothing was dialled.
    #[error(
        "{target}: every address was refused ({}); the owner's DNS changed or the pass is incomplete",
        list_refusals(.refusals)
    )]
    Refused {
        /// The target.
        target: String,
        /// Each refused address and the refusal code.
        refusals: Vec<(SocketAddr, String)>,
    },
    /// bn-1wv04: the scope changed after the request's check and no longer
    /// covers it. Nothing was sent.
    #[error("{}", .0.line())]
    OutOfScope(Box<crate::gate::Refusal>),
    /// Every allowed address was refused by the sandbox.
    #[error(
        "egress-blocked: the sandbox refused {} although the pass allows it; playpen was started narrower than the pass",
        list_addrs(.addrs)
    )]
    EgressBlocked {
        /// The addresses.
        addrs: Vec<SocketAddr>,
    },
    /// Every allowed address failed; the last error.
    #[error("cannot connect to {target}: {last}")]
    Unreachable {
        /// The target.
        target: String,
        /// The last attempt's error.
        last: String,
    },
    /// The connect did not finish within the overall timeout.
    #[error("cannot connect to {target} within {} ms", .after.as_millis())]
    TimedOut {
        /// The target.
        target: String,
        /// The overall timeout.
        after: Duration,
    },
    /// The connection's task was cancelled.
    #[error("connect cancelled")]
    Cancelled,
    /// `https` asked for, but the engine has no upstream TLS configuration.
    #[error("no upstream TLS configuration")]
    NoTls,
    /// The wire host is of a kind the connector does not know.
    #[error("unsupported host form")]
    UnsupportedHost,
    /// The final HTTP head could not be represented for the selected transport.
    #[error("the HTTP request head cannot be forwarded")]
    BackendRequest,
    /// The alternate backend refused the final checked request before sending.
    /// bn-2zg9: the message names the host, says nothing was sent and ends
    /// with the exact way back to native ([`Route::hint`]).
    #[error(
        "the {} backend refused the request to {}: {reason}; nothing was sent{}",
        route.backend,
        route.host,
        route.hint()
    )]
    BackendRefused {
        /// Why the backend cannot carry the request (bn-zpj2: the refusal's
        /// own words, never a generic one).
        reason: RefusalReason,
        /// The host and why it selects this backend.
        route: Route,
    },
    /// The negotiated HTTP/2 connection owner could not start.
    #[error("cannot start HTTP/2 upstream driver: {0}")]
    H2Driver(String),
    /// The selected transport is absent in this build or mode: a refusal, not
    /// a failed connect, which would blame the target (bn-228o). bn-2zg9: the
    /// route says how to return the host to native.
    #[error("{}{}", backend_unavailable_message(*.0, &.1.host), .1.hint())]
    BackendUnavailable(UpstreamBackend, Route),
    /// This send must stay on the native wire.
    #[error(
        "{purpose} requires the native upstream backend; {} selects '{selected}'; nothing was sent{}",
        route.host,
        route.hint()
    )]
    NativeRequired {
        /// The kind of send.
        purpose: Purpose,
        /// The configured transport.
        selected: UpstreamBackend,
        /// bn-2zg9: the host and why it selects this backend.
        route: Route,
    },
    /// The TLS handshake failed (the record has the chain and verdict).
    #[error("TLS to {target} failed: {reason}")]
    Tls {
        /// The target.
        target: String,
        /// The handshake error.
        reason: String,
    },
    /// bn-24i0: the gate refused every address of the upstream proxy (a
    /// narrowing pass edit or a stop since start-up). Nothing was dialled.
    #[error(
        "upstream proxy {proxy}: every address was refused ({}); with a pass attached the proxy's own address must be permitted like any destination",
        list_refusals(.refusals)
    )]
    ProxyRefused {
        /// `http://host:port`.
        proxy: String,
        /// Each refused proxy address and the refusal code.
        refusals: Vec<(SocketAddr, String)>,
    },
    /// bn-24i0: the upstream proxy could not be reached, or did not open the
    /// tunnel (any answer but 2xx, a bad or oversized answer, no answer in
    /// time). Never retried.
    #[error("upstream proxy {proxy}, CONNECT {target}: {reason}")]
    Proxy {
        /// `http://host:port`.
        proxy: String,
        /// The checked target address asked for.
        target: SocketAddr,
        /// The proxy's status, when it answered.
        status: Option<u16>,
        /// Why, in words.
        reason: String,
    },
}

fn backend_unavailable_message(backend: UpstreamBackend, host: &str) -> String {
    let why = match teapot_impersonate::availability() {
        Err(reason) if backend == UpstreamBackend::Impersonate => reason,
        _ => "this engine runs without it",
    };
    format!(
        "this teapot does not have the {backend} backend that {host} is set to ({why}); the target is not at fault, and nothing was sent to it"
    )
}

fn list_refusals(refusals: &[(SocketAddr, String)]) -> String {
    refusals
        .iter()
        .map(|(addr, code)| format!("{addr} {code}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn list_addrs(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A failed connect: why, and the record of what was tried.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct ConnectError {
    /// Why.
    pub kind: ConnectErrorKind,
    /// What was tried.
    pub record: Box<ConnectRecord>,
}

#[cfg(test)]
pub(crate) fn mixed_demo_refusal_for_test() -> ConnectError {
    let target = Target::new(
        Scheme::Http,
        WireHost::Address("127.0.0.1".parse().expect("loopback")),
        80,
    );
    let earlier = "127.0.0.2:80".parse().expect("earlier address");
    let demo = "127.0.0.1:80".parse().expect("demo address");
    ConnectError {
        kind: ConnectErrorKind::Refused {
            target: target.to_string(),
            refusals: vec![
                (earlier, "loop-detected".to_owned()),
                (demo, REFUSAL_CODE.to_owned()),
            ],
        },
        record: Box::new(ConnectRecord {
            target,
            resolved_at: Some(Duration::ZERO),
            candidates: vec![
                CandidateRecord {
                    addr: earlier,
                    source: CandidateSource::System,
                    admission: Admission::Refuse {
                        code: "loop-detected".to_owned(),
                        message: "earlier unrelated refusal".to_owned(),
                    },
                },
                CandidateRecord {
                    addr: demo,
                    source: CandidateSource::System,
                    admission: Admission::Refuse {
                        code: REFUSAL_CODE.to_owned(),
                        message: "alternate backend refused by demo containment".to_owned(),
                    },
                },
            ],
            dropped_candidates: 0,
            attempts: Vec::new(),
            connected: None,
            destination: None,
            reused: false,
            tls: None,
            impersonate_profile: None,
            negotiated_alpn: None,
            elapsed: Duration::ZERO,
            via: None,
        }),
    }
}

/// An upstream stream: plain TCP (or the lab's virtual stream) or TLS over it.
pub enum UpstreamStream<S> {
    /// Plain.
    Plain(S),
    /// TLS over `S`.
    Tls(Box<TlsStream<S>>),
    /// A browser-profile transaction presented to the ordinary HTTP adapter.
    #[cfg(feature = "impersonate")]
    Impersonate(Box<super::impersonate::ImpersonateStream>),
}

impl<S> fmt::Debug for UpstreamStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Plain(_) => "UpstreamStream::Plain",
            Self::Tls(_) => "UpstreamStream::Tls",
            #[cfg(feature = "impersonate")]
            Self::Impersonate(_) => "UpstreamStream::Impersonate",
        })
    }
}

impl<S> UpstreamStream<S> {
    /// Whether writes are accepted only into a dormant alternate transaction.
    #[cfg(feature = "impersonate")]
    #[must_use]
    pub(crate) const fn is_impersonate(&self) -> bool {
        match self {
            Self::Impersonate(_) => true,
            Self::Plain(_) | Self::Tls(_) => false,
        }
    }

    /// Maximum plaintext accepted before a buffering stream must flush.
    ///
    /// TLS bounds the uncertain plaintext to one record. Impersonation is an
    /// atomic transaction: it accepts the complete checked head before its
    /// only meaningful flush hands the request to the private worker.
    #[must_use]
    pub(crate) const fn buffered_step(&self) -> Option<usize> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(_) => Some(crate::relay::http1::BUFFERED_STEP),
            #[cfg(feature = "impersonate")]
            Self::Impersonate(_) => Some(usize::MAX),
        }
    }

    /// bn-26unk: [`super::impersonate::ImpersonateStream::limit_response`];
    /// `None` on a native stream.
    #[cfg(feature = "impersonate")]
    pub(crate) fn limit_response(
        &mut self,
        limit: Duration,
        setting: &'static str,
    ) -> Option<Duration> {
        match self {
            Self::Impersonate(stream) => Some(stream.limit_response(limit, setting)),
            _ => None,
        }
    }

    /// bn-26unk: [`super::impersonate::ImpersonateStream::yield_to_change`].
    #[cfg(feature = "impersonate")]
    pub(crate) fn yield_to_change(&self, lease: Option<&mut crate::clearance::EmissionLease>) {
        if let (Self::Impersonate(stream), Some(lease)) = (self, lease) {
            stream.yield_to_change(lease);
        }
    }

    /// bn-26unk: the phase of an impersonated request that ran out of time,
    /// in words.
    #[cfg(feature = "impersonate")]
    pub(crate) fn timed_out(&self) -> Option<(teapot_impersonate::Phase, String)> {
        match self {
            Self::Impersonate(stream) => stream.timed_out(),
            _ => None,
        }
    }

    /// bn-ykgl9: [`super::impersonate::ImpersonateStream::is_uploading`];
    /// `false` on a native stream, which sends each piece as it comes.
    pub(crate) const fn is_uploading(&self) -> bool {
        match self {
            #[cfg(feature = "impersonate")]
            Self::Impersonate(stream) => stream.is_uploading(),
            Self::Plain(_) | Self::Tls(_) => false,
        }
    }

    /// bn-ykgl9: [`super::impersonate::ImpersonateStream::collect`]; `None`
    /// when the stream holds no body back.
    #[cfg(feature = "impersonate")]
    pub(crate) fn collect(&mut self, bytes: &[u8]) -> Option<super::impersonate::Upload> {
        match self {
            Self::Impersonate(stream) if stream.is_uploading() => Some(stream.collect(bytes)),
            _ => None,
        }
    }

    /// bn-1wv04: the refusal of an impersonated request that a scope change
    /// withdrew before it started.
    #[cfg(feature = "impersonate")]
    pub(crate) fn scope_refusal(&self) -> Option<crate::gate::Refusal> {
        match self {
            Self::Impersonate(stream) => stream.scope_refusal(),
            _ => None,
        }
    }

    /// Cancels an alternate transaction before dropping its synthetic stream.
    #[cfg(feature = "impersonate")]
    pub(crate) fn cancel_transaction(&self) -> Option<teapot_impersonate::TransactionEvidence> {
        if let Self::Impersonate(stream) = self {
            return Some(stream.cancel_transaction());
        }
        None
    }

    /// bn-2xtfq: the ALPN id of the protocol an alternate transaction's
    /// response head came over; `None` before it came and on native streams.
    #[cfg(feature = "impersonate")]
    #[must_use]
    pub(crate) fn negotiated_alpn(&self) -> Option<&'static [u8]> {
        match self {
            Self::Impersonate(stream) => stream.negotiated_alpn(),
            Self::Plain(_) | Self::Tls(_) => None,
        }
    }

    /// Physical/action evidence published by an alternate transaction.
    #[cfg(feature = "impersonate")]
    #[must_use]
    pub(crate) fn transaction_evidence(&self) -> Option<teapot_impersonate::TransactionEvidence> {
        match self {
            Self::Impersonate(stream) => Some(stream.transaction_evidence()),
            Self::Plain(_) | Self::Tls(_) => None,
        }
    }

    /// Registers authoritative pass and stop callbacks directly with an
    /// alternate worker before it can win physical dispatch. This closes the
    /// scheduler gap where the outer engine task has not yet polled a ready
    /// control cut.
    #[cfg(feature = "impersonate")]
    pub(crate) fn bind_transaction_controls(
        &mut self,
        ticket: Option<&crate::stop::Ticket>,
        lease: &crate::gate::lease::Lease,
    ) {
        if let Self::Impersonate(stream) = self {
            stream.bind_transaction_controls(ticket, lease);
        }
    }

    /// Carries a finite credential expiry into an alternate transport's
    /// physical dispatch decision. Native transports revalidate at their own
    /// write boundary and never call this path.
    #[cfg(feature = "impersonate")]
    pub(crate) fn limit_transaction_until(
        &mut self,
        expires_at: time::OffsetDateTime,
        clock: &SharedClock,
    ) -> io::Result<()> {
        if let Self::Impersonate(stream) = self {
            stream.limit_transaction_until(expires_at, clock)?;
        }
        Ok(())
    }

    /// The native transport under any TLS, or `None` for a transaction owned
    /// by an alternate transport implementation.
    #[must_use]
    pub fn transport(&self) -> Option<&S> {
        match self {
            Self::Plain(s) => Some(s),
            Self::Tls(t) => Some(t.get_ref()),
            #[cfg(feature = "impersonate")]
            Self::Impersonate(_) => None,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for UpstreamStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(t) => Pin::new(&mut **t).poll_read(cx, buf),
            #[cfg(feature = "impersonate")]
            Self::Impersonate(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for UpstreamStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(t) => Pin::new(&mut **t).poll_write(cx, buf),
            #[cfg(feature = "impersonate")]
            Self::Impersonate(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(t) => Pin::new(&mut **t).poll_flush(cx),
            #[cfg(feature = "impersonate")]
            Self::Impersonate(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(t) => Pin::new(&mut **t).poll_shutdown(cx),
            #[cfg(feature = "impersonate")]
            Self::Impersonate(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// An open upstream connection and its record.
#[derive(Debug)]
pub struct Connected<S> {
    /// The stream.
    pub stream: UpstreamStream<S>,
    /// What happened.
    pub record: ConnectRecord,
    key: PoolKey,
    backend: UpstreamBackend,
    /// bn-16w2u: why the host selected the backend when this was opened, for
    /// a refusal after that; `None` on a native connection.
    route: Option<Route>,
}

impl<S> Connected<S> {
    /// The route an alternate backend's connection was opened for.
    pub(crate) const fn route(&self) -> Option<&Route> {
        self.route.as_ref()
    }

    /// The backend that opened this stream.
    #[must_use]
    pub const fn backend(&self) -> UpstreamBackend {
        self.backend
    }

    /// The pool key this connection is filed under when released.
    #[must_use]
    pub const fn key(&self) -> &PoolKey {
        &self.key
    }

    /// The address connected to: the one the gate allowed.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.key.addr
    }

    /// bn-inr9: the TLS ALPN offer this connection's `ClientHello` made
    /// ([`PoolKey::alpn_offer`]); `None` without TLS.
    #[must_use]
    pub fn alpn_offer(&self) -> Option<teapot_core::session::AlpnOffer> {
        let offer = self.key.alpn_offer(self.backend)?;
        // bn-2xtfq: an impersonated hello offers the profile's `h2` first
        // where its Host field allows it; the transaction says which.
        #[cfg(feature = "impersonate")]
        if let UpstreamStream::Impersonate(stream) = &self.stream
            && stream.offers_http2()
        {
            return Some(teapot_core::session::AlpnOffer::H2Http1);
        }
        Some(offer)
    }

    /// bn-2xtfq: before a clearance's lease is taken, an impersonated
    /// transaction not yet dispatched makes the `http/1.1`-only offer the
    /// clearance was earned with, where it would offer `h2`. Any other
    /// mismatch stays, and the lease refuses it ([`Self::alpn_offer`]).
    #[cfg_attr(
        not(feature = "impersonate"),
        allow(
            clippy::unused_self,
            clippy::needless_pass_by_ref_mut,
            clippy::missing_const_for_fn,
            reason = "only the impersonation backend's offer can be narrowed"
        )
    )]
    pub(crate) fn fit_offer(&mut self, earned: Option<teapot_core::session::AlpnOffer>) {
        #[cfg(feature = "impersonate")]
        if earned == Some(teapot_core::session::AlpnOffer::Http1)
            && let UpstreamStream::Impersonate(stream) = &mut self.stream
            && stream.offers_http2()
        {
            // A transaction already dispatched cannot change its hello; its
            // offer stays `h2` and the lease refuses it.
            let _ = stream.narrow_to_http1();
        }
        #[cfg(not(feature = "impersonate"))]
        let _ = earned;
    }
}

/// A checked candidate and the pass destination that admitted it.
type Allowed = (SocketAddr, Option<String>);

/// The request and its dial inputs, issued by the connector after admission.
/// The request head can contain credentials and deliberately has no `Debug`.
pub struct CheckedRequest<'a> {
    target: &'a Target,
    permit: Option<&'a Permit>,
    request: Option<&'a Request>,
    /// bn-ykgl9: `request` is a head whose body its client may still be
    /// sending.
    #[cfg_attr(
        not(feature = "impersonate"),
        allow(dead_code, reason = "only the impersonate backend holds a body")
    )]
    relayed: bool,
    first: Allowed,
    remaining: Vec<Allowed>,
    proxy_hops: Vec<Option<ProxyHop>>,
    tls: Option<TlsParams>,
    use_pool: bool,
    h2_authority: Option<&'a str>,
    start: Time,
    limit: Duration,
    backend: UpstreamBackend,
    route: Route,
    record: ConnectRecord,
}

impl<'a> CheckedRequest<'a> {
    /// The admitted destination address. A backend must never resolve the name.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.first.0
    }

    /// The checked target, including the original canonical TLS name.
    #[must_use]
    pub const fn target(&self) -> &'a Target {
        self.target
    }

    /// The final HTTP request head, if present. The HTTP/1 adapter streams the body.
    #[must_use]
    pub const fn request(&self) -> Option<&'a Request> {
        self.request
    }

    /// bn-1wv04: [`Permit::hold_scope`] for this request.
    ///
    /// # Errors
    ///
    /// The scope in force refuses it already.
    #[cfg(feature = "impersonate")]
    pub(super) fn hold_scope(
        &self,
        cancel: &crate::stop::DispatchCancelHandle,
    ) -> Result<Option<crate::gate::scope::ScopeHold>, ConnectErrorKind> {
        self.permit
            .map_or(Ok(None), |permit| permit.hold_scope(cancel))
            .map_err(|refusal| ConnectErrorKind::OutOfScope(Box::new(refusal)))
    }

    /// The connect's failure with `kind`, its record kept.
    #[cfg(feature = "impersonate")]
    pub(super) fn failed_with(self, cx: &Cx, kind: ConnectErrorKind) -> ConnectError {
        let elapsed = since(self.start, cx.now());
        fail(kind, self.record, elapsed)
    }

    /// bn-ykgl9: whether the request's body may still be on its way from the
    /// client.
    #[cfg(feature = "impersonate")]
    pub(super) const fn relayed(&self) -> bool {
        self.relayed
    }

    /// The whole connect timeout, for messages.
    #[cfg(feature = "impersonate")]
    pub(super) const fn connect_limit(&self) -> Duration {
        self.limit
    }

    /// The remaining portion of the original connect deadline.
    #[must_use]
    pub fn remaining(&self, cx: &Cx) -> Duration {
        self.limit.saturating_sub(since(self.start, cx.now()))
    }

    /// Returns a stream to the checked address and attributes it to the selected
    /// backend. An alternate backend connection is never put in the native pool.
    #[must_use]
    pub fn connected<S>(
        mut self,
        cx: &Cx,
        stream: UpstreamStream<S>,
        tls: Option<TlsRecord>,
    ) -> Connected<S> {
        let (addr, destination) = self.first;
        self.record.connected = Some(addr);
        self.record.destination.clone_from(&destination);
        self.record.tls = tls;
        self.record.elapsed = since(self.start, cx.now());
        Connected {
            stream,
            record: self.record,
            backend: self.backend,
            route: Some(self.route),
            key: PoolKey {
                scheme: self.target.scheme,
                host: self.target.host.clone(),
                port: self.target.port,
                addr,
                destination,
                tls: self.tls,
                h2_authority: None,
                proxy: None,
                lane: crate::browser::gate::current_lane(),
            },
        }
    }

    /// Returns an impersonated transaction with its selected browser profile
    /// recorded on the connection attempt.
    #[cfg(feature = "impersonate")]
    #[must_use]
    pub fn connected_impersonate<S>(
        self,
        cx: &Cx,
        stream: super::impersonate::ImpersonateStream,
        profile: String,
    ) -> Connected<S> {
        // bn-2xtfq: the protocol is known only once the response head came
        // (`UpstreamStream::negotiated_alpn`); the flow records it then.
        self.connected_with_metadata(
            cx,
            UpstreamStream::Impersonate(Box::new(stream)),
            None,
            Some(profile),
            None,
        )
    }

    /// Returns a connection with alternate transport facts. Test backends use
    /// this to exercise the same flow-fact propagation as the production one.
    #[must_use]
    pub fn connected_with_metadata<S>(
        mut self,
        cx: &Cx,
        stream: UpstreamStream<S>,
        tls: Option<TlsRecord>,
        profile: Option<String>,
        alpn: Option<Vec<u8>>,
    ) -> Connected<S> {
        self.record.impersonate_profile = profile;
        self.record.negotiated_alpn = alpn;
        self.connected(cx, stream, tls)
    }

    /// Turns a pre-dial backend refusal into a connect error with this
    /// checked request's audit record.
    #[must_use]
    pub fn refused(self, cx: &Cx, reason: impl Into<RefusalReason>) -> ConnectError {
        let elapsed = since(self.start, cx.now());
        fail(
            ConnectErrorKind::BackendRefused {
                reason: reason.into(),
                route: self.route,
            },
            self.record,
            elapsed,
        )
    }

    /// Turns a redacted transport failure into a connect error with this
    /// checked request's audit record.
    #[must_use]
    pub fn failed(self, cx: &Cx, reason: String) -> ConnectError {
        let elapsed = since(self.start, cx.now());
        let target = self.target.to_string();
        fail(
            ConnectErrorKind::Unreachable {
                target,
                last: reason,
            },
            self.record,
            elapsed,
        )
    }

    /// Whether certificate verification was explicitly disabled for this
    /// checked target. Production callers normally receive `false`.
    #[must_use]
    pub fn accept_invalid_certificate(&self) -> bool {
        self.tls.is_some_and(|tls| tls.insecure)
    }
}

/// How to build the head an alternate backend receives. Replay has already
/// normalized it. The relay only needs to write a head early for an alternate.
pub(crate) enum RequestHead<'a> {
    Prepared(&'a Request),
    Relay(&'a Request, Forwarding),
}

impl<'a> RequestHead<'a> {
    const fn original(&self) -> &'a Request {
        match self {
            Self::Prepared(request) | Self::Relay(request, _) => request,
        }
    }

    fn for_alternate(self) -> Option<Cow<'a, Request>> {
        match self {
            Self::Prepared(request) => Some(Cow::Borrowed(request)),
            Self::Relay(request, forwarding) => {
                let mut request = request.clone();
                crate::websocket::handshake::strip_extension_offer(&mut request.headers);
                let line = request.line.as_mut()?;
                if line.version.as_bytes() == b"HTTP/2" {
                    line.version = HttpVersion::Http11;
                }
                let message = Message::of_request(&request).ok()?;
                let mut head = Vec::new();
                let written = write_head(&message, &forwarding, &mut head).ok()?;
                request.line.as_mut()?.target = WireBytes(written.target?);
                request.headers = written.headers;
                request.raw_head = WireBytes(head);
                request.body = None;
                // bn-1x3zm: trailers are not part of the head, but a
                // non-empty set stays so that a backend which cannot send
                // them refuses the request instead of dropping them.
                request.trailers = request.trailers.filter(|t| !t.is_empty());
                Some(Cow::Owned(request))
            }
        }
    }
}

/// What a [`Connector`] is made of.
pub struct ConnectorParts<R, D> {
    /// Names to candidate addresses.
    pub resolver: Arc<R>,
    /// Checked addresses to streams.
    pub dialer: Arc<D>,
    /// The gate.
    pub admit: Arc<dyn Admit>,
    /// Upstream TLS; `None` refuses `https` targets.
    pub tls: Option<UpstreamTls>,
    /// Which hosts may connect despite a failed verification.
    pub insecure: InsecurePolicy,
    /// The engine's clock (pool idle expiry).
    pub clock: SharedClock,
    /// Timeouts and bounds.
    pub settings: ConnectorSettings,
}

pub(crate) enum Negotiated<S> {
    Http1(Connected<S>),
    Http2(H2Connected),
}

impl<S> Negotiated<S> {
    fn http1(self) -> Connected<S> {
        match self {
            Self::Http1(connected) => connected,
            Self::Http2(_) => unreachable!("the caller only offered HTTP/1"),
        }
    }
}

pub(crate) struct H2Connected {
    connection: h2::Connection,
    key: PoolKey,
    pub record: ConnectRecord,
}

type PoolOf<D> = Pool<UpstreamStream<<D as Dial>::Stream>, Option<TlsRecord>>;

/// The upstream connector (see the module docs).
pub struct Connector<R, D: Dial> {
    resolver: Arc<R>,
    admit: Arc<dyn Admit>,
    native: NativeBackend<D>,
    choice: Arc<BackendChoice>,
    alternate: Option<Arc<dyn Backend<D::Stream>>>,
}

struct NativeBackend<D: Dial> {
    dialer: Arc<D>,
    tls: Option<UpstreamTls>,
    insecure: InsecurePolicy,
    pool: PoolOf<D>,
    h2_pool: Pool<h2::Connection, Option<TlsRecord>>,
    h2_dials: [asupersync::sync::Semaphore; 64],
    clock: SharedClock,
    settings: ConnectorSettings,
    h2_limits: H2Limits,
    proxy: Option<UpstreamProxy>,
}

impl<R, D: Dial> fmt::Debug for Connector<R, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connector")
            .field("settings", &self.native.settings)
            .field("pool", &self.native.pool)
            .field(
                "proxy",
                &self.native.proxy.as_ref().map(UpstreamProxy::shown),
            )
            .finish_non_exhaustive()
    }
}

const fn since(start: Time, now: Time) -> Duration {
    Duration::from_nanos(now.as_nanos().saturating_sub(start.as_nanos()))
}

/// Builds the error, stamping the elapsed time on the record.
fn fail(kind: ConnectErrorKind, mut record: ConnectRecord, elapsed: Duration) -> ConnectError {
    record.elapsed = elapsed;
    ConnectError {
        kind,
        record: Box::new(record),
    }
}

fn apply_demo_containment(
    policy: DemoEgressPolicy,
    addr: SocketAddr,
    admission: Admission,
) -> Admission {
    if admission.is_allowed()
        && let Err(refusal) = policy.check_resolved(addr)
    {
        return demo_refusal(refusal);
    }
    admission
}

fn demo_refusal(refusal: DemoEgressRefusal) -> Admission {
    Admission::Refuse {
        code: refusal.code().to_owned(),
        message: refusal.message(),
    }
}

fn record_demo_refusal(candidates: &mut [CandidateRecord], refusal: DemoEgressRefusal) {
    if let Some(candidate) = candidates
        .iter_mut()
        .find(|candidate| candidate.addr == refusal.addr())
    {
        candidate.admission = demo_refusal(refusal);
    }
}

fn record_demo_backend_refusal(record: &mut ConnectRecord, selected: UpstreamBackend) {
    let message = format!(
        "demo containment refused upstream backend '{selected}': only the native backend may connect"
    );
    for candidate in &mut record.candidates {
        if candidate.admission.is_allowed() {
            candidate.admission = Admission::Refuse {
                code: REFUSAL_CODE.to_owned(),
                message: message.clone(),
            };
        }
    }
}

/// A connect in progress, boxed with its `Send` stated (`run_negotiated`).
type Connecting<'a, S> =
    Pin<Box<dyn Future<Output = Result<Negotiated<S>, ConnectError>> + Send + 'a>>;

impl<R: Resolve, D: Dial> Connector<R, D> {
    /// A connector with an empty pool.
    #[must_use]
    pub fn new(parts: ConnectorParts<R, D>) -> Self {
        Self {
            resolver: parts.resolver,
            admit: parts.admit,
            native: NativeBackend {
                dialer: parts.dialer,
                tls: parts.tls,
                insecure: parts.insecure,
                pool: Pool::new(parts.clock.clone(), parts.settings.pool),
                h2_pool: Pool::new(parts.clock.clone(), parts.settings.pool),
                h2_dials: std::array::from_fn(|_| asupersync::sync::Semaphore::new(1)),
                clock: parts.clock,
                h2_limits: parts.settings.h2,
                settings: parts.settings,
                proxy: None,
            },
            choice: Arc::default(),
            alternate: None,
        }
    }

    /// bn-24i0: every connection goes through `proxy` (upstream mode,
    /// `super::proxy`); `None` connects directly.
    #[must_use]
    pub fn with_proxy(mut self, proxy: Option<UpstreamProxy>) -> Self {
        self.native.proxy = proxy;
        self
    }

    /// The upstream proxy, in upstream mode.
    #[must_use]
    pub const fn proxy(&self) -> Option<&UpstreamProxy> {
        self.native.proxy.as_ref()
    }

    /// The pool, for `flush`, `flush_where` and `drop_host`.
    #[must_use]
    pub const fn pool(&self) -> &PoolOf<D> {
        &self.native.pool
    }

    pub(crate) const fn with_h2_limits(mut self, limits: H2Limits) -> Self {
        self.native.h2_limits = limits;
        self
    }

    pub(crate) fn flush_disallowed(&self, gate: &crate::gate::Gate) {
        gate.flush_disallowed(&self.native.pool);
        gate.flush_disallowed(&self.native.h2_pool);
    }

    /// Shares host selection with the engine's other connectors.
    #[must_use]
    pub fn with_backend_choice(mut self, choice: Arc<BackendChoice>) -> Self {
        self.choice = choice;
        self
    }

    /// Registers a supplied implementation for the alternate backend slot.
    #[must_use]
    pub fn with_alternate_backend(mut self, backend: Arc<dyn Backend<D::Stream>>) -> Self {
        self.alternate = Some(backend);
        self
    }

    /// Connects for a request after the request-level gate returned its permit.
    ///
    /// # Errors
    ///
    /// As [`Connector::connect`]. The selected backend must support the send's
    /// purpose and be registered. No alternative is tried on failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "request dispatch carries the checked backend beside its existing gate inputs"
    )]
    pub(crate) async fn connect_request(
        &self,
        cx: &Cx,
        target: &Target,
        permit: &Permit,
        request: RequestHead<'_>,
        purpose: Purpose,
        use_pool: bool,
        expected_backend: Option<UpstreamBackend>,
        pinned_addr: Option<SocketAddr>,
    ) -> Result<Connected<D::Stream>, ConnectError> {
        Box::pin(self.run(
            cx,
            target,
            use_pool,
            Some(permit),
            Some(request),
            purpose,
            expected_backend,
            pinned_addr,
        ))
        .await
    }

    /// Resolves a name with the connector's exact production resolver
    /// (`[hosts]` pins first), without dialing it.
    pub(crate) async fn resolve_name(&self, cx: &Cx, name: &str) -> Result<Resolved, ResolveError> {
        self.resolver.resolve(cx, name).await
    }

    /// Whether request connections would dial a configured upstream proxy.
    #[must_use]
    pub(crate) const fn has_upstream_proxy(&self) -> bool {
        self.native.proxy.is_some()
    }

    /// Offers HTTP/2 over checked TLS, falling back to HTTP/1 when selected.
    pub(crate) async fn negotiate_h2(
        &self,
        cx: &Cx,
        target: &Target,
        permit: &Permit,
        request: RequestHead<'_>,
        authority: &str,
        expected_backend: Option<UpstreamBackend>,
    ) -> Result<Negotiated<D::Stream>, ConnectError> {
        if !permit.covers_h2_authority(authority.as_bytes()) {
            return Err(fail(
                ConnectErrorKind::BackendRequest,
                ConnectRecord::new(target.clone()),
                Duration::ZERO,
            ));
        }
        self.run_negotiated(
            cx,
            target,
            target.needs_tls(),
            Some(permit),
            Some(request),
            Purpose::Http,
            (target.needs_tls() && self.choice.for_host(&target.host) == UpstreamBackend::Native)
                .then_some(authority),
            None,
            expected_backend,
            None,
        )
        .await
    }

    /// Open a fresh native HTTP/2 connection for one exclusive race. It is
    /// never taken from or returned to the multiplex pool: no unrelated
    /// stream may write around the held terminal frames.
    pub(crate) async fn negotiate_h2_race(
        &self,
        cx: &Cx,
        target: &Target,
        permits: &[Permit],
        request: &Request,
        authority: &str,
        expected_backend: Option<UpstreamBackend>,
    ) -> Result<Negotiated<D::Stream>, ConnectError> {
        let Some(permit) = permits.first() else {
            return Err(fail(
                ConnectErrorKind::BackendRequest,
                ConnectRecord::new(target.clone()),
                Duration::ZERO,
            ));
        };
        if permits
            .iter()
            .any(|permit| !permit.covers_h2_authority(authority.as_bytes()))
        {
            return Err(fail(
                ConnectErrorKind::BackendRequest,
                ConnectRecord::new(target.clone()),
                Duration::ZERO,
            ));
        }
        self.run_negotiated(
            cx,
            target,
            false,
            Some(permit),
            Some(RequestHead::Prepared(request)),
            Purpose::Race,
            target.needs_tls().then_some(authority),
            Some(permits),
            expected_backend,
            None,
        )
        .await
    }

    pub(crate) async fn open_h2(
        &self,
        cx: &Cx,
        connected: &H2Connected,
        request: h2::Request,
        admission: h2::StreamAdmission,
        timeout: Duration,
        relay: Option<h2::RelayOpen>,
    ) -> Result<h2::ResponseStream, h2::Failure> {
        let key = &connected.key;
        let Some(candidate) = connected
            .record
            .candidates
            .iter()
            .find(|c| c.addr == key.addr)
        else {
            return Err(h2::Failure::Unopened);
        };
        let proxy_source = key.proxy.as_ref().and_then(|hop| {
            connected
                .record
                .via
                .as_ref()?
                .candidates
                .iter()
                .find(|candidate| candidate.addr == hop.addr)
                .map(|candidate| candidate.source)
        });
        if key.proxy.is_some() && proxy_source.is_none() {
            return Err(h2::Failure::Unopened);
        }
        connected
            .connection
            .open(
                cx,
                request,
                h2::Authorization {
                    key: key.clone(),
                    connection: h2::ConnectionAdmission::Live {
                        admit: self.admit.clone(),
                        source: candidate.source,
                        proxy_source,
                    },
                    stream: admission,
                },
                timeout,
                relay,
            )
            .await
    }

    /// Open all streams of an exclusive race through the checked connection.
    pub(crate) async fn open_h2_race(
        &self,
        cx: &Cx,
        connected: &H2Connected,
        requests: Vec<(h2::Request, h2::StreamAdmission)>,
        ticket: Arc<Ticket>,
        timeout: Duration,
    ) -> Result<h2::RaceRelease, h2::Failure> {
        let key = &connected.key;
        let candidate_exists = connected
            .record
            .candidates
            .iter()
            .any(|candidate| candidate.addr == key.addr);
        if !candidate_exists {
            return Err(h2::Failure::Unopened);
        }
        let proxy_exists = key.proxy.as_ref().is_none_or(|hop| {
            connected.record.via.as_ref().is_some_and(|record| {
                record
                    .candidates
                    .iter()
                    .any(|candidate| candidate.addr == hop.addr)
            })
        });
        if !proxy_exists {
            return Err(h2::Failure::Unopened);
        }
        let requests = requests
            .into_iter()
            .map(|(request, stream)| {
                (
                    request,
                    h2::Authorization {
                        key: key.clone(),
                        connection: h2::ConnectionAdmission::Prepared,
                        stream,
                    },
                )
            })
            .collect();
        connected
            .connection
            .race(cx, requests, ticket, timeout)
            .await
    }

    /// Connects to `target`, reusing an idle connection for an admitted
    /// address when there is one (see the module docs).
    ///
    /// # Errors
    ///
    /// [`ConnectError`], with the record of what was tried.
    pub async fn connect(
        &self,
        cx: &Cx,
        target: &Target,
    ) -> Result<Connected<D::Stream>, ConnectError> {
        // Boxed (bn-24i0): with the proxy hop, the five steps outgrew
        // `clippy::large_futures` in every caller; one allocation per
        // connect, next to a dial.
        Box::pin(self.run(cx, target, true, None, None, Purpose::Tunnel, None, None)).await
    }

    /// As [`Connector::connect`] for a request the gate's request-level
    /// check passed: the gate asks about every wire name in `permit`, not
    /// only the target's (bn-3e1).
    ///
    /// # Errors
    ///
    /// As [`Connector::connect`].
    pub async fn connect_for(
        &self,
        cx: &Cx,
        target: &Target,
        permit: &Permit,
    ) -> Result<Connected<D::Stream>, ConnectError> {
        Box::pin(self.run(
            cx,
            target,
            true,
            Some(permit),
            None,
            Purpose::Tunnel,
            None,
            None,
        ))
        .await
    }

    /// As [`Connector::connect_fresh`] with the request's `permit`.
    ///
    /// # Errors
    ///
    /// As [`Connector::connect`].
    pub async fn connect_fresh_for(
        &self,
        cx: &Cx,
        target: &Target,
        permit: &Permit,
    ) -> Result<Connected<D::Stream>, ConnectError> {
        Box::pin(self.run(
            cx,
            target,
            false,
            Some(permit),
            None,
            Purpose::Tunnel,
            None,
            None,
        ))
        .await
    }

    /// As [`Connector::connect`] but never from the pool: the retry of a
    /// request whose pooled connection failed (`super::pool::may_retry_on_fresh`).
    ///
    /// # Errors
    ///
    /// As [`Connector::connect`].
    pub async fn connect_fresh(
        &self,
        cx: &Cx,
        target: &Target,
    ) -> Result<Connected<D::Stream>, ConnectError> {
        Box::pin(self.run(cx, target, false, None, None, Purpose::Tunnel, None, None)).await
    }

    /// Gives a finished keep-alive connection back to the pool, under the key
    /// it was admitted for. Returns false when it was closed instead.
    pub fn release(&self, conn: Connected<D::Stream>) -> bool {
        if conn.backend != UpstreamBackend::Native {
            return false;
        }
        self.native.pool.put(conn.key, conn.stream, conn.record.tls)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the shared connector runner receives both gate and clearance dispatch checks"
    )]
    async fn run(
        &self,
        cx: &Cx,
        target: &Target,
        use_pool: bool,
        permit: Option<&Permit>,
        request: Option<RequestHead<'_>>,
        purpose: Purpose,
        expected_backend: Option<UpstreamBackend>,
        pinned_addr: Option<SocketAddr>,
    ) -> Result<Connected<D::Stream>, ConnectError> {
        self.run_negotiated(
            cx,
            target,
            use_pool,
            permit,
            request,
            purpose,
            None,
            None,
            expected_backend,
            pinned_addr,
        )
        .await
        .map(Negotiated::http1)
    }

    /// The connect (`run_negotiated_unboxed`), boxed as `dyn Future + Send`
    /// (bn-3tjt).
    ///
    /// Every upstream connect goes through here. The box states `Send` for
    /// the whole connect (resolve, dial, proxy tunnel, TLS handshake), so a
    /// future that holds a connect (a send, a session check, an authz
    /// compare spawned as a task) does not prove `Send` again through
    /// every level of it. Without this cut the proof from
    /// `commands::authz_compare`'s spawn down to asupersync's connect and
    /// TLS handshake sat one level under rustc's recursion limit (127 of
    /// 128), and an incremental rebuild that evaluated it in another order
    /// failed with E0275. Every caller boxed this future already; the box
    /// moved in here, so a connect allocates no more than before.
    #[allow(clippy::too_many_arguments)]
    fn run_negotiated<'a>(
        &'a self,
        cx: &'a Cx,
        target: &'a Target,
        use_pool: bool,
        permit: Option<&'a Permit>,
        request: Option<RequestHead<'a>>,
        purpose: Purpose,
        h2_authority: Option<&'a str>,
        batch_permits: Option<&'a [Permit]>,
        expected_backend: Option<UpstreamBackend>,
        pinned_addr: Option<SocketAddr>,
    ) -> Connecting<'a, D::Stream> {
        Box::pin(self.run_negotiated_unboxed(
            cx,
            target,
            use_pool,
            permit,
            request,
            purpose,
            h2_authority,
            batch_permits,
            expected_backend,
            pinned_addr,
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn run_negotiated_unboxed(
        &self,
        cx: &Cx,
        target: &Target,
        use_pool: bool,
        permit: Option<&Permit>,
        request: Option<RequestHead<'_>>,
        purpose: Purpose,
        h2_authority: Option<&str>,
        batch_permits: Option<&[Permit]>,
        expected_backend: Option<UpstreamBackend>,
        pinned_addr: Option<SocketAddr>,
    ) -> Result<Negotiated<D::Stream>, ConnectError> {
        let start = cx.now();
        let elapsed = || since(start, cx.now());
        let overall = self.native.settings.overall_timeout;
        let mut record = ConnectRecord::new(target.clone());
        let label = target.to_string();
        // bn-1wv04: the request may have waited since its scope check.
        let out_of_scope = || {
            let members = permit
                .into_iter()
                .chain(batch_permits.into_iter().flatten());
            members
                .map(Permit::recheck_scope)
                .find_map(Result::err)
                .map(|refusal| ConnectErrorKind::OutOfScope(Box::new(refusal)))
        };
        if let Some(kind) = out_of_scope() {
            return Err(fail(kind, record, elapsed()));
        }

        // 1. Candidates.
        let name = target.name();
        let (ips, source) = match (pinned_addr, &target.host) {
            (Some(addr), _) if addr.port() != target.port || !addr.ip().is_loopback() => {
                return Err(fail(ConnectErrorKind::BackendRequest, record, elapsed()));
            }
            (Some(addr), WireHost::Name(_)) if purpose == Purpose::Doctor => {
                (vec![addr.ip()], CandidateSource::Pinned)
            }
            (Some(_), _) => {
                return Err(fail(ConnectErrorKind::BackendRequest, record, elapsed()));
            }
            (None, WireHost::Address(ip)) => (vec![*ip], CandidateSource::Literal),
            (None, WireHost::Name(n)) => {
                let lookup = pin!(self.resolver.resolve(cx, n.as_str()));
                match asupersync::time::timeout(cx.now(), overall, lookup).await {
                    Ok(Ok(resolved)) => (resolved.addrs, resolved.source.into()),
                    Ok(Err(ResolveError::Cancelled { .. })) => {
                        return Err(fail(ConnectErrorKind::Cancelled, record, elapsed()));
                    }
                    Ok(Err(e)) => {
                        return Err(fail(ConnectErrorKind::Unresolved(e), record, elapsed()));
                    }
                    Err(_) if cx.is_cancel_requested() => {
                        return Err(fail(ConnectErrorKind::Cancelled, record, elapsed()));
                    }
                    Err(_) => {
                        let kind = ConnectErrorKind::TimedOut {
                            target: label,
                            after: overall,
                        };
                        return Err(fail(kind, record, elapsed()));
                    }
                }
            }
            (None, _) => return Err(fail(ConnectErrorKind::UnsupportedHost, record, elapsed())),
        };
        if name.is_some() && pinned_addr.is_none() {
            record.resolved_at = Some(elapsed());
        }
        let mut addrs: Vec<IpAddr> = Vec::new();
        for ip in ips {
            let ip = ip.to_canonical();
            if addrs.contains(&ip) {
                continue;
            }
            if addrs.len() >= self.native.settings.max_candidates {
                record.dropped_candidates += 1;
                continue;
            }
            addrs.push(ip);
        }

        // 2. Admission: every candidate.
        let mut allowed: Vec<(SocketAddr, Option<String>)> = Vec::new();
        for ip in addrs {
            let addr = SocketAddr::new(ip, target.port);
            let mut admission = apply_demo_containment(
                self.native.settings.demo_egress,
                addr,
                self.admit.admit(&Candidate {
                    addr,
                    name,
                    source,
                    request: permit,
                }),
            );
            if let Admission::Allow { destination } = &admission {
                let expected = destination.clone();
                for member in batch_permits.into_iter().flatten().skip(1) {
                    admission = match self.admit.admit(&Candidate {
                        addr,
                        name,
                        source,
                        request: Some(member),
                    }) {
                        Admission::Allow { destination } if destination == expected => {
                            Admission::Allow {
                                destination: expected.clone(),
                            }
                        }
                        Admission::Allow { .. } => Admission::Refuse {
                            code: "destination-changed".to_owned(),
                            message: "race members were admitted under different pass destinations"
                                .to_owned(),
                        },
                        refusal @ Admission::Refuse { .. } => refusal,
                    };
                    if !admission.is_allowed() {
                        break;
                    }
                }
            }
            if let Admission::Allow { destination } = &admission {
                allowed.push((addr, destination.clone()));
            }
            record.candidates.push(CandidateRecord {
                addr,
                source,
                admission,
            });
        }
        let mut allowed = allowed.into_iter();
        let Some(first) = allowed.next() else {
            let refusals = record
                .refused()
                .map(|(addr, code, _)| (addr, code.to_owned()))
                .collect();
            let kind = ConnectErrorKind::Refused {
                target: label,
                refusals,
            };
            return Err(fail(kind, record, elapsed()));
        };

        // bn-2zg9: the route says why the host selects its backend, so a
        // refusal below names the way back to native.
        let route = if purpose == Purpose::Doctor {
            let Some(requested) = expected_backend else {
                return Err(fail(ConnectErrorKind::BackendRequest, record, elapsed()));
            };
            Route {
                host: teapot_core::scope::entry::host_text(&target.host),
                backend: requested,
                source: RouteSource::Requested,
            }
        } else {
            self.choice.route(&target.host)
        };
        let selected = route.backend;
        if self.native.settings.demo_egress.is_loopback_only()
            && selected != UpstreamBackend::Native
        {
            record_demo_backend_refusal(&mut record, selected);
            let refusals = record
                .refused()
                .map(|(addr, code, _)| (addr, code.to_owned()))
                .collect();
            return Err(fail(
                ConnectErrorKind::Refused {
                    target: label,
                    refusals,
                },
                record,
                elapsed(),
            ));
        }
        if purpose != Purpose::Doctor
            && expected_backend.is_some_and(|expected| expected != selected)
        {
            return Err(fail(ConnectErrorKind::BackendRequest, record, elapsed()));
        }
        if selected != UpstreamBackend::Native
            && (!matches!(purpose, Purpose::Http | Purpose::Doctor) || h2_authority.is_some())
        {
            let kind = ConnectErrorKind::NativeRequired {
                purpose,
                selected,
                route,
            };
            return Err(fail(kind, record, elapsed()));
        }
        let backend: &dyn Backend<D::Stream> = match selected {
            UpstreamBackend::Native => &self.native,
            // bn-f05w8: a host stored as impersonate behind an upstream proxy
            // stays refused (never native on its own), and the refusal names
            // the proxy and the command back to native.
            _ if let Some(proxy) = &self.native.proxy => {
                let kind = ConnectErrorKind::BackendRefused {
                    reason: RefusalReason::new(
                        "requests go through an upstream proxy, and this backend cannot send through a proxy",
                        format!(
                            "teapot sends through the upstream proxy {}, and this backend cannot send through a proxy",
                            proxy.shown()
                        ),
                    ),
                    route,
                };
                return Err(fail(kind, record, elapsed()));
            }
            UpstreamBackend::Impersonate => {
                let Some(backend) = self.alternate.as_deref() else {
                    return Err(fail(
                        ConnectErrorKind::BackendUnavailable(selected, route),
                        record,
                        elapsed(),
                    ));
                };
                backend
            }
            _ => {
                return Err(fail(
                    ConnectErrorKind::BackendUnavailable(selected, route),
                    record,
                    elapsed(),
                ));
            }
        };

        let tls_params = if target.needs_tls() {
            let Some(tls) = &self.native.tls else {
                return Err(fail(ConnectErrorKind::NoTls, record, elapsed()));
            };
            Some(TlsParams {
                config: tls.id(),
                insecure: self.native.insecure.covers(&target.host),
            })
        } else {
            None
        };
        // 2b. bn-24i0: the upstream proxy's own addresses go to the gate
        // too, as originated traffic (`super::proxy`), at every connect.
        let via: Vec<Option<ProxyHop>> = match &self.native.proxy {
            None => vec![None],
            Some(proxy) => {
                let mut hop = ProxyRecord {
                    proxy: proxy.shown().to_owned(),
                    candidates: Vec::new(),
                    used: None,
                    status: None,
                };
                let mut permitted = Vec::new();
                for &addr in proxy.addrs() {
                    let admission = apply_demo_containment(
                        self.native.settings.demo_egress,
                        addr,
                        self.admit.admit(&Candidate {
                            addr,
                            name: proxy.name(),
                            source: proxy.source(),
                            request: None,
                        }),
                    );
                    if admission.is_allowed() {
                        permitted.push(Some(ProxyHop {
                            addr,
                            name: proxy.name().cloned(),
                        }));
                    }
                    hop.candidates.push(CandidateRecord {
                        addr,
                        source: proxy.source(),
                        admission,
                    });
                }
                let refusals: Vec<(SocketAddr, String)> = hop
                    .candidates
                    .iter()
                    .filter_map(|c| match &c.admission {
                        Admission::Refuse { code, .. } => Some((c.addr, code.clone())),
                        Admission::Allow { .. } => None,
                    })
                    .collect();
                record.via = Some(hop);
                if permitted.is_empty() {
                    let kind = ConnectErrorKind::ProxyRefused {
                        proxy: proxy.shown().to_owned(),
                        refusals,
                    };
                    return Err(fail(kind, record, elapsed()));
                }
                permitted
            }
        };

        let relayed = matches!(request, Some(RequestHead::Relay(..)));
        let head = if selected == UpstreamBackend::Native {
            request
                .as_ref()
                .map(|request| Cow::Borrowed(request.original()))
        } else {
            let Some(head) = request.and_then(RequestHead::for_alternate) else {
                return Err(fail(ConnectErrorKind::BackendRequest, record, elapsed()));
            };
            Some(head)
        };
        // bn-1wv04: and again after the look-up.
        if let Some(kind) = out_of_scope() {
            return Err(fail(kind, record, elapsed()));
        }
        let checked = CheckedRequest {
            target,
            permit,
            request: head.as_deref(),
            relayed,
            first,
            remaining: allowed.collect(),
            proxy_hops: via,
            tls: tls_params,
            use_pool,
            h2_authority,
            start,
            limit: overall,
            backend: selected,
            route,
            record,
        };
        if selected == UpstreamBackend::Native {
            if h2_authority.is_some() {
                return Box::pin(self.native.open_native(cx, checked)).await;
            }
            return backend.open(cx, checked).await.map(Negotiated::Http1);
        }

        let remaining = checked.remaining(cx);
        let record = checked.record.clone();
        let timed_out = || ConnectErrorKind::TimedOut {
            target: label,
            after: overall,
        };
        if cx.is_cancel_requested() {
            return Err(fail(ConnectErrorKind::Cancelled, record, elapsed()));
        }
        if remaining.is_zero() {
            return Err(fail(timed_out(), record, elapsed()));
        }
        match asupersync::time::timeout(cx.now(), remaining, backend.open(cx, checked)).await {
            Ok(result) => result.map(Negotiated::Http1),
            Err(_) if cx.is_cancel_requested() => {
                Err(fail(ConnectErrorKind::Cancelled, record, elapsed()))
            }
            Err(_) => Err(fail(timed_out(), record, elapsed())),
        }
    }
}

impl<D: Dial> Backend<D::Stream> for NativeBackend<D> {
    fn open<'a>(&'a self, cx: &'a Cx, checked: CheckedRequest<'a>) -> BackendOpen<'a, D::Stream> {
        Box::pin(async move { self.open_native(cx, checked).await.map(Negotiated::http1) })
    }
}

impl<D: Dial> NativeBackend<D> {
    #[allow(clippy::too_many_lines)] // Pool lookup, dial attempts and TLS share one record.
    async fn open_native(
        &self,
        cx: &Cx,
        checked: CheckedRequest<'_>,
    ) -> Result<Negotiated<D::Stream>, ConnectError> {
        let CheckedRequest {
            target,
            permit,
            first,
            remaining,
            proxy_hops: via,
            tls: tls_params,
            use_pool,
            h2_authority,
            start,
            limit: overall,
            mut record,
            ..
        } = checked;
        let allowed = std::iter::once(&first).chain(&remaining);
        let elapsed = || since(start, cx.now());
        let label = target.to_string();
        // bn-3a3c: reuse only connections opened under this caller's own
        // sandbox-gate ticket (`browser::gate::Lane`).
        let lane = crate::browser::gate::current_lane();
        let key_for =
            |addr: SocketAddr, destination: &Option<String>, proxy: Option<ProxyHop>| PoolKey {
                scheme: target.scheme,
                host: target.host.clone(),
                port: target.port,
                addr,
                destination: destination.clone(),
                tls: tls_params,
                h2_authority: h2_authority.map(str::to_owned),
                proxy,
                lane,
            };

        // Serialize first connection creation for the same target. This
        // guard ends before any request is submitted or frames are read.
        let opening = if h2_authority.is_some() && use_pool {
            let mut hash = DefaultHasher::new();
            target.hash(&mut hash);
            let slot = usize::try_from(hash.finish() % self.h2_dials.len() as u64)
                .expect("bounded stripe index");
            let limit = overall.saturating_sub(elapsed());
            match asupersync::time::timeout(cx.now(), limit, self.h2_dials[slot].acquire(cx, 1))
                .await
            {
                Ok(Ok(guard)) => Some(guard),
                Ok(Err(_)) => return Err(fail(ConnectErrorKind::Cancelled, record, elapsed())),
                Err(_) => {
                    return Err(fail(
                        ConnectErrorKind::TimedOut {
                            target: label,
                            after: overall,
                        },
                        record,
                        elapsed(),
                    ));
                }
            }
        } else {
            None
        };
        // bn-1wv04: that was a wait on another request's connect.
        if opening.is_some()
            && let Some(Err(refusal)) = permit.map(Permit::recheck_scope)
        {
            let kind = ConnectErrorKind::OutOfScope(Box::new(refusal));
            return Err(fail(kind, record, elapsed()));
        }

        // 3. Pool, under the keys of admitted addresses only (and, through
        // a proxy, of its admitted addresses only). `via` holds only the
        // proxy addresses step 2b re-admitted on THIS connect (the
        // `admission.is_allowed()` push above), so a pooled tunnel through a
        // proxy address the pass no longer permits is never taken.
        if use_pool {
            for (addr, destination) in allowed.clone() {
                for hop in &via {
                    let key = key_for(*addr, destination, hop.clone());
                    if h2_authority.is_some()
                        && let Some((connection, tls)) =
                            self.h2_pool.shared(&key, h2::Connection::accepts_streams)
                    {
                        record.connected = Some(*addr);
                        record.destination.clone_from(destination);
                        record.reused = true;
                        record.tls = tls;
                        if let Some(rec) = record.via.as_mut() {
                            rec.used = hop.as_ref().map(|h| h.addr);
                        }
                        record.elapsed = elapsed();
                        return Ok(Negotiated::Http2(H2Connected {
                            connection,
                            key,
                            record,
                        }));
                    }
                    if let Some(idle) = self.pool.take_live(&key) {
                        record.connected = Some(*addr);
                        record.destination.clone_from(destination);
                        record.reused = true;
                        record.tls = idle.meta;
                        if let Some(rec) = record.via.as_mut() {
                            rec.used = hop.as_ref().map(|h| h.addr);
                        }
                        record.elapsed = elapsed();
                        return Ok(Negotiated::Http1(Connected {
                            route: None,
                            stream: idle.stream,
                            record,
                            backend: UpstreamBackend::Native,
                            key,
                        }));
                    }
                }
            }
        }

        // 4. Dial the admitted addresses, in order; through the proxy, one
        // tunnel to the first admitted address (bn-24i0).
        let mut opened = None;
        let mut last_error = String::new();
        if let Some(proxy) = &self.proxy {
            let hops: Vec<SocketAddr> = via.iter().flatten().map(|h| h.addr).collect();
            let (addr, destination) = first;
            // Boxed: the proxy hop must not grow every direct connect's
            // future (`clippy::large_futures` in the callers).
            match Box::pin(self.tunnel(cx, proxy, &hops, addr, start, &mut record)).await {
                Ok((stream, used)) => {
                    record.connected = Some(addr);
                    record.destination.clone_from(&destination);
                    let hop = ProxyHop {
                        addr: used,
                        name: proxy.name().cloned(),
                    };
                    let key = key_for(addr, &destination, Some(hop));
                    return Box::pin(self.finish(cx, target, stream, record, key, start, use_pool))
                        .await;
                }
                Err(kind) => return Err(fail(kind, record, elapsed())),
            }
        }
        for (addr, destination) in allowed {
            let remaining = overall.saturating_sub(elapsed());
            if remaining.is_zero() {
                break;
            }
            let limit = self.settings.attempt_timeout.min(remaining);
            let at = elapsed();
            if let Err(refusal) = self.settings.demo_egress.check_before_dial(*addr) {
                record_demo_refusal(&mut record.candidates, refusal);
                let refusals = record
                    .refused()
                    .map(|(addr, code, _)| (addr, code.to_owned()))
                    .collect();
                return Err(fail(
                    ConnectErrorKind::Refused {
                        target: label,
                        refusals,
                    },
                    record,
                    elapsed(),
                ));
            }
            let dial = pin!(self.dialer.dial(cx, *addr, limit));
            let result = asupersync::time::timeout(cx.now(), limit, dial).await;
            let outcome = match result {
                Ok(Ok(stream)) => {
                    opened = Some((stream, *addr, destination.clone()));
                    AttemptOutcome::Connected
                }
                Ok(Err(DialError::Cancelled { .. })) => {
                    return Err(fail(ConnectErrorKind::Cancelled, record, elapsed()));
                }
                Err(_) if cx.is_cancel_requested() => {
                    return Err(fail(ConnectErrorKind::Cancelled, record, elapsed()));
                }
                Ok(Err(DialError::TimedOut { .. })) | Err(_) => {
                    last_error = format!("no answer from {addr} within {} ms", limit.as_millis());
                    AttemptOutcome::TimedOut
                }
                Ok(Err(e @ DialError::Refused { .. })) => {
                    last_error = e.to_string();
                    AttemptOutcome::Refused
                }
                Ok(Err(e)) => {
                    last_error = e.to_string();
                    match classify_dial(&e, self.settings.enforced) {
                        Egress::Blocked => AttemptOutcome::EgressBlocked,
                        Egress::Unreachable | Egress::Other => {
                            AttemptOutcome::Failed(e.to_string())
                        }
                    }
                }
            };
            record.attempts.push(Attempt {
                addr: *addr,
                at,
                took: elapsed().saturating_sub(at),
                outcome,
            });
            if opened.is_some() {
                break;
            }
        }
        let Some((transport, addr, destination)) = opened else {
            let blocked: Vec<SocketAddr> = record
                .attempts
                .iter()
                .filter(|a| a.outcome == AttemptOutcome::EgressBlocked)
                .map(|a| a.addr)
                .collect();
            let kind = if !record.attempts.is_empty() && blocked.len() == record.attempts.len() {
                ConnectErrorKind::EgressBlocked { addrs: blocked }
            } else if elapsed() >= overall || record.attempts.is_empty() {
                ConnectErrorKind::TimedOut {
                    target: label,
                    after: overall,
                }
            } else {
                ConnectErrorKind::Unreachable {
                    target: label,
                    last: last_error,
                }
            };
            return Err(fail(kind, record, elapsed()));
        };
        record.connected = Some(addr);
        record.destination.clone_from(&destination);
        let key = key_for(addr, &destination, None);
        self.finish(cx, target, transport, record, key, start, use_pool)
            .await
    }

    /// Step 5: TLS for `https` over `transport` (a direct connection or a
    /// proxy tunnel), then the connection filed under `key`.
    #[allow(
        clippy::too_many_arguments,
        reason = "the final checked-connect step carries its audit record and H2 pool policy"
    )]
    async fn finish(
        &self,
        cx: &Cx,
        target: &Target,
        transport: D::Stream,
        mut record: ConnectRecord,
        key: PoolKey,
        start: Time,
        pool_h2: bool,
    ) -> Result<Negotiated<D::Stream>, ConnectError> {
        let elapsed = || since(start, cx.now());
        let overall = self.settings.overall_timeout;
        let label = target.to_string();
        let stream = match (key.tls, &self.tls) {
            (Some(params), Some(tls)) => {
                match self
                    .handshake(
                        cx,
                        tls,
                        (params.insecure, key.h2_authority.is_some()),
                        target,
                        transport,
                        overall.saturating_sub(elapsed()),
                    )
                    .await
                {
                    Ok((stream, tls_record)) => {
                        record.tls = Some(tls_record);
                        if stream.alpn_protocol() == Some(b"h2") {
                            record.elapsed = elapsed();
                            let connection = match h2::Connection::spawn(
                                cx,
                                stream,
                                self.h2_limits,
                                self.clock.clone(),
                                self.settings.pool.idle_timeout,
                            ) {
                                Ok(connection) => connection,
                                Err(error) => {
                                    return Err(fail(
                                        ConnectErrorKind::H2Driver(error.to_string()),
                                        record,
                                        elapsed(),
                                    ));
                                }
                            };
                            if pool_h2 {
                                self.h2_pool.put_live(
                                    key.clone(),
                                    connection.clone(),
                                    record.tls.clone(),
                                );
                            }
                            return Ok(Negotiated::Http2(H2Connected {
                                connection,
                                key,
                                record,
                            }));
                        }
                        UpstreamStream::Tls(Box::new(stream))
                    }
                    Err(failed) => {
                        let (kind, tls_record) = *failed;
                        record.tls = tls_record;
                        let kind = match kind {
                            Handshake::Cancelled => ConnectErrorKind::Cancelled,
                            Handshake::TimedOut => ConnectErrorKind::TimedOut {
                                target: label,
                                after: overall,
                            },
                            Handshake::Failed(reason) => ConnectErrorKind::Tls {
                                target: label,
                                reason,
                            },
                        };
                        return Err(fail(kind, record, elapsed()));
                    }
                }
            }
            _ => UpstreamStream::Plain(transport),
        };
        record.elapsed = elapsed();
        Ok(Negotiated::Http1(Connected {
            route: None,
            stream,
            record,
            key,
            backend: UpstreamBackend::Native,
        }))
    }

    /// bn-24i0: dials the proxy's admitted addresses in order until one
    /// accepts, then asks it for a tunnel to `target`, the checked address
    /// (`super::proxy`). The proxy's answer, whatever it is, ends the
    /// connect: no other proxy address and no other target address is tried
    /// after it. Returns the tunnel and the proxy address it goes through.
    #[allow(clippy::too_many_lines)] // one dial loop; each outcome is one arm
    async fn tunnel(
        &self,
        cx: &Cx,
        proxy: &UpstreamProxy,
        hops: &[SocketAddr],
        target: SocketAddr,
        start: Time,
        record: &mut ConnectRecord,
    ) -> Result<(D::Stream, SocketAddr), ConnectErrorKind> {
        let elapsed = || since(start, cx.now());
        let overall = self.settings.overall_timeout;
        let failed = |reason: String, status: Option<u16>| ConnectErrorKind::Proxy {
            proxy: proxy.shown().to_owned(),
            target,
            status,
            reason,
        };
        let mut last_error = String::new();
        let mut out_of_time = false;
        for &hop in hops {
            let remaining = overall.saturating_sub(elapsed());
            if remaining.is_zero() {
                out_of_time = true;
                break;
            }
            let limit = self.settings.attempt_timeout.min(remaining);
            let at = elapsed();
            if let Err(refusal) = self.settings.demo_egress.check_before_dial(hop) {
                if let Some(via) = record.via.as_mut() {
                    record_demo_refusal(&mut via.candidates, refusal);
                }
                let refusals = record.via.as_ref().map_or_else(Vec::new, |via| {
                    via.candidates
                        .iter()
                        .filter_map(|candidate| match &candidate.admission {
                            Admission::Refuse { code, .. } => Some((candidate.addr, code.clone())),
                            Admission::Allow { .. } => None,
                        })
                        .collect()
                });
                return Err(ConnectErrorKind::ProxyRefused {
                    proxy: proxy.shown().to_owned(),
                    refusals,
                });
            }
            let dial = pin!(self.dialer.dial(cx, hop, limit));
            let result = asupersync::time::timeout(cx.now(), limit, dial).await;
            let (outcome, stream) = match result {
                Ok(Ok(stream)) => (AttemptOutcome::Connected, Some(stream)),
                Ok(Err(DialError::Cancelled { .. })) => return Err(ConnectErrorKind::Cancelled),
                Err(_) if cx.is_cancel_requested() => return Err(ConnectErrorKind::Cancelled),
                Ok(Err(DialError::TimedOut { .. })) | Err(_) => {
                    last_error = format!("no answer from {hop} within {} ms", limit.as_millis());
                    (AttemptOutcome::TimedOut, None)
                }
                Ok(Err(e @ DialError::Refused { .. })) => {
                    last_error = e.to_string();
                    (AttemptOutcome::Refused, None)
                }
                Ok(Err(e)) => {
                    last_error = e.to_string();
                    let outcome = match classify_dial(&e, self.settings.enforced) {
                        Egress::Blocked => AttemptOutcome::EgressBlocked,
                        Egress::Unreachable | Egress::Other => {
                            AttemptOutcome::Failed(e.to_string())
                        }
                    };
                    (outcome, None)
                }
            };
            record.attempts.push(Attempt {
                addr: hop,
                at,
                took: elapsed().saturating_sub(at),
                outcome,
            });
            let Some(mut stream) = stream else {
                continue;
            };
            if let Some(rec) = record.via.as_mut() {
                rec.used = Some(hop);
            }
            if let Err(refusal) = self.settings.demo_egress.check_before_dial(target) {
                record_demo_refusal(&mut record.candidates, refusal);
                return Err(ConnectErrorKind::Refused {
                    target: target.to_string(),
                    refusals: vec![(target, refusal.code().to_owned())],
                });
            }
            // The exchange gets what is left of this attempt's bound.
            let left = limit.saturating_sub(elapsed().saturating_sub(at));
            let answer = {
                let exchange = pin!(open_tunnel(&mut stream, target, proxy.auth()));
                asupersync::time::timeout(cx.now(), left, exchange).await
            };
            return match answer {
                Ok(Ok(status)) => {
                    if let Some(rec) = record.via.as_mut() {
                        rec.status = Some(status);
                    }
                    Ok((stream, hop))
                }
                Ok(Err(_)) | Err(_) if cx.is_cancel_requested() => Err(ConnectErrorKind::Cancelled),
                Ok(Err(e)) => {
                    if let Some(rec) = record.via.as_mut() {
                        rec.status = e.status();
                    }
                    Err(failed(e.to_string(), e.status()))
                }
                Err(_) => Err(failed(
                    format!(
                        "the upstream proxy did not answer CONNECT within {} ms",
                        left.as_millis()
                    ),
                    None,
                )),
            };
        }
        let blocked: Vec<SocketAddr> = record
            .attempts
            .iter()
            .filter(|a| a.outcome == AttemptOutcome::EgressBlocked)
            .map(|a| a.addr)
            .collect();
        Err(
            if !record.attempts.is_empty() && blocked.len() == record.attempts.len() {
                ConnectErrorKind::EgressBlocked { addrs: blocked }
            } else if out_of_time || record.attempts.is_empty() {
                failed(
                    format!(
                        "cannot reach the upstream proxy within {} ms",
                        overall.as_millis()
                    ),
                    None,
                )
            } else {
                failed(
                    format!("cannot reach the upstream proxy: {last_error}"),
                    None,
                )
            },
        )
    }

    async fn handshake(
        &self,
        cx: &Cx,
        tls: &UpstreamTls,
        (insecure, http2): (bool, bool),
        target: &Target,
        transport: D::Stream,
        remaining: Duration,
    ) -> Result<(TlsStream<D::Stream>, TlsRecord), Box<(Handshake, Option<TlsRecord>)>> {
        let Some(server_name) = target.server_name() else {
            return Err(Box::new((
                Handshake::Failed("no server name".to_owned()),
                None,
            )));
        };
        if remaining.is_zero() {
            return Err(Box::new((Handshake::TimedOut, None)));
        }
        let sni = target.name().map(|n| n.as_str().to_owned());
        let (config, slot) = tls.for_connection_with_http2(insecure, http2);
        let connector = TlsConnector::new(config);
        let handshake = pin!(connector.connect_with_cx(cx, &server_name, transport));
        let result = asupersync::time::timeout(cx.now(), remaining, handshake).await;
        let verified = slot.take();
        let (chain, verification) = verified.map_or_else(
            || (Vec::new(), Verification::Skipped),
            |v| (v.chain, v.verification),
        );
        let mut record = TlsRecord {
            sni: sni.clone(),
            chain,
            verification,
            negotiated: None,
            error: None,
        };
        match result {
            Ok(Ok(stream)) => {
                record.negotiated = Some(TlsFacts {
                    version: stream
                        .protocol_version()
                        .map_or_else(String::new, |v| format!("{v:?}")),
                    cipher: stream
                        .negotiated_cipher_suite()
                        .map_or_else(String::new, |c| format!("{c:?}")),
                    sni,
                    alpn: stream.alpn_protocol().map(Into::into),
                });
                Ok((stream, record))
            }
            Ok(Err(TlsError::Io(e))) if e.kind() == io::ErrorKind::Interrupted => {
                Err(Box::new((Handshake::Cancelled, Some(record))))
            }
            // asupersync reports rustls handshake alerts as display strings.
            Ok(Err(TlsError::Handshake(reason)))
                if !http2
                    && reason
                        == rustls::Error::AlertReceived(
                            rustls::AlertDescription::NoApplicationProtocol,
                        )
                        .to_string() =>
            {
                let reason = "the peer rejected HTTP/1.1 ALPN and may require HTTP/2".to_owned();
                record.error = Some(reason.clone());
                Err(Box::new((Handshake::Failed(reason), Some(record))))
            }
            Ok(Err(e)) => {
                record.error = Some(e.to_string());
                Err(Box::new((Handshake::Failed(e.to_string()), Some(record))))
            }
            Err(_) if cx.is_cancel_requested() => {
                Err(Box::new((Handshake::Cancelled, Some(record))))
            }
            Err(_) => {
                record.error = Some("handshake timed out".to_owned());
                Err(Box::new((Handshake::TimedOut, Some(record))))
            }
        }
    }
}

enum Handshake {
    Cancelled,
    TimedOut,
    Failed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_print_as_urls() {
        let v6 = Target::new(
            Scheme::Https,
            WireHost::Address("2001:db8::1".parse().expect("ip")),
            443,
        );
        assert_eq!(v6.to_string(), "https://[2001:db8::1]:443");
        assert_eq!(v6.server_name().as_deref(), Some("2001:db8::1"));
        let mapped = Target::new(
            Scheme::Https,
            WireHost::Address("::ffff:192.0.2.1".parse().expect("ip")),
            443,
        );
        assert_eq!(mapped.server_name().as_deref(), Some("192.0.2.1"));
    }

    #[test]
    fn a_refusal_names_every_address_and_the_likely_cause() {
        let kind = ConnectErrorKind::Refused {
            target: "https://app.test:443".to_owned(),
            refusals: vec![(
                "192.0.2.5:443".parse().expect("addr"),
                "not-listed".to_owned(),
            )],
        };
        assert_eq!(
            kind.to_string(),
            "https://app.test:443: every address was refused (192.0.2.5:443 not-listed); the owner's DNS changed or the pass is incomplete"
        );
    }
}
