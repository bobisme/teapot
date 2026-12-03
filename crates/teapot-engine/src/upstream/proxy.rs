//! Upstream proxy mode: one more hop in the connector's dial path, behind
//! the same pass gate (plan 6.3, 9.5; bn-24i0).
//!
//! With `--mode upstream:http://corp:3128` (or `[proxy] mode`), every
//! upstream connection teapot opens, relayed or originated, plain HTTP or
//! HTTPS, raw tunnel or WebSocket, goes through the proxy. There is one place
//! this happens: `super::connector::Connector`, which every sender uses (the
//! relay, the replay client and so `flows replay`, `requests send`, Lua's
//! `t.http.send`, jobs and the crawl). This module holds what the hop needs:
//! the proxy's checked addresses ([`UpstreamProxy`]), its credentials
//! ([`ProxyAuth`]), the start-up check ([`check`]) and the `CONNECT`
//! exchange ([`open_tunnel`]).
//!
//! # What is still checked
//!
//! - **The target, by name and by address, as without a proxy.** The
//!   connector resolves the target itself (`[hosts]` pins, then the system
//!   resolver) and asks the gate about every address with the wire name.
//!   A target off the pass is refused before the proxy is dialled.
//! - **The proxy's own address.** teapot opens a TCP connection to it, so
//!   with a pass attached it must be permitted like any destination
//!   (plan-fixes question 6), and under playpen the kernel refuses it
//!   otherwise. It is resolved and checked once at start ([`check`]): a proxy
//!   the pass does not permit, or one that is teapot's own listener, stops
//!   the start with the fix. The addresses permitted then are pinned for the
//!   engine's life (no later lookup of the proxy's name), and every
//!   connection asks the gate about them again (as originated traffic, so
//!   `pass.relay = "allow"` never lets an unlisted proxy through), so a
//!   narrowing pass edit or a pass stop applies at the next connection.
//! - **The address the proxy is asked for.** teapot sends
//!   `CONNECT 203.0.113.7:443`, the address its gate allowed, never the
//!   name; the TLS server name and the `Host` header inside the tunnel are
//!   still the name. So the proxy's own resolver plays no part, and a name
//!   that the proxy's DNS answers differently (rebinding through the proxy)
//!   cannot move a request off the pass. There is no fallback to asking by
//!   name (plan 9.5): a proxy that refuses a bare address fails with its
//!   status and this explanation. There is no option to ask by name.
//! - **Plain HTTP goes through `CONNECT` too** (the bone: every upstream
//!   connection), not as an absolute-form request: an absolute-form request
//!   would hand the proxy the name to resolve.
//! - **HTTPS** runs TLS to the target inside the tunnel, verified against
//!   the target's name as without a proxy.
//!
//! # What can no longer be checked
//!
//! - **Where the proxy really connects.** teapot asks for the checked
//!   address; an honest proxy connects there, but nothing teapot sees proves
//!   it. playpen sees one connection to the proxy and nothing past it. For
//!   HTTPS the target's certificate is still verified for the name, which
//!   proves the peer holds a certificate for that name, not that it sits at
//!   the checked address. For plain HTTP the proxy can read and change
//!   everything.
//! - **The sandbox's view of the target.** Under playpen a target that the
//!   pass allows but the sandbox would refuse cannot be told apart: the
//!   kernel only ever sees the proxy, so `egress-blocked` applies to the
//!   proxy's address alone.
//! - **Under playpen there is no DNS**: target names are resolved by teapot,
//!   so they must be pinned (`teapot hosts add NAME=ADDR`), as without a
//!   proxy. The proxy's own name too.
//!
//! `pass show` and `pass check` say this when upstream mode is configured.
//!
//! # The proxy is hostile input
//!
//! The answer to `CONNECT` is read one byte at a time, so teapot never reads
//! a byte past the proxy's blank line: whatever follows belongs to the
//! tunnel (for HTTPS it must pass the target's TLS verification). The answer
//! is bounded ([`MAX_ANSWER_BYTES`]); a first line that is not `HTTP/1.x
//! NNN` is refused after five bytes; only the status code is read, no header
//! or body is trusted, and nothing the proxy wrote is echoed. The connector
//! bounds the exchange in time on the engine clock (the attempt timeout).
//! Any answer but 2xx is an upstream error with the status and is never
//! retried, on another target address or anything else; 407 says to set
//! [`AUTH_ENV`].
//!
//! # Credentials
//!
//! Only from [`AUTH_ENV`] (`user:password`, sent as Basic), read once at
//! start. Never from `config.toml` (a proxy URL with a user name or password
//! is refused, `teapot_core::mode`), never in argv, never printed:
//! [`ProxyAuth`]'s `Debug` hides the value, no error message carries it, and
//! it is not in `proxy status`, flows, logs or the audit log. The
//! `Proxy-Authorization` header is sent to the proxy, in the `CONNECT`
//! request only, and never to a target: one a client sent for teapot itself
//! is a hop-by-hop header the serializer strips (`teapot_core::codec`).
//!
//! Only HTTP proxies (`http://`, no TLS to the proxy) are served: SOCKS5 is
//! later in the plan (6.3) and `teapot_core::mode` refuses other schemes.
//!
//! Owner: bn-24i0 (M4, notes/m4-layout.md).

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use teapot_api::registry::ArgClass;

use asupersync::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use teapot_core::dirs::Env;
use teapot_core::mode::Mode;
use teapot_core::names::canonical::{CanonicalName, WireHost, canonicalize_authority};

use super::gate_hook::CandidateSource;
use super::resolve::{PinTable, ResolveError};
use crate::gate::refusal::Refusal;
use crate::relay::loop_guard::is_own_listener;

/// The one place the proxy's credentials come from: `user:password`, sent
/// as `Proxy-Authorization: Basic`.
pub const AUTH_ENV: &str = "TEAPOT_UPSTREAM_PROXY_AUTH";

/// Largest answer to `CONNECT` read, status line and headers: past it the
/// proxy is refused.
pub const MAX_ANSWER_BYTES: usize = 16 * 1024;

/// Most addresses of the proxy's name kept.
pub const MAX_PROXY_ADDRS: usize = 16;

/// What teapot still checks behind an upstream proxy, for `pass show` and
/// `pass check` (the module docs say it at length).
pub const CHECKED: &str = "teapot resolves every target itself and checks each address and \
     the name against the pass before it dials the proxy, then asks the proxy with CONNECT \
     for the checked address, never the name (the name stays the TLS server name and Host), \
     so the proxy's own DNS plays no part; the proxy's own address is checked like any \
     destination at start and at every connection";

/// What can no longer be checked behind an upstream proxy.
pub const NOT_CHECKED: &str = "where the proxy really connects: playpen sees only connections \
     to the proxy, not where it forwards them, and teapot cannot see past it either; for \
     HTTPS the target's certificate is still verified for the name, for plain HTTP the proxy \
     can read and change everything; under playpen there is no DNS, so every target name \
     must be pinned (teapot hosts add NAME=ADDR)";

// ---- credentials ----------------------------------------------------------------

/// The proxy's credentials, ready to send. Never printed: `Debug` shows
/// `ProxyAuth(<hidden>)`, and there is no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    /// `Basic <base64>`.
    value: String,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyAuth(<hidden>)")
    }
}

/// Why [`AUTH_ENV`] was refused. No message carries the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// Not UTF-8.
    #[error("{AUTH_ENV} is not valid UTF-8; set it to user:password")]
    NotUnicode,
    /// Empty.
    #[error("{AUTH_ENV} is set but empty; set it to user:password, or unset it")]
    Empty,
    /// No `:` between the user and the password.
    #[error(
        "{AUTH_ENV} has no ':' between the user name and the password; set it to user:password"
    )]
    NoColon,
    /// A control character (a line break would end the header).
    #[error("{AUTH_ENV} holds a control character; set it to user:password")]
    Control,
}

impl ProxyAuth {
    /// Reads `user:password`.
    ///
    /// # Errors
    ///
    /// [`AuthError`]: not UTF-8, empty, no `:`, or a control character.
    pub fn parse(raw: &OsStr) -> Result<Self, AuthError> {
        let text = raw.to_str().ok_or(AuthError::NotUnicode)?;
        if text.is_empty() {
            return Err(AuthError::Empty);
        }
        if text.chars().any(char::is_control) {
            return Err(AuthError::Control);
        }
        if !text.contains(':') {
            return Err(AuthError::NoColon);
        }
        Ok(Self {
            value: format!("Basic {}", STANDARD.encode(text.as_bytes())),
        })
    }

    /// The credentials in `env`, or `None` when [`AUTH_ENV`] is unset.
    ///
    /// # Errors
    ///
    /// As [`ProxyAuth::parse`].
    pub fn from_env(env: &Env) -> Result<Option<Self>, AuthError> {
        env.get(AUTH_ENV).map(Self::parse).transpose()
    }
}

// ---- the proxy -----------------------------------------------------------------

/// The upstream proxy an engine dials: its checked addresses (pinned at
/// start), its name, and its credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    shown: String,
    host: WireHost,
    port: u16,
    addrs: Vec<SocketAddr>,
    source: CandidateSource,
    auth: Option<ProxyAuth>,
}

impl UpstreamProxy {
    /// A proxy at `host` (a name or an address), dialled at `addrs` only.
    /// The engine builds it with [`check`]; lab tests build it directly.
    ///
    /// # Errors
    ///
    /// [`ProxyStartError::BadHost`] when `host` is neither a name nor an
    /// address.
    pub fn new(
        host: &str,
        port: u16,
        addrs: &[IpAddr],
        source: CandidateSource,
        auth: Option<ProxyAuth>,
    ) -> Result<Self, ProxyStartError> {
        let parsed = parse_host(host, port)?;
        let mut kept: Vec<SocketAddr> = Vec::new();
        for ip in addrs {
            let addr = SocketAddr::new(ip.to_canonical(), port);
            if !kept.contains(&addr) && kept.len() < MAX_PROXY_ADDRS {
                kept.push(addr);
            }
        }
        Ok(Self {
            shown: parsed.shown,
            host: parsed.host,
            port,
            addrs: kept,
            source,
            auth,
        })
    }

    /// `http://host:port`, as the mode shows it. Never carries credentials.
    #[must_use]
    pub fn shown(&self) -> &str {
        &self.shown
    }

    /// Canonical configured proxy host or address.
    #[must_use]
    pub const fn host(&self) -> &WireHost {
        &self.host
    }

    /// Configured proxy port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The proxy's name, asked with each of its addresses; `None` for an
    /// address.
    #[must_use]
    pub const fn name(&self) -> Option<&CanonicalName> {
        match &self.host {
            WireHost::Name(name) => Some(name),
            _ => None,
        }
    }

    /// The addresses dialled, in order: those the gate permitted at start.
    #[must_use]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Where the addresses came from.
    #[must_use]
    pub const fn source(&self) -> CandidateSource {
        self.source
    }

    /// The credentials, sent in `CONNECT` only.
    #[must_use]
    pub const fn auth(&self) -> Option<&ProxyAuth> {
        self.auth.as_ref()
    }
}

struct ParsedHost {
    shown: String,
    host: WireHost,
}

fn parse_host(host: &str, port: u16) -> Result<ParsedHost, ProxyStartError> {
    let parsed = canonicalize_authority(host.as_bytes()).map_err(|_| ProxyStartError::BadHost {
        host: crate::text::display_safe(host).into_owned(),
    })?;
    let shown = match &parsed {
        WireHost::Name(name) => format!("http://{name}:{port}"),
        WireHost::Address(ip @ IpAddr::V6(_)) => format!("http://[{}]:{port}", ip.to_canonical()),
        WireHost::Address(ip) => format!("http://{}:{port}", ip.to_canonical()),
        _ => {
            return Err(ProxyStartError::BadHost {
                host: crate::text::display_safe(host).into_owned(),
            });
        }
    };
    Ok(ParsedHost {
        shown,
        host: parsed,
    })
}

// ---- the start-up check --------------------------------------------------------

/// One of the proxy's addresses and the gate's answer.
#[derive(Debug, Clone)]
pub struct ProxyAddress {
    /// The address and the proxy's port.
    pub addr: SocketAddr,
    /// The destination that permits it (`None`: no pass), or the refusal.
    pub verdict: Result<Option<String>, Refusal>,
}

/// What [`check`] found: the proxy, where its addresses came from, and the
/// gate's answer for each.
#[derive(Debug, Clone)]
pub struct ProxyCheck {
    /// `http://host:port`.
    pub shown: String,
    host: String,
    port: u16,
    /// `literal`, `pinned` or `system`.
    pub resolved_by: &'static str,
    source: CandidateSource,
    /// Every address, in order.
    pub addresses: Vec<ProxyAddress>,
    /// The address that is one of teapot's own listeners, if any.
    pub own_listener: Option<(SocketAddr, SocketAddr)>,
}

impl ProxyCheck {
    /// The addresses the gate permits.
    pub fn permitted(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.addresses
            .iter()
            .filter(|a| a.verdict.is_ok())
            .map(|a| a.addr)
    }

    /// True when no address is permitted, or one is teapot's own listener.
    #[must_use]
    pub fn refused(&self) -> bool {
        self.own_listener.is_some() || self.permitted().next().is_none()
    }

    /// The refusal, when [`ProxyCheck::refused`].
    #[must_use]
    pub fn refusal(&self) -> Option<ProxyStartError> {
        if let Some((addr, listener)) = self.own_listener {
            return Some(ProxyStartError::Loop {
                proxy: self.shown.clone(),
                addr,
                listener,
            });
        }
        if self.permitted().next().is_some() {
            return None;
        }
        let lines = self
            .addresses
            .iter()
            .filter_map(|a| a.verdict.as_ref().err().map(Refusal::line))
            .collect::<Vec<_>>()
            .join("; ");
        Some(ProxyStartError::Refused {
            proxy: self.shown.clone(),
            refusals: lines,
        })
    }

    /// The proxy to dial: the permitted addresses, pinned, with `auth`.
    ///
    /// # Errors
    ///
    /// [`ProxyCheck::refusal`].
    pub fn into_proxy(self, auth: Option<ProxyAuth>) -> Result<UpstreamProxy, ProxyStartError> {
        if let Some(refusal) = self.refusal() {
            return Err(refusal);
        }
        let permitted: Vec<IpAddr> = self.permitted().map(|a| a.ip()).collect();
        UpstreamProxy::new(&self.host, self.port, &permitted, self.source, auth)
    }
}

/// The gate's answer for one address and the proxy's name, counted nowhere
/// (`Gate::probe_address` with no request: originated traffic).
pub type GateProbe<'a> =
    &'a dyn Fn(SocketAddr, Option<&CanonicalName>) -> Result<Option<String>, Refusal>;

/// A system lookup (`commands::hosts::system_lookup` in the engine).
pub type SystemLookup<'a> = &'a dyn Fn(&str) -> Result<Vec<IpAddr>, ResolveError>;

/// Resolves and checks the proxy of `mode`; `None` when the mode is not
/// upstream.
///
/// It resolves as the connector resolves a target (pins first, then
/// `lookup`), asks `probe` about each address, and notes an address that is
/// one of `own` listeners. Used at engine start (a refusal stops the start), by
/// `pass show` and by `pass check`, so all three agree.
///
/// # Errors
///
/// [`ProxyStartError::BadHost`] or [`ProxyStartError::Unresolved`].
pub fn check(
    mode: &Mode,
    pins: &PinTable,
    lookup: SystemLookup<'_>,
    probe: GateProbe<'_>,
    own: &[SocketAddr],
) -> Result<Option<ProxyCheck>, ProxyStartError> {
    let Mode::Upstream { proxy } = mode else {
        return Ok(None);
    };
    let host = proxy.host_str().unwrap_or_default().to_owned();
    let port = proxy.port_or_known_default().unwrap_or(80);
    let parsed = parse_host(&host, port)?;
    let (ips, source, resolved_by) = match &parsed.host {
        WireHost::Address(ip) => (vec![*ip], CandidateSource::Literal, "literal"),
        WireHost::Name(name) => match pins.get(name.as_str()) {
            Some(pinned) => (pinned.to_vec(), CandidateSource::Pinned, "pinned"),
            None => match lookup(name.as_str()) {
                Ok(found) => (found, CandidateSource::System, "system"),
                Err(e) => {
                    return Err(ProxyStartError::Unresolved {
                        proxy: parsed.shown,
                        name: name.as_str().to_owned(),
                        reason: crate::text::display_safe(&e.to_string()).into_owned(),
                    });
                }
            },
        },
        _ => return Err(ProxyStartError::BadHost { host }),
    };
    let name = match &parsed.host {
        WireHost::Name(name) => Some(name),
        _ => None,
    };
    let mut addresses: Vec<ProxyAddress> = Vec::new();
    let mut own_listener = None;
    for ip in ips {
        let addr = SocketAddr::new(ip.to_canonical(), port);
        if addresses.iter().any(|a| a.addr == addr) || addresses.len() >= MAX_PROXY_ADDRS {
            continue;
        }
        if own_listener.is_none() {
            own_listener = own
                .iter()
                .find(|l| is_own_listener(addr, std::slice::from_ref(l)))
                .map(|l| (addr, *l));
        }
        addresses.push(ProxyAddress {
            addr,
            verdict: probe(addr, name),
        });
    }
    Ok(Some(ProxyCheck {
        shown: parsed.shown,
        host,
        port,
        resolved_by,
        source,
        addresses,
        own_listener,
    }))
}

/// The engine's start-up step for an upstream proxy.
///
/// In upstream mode: the proxy resolved (pins,
/// then the system resolver), checked by `gate` and against the engine's
/// `listener`, pinned, with the credentials of [`AUTH_ENV`] in `env`.
/// `None` in any other mode ([`AUTH_ENV`] is then not read).
///
/// # Errors
///
/// [`ProxyStartError`]: the start stops with its fix.
pub fn at_start(
    mode: &Mode,
    env: &Env,
    hosts: &teapot_store::config::hosts::Hosts,
    gate: &crate::gate::Gate,
    listener: SocketAddr,
) -> Result<Option<UpstreamProxy>, ProxyStartError> {
    if !matches!(mode, Mode::Upstream { .. }) {
        return Ok(None);
    }
    let auth = ProxyAuth::from_env(env)?;
    let probe =
        |addr: SocketAddr, name: Option<&CanonicalName>| gate.probe_address(addr, None, name);
    let pins = super::system_resolver::pin_table(hosts);
    let Some(found) = check(
        mode,
        &pins,
        &crate::commands::hosts::system_lookup,
        &probe,
        &[listener],
    )?
    else {
        return Ok(None);
    };
    let proxy = found.into_proxy(auth)?;
    tracing::info!(
        proxy = proxy.shown(),
        addresses = ?proxy.addrs(),
        credentials = proxy.auth().is_some(),
        "upstream mode: every upstream connection goes through the proxy"
    );
    Ok(Some(proxy))
}

/// Why upstream mode cannot start. Every variant has a fix
/// ([`ProxyStartError::fix`]); none carries a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyStartError {
    /// The proxy URL's host is not a host name or address.
    #[error("the upstream proxy's host {host} is not a host name or an address")]
    BadHost {
        /// The host, escaped.
        host: String,
    },
    /// The proxy's name does not resolve.
    #[error(
        "upstream proxy {proxy}: its name {name} does not resolve ({reason}); under enforcement an unpinned name never does"
    )]
    Unresolved {
        /// `http://host:port`.
        proxy: String,
        /// The name.
        name: String,
        /// The resolver's reason.
        reason: String,
    },
    /// The pass does not permit any of the proxy's addresses.
    #[error(
        "upstream proxy {proxy} is not permitted by the pass ({refusals}); teapot connects to the proxy, so with a pass attached its own address must be permitted like any destination, and under playpen the kernel would refuse it"
    )]
    Refused {
        /// `http://host:port`.
        proxy: String,
        /// Each address's refusal.
        refusals: String,
    },
    /// The proxy is one of teapot's own listeners.
    #[error(
        "upstream proxy {proxy} ({addr}) is teapot's own listener {listener}; every request would loop"
    )]
    Loop {
        /// `http://host:port`.
        proxy: String,
        /// The proxy's address.
        addr: SocketAddr,
        /// The listener it reaches.
        listener: SocketAddr,
    },
    /// [`AUTH_ENV`] is unusable.
    #[error(transparent)]
    Auth(#[from] AuthError),
}

impl ProxyStartError {
    /// A stable reason code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BadHost { .. } => "upstream-proxy-invalid",
            Self::Unresolved { .. } => "upstream-proxy-unresolved",
            Self::Refused { .. } => "upstream-proxy-not-permitted",
            Self::Loop { .. } => "upstream-proxy-loop",
            Self::Auth(_) => "upstream-proxy-auth-invalid",
        }
    }

    /// The fix, as a command or an instruction.
    #[must_use]
    pub fn fix(&self) -> teapot_api::registry::CommandLine {
        use teapot_api::registry::CommandLine;
        match self {
            Self::BadHost { .. } | Self::Loop { .. } => {
                CommandLine::fixed("teapot proxy start --mode upstream:http://<proxy host>:<port>")
            }
            Self::Unresolved { name, .. } => {
                CommandLine::with_classed("teapot hosts add {}=ADDR", &[(ArgClass::Filter, name)])
            }
            Self::Refused { .. } => CommandLine::fixed(
                "add the proxy's address and port to the pass (ask its owner), or start with --mode regular",
            ),
            Self::Auth(_) => CommandLine::with_classed(
                "set {}=user:password in the engine's environment, or unset it",
                &[(ArgClass::Filter, &AUTH_ENV)],
            ),
        }
    }

    /// True for the refusals (exit 4): the pass or the loop guard said no.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(self, Self::Refused { .. } | Self::Loop { .. })
    }
}

// ---- CONNECT -------------------------------------------------------------------

/// Why the proxy did not open the tunnel. Nothing the proxy wrote is echoed
/// but the status code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    /// The proxy answered, but not 2xx.
    #[error("{}", status_text(*.status, *.sent_auth))]
    Status {
        /// The status code.
        status: u16,
        /// Credentials were sent.
        sent_auth: bool,
    },
    /// The first line is not `HTTP/1.x NNN`.
    #[error("the upstream proxy's answer to CONNECT is not an HTTP/1 status line")]
    NotHttp,
    /// The answer did not end within [`MAX_ANSWER_BYTES`].
    #[error("the upstream proxy's answer to CONNECT is longer than {max} bytes")]
    TooLarge {
        /// The bound.
        max: usize,
    },
    /// The proxy closed the connection before the end of its answer.
    #[error("the upstream proxy closed the connection before it answered CONNECT")]
    Closed,
    /// Reading or writing failed.
    #[error("the upstream proxy's connection failed during CONNECT: {0}")]
    Io(String),
}

impl TunnelError {
    /// The proxy's status, when it answered.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

fn status_text(status: u16, sent_auth: bool) -> String {
    match (status, sent_auth) {
        (407, false) => format!(
            "the upstream proxy answered 407 Proxy Authentication Required; set {AUTH_ENV}=user:password in the engine's environment and start it again"
        ),
        (407, true) => format!(
            "the upstream proxy answered 407 Proxy Authentication Required: it refused the credentials in {AUTH_ENV}"
        ),
        _ => format!(
            "the upstream proxy answered {status} to CONNECT; teapot asks for the address its pass check allowed and never falls back to asking by name, so a proxy that refuses a bare address cannot be used"
        ),
    }
}

/// The `CONNECT` request for `target`: the checked address as the authority
/// and `Host`, and the credentials when there are any.
#[must_use]
pub fn connect_head(target: SocketAddr, auth: Option<&ProxyAuth>) -> Vec<u8> {
    let ip = target.ip().to_canonical();
    let authority = match ip {
        IpAddr::V6(v6) => format!("[{v6}]:{}", target.port()),
        IpAddr::V4(v4) => format!("{v4}:{}", target.port()),
    };
    let mut head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = auth {
        head.push_str("Proxy-Authorization: ");
        head.push_str(&auth.value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    head.into_bytes()
}

/// Asks the proxy on `stream` for a tunnel to `target` and reads its answer
/// (see the module docs). On success the stream is the tunnel, with nothing
/// of it read. The caller bounds the time.
///
/// # Errors
///
/// [`TunnelError`]; the stream is then to be dropped.
pub async fn open_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: SocketAddr,
    auth: Option<&ProxyAuth>,
) -> Result<u16, TunnelError> {
    let io = |e: io::Error| TunnelError::Io(e.kind().to_string());
    stream
        .write_all(&connect_head(target, auth))
        .await
        .map_err(io)?;
    stream.flush().await.map_err(io)?;
    let head = read_answer(stream, MAX_ANSWER_BYTES).await?;
    let status = parse_status(&head)?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(TunnelError::Status {
            status,
            sent_auth: auth.is_some(),
        })
    }
}

/// The answer's head, through its blank line, read one byte at a time.
async fn read_answer<S: AsyncRead + Unpin>(
    stream: &mut S,
    max: usize,
) -> Result<Vec<u8>, TunnelError> {
    const PREFIX: &[u8] = b"HTTP/";
    let mut head: Vec<u8> = Vec::with_capacity(128);
    let mut byte = [0_u8; 1];
    loop {
        if head.len() >= max {
            return Err(TunnelError::TooLarge { max });
        }
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| TunnelError::Io(e.kind().to_string()))?;
        if n == 0 {
            return Err(TunnelError::Closed);
        }
        head.push(byte[0]);
        if head.len() <= PREFIX.len() && !PREFIX.starts_with(&head) {
            return Err(TunnelError::NotHttp);
        }
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            return Ok(head);
        }
    }
}

/// The status code of `HTTP/1.x NNN[ reason]`.
fn parse_status(head: &[u8]) -> Result<u16, TunnelError> {
    let line = head.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line.strip_prefix(b"HTTP/1.").ok_or(TunnelError::NotHttp)?;
    match rest {
        [minor, b' ', a, b, c, tail @ ..]
            if minor.is_ascii_digit()
                && [a, b, c].iter().all(|d| d.is_ascii_digit())
                && (tail.is_empty() || tail[0] == b' ') =>
        {
            Ok(u16::from(*a - b'0') * 100 + u16::from(*b - b'0') * 10 + u16::from(*c - b'0'))
        }
        _ => Err(TunnelError::NotHttp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock(s: &str) -> SocketAddr {
        s.parse().expect("addr")
    }

    #[test]
    fn connect_names_the_checked_address_and_never_a_name() {
        let head = connect_head(sock("203.0.113.7:443"), None);
        assert_eq!(
            head,
            b"CONNECT 203.0.113.7:443 HTTP/1.1\r\nHost: 203.0.113.7:443\r\n\r\n"
        );
        let v6 = connect_head(sock("[2001:db8::1]:8443"), None);
        assert!(v6.starts_with(b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n"));
        let mapped = connect_head(sock("[::ffff:192.0.2.1]:80"), None);
        assert!(mapped.starts_with(b"CONNECT 192.0.2.1:80 HTTP/1.1\r\n"));
    }

    #[test]
    fn credentials_go_as_basic_and_never_print() {
        let auth = ProxyAuth::parse(OsStr::new("alice:s3cret-marker")).expect("auth");
        let head =
            String::from_utf8(connect_head(sock("192.0.2.1:443"), Some(&auth))).expect("utf8");
        assert!(
            head.contains("Proxy-Authorization: Basic YWxpY2U6czNjcmV0LW1hcmtlcg==\r\n"),
            "{head}"
        );
        assert_eq!(format!("{auth:?}"), "ProxyAuth(<hidden>)");
        let proxy = UpstreamProxy::new(
            "corp.test",
            3128,
            &["192.0.2.5".parse().expect("ip")],
            CandidateSource::Pinned,
            Some(auth),
        )
        .expect("proxy");
        let shown = format!("{proxy:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(!shown.contains("YWxpY2U6"), "{shown}");
    }

    #[test]
    fn a_bad_credential_is_refused_without_its_value() {
        for (raw, want) in [
            ("", AuthError::Empty),
            ("no-colon-marker", AuthError::NoColon),
            ("a:b\r\nX: marker", AuthError::Control),
        ] {
            let err = ProxyAuth::parse(OsStr::new(raw)).expect_err(raw);
            assert_eq!(err, want);
            assert!(!err.to_string().contains("marker"), "{err}");
        }
    }

    #[test]
    fn status_lines_are_read_strictly() {
        for (head, want) in [
            (&b"HTTP/1.1 200 Connection established\r\n\r\n"[..], Ok(200)),
            (b"HTTP/1.0 200\r\n\r\n", Ok(200)),
            (
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
                Ok(407),
            ),
            (b"HTTP/1.1 20 OK\r\n\r\n", Err(TunnelError::NotHttp)),
            (b"HTTP/1.1 2000 OK\r\n\r\n", Err(TunnelError::NotHttp)),
            (b"HTTP/2 200\r\n\r\n", Err(TunnelError::NotHttp)),
            (b"SSH-2.0\r\n\r\n", Err(TunnelError::NotHttp)),
        ] {
            assert_eq!(
                parse_status(head),
                want,
                "{}",
                String::from_utf8_lossy(head)
            );
        }
    }

    #[test]
    fn a_407_says_where_credentials_come_from() {
        let text = TunnelError::Status {
            status: 407,
            sent_auth: false,
        }
        .to_string();
        assert!(text.contains(AUTH_ENV), "{text}");
        let text = TunnelError::Status {
            status: 403,
            sent_auth: false,
        }
        .to_string();
        assert!(text.contains("403"), "{text}");
        assert!(
            text.contains("never falls back to asking by name"),
            "{text}"
        );
    }

    fn probe_allowing(
        ip: &'static str,
    ) -> impl Fn(SocketAddr, Option<&CanonicalName>) -> Result<Option<String>, Refusal> {
        move |addr, _| {
            if addr.ip().to_string() == ip {
                Ok(Some("proxy".to_owned()))
            } else {
                Err(Refusal::new(
                    crate::gate::refusal::RefusalCode::Pass(
                        hallpass::RefusalCode::AddressNotListed,
                    ),
                    "not on the pass",
                )
                .at(addr))
            }
        }
    }

    fn no_lookup(name: &str) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::NoSuchName {
            name: name.to_owned(),
        })
    }

    #[test]
    fn the_start_check_pins_permitted_addresses_and_refuses_the_rest() {
        let mode: Mode = "upstream:http://corp.test:3128".parse().expect("mode");
        let pins: PinTable = std::iter::once((
            "corp.test".to_owned(),
            vec![
                "192.0.2.5".parse().expect("ip"),
                "198.51.100.5".parse().expect("ip"),
            ],
        ))
        .collect();
        let probe = probe_allowing("192.0.2.5");
        let found = check(&mode, &pins, &no_lookup, &probe, &[])
            .expect("check")
            .expect("upstream");
        assert_eq!(found.resolved_by, "pinned");
        assert!(!found.refused());
        let proxy = found.into_proxy(None).expect("proxy");
        assert_eq!(proxy.addrs(), [sock("192.0.2.5:3128")]);
        assert_eq!(proxy.shown(), "http://corp.test:3128");
        assert_eq!(proxy.name().map(CanonicalName::as_str), Some("corp.test"));

        // Not on the pass: refused, with the fix.
        let probe = probe_allowing("203.0.113.1");
        let err = check(&mode, &pins, &no_lookup, &probe, &[])
            .expect("check")
            .expect("upstream")
            .into_proxy(None)
            .expect_err("refused");
        assert_eq!(err.code(), "upstream-proxy-not-permitted");
        assert!(err.is_refusal());
        assert!(err.to_string().contains("192.0.2.5:3128"), "{err}");

        // Unpinned and unresolvable: the fix pins it.
        let err = check(&mode, &PinTable::new(), &no_lookup, &probe, &[]).expect_err("unresolved");
        assert_eq!(err.fix(), "teapot hosts add corp.test=ADDR");

        // Regular mode: nothing to check.
        assert!(
            check(&Mode::Regular, &pins, &no_lookup, &probe, &[])
                .expect("check")
                .is_none()
        );
    }

    #[test]
    fn a_proxy_that_is_teapots_own_listener_is_a_loop() {
        let mode: Mode = "upstream:http://127.0.0.1:8080".parse().expect("mode");
        let probe = probe_allowing("127.0.0.1");
        let found = check(
            &mode,
            &PinTable::new(),
            &no_lookup,
            &probe,
            &[sock("127.0.0.1:8080")],
        )
        .expect("check")
        .expect("upstream");
        let err = found.into_proxy(None).expect_err("loop");
        assert_eq!(err.code(), "upstream-proxy-loop");
        assert!(err.to_string().contains("would loop"), "{err}");
    }
}
