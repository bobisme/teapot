//! `teapot oob serve`: the two listeners and their shared state
//! (notes/oob-layout.md, sections 1, 3 and 4).
//!
//! [`start`] checks and binds everything before it returns, so every error
//! the operator can fix is reported at once: the data directory, its lock,
//! the store, both addresses. It then runs the listeners on an asupersync
//! runtime of their own, on a thread of their own, until
//! [`Server::shutdown`].
//!
//! The interaction listener (`--http`) accepts any request on any path:
//!
//! - at most [`Limits::max_connections`] connections at once; one more is
//!   closed unread and counted;
//! - each connection serves at most [`Limits::requests_per_connection`]
//!   requests, read by [`crate::http::Conn`];
//! - each request is written to the store (or counted as unmatched) before
//!   its answer is sent, and the answer is always the same fixed bytes:
//!   `200`, `text/plain`, `ok`. Nothing of the request is ever in it.
//!
//! With `--domain` ([`DomainConfig`], bn-bze7; notes/oob-layout.md section
//! 8), the label can also be the leftmost label of a `Host` under the domain
//! (any case). When the path and the `Host` carry different labels, the
//! `Host`'s wins and the record says so in its note; a `Host` under the
//! domain whose label was never minted is unmatched. `--https` serves the
//! same listener over TLS with the operator's certificate, and records the
//! SNI name. `--dns` adds [`crate::dns_listener`].
//!
//! An HTTPS connection whose `ClientHello` carried a minted label in its SNI
//! and that ends with no request read (the target refused the certificate,
//! stalled in the handshake past its timeout, or closed after it) is one
//! interaction of its own, flagged `no_request` (bn-qmt1). Its server name
//! is read from the raw `ClientHello` before rustls sees it
//! ([`crate::client_hello`]), so it is known whatever rustls makes of it. A
//! connection that sends a request records that request as above, and no
//! such row: one row per handshake.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::io::{AsyncRead, AsyncWrite};
use asupersync::net::{TcpListener, UdpSocket};
use asupersync::runtime::{RuntimeBuilder, TaskHandle};
use asupersync::tls::TlsAcceptor;
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use teapot_core::codec::limits::{
    DEFAULT_MAX_CHUNK_EXTENSION_BYTES, DEFAULT_MAX_HEADER_LINES, DEFAULT_MAX_START_LINE_BYTES,
};
use teapot_core::listen_addr::{self, AddressClass, NotListenable};
use time::OffsetDateTime;

use crate::cert::{Pin, SuppliedError};
use crate::client_hello;
use crate::delegation::{Delegations, Resolve, SystemResolver};
use crate::dns::{Name, Zone, ZoneError};
use crate::dns_listener::{DnsCounters, DnsLimits, DnsState, Rate};
use crate::http::{CloseBound, Conn, Next, ReadLimits, Request, Unsent};
use crate::label::{self, InHost, Label};
use crate::limits::{Bound, Reached, Reader};
use crate::store::{Bounds, Protocol, Record, Recorded, ServeLock, Store, StoreError, Tallied};

/// The fixed answer to every request.
const OK_KEEP: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
/// The same, closing the connection.
const OK_CLOSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
/// The answers to `HEAD`: no body.
const HEAD_KEEP: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n";
const HEAD_CLOSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";

/// How long an answer may take to write.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// The listen backlog.
const BACKLOG: i32 = 256;

/// Every bound of the server (notes/oob-layout.md, sections 3 and 14).
///
/// The defaults are the documented values; only `store_bytes` is a flag
/// (`--max-store`). Each field is a bound in [`crate::limits`], which
/// health lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Interaction connections at once.
    pub max_connections: usize,
    /// API connections at once.
    pub max_api_connections: usize,
    /// Requests served on one interaction connection.
    pub requests_per_connection: usize,
    /// Interaction requests.
    pub http: ReadLimits,
    /// API requests.
    pub api: ReadLimits,
    /// Time for a TLS handshake: the API's, and with `--https` the
    /// interaction listener's.
    pub handshake_timeout: Duration,
    /// Interactions stored per label.
    pub per_label: u64,
    /// Bytes stored in all.
    pub store_bytes: u64,
}

/// Default for [`Limits::store_bytes`]: 1 GiB.
pub const DEFAULT_MAX_STORE: u64 = 1024 * 1024 * 1024;

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 256,
            max_api_connections: 32,
            requests_per_connection: 100,
            http: ReadLimits {
                head_bytes: crate::wire::MAX_HEAD,
                header_lines: DEFAULT_MAX_HEADER_LINES,
                start_line_bytes: DEFAULT_MAX_START_LINE_BYTES,
                body_bytes: crate::wire::MAX_BODY,
                chunk_extension_bytes: DEFAULT_MAX_CHUNK_EXTENSION_BYTES,
                trailer_bytes: crate::wire::MAX_HEAD,
                read_timeout: Duration::from_secs(10),
                idle_timeout: Duration::from_secs(30),
            },
            api: ReadLimits {
                head_bytes: 16 * 1024,
                header_lines: DEFAULT_MAX_HEADER_LINES,
                start_line_bytes: DEFAULT_MAX_START_LINE_BYTES,
                body_bytes: 4 * 1024,
                // Both lie inside the 4 KiB body, so each is smaller than
                // it: a limit at or over the body's would never be reached
                // (bn-20gbn, `ReadLimits::unreachable`).
                chunk_extension_bytes: 1024,
                trailer_bytes: 2 * 1024,
                read_timeout: Duration::from_secs(10),
                idle_timeout: Duration::from_secs(10),
            },
            handshake_timeout: Duration::from_secs(10),
            per_label: 1000,
            store_bytes: DEFAULT_MAX_STORE,
        }
    }
}

/// What to serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The data directory.
    pub data: PathBuf,
    /// The interaction listener.
    pub http: SocketAddr,
    /// The API listener (TLS).
    pub api: SocketAddr,
    /// The base of the callback URLs (`--public-http`), checked by
    /// [`public_http`].
    pub public_http: Option<String>,
    /// The bounds.
    pub limits: Limits,
}

/// Everything under `--domain` (bn-bze7). Without it none of this is
/// active, and the server is the bn-gwy8 one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainConfig {
    /// `--domain`: labels at or under it are matched in `Host` and DNS.
    pub domain: String,
    /// `--dns`: the DNS listener, UDP and TCP on this address.
    pub dns: Option<SocketAddr>,
    /// `--ns`: the apex NS names (and the SOA's first), for `--dns`.
    pub ns: Vec<String>,
    /// `--public-ip`: the A and AAAA answers, for `--dns`.
    pub public_ip: Vec<IpAddr>,
    /// `--https`, `--https-cert`, `--https-key`.
    pub https: Option<HttpsConfig>,
    /// The DNS listener's bounds.
    pub dns_limits: DnsLimits,
}

impl DomainConfig {
    /// `domain` with nothing else.
    #[must_use]
    pub fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            dns: None,
            ns: Vec::new(),
            public_ip: Vec::new(),
            https: None,
            dns_limits: DnsLimits::default(),
        }
    }
}

/// The HTTPS interaction listener (bn-bze7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsConfig {
    /// Its address.
    pub addr: SocketAddr,
    /// The PEM certificate chain, leaf first.
    pub cert: PathBuf,
    /// The PEM private key: this user's, not group- or world-readable.
    pub key: PathBuf,
}

/// Why the server did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The store or its directory.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// An address no listener can serve.
    #[error("--{flag}: {source}")]
    Address {
        /// `http` or `api`.
        flag: &'static str,
        /// Why.
        #[source]
        source: NotListenable,
    },
    /// The two listeners were given the same address.
    #[error("--http and --api must be different addresses")]
    SameAddress,
    /// `--public-http` is not a plain `http://host[:port]` URL.
    #[error("--public-http must be http://HOST[:PORT] with no path, query or user")]
    PublicHttp,
    /// A bind failed.
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// rustls refused the stored certificate.
    #[error("the API certificate: {0}")]
    Tls(#[from] rustls::Error),
    /// The runtime could not start.
    #[error("the server runtime: {0}")]
    Runtime(String),
    /// `--domain` is not a host name, or leaves no room for a label.
    #[error(
        "--domain must be a host name of at most {MAX_DOMAIN} characters (a 26-character \
         label goes in front of it): {0}"
    )]
    Domain(String),
    /// An `--ns` name is not a host name.
    #[error("--ns {0} is not a host name")]
    Ns(String),
    /// A `--public-ip` that is no host's address.
    #[error("--public-ip {0} is not one host's address")]
    PublicIp(IpAddr),
    /// A flag that needs another.
    #[error("{flag} needs {needs}")]
    Needs {
        /// The flag given.
        flag: &'static str,
        /// What it needs.
        needs: &'static str,
    },
    /// Two listeners were given the same address.
    #[error("--{0} and --{1} must be different addresses")]
    SameAddresses(&'static str, &'static str),
    /// The zone cannot be served.
    #[error(transparent)]
    Zone(#[from] ZoneError),
    /// The supplied certificate or key.
    #[error(transparent)]
    Https(#[from] SuppliedError),
}

/// Most characters of `--domain`: `<26-character label>.<domain>` must fit
/// the 253 of a host name.
pub const MAX_DOMAIN: usize = 253 - 27;

/// The callback base for `--public-http`: `http://host[:port]`.
///
/// # Errors
///
/// [`StartError::PublicHttp`].
pub fn public_http(given: &str) -> Result<String, StartError> {
    let url = url::Url::parse(given).map_err(|_| StartError::PublicHttp)?;
    if url.scheme() != "http"
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(StartError::PublicHttp);
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// Counters since this `serve` started that are no bound; the bounds are
/// counted in [`Shared::reached`].
#[derive(Debug, Default)]
pub struct Counters {
    /// Requests that carried no known label.
    pub unmatched: AtomicU64,
    /// Unmatched requests from an unverified source (DNS over UDP,
    /// bn-1at0): counted only.
    pub unmatched_unverified: AtomicU64,
    /// Store operations that failed, reads and writes alike: health's
    /// `store.errors`.
    pub store_errors: AtomicU64,
}

/// What `--domain` sets up (bn-bze7).
#[derive(Debug)]
pub struct DomainState {
    /// The domain, lowercase.
    pub name: Name,
    /// The port part of the `Host` callback URL (`:8080`, or empty for 80).
    pub host_port: String,
    /// The HTTPS listener's bound address and its URL port part.
    pub https: Option<(SocketAddr, String)>,
    /// The DNS listener.
    pub dns: Option<DnsState>,
}

/// What both listeners share.
pub struct Shared {
    /// The store.
    pub store: Mutex<Store>,
    /// The bounds.
    pub limits: Limits,
    /// The counters that are no bound.
    pub counters: Counters,
    /// How often each bound was reached ([`crate::limits`]).
    pub reached: Arc<Reached>,
    /// The interaction listener's address.
    pub http: SocketAddr,
    /// The API listener's address.
    pub api: SocketAddr,
    /// The callback base.
    pub public_http: String,
    /// What the operator should fix.
    pub warnings: Vec<String>,
    /// When this `serve` started.
    pub started_at: OffsetDateTime,
    /// The listeners accept.
    pub bound: AtomicBool,
    /// With `--domain` (bn-bze7).
    pub domain: Option<DomainState>,
}

impl Shared {
    /// The store, locked.
    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `bound` was reached once more.
    pub fn reach(&self, bound: Bound) {
        self.reached.add(bound);
    }

    /// Counts the bound a send reached; true when it was sent.
    pub fn sent(&self, sent: Result<(), Unsent>) -> bool {
        match sent {
            Ok(()) => true,
            Err(Unsent::TimedOut) => {
                self.reach(Bound::WriteTimeout);
                false
            }
            Err(Unsent::Failed) => false,
        }
    }

    /// Counts the bound a close reached.
    pub fn closed(&self, closed: Option<CloseBound>) {
        if let Some(bound) = closed {
            self.reach(match bound {
                CloseBound::WriteTimeout => Bound::WriteTimeout,
                CloseBound::LingerTime => Bound::LingerTime,
                CloseBound::LingerBytes => Bound::LingerBytes,
            });
        }
    }

    /// Counts a store error, logged as `what`.
    pub fn store_error(&self, e: &StoreError, what: &str) {
        self.counters.store_errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(error = %e, "{what}");
    }

    /// The DNS listener's state, with `--dns`.
    #[must_use]
    pub fn dns(&self) -> Option<&DnsState> {
        self.domain.as_ref().and_then(|d| d.dns.as_ref())
    }

    /// The callback URLs of `label` beside the path one (bn-bze7).
    #[must_use]
    pub fn host_urls(&self, label: Label) -> (Option<String>, Option<String>, Option<String>) {
        let Some(d) = &self.domain else {
            return (None, None, None);
        };
        let host = format!("{label}.{}", d.name.presentation());
        (
            Some(format!("http://{host}{}/", d.host_port)),
            d.https
                .as_ref()
                .map(|(_, port)| format!("https://{host}{port}/")),
            d.dns.as_ref().map(|_| host.clone()),
        )
    }
}

/// A running server.
pub struct Server {
    shared: Arc<Shared>,
    pin: Pin,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    _lock: ServeLock,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("http", &self.shared.http)
            .field("api", &self.shared.api)
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// The interaction listener's address.
    #[must_use]
    pub fn http(&self) -> SocketAddr {
        self.shared.http
    }

    /// The API listener's address.
    #[must_use]
    pub fn api(&self) -> SocketAddr {
        self.shared.api
    }

    /// The API certificate's pin.
    #[must_use]
    pub const fn pin(&self) -> Pin {
        self.pin
    }

    /// The callback base.
    #[must_use]
    pub fn public_http(&self) -> &str {
        &self.shared.public_http
    }

    /// What the operator should fix.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.shared.warnings
    }

    /// `--domain`, lowercase (bn-bze7).
    #[must_use]
    pub fn domain(&self) -> Option<String> {
        self.shared.domain.as_ref().map(|d| d.name.presentation())
    }

    /// The DNS listener's address, UDP and TCP (bn-bze7).
    #[must_use]
    pub fn dns(&self) -> Option<SocketAddr> {
        self.shared.dns().map(|d| d.addr)
    }

    /// The HTTPS listener's address (bn-bze7).
    #[must_use]
    pub fn https(&self) -> Option<SocketAddr> {
        self.shared
            .domain
            .as_ref()
            .and_then(|d| d.https.as_ref().map(|(a, _)| *a))
    }

    /// The last delegation check, with `--dns` (bn-bze7).
    #[must_use]
    pub fn delegation(&self) -> Option<crate::wire::Delegation> {
        self.shared.dns().and_then(|d| d.delegations.current())
    }

    /// Stops both listeners, cancels the open connections and joins the
    /// runtime. The data directory's lock is released last.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send_blocking(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.shared.bound.store(false, Ordering::Release);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// `addr` canonical and classified, for flag `flag`.
fn checked(flag: &'static str, addr: SocketAddr) -> Result<(SocketAddr, AddressClass), StartError> {
    listen_addr::classify(addr).map_err(|source| StartError::Address { flag, source })
}

/// A UDP socket on exactly `addr`; `IPV6_V6ONLY` for IPv6. No
/// `SO_REUSEADDR`: on UDP it would let another socket share the port.
fn listen_udp(addr: SocketAddr) -> Result<std::net::UdpSocket, StartError> {
    let fail = |source: io::Error| StartError::Bind { addr, source };
    let socket = Socket::new(
        Domain::for_address(addr),
        Type::DGRAM,
        Some(SockProtocol::UDP),
    )
    .map_err(fail)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true).map_err(fail)?;
    }
    socket.bind(&addr.into()).map_err(fail)?;
    socket.set_nonblocking(true).map_err(fail)?;
    Ok(socket.into())
}

/// The DNS listener's UDP and TCP sockets on one address. With port 0 the
/// TCP socket is bound first, on the port the kernel gives it, and the UDP
/// one takes the same number; both are tried again on another port when that
/// number is taken on UDP (bn-sby1). TCP goes first because its ports are the
/// busy ones: every client connection on the machine holds one, while a UDP
/// port is rarely in use, so the second bind almost never fails.
fn listen_dns(
    addr: SocketAddr,
) -> Result<(std::net::UdpSocket, std::net::TcpListener, SocketAddr), StartError> {
    let mut tries = if addr.port() == 0 { 16 } else { 1 };
    loop {
        let tcp = listen(addr)?;
        let bound = tcp
            .local_addr()
            .map_err(|source| StartError::Bind { addr, source })?;
        match listen_udp(bound) {
            Ok(udp) => return Ok((udp, tcp, bound)),
            Err(e) if tries > 1 => {
                tries -= 1;
                tracing::debug!(error = %e, "the DNS port is taken on UDP; another");
            }
            Err(e) => return Err(e),
        }
    }
}

/// A listening socket on exactly `addr`; `IPV6_V6ONLY` for IPv6.
fn listen(addr: SocketAddr) -> Result<std::net::TcpListener, StartError> {
    let fail = |source: io::Error| StartError::Bind { addr, source };
    let socket = Socket::new(
        Domain::for_address(addr),
        Type::STREAM,
        Some(SockProtocol::TCP),
    )
    .map_err(fail)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true).map_err(fail)?;
    }
    socket.set_reuse_address(true).map_err(fail)?;
    socket.bind(&addr.into()).map_err(fail)?;
    socket.listen(BACKLOG).map_err(fail)?;
    socket.set_nonblocking(true).map_err(fail)?;
    Ok(socket.into())
}

/// The class of a listener, as health shows it.
#[must_use]
pub const fn class_of(addr: SocketAddr) -> AddressClass {
    AddressClass::of(addr.ip())
}

/// Starts the server (module docs), without `--domain`.
///
/// # Errors
///
/// [`StartError`]; nothing is left bound or running.
pub fn start(config: &Config) -> Result<Server, StartError> {
    start_with(config, None, Arc::new(SystemResolver::system()))
}

/// `--domain`, checked: everything the operator can fix is refused here,
/// before anything is made or bound.
struct CheckedDomain {
    name: Name,
    dns: Option<(SocketAddr, Zone, Vec<IpAddr>, Vec<Name>)>,
    https: Option<(SocketAddr, rustls::ServerConfig)>,
    limits: DnsLimits,
}

fn check_domain(
    d: &DomainConfig,
    tcp: &[(&'static str, SocketAddr)],
    serial: u32,
) -> Result<CheckedDomain, StartError> {
    let name = Name::host(&d.domain)
        .ok()
        .filter(|n| n.presentation().len() <= MAX_DOMAIN)
        .ok_or_else(|| StartError::Domain(d.domain.clone()))?;
    let mut tcp = tcp.to_vec();
    let mut distinct = |flag: &'static str, addr: SocketAddr| {
        for &(other, at) in &tcp {
            if at == addr && addr.port() != 0 {
                return Err(StartError::SameAddresses(other, flag));
            }
        }
        tcp.push((flag, addr));
        Ok(())
    };
    let dns = match d.dns {
        None => {
            if !d.ns.is_empty() {
                return Err(StartError::Needs {
                    flag: "--ns",
                    needs: "--dns",
                });
            }
            if !d.public_ip.is_empty() {
                return Err(StartError::Needs {
                    flag: "--public-ip",
                    needs: "--dns",
                });
            }
            None
        }
        Some(addr) => {
            let (addr, _) = checked("dns", addr)?;
            distinct("dns", addr)?;
            let ns =
                d.ns.iter()
                    .map(|n| Name::host(n).map_err(|_| StartError::Ns(n.clone())))
                    .collect::<Result<Vec<_>, _>>()?;
            let mut public = Vec::new();
            for &ip in &d.public_ip {
                let ip = ip.to_canonical();
                match listen_addr::classify(SocketAddr::new(ip, 0)) {
                    Ok((_, AddressClass::Wildcard)) | Err(_) => {
                        return Err(StartError::PublicIp(ip));
                    }
                    Ok(_) if !public.contains(&ip) => public.push(ip),
                    Ok(_) => {}
                }
            }
            let zone = Zone::new(name.clone(), ns.clone(), &public, serial)?;
            Some((addr, zone, public, ns))
        }
    };
    let https = match &d.https {
        None => None,
        Some(h) => {
            let (addr, _) = checked("https", h.addr)?;
            distinct("https", addr)?;
            let config = crate::cert::supplied_server_config(&h.cert, &h.key)?;
            Some((addr, config))
        }
    };
    Ok(CheckedDomain {
        name,
        dns,
        https,
        limits: d.dns_limits,
    })
}

/// The port part of a URL: empty for the scheme's default.
fn port_part(port: u16, default: u16) -> String {
    if port == default {
        String::new()
    } else {
        format!(":{port}")
    }
}

/// The sockets bound before the runtime starts.
struct Sockets {
    http: std::net::TcpListener,
    api: std::net::TcpListener,
    https: Option<(std::net::TcpListener, TlsAcceptor)>,
    dns: Option<(std::net::UdpSocket, std::net::TcpListener)>,
}

/// Runs the listeners on a runtime of their own, on a thread of their own;
/// returns once they accept, with the stop sender and the thread.
fn run_thread(
    shared: Arc<Shared>,
    sockets: Sockets,
    acceptor: TlsAcceptor,
) -> Result<(oneshot::Sender<()>, JoinHandle<()>), StartError> {
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let (stop, stop_rx) = oneshot::channel::<()>();
    let thread = std::thread::Builder::new()
        .name("oob-main".to_owned())
        .spawn(move || {
            let runtime = match RuntimeBuilder::new()
                .worker_threads(4)
                .blocking_threads(1, 16)
                .thread_name_prefix("oob-")
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.to_string()));
                    return;
                }
            };
            runtime.block_on(run(shared, sockets, acceptor, ready_tx, stop_rx));
            drop(runtime);
        })
        .map_err(|e| StartError::Runtime(e.to_string()))?;
    match ready_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = thread.join();
            return Err(StartError::Runtime(e));
        }
        Err(_) => {
            let _ = thread.join();
            return Err(StartError::Runtime("the server thread ended".to_owned()));
        }
    }
    Ok((stop, thread))
}

/// Binds the `--https` and `--dns` listeners of a checked `--domain`.
fn bind_domain(
    d: CheckedDomain,
    resolver: Arc<dyn Resolve>,
    public_port: u16,
    sockets: &mut Sockets,
    reached: &Arc<Reached>,
) -> Result<DomainState, StartError> {
    let https = match d.https {
        None => None,
        Some((want, tls)) => {
            let listener = listen(want)?;
            let bound = listener
                .local_addr()
                .map_err(|source| StartError::Bind { addr: want, source })?;
            sockets.https = Some((listener, TlsAcceptor::new(tls)));
            Some((bound, port_part(bound.port(), 443)))
        }
    };
    let dns = match d.dns {
        None => None,
        Some((want, zone, public_ip, ns)) => {
            let (udp, tcp, bound) = listen_dns(want)?;
            sockets.dns = Some((udp, tcp));
            let delegations = Delegations::new(
                resolver,
                d.name.clone(),
                ns,
                public_ip.clone(),
                d.limits.delegation_budget,
                Arc::clone(reached),
            );
            Some(DnsState {
                addr: bound,
                zone,
                public_ip,
                limits: d.limits,
                rate: Rate::new(d.limits.per_source, d.limits.global),
                counters: DnsCounters::default(),
                delegations,
            })
        }
    };
    Ok(DomainState {
        name: d.name,
        host_port: port_part(public_port, 80),
        https,
        dns,
    })
}

/// Starts the server (module docs), with `domain` when given; `resolver`
/// is the delegation check's (tests inject one).
///
/// # Errors
///
/// [`StartError`]; nothing is left bound or running.
pub fn start_with(
    config: &Config,
    domain: Option<&DomainConfig>,
    resolver: Arc<dyn Resolve>,
) -> Result<Server, StartError> {
    let (http_want, http_class) = checked("http", config.http)?;
    let (api_want, _) = checked("api", config.api)?;
    if http_want == api_want && http_want.port() != 0 {
        return Err(StartError::SameAddress);
    }
    let public = config.public_http.as_deref().map(public_http).transpose()?;
    let started_at = OffsetDateTime::now_utc();
    let serial = u32::try_from(started_at.unix_timestamp()).unwrap_or(1);
    let checked_domain = domain
        .map(|d| check_domain(d, &[("http", http_want), ("api", api_want)], serial))
        .transpose()?;
    // The directory first, then its lock, then the store in it.
    let store = Store::open(&config.data, true)?;
    let lock = ServeLock::take(&config.data)?;
    let cert = store.api_cert()?;
    let pin = cert.pin();
    let acceptor = TlsAcceptor::new(cert.server_config()?);
    let http_std = listen(http_want)?;
    let api_std = listen(api_want)?;
    let local = |l: &std::net::TcpListener, want| {
        l.local_addr()
            .map_err(|source| StartError::Bind { addr: want, source })
    };
    let http = local(&http_std, http_want)?;
    let api = local(&api_std, api_want)?;
    let mut sockets = Sockets {
        http: http_std,
        api: api_std,
        https: None,
        dns: None,
    };
    let mut warnings = Vec::new();
    if public.is_none() {
        warnings.push(format!(
            "no --public-http: callback URLs use the bound address {http}, which a target on \
             another network or behind NAT may not reach"
        ));
        if http_class == AddressClass::Wildcard {
            warnings.push(
                "the interaction listener is on every interface: give --public-http with the \
                 address targets reach"
                    .to_owned(),
            );
        }
    }
    let public_port = public
        .as_deref()
        .and_then(|p| url::Url::parse(p).ok())
        .and_then(|u| u.port_or_known_default())
        .unwrap_or_else(|| http.port());
    let public_http = public.unwrap_or_else(|| format!("http://{http}"));
    let reached = Arc::new(Reached::default());
    let domain_state = checked_domain
        .map(|d| bind_domain(d, resolver, public_port, &mut sockets, &reached))
        .transpose()?;
    let shared = Arc::new(Shared {
        store: Mutex::new(store),
        limits: config.limits,
        counters: Counters::default(),
        reached,
        http,
        api,
        public_http,
        warnings,
        started_at,
        bound: AtomicBool::new(false),
        domain: domain_state,
    });
    let (stop, thread) = run_thread(Arc::clone(&shared), sockets, acceptor)?;
    shared.bound.store(true, Ordering::Release);
    // After the listeners run: a working delegation sends the resolver back
    // here.
    if let Some(dns) = shared.dns() {
        dns.delegations.refresh();
    }
    tracing::info!(%http, %api, %pin, "oob server started");
    Ok(Server {
        shared,
        pin,
        stop: Some(stop),
        thread: Some(thread),
        _lock: lock,
    })
}

/// The root task: every listener until the stop message.
async fn run(
    shared: Arc<Shared>,
    sockets: Sockets,
    acceptor: TlsAcceptor,
    ready: mpsc::Sender<Result<(), String>>,
    mut stop: oneshot::Receiver<()>,
) {
    let Some(cx) = Cx::current() else {
        let _ = ready.send(Err("no task context".to_owned()));
        return;
    };
    let mut tasks: Vec<TaskHandle<()>> = Vec::new();
    match spawn_all(&cx, &shared, sockets, acceptor, &mut tasks) {
        Ok(()) => {}
        Err(e) => {
            let _ = ready.send(Err(e));
            abort_and_join(&cx, tasks).await;
            return;
        }
    }
    if ready.send(Ok(())).is_err() {
        abort_and_join(&cx, tasks).await;
        return;
    }
    let _ = stop.recv(&cx).await;
    abort_and_join(&cx, tasks).await;
}

/// Spawns one task per listener into `tasks`.
fn spawn_all(
    cx: &Cx,
    shared: &Arc<Shared>,
    sockets: Sockets,
    acceptor: TlsAcceptor,
    tasks: &mut Vec<TaskHandle<()>>,
) -> Result<(), String> {
    let e = |e: io::Error| e.to_string();
    let http = TcpListener::from_std(sockets.http).map_err(e)?;
    let api = TcpListener::from_std(sockets.api).map_err(e)?;
    let s = Arc::clone(shared);
    let local = shared.http;
    tasks.push(
        cx.spawn(move |cx| serve_http(cx, http, s, local))
            .map_err(|e| e.to_string())?,
    );
    let s = Arc::clone(shared);
    tasks.push(
        cx.spawn(move |cx| crate::api::serve(cx, api, acceptor, s))
            .map_err(|e| e.to_string())?,
    );
    if let Some((listener, tls)) = sockets.https {
        let listener = TcpListener::from_std(listener).map_err(e)?;
        let s = Arc::clone(shared);
        tasks.push(
            cx.spawn(move |cx| serve_https(cx, listener, tls, s))
                .map_err(|e| e.to_string())?,
        );
    }
    if let Some((udp, tcp)) = sockets.dns {
        let udp = UdpSocket::from_std(udp).map_err(e)?;
        let tcp = TcpListener::from_std(tcp).map_err(e)?;
        let s = Arc::clone(shared);
        tasks.push(
            cx.spawn(move |cx| crate::dns_listener::serve_udp(cx, udp, s))
                .map_err(|e| e.to_string())?,
        );
        let s = Arc::clone(shared);
        tasks.push(
            cx.spawn(move |cx| crate::dns_listener::serve_tcp(cx, tcp, s))
                .map_err(|e| e.to_string())?,
        );
    }
    Ok(())
}

async fn abort_and_join(cx: &Cx, tasks: Vec<TaskHandle<()>>) {
    for task in &tasks {
        task.abort();
    }
    for mut task in tasks {
        let _ = task.join(cx).await;
    }
}

/// Accepts on `listener`, each connection in its own task, at most
/// `max` at once; `refused` counts the ones closed unread. Every task is
/// joined before this returns.
pub async fn accept_loop<F, Fut>(
    cx: Cx,
    listener: TcpListener,
    max: usize,
    refused: impl Fn() + Send,
    serve: F,
) where
    F: Fn(Cx, asupersync::net::TcpStream, SocketAddr) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let active = Arc::new(AtomicUsize::new(0));
    let mut tasks: Vec<TaskHandle<()>> = Vec::new();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) if cx.is_cancel_requested() => break,
            Err(e) => {
                tracing::debug!(error = %e, "accept failed");
                continue;
            }
        };
        tasks.retain(|t| !t.is_finished());
        if active.fetch_add(1, Ordering::AcqRel) >= max {
            active.fetch_sub(1, Ordering::AcqRel);
            refused();
            drop(stream);
            continue;
        }
        let _ = stream.set_nodelay(true);
        let count = Arc::clone(&active);
        let serve = serve.clone();
        match cx.spawn(move |ccx| async move {
            serve(ccx, stream, peer).await;
            count.fetch_sub(1, Ordering::AcqRel);
        }) {
            Ok(task) => tasks.push(task),
            Err(_) => break,
        }
    }
    for task in &tasks {
        task.abort();
    }
    for mut task in tasks {
        let _ = task.join(&cx).await;
    }
}

async fn serve_http(cx: Cx, listener: TcpListener, shared: Arc<Shared>, local: SocketAddr) {
    let max = shared.limits.max_connections;
    let counted = Arc::clone(&shared);
    accept_loop(
        cx,
        listener,
        max,
        move || counted.reach(Bound::Connections),
        move |cx, stream, peer| {
            let shared = Arc::clone(&shared);
            async move {
                let origin = Origin {
                    protocol: Protocol::Http,
                    local,
                    sni: None,
                };
                interactions(&cx, stream, peer, origin, &shared).await;
            }
        },
    )
    .await;
}

/// The HTTPS interaction listener (bn-bze7): the TLS handshake within
/// [`Limits::handshake_timeout`], then the same requests as `--http`. The
/// `ClientHello` is read first, within the same deadline
/// ([`client_hello::read`]), and given to rustls as it came
/// ([`client_hello::Replay`]); a connection that read no request is recorded
/// by its server name alone ([`handshake_only`]), and so is one whose
/// request carried no known label (bn-gg3q), flagged `request_unmatched`.
async fn serve_https(cx: Cx, listener: TcpListener, tls: TlsAcceptor, shared: Arc<Shared>) {
    let max = shared.limits.max_connections;
    let Some(local) = shared
        .domain
        .as_ref()
        .and_then(|d| d.https.as_ref().map(|(a, _)| *a))
    else {
        return;
    };
    let counted = Arc::clone(&shared);
    accept_loop(
        cx,
        listener,
        max,
        move || counted.reach(Bound::HttpsConnections),
        move |cx, stream, peer| {
            let shared = Arc::clone(&shared);
            let tls = tls.clone();
            async move {
                let mut stream = stream;
                // One deadline for the hello and the handshake.
                let start = cx.now();
                let limit = shared.limits.handshake_timeout;
                let read = client_hello::read(&mut stream);
                let Ok(hello) = asupersync::time::timeout(start, limit, read).await else {
                    shared.reach(Bound::HttpsHandshake);
                    return;
                };
                if hello.over_limit {
                    shared.reach(Bound::HttpsHelloBytes);
                }
                let seen = hello.sni.map(|sni| (sni, OffsetDateTime::now_utc()));
                let stream = client_hello::Replay::new(hello.bytes, stream);
                let handshake = asupersync::time::timeout(start, limit, tls.accept(stream)).await;
                let served = match handshake {
                    Ok(Ok(stream)) => {
                        let origin = Origin {
                            protocol: Protocol::Https,
                            local,
                            sni: stream.sni_hostname().map(str::to_owned),
                        };
                        interactions(&cx, stream, peer, origin, &shared).await
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "an HTTPS handshake failed");
                        Served::default()
                    }
                    Err(_) => {
                        shared.reach(Bound::HttpsHandshake);
                        Served::default()
                    }
                };
                let after = match (served.read, served.unmatched) {
                    (0, _) => Some(After::NoRequest),
                    (_, Some(stray)) => Some(After::Unmatched(stray.host)),
                    (_, None) => None,
                };
                if let (Some(after), Some((sni, at))) = (after, seen) {
                    handshake_only(&shared, sni, at, peer, local, after).await;
                }
            }
        },
    )
    .await;
}

/// Where a connection arrived.
struct Origin {
    protocol: Protocol,
    local: SocketAddr,
    sni: Option<String>,
}

/// The label of `request` and the note to keep (module docs).
fn match_label(shared: &Shared, request: &Request) -> (Option<Label>, Option<String>) {
    let path = label::in_target(&request.target);
    let host = match (&shared.domain, request.host()) {
        (Some(d), Some(host)) => label::in_host(host, &d.name),
        _ => InHost::Outside,
    };
    match (host, path) {
        (InHost::Label(host), Some(path)) if host != path => (
            Some(host),
            Some(format!(
                "the path carries the label {path}; recorded under the Host label {host}"
            )),
        ),
        (InHost::Label(host), _) => (Some(host), None),
        (InHost::Outside | InHost::NoLabel, path) => (path, None),
    }
}

/// What followed a TLS handshake whose SNI may carry a label.
enum After {
    /// No request (bn-qmt1).
    NoRequest,
    /// A request that carried no known label (bn-gg3q): its `Host`, if any.
    Unmatched(Option<Vec<u8>>),
}

/// Records an HTTPS connection by the label in its SNI: one that read no
/// request (bn-qmt1, `no_request`), or one whose request carried no known
/// label (bn-gg3q, `request_unmatched`; that request is counted unmatched
/// as before, and this row keeps the SNI's proof). The label must be under
/// the domain and minted, else nothing is written. The row goes through
/// [`Store::record`], so the Ledger charges it and the per-label and store
/// bounds refuse it as any other.
async fn handshake_only(
    shared: &Arc<Shared>,
    sni: String,
    at: OffsetDateTime,
    peer: SocketAddr,
    local: SocketAddr,
    after: After,
) {
    let Some(domain) = &shared.domain else {
        return;
    };
    let InHost::Label(label) = label::in_host(sni.as_bytes(), &domain.name) else {
        return;
    };
    let (no_request, host, note) = match after {
        After::NoRequest => (true, None, None),
        After::Unmatched(host) => (
            false,
            host,
            Some(
                "a request followed on this connection whose Host and path carry no label this server minted; it is counted unmatched, and this row keeps the label of the SNI"
                    .to_owned(),
            ),
        ),
    };
    let record = Record {
        label,
        received_at: at,
        source: SocketAddr::new(peer.ip().to_canonical(), peer.port()),
        local,
        method: Vec::new(),
        target: Vec::new(),
        host,
        head: Vec::new(),
        head_truncated: false,
        body: Vec::new(),
        body_truncated: false,
        raw: Vec::new(),
        protocol: Protocol::Https,
        sni: Some(sni),
        dns: None,
        note,
        request_unmatched: !no_request,
        no_request,
    };
    let shared = Arc::clone(shared);
    asupersync::runtime::spawn_blocking::spawn_blocking(move || {
        let bounds = Bounds {
            per_label: shared.limits.per_label,
            cap: shared.limits.store_bytes,
        };
        // An unknown label is not a request, so it is not counted as an
        // unmatched one: a random SNI leaves no trace.
        let recorded = shared.store().record(&record, bounds);
        if let Err(e) = recorded {
            shared.store_error(&e, "an HTTPS handshake was not stored");
        }
    })
    .await;
}

/// What one interaction connection read.
#[derive(Default)]
struct Served {
    /// Requests read, complete or cut.
    read: usize,
    /// The first request that carried no known label; `None` when every
    /// request matched.
    unmatched: Option<Stray>,
}

/// A request on an interaction connection that carried no known label.
struct Stray {
    /// Its `Host`, if it had one.
    host: Option<Vec<u8>>,
}

/// Serves one interaction connection.
async fn interactions<S: AsyncRead + AsyncWrite + Unpin>(
    cx: &Cx,
    stream: S,
    peer: SocketAddr,
    origin: Origin,
    shared: &Arc<Shared>,
) -> Served {
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let limits = shared.limits;
    let mut conn = Conn::new(stream);
    let mut served_out = Served::default();
    for served in 1..=limits.requests_per_connection {
        let request = match conn.next(cx, &limits.http).await {
            Next::Request(request) => request,
            Next::Closed => break,
            Next::Idle => {
                shared.reach(Bound::IdleTimeout);
                break;
            }
        };
        served_out.read = served;
        if let Some(cut) = request.cut {
            shared.reach(Bound::of_cut(cut, Reader::Interaction));
        }
        let keep_alive = request.keep_alive && served < limits.requests_per_connection;
        if request.keep_alive && !keep_alive {
            shared.reach(Bound::RequestsPerConnection);
        }
        let answer = request.head_ended && !request.timed_out;
        let head = request.method == b"HEAD";
        let (label, note) = match_label(shared, &request);
        let request_host = request.host().map(<[u8]>::to_vec);
        let pending = match label {
            Some(label) => {
                let request = *request;
                let host = request.host().map(<[u8]>::to_vec);
                Ok(Record {
                    label,
                    received_at: request.started,
                    source: peer,
                    local: origin.local,
                    method: request.method,
                    target: request.target,
                    host,
                    head: request.head,
                    head_truncated: request.head_truncated,
                    body: request.body,
                    body_truncated: request.body_truncated,
                    raw: request.raw,
                    protocol: origin.protocol,
                    sni: origin.sni.clone(),
                    dns: None,
                    note,
                    no_request: false,
                    request_unmatched: false,
                })
            }
            None => Err(Unmatched {
                raw: request.raw,
                source: peer.ip(),
                protocol: origin.protocol,
                // HTTP and HTTPS come over TCP.
                source_verified: true,
            }),
        };
        if save(Arc::clone(shared), pending).await && served_out.unmatched.is_none() {
            served_out.unmatched = Some(Stray { host: request_host });
        }
        if answer {
            let bytes = match (head, keep_alive) {
                (false, true) => OK_KEEP,
                (false, false) => OK_CLOSE,
                (true, true) => HEAD_KEEP,
                (true, false) => HEAD_CLOSE,
            };
            if !shared.sent(conn.send(cx, bytes, WRITE_TIMEOUT).await) {
                return served_out;
            }
        }
        if !keep_alive {
            break;
        }
    }
    shared.closed(conn.close(cx, WRITE_TIMEOUT).await);
    served_out
}

/// A request that carried no known label: its bytes and where it came
/// from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmatched {
    /// The request's raw bytes.
    pub raw: Vec<u8>,
    /// The source address.
    pub source: IpAddr,
    /// The listener it came to.
    pub protocol: Protocol,
    /// It came over TCP (the rule of [`Record::source_verified`]).
    pub source_verified: bool,
}

/// Writes one interaction to the store, on the blocking pool, before it is
/// answered.
///
/// `Ok` is a record under a label spelled in it, `Err` one that carried
/// none. A record whose label was never minted goes the unmatched path too,
/// with its own source and its verification. Returns true when it went the
/// unmatched path.
pub async fn save(shared: Arc<Shared>, pending: Result<Record, Unmatched>) -> bool {
    asupersync::runtime::spawn_blocking::spawn_blocking(move || {
        let bounds = Bounds {
            per_label: shared.limits.per_label,
            cap: shared.limits.store_bytes,
        };
        let counters = &shared.counters;
        let now = OffsetDateTime::now_utc();
        let mut store = shared.store();
        let outcome = match pending {
            Ok(record) => match store.record(&record, bounds) {
                Ok(Recorded::UnknownLabel) => Err(Unmatched {
                    source: record.source.ip(),
                    protocol: record.protocol,
                    source_verified: record.source_verified(),
                    raw: record.raw,
                }),
                Ok(_) => Ok(()),
                Err(e) => {
                    shared.store_error(&e, "an interaction was not stored");
                    Ok(())
                }
            },
            Err(unmatched) => Err(unmatched),
        };
        let Err(u) = outcome else {
            return false;
        };
        counters.unmatched.fetch_add(1, Ordering::Relaxed);
        let tallied = store.unmatched(
            u.source,
            u.protocol,
            u.source_verified,
            &u.raw,
            now,
            bounds.cap,
        );
        drop(store);
        match tallied {
            // The store counts a refusal at its cap itself.
            Ok(Tallied::Counted | Tallied::StoreFull) => {}
            Ok(Tallied::Unverified) => {
                counters
                    .unmatched_unverified
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(Tallied::KeptCut) => shared.reach(Bound::UnmatchedKeepBytes),
            Ok(Tallied::SourcesFull) => shared.reach(Bound::UnmatchedSources),
            Err(e) => shared.store_error(&e, "an unmatched request was not counted"),
        }
        true
    })
    .await
}
