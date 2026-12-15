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

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::net::TcpListener;
use asupersync::runtime::{RuntimeBuilder, TaskHandle};
use asupersync::tls::TlsAcceptor;
use socket2::{Domain, Protocol, Socket, Type};
use teapot_core::listen_addr::{self, AddressClass, NotListenable};
use time::OffsetDateTime;

use crate::cert::Pin;
use crate::http::{Conn, Next, ReadLimits, Request};
use crate::label;
use crate::store::{Bounds, Record, Recorded, ServeLock, Store, StoreError, Tallied};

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

/// Every bound of the server (notes/oob-layout.md, section 3). The defaults
/// are the documented values; only `store_bytes` is a flag (`--max-store`).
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
    /// Time for the API's TLS handshake.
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
                head_bytes: 32 * 1024,
                body_bytes: 64 * 1024,
                read_timeout: Duration::from_secs(10),
                idle_timeout: Duration::from_secs(30),
            },
            api: ReadLimits {
                head_bytes: 16 * 1024,
                body_bytes: 4 * 1024,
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
}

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

/// Counters of the limits reached since this `serve` started.
#[derive(Debug, Default)]
pub struct Counters {
    /// Interaction connections closed unread at the cap.
    pub connections: AtomicU64,
    /// API connections closed unread at the cap.
    pub api_connections: AtomicU64,
    /// Interaction connections closed at the request cap.
    pub requests_per_connection: AtomicU64,
    /// Heads cut at the limit or never ended.
    pub head_bytes: AtomicU64,
    /// Bodies cut at the limit or never ended.
    pub body_bytes: AtomicU64,
    /// Requests ended by the read timeout.
    pub read_timeout: AtomicU64,
    /// Connections closed by the idle timeout.
    pub idle_timeout: AtomicU64,
    /// Requests that carried no known label.
    pub unmatched: AtomicU64,
    /// Unmatched sources not kept: the source cap or the store cap.
    pub unmatched_sources: AtomicU64,
    /// Writes the store failed.
    pub store_errors: AtomicU64,
}

/// What both listeners share.
pub struct Shared {
    /// The store.
    pub store: Mutex<Store>,
    /// The bounds.
    pub limits: Limits,
    /// The counters.
    pub counters: Counters,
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
}

impl Shared {
    /// The store, locked.
    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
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

/// A listening socket on exactly `addr`; `IPV6_V6ONLY` for IPv6.
fn listen(addr: SocketAddr) -> Result<std::net::TcpListener, StartError> {
    let fail = |source: io::Error| StartError::Bind { addr, source };
    let socket =
        Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).map_err(fail)?;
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

/// Starts the server (module docs).
///
/// # Errors
///
/// [`StartError`]; nothing is left bound or running.
pub fn start(config: &Config) -> Result<Server, StartError> {
    let (http_want, http_class) = checked("http", config.http)?;
    let (api_want, _) = checked("api", config.api)?;
    if http_want == api_want && http_want.port() != 0 {
        return Err(StartError::SameAddress);
    }
    let public = config.public_http.as_deref().map(public_http).transpose()?;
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
    let public_http = public.unwrap_or_else(|| format!("http://{http}"));
    let shared = Arc::new(Shared {
        store: Mutex::new(store),
        limits: config.limits,
        counters: Counters::default(),
        http,
        api,
        public_http,
        warnings,
        started_at: OffsetDateTime::now_utc(),
        bound: AtomicBool::new(false),
    });
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let (stop, stop_rx) = oneshot::channel::<()>();
    let run_shared = Arc::clone(&shared);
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
            runtime.block_on(run(
                run_shared, http_std, api_std, acceptor, ready_tx, stop_rx,
            ));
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
    shared.bound.store(true, Ordering::Release);
    tracing::info!(%http, %api, %pin, "oob server started");
    Ok(Server {
        shared,
        pin,
        stop: Some(stop),
        thread: Some(thread),
        _lock: lock,
    })
}

/// The root task: both accept loops until the stop message.
async fn run(
    shared: Arc<Shared>,
    http: std::net::TcpListener,
    api: std::net::TcpListener,
    acceptor: TlsAcceptor,
    ready: mpsc::Sender<Result<(), String>>,
    mut stop: oneshot::Receiver<()>,
) {
    let Some(cx) = Cx::current() else {
        let _ = ready.send(Err("no task context".to_owned()));
        return;
    };
    let (http, api) = match (TcpListener::from_std(http), TcpListener::from_std(api)) {
        (Ok(h), Ok(a)) => (h, a),
        (Err(e), _) | (_, Err(e)) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    let mut tasks: Vec<TaskHandle<()>> = Vec::new();
    let s = Arc::clone(&shared);
    match cx.spawn(move |cx| serve_http(cx, http, s)) {
        Ok(task) => tasks.push(task),
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    }
    let s = Arc::clone(&shared);
    match cx.spawn(move |cx| crate::api::serve(cx, api, acceptor, s)) {
        Ok(task) => tasks.push(task),
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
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

async fn serve_http(cx: Cx, listener: TcpListener, shared: Arc<Shared>) {
    let local = shared.http;
    let max = shared.limits.max_connections;
    let counted = Arc::clone(&shared);
    accept_loop(
        cx,
        listener,
        max,
        move || {
            counted.counters.connections.fetch_add(1, Ordering::Relaxed);
        },
        move |cx, stream, peer| {
            let shared = Arc::clone(&shared);
            async move { interactions(&cx, stream, peer, local, &shared).await }
        },
    )
    .await;
}

/// Serves one interaction connection.
async fn interactions(
    cx: &Cx,
    stream: asupersync::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    shared: &Arc<Shared>,
) {
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let limits = shared.limits;
    let counters = &shared.counters;
    let mut conn = Conn::new(stream);
    for served in 1..=limits.requests_per_connection {
        let request = match conn.next(cx, &limits.http).await {
            Next::Request(request) => request,
            Next::Closed => break,
            Next::Idle => {
                counters.idle_timeout.fetch_add(1, Ordering::Relaxed);
                break;
            }
        };
        if request.head_truncated {
            counters.head_bytes.fetch_add(1, Ordering::Relaxed);
        }
        if request.body_truncated {
            counters.body_bytes.fetch_add(1, Ordering::Relaxed);
        }
        if request.timed_out {
            counters.read_timeout.fetch_add(1, Ordering::Relaxed);
        }
        let keep_alive = request.keep_alive && served < limits.requests_per_connection;
        if request.keep_alive && !keep_alive {
            counters
                .requests_per_connection
                .fetch_add(1, Ordering::Relaxed);
        }
        let answer = request.head_ended && !request.timed_out;
        let head = request.method == b"HEAD";
        save(Arc::clone(shared), request, peer, local).await;
        if answer {
            let bytes = match (head, keep_alive) {
                (false, true) => OK_KEEP,
                (false, false) => OK_CLOSE,
                (true, true) => HEAD_KEEP,
                (true, false) => HEAD_CLOSE,
            };
            if conn.send(cx, bytes, WRITE_TIMEOUT).await.is_err() {
                return;
            }
        }
        if !keep_alive {
            break;
        }
    }
    conn.close(cx, WRITE_TIMEOUT).await;
}

/// Writes one request to the store, on the blocking pool, before it is
/// answered.
async fn save(shared: Arc<Shared>, request: Box<Request>, peer: SocketAddr, local: SocketAddr) {
    asupersync::runtime::spawn_blocking::spawn_blocking(move || {
        let bounds = Bounds {
            per_label: shared.limits.per_label,
            cap: shared.limits.store_bytes,
        };
        let counters = &shared.counters;
        let now = OffsetDateTime::now_utc();
        let mut store = shared.store();
        let outcome = match label::in_target(&request.target) {
            Some(label) => {
                let host = request.host().map(<[u8]>::to_vec);
                let record = Record {
                    label,
                    received_at: request.started,
                    source: peer,
                    local,
                    method: request.method,
                    target: request.target,
                    host,
                    head: request.head,
                    head_truncated: request.head_truncated,
                    body: request.body,
                    body_truncated: request.body_truncated,
                    raw: request.raw,
                };
                match store.record(&record, bounds) {
                    Ok(Recorded::UnknownLabel) => Err(record.raw),
                    Ok(_) => Ok(()),
                    Err(e) => {
                        counters.store_errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(error = %e, "an interaction was not stored");
                        Ok(())
                    }
                }
            }
            None => Err(request.raw),
        };
        if let Err(raw) = outcome {
            counters.unmatched.fetch_add(1, Ordering::Relaxed);
            match store.unmatched(peer.ip(), &raw, now, bounds.cap) {
                // The store counts a refusal at its cap itself.
                Ok(Tallied::Counted | Tallied::StoreFull) => {}
                Ok(Tallied::SourcesFull) => {
                    counters.unmatched_sources.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    counters.store_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %e, "an unmatched request was not counted");
                }
            }
        }
    })
    .await;
}
