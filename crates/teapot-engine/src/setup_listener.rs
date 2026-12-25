//! The setup listener of `teapot proxy setup` (bn-1wcr, plan 4, 9.5, 13).
//!
//! A phone cannot use the proxy before it trusts teapot's root, and the
//! reserved-host page (`crate::setup_page`, `http://teapot.invalid/`) is only
//! reachable through the proxy. So `proxy setup` serves the same page and the
//! public root certificate on a listener of its own, on the one address the
//! operator chose and confirmed.
//!
//! # What it serves, and nothing more
//!
//! - Only [`crate::setup_page::direct`]: the page and the certificate (never
//!   the key) under `/<secret>/`, and the same bare `404` for anything else.
//!   One request per connection; at most [`MAX_HEAD`] bytes are read for the
//!   head, within [`READ_TIMEOUT`]: a head whose end is not within them is
//!   closed with no reply, and nothing after the head is read or looked at.
//!   The connection is closed after the reply.
//! - The secret is [`SECRET_BYTES`] random bytes from the operating system,
//!   base64url without padding: one per session, compared in constant time.
//!   It is registered as a literal secret before the socket is bound
//!   (`teapot_core::redact::literal`), so a request for the URL that goes
//!   through the proxy instead (and is refused there as a loop) is stored and
//!   logged with the secret masked.
//! - One address, classified once ([`one_address`]) on its canonical form: an
//!   IPv4-mapped IPv6 address is its IPv4 address. Every spelling of the
//!   unspecified, a multicast or the broadcast address is refused, mapped
//!   forms included, and the socket is bound to the canonical address. An
//!   IPv6 socket is bound `IPV6_V6ONLY`, so it never accepts IPv4.
//! - It is a separate socket. It does not relay (there is no connection
//!   context, no dialer, no gate here), it is not the control socket, and the
//!   proxy listener keeps its address. It joins the loop guard's listener set
//!   while it runs, so the proxy refuses a request to it like one to any own
//!   listener.
//!
//! # Consent, enforcement, the lock
//!
//! The command is level 2: a person confirms the address at a terminal, or
//! passes `--yes` without one (`teapot_api::commands::proxy_setup`). Scripts
//! cannot call it (`teapot_lua::api::cmd::SCRIPT_REFUSED`). Under enforcement
//! (the engine runs under playpen, or `--enforce` was asked for) [`SetupListener::open`]
//! refuses before any socket is made: playpen admits no inbound connection,
//! and the refusal holds whatever address is given. A locked policy does not
//! refuse it (owner question 9 of notes/m6-5-layout.md, default yes): it
//! changes no pass, scope or what the proxy may reach (`crate::policy_lock`,
//! `NOT_LOCKED`).
//!
//! # Lifetime
//!
//! One session at a time. The accept loop runs on the engine runtime and ends
//! at the first of: its expiry (a timer at `minutes`), [`SetupListener::close`]
//! (`proxy setup --stop`), engine shutdown ([`SetupListener::close`] from the
//! teardown, before the proxy connections are cancelled). Each request also
//! checks the engine clock against the expiry, so a request that arrives
//! after it gets the bare `404` even before the timer has fired. When the loop
//! ends it drops the socket first (new connections are refused by the
//! kernel), then cancels the connections still open.
//!
//! [`SetupListener::status`] is what `proxy status` shows: whether a session
//! is open, its address and its expiry, never the secret. Only the reply of
//! the call that opened it carries the URL, and the URL is never logged.
//!
//! Owner: bn-1wcr.

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::cx::ChildRegionSpec;
use asupersync::io::{AsyncRead, ReadBuf};
use asupersync::net::TcpListener;
use asupersync::runtime::RuntimeHandle;
use asupersync::signal::ShutdownController;
use asupersync::types::CancelReason;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use socket2::{Domain, Protocol, Socket, Type};
use teapot_core::listen_addr::{self, AddressClass, NotListenable};
use teapot_core::session::Secret;
use time::OffsetDateTime;

use crate::clock::SharedClock;
use crate::dispatch::MinterSlot;

use crate::relay::loop_guard::{Joined, OwnListeners};
use crate::setup_page::{self, DirectEnv, Intro};
use crate::stream::write_all;

/// Random bytes in a session's secret: 256 bits.
pub const SECRET_BYTES: usize = 32;
/// The longest request head read.
pub const MAX_HEAD: usize = 8 * 1024;
/// How long a client has to send its request head.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a reply may take to write.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections served at once; one more is closed unread.
pub const MAX_CONNECTIONS: usize = 16;
/// Time the open connections get once the listener closes.
const CLOSE_GRACE: Duration = Duration::from_secs(1);
/// The listen backlog.
const BACKLOG: u32 = 16;

/// Why no setup listener was opened.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// The engine runs under enforcement.
    #[error(
        "the engine runs under enforcement: playpen admits no inbound connection, so no setup listener is opened (nothing was bound)"
    )]
    Enforced,
    /// A session is open already.
    #[error("a setup listener is open already, on {addr}")]
    Running {
        /// Its address.
        addr: SocketAddr,
    },
    /// `0.0.0.0` or `::`: every interface, not one chosen address.
    #[error(
        "{0} is every address of this machine, not one; name the one address the device can reach"
    )]
    Unspecified(IpAddr),
    /// bn-2l728: the proxy listens on every address of the other IP family
    /// only, so the page has no proxy address to give a device that reaches
    /// it here.
    #[error(
        "the proxy listens on {proxy}, which {setup} cannot stand for: a device that opens the setup page there would get no address for its proxy; name an address of the proxy's IP family (nothing was bound)"
    )]
    OtherFamily {
        /// The proxy listener.
        proxy: SocketAddr,
        /// The address asked for.
        setup: IpAddr,
    },
    /// A multicast address cannot be listened on.
    #[error("{0} is a multicast address, not an address of this machine")]
    Multicast(IpAddr),
    /// The broadcast address reaches every host of a network.
    #[error("{0} is the broadcast address, not an address of this machine")]
    Broadcast(IpAddr),
    /// The port is taken.
    #[error("cannot listen on {0}: the address is in use")]
    InUse(SocketAddr),
    /// Any other bind failure (often: not an address of this machine).
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// No random secret could be made.
    #[error("the operating system gave no random bytes for the secret path")]
    Random,
    /// The secret could not be registered for masking, so it is not used.
    #[error("the secret path could not be registered for masking: {0}")]
    Mask(teapot_core::redact::literal::LiteralError),
    /// The engine runtime refused the accept loop.
    #[error("the engine could not start the setup listener: {0}")]
    Spawn(String),
}

/// What the engine gives the setup listener at start-up.
#[derive(Debug, Clone)]
pub struct SetupEnv {
    /// The engine runs under playpen, or `--enforce` was asked for.
    pub enforced: bool,
    /// The engine's clock.
    pub clock: SharedClock,
    /// The connections' minter: the root served is the current one.
    pub minter: Arc<MinterSlot>,
    /// The loop guard's listener set.
    pub listeners: OwnListeners,
    /// The proxy listener, for the page.
    pub proxy: SocketAddr,
}

/// One session to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenRequest {
    /// The address; port 0 takes a free one.
    pub addr: SocketAddr,
    /// How long it stays open.
    pub ttl: Duration,
}

/// An opened session, for the reply of the call that opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The URL with the secret path: a secret (bn-gg3q), put in a reply
    /// only by `Secret::issue_to_reply`.
    pub url: Secret,
    /// The bound address.
    pub addr: SocketAddr,
    /// When it closes by itself.
    pub expires_at: OffsetDateTime,
    /// The proxy address the page tells the device to use
    /// ([`device_proxy`]).
    pub proxy: SocketAddr,
}

/// The session as `proxy status` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// The bound address.
    pub addr: SocketAddr,
    /// When it closes by itself.
    pub expires_at: OffsetDateTime,
}

struct Session {
    id: u64,
    addr: SocketAddr,
    proxy: SocketAddr,
    url: Secret,
    expires_at: OffsetDateTime,
    deadline: Duration,
    stop: Arc<ShutdownController>,
    done: Arc<ShutdownController>,
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    next_id: u64,
}

/// The engine's setup listener: at most one session (module docs).
pub struct SetupListener {
    env: SetupEnv,
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for SetupListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the session's URL.
        f.debug_struct("SetupListener")
            .field("enforced", &self.env.enforced)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The one address a session may listen on: `addr` in canonical form (an
/// IPv4-mapped IPv6 address is its IPv4 address), with its port.
///
/// The one classifier of the address: `proxy setup` parses `--address` and
/// decides whether to ask for confirmation with it, and [`SetupListener::open`]
/// binds what it returns.
///
/// # Errors
///
/// [`SetupError::Unspecified`], [`SetupError::Multicast`] or
/// [`SetupError::Broadcast`] (`255.255.255.255`), whatever the spelling;
/// the error names the address as given.
pub const fn one_address(addr: SocketAddr) -> Result<SocketAddr, SetupError> {
    // bn-gwy8: the classifier is shared with `teapot oob serve`.
    match listen_addr::classify(addr) {
        Ok((_, AddressClass::Wildcard)) => Err(SetupError::Unspecified(addr.ip())),
        Ok((canonical, _)) => Ok(canonical),
        Err(NotListenable::Multicast(given)) => Err(SetupError::Multicast(given)),
        Err(NotListenable::Broadcast(given)) => Err(SetupError::Broadcast(given)),
    }
}

/// A listening socket on exactly `addr`; `IPV6_V6ONLY` for IPv6.
fn listen(addr: SocketAddr) -> Result<TcpListener, SetupError> {
    let fail = |source: io::Error| {
        if source.kind() == io::ErrorKind::AddrInUse {
            SetupError::InUse(addr)
        } else {
            SetupError::Bind { addr, source }
        }
    };
    let socket =
        Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).map_err(fail)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true).map_err(fail)?;
    }
    // As the proxy listener: a reopened session binds past connections of
    // the last one in TIME_WAIT; on Linux it never lets two sockets listen.
    socket.set_reuse_address(true).map_err(fail)?;
    socket.bind(&addr.into()).map_err(fail)?;
    socket
        .listen(i32::try_from(BACKLOG).unwrap_or(i32::MAX))
        .map_err(fail)?;
    socket.set_nonblocking(true).map_err(fail)?;
    TcpListener::from_std(socket.into()).map_err(fail)
}

/// The proxy address for a device that reached the setup listener on
/// `setup` (bn-2id7).
///
/// It is the proxy listener as bound, except that a proxy on every
/// interface is named by the setup address with the proxy's port: of the
/// two, that is the address the device is known to reach. `[::]` takes IPv4
/// too where the system makes such sockets `dual_stack`. `None` when the
/// proxy takes nothing at the setup address's family (bn-2l728).
#[must_use]
pub const fn device_proxy(
    proxy: SocketAddr,
    setup: SocketAddr,
    dual_stack: bool,
) -> Option<SocketAddr> {
    let ip = proxy.ip().to_canonical();
    if !ip.is_unspecified() {
        return Some(SocketAddr::new(ip, proxy.port()));
    }
    if ip.is_ipv4() == setup.ip().is_ipv4() || (ip.is_ipv6() && dual_stack) {
        return Some(SocketAddr::new(setup.ip(), proxy.port()));
    }
    None
}

/// Whether an IPv6 socket takes IPv4 too unless told otherwise, as the proxy
/// listener's is not.
fn dual_stack() -> bool {
    Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))
        .and_then(|socket| socket.only_v6())
        .is_ok_and(|only| !only)
}

/// The URL of a session: `http://ADDR:PORT/<secret>/`, IPv6 in brackets.
#[must_use]
pub fn url_of(addr: SocketAddr, secret: &str) -> String {
    format!("http://{addr}/{secret}/")
}

impl SetupListener {
    /// The engine's setup listener, with nothing open.
    #[must_use]
    pub fn new(env: SetupEnv) -> Self {
        Self {
            env,
            state: Arc::default(),
        }
    }

    /// True when every open is refused: the engine runs under enforcement.
    #[must_use]
    pub const fn under_enforcement(&self) -> bool {
        self.env.enforced
    }

    /// The open session, if any; `None` once its expiry has passed.
    #[must_use]
    pub fn status(&self) -> Option<Status> {
        let now = self.env.clock.monotonic();
        locked(&self.state)
            .session
            .as_ref()
            .filter(|s| now < s.deadline)
            .map(|s| Status {
                addr: s.addr,
                expires_at: s.expires_at,
            })
    }

    /// The open session as it was opened: its URL, address and expiry, read
    /// together under one lock; `None` once its expiry has passed. For a
    /// front end that shows the URL to the operator again (bn-2id7, `proxy
    /// qr`). Never put the URL in status, logs or audit rows.
    #[must_use]
    pub fn session(&self) -> Option<Opened> {
        let now = self.env.clock.monotonic();
        locked(&self.state)
            .session
            .as_ref()
            .filter(|s| now < s.deadline)
            .map(|s| Opened {
                url: s.url.clone(),
                addr: s.addr,
                expires_at: s.expires_at,
                proxy: s.proxy,
            })
    }

    /// Opens a session on `request.addr` and starts its accept loop on
    /// `runtime` (module docs). Under enforcement nothing is bound.
    ///
    /// # Errors
    ///
    /// [`SetupError`]: enforcement, a session already open, an address that
    /// is not one address of this machine, a bind failure, no randomness,
    /// or the runtime's refusal.
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the state stays locked over the bind and the spawn, so two opens cannot both bind"
    )]
    pub fn open(
        &self,
        runtime: &RuntimeHandle,
        request: OpenRequest,
    ) -> Result<Opened, SetupError> {
        // First, before anything else is looked at or made.
        if self.env.enforced {
            return Err(SetupError::Enforced);
        }
        let wanted = one_address(request.addr)?;
        let proxy = device_proxy(self.env.proxy, wanted, dual_stack()).ok_or_else(|| {
            SetupError::OtherFamily {
                proxy: self.env.proxy,
                setup: wanted.ip(),
            }
        })?;
        let mut state = locked(&self.state);
        let now = self.env.clock.monotonic();
        if let Some(open) = state.session.as_ref().filter(|s| now < s.deadline) {
            return Err(SetupError::Running { addr: open.addr });
        }
        let mut random = [0_u8; SECRET_BYTES];
        getrandom::fill(&mut random).map_err(|_| SetupError::Random)?;
        let secret = Secret::new(URL_SAFE_NO_PAD.encode(random));
        // Masked by every writer from before anyone can know it.
        teapot_core::redact::literal::register(secret.expose_secret().as_bytes())
            .map_err(SetupError::Mask)?;
        let listener = listen(wanted)?;
        let addr = listener.local_addr().map_err(|source| SetupError::Bind {
            addr: wanted,
            source,
        })?;
        let url = Secret::new(url_of(addr, secret.expose_secret()));
        let expires_at = self.env.clock.now_utc() + request.ttl;
        let deadline = now + request.ttl;
        let stop = Arc::new(ShutdownController::new());
        let done = Arc::new(ShutdownController::new());
        state.next_id += 1;
        let id = state.next_id;
        let serve = Serve {
            listener,
            secret,
            deadline,
            ttl: request.ttl,
            intro: Intro::Direct {
                closes_at: rfc3339(expires_at),
                proxy: proxy.to_string(),
                proxy_loopback: proxy.ip().is_loopback(),
            },
            env: self.env.clone(),
            joined: self.env.listeners.join(addr),
        };
        let (wait, finished) = (stop.subscribe(), Arc::clone(&done));
        let shared = Arc::clone(&self.state);
        runtime
            .try_spawn_with_cx(move |cx| async move {
                serve.run(&cx, wait).await;
                // Gone before anyone hears it is: the status says so first.
                let mut state = locked(&shared);
                if state.session.as_ref().is_some_and(|s| s.id == id) {
                    state.session = None;
                }
                drop(state);
                finished.shutdown();
            })
            .map_err(|e| SetupError::Spawn(format!("{e:?}")))?;
        tracing::info!(listener = %addr, %expires_at, "setup listener opened");
        state.session = Some(Session {
            id,
            addr,
            proxy,
            url: url.clone(),
            expires_at,
            deadline,
            stop,
            done,
        });
        Ok(Opened {
            url,
            addr,
            expires_at,
            proxy,
        })
    }

    /// Closes the open session and waits until its socket and connections
    /// are gone. Returns its address, or `None` when none was open.
    pub async fn close(&self) -> Option<SocketAddr> {
        let session = locked(&self.state).session.take()?;
        session.stop.shutdown();
        let mut done = session.done.subscribe();
        done.wait().await;
        tracing::info!(listener = %session.addr, "setup listener closed");
        Some(session.addr)
    }
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| at.unix_timestamp().to_string())
}

/// One session's accept loop.
struct Serve {
    listener: TcpListener,
    secret: Secret,
    deadline: Duration,
    ttl: Duration,
    intro: Intro,
    env: SetupEnv,
    joined: Joined,
}

impl Serve {
    async fn run(self, cx: &Cx, mut stop: asupersync::signal::ShutdownReceiver) {
        let Self {
            listener,
            secret,
            deadline,
            ttl,
            intro,
            env,
            joined,
        } = self;
        let conns = match cx.open_child_region(ChildRegionSpec::inherit()).await {
            Ok(region) => region,
            Err(e) => {
                tracing::warn!(error = %e, "the setup listener has no region; it closes");
                return;
            }
        };
        let shared = Arc::new(Conn {
            secret,
            deadline,
            intro,
            clock: env.clock.clone(),
            minter: Arc::clone(&env.minter),
        });
        let active = Arc::new(AtomicUsize::new(0));
        let mut stopped = pin!(async move { stop.wait().await });
        let mut expired = pin!(asupersync::time::sleep(cx.now(), ttl));
        loop {
            let accepted = poll_fn(|task| {
                if stopped.as_mut().poll(task).is_ready() || expired.as_mut().poll(task).is_ready()
                {
                    return Poll::Ready(None);
                }
                listener.poll_accept(task).map(Some)
            })
            .await;
            let stream = match accepted {
                None => break,
                Some(Ok((stream, _peer))) => stream,
                Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => break,
                Some(Err(e)) => {
                    // One failed accept loses that connection, not the loop.
                    tracing::debug!(error = %e, "setup listener accept failed");
                    if cx.is_cancel_requested() {
                        break;
                    }
                    continue;
                }
            };
            if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                active.fetch_sub(1, Ordering::AcqRel);
                drop(stream);
                continue;
            }
            let (conn, count) = (Arc::clone(&shared), Arc::clone(&active));
            let spawned = conns.cx().spawn(move |ccx| async move {
                let mut stream = stream;
                conn.answer(&ccx, &mut stream).await;
                count.fetch_sub(1, Ordering::AcqRel);
            });
            if spawned.is_err() {
                break;
            }
        }
        // Stop accepting first: a client is refused by the kernel from now.
        drop(listener);
        drop(joined);
        let _ = conns.cancel(CancelReason::user("setup listener closed"));
        let _ = conns.close_within(CLOSE_GRACE).await;
    }
}

/// What every connection of a session shares.
struct Conn {
    secret: Secret,
    deadline: Duration,
    intro: Intro,
    clock: SharedClock,
    minter: Arc<MinterSlot>,
}

impl Conn {
    async fn answer<S>(&self, cx: &Cx, stream: &mut S)
    where
        S: AsyncRead + asupersync::io::AsyncWrite + Unpin,
    {
        let head = asupersync::time::timeout(cx.now(), READ_TIMEOUT, read_head(stream)).await;
        let Ok(Some(head)) = head else {
            return;
        };
        let (method, target) = request_line(&head).unwrap_or((&[], &[]));
        let minter = self.minter.get();
        let answer = setup_page::direct(
            method,
            target,
            &DirectEnv {
                secret: self.secret.expose_secret(),
                live: self.clock.monotonic() < self.deadline,
                ca: minter
                    .as_deref()
                    .map(crate::ca::resolver::Minter::authority),
                intro: &self.intro,
            },
        );
        tracing::debug!(status = answer.status(), "setup listener reply");
        let bytes = answer.to_bytes();
        let _ = asupersync::time::timeout(cx.now(), WRITE_TIMEOUT, write_all(stream, &bytes)).await;
    }
}

/// Reads the request head: at most [`MAX_HEAD`] bytes in all, never more.
/// `Some` with the head through its `CRLF CRLF` when that ends within them
/// (anything read after it is dropped unlooked-at); `None` at end of stream,
/// on a read error, or when the first [`MAX_HEAD`] bytes hold no end.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut head = vec![0_u8; MAX_HEAD];
    let mut len = 0;
    while len < MAX_HEAD {
        let n = poll_fn(|task| {
            let mut buf = ReadBuf::new(&mut head[len..]);
            match Pin::new(&mut *stream).poll_read(task, &mut buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .ok()?;
        if n == 0 {
            return None;
        }
        // The end may straddle the last read: look from 3 bytes before it.
        let from = len.saturating_sub(3);
        len += n;
        if let Some(at) = head[from..len].windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(from + at + 4);
            return Some(head);
        }
    }
    None
}

/// `METHOD SP TARGET SP HTTP/1.x` of `head`; `None` for anything else.
fn request_line(head: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = head.windows(2).position(|w| w == b"\r\n")?;
    let mut parts = head[..end].split(|b| *b == b' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !matches!(version, b"HTTP/1.1" | b"HTTP/1.0") {
        return None;
    }
    Some((method, target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_line_has_three_parts_and_an_http1_version() {
        assert_eq!(
            request_line(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some((&b"GET"[..], &b"/a"[..]))
        );
        assert_eq!(request_line(b"GET /a HTTP/2\r\n\r\n"), None);
        assert_eq!(request_line(b"GET /a\r\n\r\n"), None);
        assert_eq!(request_line(b"GET  /a HTTP/1.1\r\n\r\n"), None);
        assert_eq!(request_line(b"GET /a HTTP/1.1 x\r\n\r\n"), None);
    }

    /// A stream that gives its pieces one read at a time, and counts the
    /// bytes taken from it.
    struct Pieces {
        pieces: std::collections::VecDeque<Vec<u8>>,
        taken: usize,
    }

    impl Pieces {
        fn new(pieces: &[&[u8]]) -> Self {
            Self {
                pieces: pieces.iter().map(|p| p.to_vec()).collect(),
                taken: 0,
            }
        }
    }

    impl AsyncRead for Pieces {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(mut piece) = self.pieces.pop_front() else {
                return Poll::Ready(Ok(()));
            };
            let n = piece.len().min(buf.remaining());
            buf.put_slice(&piece[..n]);
            self.taken += n;
            if n < piece.len() {
                self.pieces.push_front(piece.split_off(n));
            }
            Poll::Ready(Ok(()))
        }
    }

    fn head_of(stream: &mut Pieces) -> Option<Vec<u8>> {
        let mut future = pin!(read_head(stream));
        let mut task = std::task::Context::from_waker(std::task::Waker::noop());
        match future.as_mut().poll(&mut task) {
            Poll::Ready(head) => head,
            Poll::Pending => panic!("a stream that is always ready never waits"),
        }
    }

    /// `GET /s/ HTTP/1.1`, one `X-Pad` header, the end: `total` bytes.
    fn padded_head(total: usize) -> Vec<u8> {
        let start = b"GET /s/ HTTP/1.1\r\nX-Pad: ";
        let end = b"\r\n\r\n";
        let mut head = start.to_vec();
        head.resize(total - end.len(), b'A');
        head.extend_from_slice(end);
        assert_eq!(head.len(), total);
        head
    }

    #[test]
    fn a_head_ending_at_the_cap_is_read_and_one_byte_past_it_is_not() {
        let at_cap = padded_head(MAX_HEAD);
        let mut stream = Pieces::new(&[&at_cap]);
        assert_eq!(head_of(&mut stream).as_deref(), Some(&at_cap[..]));

        // The reviewer's head: its end is byte 8193. The 8192 bytes read
        // hold no end, and the last byte is never read.
        let past = padded_head(MAX_HEAD + 1);
        let mut stream = Pieces::new(&[&past]);
        assert_eq!(head_of(&mut stream), None);
        assert_eq!(stream.taken, MAX_HEAD);

        // In small reads too: never more than the cap in all.
        let chunks: Vec<&[u8]> = past.chunks(1000).collect();
        let mut stream = Pieces::new(&chunks);
        assert_eq!(head_of(&mut stream), None);
        assert_eq!(stream.taken, MAX_HEAD);

        // No end at all.
        let endless = vec![b'A'; 3 * MAX_HEAD];
        let mut stream = Pieces::new(&[&endless]);
        assert_eq!(head_of(&mut stream), None);
        assert_eq!(stream.taken, MAX_HEAD);
    }

    #[test]
    fn an_end_split_across_reads_is_found() {
        let head = b"GET /s/ HTTP/1.1\r\nHost: x\r\n\r\n";
        for cut in 1..4 {
            let at = head.len() - cut;
            let mut stream = Pieces::new(&[&head[..at], &head[at..]]);
            assert_eq!(
                head_of(&mut stream).as_deref(),
                Some(&head[..]),
                "cut {cut}"
            );
        }
        let bytes: Vec<&[u8]> = head.chunks(1).collect();
        let mut stream = Pieces::new(&bytes);
        assert_eq!(head_of(&mut stream).as_deref(), Some(&head[..]));
    }

    #[test]
    fn nothing_after_the_head_is_kept_or_read() {
        let head = b"POST /s/ HTTP/1.1\r\nContent-Length: 9\r\n\r\n";
        // Body bytes in the read that ends the head are dropped.
        let mut one = head.to_vec();
        one.extend_from_slice(b"BODYBYTES");
        let mut stream = Pieces::new(&[&one]);
        assert_eq!(head_of(&mut stream).as_deref(), Some(&head[..]));
        // A later piece is never read.
        let mut stream = Pieces::new(&[head, b"BODYBYTES"]);
        assert_eq!(head_of(&mut stream).as_deref(), Some(&head[..]));
        assert_eq!(stream.taken, head.len());
        assert_eq!(stream.pieces.len(), 1);
    }

    #[test]
    fn one_address_is_canonical_and_never_a_wildcard() {
        let one = |t: &str| one_address(t.parse().expect(t));
        // Every spelling of every interface, mapped forms included.
        for wildcard in [
            "0.0.0.0:8090",
            "[::]:8090",
            "[::ffff:0.0.0.0]:8090",
            "[::ffff:0:0]:0",
        ] {
            assert!(
                matches!(one(wildcard), Err(SetupError::Unspecified(_))),
                "{wildcard}"
            );
        }
        for multicast in ["224.0.0.1:80", "[ff02::1]:80", "[::ffff:224.0.0.1]:80"] {
            assert!(
                matches!(one(multicast), Err(SetupError::Multicast(_))),
                "{multicast}"
            );
        }
        for broadcast in ["255.255.255.255:80", "[::ffff:255.255.255.255]:80"] {
            assert!(
                matches!(one(broadcast), Err(SetupError::Broadcast(_))),
                "{broadcast}"
            );
        }
        // A mapped address is its IPv4 address: mapped loopback is loopback.
        let mapped = one("[::ffff:127.0.0.1]:8090").expect("mapped loopback");
        assert_eq!(mapped.to_string(), "127.0.0.1:8090");
        assert!(mapped.ip().is_loopback());
        assert_eq!(
            crate::listener::Exposure::of("::ffff:127.0.0.1".parse().expect("ip")),
            crate::listener::Exposure::Loopback
        );
        assert_eq!(
            crate::listener::Exposure::of("::ffff:0.0.0.0".parse().expect("ip")),
            crate::listener::Exposure::AllInterfaces
        );
        assert_eq!(
            one("[::ffff:10.0.0.2]:0").expect("mapped").to_string(),
            "10.0.0.2:0"
        );
        assert_eq!(one("[fd00::2]:80").expect("v6").to_string(), "[fd00::2]:80");
    }

    #[test]
    fn an_ipv6_setup_socket_never_takes_ipv4() {
        // `listen` on the IPv6 wildcard ([`one_address`] never asks for it):
        // dual-stack by Linux's default, so without IPV6_V6ONLY an IPv4
        // client would reach it.
        //
        // First the option itself, read from the socket the product made.
        // A missing option fails here with its own message.
        let probe = listen("[::]:0".parse().expect("addr")).expect("bind [::]");
        assert!(
            socket2::SockRef::from(&probe)
                .only_v6()
                .expect("IPV6_V6ONLY"),
            "an IPv6 setup socket is dual-stack"
        );
        drop(probe);

        // Then what a client sees. The test holds the IPv4 side of the port
        // first (`beside`), so nothing else answers at 127.0.0.1:port: the
        // IPv4 client must reach the test's own listener, and the IPv6 one
        // the setup socket. A dual-stack socket could not bind the port at
        // all while the IPv4 listener holds it.
        let (v4_side, setup) = teapot_test_support::pair::beside(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            |port| {
                listen(SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    port,
                ))
            },
            |e| matches!(e, SetupError::InUse(_)),
        );
        let port = setup.local_addr().expect("addr").port();
        let v4 = std::net::TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_secs(2),
        )
        .expect("the test's own IPv4 listener takes the connection");
        let (_, from) = v4_side.accept().expect("the IPv4 listener got the client");
        assert_eq!(from, v4.local_addr().expect("client addr"));
        let v6 = std::net::TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port),
            Duration::from_secs(2),
        );
        assert!(v6.is_ok(), "the IPv6 client is served: {v6:?}");
    }

    #[test]
    fn the_device_proxy_is_the_bound_proxy_unless_it_is_every_interface() {
        let on = |proxy: &str, setup: &str, dual_stack: bool| {
            let (proxy, setup) = (proxy.parse().expect("proxy"), setup.parse().expect("setup"));
            device_proxy(proxy, setup, dual_stack).map(|at| at.to_string())
        };
        let at = |proxy: &str, setup: &str| on(proxy, setup, true).expect("an address");
        assert_eq!(at("10.0.0.2:8080", "10.0.0.2:41234"), "10.0.0.2:8080");
        assert_eq!(at("127.0.0.1:8080", "10.0.0.2:41234"), "127.0.0.1:8080");
        assert_eq!(at("[::ffff:10.0.0.3]:8080", "10.0.0.2:1"), "10.0.0.3:8080");
        // Every interface: the address the device reached, the proxy's port.
        assert_eq!(at("0.0.0.0:8080", "10.0.0.2:41234"), "10.0.0.2:8080");
        assert_eq!(at("[::]:8080", "[fd77::1]:41234"), "[fd77::1]:8080");
        // bn-2l728: `[::]` takes IPv4 too, unless the system says otherwise;
        // `0.0.0.0` never takes IPv6. An unspecified address is never named.
        assert_eq!(at("[::]:8080", "10.0.0.2:41234"), "10.0.0.2:8080");
        assert_eq!(on("[::]:8080", "10.0.0.2:41234", false), None);
        for dual_stack in [true, false] {
            assert_eq!(on("0.0.0.0:8080", "[fd77::1]:41234", dual_stack), None);
        }
    }

    #[test]
    fn urls_bracket_ipv6() {
        let v6: SocketAddr = "[fd77::1]:8090".parse().expect("addr");
        assert_eq!(url_of(v6, "abc"), "http://[fd77::1]:8090/abc/");
        let v4: SocketAddr = "10.0.0.2:80".parse().expect("addr");
        assert_eq!(url_of(v4, "abc"), "http://10.0.0.2:80/abc/");
    }
}
