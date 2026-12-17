//! The testbed over real loopback sockets, for process and interop tests.
//!
//! [`Testbed::start`] starts an asupersync runtime on its own thread, binds a
//! plain and a TLS listener on `127.0.0.1` with ephemeral ports, and returns once
//! both are listening. [`Testbed::shutdown`] (or dropping the value) cancels the
//! accept loops and every open connection, then joins the runtime's threads, so
//! no listener and no thread is left behind.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::net::TcpListener;
use asupersync::runtime::{RuntimeBuilder, TaskHandle};
use rustls_pki_types::CertificateDer;

use super::{BindError, Recorder, check_bind, serve};
use crate::tls::{self, KeyAlg, TestbedTls, TlsError};

/// How many times a testbed on ephemeral ports is started again when
/// `[::1]` holds one of its ports.
const HOLD_TRIES: usize = 64;

/// `EAFNOSUPPORT` on Linux: no IPv6 at all.
const EAFNOSUPPORT: i32 = 97;

/// Holds `[::1]:port` for each port: bound, not listening, so nobody else can
/// listen there and a connect is refused. On a host with no IPv6 loopback
/// nothing can answer at `::1`, and nothing is held.
fn hold_v6(ports: &[u16]) -> std::io::Result<Vec<socket2::Socket>> {
    use socket2::{Domain, Socket, Type};
    let no_ipv6 = |e: &std::io::Error| {
        e.kind() == std::io::ErrorKind::AddrNotAvailable || e.raw_os_error() == Some(EAFNOSUPPORT)
    };
    let mut held = Vec::with_capacity(ports.len());
    for &port in ports {
        let socket = match Socket::new(Domain::IPV6, Type::STREAM, None) {
            Ok(socket) => socket,
            Err(e) if no_ipv6(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        // No `SO_REUSEADDR`: a socket that sets it (std's `TcpListener::bind`)
        // could otherwise bind the same address and listen.
        match socket.bind(&SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port).into()) {
            Ok(()) => held.push(socket),
            Err(e) if no_ipv6(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        }
    }
    Ok(held)
}

/// The `127.0.0.1` ports whose `[::1]` side the testbed holds. A port is left
/// out only when the testbed's own `::1` listener is at that number and speaks
/// the same service (plain or TLS): a client that dials `localhost:P` then
/// reaches an answer of the same kind at either address. A `::1` listener of
/// the other service at that number is no cover (an HTTP dial would meet TLS),
/// so the port stays in the list, the bind finds it taken, and the testbed is
/// started again on other ports.
fn v4_ports_to_hold(listeners: &[Listener]) -> Vec<u16> {
    listeners
        .iter()
        .filter(|l| l.addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        .filter(|l| {
            !listeners.iter().any(|own| {
                own.addr.ip() == IpAddr::V6(Ipv6Addr::LOCALHOST)
                    && own.addr.port() == l.addr.port()
                    && own.tls == l.tls
            })
        })
        .map(|l| l.addr.port())
        .collect()
}

/// What to start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Loopback addresses to listen on; each gets a plain and a TLS listener.
    pub ips: Vec<IpAddr>,
    /// Plain HTTP port (0 picks a free one per address).
    pub port: u16,
    /// HTTPS port (0 picks a free one per address).
    pub tls_port: u16,
    /// Key algorithm of the test CA and leaf.
    pub key_alg: KeyAlg,
    /// Runtime worker threads.
    pub workers: usize,
    /// The TLS listeners offer `h2` before `http/1.1` (ALPN). A client that
    /// selects `h2` reaches the testbed's HTTP/2 interop peer; other clients
    /// continue to use the HTTP/1 endpoint router.
    pub offer_h2: bool,
    /// Hold `[::1]` at the port of every `127.0.0.1` listener, for as long as
    /// the testbed lives (bn-yi2fj). `localhost` resolves to `::1` first on a
    /// normal Linux host, and another process listening at `[::1]:P` would
    /// answer a client that dials the testbed by that name. The hold is a
    /// socket bound and not listening: a connect to it is refused, and the
    /// client goes on to `127.0.0.1`. A port where the testbed's own `::1`
    /// listener already is needs no hold.
    pub hold_v6: bool,
}

impl Default for Options {
    /// `127.0.0.1`, ephemeral ports, ECDSA P-256 (what browsers accept), two workers.
    fn default() -> Self {
        Self {
            ips: vec![super::LOOPBACKS[0]],
            port: 0,
            tls_port: 0,
            key_alg: KeyAlg::default(),
            workers: 2,
            offer_h2: false,
            hold_v6: true,
        }
    }
}

/// One listening socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listener {
    /// Where it listens.
    pub addr: SocketAddr,
    /// It speaks TLS.
    pub tls: bool,
}

/// Why the testbed did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// A requested address is not loopback.
    #[error(transparent)]
    Bind(#[from] BindError),
    /// The certificate could not be made.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// The runtime, a listener or the server thread failed.
    #[error("{what}: {source}")]
    Io {
        /// What was being done.
        what: &'static str,
        /// The failure.
        source: std::io::Error,
    },
    /// The server thread ended before it reported its listeners.
    #[error("the testbed thread ended during start-up")]
    ThreadDied,
}

impl StartError {
    /// True when a listener could not bind because something holds the
    /// address: a port asked for by number, taken.
    #[must_use]
    pub fn is_addr_in_use(&self) -> bool {
        matches!(self, Self::Io { what: "bind", source }
            if source.kind() == std::io::ErrorKind::AddrInUse)
    }
}

/// A running testbed on loopback. Dropping it shuts it down.
pub struct Testbed {
    listeners: Vec<Listener>,
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    recorder: Recorder,
    thread_prefix: String,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    /// `[::1]` at each `127.0.0.1` listener's port, held while the testbed
    /// lives ([`Options::hold_v6`]).
    #[allow(dead_code, reason = "held, never read: dropping it frees the ports")]
    v6_holds: Vec<socket2::Socket>,
}

impl std::fmt::Debug for Testbed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Testbed")
            .field("listeners", &self.listeners)
            .field("thread_prefix", &self.thread_prefix)
            .finish_non_exhaustive()
    }
}

/// Distinguishes the threads of testbeds started in one process.
static INSTANCE: AtomicU32 = AtomicU32::new(0);

type Ready = Result<Vec<Listener>, StartError>;

impl Testbed {
    /// Start with [`Options::default`]: `127.0.0.1`, one plain and one TLS
    /// listener on ephemeral ports.
    ///
    /// # Errors
    /// See [`StartError`].
    pub fn start() -> Result<Self, StartError> {
        Self::start_with(Options::default())
    }

    /// Start with the plain HTTP listener on `port` of `127.0.0.1` (the TLS
    /// listener on an ephemeral one). For a lab that holds the number at
    /// another address first (`teapot_test_support::pair::beside`): it gets
    /// [`StartError::is_addr_in_use`] when something holds the number here.
    ///
    /// # Errors
    /// See [`StartError`].
    pub fn start_on_port(port: u16) -> Result<Self, StartError> {
        Self::start_with(Options {
            port,
            ..Options::default()
        })
    }

    /// Start with `options`. Every address is checked to be loopback before
    /// anything is bound.
    ///
    /// # Errors
    /// See [`StartError`].
    #[allow(
        clippy::needless_pass_by_value,
        reason = "every caller passes the options by value; each start gets its own copy"
    )]
    pub fn start_with(options: Options) -> Result<Self, StartError> {
        // Ephemeral ports: when `[::1]` already holds one, start again on
        // others. A port asked for by number is the caller's to retry
        // ([`StartError::is_addr_in_use`]).
        let retry = options.port == 0 && options.tls_port == 0;
        for _ in 0..HOLD_TRIES {
            match Self::start_unheld(options.clone()).and_then(|t| t.holding_v6(&options)) {
                Err(e) if retry && e.is_addr_in_use() => {}
                done => return done,
            }
        }
        Err(StartError::Io {
            what: "bind",
            source: std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "no testbed port was free at [::1] too",
            ),
        })
    }

    /// Holds `[::1]` at the port of each `127.0.0.1` listener
    /// ([`Options::hold_v6`]), except where the testbed's own `::1` listener
    /// serves the same service at that port ([`v4_ports_to_hold`]). When
    /// something else holds one, the testbed is stopped and the error is the
    /// "in use" of the bind.
    fn holding_v6(mut self, options: &Options) -> Result<Self, StartError> {
        if !options.hold_v6 {
            return Ok(self);
        }
        match hold_v6(&v4_ports_to_hold(&self.listeners)) {
            Ok(held) => {
                self.v6_holds = held;
                Ok(self)
            }
            Err(source) => Err(StartError::Io {
                what: "bind",
                source,
            }),
        }
    }

    fn start_unheld(options: Options) -> Result<Self, StartError> {
        for ip in &options.ips {
            check_bind(*ip)?;
        }
        let TestbedTls {
            acceptor,
            ca_der,
            ca_pem,
            ..
        } = if options.offer_h2 {
            tls::mint_offering(options.key_alg, &[tls::H2, tls::HTTP1])?
        } else {
            tls::mint(options.key_alg)?
        };
        let recorder = Recorder::new();
        // Thread names are at most 15 bytes on Linux; "tb12345-" leaves room for
        // the runtime's worker suffix.
        let thread_prefix = format!("tb{}-", INSTANCE.fetch_add(1, Ordering::Relaxed) % 100_000);
        let (ready_tx, ready_rx) = mpsc::channel::<Ready>();
        let (stop, stop_rx) = oneshot::channel::<()>();

        let rec = recorder.clone();
        let prefix = thread_prefix.clone();
        let thread = std::thread::Builder::new()
            .name(format!("{thread_prefix}main"))
            .spawn(move || {
                let runtime = match RuntimeBuilder::new()
                    .worker_threads(options.workers.max(1))
                    .thread_name_prefix(prefix)
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(StartError::Io {
                            what: "runtime",
                            source: std::io::Error::other(e.to_string()),
                        }));
                        return;
                    }
                };
                runtime.block_on(run(options, acceptor, rec, ready_tx, stop_rx));
                drop(runtime);
            })
            .map_err(|source| StartError::Io {
                what: "server thread",
                source,
            })?;

        match ready_rx.recv() {
            Ok(Ok(listeners)) => Ok(Self {
                listeners,
                ca_der,
                ca_pem,
                recorder,
                thread_prefix,
                stop: Some(stop),
                thread: Some(thread),
                v6_holds: Vec::new(),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err(StartError::ThreadDied)
            }
        }
    }

    /// Every listener, plain and TLS for each address, in the order bound.
    #[must_use]
    pub fn listeners(&self) -> &[Listener] {
        &self.listeners
    }

    /// The first plain HTTP listener.
    ///
    /// # Panics
    /// Never: start-up binds at least one plain listener or fails.
    #[must_use]
    pub fn http_addr(&self) -> SocketAddr {
        self.first(false)
    }

    /// The first TLS listener.
    ///
    /// # Panics
    /// Never: start-up binds at least one TLS listener or fails.
    #[must_use]
    pub fn https_addr(&self) -> SocketAddr {
        self.first(true)
    }

    fn first(&self, tls: bool) -> SocketAddr {
        self.listeners
            .iter()
            .find(|l| l.tls == tls)
            .map_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)), |l| l.addr)
    }

    /// The test CA certificate (DER) that clients must trust for HTTPS.
    #[must_use]
    pub const fn ca_der(&self) -> &CertificateDer<'static> {
        &self.ca_der
    }

    /// The test CA certificate as PEM.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// What every listener has received so far.
    #[must_use]
    pub const fn recorder(&self) -> &Recorder {
        &self.recorder
    }

    /// The name prefix of every thread this testbed started (its main thread and
    /// the runtime's workers), so a test can check that none is left.
    #[must_use]
    pub fn thread_prefix(&self) -> &str {
        &self.thread_prefix
    }

    /// Block until the testbed stops by itself, which it only does if every
    /// listener fails. The binary uses this to run until it is killed.
    pub fn wait(mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Stop accepting, cancel every open connection, and join the server thread
    /// and the runtime's workers.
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
    }
}

impl Drop for Testbed {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// The root task: bind, report, serve until told to stop, then cancel and join.
async fn run(
    options: Options,
    acceptor: asupersync::tls::TlsAcceptor,
    recorder: Recorder,
    ready: mpsc::Sender<Ready>,
    mut stop: oneshot::Receiver<()>,
) {
    let Some(cx) = Cx::current() else {
        let _ = ready.send(Err(StartError::ThreadDied));
        return;
    };
    let mut bound = Vec::new();
    for ip in &options.ips {
        for (port, tls) in [(options.port, false), (options.tls_port, true)] {
            let addr = SocketAddr::new(*ip, port);
            let listener = match TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(source) => {
                    let _ = ready.send(Err(StartError::Io {
                        what: "bind",
                        source,
                    }));
                    return;
                }
            };
            match listener.local_addr() {
                Ok(addr) => bound.push((listener, Listener { addr, tls })),
                Err(source) => {
                    let _ = ready.send(Err(StartError::Io {
                        what: "local address",
                        source,
                    }));
                    return;
                }
            }
        }
    }
    let listeners: Vec<Listener> = bound.iter().map(|(_, l)| *l).collect();
    let mut tasks: Vec<TaskHandle<()>> = Vec::new();
    for (listener, info) in bound {
        let tls = info.tls.then(|| acceptor.clone());
        let recorder = recorder.clone();
        match cx.spawn(move |cx| serve(cx, listener, tls, recorder)) {
            Ok(task) => tasks.push(task),
            Err(e) => {
                let _ = ready.send(Err(StartError::Io {
                    what: "spawn",
                    source: std::io::Error::other(e.to_string()),
                }));
                abort_and_join(&cx, tasks).await;
                return;
            }
        }
    }
    if ready.send(Ok(listeners)).is_err() {
        abort_and_join(&cx, tasks).await;
        return;
    }
    // A stop message, or the Testbed value gone without one.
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

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
    use teapot_test_support::facility::{Facility, has};

    use super::*;

    /// bn-yi2fj: while the testbed lives, `[::1]` at each of its `127.0.0.1`
    /// ports (plain and TLS) cannot be bound by another socket, and a connect
    /// there is refused; after it is dropped, the ports are free again. A port
    /// another process takes in that gap is not the testbed's: the round is
    /// tried again.
    #[test]
    fn a_testbed_holds_ipv6_localhost_for_its_life() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        for _ in 0..16 {
            let testbed = Testbed::start().expect("testbed");
            let ports: Vec<u16> = testbed.listeners().iter().map(|l| l.addr.port()).collect();
            assert_eq!(ports.len(), 2, "a plain and a TLS listener");
            for &port in &ports {
                let err = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).expect_err("held");
                assert_eq!(err.kind(), ErrorKind::AddrInUse, "[::1]:{port}: {err}");
                let err = TcpStream::connect((Ipv6Addr::LOCALHOST, port)).expect_err("refused");
                assert_eq!(
                    err.kind(),
                    ErrorKind::ConnectionRefused,
                    "[::1]:{port}: {err}"
                );
            }
            drop(testbed);
            let freed: Vec<_> = ports
                .iter()
                .map(|&port| TcpListener::bind((Ipv6Addr::LOCALHOST, port)))
                .collect();
            if freed.iter().all(Result::is_ok) {
                return; // skip-guard: every port is free again: the test passed
            }
            for e in freed.iter().filter_map(|r| r.as_ref().err()) {
                assert_eq!(e.kind(), ErrorKind::AddrInUse, "{e}");
            }
        }
        panic!("every round lost its port at [::1] to another process after the drop");
    }

    /// A port asked for by number that `[::1]` holds is the caller's error, as
    /// "address in use": `pair::beside` takes another number.
    #[test]
    fn a_port_asked_for_that_ipv6_localhost_holds_is_in_use() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        let blocker = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("a [::1] listener");
        let port = blocker.local_addr().expect("addr").port();
        let err = Testbed::start_on_port(port).expect_err("the number is taken at [::1]");
        assert!(err.is_addr_in_use(), "{err}");
    }

    /// bn-yi2fj, review th-1kdnny: a testbed on both loopback addresses has
    /// its own `[::1]` listeners on other ports. Each `127.0.0.1` port is
    /// still held at `[::1]`, or another process could listen there and
    /// answer a client that dials the testbed as `localhost`.
    #[test]
    fn a_testbed_on_both_addresses_holds_ipv6_localhost_at_each_ipv4_port() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        let testbed = Testbed::start_with(Options {
            ips: vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
            ..Options::default()
        })
        .expect("testbed");
        let at = |ip: IpAddr| -> Vec<u16> {
            testbed
                .listeners()
                .iter()
                .filter(|l| l.addr.ip() == ip)
                .map(|l| l.addr.port())
                .collect()
        };
        let v4 = at(Ipv4Addr::LOCALHOST.into());
        let v6 = at(Ipv6Addr::LOCALHOST.into());
        assert_eq!(
            (v4.len(), v6.len()),
            (2, 2),
            "plain and TLS at each address"
        );
        for port in v4 {
            let err = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).expect_err("held");
            assert_eq!(err.kind(), ErrorKind::AddrInUse, "[::1]:{port}: {err}");
            if v6.contains(&port) {
                // The testbed's own `::1` listener of the same service is at
                // this number (a collision of the two ephemeral ports): it
                // answers, nothing is held beside it.
                continue;
            }
            let err = TcpStream::connect((Ipv6Addr::LOCALHOST, port)).expect_err("refused");
            assert_eq!(
                err.kind(),
                ErrorKind::ConnectionRefused,
                "[::1]:{port}: {err}"
            );
        }
    }

    /// bn-20osu, review th-2rnl41: the own-`::1` exception compares the
    /// service too. An own `::1` listener of the other service at the same
    /// number covers nothing, so the port is still held (and the bind finds it
    /// taken, which starts the testbed again).
    #[test]
    fn an_own_ipv6_listener_excuses_a_port_only_for_the_same_service() {
        let v4 = |port, tls| Listener {
            addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
            tls,
        };
        let v6 = |port, tls| Listener {
            addr: SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port),
            tls,
        };
        // No own `::1` listener: every `127.0.0.1` port is held.
        assert_eq!(
            v4_ports_to_hold(&[v4(10, false), v4(11, true)]),
            vec![10, 11]
        );
        // Same number and service at `::1`: excused.
        assert_eq!(
            v4_ports_to_hold(&[v4(10, false), v4(11, true), v6(10, false), v6(11, true)]),
            Vec::<u16>::new()
        );
        // Same number, other service: HTTP at `127.0.0.1:10` is not covered by
        // TLS at `[::1]:10`, and the reverse.
        assert_eq!(
            v4_ports_to_hold(&[v4(10, false), v4(11, true), v6(10, true), v6(11, false)]),
            vec![10, 11]
        );
        // A `::1` listener at another number covers nothing.
        assert_eq!(v4_ports_to_hold(&[v4(10, false), v6(12, false)]), vec![10]);
    }

    /// The shipped binary's option set holds nothing.
    #[test]
    fn a_testbed_without_the_hold_leaves_ipv6_localhost_free() {
        if !has(Facility::Ipv6Loopback) {
            return;
        }
        let testbed = Testbed::start_with(Options {
            hold_v6: false,
            ..Options::default()
        })
        .expect("testbed");
        assert!(testbed.v6_holds.is_empty(), "nothing is held");
    }
}
