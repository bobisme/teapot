//! The testbed over real loopback sockets, for process and interop tests.
//!
//! [`Testbed::start`] starts an asupersync runtime on its own thread, binds a
//! plain and a TLS listener on `127.0.0.1` with ephemeral ports, and returns once
//! both are listening. [`Testbed::shutdown`] (or dropping the value) cancels the
//! accept loops and every open connection, then joins the runtime's threads, so
//! no listener and no thread is left behind.

use std::net::{IpAddr, SocketAddr};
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
    pub fn start_with(options: Options) -> Result<Self, StartError> {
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
