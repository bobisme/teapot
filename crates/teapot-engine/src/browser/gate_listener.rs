//! A browser's proxy listener whose kernel socket follows its sandbox gate
//! (bn-3a3c, review cr-11s8az th-1l6xsm).
//!
//! The gate's generation is taken when a connection is accepted
//! (`listener::serve_with_drain`). A socket the kernel completed while the
//! gate was closed could wait in the backlog and be accepted after the gate
//! opened, with a ticket of the new generation. So the kernel must not
//! complete a handshake while the gate is closed:
//!
//! - [`GatedListener::reserve`] binds the port but does not `listen()`: a
//!   connection to it is refused (`ECONNREFUSED`). The browser was told
//!   this port (`--proxy-server`); it needs no proxy for `about:blank`.
//! - The gate's open ([`Activation::activate`]) listens, after the new
//!   generation is the gate's; the accept loop then accepts.
//! - The gate's close ([`Activation::deactivate`]) first binds a fresh
//!   not-listening socket to the same address, then closes the listening
//!   one, which resets every connection still in its backlog. The port the
//!   browser was told stays the same and is never free in between.
//!
//! The sockets use `SO_REUSEPORT`, not `SO_REUSEADDR`: that lets the next
//! reservation share the port with the listening socket, its accepted
//! connections and their `TIME_WAIT`s, while the kernel refuses the port to
//! any socket without `SO_REUSEPORT` and to any other user. (`SO_REUSEADDR`
//! would let any user bind, and then listen on, a port that is bound but not
//! listening.) If the port cannot be kept or listened on, the listener stays
//! closed (it fails closed) and logs why.
//!
//! Connections already accepted are ended by their tickets
//! (`browser::gate`).

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use asupersync::net::TcpListener;
use asupersync::net::TcpStream;
use asupersync::net::tcp::TcpListenerApi;
use socket2::{Domain, Protocol, Socket, Type};

use super::gate::{Activation, SandboxGate};

enum Slot {
    /// Bound, not listening.
    Reserved(Socket),
    /// Listening.
    Listening(TcpListener),
    /// The port could not be kept or listened on.
    Lost,
}

struct Shared {
    addr: SocketAddr,
    backlog: u32,
    slot: Mutex<Slot>,
    /// The accept loop, parked while the port is not listening.
    waker: Mutex<Option<Waker>>,
}

/// A browser's listener (module docs). Cheap to clone; clones share it.
#[derive(Clone)]
pub struct GatedListener(Arc<Shared>);

impl std::fmt::Debug for GatedListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatedListener")
            .field("addr", &self.0.addr)
            .field("listening", &self.is_listening())
            .finish()
    }
}

fn reserve_socket(addr: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_port(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

impl GatedListener {
    /// Binds `address` on a free port without listening, and lets `gate`
    /// switch it: it listens while the gate is open.
    ///
    /// # Errors
    ///
    /// The socket cannot be made or bound.
    pub fn reserve(address: IpAddr, backlog: u32, gate: &SandboxGate) -> io::Result<Self> {
        let socket = reserve_socket(SocketAddr::new(address, 0))?;
        let addr = socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| io::Error::other("the reserved socket has no IP address"))?;
        let shared = Arc::new(Shared {
            addr,
            backlog,
            slot: Mutex::new(Slot::Reserved(socket)),
            waker: Mutex::new(None),
        });
        let weak = Arc::downgrade(&shared);
        gate.attach(weak);
        Ok(Self(shared))
    }

    /// The reserved address: the same while the listener lives.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.0.addr
    }

    /// Whether the kernel socket listens now.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        matches!(*self.0.lock(), Slot::Listening(_))
    }
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wake(&self) {
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn listen(&self, socket: Socket) -> io::Result<TcpListener> {
        socket.listen(i32::try_from(self.backlog).unwrap_or(i32::MAX))?;
        TcpListener::from_std(socket.into())
    }
}

impl Activation for Shared {
    fn activate(&self) {
        let mut slot = self.lock();
        let next = match std::mem::replace(&mut *slot, Slot::Lost) {
            Slot::Reserved(socket) => match self.listen(socket) {
                Ok(listener) => Slot::Listening(listener),
                Err(e) => {
                    tracing::error!(listener = %self.addr, %e, "browser listener cannot listen; it stays closed");
                    Slot::Lost
                }
            },
            other => other,
        };
        *slot = next;
        drop(slot);
        self.wake();
    }

    fn deactivate(&self) {
        let mut slot = self.lock();
        // Already not listening (reserved, or lost): nothing to stop.
        if matches!(*slot, Slot::Listening(_)) {
            // Hold the port first, then close the listening socket: that
            // resets its backlog.
            let reserved = reserve_socket(self.addr);
            *slot = match reserved {
                Ok(socket) => Slot::Reserved(socket),
                Err(e) => {
                    tracing::error!(listener = %self.addr, %e, "browser listener lost its port; it stays closed");
                    Slot::Lost
                }
            };
        }
        drop(slot);
        self.wake();
    }
}

impl TcpListenerApi for GatedListener {
    type Stream = TcpStream;

    fn bind<A: ToSocketAddrs + Send + 'static>(
        _addr: A,
    ) -> impl std::future::Future<Output = io::Result<Self>> + Send {
        std::future::ready(Err(io::Error::other(
            "a gated listener is made by GatedListener::reserve",
        )))
    }

    async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        std::future::poll_fn(|cx| self.poll_accept(cx)).await
    }

    fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<(TcpStream, SocketAddr)>> {
        // Park first, so a transition after the check below wakes this poll.
        *self.0.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
        match &*self.0.lock() {
            Slot::Listening(listener) => listener.poll_accept(cx),
            Slot::Reserved(_) | Slot::Lost => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.0.addr)
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        match &*self.0.lock() {
            Slot::Listening(listener) => listener.set_ttl(ttl),
            Slot::Reserved(socket) => socket.set_ttl_v4(ttl),
            Slot::Lost => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpStream as StdStream};
    use std::time::Duration;

    use asupersync::Cx;
    use asupersync::io::{AsyncReadExt, AsyncWriteExt};
    use asupersync::signal::ShutdownController;

    use super::*;
    use crate::dispatch::{ConnContext, ConnSettings, Connection, Ended, Handler};
    use crate::listener::{self, ListenerStats, RegionMode, ServeConfig};
    use crate::stream::ConnStream;
    use crate::upstream::dial::{Dial, TcpDialer};
    use crate::upstream::resolve::Resolve;

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// The port refuses, or the handshake reached only a copy of a closed
    /// listening socket that a concurrent test's `fork` still held until its
    /// `exec` (`Command::spawn`, in another test of this process): nobody
    /// accepts it and the kernel resets it at the `exec`.
    fn refused(addr: SocketAddr) -> bool {
        match StdStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Err(e) => e.kind() == io::ErrorKind::ConnectionRefused,
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0_u8; 1];
                let read = stream.read(&mut buf);
                matches!(read, Ok(0))
                    || matches!(&read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset)
            }
        }
    }

    /// (kernel) While the gate is closed the port is bound but refuses; an
    /// open listens on the same port; a close resets a connection waiting
    /// in the backlog (never accepted) and refuses again; a reopen listens
    /// on the same port once more.
    #[test]
    fn the_port_listens_only_while_the_gate_is_open_and_never_changes() {
        let gate = SandboxGate::new();
        let listener = GatedListener::reserve(LOOPBACK, 16, &gate).expect("reserve");
        let addr = listener.addr();
        assert!(!listener.is_listening());
        assert!(refused(addr), "a closed gate's port completed a handshake");
        // A close of a gate that never opened keeps the reservation.
        gate.close();
        // The port is held: nobody else can bind (std uses SO_REUSEADDR).
        assert!(std::net::TcpListener::bind(addr).is_err());

        gate.open();
        assert!(listener.is_listening());
        // Accepted by the kernel, waiting in the backlog: nobody accepts.
        let mut queued = StdStream::connect(addr).expect("listening");
        queued
            .write_all(b"GET http://target.test/ HTTP/1.1\r\n\r\n")
            .expect("buffered");

        gate.close();
        assert!(!listener.is_listening());
        assert_eq!(listener.addr(), addr, "the port moved");
        queued
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut buf = [0_u8; 16];
        let read = queued.read(&mut buf);
        assert!(
            matches!(&read, Ok(0))
                || matches!(&read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset),
            "the queued connection survived the close: {read:?}"
        );
        assert!(refused(addr), "a closed gate's port completed a handshake");
        assert!(
            std::net::TcpListener::bind(addr).is_err(),
            "the port was free"
        );

        gate.open();
        assert_eq!(listener.addr(), addr);
        assert!(
            StdStream::connect(addr).is_ok(),
            "the reopened port refuses"
        );
    }

    /// Records every connection the listener hands on, then answers `ok`.
    #[derive(Default)]
    struct Recording(Mutex<Vec<Vec<u8>>>);

    impl Handler for Recording {
        async fn handle<S, R, D>(
            &self,
            _cx: &Cx,
            conn: Connection<S>,
            _ctx: &ConnContext<R, D>,
        ) -> Ended
        where
            S: ConnStream,
            R: Resolve + 'static,
            D: Dial,
        {
            let Connection { mut stream, .. } = conn;
            let mut buf = vec![0_u8; 256];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            buf.truncate(n);
            self.0.lock().expect("lock").push(buf);
            let _ = stream.write_all(b"ok").await;
            Ended::Clean
        }
    }

    /// (serve) No connection reaches the handler while the gate is closed:
    /// connecting is refused. A connection made right after the open, before
    /// the accept loop runs, is served under the new generation; after a
    /// close and reopen only new connections are served, on the same port.
    #[test]
    fn the_accept_loop_serves_only_connections_made_while_the_gate_is_open() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("runtime");
        let served = runtime.block_on(async {
            let cx = Cx::current().expect("runtime context");
            let gate = SandboxGate::new();
            let listener = GatedListener::reserve(LOOPBACK, 16, &gate).expect("reserve");
            let addr = listener.addr();
            let mut ctx = ConnContext::new(
                crate::clock::SystemClock::shared(),
                Arc::new(crate::engine::NoResolver),
                Arc::new(TcpDialer),
                ConnSettings::new(Duration::from_secs(2), Duration::from_secs(2)),
            );
            ctx.sandbox_gate = Some(gate.clone());
            let handler = Arc::new(Recording::default());
            let stop = Arc::new(ShutdownController::new());

            // Closed: refused, before the loop exists and after.
            assert!(refused(addr), "a closed gate's port completed a handshake");
            // Open, and connect before the accept loop has polled.
            gate.open();
            let mut early = asupersync::net::TcpStream::connect(addr)
                .await
                .expect("open: listening");
            early.write_all(b"early").await.expect("write");

            let mut wait = stop.subscribe();
            let serve = {
                let (handler, ctx) = (Arc::clone(&handler), Arc::new(ctx));
                cx.spawn(move |scx| async move {
                    listener::serve(
                        &scx,
                        listener,
                        handler,
                        ctx,
                        ServeConfig {
                            max_connections: 8,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { wait.wait().await },
                    )
                    .await
                })
                .expect("serve")
            };
            let mut reply = Vec::new();
            early.read_to_end(&mut reply).await.expect("reply");
            assert_eq!(reply, b"ok");

            gate.close();
            assert!(refused(addr), "a closed gate's port completed a handshake");
            gate.open();
            let mut late = asupersync::net::TcpStream::connect(addr)
                .await
                .expect("reopened on the same port");
            late.write_all(b"late").await.expect("write");
            let mut reply = Vec::new();
            late.read_to_end(&mut reply).await.expect("reply");
            assert_eq!(reply, b"ok");

            stop.shutdown();
            let mut serve = serve;
            let _ = serve.join(&cx).await;
            handler.0.lock().expect("lock").clone()
        });
        assert_eq!(served, [b"early".to_vec(), b"late".to_vec()]);
    }

    /// Each browser listener path reserves through `Start::reserve`; the
    /// session path here: its port refuses until the session's gate opens,
    /// and keeps its number across a close.
    #[test]
    fn a_session_listener_refuses_until_its_gate_opens() {
        let listeners = Arc::new(crate::browser::listener::BrowserListeners::new());
        listeners.install(
            Arc::new(ConnContext::new(
                crate::clock::SystemClock::shared(),
                Arc::new(crate::engine::NoResolver),
                Arc::new(TcpDialer),
                ConnSettings::new(Duration::from_secs(2), Duration::from_secs(2)),
            )),
            SocketAddr::new(LOOPBACK, 0),
            16,
            ServeConfig {
                max_connections: 8,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            },
        );
        let session = listeners.open(false).expect("session listener");
        let addr = session.addr();
        assert!(
            refused(addr),
            "the session's port listened before its gate opened"
        );
        let gate = session.sandbox_gate();
        gate.open();
        assert!(
            StdStream::connect(addr).is_ok(),
            "the open gate's port refuses"
        );
        gate.close();
        assert!(refused(addr));
        assert_eq!(session.addr(), addr);
    }
}
