//! A loopback port that refuses every connection, and that nothing else can
//! take while a test holds it (bn-7cy2).
//!
//! A test that needs "nothing listens here" used to bind port 0, read the
//! port and drop the listener. Once dropped, the port is free again: under
//! parallel checks another process binds an ephemeral port, gets the same
//! one, and answers (a `403` was seen) or accepts and says nothing. The test
//! then fails on a connection that was not refused.
//!
//! [`RefusedPort`] keeps the socket instead: bound, never listening. On
//! Linux a connect to a port with no listening socket is answered with a
//! reset (`ECONNREFUSED`) even when a socket is bound to it, and the bound
//! socket keeps the port: another bind of it fails with "address in use",
//! and the kernel's choice of an ephemeral port skips it. The socket does
//! not set `SO_REUSEADDR`, which would let a second `SO_REUSEADDR` socket
//! (std's `TcpListener::bind` sets it) bind the same address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::fd::OwnedFd;

use rustix::net::sockopt::set_socket_reuseport;
use rustix::net::{AddressFamily, SocketType, bind, getsockname, listen, socket};

use crate::shadow::{ShadowedListener, V6Shadow};

/// How many ports are tried when `[::1]` holds the one the kernel gave.
const TRIES: usize = 64;

/// A port that refuses connections while this value lives.
#[derive(Debug)]
pub struct RefusedPort {
    addr: SocketAddr,
    // Held, never read: closing it would free the port.
    _socket: OwnedFd,
    // At `127.0.0.1` the `[::1]` side of the port too: the name `localhost`
    // must be refused as well, not answered by another process (bn-yi2fj).
    _v6: Option<V6Shadow>,
}

impl RefusedPort {
    /// Takes a free loopback port and holds it, bound and not listening.
    ///
    /// # Panics
    ///
    /// When the socket cannot be made or bound: a test cannot go on without
    /// its port.
    #[must_use]
    pub fn new() -> Self {
        Self::try_new().expect("a loopback port to hold")
    }

    /// [`RefusedPort::new`], with the error.
    ///
    /// # Errors
    ///
    /// The OS error of `socket`, `bind` or `getsockname`.
    pub fn try_new() -> io::Result<Self> {
        Self::try_on(Ipv4Addr::LOCALHOST.into())
    }

    /// Takes a free port on `ip` (any address this host has: loopback, the
    /// wildcard, `::1`, an address of a test namespace) and holds it, bound
    /// and not listening.
    ///
    /// For a test of "this request binds nothing": hand the held address to
    /// the code under test. If the code binds it, the bind fails with
    /// "address in use" and the test sees that error where it expects a
    /// refusal for another reason. Binding the port again afterwards, to
    /// prove it was never taken, proves nothing more and races every other
    /// process that binds an ephemeral port.
    ///
    /// # Errors
    ///
    /// The OS error of `socket`, `bind` or `getsockname`.
    pub fn try_on(ip: IpAddr) -> io::Result<Self> {
        if ip != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Self::try_at(SocketAddr::new(ip, 0));
        }
        // At 127.0.0.1 the port is also held at `[::1]` (see `_v6`); another
        // process that holds it there makes this number unusable, so take
        // another.
        for _ in 0..TRIES {
            let held = Self::try_at(SocketAddr::new(ip, 0))?;
            match V6Shadow::of(&[held.port()]) {
                Ok(v6) => return Ok(held.with_v6(v6)),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no port of 127.0.0.1 was free at [::1] too",
        ))
    }

    /// This port, with the `[::1]` side of it held too.
    fn with_v6(self, v6: V6Shadow) -> Self {
        Self {
            _v6: Some(v6),
            ..self
        }
    }

    /// Holds `addr` itself, bound and not listening: a given port, not the
    /// kernel's choice (port 0 still asks for one). It fails with "address in
    /// use" when anything holds the number at that address, which is the
    /// answer a caller that needs that exact port acts on
    /// ([`crate::shadow`]).
    ///
    /// # Errors
    ///
    /// The OS error of `socket`, `bind` or `getsockname`.
    pub fn try_at(addr: SocketAddr) -> io::Result<Self> {
        let family = if addr.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        let fd = socket(family, SocketType::STREAM, None)?;
        bind(&fd, &addr)?;
        let addr = SocketAddr::try_from(getsockname(&fd)?)
            .map_err(|_| io::Error::other("the held socket is not an IP socket"))?;
        Ok(Self {
            addr,
            _socket: fd,
            _v6: None,
        })
    }

    /// [`RefusedPort::try_on`], for a test: it cannot go on without its port.
    ///
    /// # Panics
    ///
    /// When the socket cannot be made or bound.
    #[must_use]
    pub fn on(ip: IpAddr) -> Self {
        Self::try_on(ip).unwrap_or_else(|e| panic!("a port to hold on {ip}: {e}"))
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The held address: the address it was taken on, with the port.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Asserts that nothing serves on the held port: a connect to it is
    /// refused.
    ///
    /// # Panics
    ///
    /// When the connect succeeds or fails for another reason.
    pub fn assert_refusing(&self) {
        let mut to = self.addr;
        if to.ip().is_unspecified() {
            to.set_ip(if to.is_ipv4() {
                Ipv4Addr::LOCALHOST.into()
            } else {
                Ipv6Addr::LOCALHOST.into()
            });
        }
        let err = std::net::TcpStream::connect(to).expect_err("a held port accepted a connect");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{to}: {err}");
    }

    /// Turns a [`refusable_listener`] into a held, refusing port: the same
    /// port, with no moment at which it is free (bn-2wsm). For a test peer
    /// that serves for a while and then "dies": its later connects must be
    /// refused, and dropping the listener instead would give the port back
    /// to whatever binds next.
    ///
    /// The held socket is bound first, then the listener is closed. It sets
    /// `SO_REUSEPORT` (it has to, to share the port with the listener for
    /// that instant), not `SO_REUSEADDR`: a bind of the port by a socket
    /// without `SO_REUSEPORT` (std's `TcpListener::bind`, the kernel's own
    /// choice of an ephemeral port) still fails or skips it.
    ///
    /// # Errors
    ///
    /// The OS error of making or binding the held socket, or that the
    /// listener was not made by [`refusable_listener`].
    pub fn replacing(listener: ShadowedListener) -> io::Result<Self> {
        let (listener, v6) = listener.into_parts();
        let port = listener.local_addr()?.port();
        let fd = socket(AddressFamily::INET, SocketType::STREAM, None)?;
        set_socket_reuseport(&fd, true)?;
        bind(&fd, &SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
        drop(listener);
        Ok(Self {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            _socket: fd,
            _v6: Some(v6),
        })
    }
}

/// A loopback listener on a free port that [`RefusedPort::replacing`] can
/// later turn into a refused port without freeing it. It sets
/// `SO_REUSEPORT` for that; use it only for a peer that goes away.
///
/// The handle holds `[::1]` at the same port while it lives, and so does the
/// refused port it turns into.
///
/// # Errors
///
/// The OS error of `socket`, `setsockopt`, `bind` or `listen`.
pub fn refusable_listener() -> io::Result<ShadowedListener> {
    for _ in 0..TRIES {
        let fd = socket(AddressFamily::INET, SocketType::STREAM, None)?;
        set_socket_reuseport(&fd, true)?;
        bind(&fd, &SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        listen(&fd, 128)?;
        let listener = TcpListener::from(fd);
        match V6Shadow::of(&[listener.local_addr()?.port()]) {
            Ok(v6) => return Ok(ShadowedListener::new(listener, v6)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no port of 127.0.0.1 was free at [::1] too",
    ))
}

impl Default for RefusedPort {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{TcpListener, TcpStream};

    use super::*;

    /// bn-2wsm: a listener that is replaced accepts until then and refuses
    /// after, and the port is never free in between or after.
    #[test]
    fn a_replaced_listener_refuses_and_keeps_its_port() {
        let listener = refusable_listener().expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let _client = TcpStream::connect(("127.0.0.1", port)).expect("accepted while listening");
        listener.accept().expect("accept");
        let held = RefusedPort::replacing(listener).expect("replaced");
        assert_eq!(held.port(), port);
        let err = TcpStream::connect(("127.0.0.1", port)).expect_err("refused");
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused, "{err}");
        let err = TcpListener::bind(("127.0.0.1", port)).expect_err("in use");
        assert_eq!(err.kind(), ErrorKind::AddrInUse, "{err}");
    }

    /// A held port on another address: the wildcard (a connect to it goes to
    /// loopback), `::1` where the host has it.
    #[test]
    fn a_port_is_held_on_the_address_asked_for() {
        let any = RefusedPort::on(Ipv4Addr::UNSPECIFIED.into());
        assert_eq!(any.addr().ip(), IpAddr::from(Ipv4Addr::UNSPECIFIED));
        any.assert_refusing();
        let err = TcpListener::bind(("127.0.0.1", any.port())).expect_err("in use");
        assert_eq!(err.kind(), ErrorKind::AddrInUse, "{err}");
        if crate::facility::has(crate::facility::Facility::Ipv6Loopback) {
            let v6 = RefusedPort::try_on(Ipv6Addr::LOCALHOST.into()).expect("[::1] is here");
            assert!(v6.addr().is_ipv6());
            v6.assert_refusing();
            let err = TcpListener::bind(("::1", v6.port())).expect_err("in use");
            assert_eq!(err.kind(), ErrorKind::AddrInUse, "{err}");
        }
    }

    #[test]
    fn a_held_port_refuses_connections() {
        let held = RefusedPort::new();
        let err = TcpStream::connect(("127.0.0.1", held.port())).expect_err("refused");
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused, "{err}");
    }

    /// The point of holding it: a dropped port is free again, a held one is
    /// not, for std's `TcpListener::bind` (which sets `SO_REUSEADDR`) too.
    /// Each port held at once is a different one.
    #[test]
    fn a_held_port_cannot_be_bound_by_anyone_else() {
        let held = RefusedPort::new();
        let err = TcpListener::bind(("127.0.0.1", held.port())).expect_err("in use");
        assert_eq!(err.kind(), ErrorKind::AddrInUse, "{err}");
        let several: Vec<_> = (0..64).map(|_| RefusedPort::new()).collect();
        let mut ports: Vec<u16> = several.iter().map(RefusedPort::port).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), 64);
    }
}
