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
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::OwnedFd;

use rustix::net::{AddressFamily, SocketType, bind, getsockname, socket};

/// A loopback port that refuses connections while this value lives.
#[derive(Debug)]
pub struct RefusedPort {
    port: u16,
    // Held, never read: closing it would free the port.
    _socket: OwnedFd,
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
        let fd = socket(AddressFamily::INET, SocketType::STREAM, None)?;
        bind(&fd, &SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let addr = SocketAddrV4::try_from(getsockname(&fd)?)
            .map_err(|_| io::Error::other("the held socket is not an IPv4 socket"))?;
        Ok(Self {
            port: addr.port(),
            _socket: fd,
        })
    }

    /// The port, on `127.0.0.1`.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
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
