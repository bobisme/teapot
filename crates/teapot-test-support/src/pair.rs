//! One port taken on two addresses or two protocols, both held (bn-sby1,
//! bn-2a1jg).
//!
//! A DNS peer answers on UDP and TCP at the same address. A test used to find
//! such a port by binding UDP port 0, checking that TCP could bind the same
//! number, dropping both and binding both again. Between the drop and the
//! second bind any other process could take the port.
//!
//! [`udp_tcp_pair`] binds each socket once and returns both. The port is
//! chosen by the kernel for UDP; when TCP cannot take that number, both are
//! dropped and another is tried. No number is chosen in advance, and no
//! socket that was dropped is bound again.
//!
//! [`beside`] is the same for one port on two loopback addresses: a lab test
//! that needs a peer at `127.0.0.1:P` and a listener at `127.0.0.2:P` that the
//! pass does not list. A port that was free at `127.0.0.1` is not free at
//! `127.0.0.2`: the testbed's blind callbacks bind `127.0.0.2:0` and leave
//! their sockets in `TIME_WAIT` for a minute, and a bind over one fails with
//! `AddrInUse`. So the listener at the second address comes first (the kernel
//! skips what that address holds), and the peer binds the number it holds.

use std::fmt::Debug;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};

/// How many ports are tried before a test gives up.
const TRIES: usize = 64;

/// A UDP socket and a TCP listener on the same port of `ip` (port 0 asked,
/// the kernel's choice), and the address.
///
/// # Panics
///
/// When no port takes both within [`TRIES`] tries, or a socket cannot be made
/// for another reason than the port being taken.
#[must_use]
pub fn udp_tcp_pair(ip: IpAddr) -> (UdpSocket, TcpListener, SocketAddr) {
    for _ in 0..TRIES {
        let udp = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("a UDP socket");
        let addr = udp.local_addr().expect("the UDP socket's address");
        match TcpListener::bind(addr) {
            Ok(tcp) => return (udp, tcp, addr),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("a TCP listener on {addr}: {e}"),
        }
    }
    panic!("no port of {ip} is free on both UDP and TCP after {TRIES} tries");
}

/// A TCP listener on port 0 of `ip` and what `then` makes at the same port
/// on another address, both held.
///
/// The listener is bound first and kept. `then` gets its port number and
/// binds it at the other address (a [`TcpListener`], a testbed started on
/// that port). When `then` fails with an error `in_use` calls "address in
/// use", the listener is dropped and another is tried; the number never
/// outlives the socket that holds it. Any other error panics.
///
/// # Panics
///
/// When `then` fails for another reason than the port being taken, or no port
/// works within [`TRIES`] tries.
pub fn beside<T, E: Debug>(
    ip: IpAddr,
    mut then: impl FnMut(u16) -> Result<T, E>,
    in_use: impl Fn(&E) -> bool,
) -> (TcpListener, T) {
    for _ in 0..TRIES {
        let held = TcpListener::bind(SocketAddr::new(ip, 0)).expect("a listener on port 0");
        let port = held.local_addr().expect("the listener's address").port();
        match then(port) {
            Ok(other) => return (held, other),
            Err(e) if in_use(&e) => {}
            Err(e) => panic!("the peer beside {ip}:{port}: {e:?}"),
        }
    }
    panic!("no port of {ip} was free at the other address after {TRIES} tries");
}

/// [`beside`] for a plain TCP listener at `other`: a listener at `ip` and one
/// at `other` on the same port.
///
/// # Panics
///
/// As [`beside`].
#[must_use]
pub fn tcp_beside(ip: IpAddr, other: IpAddr) -> (TcpListener, TcpListener) {
    beside(
        ip,
        |port| TcpListener::bind(SocketAddr::new(other, port)),
        |e| e.kind() == ErrorKind::AddrInUse,
    )
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpStream};
    use std::time::Duration;

    use super::*;

    #[test]
    fn both_sockets_share_one_held_port() {
        let (udp, tcp, addr) = udp_tcp_pair(Ipv4Addr::LOCALHOST.into());
        assert_eq!(udp.local_addr().expect("udp"), addr);
        assert_eq!(tcp.local_addr().expect("tcp"), addr);
        // Held: nobody else binds either, and TCP accepts.
        assert!(TcpListener::bind(addr).is_err());
        let _client = TcpStream::connect(addr).expect("connect");
        tcp.accept().expect("accept");
        // Pairs held at once are on different ports.
        let more: Vec<_> = (0..16)
            .map(|_| udp_tcp_pair(Ipv4Addr::LOCALHOST.into()))
            .collect();
        let mut ports: Vec<u16> = more.iter().map(|p| p.2.port()).collect();
        ports.push(addr.port());
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), 17);
    }

    /// The other address refuses the first number (a socket there holds it):
    /// that listener is dropped and a new port is asked of the kernel. The
    /// pair returned shares one port, and both sockets are held.
    #[test]
    fn beside_takes_a_new_port_when_the_other_address_holds_the_first() {
        let one = Ipv4Addr::LOCALHOST;
        let two = Ipv4Addr::new(127, 0, 0, 2);
        let mut tried = Vec::new();
        let mut blocked = false;
        // the blocker, held to the end of the test
        let mut blockers = Vec::new();
        let (held, other) = beside(
            one.into(),
            |p| {
                tried.push(p);
                // What a TIME_WAIT socket or another test's listener does: the
                // number is taken at 127.0.0.2, once.
                let first = (!blocked).then(|| TcpListener::bind((two, p)));
                blocked = true;
                match first {
                    Some(Ok(l)) => {
                        blockers.push(l);
                        TcpListener::bind((two, p))
                    }
                    // bn-2jvvh: another test holds the number there already
                    // (seen under `just check-all`, two suites at once); that
                    // refusal is the one this test needs.
                    Some(Err(e)) if e.kind() == ErrorKind::AddrInUse => Err(e),
                    Some(Err(e)) => panic!("the blocker: {e}"),
                    None => TcpListener::bind((two, p)),
                }
            },
            |e| e.kind() == ErrorKind::AddrInUse,
        );
        let a = held.local_addr().expect("held");
        let b = other.local_addr().expect("other");
        // At least two: the blocker refuses the first number. A parallel test
        // can also hold a later number at 127.0.0.2, so `beside` may ask
        // again (bn-230x5); every number it tries is a new one, and the pair
        // it returns is on the last.
        assert!(tried.len() >= 2, "{tried:?}");
        let mut distinct = tried.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), tried.len(), "{tried:?}");
        assert_eq!(Some(&a.port()), tried.last());
        assert_eq!(a.port(), b.port());
        assert_eq!((a.ip(), b.ip()), (one.into(), two.into()));
        // Held: nobody else takes either.
        assert!(TcpListener::bind(a).is_err());
        assert!(TcpListener::bind(b).is_err());
        let _client = TcpStream::connect_timeout(&a, Duration::from_secs(5)).expect("connect");
        // The blocker (when this test made it) held the first number, still does.
        for blocker in &blockers {
            assert_eq!(blocker.local_addr().expect("blocker").port(), tried[0]);
        }
    }

    /// An error that is not "in use" is not retried.
    #[test]
    #[should_panic(expected = "the peer beside")]
    fn beside_panics_on_any_other_error() {
        let _ = beside(
            Ipv4Addr::LOCALHOST.into(),
            |_| Err::<(), _>("boom"),
            |_| false,
        );
    }
}
