//! A UDP socket and a TCP listener on one port, both held (bn-sby1).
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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpStream};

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
}
