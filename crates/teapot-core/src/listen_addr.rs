//! The one classifier of a listen address (bn-1wcr, bn-gwy8).
//!
//! `proxy setup`'s listener (teapot-engine `setup_listener::one_address`) and
//! `teapot oob serve` (teapot-oob) read an address the operator gave with
//! [`classify`]: it takes the canonical form (an IPv4-mapped IPv6 address is
//! its IPv4 address), refuses what no socket can serve one host on (a
//! multicast or the broadcast address, in any spelling), and names its
//! [`AddressClass`]. Each caller decides which classes it accepts: the setup
//! listener refuses [`AddressClass::Wildcard`], the out-of-band server takes
//! one when it is written out.
//!
//! Owner: bn-gwy8 (moved here from bn-1wcr's `one_address`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Serialize;

/// How far an address reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddressClass {
    /// `127.0.0.0/8` or `::1`: this machine only.
    Loopback,
    /// A private, shared or link-local range: `10/8`, `172.16/12`,
    /// `192.168/16`, `100.64/10`, `169.254/16`, `fc00::/7`, `fe80::/10`.
    Private,
    /// Any other unicast address.
    Public,
    /// `0.0.0.0` or `::`: every interface of the machine.
    Wildcard,
}

impl AddressClass {
    /// The class's name, as status and health show it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::Public => "public",
            Self::Wildcard => "wildcard",
        }
    }

    /// The class of `ip`, read from its canonical form. A multicast or
    /// broadcast address is [`AddressClass::Public`] here; [`classify`]
    /// refuses those.
    #[must_use]
    pub const fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => v4_class(v4),
            IpAddr::V6(v6) => v6_class(v6),
        }
    }
}

const fn v4_class(ip: Ipv4Addr) -> AddressClass {
    let [a, b, ..] = ip.octets();
    if ip.is_unspecified() {
        AddressClass::Wildcard
    } else if ip.is_loopback() {
        AddressClass::Loopback
    } else if ip.is_private() || ip.is_link_local() || (a == 100 && b & 0xc0 == 64) {
        AddressClass::Private
    } else {
        AddressClass::Public
    }
}

const fn v6_class(ip: Ipv6Addr) -> AddressClass {
    let first = ip.segments()[0];
    if ip.is_unspecified() {
        AddressClass::Wildcard
    } else if ip.is_loopback() {
        AddressClass::Loopback
    } else if first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 {
        AddressClass::Private
    } else {
        AddressClass::Public
    }
}

/// An address no listener can serve as one host's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotListenable {
    /// A multicast address.
    #[error("{0} is a multicast address, not an address of this machine")]
    Multicast(IpAddr),
    /// `255.255.255.255`.
    #[error("{0} is the broadcast address, not an address of this machine")]
    Broadcast(IpAddr),
}

/// `addr` in canonical form with its class.
///
/// # Errors
///
/// [`NotListenable`] for a multicast or the broadcast address, whatever the
/// spelling; the error names the address as given.
pub const fn classify(addr: SocketAddr) -> Result<(SocketAddr, AddressClass), NotListenable> {
    let given = addr.ip();
    let ip = given.to_canonical();
    if ip.is_multicast() {
        return Err(NotListenable::Multicast(given));
    }
    if matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
        return Err(NotListenable::Broadcast(given));
    }
    Ok((SocketAddr::new(ip, addr.port()), AddressClass::of(ip)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(s: &str) -> AddressClass {
        let addr: SocketAddr = s.parse().expect("address");
        classify(addr).expect("listenable").1
    }

    #[test]
    fn every_class_in_both_families() {
        for (addr, want) in [
            ("127.0.0.1:1", AddressClass::Loopback),
            ("127.9.9.9:1", AddressClass::Loopback),
            ("[::1]:1", AddressClass::Loopback),
            ("[::ffff:127.0.0.2]:1", AddressClass::Loopback),
            ("10.1.2.3:1", AddressClass::Private),
            ("172.16.0.1:1", AddressClass::Private),
            ("172.31.255.1:1", AddressClass::Private),
            ("192.168.1.1:1", AddressClass::Private),
            ("100.64.0.1:1", AddressClass::Private),
            ("100.127.255.1:1", AddressClass::Private),
            ("169.254.1.1:1", AddressClass::Private),
            ("[fd00::1]:1", AddressClass::Private),
            ("[fe80::1]:1", AddressClass::Private),
            ("[::ffff:10.0.0.1]:1", AddressClass::Private),
            ("172.32.0.1:1", AddressClass::Public),
            ("100.128.0.1:1", AddressClass::Public),
            ("203.0.113.5:1", AddressClass::Public),
            ("[2001:db8::1]:1", AddressClass::Public),
            ("0.0.0.0:80", AddressClass::Wildcard),
            ("[::]:80", AddressClass::Wildcard),
            ("[::ffff:0.0.0.0]:80", AddressClass::Wildcard),
        ] {
            assert_eq!(class(addr), want, "{addr}");
        }
    }

    #[test]
    fn the_canonical_form_is_returned() {
        let addr: SocketAddr = "[::ffff:192.0.2.1]:8080".parse().expect("address");
        let (canonical, _) = classify(addr).expect("listenable");
        assert_eq!(canonical, "192.0.2.1:8080".parse().expect("address"));
    }

    #[test]
    fn multicast_and_broadcast_are_refused_in_every_spelling() {
        for addr in [
            "224.0.0.1:1",
            "[ff02::1]:1",
            "[::ffff:224.0.0.1]:1",
            "255.255.255.255:1",
            "[::ffff:255.255.255.255]:1",
        ] {
            let addr: SocketAddr = addr.parse().expect("address");
            assert!(classify(addr).is_err(), "{addr}");
        }
    }
}
