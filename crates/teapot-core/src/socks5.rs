//! Sans-I/O SOCKS5 greeting and request parser (RFC 1928).
//!
//! The parser is deliberately small and bounded. A greeting is at most
//! [`MAX_GREETING_LEN`] bytes and a request is at most [`MAX_REQUEST_LEN`]
//! bytes. [`Parse::NeedMore`] reports the exact total length needed next, so
//! an I/O driver never has to read past a handshake frame. Bytes following a
//! complete frame remain the caller's responsibility and can be replayed as
//! tunnel bytes.
//!
//! M6 supports only the no-authentication method and `CONNECT`, but the
//! parser retains every method and command so the engine can send the RFC's
//! explicit rejection replies instead of guessing another protocol.
//!
//! Owner: bn-rii2.

use std::net::{Ipv4Addr, Ipv6Addr};

/// SOCKS protocol version 5.
pub const VERSION: u8 = 0x05;
/// No-authentication method.
pub const NO_AUTH: u8 = 0x00;
/// The largest greeting: version, method count, and 255 methods.
pub const MAX_GREETING_LEN: usize = 2 + u8::MAX as usize;
/// The largest request: fixed fields, a 255-byte domain, and a port.
pub const MAX_REQUEST_LEN: usize = 4 + 1 + u8::MAX as usize + 2;

/// An incremental parse result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse<T> {
    /// The prefix is valid but incomplete. `minimum` is the total number of
    /// bytes needed before parsing can make progress.
    NeedMore {
        /// Exact total input length needed next.
        minimum: usize,
    },
    /// One frame was parsed. Bytes at `consumed..` are coalesced input for
    /// the next frame or the tunnel.
    Complete {
        /// Parsed value.
        value: T,
        /// Bytes belonging to this frame.
        consumed: usize,
    },
    /// The prefix cannot become a supported SOCKS5 frame.
    Error(ParseError),
}

impl<T> Parse<T> {
    const fn need(minimum: usize) -> Self {
        Self::NeedMore { minimum }
    }
}

/// A SOCKS5 greeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    /// Methods in the client's order.
    pub methods: Vec<u8>,
}

impl Greeting {
    /// Whether the client offered the only method M6 implements.
    #[must_use]
    pub fn supports_no_auth(&self) -> bool {
        self.methods.contains(&NO_AUTH)
    }
}

/// A request command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Establish a TCP stream.
    Connect,
    /// Listen for an inbound TCP stream.
    Bind,
    /// Associate a UDP relay.
    UdpAssociate,
    /// A command not assigned by RFC 1928.
    Other(u8),
}

impl From<u8> for Command {
    fn from(value: u8) -> Self {
        match value {
            0x01 => Self::Connect,
            0x02 => Self::Bind,
            0x03 => Self::UdpAssociate,
            other => Self::Other(other),
        }
    }
}

/// A request destination address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// Four wire octets.
    Ipv4(Ipv4Addr),
    /// Domain bytes. Syntax and canonicalisation belong to the shared name
    /// parser, not this framing parser.
    Domain(Vec<u8>),
    /// Sixteen wire octets.
    Ipv6(Ipv6Addr),
}

/// A complete SOCKS5 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Requested operation.
    pub command: Command,
    /// Destination address.
    pub address: Address,
    /// Destination port in network byte order on the wire. Zero is rejected.
    pub port: u16,
}

/// Why a prefix is not a usable SOCKS5 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Version byte is not 5. SOCKS4/4a is deliberately not guessed.
    #[error("unsupported SOCKS version {0:#04x}")]
    Version(u8),
    /// RFC 1928 requires at least one method.
    #[error("a SOCKS5 greeting must offer at least one method")]
    NoMethods,
    /// The request's reserved byte is not zero.
    #[error("the SOCKS5 request reserved byte is not zero")]
    Reserved,
    /// The address type is not IPv4, domain, or IPv6.
    #[error("unsupported SOCKS5 address type {0:#04x}")]
    AddressType(u8),
    /// A domain form with a zero length cannot name a destination.
    #[error("the SOCKS5 domain is empty")]
    EmptyDomain,
    /// Port zero is not a connectable target.
    #[error("the SOCKS5 destination port is zero")]
    ZeroPort,
}

/// Parses one greeting from the beginning of `input`.
#[must_use]
pub fn parse_greeting(input: &[u8]) -> Parse<Greeting> {
    let Some(&version) = input.first() else {
        return Parse::need(1);
    };
    if version != VERSION {
        return Parse::Error(ParseError::Version(version));
    }
    let Some(&count) = input.get(1) else {
        return Parse::need(2);
    };
    if count == 0 {
        return Parse::Error(ParseError::NoMethods);
    }
    let total = 2 + usize::from(count);
    if input.len() < total {
        return Parse::need(total);
    }
    Parse::Complete {
        value: Greeting {
            methods: input[2..total].to_vec(),
        },
        consumed: total,
    }
}

/// Parses one request from the beginning of `input`.
#[must_use]
pub fn parse_request(input: &[u8]) -> Parse<Request> {
    let Some(&version) = input.first() else {
        return Parse::need(1);
    };
    if version != VERSION {
        return Parse::Error(ParseError::Version(version));
    }
    if input.len() < 4 {
        return Parse::need(4);
    }
    if input[2] != 0 {
        return Parse::Error(ParseError::Reserved);
    }
    let command = Command::from(input[1]);
    let (address, port_at) = match input[3] {
        0x01 => {
            let total = 4 + 4 + 2;
            if input.len() < total {
                return Parse::need(total);
            }
            (
                Address::Ipv4(Ipv4Addr::new(input[4], input[5], input[6], input[7])),
                8,
            )
        }
        0x03 => {
            let Some(&len) = input.get(4) else {
                return Parse::need(5);
            };
            if len == 0 {
                return Parse::Error(ParseError::EmptyDomain);
            }
            let port_at = 5 + usize::from(len);
            let total = port_at + 2;
            if input.len() < total {
                return Parse::need(total);
            }
            (Address::Domain(input[5..port_at].to_vec()), port_at)
        }
        0x04 => {
            let total = 4 + 16 + 2;
            if input.len() < total {
                return Parse::need(total);
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&input[4..20]);
            (Address::Ipv6(Ipv6Addr::from(octets)), 20)
        }
        other => return Parse::Error(ParseError::AddressType(other)),
    };
    let port = u16::from_be_bytes([input[port_at], input[port_at + 1]]);
    if port == 0 {
        return Parse::Error(ParseError::ZeroPort);
    }
    Parse::Complete {
        value: Request {
            command,
            address,
            port,
        },
        consumed: port_at + 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete<T: std::fmt::Debug>(parsed: Parse<T>) -> (T, usize) {
        match parsed {
            Parse::Complete { value, consumed } => (value, consumed),
            other => panic!("not complete: {other:?}"),
        }
    }

    #[test]
    fn greeting_is_bounded_fragmentable_and_leaves_coalesced_bytes() {
        let wire = [VERSION, 2, 2, NO_AUTH, 0xaa, 0xbb];
        assert_eq!(parse_greeting(&wire[..0]), Parse::need(1));
        assert_eq!(parse_greeting(&wire[..1]), Parse::need(2));
        assert_eq!(parse_greeting(&wire[..2]), Parse::need(4));
        assert_eq!(parse_greeting(&wire[..3]), Parse::need(4));
        let (greeting, consumed) = complete(parse_greeting(&wire));
        assert_eq!(greeting.methods, [2, NO_AUTH]);
        assert!(greeting.supports_no_auth());
        assert_eq!(consumed, 4);
        assert_eq!(&wire[consumed..], [0xaa, 0xbb]);

        let largest = [NO_AUTH; u8::MAX as usize];
        let mut wire = vec![VERSION, u8::MAX];
        wire.extend_from_slice(&largest);
        let (_, consumed) = complete(parse_greeting(&wire));
        assert_eq!(consumed, MAX_GREETING_LEN);
    }

    #[test]
    fn request_parses_ipv4_ipv6_and_domain_with_exact_consumption() {
        let v4 = [VERSION, 1, 0, 1, 192, 0, 2, 10, 0x01, 0xbb, 9];
        let (request, consumed) = complete(parse_request(&v4));
        assert_eq!(request.command, Command::Connect);
        assert_eq!(request.address, Address::Ipv4(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(request.port, 443);
        assert_eq!(consumed, 10);
        assert_eq!(&v4[consumed..], [9]);

        let mut domain = vec![VERSION, 2, 0, 3, 16];
        domain.extend_from_slice(b"App.Example.Test");
        domain.extend_from_slice(&80_u16.to_be_bytes());
        let (request, _) = complete(parse_request(&domain));
        assert_eq!(request.command, Command::Bind);
        assert_eq!(
            request.address,
            Address::Domain(b"App.Example.Test".to_vec())
        );
        assert_eq!(request.port, 80);

        let ip = "2001:db8::7".parse::<Ipv6Addr>().expect("v6");
        let mut v6 = vec![VERSION, 3, 0, 4];
        v6.extend_from_slice(&ip.octets());
        v6.extend_from_slice(&53_u16.to_be_bytes());
        let (request, consumed) = complete(parse_request(&v6));
        assert_eq!(request.command, Command::UdpAssociate);
        assert_eq!(request.address, Address::Ipv6(ip));
        assert_eq!(consumed, 22);
    }

    #[test]
    fn unsupported_commands_retain_non_utf8_domain_bytes_for_engine_rejection() {
        let bind = [VERSION, 2, 0, 3, 1, 0xff, 0x08, 0xae];
        let (request, consumed) = complete(parse_request(&bind));
        assert_eq!(request.command, Command::Bind);
        assert_eq!(request.address, Address::Domain(vec![0xff]));
        assert_eq!(request.port, 2222);
        assert_eq!(consumed, bind.len());

        let udp = [VERSION, 3, 0, 3, 1, 0xfe, 0x08, 0xae];
        let (request, consumed) = complete(parse_request(&udp));
        assert_eq!(request.command, Command::UdpAssociate);
        assert_eq!(request.address, Address::Domain(vec![0xfe]));
        assert_eq!(request.port, 2222);
        assert_eq!(consumed, udp.len());
    }

    #[test]
    fn every_request_prefix_is_truncated_until_the_exact_length() {
        let mut wire = vec![VERSION, 1, 0, 3, 16];
        wire.extend_from_slice(b"app.example.test");
        wire.extend_from_slice(&443_u16.to_be_bytes());
        for cut in 0..wire.len() {
            assert!(
                matches!(parse_request(&wire[..cut]), Parse::NeedMore { .. }),
                "cut {cut}"
            );
        }
        assert!(matches!(parse_request(&wire), Parse::Complete { .. }));
    }

    #[test]
    fn malformed_versions_reserved_fields_addresses_and_ports_are_rejected() {
        assert_eq!(
            parse_greeting(&[4, 1, 0]),
            Parse::Error(ParseError::Version(4))
        );
        assert_eq!(parse_greeting(&[5, 0]), Parse::Error(ParseError::NoMethods));
        assert_eq!(
            parse_request(&[4, 1, 0, 1]),
            Parse::Error(ParseError::Version(4))
        );
        assert_eq!(
            parse_request(&[5, 1, 1, 1]),
            Parse::Error(ParseError::Reserved)
        );
        assert_eq!(
            parse_request(&[5, 1, 0, 0x7f]),
            Parse::Error(ParseError::AddressType(0x7f))
        );
        assert_eq!(
            parse_request(&[5, 1, 0, 3, 0]),
            Parse::Error(ParseError::EmptyDomain)
        );
        assert_eq!(
            parse_request(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 0]),
            Parse::Error(ParseError::ZeroPort)
        );
    }
}
