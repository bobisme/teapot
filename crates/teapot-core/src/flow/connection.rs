//! Connection facts.
//!
//! Client and server addresses, TLS version, cipher, SNI, ALPN, the upstream
//! certificate chain and the verification result (recorded even when `--insecure`
//! let a failure through).
//!
//! Owner: bn-2at. Written by bn-3cn (client TLS facts) and bn-3as (upstream chain).
//!
//! Plain data: this crate does not depend on rustls. The engine fills the
//! strings from rustls (`ProtocolVersion` and `CipherSuite` names) and the
//! certificates as DER.

use std::borrow::Cow;
use std::fmt;
use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::bytes::WireBytes;
use super::id::ConnectionId;
use super::message::Request;
use crate::names::canonical::{WireHost, canonicalize_authority};

name_enum! {
    /// URL scheme of the request as teapot understood it.
    #[non_exhaustive]
    pub enum Scheme {
        /// Plain HTTP.
        Http = "http",
        /// HTTP inside TLS.
        Https = "https",
    }
}

/// Where the request went, or would have gone: the scheme, host and port the
/// engine used for the upstream connection. The fields `host:` and `port:`
/// filters and the store's indexed columns use.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Destination {
    /// Scheme.
    pub scheme: Scheme,
    /// Host as text: a name in canonical form (bn-2mk), or an IP literal
    /// without brackets.
    pub host: String,
    /// Port.
    pub port: u16,
}

impl Destination {
    /// The destination an authority names (`host`, `host:port`, `[v6]` or
    /// `[v6]:port`, as in a `Host` value), with `scheme`'s default port when
    /// it writes none. `None` for anything that is not a plain host or a
    /// port from 1 to 65535.
    #[must_use]
    pub fn of_authority(raw: &[u8], scheme: Scheme) -> Option<Self> {
        let raw = raw.trim_ascii();
        let host = match canonicalize_authority(raw).ok()? {
            WireHost::Name(name) => name.as_str().to_owned(),
            WireHost::Address(ip) => ip.to_canonical().to_string(),
        };
        let after = raw
            .iter()
            .rposition(|&b| b == b']')
            .map_or(raw, |close| &raw[close + 1..]);
        let port = match after.iter().rposition(|&b| b == b':') {
            Some(colon) => {
                let digits = &after[colon + 1..];
                if digits.is_empty() || digits.len() > 5 || !digits.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                std::str::from_utf8(digits)
                    .ok()?
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)?
            }
            None => match scheme {
                Scheme::Https => 443,
                Scheme::Http => 80,
            },
        };
        Some(Self { scheme, host, port })
    }

    /// The destination an absolute-form request target names
    /// (`http://host:port/path`, `https://...`): its scheme and authority.
    /// `None` for an origin-form target, another scheme, or an authority
    /// that is not a plain host.
    #[must_use]
    pub fn of_absolute_target(target: &[u8]) -> Option<Self> {
        let at = target.windows(3).position(|w| w == b"://")?;
        let scheme = match &target[..at] {
            s if s.eq_ignore_ascii_case(b"http") => Scheme::Http,
            s if s.eq_ignore_ascii_case(b"https") => Scheme::Https,
            _ => return None,
        };
        let rest = &target[at + 3..];
        let end = rest
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(rest.len());
        Self::of_authority(&rest[..end], scheme)
    }

    /// Where an edited request goes, given where the request it was edited
    /// from goes (`current`). One reading for every edit teapot sends (an
    /// intercept resume, a replay, the TUI editor's footer), so they cannot
    /// disagree:
    ///
    /// 1. an absolute-form target that names another destination than the
    ///    unedited target did moves the request there (scheme, host, port);
    /// 2. else, for [`HostEdit::MovesDestination`] (a proxied request, whose
    ///    `Host` is how the client named the server), a changed first `Host`
    ///    moves it to that host, keeping the scheme;
    /// 3. else it goes to `current`.
    ///
    /// A replay passes [`HostEdit::HeaderOnly`]: there the `Host` header is
    /// part of what is tested and never moves the connection (lead decision
    /// 2026-11-20, bn-19hu). An unchanged target keeps `current` even when
    /// it is absolute-form and names another host (a `map-remote` moved the
    /// original).
    #[must_use]
    pub fn edited(current: &Self, before: &Request, after: &Request, host: HostEdit) -> Self {
        fn target(r: &Request) -> Option<&[u8]> {
            r.line.as_ref().map(|l| l.target.as_bytes())
        }
        if let Some(to) = Self::retargeted(target(before), target(after)) {
            return to;
        }
        if host == HostEdit::MovesDestination {
            let was = before.headers.get(b"host");
            if let Some(to) = after
                .headers
                .get(b"host")
                .filter(|&a| Some(a) != was)
                .and_then(|a| Self::of_authority(a, current.scheme))
            {
                return to;
            }
        }
        current.clone()
    }
}

impl Destination {
    /// Rule 1 of [`Destination::edited`] on the request targets alone (for
    /// raw bytes, and the TUI editor's text): the destination `after` names
    /// when it is absolute-form and names another one than `before` did;
    /// `None` when the request stays where it was going.
    #[must_use]
    pub fn retargeted(before: Option<&[u8]>, after: Option<&[u8]>) -> Option<Self> {
        let to = Self::of_absolute_target(after?)?;
        (before.and_then(Self::of_absolute_target).as_ref() != Some(&to)).then_some(to)
    }
}

/// Whether an edited `Host` header moves the request ([`Destination::edited`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEdit {
    /// A changed `Host` names the new destination (an intercept resume: the
    /// request is a proxied one, routed by its `Host`).
    MovesDestination,
    /// A changed `Host` changes only the header (a replay).
    HeaderOnly,
}

/// Facts about the connections a flow travelled on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionFacts {
    /// The client connection, shared by every flow read from it. Null for
    /// flows teapot sent on its own account (replay, scan) and imports.
    pub id: Option<ConnectionId>,
    /// The client's address. Null when there was no client.
    pub client_addr: Option<SocketAddr>,
    /// The teapot listener the client connected to; tells the main listener
    /// from a job's listener (plan 6.3).
    pub listener_addr: Option<SocketAddr>,
    /// The `CONNECT` authority, exactly as sent, when the request came through
    /// a tunnel.
    pub connect_authority: Option<WireBytes>,
    /// TLS between the client and teapot, when intercepted.
    pub client_tls: Option<TlsFacts>,
    /// The upstream address teapot connected to. Null when no connection was
    /// made (refused, unresolved, malformed).
    pub server_addr: Option<SocketAddr>,
    /// TLS between teapot and the server.
    pub server_tls: Option<ServerTls>,
}

/// One side's negotiated TLS parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsFacts {
    /// Protocol version name, for example `TLSv1_3` (rustls's name).
    pub version: String,
    /// Cipher suite name, for example `TLS13_AES_128_GCM_SHA256`.
    pub cipher: String,
    /// The server name sent (client side) or asked for (upstream side).
    pub sni: Option<String>,
    /// The negotiated ALPN protocol, raw.
    pub alpn: Option<WireBytes>,
}

/// TLS to the server: the negotiated parameters, the chain the server
/// presented, and what verification said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerTls {
    /// Negotiated parameters.
    #[serde(flatten)]
    pub facts: TlsFacts,
    /// The certificates the server presented, leaf first, as DER.
    pub chain: Vec<CertificateDer>,
    /// The verification result, recorded even when it was overridden.
    pub verification: Verification,
}

/// The result of verifying the server's certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Verification {
    /// The chain verified for the name.
    Verified,
    /// Verification failed. `overridden` is true when `--insecure` or a host
    /// rule let the connection proceed anyway.
    Failed {
        /// The verifier's reason.
        reason: String,
        /// The connection went ahead despite the failure.
        overridden: bool,
    },
    /// Verification was not performed.
    Skipped,
}

/// A certificate as DER bytes. JSON: a standard padded base64 string.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CertificateDer(pub Vec<u8>);

impl fmt::Debug for CertificateDer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertificateDer({} bytes)", self.0.len())
    }
}

impl Serialize for CertificateDer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&BASE64.encode(&self.0))
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for CertificateDer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let text = Cow::<'de, str>::deserialize(deserializer)?;
            BASE64
                .decode(text.as_bytes())
                .map(Self)
                .map_err(serde::de::Error::custom)
        } else {
            super::bytes::deserialize_bytes(deserializer).map(Self)
        }
    }
}

impl JsonSchema for CertificateDer {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("CertificateDer")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut map = serde_json::Map::new();
        map.insert("type".to_owned(), "string".into());
        map.insert("contentEncoding".to_owned(), "base64".into());
        map.insert(
            "description".to_owned(),
            "A DER certificate, standard padded base64.".into(),
        );
        schemars::Schema::from(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_json_is_tagged() {
        let v = Verification::Failed {
            reason: "UnknownIssuer".to_owned(),
            overridden: true,
        };
        assert_eq!(
            serde_json::to_value(&v).ok(),
            Some(
                serde_json::json!({"result": "failed", "reason": "UnknownIssuer", "overridden": true})
            )
        );
        assert_eq!(
            serde_json::to_value(Verification::Verified).ok(),
            Some(serde_json::json!({"result": "verified"}))
        );
    }

    fn d(scheme: Scheme, host: &str, port: u16) -> Destination {
        Destination {
            scheme,
            host: host.to_owned(),
            port,
        }
    }

    fn request(target: &str, host: Option<&str>) -> Request {
        use crate::flow::{Headers, HttpVersion, RequestLine, Timing};
        let mut headers = Headers::default();
        if let Some(h) = host {
            headers.push("Host", h);
        }
        Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from(target),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::from(""),
            anomalies: Vec::new(),
            timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
        }
    }

    #[test]
    fn authorities_and_absolute_targets_name_destinations() {
        assert_eq!(
            Destination::of_authority(b" B.test:81 ", Scheme::Http),
            Some(d(Scheme::Http, "b.test", 81))
        );
        assert_eq!(
            Destination::of_authority(b"[::1]", Scheme::Https),
            Some(d(Scheme::Https, "::1", 443))
        );
        assert_eq!(Destination::of_authority(b"a b", Scheme::Http), None);
        assert_eq!(Destination::of_authority(b"a:0", Scheme::Http), None);
        assert_eq!(Destination::of_authority(b"a:+80", Scheme::Http), None);
        assert_eq!(
            Destination::of_absolute_target(b"HTTPS://a.test:8443/x?y"),
            Some(d(Scheme::Https, "a.test", 8443))
        );
        assert_eq!(
            Destination::of_absolute_target(b"http://127.0.0.2:18483"),
            Some(d(Scheme::Http, "127.0.0.2", 18483))
        );
        assert_eq!(Destination::of_absolute_target(b"/x"), None);
        assert_eq!(Destination::of_absolute_target(b"ftp://a.test/"), None);
        assert_eq!(Destination::of_absolute_target(b"http://u@a.test/"), None);
    }

    #[test]
    fn an_edited_absolute_target_moves_and_a_host_moves_only_a_proxied_request() {
        let current = d(Scheme::Http, "127.0.0.1", 18481);
        let before = request("/x", Some("127.0.0.1:18481"));
        let moved = request("http://127.0.0.2:18483/x", Some("127.0.0.2:18483"));
        for host in [HostEdit::HeaderOnly, HostEdit::MovesDestination] {
            assert_eq!(
                Destination::edited(&current, &before, &moved, host),
                d(Scheme::Http, "127.0.0.2", 18483)
            );
        }
        let host_only = request("/x", Some("127.0.0.2"));
        assert_eq!(
            Destination::edited(&current, &before, &host_only, HostEdit::HeaderOnly),
            current
        );
        assert_eq!(
            Destination::edited(&current, &before, &host_only, HostEdit::MovesDestination),
            d(Scheme::Http, "127.0.0.2", 80)
        );
        // An unchanged absolute target keeps where the original went.
        let mapped = request("http://a.test/x", Some("a.test"));
        assert_eq!(
            Destination::edited(&current, &mapped, &mapped, HostEdit::MovesDestination),
            current
        );
        // The target wins over the Host.
        let both = request("https://c.test/", Some("d.test"));
        assert_eq!(
            Destination::edited(&current, &before, &both, HostEdit::MovesDestination),
            d(Scheme::Https, "c.test", 443)
        );
    }

    #[test]
    fn certificate_is_base64_and_round_trips() {
        let cert = CertificateDer(vec![0x30, 0x82, 0xff]);
        let json = serde_json::to_string(&cert).unwrap_or_default();
        assert_eq!(json, "\"MIL/\"");
        assert_eq!(
            serde_json::from_str::<CertificateDer>(&json).ok(),
            Some(cert)
        );
    }
}
