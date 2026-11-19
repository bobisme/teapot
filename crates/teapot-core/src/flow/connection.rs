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
