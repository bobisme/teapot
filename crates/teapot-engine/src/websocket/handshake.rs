//! The WebSocket handshake as the relay sees it (RFC 6455 section 4).
//!
//! - [`forward_extension_offer`]: a `Sec-WebSocket-Extensions` offer that
//!   names only `permessage-deflate`, which teapot can read, goes upstream as
//!   the client sent it (bn-3s5la); any other offer is removed from the
//!   request, so the server cannot choose an extension teapot does not know.
//!   Removing it is forwarding normalisation, like removing hop-by-hop
//!   headers: done for every WebSocket upgrade, not a stage edit, so it does
//!   not change the request's provenance. The flow records the request as
//!   received (with the offer) and as sent.
//! - [`check`]: after a `101`, decides whether the switch is a valid
//!   WebSocket handshake (the request asked for it with a key, the response
//!   agreed with the matching `Sec-WebSocket-Accept`). Only then are the
//!   streams parsed as frames; any other `101` is relayed as a raw tunnel and
//!   the flow tagged. Where a hook or an intercept rule covers the flow, the
//!   relay closes a WebSocket that is not valid instead (bn-3dgxq).
//!
//! Owner: bn-qap.

use asupersync::net::websocket::compute_accept_key;
use teapot_core::flow::Headers;

use super::deflate::{self, Answer};

/// Tag on a flow whose `101` was relayed as raw bytes, not parsed as frames.
pub const RAW_UPGRADE_TAG: &str = "upgrade-raw";
/// Prefix of the tag naming why a WebSocket handshake was not accepted
/// (`websocket-handshake:<reason>`).
pub const HANDSHAKE_TAG_PREFIX: &str = "websocket-handshake:";
/// Tag on a WebSocket flow whose server answered with an extension that the
/// offer does not allow: no data message is read, and payloads may be
/// compressed bytes.
pub const COMPRESSED_TAG: &str = "websocket-compressed";

/// What a `101` turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    /// A valid WebSocket handshake: parse frames for capture.
    WebSocket {
        /// What the server answered to the extension offer.
        extensions: Answer,
    },
    /// Not WebSocket at all (another `Upgrade` protocol): relay raw.
    OtherProtocol,
    /// The request asked for WebSocket but the handshake is not valid:
    /// relay raw, or close where a hook or an intercept rule covers it.
    Invalid(Invalid),
}

/// Why a WebSocket handshake is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Invalid {
    /// The request had no single `Sec-WebSocket-Key`.
    #[error("the request has no single Sec-WebSocket-Key")]
    NoKey,
    /// The request's `Connection` header does not name `upgrade`.
    #[error("the request's Connection header does not name upgrade")]
    RequestConnection,
    /// The response does not say `Upgrade: websocket`.
    #[error("the response does not upgrade to websocket")]
    ResponseUpgrade,
    /// The response's `Connection` header does not name `upgrade`.
    #[error("the response's Connection header does not name upgrade")]
    ResponseConnection,
    /// `Sec-WebSocket-Accept` is missing or does not match the key.
    #[error("Sec-WebSocket-Accept is missing or does not match the key")]
    Accept,
}

impl Invalid {
    /// Short kebab-case name for the tag.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoKey => "no-key",
            Self::RequestConnection => "request-connection",
            Self::ResponseUpgrade => "response-upgrade",
            Self::ResponseConnection => "response-connection",
            Self::Accept => "accept-mismatch",
        }
    }
}

/// True when `headers` ask for a WebSocket upgrade (`Upgrade` names
/// `websocket`).
#[must_use]
pub fn asks_for_websocket(headers: &Headers) -> bool {
    has_token(headers, b"upgrade", b"websocket")
}

/// Removes the extension offer from a WebSocket upgrade request about to go
/// upstream, unless teapot can read what it may lead to (module docs).
pub fn forward_extension_offer(headers: &mut Headers) {
    if !deflate::forwardable(headers) {
        strip_extension_offer(headers);
    }
}

/// Removes the `Sec-WebSocket-Extensions` offer from a WebSocket upgrade
/// request about to go upstream (module docs). Other requests are left
/// alone. Returns how many header lines were removed.
pub fn strip_extension_offer(headers: &mut Headers) -> usize {
    if asks_for_websocket(headers) {
        headers.remove_all(b"sec-websocket-extensions")
    } else {
        0
    }
}

/// What a `101` with these heads is: `request` as sent upstream,
/// `response` as received (module docs).
#[must_use]
pub fn check(request: &Headers, response: &Headers) -> Switch {
    if !asks_for_websocket(request) {
        return Switch::OtherProtocol;
    }
    match validate(request, response) {
        Ok(()) => Switch::WebSocket {
            extensions: deflate::negotiate(request, response),
        },
        Err(invalid) => Switch::Invalid(invalid),
    }
}

fn validate(request: &Headers, response: &Headers) -> Result<(), Invalid> {
    if !has_token(request, b"connection", b"upgrade") {
        return Err(Invalid::RequestConnection);
    }
    let mut keys = request.get_all(b"sec-websocket-key");
    let key = match (keys.next(), keys.next()) {
        (Some(key), None) => trim(key),
        _ => return Err(Invalid::NoKey),
    };
    let key = std::str::from_utf8(key)
        .ok()
        .filter(|k| !k.is_empty())
        .ok_or(Invalid::NoKey)?;
    if !has_token(response, b"upgrade", b"websocket") {
        return Err(Invalid::ResponseUpgrade);
    }
    if !has_token(response, b"connection", b"upgrade") {
        return Err(Invalid::ResponseConnection);
    }
    let mut accepts = response.get_all(b"sec-websocket-accept");
    match (accepts.next(), accepts.next()) {
        (Some(accept), None) if trim(accept) == compute_accept_key(key).as_bytes() => Ok(()),
        _ => Err(Invalid::Accept),
    }
}

/// True when some `name` header has `token` in its comma-separated list
/// (ASCII case-insensitive).
fn has_token(headers: &Headers, name: &[u8], token: &[u8]) -> bool {
    headers.get_all(name).any(|value| {
        value
            .split(|&b| b == b',')
            .any(|t| trim(t).eq_ignore_ascii_case(token))
    })
}

const fn trim(bytes: &[u8]) -> &[u8] {
    bytes.trim_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        let mut h = Headers::new();
        for (n, v) in pairs {
            h.push(n.as_bytes(), v.as_bytes());
        }
        h
    }

    // RFC 6455 section 1.3's example.
    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn request() -> Headers {
        headers(&[
            ("Host", "h"),
            ("Upgrade", "websocket"),
            ("Connection", "keep-alive, Upgrade"),
            ("Sec-WebSocket-Key", KEY),
            ("Sec-WebSocket-Version", "13"),
        ])
    }

    fn response(accept: &str) -> Headers {
        headers(&[
            ("Upgrade", "WebSocket"),
            ("Connection", "upgrade"),
            ("Sec-WebSocket-Accept", accept),
        ])
    }

    #[test]
    fn a_valid_handshake_is_websocket() {
        assert_eq!(
            check(&request(), &response(ACCEPT)),
            Switch::WebSocket {
                extensions: Answer::None
            }
        );
    }

    #[test]
    fn a_wrong_accept_is_invalid() {
        assert_eq!(
            check(&request(), &response("AAAAAAAAAAAAAAAAAAAAAAAAAAA=")),
            Switch::Invalid(Invalid::Accept)
        );
        let mut twice = response(ACCEPT);
        twice.push("Sec-WebSocket-Accept", ACCEPT);
        assert_eq!(check(&request(), &twice), Switch::Invalid(Invalid::Accept));
    }

    #[test]
    fn missing_pieces_are_named() {
        let mut no_key = request();
        no_key.remove_all(b"sec-websocket-key");
        assert_eq!(
            check(&no_key, &response(ACCEPT)),
            Switch::Invalid(Invalid::NoKey)
        );
        let mut no_conn = request();
        no_conn.set(b"connection", "keep-alive");
        assert_eq!(
            check(&no_conn, &response(ACCEPT)),
            Switch::Invalid(Invalid::RequestConnection)
        );
        let mut resp = response(ACCEPT);
        resp.set(b"upgrade", "h2c");
        assert_eq!(
            check(&request(), &resp),
            Switch::Invalid(Invalid::ResponseUpgrade)
        );
        let mut resp = response(ACCEPT);
        resp.remove_all(b"connection");
        assert_eq!(
            check(&request(), &resp),
            Switch::Invalid(Invalid::ResponseConnection)
        );
    }

    #[test]
    fn another_protocol_is_not_websocket() {
        let req = headers(&[("Upgrade", "h2c"), ("Connection", "upgrade")]);
        assert_eq!(check(&req, &response(ACCEPT)), Switch::OtherProtocol);
    }

    #[test]
    fn an_extension_in_the_response_is_noted() {
        let mut resp = response(ACCEPT);
        resp.push("Sec-WebSocket-Extensions", "permessage-deflate");
        assert_eq!(
            check(&request(), &resp),
            Switch::WebSocket {
                extensions: Answer::Invalid
            }
        );
    }

    #[test]
    fn the_offer_is_stripped_only_from_websocket_upgrades() {
        let mut req = request();
        req.push(
            "Sec-WebSocket-Extensions",
            "permessage-deflate; client_max_window_bits",
        );
        req.push("sec-websocket-extensions", "x-other");
        assert_eq!(strip_extension_offer(&mut req), 2);
        assert!(!req.contains(b"sec-websocket-extensions"));
        assert_eq!(req.len(), request().len());
        let mut other = headers(&[("Sec-WebSocket-Extensions", "x")]);
        assert_eq!(strip_extension_offer(&mut other), 0);
        assert!(other.contains(b"sec-websocket-extensions"));
    }

    #[test]
    fn only_an_offer_teapot_can_read_goes_upstream() {
        let offer = "permessage-deflate; client_max_window_bits";
        let mut browser = request();
        browser.push("Sec-WebSocket-Extensions", offer);
        let before = browser.clone();
        forward_extension_offer(&mut browser);
        assert_eq!(browser, before);
        let mut resp = response(ACCEPT);
        resp.push("Sec-WebSocket-Extensions", "permessage-deflate");
        assert!(matches!(
            check(&browser, &resp),
            Switch::WebSocket {
                extensions: Answer::Deflate(_)
            }
        ));
        browser.push("Sec-WebSocket-Extensions", "x-other");
        forward_extension_offer(&mut browser);
        assert!(!browser.contains(b"sec-websocket-extensions"));
    }
}
