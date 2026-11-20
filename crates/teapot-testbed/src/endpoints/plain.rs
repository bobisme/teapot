//! Ordinary endpoints: the path table, a fixed body, request echoes, a status code
//! and `Expect: 100-continue` handling.

use std::fmt::Write as _;
use std::io;

use sha2::{Digest, Sha256};

use crate::routes;
use crate::server::{Conn, Next, Request, Stream};

const TEXT: (&str, &str) = ("Content-Type", "text/plain");

/// The body `/hello` sends.
pub const HELLO: &[u8] = b"hello from the testbed\n";

/// Lower-case hex SHA-256 of `bytes`, as `/echo` reports bodies.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `/`: the path table.
///
/// # Errors
/// Fails when the transport fails.
pub async fn index<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let body = format!("teapot-testbed paths:\n{}", routes::table_text());
    conn.respond(req, 200, &[TEXT], body.as_bytes()).await
}

/// `/hello`: a short fixed body ([`HELLO`]) with `Content-Length`.
///
/// # Errors
/// Fails when the transport fails.
pub async fn hello<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    conn.respond(req, 200, &[TEXT], HELLO).await
}

/// The text `/echo` answers with for `req` and `body`: one line per item, headers
/// in received order and spelling, then the body's length and SHA-256.
///
/// ```text
/// method: POST
/// target: /echo?x=1
/// version: HTTP/1.1
/// header: Host: example.test
/// header: Content-Length: 3
/// body-length: 3
/// body-sha256: ba7816bf…
/// ```
#[must_use]
pub fn echo_text(req: &Request, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "method: {}\ntarget: {}\nversion: HTTP/1.{}\n",
        req.method, req.target, req.minor
    )
    .into_bytes();
    for (n, v) in &req.headers {
        out.extend_from_slice(b"header: ");
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.push(b'\n');
    }
    out.extend_from_slice(
        format!(
            "body-length: {}\nbody-sha256: {}\n",
            body.len(),
            sha256_hex(body)
        )
        .as_bytes(),
    );
    out
}

/// `/echo`: what the origin received, as [`echo_text`].
///
/// A test can assert what a proxy sent (method, target, headers in order, body hash). Reads the body
/// (answering `Expect: 100-continue`), up to the server's body limit.
///
/// # Errors
/// Fails when the transport fails or the request body is malformed.
pub async fn echo<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let body = conn.read_body(req, true).await?;
    let out = echo_text(req, &body);
    conn.respond(req, 200, &[TEXT], &out).await
}

/// `/echo/raw`: the request head exactly as received, byte for byte, followed by
/// the decoded body, as `application/octet-stream`.
///
/// # Errors
/// Fails when the transport fails or the request body is malformed.
pub async fn echo_raw<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let body = conn.read_body(req, true).await?;
    let mut out = req.raw.clone();
    out.extend_from_slice(&body);
    conn.respond(
        req,
        200,
        &[("Content-Type", "application/octet-stream")],
        &out,
    )
    .await
}

/// `/status?code=N`: an empty response with status `N` (200 to 599).
///
/// # Errors
/// Fails when the transport fails.
pub async fn status<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let code = u16::try_from(req.param_u64("code", 200).clamp(200, 599)).unwrap_or(200);
    conn.respond(req, code, &[], b"").await
}

/// `/expect?mode=...`: `Expect: 100-continue`.
///
/// - `continue` (default): answer `100 Continue` before reading the body.
/// - `silent`: read the body without sending `100`, as a server that ignores `Expect`.
/// - `reject`: answer `417` straight away, leave the body unread and close.
///
/// The final answer is `200` with `received N bytes`.
///
/// # Errors
/// Fails when the transport fails or the request body is malformed.
pub async fn expect<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let mode = req.param("mode").unwrap_or("continue");
    if mode == "reject" {
        conn.send(
            b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await?;
        return Ok(Next::Close);
    }
    let body = conn.read_body(req, mode == "continue").await?;
    let text = format!("received {} bytes\n", body.len());
    conn.respond(req, 200, &[TEXT], text.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_of_abc() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn echo_keeps_header_order_and_spelling() {
        let (req, _) =
            Request::parse(b"PUT /echo?a HTTP/1.1\r\nX-B: 2\r\nhost: h\r\nX-A: 1\r\n\r\n")
                .expect("valid")
                .expect("complete");
        let text = String::from_utf8(echo_text(&req, b"abc")).expect("utf-8");
        assert_eq!(
            text,
            "method: PUT\ntarget: /echo?a\nversion: HTTP/1.1\nheader: X-B: 2\nheader: host: h\nheader: X-A: 1\n\
             body-length: 3\nbody-sha256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
        );
    }
}
