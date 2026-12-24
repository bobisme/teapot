//! Slow and stalling responses, for timeouts and for a proxy that must keep
//! watching its client while the origin says nothing.

use std::collections::HashSet;
use std::io;
use std::sync::{LazyLock, Mutex, PoisonError};

use crate::server::{Conn, Next, Request, Stream};

/// The body `/slow` drips out.
pub const SLOW_BODY: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

/// The bytes `/slow` sends in total, before splitting into pieces.
#[must_use]
pub fn slow_bytes(req: &Request) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 26\r\n".to_vec();
    if req.wants_close() {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if !req.is_head() {
        out.extend_from_slice(SLOW_BODY);
    }
    out
}

/// `/slow?chunk=1&delay_ms=10`: a valid response ([`slow_bytes`]), dripped.
///
/// It is written `chunk` bytes at a time, with a flush and a pause after each, so every boundary falls
/// somewhere awkward: inside the status line, inside a field name, between CR and
/// LF, and inside the body.
///
/// # Errors
/// Fails when the transport fails.
pub async fn slow<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    #[allow(clippy::cast_possible_truncation, reason = "clamped to 4096")]
    let chunk = req.param_u64("chunk", 1).clamp(1, 4096) as usize;
    let delay = req.param_ms("delay_ms", 10, 10_000);
    for piece in slow_bytes(req).chunks(chunk) {
        conn.send(piece).await?;
        conn.pause(delay).await;
    }
    Ok(Next::after(req))
}

/// The head `/stall?phase=body` sends before it stalls.
pub const STALL_HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n0123456789";

/// `/stall?phase=head|body&ms=0`: read the request, then go quiet.
///
/// - `phase=head` (default): send nothing at all.
/// - `phase=body`: send [`STALL_HEAD`] (a head promising 100 bytes, and 10 of
///   them), then nothing.
///
/// With `first=1` the first request for this target on this host is answered at
/// once (`answered`), and only later ones stall.
///
/// With `ms=0` (the default) the stall lasts until the peer closes or the task is
/// cancelled (over HTTP/2 it ends at once: give `ms`); otherwise the connection is closed after `ms` milliseconds (virtual
/// time under the lab runtime). Either way the connection then closes.
///
/// # Errors
/// Fails when the transport fails.
pub async fn stall<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    if req.param("first") == Some("1") && is_first(req) {
        conn.send(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\r\nanswered",
        )
        .await?;
        return Ok(Next::after(req));
    }
    if req.param("phase") == Some("body") {
        conn.send(STALL_HEAD).await?;
    }
    let ms = req.param_ms("ms", 0, 3_600_000);
    if ms.is_zero() {
        conn.wait_for_close().await;
    } else {
        conn.pause(ms).await;
    }
    Ok(Next::Close)
}

/// Whether no request for `req`'s host and target came before it.
fn is_first(req: &Request) -> bool {
    static SEEN: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);
    let host = String::from_utf8_lossy(req.header("host").unwrap_or_default());
    SEEN.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(format!("{host} {}", req.target))
}
