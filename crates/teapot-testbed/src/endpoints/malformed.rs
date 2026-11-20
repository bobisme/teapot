//! Responses that an HTTP library would refuse to write.
//!
//! Each is a fixed byte string, public so a test can compare what a proxy captured or relayed with
//! what was sent. They exist so teapot's tolerant capture and strict forwarding
//! can be tested: the proxy must record what it can and must not pass on a
//! framing it cannot trust.
//!
//! Every endpoint here closes the connection after its response, except
//! `/malformed/head-cl`, which is legal.

use std::io;

use crate::server::{Conn, Next, Request, Stream};

/// `/malformed/dup-cl`.
pub const DUP_CL: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\nContent-Type: text/plain\r\n\r\nhello";
/// `/malformed/cl-te`.
pub const CL_TE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
/// `/malformed/bad-chunk`.
pub const BAD_CHUNK: &[u8] =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\nzz\r\nworld\r\n0\r\n\r\n";
/// `/malformed/chunk-overflow`: a chunk size of 2^76 - 1, which overflows 64 bits.
pub const CHUNK_OVERFLOW: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\nfffffffffffffffffff\r\nworld\r\n0\r\n\r\n";
/// `/malformed/no-last-chunk`: two chunks, then the connection closes.
pub const NO_LAST_CHUNK: &[u8] =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n6\r\n world\r\n";
/// `/malformed/short-chunked`: a chunk that promises 16 bytes, 4 sent, then close.
pub const SHORT_CHUNKED: &[u8] =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n10\r\nabcd";
/// `/malformed/bare-lf`: status line and fields end in a bare LF.
pub const BARE_LF: &[u8] = b"HTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 5\n\nhello";
/// `/malformed/obs-fold`: a field value continued on the next line (obsolete line
/// folding, RFC 9112 section 5.2).
pub const OBS_FOLD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Folded: first\r\n  second\r\n\tthird\r\nContent-Length: 5\r\n\r\nhello";
/// `/malformed/no-framing`: neither length nor chunking; the body ends at close.
pub const NO_FRAMING: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nhello";

/// Send `bytes` and close the connection.
async fn send_and_close<S: Stream>(conn: &mut Conn<S>, bytes: &[u8]) -> io::Result<Next> {
    conn.send(bytes).await?;
    Ok(Next::Close)
}

/// `/malformed/dup-cl`: [`DUP_CL`], `Content-Length: 5` and `Content-Length: 6`
/// with a 5-byte body. RFC 9112 6.3 says a recipient must treat this as an error.
///
/// # Errors
/// Fails when the transport fails.
pub async fn dup_content_length<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, DUP_CL).await
}

/// `/malformed/cl-te`: [`CL_TE`], two framings that disagree.
///
/// `Content-Length: 5` together with
/// `Transfer-Encoding: chunked`; the body is a valid chunked `hello`, 15 bytes on
/// the wire, so the two framings disagree about where the response ends.
///
/// # Errors
/// Fails when the transport fails.
pub async fn content_length_and_te<S: Stream>(
    conn: &mut Conn<S>,
    _req: &Request,
) -> io::Result<Next> {
    send_and_close(conn, CL_TE).await
}

/// The bytes `/malformed/short-body?sent=N` sends: a head promising 100 bytes and
/// `N` (at most 99) of them.
#[must_use]
pub fn short_body_bytes(sent: u64) -> Vec<u8> {
    let mut out =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n".to_vec();
    #[allow(clippy::cast_possible_truncation, reason = "at most 99")]
    out.extend(std::iter::repeat_n(b'x', sent.min(99) as usize));
    out
}

/// `/malformed/short-body?sent=40`: [`short_body_bytes`], then close: the
/// connection ends mid-body.
///
/// # Errors
/// Fails when the transport fails.
pub async fn short_body<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    send_and_close(conn, &short_body_bytes(req.param_u64("sent", 40))).await
}

/// `/malformed/short-chunked`: [`SHORT_CHUNKED`], then close mid-chunk.
///
/// # Errors
/// Fails when the transport fails.
pub async fn short_chunked<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, SHORT_CHUNKED).await
}

/// `/malformed/head-cl`: a `HEAD` answer with a non-zero `Content-Length`.
///
/// To `HEAD`, `Content-Length: 1234` and no body (which is
/// correct); to anything else the same head and 1234 bytes. A proxy must not wait
/// for a body that a `HEAD` response never has. Keeps the connection open.
///
/// # Errors
/// Fails when the transport fails.
pub async fn head_content_length<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let mut out =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1234\r\n".to_vec();
    if req.wants_close() {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if !req.is_head() {
        out.extend(std::iter::repeat_n(b'h', 1234));
    }
    conn.send(&out).await?;
    Ok(Next::after(req))
}

/// `/malformed/bad-chunk`: [`BAD_CHUNK`], whose second chunk size is `zz`.
///
/// # Errors
/// Fails when the transport fails.
pub async fn bad_chunk<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, BAD_CHUNK).await
}

/// `/malformed/chunk-overflow`: [`CHUNK_OVERFLOW`].
///
/// # Errors
/// Fails when the transport fails.
pub async fn chunk_overflow<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, CHUNK_OVERFLOW).await
}

/// `/malformed/no-last-chunk`: [`NO_LAST_CHUNK`], chunks with no final `0` chunk.
///
/// # Errors
/// Fails when the transport fails.
pub async fn no_last_chunk<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, NO_LAST_CHUNK).await
}

/// `/malformed/bare-lf`: [`BARE_LF`].
///
/// # Errors
/// Fails when the transport fails.
pub async fn bare_lf<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, BARE_LF).await
}

/// `/malformed/obs-fold`: [`OBS_FOLD`].
///
/// # Errors
/// Fails when the transport fails.
pub async fn obs_fold<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, OBS_FOLD).await
}

/// `/malformed/no-framing`: [`NO_FRAMING`], a body delimited by closing the
/// connection.
///
/// # Errors
/// Fails when the transport fails.
pub async fn no_framing<S: Stream>(conn: &mut Conn<S>, _req: &Request) -> io::Result<Next> {
    send_and_close(conn, NO_FRAMING).await
}
