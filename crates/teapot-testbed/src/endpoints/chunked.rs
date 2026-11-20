//! Chunked responses (plain, odd but legal, with trailers) and generated large or
//! endless bodies.

use std::io;

use crate::server::{Conn, Next, Request, Stream};

/// Largest `size` for `/chunked` (one chunk).
const MAX_CHUNK: u64 = 1024 * 1024;
/// Largest `chunks` for `/chunked`.
const MAX_CHUNKS: u64 = 10_000;
/// Write size for generated bodies.
const BLOCK: usize = 64 * 1024;

/// The exact bytes `/chunked/odd` sends after its head. Every line is legal under
/// RFC 9112 section 7.1, but each is a shape a careless parser gets wrong.
pub const ODD_BODY: &[u8] = b"\
0005\r\nhello\r\n\
1;ext\r\n \r\n\
6;name=value;quoted=\"a;b\\\"c\"\r\nworld!\r\n\
A \t;spaced\r\n0123456789\r\n\
1\r\n\r\r\n\
1\r\n\n\r\n\
000;last=yes\r\n\
X-Trailer-One: 1\r\n\
X-Trailer-Two: two\r\n\
\r\n";

/// The decoded body of [`ODD_BODY`].
pub const ODD_DECODED: &[u8] = b"hello world!0123456789\r\n";

/// One chunk: hex size, CRLF, data, CRLF.
#[must_use]
pub fn encode_chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

/// The byte at offset `i` of a generated body: a repeating a-z pattern.
#[must_use]
#[allow(clippy::cast_possible_truncation, reason = "i % 26 fits in a byte")]
pub const fn pattern_byte(i: u64) -> u8 {
    b'a' + (i % 26) as u8
}

/// `len` bytes of the generated pattern starting at offset `start`.
#[must_use]
pub fn pattern_block(start: u64, len: usize) -> Vec<u8> {
    (start..start + len as u64).map(pattern_byte).collect()
}

fn head(extra: &str, req: &Request) -> Vec<u8> {
    let mut h = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n{extra}");
    if req.wants_close() {
        h.push_str("Connection: close\r\n");
    }
    h.push_str("\r\n");
    h.into_bytes()
}

/// `/chunked?chunks=3&size=16&delay_ms=0`: a chunked body of the generated pattern,
/// one write and flush per chunk, so a streaming proxy sees them arrive one at a
/// time.
///
/// # Errors
/// Fails when the transport fails.
pub async fn chunked<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let chunks = req.param_u64("chunks", 3).min(MAX_CHUNKS);
    let size = req.param_u64("size", 16).clamp(1, MAX_CHUNK);
    let delay = req.param_ms("delay_ms", 0, 60_000);
    conn.send(&head("Transfer-Encoding: chunked\r\n", req))
        .await?;
    if !req.is_head() {
        for i in 0..chunks {
            if i > 0 {
                conn.pause(delay).await;
            }
            #[allow(clippy::cast_possible_truncation, reason = "size is at most MAX_CHUNK")]
            let data = pattern_block(i * size, size as usize);
            conn.send(&encode_chunk(&data)).await?;
        }
        conn.send(b"0\r\n\r\n").await?;
    }
    Ok(Next::after(req))
}

/// `/chunked/odd`: [`ODD_BODY`], legal chunking in odd shapes.
///
/// It is sent in one write: leading zeros in a size, upper-case
/// hex, whitespace before an extension, chunk extensions with and without values
/// (one quoted, holding `;` and an escaped quote), chunks whose data is a space, a
/// CR and an LF, a last chunk written `000` with an extension, and two trailer
/// fields. Decodes to [`ODD_DECODED`].
///
/// # Errors
/// Fails when the transport fails.
pub async fn odd<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let mut out = head(
        "Transfer-Encoding: chunked\r\nTrailer: X-Trailer-One, X-Trailer-Two\r\n",
        req,
    );
    if !req.is_head() {
        out.extend_from_slice(ODD_BODY);
    }
    conn.send(&out).await?;
    Ok(Next::after(req))
}

/// `/chunked/trailers`: two chunks (`hello `, `world`) then the trailer fields
/// `X-Checksum` and `X-Done`, announced by a `Trailer` header.
///
/// # Errors
/// Fails when the transport fails.
pub async fn trailers<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let mut h = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum, X-Done\r\n",
    );
    if req.wants_close() {
        h.push_str("Connection: close\r\n");
    }
    h.push_str("\r\n");
    let mut out = h.into_bytes();
    if !req.is_head() {
        out.extend_from_slice(&encode_chunk(b"hello "));
        out.extend_from_slice(&encode_chunk(b"world"));
        out.extend_from_slice(b"0\r\nX-Checksum: 5eb63bbbe01eeed0\r\nX-Done: yes\r\n\r\n");
    }
    conn.send(&out).await?;
    Ok(Next::after(req))
}

/// `/large?bytes=N&framing=length|chunked`: `N` bytes (default 1 MiB) of the
/// generated pattern, produced block by block and never held whole.
///
/// # Errors
/// Fails when the transport fails (normal when the peer stops reading).
pub async fn large<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let total = req.param_u64("bytes", 1024 * 1024);
    let chunked = req.param("framing") == Some("chunked");
    if chunked {
        conn.send(&head("Transfer-Encoding: chunked\r\n", req))
            .await?;
    } else {
        conn.send(&head(&format!("Content-Length: {total}\r\n"), req))
            .await?;
    }
    if req.is_head() {
        return Ok(Next::after(req));
    }
    let mut sent = 0u64;
    while sent < total {
        if conn.cx.is_cancel_requested() {
            return Ok(Next::Close);
        }
        #[allow(clippy::cast_possible_truncation, reason = "bounded by BLOCK")]
        let n = (total - sent).min(BLOCK as u64) as usize;
        let block = pattern_block(sent, n);
        if chunked {
            conn.send(&encode_chunk(&block)).await?;
        } else {
            conn.send(&block).await?;
        }
        sent += n as u64;
    }
    if chunked {
        conn.send(b"0\r\n\r\n").await?;
    }
    Ok(Next::after(req))
}

/// `/endless?block=65536&delay_ms=0`: a chunked body that never ends.
///
/// The generated pattern, sent one `block`-byte chunk at a time with an optional pause between.
/// It stops when the peer goes away or the task is cancelled, and the connection
/// is then closed.
///
/// # Errors
/// Fails when the transport fails, which is how a departed peer shows up.
pub async fn endless<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    #[allow(clippy::cast_possible_truncation, reason = "clamped to BLOCK")]
    let block = req.param_u64("block", BLOCK as u64).clamp(1, BLOCK as u64) as usize;
    let delay = req.param_ms("delay_ms", 0, 60_000);
    conn.send(&head("Transfer-Encoding: chunked\r\n", req))
        .await?;
    if req.is_head() {
        return Ok(Next::after(req));
    }
    let mut sent = 0u64;
    while !conn.cx.is_cancel_requested() {
        conn.send(&encode_chunk(&pattern_block(sent, block)))
            .await?;
        sent += block as u64;
        conn.pause(delay).await;
    }
    Ok(Next::Close)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_encoding() {
        assert_eq!(encode_chunk(b"abc"), b"3\r\nabc\r\n");
        assert_eq!(encode_chunk(&[0; 255])[..4], *b"ff\r\n");
    }

    #[test]
    fn pattern_is_offset_stable() {
        assert_eq!(pattern_block(0, 30)[26..], pattern_block(26, 4)[..]);
    }

    /// Decode [`ODD_BODY`] by the RFC 9112 grammar, as a check on the constant.
    #[test]
    fn odd_body_decodes_to_the_documented_bytes() {
        let mut rest = ODD_BODY;
        let mut decoded = Vec::new();
        loop {
            let eol = rest
                .windows(2)
                .position(|w| w == b"\r\n")
                .expect("size line");
            let line = std::str::from_utf8(&rest[..eol]).expect("ascii");
            rest = &rest[eol + 2..];
            let size_text = line.split([';', ' ', '\t']).next().expect("size");
            let size = usize::from_str_radix(size_text, 16).expect("hex");
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(&rest[..size]);
            assert_eq!(&rest[size..size + 2], b"\r\n");
            rest = &rest[size + 2..];
        }
        assert_eq!(decoded, ODD_DECODED);
        assert!(rest.ends_with(b"X-Trailer-Two: two\r\n\r\n"));
    }
}
