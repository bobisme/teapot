//! A `WebSocket` echo endpoint written at the frame level.
//!
//! Text and binary messages (and their fragments) are echoed frame for frame, pings
//! are answered with pongs, a close frame is answered with a close frame. Client
//! frames must be masked; an unmasked frame ends the connection with code 1002.

use std::io;

use asupersync::net::websocket::compute_accept_key;

use crate::server::{Conn, Next, Request, Stream};

/// Largest frame payload the echo accepts.
const MAX_PAYLOAD: usize = 1024 * 1024;

/// A decoded client frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// FIN bit.
    pub fin: bool,
    /// Opcode (low four bits of byte 0).
    pub opcode: u8,
    /// Unmasked payload.
    pub payload: Vec<u8>,
}

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The client did not mask the frame.
    #[error("client frame is not masked")]
    Unmasked,
    /// The payload is larger than the echo accepts.
    #[error("payload larger than {MAX_PAYLOAD} bytes")]
    TooLarge,
    /// Reserved bits set, or a control frame that is fragmented or too long.
    #[error("protocol violation")]
    Protocol,
}

impl FrameError {
    /// The close code to answer with.
    #[must_use]
    pub const fn close_code(self) -> u16 {
        match self {
            Self::TooLarge => 1009,
            Self::Unmasked | Self::Protocol => 1002,
        }
    }
}

/// Decode one client frame from the start of `buf`. `Ok(None)` means more bytes are
/// needed; `Ok(Some((frame, used)))` consumed `used` bytes.
///
/// # Errors
/// [`FrameError`] when the frame is not acceptable.
pub fn parse_frame(buf: &[u8]) -> Result<Option<(Frame, usize)>, FrameError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let (b0, b1) = (buf[0], buf[1]);
    if b0 & 0x70 != 0 {
        return Err(FrameError::Protocol);
    }
    if b1 & 0x80 == 0 {
        return Err(FrameError::Unmasked);
    }
    let opcode = b0 & 0x0f;
    let (len, mut at) = match b1 & 0x7f {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[2..10]);
            let n = u64::from_be_bytes(b);
            if n > MAX_PAYLOAD as u64 {
                return Err(FrameError::TooLarge);
            }
            #[allow(
                clippy::cast_possible_truncation,
                reason = "checked against MAX_PAYLOAD"
            )]
            (n as usize, 10)
        }
        n => (usize::from(n), 2),
    };
    if len > MAX_PAYLOAD {
        return Err(FrameError::TooLarge);
    }
    if opcode >= 8 && (b0 & 0x80 == 0 || len > 125) {
        return Err(FrameError::Protocol);
    }
    if buf.len() < at + 4 + len {
        return Ok(None);
    }
    let key = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
    at += 4;
    let payload = buf[at..at + len]
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % 4])
        .collect();
    Ok(Some((
        Frame {
            fin: b0 & 0x80 != 0,
            opcode,
            payload,
        },
        at + len,
    )))
}

/// Encode a server frame (never masked).
#[must_use]
pub fn encode_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![if fin { 0x80 } else { 0 } | (opcode & 0x0f)];
    let n = payload.len();
    match (u8::try_from(n), u16::try_from(n)) {
        (Ok(small), _) if small < 126 => out.push(small),
        (_, Ok(medium)) => {
            out.push(126);
            out.extend_from_slice(&medium.to_be_bytes());
        }
        _ => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// `/ws`: upgrade, then echo.
///
/// # Errors
/// Fails when the transport fails.
pub async fn echo<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let key = req
        .header("sec-websocket-key")
        .map(|k| String::from_utf8_lossy(k).trim().to_string());
    let upgrade = req.header_has_token("upgrade", "websocket")
        && req.header_has_token("connection", "upgrade");
    let Some(key) = key.filter(|_| upgrade && req.method == "GET") else {
        conn.respond(
            req,
            400,
            &[("Content-Type", "text/plain")],
            b"expected a WebSocket upgrade request\n",
        )
        .await?;
        return Ok(Next::Close);
    };
    let accept = compute_accept_key(&key);
    conn.send(
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match parse_frame(&buf) {
            Ok(Some((frame, used))) => {
                buf.drain(..used);
                match frame.opcode {
                    8 => {
                        let code = frame.payload.get(..2).unwrap_or(&[]).to_vec();
                        conn.send(&encode_frame(true, 8, &code)).await?;
                        return Ok(Next::Close);
                    }
                    9 => conn.send(&encode_frame(true, 10, &frame.payload)).await?,
                    10 => {}
                    op => {
                        conn.send(&encode_frame(frame.fin, op, &frame.payload))
                            .await?;
                    }
                }
            }
            Ok(None) => {
                let more = conn.read_some().await?;
                if more.is_empty() {
                    return Ok(Next::Close);
                }
                buf.extend_from_slice(&more);
            }
            Err(e) => {
                conn.send(&encode_frame(true, 8, &e.close_code().to_be_bytes()))
                    .await?;
                return Ok(Next::Close);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let key = [1u8, 2, 3, 4];
        let mut out = encode_frame(fin, opcode, payload);
        out[1] |= 0x80;
        let at = out.len() - payload.len();
        let masked: Vec<u8> = payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % 4])
            .collect();
        out.truncate(at);
        out.extend_from_slice(&key);
        out.extend_from_slice(&masked);
        out
    }

    #[test]
    fn round_trip_all_length_forms() {
        for len in [0usize, 5, 125, 126, 300, 65_535, 65_536] {
            let payload = vec![7u8; len];
            let wire = masked(true, 2, &payload);
            let (f, used) = parse_frame(&wire).expect("valid").expect("complete");
            assert_eq!(used, wire.len());
            assert_eq!(f.payload, payload);
            // Every strict prefix needs more bytes.
            for cut in [0, 1, wire.len() / 2, wire.len() - 1] {
                assert_eq!(parse_frame(&wire[..cut]), Ok(None), "len {len} cut {cut}");
            }
        }
    }

    #[test]
    fn refuses_bad_frames() {
        assert_eq!(parse_frame(&[0x81, 0x00]), Err(FrameError::Unmasked));
        assert_eq!(
            parse_frame(&[0xc1, 0x80, 0, 0, 0, 0]),
            Err(FrameError::Protocol)
        );
        assert_eq!(
            parse_frame(&masked(false, 9, b"x")),
            Err(FrameError::Protocol)
        );
        let mut huge = vec![0x82, 0xff];
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(parse_frame(&huge), Err(FrameError::TooLarge));
    }

    #[test]
    fn accept_key_matches_rfc_6455() {
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
