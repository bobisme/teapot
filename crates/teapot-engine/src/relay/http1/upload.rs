//! An upload that watches for the server's answer, and the lingering close
//! after an answer that cut an upload short (bn-22q).
//!
//! A server may answer before it has read the whole request (`413`, `401`,
//! `417`) and stop reading. A write that only waits for room would then wait
//! for the upstream idle timeout while the answer sits unread. So every
//! upstream write of the proxy loop is [`write_or_read`]: the write and a
//! read of the upstream are polled together in the connection's own task,
//! and the first answer byte ends the wait with the write's progress kept.
//! The caller keeps the unwritten rest (at most the one piece it was
//! writing) and looks at the answer first: an interim `1xx` and the write
//! goes on; a final head and the rest is dropped (RFC 9112 9.3: a server
//! that does not read the whole body closes the connection after its
//! response, so the upstream is not reused).
//!
//! When the answer cut the client's upload short, the client connection is
//! closed (the response says `Connection: close`) in stages, per RFC 9112
//! 9.6: [`linger`] half-closes it and reads and drops what the client still
//! sends, until the client closes or a bound runs out, so the client's TCP
//! stack does not reset away the response before the client read it.
//!
//! Owner: bn-22q (under bn-2g9's `relay::http1`).

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::types::Time;

use super::super::timeouts::remaining;
use crate::stream::read_some;

/// The longest a lingering close lasts in all.
pub const LINGER_TOTAL: Duration = Duration::from_secs(30);

/// The longest a lingering close waits for the client's next byte.
pub const LINGER_SILENCE: Duration = Duration::from_secs(5);

/// How [`write_or_read`] ended.
#[derive(Debug)]
pub enum Sent {
    /// Every byte was written and flushed, or the write failed.
    Written(io::Result<()>),
    /// The upstream answered first: bytes read into the buffer (0 is its end
    /// of stream), or the read failed. The write's progress is in `written`.
    Answer(io::Result<usize>),
}

/// Writes `bytes[*written..]` to `stream`, reading it at the same time when
/// `read` is set (module docs). `written` counts the bytes written so far,
/// also when the future is dropped before it ends. The read is polled
/// first, so an answer that is already there is seen before more is sent.
pub async fn write_or_read<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    written: &mut usize,
    buf: &mut [u8],
    read: bool,
) -> Sent {
    poll_fn(|task| {
        if read {
            let mut rb = ReadBuf::new(buf);
            match Pin::new(&mut *stream).poll_read(task, &mut rb) {
                Poll::Ready(Ok(())) => return Poll::Ready(Sent::Answer(Ok(rb.filled().len()))),
                Poll::Ready(Err(e)) => return Poll::Ready(Sent::Answer(Err(e))),
                Poll::Pending => {}
            }
        }
        while *written < bytes.len() {
            match Pin::new(&mut *stream).poll_write(task, &bytes[*written..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Sent::Written(Err(io::ErrorKind::WriteZero.into())));
                }
                Poll::Ready(Ok(n)) => *written += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Sent::Written(Err(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut *stream).poll_flush(task).map(Sent::Written)
    })
    .await
}

/// Half-closes `client` and reads and drops what it still sends, until it
/// closes, a read fails, or the bounds run out: [`LINGER_SILENCE`] between
/// bytes, [`LINGER_TOTAL`] in all, each at most `idle` (module docs). Holds
/// one piece of `piece` bytes, whatever the client sends.
pub async fn linger<S: AsyncRead + AsyncWrite + Unpin>(
    cx: &Cx,
    client: &mut S,
    idle: Duration,
    piece: usize,
) {
    let total = LINGER_TOTAL.min(idle);
    let silence = LINGER_SILENCE.min(idle);
    let shut = asupersync::io::AsyncWriteExt::shutdown(&mut *client);
    if !matches!(
        asupersync::time::timeout(cx.now(), silence, shut).await,
        Ok(Ok(()))
    ) {
        return;
    }
    let start: Time = cx.now();
    let mut sink = vec![0_u8; piece.max(1)];
    while let Some(left) = remaining(cx, start, total) {
        let read = read_some(&mut *client, &mut sink);
        match asupersync::time::timeout(cx.now(), left.min(silence), read).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return,
        }
    }
}
