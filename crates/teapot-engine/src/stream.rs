//! Stream trait bounds and I/O error rules.
//!
//! Every piece of connection code is generic over [`ConnStream`], so the lab's
//! `VirtualTcpStream` and a real `TcpStream` run the same code (plan 14).
//!
//! Two rules from spikes 1 and 4 that std conventions get wrong, decided here
//! in one place by [`classify_read_error`]:
//!
//! - `Interrupted` means the task was cancelled (asupersync returns it from
//!   every read and write once the task's `Cx` is cancelled). It means stop,
//!   never retry: a std-style retry loop hangs a cancelled task.
//! - `UnexpectedEof` from a TLS peer that closed without `close_notify` is a
//!   clean end between messages (browsers do it routinely) and an interruption
//!   inside one.
//!
//! The runtime does not notice a client that goes away. Connection code sees
//! it only by reading the client: end of stream, or an error. So whatever a
//! connection waits for (an upstream head, an upstream body, a timer) it waits
//! for while reading the client too; [`poll_client_gone`] is that read.
//!
//! Owner: bn-1kw.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What connection code needs from a stream: asupersync's async read and
/// write, `Unpin`, `Send`, and no borrowed data.
pub trait ConnStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> ConnStream for T {}

/// Where a read stood when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    /// No byte of the next message has been read: a close here ends the
    /// conversation cleanly.
    Boundary,
    /// Part of a message has been read.
    InsideMessage,
}

/// What a read error means for the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadVerdict {
    /// The task was cancelled. Stop now; never retry.
    Cancelled,
    /// The peer closed between messages (including a TLS peer that skipped
    /// `close_notify`). Not an error.
    CleanEnd,
    /// The peer went away mid-message.
    Interrupted,
    /// Any other I/O error.
    Failed,
}

/// Classifies a read error by the two rules of this module.
#[must_use]
pub fn classify_read_error(error: &io::Error, at: Position) -> ReadVerdict {
    match (error.kind(), at) {
        (io::ErrorKind::Interrupted, _) => ReadVerdict::Cancelled,
        (io::ErrorKind::UnexpectedEof, Position::Boundary) => ReadVerdict::CleanEnd,
        (
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe,
            _,
        ) => ReadVerdict::Interrupted,
        _ => ReadVerdict::Failed,
    }
}

/// True for an error that means the task was cancelled.
#[must_use]
pub fn is_cancelled(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
}

/// The client watch, as one poll: reads what the client sent while the
/// connection waits for something else.
///
/// Bytes the client sends (a pipelined next request) are appended to
/// `pipelined` up to `max_pipelined`; past that the client is not read, which
/// pushes back on it. Returns `Ready` when the client has gone: end of stream
/// or a read error (cancellation included). `Pending` otherwise, with the
/// waker registered.
pub fn poll_client_gone<S: AsyncRead + Unpin>(
    client: &mut S,
    task: &mut Context<'_>,
    pipelined: &mut Vec<u8>,
    max_pipelined: usize,
) -> Poll<ClientGone> {
    let mut scratch = [0_u8; 4096];
    while pipelined.len() < max_pipelined {
        let room = (max_pipelined - pipelined.len()).min(scratch.len());
        let mut buf = ReadBuf::new(&mut scratch[..room]);
        match Pin::new(&mut *client).poll_read(task, &mut buf) {
            Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                return Poll::Ready(ClientGone::Closed);
            }
            Poll::Ready(Ok(())) => pipelined.extend_from_slice(buf.filled()),
            Poll::Ready(Err(e)) if is_cancelled(&e) => return Poll::Ready(ClientGone::Cancelled),
            Poll::Ready(Err(_)) => return Poll::Ready(ClientGone::Failed),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Pending
}

/// How [`poll_client_gone`] saw the client go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientGone {
    /// End of stream.
    Closed,
    /// The read failed (reset, broken pipe).
    Failed,
    /// The task was cancelled while reading.
    Cancelled,
}

/// Writes all of `bytes`, stopping on the first error (cancellation included:
/// `Interrupted` is returned, not retried).
///
/// # Errors
///
/// The write error, or `WriteZero` when the stream takes no bytes.
pub async fn write_all<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> io::Result<()> {
    write_all_unflushed(stream, bytes).await?;
    std::future::poll_fn(|task| Pin::new(&mut *stream).poll_flush(task)).await
}

/// Writes all bytes without flushing. Transactional transports use this to
/// account for accepted bytes before their separately controlled flush seam.
///
/// # Errors
///
/// The write error, or `WriteZero` when the stream takes no bytes.
pub async fn write_all_unflushed<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> io::Result<()> {
    let mut written = 0;
    std::future::poll_fn(|task| {
        while written < bytes.len() {
            match Pin::new(&mut *stream).poll_write(task, &bytes[written..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => written += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    })
    .await
}

/// Reads once into `buf`, returning how many bytes arrived (0 is end of
/// stream). `Interrupted` is returned, never retried.
///
/// # Errors
///
/// The read error.
pub async fn read_some<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) -> io::Result<usize> {
    std::future::poll_fn(|task| {
        let mut rb = ReadBuf::new(buf);
        match Pin::new(&mut *stream).poll_read(task, &mut rb) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, "test")
    }

    #[test]
    fn interrupted_is_cancellation_wherever_it_happens() {
        for at in [Position::Boundary, Position::InsideMessage] {
            assert_eq!(
                classify_read_error(&err(io::ErrorKind::Interrupted), at),
                ReadVerdict::Cancelled
            );
        }
        assert!(is_cancelled(&err(io::ErrorKind::Interrupted)));
        assert!(!is_cancelled(&err(io::ErrorKind::TimedOut)));
    }

    #[test]
    fn unexpected_eof_is_clean_only_between_messages() {
        let eof = io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "tls connection closed without close_notify",
        );
        assert_eq!(
            classify_read_error(&eof, Position::Boundary),
            ReadVerdict::CleanEnd
        );
        assert_eq!(
            classify_read_error(&eof, Position::InsideMessage),
            ReadVerdict::Interrupted
        );
    }

    #[test]
    fn resets_interrupt_and_the_rest_fail() {
        for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::BrokenPipe] {
            assert_eq!(
                classify_read_error(&err(kind), Position::Boundary),
                ReadVerdict::Interrupted
            );
        }
        assert_eq!(
            classify_read_error(&err(io::ErrorKind::PermissionDenied), Position::Boundary),
            ReadVerdict::Failed
        );
    }
}
