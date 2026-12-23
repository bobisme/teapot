//! The start of an HTTP/1 request at its first write (bn-1wv04).
//!
//! [`Start`] is one request's state; [`Start::on`] puts it in front of the
//! connection for a write. Until the connection has taken a byte, every write
//! attempt is one [`Permit::poll_start`]: the scope is judged and the write
//! polled under one guard. The first attempt the scope allows uses the
//! request's unit and counts it sent, before the bytes are handed over: a
//! peer can act on nothing that is not counted (bn-1u4m).
//!
//! A server that speaks before that attempt has cost nothing. One rare case
//! is counted with nothing sent: the connection takes no byte at the first
//! attempt, and the scope changes before the next.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::decide::Permit;
use super::refusal::Refusal;

#[derive(Default)]
pub struct Start {
    counted: bool,
    started: bool,
    refusal: Option<Refusal>,
}

impl Start {
    /// One that has started already.
    pub const fn begun() -> Self {
        Self {
            counted: true,
            started: true,
            refusal: None,
        }
    }

    /// Its unit is used and it counts as sent: a write was tried.
    pub const fn counted(&self) -> bool {
        self.counted
    }

    /// The connection has taken a byte of it.
    pub const fn started(&self) -> bool {
        self.started
    }

    /// The scope's refusal, which ended the last write with nothing sent.
    pub const fn refused(&mut self) -> Option<Refusal> {
        self.refusal.take()
    }

    /// `stream`, whose writes start the request. `permit` is `None` for a
    /// transport that decides the scope itself (`impersonate`).
    pub const fn on<'a, S, C: FnMut()>(
        &'a mut self,
        stream: &'a mut S,
        permit: Option<&'a Permit>,
        count: C,
    ) -> Starting<'a, S, C> {
        Starting {
            start: self,
            stream,
            permit,
            count,
        }
    }
}

/// [`Start::on`].
pub struct Starting<'a, S, C> {
    start: &'a mut Start,
    stream: &'a mut S,
    permit: Option<&'a Permit>,
    count: C,
}

impl<S: AsyncWrite + Unpin, C: FnMut() + Unpin> AsyncWrite for Starting<'_, S, C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.start.started {
            return Pin::new(&mut *this.stream).poll_write(cx, buf);
        }
        let mut write = || {
            if !std::mem::replace(&mut this.start.counted, true) {
                (this.count)();
            }
            Pin::new(&mut *this.stream).poll_write(cx, buf)
        };
        let written = match this.permit {
            Some(permit) => permit.poll_start(write),
            None => Ok(write()),
        };
        match written {
            Ok(written) => {
                this.start.started = matches!(written, Poll::Ready(Ok(1..)));
                written
            }
            Err(refusal) => {
                this.start.refusal = Some(refusal);
                Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin, C: Unpin> AsyncRead for Starting<'_, S, C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}
