//! A stream wrapper that replays bytes read ahead (the codec's leftover buffer)
//! before reading the socket.
//!
//! Needed before the TLS handshake after CONNECT, and before a tunnel or
//! WebSocket relay starts: asupersync's `TlsAcceptor::accept` takes only a
//! stream, so bytes the head reader pulled past the `CONNECT` head (an early
//! `ClientHello`, spike 1 friction item 4) would otherwise be lost. Reads
//! drain the prefix first, then go to the inner stream; writes, flushes and
//! shutdowns go straight to the inner stream.
//!
//! Owner: bn-3cn. Read by bn-1v0 and bn-qap.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `inner`, with `prefix` read first.
#[derive(Debug)]
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    /// Replays `prefix`, then reads `inner`. An empty prefix is a plain
    /// pass-through.
    #[must_use]
    pub const fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// Bytes of the prefix not read yet.
    #[must_use]
    pub fn pending(&self) -> &[u8] {
        &self.prefix[self.pos..]
    }

    /// The inner stream.
    #[must_use]
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// The inner stream, mutably. Reading it directly skips the prefix.
    pub const fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// The unread prefix and the inner stream.
    #[must_use]
    pub fn into_parts(mut self) -> (Vec<u8>, S) {
        let rest = self.prefix.split_off(self.pos);
        (rest, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let rest = &this.prefix[this.pos..];
        if !rest.is_empty() {
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::read_some;

    /// A stream that gives `data` in one read, then end of stream.
    struct Once(Vec<u8>);

    impl AsyncRead for Once {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let n = this.0.len().min(buf.remaining());
            buf.put_slice(&this.0[..n]);
            this.0.drain(..n);
            Poll::Ready(Ok(()))
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn the_prefix_comes_first_and_nothing_is_lost() {
        let mut s = Prefixed::new(b"hello ".to_vec(), Once(b"world".to_vec()));
        let mut out = Vec::new();
        let mut buf = [0_u8; 4];
        loop {
            let n = block_on(read_some(&mut s, &mut buf)).expect("read");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"hello world");
        assert_eq!(s.pending(), b"");
    }

    #[test]
    fn into_parts_keeps_the_unread_prefix() {
        let mut s = Prefixed::new(b"abcdef".to_vec(), Once(Vec::new()));
        let mut buf = [0_u8; 2];
        assert_eq!(block_on(read_some(&mut s, &mut buf)).expect("read"), 2);
        assert_eq!(s.pending(), b"cdef");
        let (rest, _) = s.into_parts();
        assert_eq!(rest, b"cdef");
    }
}
