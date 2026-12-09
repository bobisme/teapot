//! Raw tunnel relay recorded as a TCP flow summary.
//!
//! [`relay`] copies bytes both ways between the client and the server until
//! both directions have ended, and counts them ([`TunnelSummary`], plan 6.3).
//! Both directions run in the calling task, in one future: nothing is
//! spawned, so a tunnel never outlives its connection's task (the listener's
//! shared region does not cancel spawned children when a connection ends).
//!
//! - End of stream on one side shuts down the write side of the other
//!   (half-close), and the other direction keeps going.
//! - A read or write error on either side ends the tunnel at once; the
//!   caller drops both streams.
//! - `Interrupted` is cancellation: the tunnel stops, never retries.
//! - With no byte moving either way for the idle timeout (the `Cx` timer,
//!   virtual in the lab) the tunnel ends.
//! - When the gate revokes the tunnel's lease (the window ended, a pass
//!   stop, a narrowing that removed it: `gate::lease`, bn-2iq) the tunnel
//!   ends before another byte moves; the caller drops both streams.
//!
//! Owner: bn-3cn. Used by bn-1v0.

use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use teapot_core::flow::TunnelSummary;

use crate::gate::{Lease, RevokeReason};
use crate::stream::is_cancelled;

/// Bytes moved per read.
const CHUNK: usize = 16 * 1024;

/// How a tunnel ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelEnd {
    /// Both sides closed their write side; everything was delivered.
    Closed,
    /// Reading from or writing to the client failed.
    ClientFailed(io::ErrorKind),
    /// Reading from or writing to the server failed.
    ServerFailed(io::ErrorKind),
    /// Nothing moved either way for the idle timeout.
    IdleTimeout,
    /// The task was cancelled.
    Cancelled,
    /// The pass gate revoked the tunnel's lease (bn-2iq).
    Revoked(RevokeReason),
    /// bn-23vf: the browser's sandbox gate closed: nothing moves, even
    /// while neither side sends.
    SandboxGate,
}

/// What a tunnel relayed and how it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelReport {
    /// Bytes each way (delivered to the other side).
    pub summary: TunnelSummary,
    /// How it ended.
    pub end: TunnelEnd,
}

/// Which side an I/O error came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The side being read.
    From,
    /// The side being written.
    To,
}

/// One direction: read from one side, write to the other.
struct Pump {
    buf: Vec<u8>,
    filled: usize,
    written: usize,
    flush: bool,
    eof: bool,
    done: bool,
    moved: u64,
}

impl Pump {
    fn new() -> Self {
        Self {
            buf: vec![0; CHUNK],
            filled: 0,
            written: 0,
            flush: false,
            eof: false,
            done: false,
            moved: 0,
        }
    }

    /// Moves what it can. `Ready(Ok)` when this direction has ended and
    /// the far side's write side is shut down.
    fn poll<R, W>(
        &mut self,
        task: &mut Context<'_>,
        from: &mut R,
        to: &mut W,
        progressed: &mut bool,
    ) -> Poll<Result<(), (Side, io::Error)>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            if self.done {
                return Poll::Ready(Ok(()));
            }
            if self.written < self.filled {
                match Pin::new(&mut *to).poll_write(task, &self.buf[self.written..self.filled]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err((Side::To, io::ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.written += n;
                        self.moved += n as u64;
                        *progressed = true;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::To, e))),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.flush {
                match Pin::new(&mut *to).poll_flush(task) {
                    Poll::Ready(Ok(())) => self.flush = false,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::To, e))),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.eof {
                return match Pin::new(&mut *to).poll_shutdown(task) {
                    // A side that is already gone cannot be shut down; the
                    // direction has ended either way.
                    Poll::Ready(Err(e)) if is_cancelled(&e) => Poll::Ready(Err((Side::To, e))),
                    Poll::Ready(_) => {
                        self.done = true;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
            self.filled = 0;
            self.written = 0;
            let mut rb = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut *from).poll_read(task, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.eof = true;
                    } else {
                        self.filled = n;
                        self.flush = true;
                        *progressed = true;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err((Side::From, e))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Relays between `client` and `server` until both directions end or
/// `lease` is revoked (module docs).
pub async fn relay<C, U>(
    cx: &Cx,
    client: &mut C,
    server: &mut U,
    idle: Duration,
    lease: &Lease,
) -> TunnelReport
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut up = Pump::new();
    let mut down = Pump::new();
    let mut timer = pin!(asupersync::time::sleep(cx.now(), idle));
    let mut revoked = pin!(lease.revoked(cx));
    let mut gate_revoked = pin!(crate::browser::gate::revoked());
    let end = poll_fn(|task| {
        // First, so that nothing moves once the lease is revoked.
        if let Poll::Ready(r) = revoked.as_mut().poll(task) {
            return Poll::Ready(TunnelEnd::Revoked(r.reason));
        }
        if gate_revoked.as_mut().poll(task).is_ready() {
            return Poll::Ready(TunnelEnd::SandboxGate);
        }
        let mut progressed = false;
        let up_state = up.poll(task, client, server, &mut progressed);
        if let Poll::Ready(Err((side, e))) = up_state {
            return Poll::Ready(failed(side, &e, true));
        }
        let down_state = down.poll(task, server, client, &mut progressed);
        if let Poll::Ready(Err((side, e))) = down_state {
            return Poll::Ready(failed(side, &e, false));
        }
        if up_state.is_ready() && down_state.is_ready() {
            return Poll::Ready(TunnelEnd::Closed);
        }
        if progressed {
            timer.set(asupersync::time::sleep(cx.now(), idle));
        }
        match timer.as_mut().poll(task) {
            Poll::Ready(()) if cx.is_cancel_requested() => Poll::Ready(TunnelEnd::Cancelled),
            Poll::Ready(()) => Poll::Ready(TunnelEnd::IdleTimeout),
            Poll::Pending => Poll::Pending,
        }
    })
    .await;
    TunnelReport {
        summary: TunnelSummary {
            client_to_server: up.moved,
            server_to_client: down.moved,
        },
        end,
    }
}

/// The end for an error in the client-to-server direction (`upward`) or the
/// other one.
fn failed(side: Side, error: &io::Error, upward: bool) -> TunnelEnd {
    if is_cancelled(error) {
        return TunnelEnd::Cancelled;
    }
    // bn-23vf: a write the browser's sandbox gate refused (a census that
    // closed it at the write) is the gate's cut, not a side failing.
    if crate::browser::gate::take_refusal() {
        return TunnelEnd::SandboxGate;
    }
    let client_side = matches!((side, upward), (Side::From, true) | (Side::To, false));
    if client_side {
        TunnelEnd::ClientFailed(error.kind())
    } else {
        TunnelEnd::ServerFailed(error.kind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_attributed_to_the_right_side() {
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(
            failed(Side::From, &reset, true),
            TunnelEnd::ClientFailed(io::ErrorKind::ConnectionReset)
        );
        assert_eq!(
            failed(Side::To, &reset, true),
            TunnelEnd::ServerFailed(io::ErrorKind::ConnectionReset)
        );
        assert_eq!(
            failed(Side::From, &reset, false),
            TunnelEnd::ServerFailed(io::ErrorKind::ConnectionReset)
        );
        assert_eq!(
            failed(Side::To, &reset, false),
            TunnelEnd::ClientFailed(io::ErrorKind::ConnectionReset)
        );
        let cancelled = io::Error::from(io::ErrorKind::Interrupted);
        assert_eq!(failed(Side::To, &cancelled, true), TunnelEnd::Cancelled);
    }
}
