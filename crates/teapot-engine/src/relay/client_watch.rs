//! Watch the client for the whole upstream wait, body included; a client that
//! leaves ends the task and drops the upstream connection.
//!
//! The runtime does not notice a client that goes away (spike 1). So every
//! wait of the proxy loop (a dial, an upstream write, an upstream read, a
//! response head) is a [`watched`] wait: the future, the client and a timer
//! are polled together, and whichever is ready first decides.
//!
//! - The client is read into the connection's pending bytes, at most
//!   `max_pending` of them. Those bytes are the next pipelined request (or
//!   the request body, when the wait is for either side): they are kept, in
//!   order, never dropped. Past the bound the client is not read, which
//!   pushes back on it.
//! - End of stream or a read error means the client has gone
//!   ([`Watched::Gone`]); the caller ends the exchange, and dropping the
//!   upstream stream closes the upstream connection. No task is left.
//! - With `wake_on_data` the wait also ends when new client bytes arrived
//!   ([`Watched::ClientData`]): a streamed request body while the server may
//!   answer early.
//! - The timer is the wait's own timeout; `None` waits without one.
//!
//! Nothing is spawned: the watch is one poll function in the connection's
//! own task.
//!
//! Owner: bn-2g9. Used by bn-25s.

use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, ReadBuf};

use crate::stream::{ClientGone, is_cancelled};

/// How a watched wait ended.
#[derive(Debug)]
pub enum Watched<T> {
    /// The future finished.
    Done(T),
    /// New client bytes arrived (only with `wake_on_data`).
    ClientData,
    /// The client went away (or the task was cancelled while reading it).
    Gone(ClientGone),
    /// The timer ran out first.
    TimedOut,
}

/// The client side of a watched wait.
#[derive(Debug)]
pub struct Watch<'a, S> {
    /// The client stream.
    pub client: &'a mut S,
    /// Bytes read from the client and not yet used, in order.
    pub pending: &'a mut Vec<u8>,
    /// The most bytes `pending` may hold.
    pub max_pending: usize,
    /// End the wait when new bytes arrive.
    pub wake_on_data: bool,
    /// The client already ended its stream: do not read it again.
    pub ended: bool,
}

/// Waits for `fut` for at most `limit`, watching the client (module docs).
pub async fn watched<S, F, T>(
    cx: &Cx,
    watch: Watch<'_, S>,
    limit: Option<Duration>,
    fut: F,
) -> Watched<T>
where
    S: AsyncRead + Unpin,
    F: Future<Output = T>,
{
    let Watch {
        client,
        pending,
        max_pending,
        wake_on_data,
        ended,
    } = watch;
    let mut fut = pin!(fut);
    let now = cx.now();
    let mut timer = pin!(async move {
        match limit {
            Some(limit) => asupersync::time::sleep(now, limit).await,
            None => std::future::pending().await,
        }
    });
    let mut scratch = [0_u8; 4096];
    poll_fn(|task| {
        if let Poll::Ready(v) = fut.as_mut().poll(task) {
            return Poll::Ready(Watched::Done(v));
        }
        if !ended {
            let mut grew = false;
            while pending.len() < max_pending {
                let room = (max_pending - pending.len()).min(scratch.len());
                let mut buf = ReadBuf::new(&mut scratch[..room]);
                match Pin::new(&mut *client).poll_read(task, &mut buf) {
                    Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                        return Poll::Ready(Watched::Gone(ClientGone::Closed));
                    }
                    Poll::Ready(Ok(())) => {
                        pending.extend_from_slice(buf.filled());
                        grew = true;
                    }
                    Poll::Ready(Err(e)) if is_cancelled(&e) => {
                        return Poll::Ready(Watched::Gone(ClientGone::Cancelled));
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(Watched::Gone(ClientGone::Failed)),
                    Poll::Pending => break,
                }
                if wake_on_data {
                    break;
                }
            }
            if grew && wake_on_data {
                return Poll::Ready(Watched::ClientData);
            }
        }
        timer.as_mut().poll(task).map(|()| Watched::TimedOut)
    })
    .await
}
