//! The spend thread: a bounded std channel in, an asupersync `oneshot` back
//! (plan 5.4 hand-off); spends never run on an async worker.
//!
//! The caller sends with `SyncSender::try_send`, which never blocks (full
//! means [`super::AllocError::Busy`]); the thread answers with
//! `oneshot::Sender::send_blocking`, which needs no `Cx` and does not block.
//! Jobs are served one at a time, so a requester queued behind a block
//! spend claims its units from that block instead of spending another.
//! When the requester stopped waiting (cancelled), units granted to it go
//! back to the allocator.
//!
//! The thread ends when the allocator is dropped; dropping joins it.
//!
//! Owner: bn-ppz.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;

use asupersync::channel::oneshot;

use super::{AllocError, Meter};
use crate::stop::JobId;

/// Reservations that may wait for the thread at once.
pub const QUEUE: usize = 256;

/// One reservation for the thread.
#[derive(Debug)]
pub(crate) struct Request {
    /// Units wanted.
    pub(crate) wanted: u64,
    /// The job they are for.
    pub(crate) job: Option<JobId>,
    /// Where the answer goes.
    pub(crate) reply: oneshot::Sender<Result<(), AllocError>>,
}

/// The running spend thread.
#[derive(Debug)]
pub struct SpendThread {
    tx: Option<SyncSender<Request>>,
    handle: Option<JoinHandle<()>>,
}

impl SpendThread {
    /// Starts the thread over `meter`.
    pub(crate) fn start(meter: Arc<Meter>) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let handle = std::thread::Builder::new()
            .name("teapot-spend".to_owned())
            .spawn(move || serve(&meter, &rx))?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    /// Queues `job` without blocking.
    pub(crate) fn submit(&self, job: Request) -> Result<(), AllocError> {
        let Some(tx) = &self.tx else {
            return Err(AllocError::Closed);
        };
        tx.try_send(job).map_err(|e| match e {
            TrySendError::Full(_) => AllocError::Busy,
            TrySendError::Disconnected(_) => AllocError::Closed,
        })
    }
}

impl Drop for SpendThread {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(handle) = self.handle.take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

fn serve(meter: &Meter, rx: &Receiver<Request>) {
    for job in rx {
        let result = meter.fill(job.wanted, job.job);
        let granted = result.is_ok();
        if job.reply.send_blocking(result).is_err() && granted {
            meter.book().give_back(job.wanted);
        }
    }
}
