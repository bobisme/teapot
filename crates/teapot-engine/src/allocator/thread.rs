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
//! bn-6e58: the thread also makes the dedicated debit of a referenced
//! send's request ([`Debit`]), one at a time with the block spends. A debit
//! whose requester stopped waiting stays recorded (hallpass spends are
//! final): its unit is charged to the reference and not used.
//!
//! The thread ends when the allocator is dropped; dropping joins it.
//!
//! Owner: bn-ppz.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;

use asupersync::channel::oneshot;

use super::{AllocError, Debited, Meter};
use crate::stop::JobStopScope;

/// Reservations that may wait for the thread at once.
pub const QUEUE: usize = 256;

/// One reservation for the thread.
#[derive(Debug)]
pub(crate) struct Request {
    /// Units wanted.
    pub(crate) wanted: u64,
    /// The job lifetime the refusal may stop.
    pub(crate) job: Option<JobStopScope>,
    /// Where the answer goes.
    pub(crate) reply: oneshot::Sender<Result<(), AllocError>>,
}

/// bn-6e58: one dedicated debit for the thread.
#[derive(Debug)]
pub(crate) struct Debit {
    /// The hallpass caller reference.
    pub(crate) caller_ref: String,
    /// Fixed text recorded with the debit.
    pub(crate) note: &'static str,
    /// The target to record, if known.
    pub(crate) target: Option<hallpass::Target>,
    /// Where the answer goes.
    pub(crate) reply: oneshot::Sender<Result<Debited, AllocError>>,
}

/// One atomic batch of dedicated debits for a compound referenced job.
#[derive(Debug)]
pub(crate) struct DebitBatch {
    /// Distinct caller references, in ordinal order.
    pub(crate) caller_refs: Vec<String>,
    /// Fixed text recorded with every debit.
    pub(crate) note: &'static str,
    /// The optional target recorded for each debit.
    pub(crate) targets: Vec<Option<hallpass::Target>>,
    /// Where the all-or-none answer goes.
    pub(crate) reply: oneshot::Sender<Result<Vec<Debited>, AllocError>>,
}

/// One job for the thread.
#[derive(Debug)]
pub(crate) enum Job {
    /// A reservation from the shared block.
    Fill(Request),
    /// A dedicated debit.
    Debit(Debit),
    /// An atomic batch of dedicated debits.
    DebitBatch(DebitBatch),
}

/// The running spend thread.
#[derive(Debug)]
pub struct SpendThread {
    tx: Option<SyncSender<Job>>,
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
    pub(crate) fn submit(&self, job: Job) -> Result<(), AllocError> {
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

fn serve(meter: &Meter, rx: &Receiver<Job>) {
    for job in rx {
        match job {
            Job::Fill(job) => {
                let result = meter.fill(job.wanted, job.job);
                let granted = result.is_ok();
                if job.reply.send_blocking(result).is_err() && granted {
                    meter.book().give_back(job.wanted);
                }
            }
            Job::Debit(job) => {
                let result = meter.debit(&job.caller_ref, job.note, job.target);
                if job.reply.send_blocking(result).is_err() {
                    tracing::warn!(
                        "a referenced send stopped waiting for its debit; a debit made is charged to it and not used"
                    );
                }
            }
            Job::DebitBatch(job) => {
                let result = meter.debit_batch(&job.caller_refs, job.note, &job.targets);
                if job.reply.send_blocking(result).is_err() {
                    tracing::warn!(
                        "a referenced compound job stopped waiting for its atomic debit batch; any committed debits are charged to it and unused"
                    );
                }
            }
        }
    }
}
