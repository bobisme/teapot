//! Subscriptions: a thread that sends messages into the running program.
//!
//! The 0.7.0 runtime offers no handle for sending messages into a running
//! program from outside; the route is a subscription. A model lists its
//! subscriptions in [`super::Model::subscriptions`]; the runtime starts each
//! on its own thread, calls [`Subscription::run`] once, and stops it (sets
//! [`Stop`]) when the model no longer lists its [`SubId`].
//!
//! Facts that shape every subscription (spike 2, `spikes/s2/RESULTS.md`):
//!
//! - `subscriptions()` is called after every `update` and reconciled by
//!   [`SubId`]: returning a fresh `Box` with the same id does not restart the
//!   thread. A new id starts a new thread and stops the old one.
//! - The channel behind [`Sender`] is **unbounded** and [`Sender::send`]
//!   never blocks. A subscription that sends one message per engine event
//!   grows memory without limit while the UI is stalled (236 KiB/s at 5,000
//!   events/s). Send "something changed" notices, at most one outstanding
//!   (the engine bridge, `crate::bridge`).
//! - A message does not wake the loop: it is handled at the next key, tick or
//!   100 ms poll.
//! - On shutdown the runtime waits about 250 ms for the thread to end, so
//!   `run` should check [`Stop`] at least that often.
//!
//! [`Sender::from_std`] and [`Stop::manual`] let a test run a subscription on
//! its own thread with no program.
//!
//! Owner: bn-3tu.

use std::fmt;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use ftui_runtime::subscription::{StopSignal, Subscription as RuntimeSubscription};

use super::program::Envelope;

/// The identity of a subscription. Two subscriptions with the same id are
/// the same one to the runtime.
pub type SubId = u64;

/// A source of messages that runs on its own thread. See the module docs.
pub trait Subscription<M: Send + 'static>: Send {
    /// The id the runtime reconciles by. Return the same value every time.
    fn id(&self) -> SubId;

    /// Runs on the subscription's thread until `stop` is set or the program
    /// has gone ([`Sender::send`] fails). Called once per start.
    fn run(&self, sender: Sender<M>, stop: Stop);
}

/// Sends messages to the program's `update`. Never blocks (the channel is
/// unbounded: see the module docs).
pub struct Sender<M>(SenderKind<M>);

enum SenderKind<M> {
    Program(mpsc::Sender<Envelope<M>>),
    Plain(mpsc::Sender<M>),
}

impl<M> fmt::Debug for Sender<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sender(..)")
    }
}

/// The program has stopped; the subscription should return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the program has stopped")]
pub struct Closed;

impl<M> Sender<M> {
    /// A sender into a plain std channel, for tests and harnesses that run a
    /// subscription with no program.
    #[must_use]
    pub const fn from_std(sender: mpsc::Sender<M>) -> Self {
        Self(SenderKind::Plain(sender))
    }

    /// Delivers `msg` to `update` (at the loop's next wake).
    ///
    /// # Errors
    ///
    /// [`Closed`] when the program (or the test's receiver) has gone.
    pub fn send(&self, msg: M) -> Result<(), Closed> {
        match &self.0 {
            SenderKind::Program(tx) => tx.send(Envelope::App(msg)).map_err(|_| Closed),
            SenderKind::Plain(tx) => tx.send(msg).map_err(|_| Closed),
        }
    }
}

/// Set when the runtime stops the subscription.
pub struct Stop(StopKind);

enum StopKind {
    Program(StopSignal),
    Manual(Arc<Flag>),
}

impl fmt::Debug for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Stop").field(&self.is_stopped()).finish()
    }
}

#[derive(Default)]
struct Flag {
    stopped: Mutex<bool>,
    changed: Condvar,
}

/// Sets a [`Stop`] made by [`Stop::manual`].
#[derive(Clone)]
pub struct StopHandle(Arc<Flag>);

impl fmt::Debug for StopHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StopHandle(..)")
    }
}

impl StopHandle {
    /// Stops the subscription.
    pub fn stop(&self) {
        *self
            .0
            .stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.0.changed.notify_all();
    }
}

impl Stop {
    /// A stop signal with no program behind it, and the handle that sets it
    /// (tests and harnesses).
    #[must_use]
    pub fn manual() -> (Self, StopHandle) {
        let flag = Arc::new(Flag::default());
        (Self(StopKind::Manual(Arc::clone(&flag))), StopHandle(flag))
    }

    /// Whether the subscription has been told to stop.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        match &self.0 {
            StopKind::Program(s) => s.is_stopped(),
            StopKind::Manual(f) => *f.stopped.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// Waits up to `timeout` for the stop; true when stopped.
    #[must_use]
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        match &self.0 {
            StopKind::Program(s) => s.wait_timeout(timeout),
            StopKind::Manual(f) => {
                let stopped = f.stopped.lock().unwrap_or_else(PoisonError::into_inner);
                let (stopped, _) = f
                    .changed
                    .wait_timeout_while(stopped, timeout, |s| !*s)
                    .unwrap_or_else(PoisonError::into_inner);
                *stopped
            }
        }
    }
}

/// A teapot subscription as the runtime's.
pub(in crate::render_backend) struct Adapted<M>(
    pub(in crate::render_backend) Box<dyn Subscription<M>>,
);

impl<M: Send + 'static> RuntimeSubscription<Envelope<M>> for Adapted<M> {
    fn id(&self) -> SubId {
        self.0.id()
    }

    fn run(&self, sender: mpsc::Sender<Envelope<M>>, stop: StopSignal) {
        self.0.run(
            Sender(SenderKind::Program(sender)),
            Stop(StopKind::Program(stop)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manual_stop_wakes_a_waiter_and_reads_back() {
        let (stop, handle) = Stop::manual();
        assert!(!stop.is_stopped());
        assert!(!stop.wait_timeout(Duration::from_millis(1)));
        let waiter = std::thread::spawn(move || stop.wait_timeout(Duration::from_secs(30)));
        handle.stop();
        assert!(waiter.join().expect("the waiter ends"));
    }

    #[test]
    fn a_plain_sender_reports_a_gone_receiver() {
        let (tx, rx) = mpsc::channel();
        let sender = Sender::from_std(tx);
        assert_eq!(sender.send(1), Ok(()));
        assert_eq!(rx.recv().ok(), Some(1));
        drop(rx);
        assert_eq!(sender.send(2), Err(Closed));
    }
}
