//! Client notifications: the two subscriber bridges over the one bus core
//! ([`super::bus`]). A slow client costs one bounded ring and is told of a
//! gap; it never makes the engine wait.
//!
//! # Async: [`Subscription`]
//!
//! For an asupersync task, such as the control socket's `flows tail`
//! (bn-30v). [`Subscription::recv`] waits for the next item; it is a `std`
//! future woken through the task's `std::task::Waker`, the way the store
//! queue's sends are, so it needs no `Cx` and works on any executor. It is
//! cancel-safe: dropping the future loses nothing. The publisher only pushes
//! into the ring and wakes the waker; a task that does not poll holds its
//! ring, and once the ring is full it gets a [`super::bus::Gap`] instead of
//! the events it missed.
//!
//! Why not a channel: `std::sync::mpsc::sync_channel`'s `try_send` (spike 3's
//! way into a thread) has the right "never block, full means drop" shape but
//! cannot be awaited and cannot say what was dropped; asupersync's channels
//! need a `Cx` on the sending side, and the publisher (a connection task, or
//! the store writer thread after a commit) must not depend on one. The ring
//! gives both: a non-blocking push in, a waker out.
//!
//! A `flows tail` handler: `loop { match sub.recv().await { Some(Item::Event(e))
//! => read flow e.flow from the store, filter it, send it; Some(Item::Gap(g)) =>
//! re-read g.flows from the store, or tell the client; None => stop } }`.
//! Events marked `readable` can be read at once.
//!
//! # Thread: [`ThreadSubscription`]
//!
//! For a plain thread, such as the TUI's bridge (plan 10.3, spike 2's runs B
//! to D). At most one notice is outstanding: the bus raises it when an item
//! arrives and none is raised, and calls the subscriber's [`super::bus::Notify`]
//! hook (for the TUI: send one `Dirty` on frankentui's unbounded channel).
//! The consumer then:
//!
//! 1. acknowledges ([`ThreadSubscription::ack`]), **before** reading;
//! 2. drains ([`ThreadSubscription::drain_into`]) and applies the items.
//!
//! An item that arrives after step 1 raises a fresh notice, so an event (or
//! a commit releasing held events) that races the drain is never lost; at
//! worst the next drain finds nothing. A drain that leaves items behind
//! (its `max`) raises the notice again itself. A stalled consumer therefore
//! holds one notice and one bounded ring, never one message per event (spike
//! 2: one message per event grew 236 KiB/s during a stall; this design held
//! RSS flat). A thread with no hook can block in [`ThreadSubscription::wait`].
//!
//! Owner: bn-32s.

use std::sync::{Arc, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

use super::bus::{Core, Item, Slot, Wake, Woken, lock, raise};

/// An async subscriber ([`super::bus::EventBus::subscribe`]). Dropping it
/// unsubscribes.
pub struct Subscription {
    slot: Arc<Slot>,
    bus: Weak<Core>,
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscription")
            .field("id", &self.slot.id)
            .finish_non_exhaustive()
    }
}

impl Subscription {
    pub(super) const fn new(slot: Arc<Slot>, bus: Weak<Core>) -> Self {
        Self { slot, bus }
    }

    /// The next item, waiting for one. `None` once the bus is closed and
    /// everything it delivered has been read. Cancel-safe.
    pub async fn recv(&mut self) -> Option<Item> {
        std::future::poll_fn(|cx| {
            let mut state = lock(&self.slot.state);
            if let Some(item) = state.pop() {
                return Poll::Ready(Some(item));
            }
            if state.closed {
                return Poll::Ready(None);
            }
            match &mut state.wake {
                Wake::Task(Some(waker)) if waker.will_wake(cx.waker()) => {}
                wake => *wake = Wake::Task(Some(cx.waker().clone())),
            }
            Poll::Pending
        })
        .await
    }

    /// The next item if there is one, without waiting.
    pub fn try_recv(&mut self) -> Option<Item> {
        lock(&self.slot.state).pop()
    }

    /// Up to `max` items into `out`; how many.
    pub fn drain_into(&mut self, out: &mut Vec<Item>, max: usize) -> usize {
        drain(&self.slot, out, max)
    }

    /// Items unread now (a pending gap counts as one); never more than the
    /// capacity plus one.
    #[must_use]
    pub fn backlog(&self) -> usize {
        backlog(&self.slot)
    }

    /// True once the bus is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        lock(&self.slot.state).closed
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        leave(&self.slot, &self.bus);
    }
}

/// A plain-thread subscriber ([`super::bus::EventBus::subscribe_thread`]):
/// one notice outstanding at most, acknowledged before the drain (module
/// docs). Dropping it unsubscribes.
pub struct ThreadSubscription {
    slot: Arc<Slot>,
    bus: Weak<Core>,
}

impl std::fmt::Debug for ThreadSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreadSubscription")
            .field("id", &self.slot.id)
            .finish_non_exhaustive()
    }
}

/// No notice is outstanding and the bus is open: keep waiting.
const fn quiet(state: &super::bus::SlotState) -> bool {
    !state.closed && matches!(state.wake, Wake::Thread { outstanding: false })
}

impl ThreadSubscription {
    pub(super) const fn new(slot: Arc<Slot>, bus: Weak<Core>) -> Self {
        Self { slot, bus }
    }

    /// True while a notice is raised and not acknowledged.
    #[must_use]
    pub fn notice_outstanding(&self) -> bool {
        matches!(
            lock(&self.slot.state).wake,
            Wake::Thread { outstanding: true }
        )
    }

    /// Acknowledges the notice. Call it before [`Self::drain_into`]: an item
    /// that arrives after it raises a new notice.
    pub fn ack(&self) {
        if let Wake::Thread { outstanding } = &mut lock(&self.slot.state).wake {
            *outstanding = false;
        }
    }

    /// Up to `max` items into `out`; how many. Items left behind raise the
    /// notice again.
    pub fn drain_into(&self, out: &mut Vec<Item>, max: usize) -> usize {
        drain(&self.slot, out, max)
    }

    /// Blocks until a notice is outstanding or the bus is closed. Never call
    /// it on an async worker.
    pub fn wait(&self) {
        let state = lock(&self.slot.state);
        drop(
            self.slot
                .notice
                .wait_while(state, |s| quiet(s))
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// As [`Self::wait`], for at most `timeout`; true when a notice is
    /// outstanding or the bus is closed.
    #[must_use]
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let (state, _) = self
            .slot
            .notice
            .wait_timeout_while(lock(&self.slot.state), timeout, |s| quiet(s))
            .unwrap_or_else(PoisonError::into_inner);
        let raised = !quiet(&state);
        drop(state);
        raised
    }

    /// Items unread now (a pending gap counts as one).
    #[must_use]
    pub fn backlog(&self) -> usize {
        backlog(&self.slot)
    }

    /// True once the bus is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        lock(&self.slot.state).closed
    }
}

impl Drop for ThreadSubscription {
    fn drop(&mut self) {
        leave(&self.slot, &self.bus);
    }
}

fn leave(slot: &Slot, bus: &Weak<Core>) {
    if let Some(core) = bus.upgrade() {
        core.unsubscribe(slot.id);
    }
}

fn backlog(slot: &Slot) -> usize {
    let state = lock(&slot.state);
    state.len()
}

fn drain(slot: &Slot, out: &mut Vec<Item>, max: usize) -> usize {
    let mut state = lock(&slot.state);
    let mut n = 0;
    while n < max {
        let Some(item) = state.pop() else {
            break;
        };
        out.push(item);
        n += 1;
    }
    let woken = if state.has_items() {
        raise(&mut state)
    } else {
        Woken::No
    };
    drop(state);
    slot.signal(woken);
    n
}
