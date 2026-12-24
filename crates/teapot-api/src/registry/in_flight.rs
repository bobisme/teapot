//! The audited commands that run now, so that an engine that ends can wait for
//! their audit rows before it closes the writer that takes them (bn-2b6i8).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The audited commands that have started and whose rows are not handed in
/// yet. Clones share it. Set with
/// [`Registry::set_in_flight`](super::Registry::set_in_flight).
#[derive(Debug, Clone, Default)]
pub struct InFlight(Arc<Mutex<State>>);

#[derive(Debug, Default)]
struct State {
    closed: bool,
    next: u64,
    running: BTreeMap<u64, &'static str>,
}

impl InFlight {
    /// From now on every audited command is refused.
    pub fn close(&self) {
        self.state().closed = true;
    }

    /// The names of the commands in flight, the oldest first.
    #[must_use]
    pub fn commands(&self) -> Vec<&'static str> {
        self.state().running.values().copied().collect()
    }

    /// Counts `command` until what this returns is dropped. `None` once
    /// closed.
    pub(super) fn begin(&self, command: &'static str) -> Option<Running> {
        let mut state = self.state();
        if state.closed {
            return None;
        }
        let id = state.next;
        state.next += 1;
        state.running.insert(id, command);
        drop(state);
        Some(Running {
            of: self.clone(),
            id,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One command in flight.
pub(super) struct Running {
    of: InFlight,
    id: u64,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.of.state().running.remove(&self.id);
    }
}
