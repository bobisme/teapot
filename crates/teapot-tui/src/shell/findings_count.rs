//! The findings count for the header (bn-294t, plan 10.1: `3 findings`).
//!
//! The count is the open findings of the project: one read of `findings
//! list` (open, ungrouped, one row, so only `total` is used) through the
//! command client on a worker. It is read on the first tick, then at most
//! every [`POLL_EVERY`] of tick time (counted from the ticks' own `dt`, so a
//! test drives it without a clock), and at once on the next tick after the
//! engine says something changed (a `Dirty` event: a scan's flows and a
//! finding's evidence arrive that way). A read runs only while none is in
//! flight, so a busy engine is never asked harder. A failed or unreadable
//! answer changes nothing: the header keeps the count it had, or shows none.
//!
//! Owner: bn-294t.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::json;
use teapot_api::commands::findings::FindingsListed;

use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::Cmd;

/// The action that applies a finished read.
pub const REFRESHED: &str = "header.findings-refreshed";

/// The most often the header asks for the count on its own.
pub const POLL_EVERY: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
struct State {
    polling: bool,
    since_poll: Option<Duration>,
    every: Option<Duration>,
    inbox: Option<u64>,
}

/// What the header knows of the findings count. Cloning gives another handle
/// to the same state.
#[derive(Debug, Clone, Default)]
pub struct CountHandle(Arc<Mutex<State>>);

impl CountHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the period of the read (default [`POLL_EVERY`]); for tests.
    pub fn set_poll_every(&self, every: Duration) {
        self.lock().every = Some(every);
    }

    /// The engine said something changed: read the count on the next tick.
    pub fn stale(&self) {
        let mut s = self.lock();
        let every = s.every.unwrap_or(POLL_EVERY);
        s.since_poll = Some(every);
    }
}

/// The count an answer holds; `None` when it is not a findings list.
fn count_of(value: serde_json::Value) -> Option<u64> {
    teapot_api::registry::from_wire::<FindingsListed>(value)
        .ok()
        .map(|listed| listed.total)
}

fn refresh(app: &App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    {
        let mut s = app.findings_count.lock();
        s.since_poll = Some(Duration::ZERO);
        if s.polling {
            return Cmd::None;
        }
        s.polling = true;
    }
    let handle = app.findings_count.clone();
    Cmd::task(move || {
        let read = client
            .call(&Call::new(
                "findings.list",
                json!({"state": ["open"], "ungrouped": true, "limit": 1}),
            ))
            .ok()
            .and_then(|envelope| count_of(envelope.value));
        handle.lock().inbox = read;
        Msg::Action(REFRESHED)
    })
}

/// Reads the count now (bn-1n20): a key changed a finding's state, so the
/// header need not wait for the next poll. A read already in flight is not
/// doubled; its answer may predate the change, so the count is then marked
/// stale and read again on the next tick.
pub(crate) fn refresh_now(app: &App) -> Cmd<Msg> {
    let in_flight = app.findings_count.lock().polling;
    let cmd = refresh(app);
    if in_flight {
        app.findings_count.stale();
    }
    cmd
}

/// The tick: the first read at once, then every [`POLL_EVERY`] or when the
/// count was marked stale.
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    let mut s = app.findings_count.lock();
    let since = s.since_poll.map(|since| since.saturating_add(dt));
    if since.is_some() {
        s.since_poll = since;
    }
    let due = since.is_none_or(|since| since >= s.every.unwrap_or(POLL_EVERY) && !s.polling);
    drop(s);
    if due { refresh(app) } else { Cmd::None }
}

/// [`REFRESHED`]: takes in what the read brought and tells the header.
pub fn refreshed(app: &mut App) -> Cmd<Msg> {
    let arrival = {
        let mut s = app.findings_count.lock();
        s.polling = false;
        s.inbox.take()
    };
    if let Some(total) = arrival {
        app.set_findings(Some(total));
    }
    Cmd::None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_findings_list_is_a_count() {
        assert_eq!(count_of(json!({})), None);
        assert_eq!(count_of(json!([1, 2])), None);
        let listed = json!({"grouped": false, "total": 3, "groups": null,
            "counts": {"critical": 0, "high": 1, "medium": 2, "low": 0, "info": 0},
            "failing": null, "more": false, "rows": []});
        assert_eq!(count_of(listed), Some(3));
    }
}
