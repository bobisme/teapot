//! The default session for the header and the request editor's selector
//! (bn-31vi).
//!
//! The header says which session is the project default and whether it is
//! paused. That is one read of `sessions list` through the command client on
//! a worker (offline-capable, no values), on the first tick and then at most
//! every [`POLL_EVERY`] of tick time (counted from the ticks' own `dt`, so a
//! test drives it without a clock). A failed read changes nothing. A busy
//! TUI does not poll harder: a read runs only while none is in flight.
//!
//! The running-jobs count is not read here: `proxy status` already carries
//! it (`pending.active_jobs`) and the shell polls that on its own timer
//! (`header::Header::apply_status`).
//!
//! Names come from the person's own configuration and are bounded here
//! ([`MAX_SESSIONS`], [`MAX_NAME`]); the header escapes them.
//!
//! Owner: bn-31vi.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::sessions::SessionRow;

use super::header::SessionState;
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::Cmd;

/// The action that applies a finished read.
pub const REFRESHED: &str = "header.session-refreshed";

/// The most the header asks `sessions list` for the default session.
pub const POLL_EVERY: Duration = Duration::from_secs(2);

/// Most sessions kept for the editor's selector.
pub const MAX_SESSIONS: usize = 200;

/// Longest name kept, in characters.
pub const MAX_NAME: usize = 64;

/// One session the editor can send as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brief {
    /// Its name.
    pub name: String,
    /// The project default.
    pub default: bool,
    /// Paused.
    pub paused: bool,
}

#[derive(Debug, Default)]
struct State {
    sessions: Option<Vec<Brief>>,
    polling: bool,
    since_poll: Option<Duration>,
    every: Option<Duration>,
    inbox: Option<Arrival>,
}

/// What a read left: the sessions, or nothing when the call failed.
#[derive(Debug)]
enum Arrival {
    Read(Vec<Brief>),
    Failed,
}

/// What the header knows of the sessions. Cloning gives another handle to
/// the same state.
#[derive(Debug, Clone, Default)]
pub struct SessionsHandle(Arc<Mutex<State>>);

impl SessionsHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The sessions as last read (empty before the first read).
    #[must_use]
    pub fn sessions(&self) -> Vec<Brief> {
        self.lock().sessions.clone().unwrap_or_default()
    }

    /// The default session, if one is set.
    #[must_use]
    pub fn default_session(&self) -> Option<Brief> {
        self.lock()
            .sessions
            .as_ref()
            .and_then(|s| s.iter().find(|b| b.default).cloned())
    }

    /// Sets the period of the read (default [`POLL_EVERY`]); for tests.
    pub fn set_poll_every(&self, every: Duration) {
        self.lock().every = Some(every);
    }
}

/// The header's words for `sessions`.
#[must_use]
pub fn state_of(sessions: &[Brief]) -> SessionState {
    match sessions.iter().find(|b| b.default) {
        None => SessionState::NoDefault,
        Some(b) if b.paused => SessionState::Paused(b.name.clone()),
        Some(b) => SessionState::Active(b.name.clone()),
    }
}

fn briefs_of(value: &Value) -> Option<Vec<Brief>> {
    let value = match value {
        Value::Object(map) => map.get("sessions").cloned().unwrap_or(Value::Null),
        other => other.clone(),
    };
    let rows: Vec<SessionRow> = serde_json::from_value(value).ok()?;
    Some(
        rows.into_iter()
            .take(MAX_SESSIONS)
            .map(|row| Brief {
                name: row.name.chars().take(MAX_NAME).collect(),
                default: row.default,
                paused: row.state == "paused",
            })
            .collect(),
    )
}

/// Starts a read of the sessions, unless one runs.
pub fn refresh(app: &App) -> Cmd<Msg> {
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    {
        let mut s = app.session_state.lock();
        s.since_poll = Some(Duration::ZERO);
        if s.polling {
            return Cmd::None;
        }
        s.polling = true;
    }
    let handle = app.session_state.clone();
    Cmd::task(move || {
        let read = client
            .call(&Call::new("sessions.list", json!({})))
            .ok()
            .and_then(|envelope| briefs_of(&envelope.value));
        handle.lock().inbox = Some(read.map_or(Arrival::Failed, Arrival::Read));
        Msg::Action(REFRESHED)
    })
}

/// The tick: the first reads at once, then every [`POLL_EVERY`].
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    let mut s = app.session_state.lock();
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
        let mut s = app.session_state.lock();
        s.polling = false;
        s.inbox.take()
    };
    if let Some(Arrival::Read(sessions)) = arrival {
        let state = state_of(&sessions);
        app.session_state.lock().sessions = Some(sessions);
        app.set_default_session(state);
    }
    Cmd::None
}

/// The id of the action the `jobs: N` item and its key run.
pub const JOBS_OPEN: &str = "jobs.open";

/// The command `jobs: N` opens in the result overlay.
// bn-32p3: crawl status
pub const JOBS_COMMAND: &str = "jobs.list";

/// `B` or a click on `jobs: N`: the running jobs in the command result
/// overlay (the same reply the `:` line opens).
pub fn open_jobs(app: &mut App) -> Cmd<Msg> {
    crate::app::actions::run_call(
        app,
        crate::overlays::command_line::RUN,
        Call::new(JOBS_COMMAND, json!({"state": "running"})),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_words_follow_the_default() {
        let b = |name: &str, default, paused| Brief {
            name: name.to_owned(),
            default,
            paused,
        };
        assert_eq!(state_of(&[]), SessionState::NoDefault);
        assert_eq!(
            state_of(&[b("a", false, true)]),
            SessionState::NoDefault,
            "a paused session that is not the default is not shown"
        );
        assert_eq!(
            state_of(&[b("a", false, false), b("b", true, false)]),
            SessionState::Active("b".to_owned())
        );
        assert_eq!(
            state_of(&[b("b", true, true)]),
            SessionState::Paused("b".to_owned())
        );
    }

    #[test]
    fn rows_are_bounded() {
        let rows: Vec<Value> = (0..MAX_SESSIONS + 50)
            .map(|i| {
                json!({"name": "n".repeat(MAX_NAME + 10), "default": i == 0, "state": "active",
                    "cookies": 0, "sends": "cookies-only", "origins": [], "headers": 0,
                    "secrets": 0, "login": null, "rule": null, "last_used": null})
            })
            .collect();
        let briefs = briefs_of(&Value::Array(rows)).expect("rows");
        assert_eq!(briefs.len(), MAX_SESSIONS);
        assert_eq!(briefs[0].name.chars().count(), MAX_NAME);
    }
}
