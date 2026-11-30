//! Quitting (plan 5.1).
//!
//! What happens depends on who owns the engine:
//!
//! - **An attached TUI** (no [`QuitHandle`]) quits at once. The engine and the
//!   other clients are untouched; the `teapot` binary tells the person how
//!   many flows stay paused.
//! - **A TUI that started its engine** first asks the engine what is
//!   active: flows paused in the intercept queue (`intercept.status`),
//!   originated work in flight and `teapot browser` sessions (`proxy.status`).
//!   With nothing active it still asks (bn-18hp: quitting stops the proxy it
//!   started): quit and stop, or stay; a second `q` confirms. With
//!   something active it shows a confirm dialog that lists it, with two
//!   answers: **stop everything** (paused flows are forwarded unchanged, the
//!   engine stops and its work and browsers end with it) or **leave running**
//!   (the terminal is given back and the engine continues in the background;
//!   the paused flows stay paused). Escape and `n` leave it running:
//!   that answer loses nothing.
//!
//! The answer goes to the binary through the [`QuitHandle`] the binary gave
//! the app; `crates/teapot/src/tui.rs` carries it out over the socket.
//!
//! A lost terminal (SIGHUP) is not a quit: the binary's signal flag
//! ([`QuitHandle::lost`]) ends the loop on the next tick with nothing asked,
//! and the engine goes on.
//!
//! Owner: bn-1cq.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use teapot_api::registry::CommandError;

use super::attach::is_gone;
use super::client::Call;
use super::{App, Msg};
use crate::render_backend::{Cmd, Confirm};

/// What the person chose for the engine this TUI owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Release paused flows (forwarded unchanged) and stop the engine.
    Stop,
    /// Leave the engine running in the background.
    Leave,
    /// The engine was already gone (stopped from another client): nothing
    /// to stop or leave, and the binary says so on the way out (bn-dqg3).
    Gone,
}

/// What the app shares with the binary that runs it: the answer to the quit
/// question and the signals the binary caught. Cheap to clone.
///
/// The binary registers the flags with the signals (`signal_hook::flag`), so
/// the terminal library never sees them (it would restore the terminal and
/// then exit the whole process, engine included). The app polls them on its
/// tick and quits.
#[derive(Debug, Clone, Default)]
pub struct QuitHandle {
    choice: Arc<Mutex<Option<Choice>>>,
    hangup: Arc<AtomicBool>,
    terminate: Arc<AtomicBool>,
    interrupt: Arc<AtomicBool>,
}

impl QuitHandle {
    /// A handle with no answer and no signal yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The answer, if the person gave one.
    #[must_use]
    pub fn choice(&self) -> Option<Choice> {
        *self.choice.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, choice: Choice) {
        *self.choice.lock().unwrap_or_else(PoisonError::into_inner) = Some(choice);
    }

    /// The flag a SIGHUP sets: the terminal is gone.
    #[must_use]
    pub fn hangup_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.hangup)
    }

    /// The flag a SIGINT or SIGTERM sets: the process was told to end.
    #[must_use]
    pub fn terminate_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.terminate)
    }

    /// The flag a SIGINT sets.
    #[must_use]
    pub fn interrupt_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.interrupt)
    }

    /// Whether SIGINT arrived.
    #[must_use]
    pub fn interrupted(&self) -> bool {
        self.interrupt.load(Ordering::Relaxed)
    }

    /// The terminal was lost (SIGHUP arrived).
    #[must_use]
    pub fn lost(&self) -> bool {
        self.hangup.load(Ordering::Relaxed)
    }

    /// SIGINT or SIGTERM arrived.
    #[must_use]
    pub fn terminated(&self) -> bool {
        self.terminate.load(Ordering::Relaxed) || self.interrupted()
    }
}

/// What is active in the engine, as quitting needs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Active {
    /// Flows paused in the intercept queue.
    pub paused: u64,
    /// Originated work in flight (replays and the like).
    pub in_flight: u64,
    /// `teapot browser` sessions running.
    pub browsers: u64,
    /// WebSocket messages paused in the intercept queue.
    pub ws_paused: u64,
    /// Set when the engine could not be asked: why.
    pub unknown: Option<String>,
    /// The engine could not be reached because it is gone.
    pub gone: bool,
}

impl Active {
    /// Nothing to lose by stopping.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.paused == 0
            && self.in_flight == 0
            && self.browsers == 0
            && self.ws_paused == 0
            && self.unknown.is_none()
            && !self.gone
    }

    /// The list for the dialog: `2 paused flows, 1 browser`.
    #[must_use]
    pub fn describe(&self) -> String {
        fn plural(n: u64, one: &str, many: &str) -> Option<String> {
            match n {
                0 => None,
                1 => Some(format!("1 {one}")),
                n => Some(format!("{n} {many}")),
            }
        }
        let parts: Vec<String> = [
            plural(self.paused, "paused flow", "paused flows"),
            plural(self.in_flight, "request in flight", "requests in flight"),
            plural(self.browsers, "browser", "browsers"),
            plural(
                self.ws_paused,
                "paused WebSocket message",
                "paused WebSocket messages",
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        match (&self.unknown, parts.is_empty()) {
            (Some(why), true) => format!("what is active could not be read ({why})"),
            (Some(why), false) => format!("{} (and more: {why})", parts.join(", ")),
            (None, _) => parts.join(", "),
        }
    }

    /// Reads the replies of `intercept.status` and `proxy.status`.
    #[must_use]
    pub fn from_replies(intercept: &Value, proxy: &Value) -> Self {
        let count = |v: Option<&Value>| v.and_then(Value::as_u64).unwrap_or(0);
        let health = proxy.get("health");
        Self {
            paused: count(intercept.get("paused")),
            in_flight: count(health.and_then(|h| h.pointer("/stop/in_flight"))),
            browsers: health
                .and_then(|h| h.pointer("/browser/listeners"))
                .and_then(Value::as_array)
                .map_or(0, |l| l.len() as u64),
            ws_paused: count(health.and_then(|h| h.get("paused_ws_messages"))),
            unknown: None,
            gone: false,
        }
    }
}

/// Quit state of the app.
#[derive(Debug, Default)]
pub struct State {
    handle: Option<QuitHandle>,
    /// This TUI started the engine.
    owns: bool,
    /// The engine is being asked what is active.
    checking: bool,
}

impl App {
    /// Shares `handle` with the binary: the app quits when a signal sets one
    /// of its flags. The engine is someone else's (an attached TUI).
    #[must_use]
    pub fn with_quit_handle(mut self, handle: QuitHandle) -> Self {
        self.quit.handle = Some(handle);
        self
    }

    /// Says this TUI started the engine, so quitting asks what to do
    /// with it, and gives `handle` the answer (and the signals, as
    /// [`App::with_quit_handle`]).
    #[must_use]
    pub fn with_owned_engine(mut self, handle: QuitHandle) -> Self {
        self.quit.handle = Some(handle);
        self.quit.owns = true;
        self
    }
}

/// On every tick: quit when the terminal was lost or the process was told to
/// end. Nothing is asked: there is nobody to ask.
pub(super) fn on_tick(app: &App) -> Option<Cmd<Msg>> {
    let handle = app.quit.handle.as_ref()?;
    (handle.lost() || handle.terminated()).then_some(Cmd::Msg(Msg::Quit))
}

/// The `app.quit` action: quits at once, or asks the engine what is active.
pub(super) fn request(app: &mut App) -> Cmd<Msg> {
    if app.shell.engine_gone() {
        // Nothing is active and nothing can be asked: quit at once.
        return quit_gone(app);
    }
    let Some(client) = app.client.clone() else {
        return Cmd::Msg(Msg::Quit);
    };
    if !app.quit.owns {
        return Cmd::Msg(Msg::Quit);
    }
    if app.quit.checking {
        return Cmd::None;
    }
    app.quit.checking = true;
    Cmd::task(move || {
        let ask = |command: &str| client.call(&Call::new(command, json!({}))).map(|e| e.value);
        let active = match (ask("intercept.status"), ask("proxy.status")) {
            (Ok(intercept), Ok(proxy)) => Active::from_replies(&intercept, &proxy),
            (Err(e), _) | (_, Err(e)) if is_gone(&e) => Active {
                gone: true,
                ..Active::default()
            },
            (Err(e), _) | (_, Err(e)) => Active {
                unknown: Some(failure(&e)),
                ..Active::default()
            },
        };
        Msg::QuitActive(Box::new(active))
    })
}

fn failure(error: &CommandError) -> String {
    error.message().to_owned()
}

/// The engine is gone: say so to the binary and quit.
fn quit_gone(app: &App) -> Cmd<Msg> {
    if let Some(handle) = &app.quit.handle {
        handle.set(Choice::Gone);
    }
    Cmd::Msg(Msg::Quit)
}

/// What is active arrived: quit, or ask.
pub(super) fn on_active(app: &mut App, active: &Active) -> Cmd<Msg> {
    app.quit.checking = false;
    let Some(handle) = app.quit.handle.clone() else {
        return Cmd::Msg(Msg::Quit);
    };
    if handle.lost() || handle.terminated() {
        return Cmd::Msg(Msg::Quit);
    }
    if active.gone {
        return quit_gone(app);
    }
    if active.is_empty() {
        // bn-18hp: this TUI started the engine, so quitting stops the proxy:
        // say so, and let a second `q` confirm. Escape stays.
        app.confirm(
            Confirm::new(
                "Quit teapot",
                "Quitting stops the proxy this session started. Nothing is running now.",
                Msg::QuitChoice(Choice::Stop),
            )
            .labels("Quit and stop", "Stay")
            .also_yes('q'),
        );
        return Cmd::None;
    }
    let message = format!(
        "Active: {}. Stop everything (paused flows are forwarded unchanged), \
         or leave the engine running in the background?",
        active.describe()
    );
    app.confirm(
        Confirm::new("Quit teapot", message, Msg::QuitChoice(Choice::Stop))
            .on_no(Msg::QuitChoice(Choice::Leave))
            .labels("Stop everything", "Leave running")
            .also_yes('q'),
    );
    Cmd::None
}

/// The person answered the dialog.
pub(super) fn on_choice(app: &App, choice: Choice) -> Cmd<Msg> {
    if let Some(handle) = &app.quit.handle {
        handle.set(choice);
    }
    Cmd::Msg(Msg::Quit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_what_is_active() {
        let active = Active {
            paused: 2,
            in_flight: 1,
            browsers: 0,
            ws_paused: 0,
            unknown: None,
            gone: false,
        };
        assert_eq!(active.describe(), "2 paused flows, 1 request in flight");
        assert!(!active.is_empty());
        assert!(Active::default().is_empty());
    }

    #[test]
    fn reads_the_replies() {
        let intercept = json!({"paused": 3});
        let proxy = json!({"health": {"stop": {"in_flight": 2}, "browser": {"listeners": [{}]}}});
        let active = Active::from_replies(&intercept, &proxy);
        assert_eq!(
            (active.paused, active.in_flight, active.browsers),
            (3, 2, 1)
        );
        // Missing pieces count as nothing (a bare snapshot).
        assert!(Active::from_replies(&json!({"paused": null}), &json!({})).is_empty());
    }
}
