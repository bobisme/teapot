//! The application model: messages, `init`, `update`, `view`, `subscriptions`,
//! and the overlay stack.
//!
//! Foundation bones add one line each in their marked slot (bn-3tu Dirty,
//! bn-381 tick, bn-1vd keys, bn-2ws mouse, bn-2kd shell); views and overlays
//! plug in through `actions` and `crate::overlays`, not here.
//!
//! `update` gives every key, mouse and paste event to the overlay stack first
//! ([`ModalStack::handle`]); only when no overlay is open does the event reach
//! the slots below. Ticks, Dirty and resizes always reach the slots.
//!
//! Owner: bn-12r.

pub mod actions;
pub mod attach;
pub mod client;
pub mod keymap;
pub mod quit;
pub mod tick;

use crate::render_backend::{
    Cmd, Confirm, Event, Key, LogBuffer, Modal, ModalStack, Model, Role, Routed, Surface,
};

/// The app's messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    /// A terminal or engine event.
    Event(Event),
    /// Leave the TUI (bn-1cq decides what happens to paused flows first).
    Quit,
    // bn-1vd: `Action(actions::Action)`, a UI action from a key or the palette.
}

impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        Self::Event(e)
    }
}

/// The TUI's model.
#[derive(Debug)]
pub struct App {
    /// Overlays, confirm dialogs on top (see `crate::overlays`).
    overlays: ModalStack<Msg>,
    /// The in-app log (bn-pcp's log view reads it).
    log: LogBuffer,
    // bn-3tu: the view store and bridge handle.

    // bn-381: tick state (last input, current period).

    // bn-1vd: the key dispatcher and keymap.

    // bn-2ws: mouse state (drag in progress).

    // bn-2kd: shell state (focused view, toasts).
}

impl App {
    /// A model whose log view shows `log` (the buffer `log_sink::install`
    /// feeds).
    #[must_use]
    pub fn new(log: LogBuffer) -> Self {
        Self {
            overlays: ModalStack::new(),
            log,
        }
    }

    /// Opens an overlay on top of the stack.
    pub fn open(&mut self, overlay: impl Modal<Msg> + 'static) {
        self.overlays.push(overlay);
    }

    /// Asks a yes/no question; `confirm`'s message is delivered to `update`
    /// on yes.
    pub fn confirm(&mut self, confirm: Confirm<Msg>) {
        self.open(confirm);
    }

    /// The open overlays.
    #[must_use]
    pub const fn overlays(&self) -> &ModalStack<Msg> {
        &self.overlays
    }

    /// The in-app log.
    #[must_use]
    pub const fn log(&self) -> &LogBuffer {
        &self.log
    }

    #[allow(
        clippy::match_same_arms,
        reason = "one arm per bone's slot; each bone fills its own"
    )]
    fn on_event(&mut self, event: Event) -> Cmd<Msg> {
        match self.overlays.handle(&event) {
            Routed::ToApp => {}
            Routed::Taken(None) => return Cmd::None,
            Routed::Taken(Some(msg)) => return self.update(msg),
        }
        match event {
            Event::Key(key) => {
                // bn-1vd: keys — feed the dispatcher; the fallback below goes
                // when the keymap binds quit.
                if key == Key::ctrl('c') {
                    return Cmd::Quit;
                }
            }

            Event::Mouse(_mouse) => {
                // bn-2ws: mouse — route by `_mouse.hit`.
            }

            Event::Tick => {
                // bn-381: tick — adapt the period.
            }

            Event::Dirty => {
                // bn-3tu: Dirty — acknowledge, then read the view store.
            }

            Event::Resize { .. } | Event::Paste(_) | Event::Focus(_) => {}
        }
        Cmd::None
    }
}

impl Model for App {
    type Msg = Msg;

    fn init(&mut self) -> Cmd<Msg> {
        // bn-381: the first tick period.
        Cmd::None
    }

    fn update(&mut self, msg: Msg) -> Cmd<Msg> {
        match msg {
            Msg::Event(event) => self.on_event(event),
            Msg::Quit => Cmd::Quit,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        // bn-2kd: shell — header, view, footer. Until then, a title line.
        surface.print(0, 0, "teapot", Role::Header.style());

        self.overlays.view(surface);
    }
}
