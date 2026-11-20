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
    Cmd, Confirm, Event, LogBuffer, Modal, ModalStack, Model, Role, Routed, Surface,
};

/// The app's messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    /// A terminal or engine event.
    Event(Event),
    /// Leave the TUI (bn-1cq decides what happens to paused flows first).
    Quit,
    // bn-1vd: a UI action from a key, the palette or the command line.
    /// Run the action with this id (`actions::ACTIONS`).
    Action(actions::ActionId),
    /// The person said yes to the question a destructive command asked.
    ActionConfirmed(actions::ActionId),
    /// A registry command an action sent has finished.
    CommandDone(Box<actions::CommandDone>),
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
    /// The engine bridge and its view store (`crate::bridge`).
    pub(crate) bridge: crate::bridge::Bridge,
    // (end of bn-3tu's fields)

    // bn-381: tick state (last input, current period).

    // bn-1vd: the keymap (defaults plus the user's) with the key dispatcher,
    // the command client, and the last command's reply.
    keymap: keymap::Keymap,
    client: Option<client::SharedClient>,
    last_command: Option<actions::CommandDone>,
    // bn-2ws: mouse state (drag in progress).

    // bn-2kd: shell state (focused view, toasts).
}

impl App {
    /// A model whose log view shows `log` (the buffer `log_sink::install`
    /// feeds).
    #[must_use]
    pub fn new(log: LogBuffer) -> Self {
        Self {
            bridge: crate::bridge::Bridge::detached(),
            overlays: ModalStack::new(),
            log,
            // bn-3tu: the view store and bridge handle.

            // bn-381: tick state.

            // bn-1vd: the default keys; the flow table has the focus.
            keymap: Self::home_keymap(keymap::Keymap::defaults(actions::ACTIONS)),
            client: None,
            last_command: None,
            // bn-2ws: mouse state.

            // bn-2kd: shell state.
        }
    }

    // bn-1vd: keymap and commands.

    fn home_keymap(mut keymap: keymap::Keymap) -> keymap::Keymap {
        keymap.keys_mut().set_active(&[actions::FLOWS]);
        keymap
    }

    /// Uses `keymap` (the defaults with the user's file on top, see
    /// [`keymap::Keymap::load_user`]) from now on.
    #[must_use]
    pub fn with_keymap(mut self, keymap: keymap::Keymap) -> Self {
        self.keymap = Self::home_keymap(keymap);
        self
    }

    /// Sends the commands of keys and actions through `client`.
    #[must_use]
    pub fn with_client(mut self, client: client::SharedClient) -> Self {
        self.client = Some(client);
        self
    }

    /// The keymap: bindings for help and the footer, `resolve` for overlays.
    #[must_use]
    pub const fn keymap(&self) -> &keymap::Keymap {
        &self.keymap
    }

    /// Why the user's keymap file was not used, if it was not (the shell
    /// shows it once).
    #[must_use]
    pub fn keymap_problem(&self) -> Option<String> {
        self.keymap.problem().map(|(path, error)| {
            path.map_or_else(
                || error.to_string(),
                |path| format!("{}: {error}", path.display()),
            )
        })
    }

    /// Names the view that has the focus; its keys are active with the
    /// global ones.
    pub fn set_context(&mut self, context: &str) {
        self.keymap.keys_mut().set_active(&[context]);
    }

    /// The reply of the last command an action sent, once.
    pub const fn take_command(&mut self) -> Option<actions::CommandDone> {
        self.last_command.take()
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
        // bn-1vd: the stop key works in every state, over any overlay.
        if let Some(cmd) = actions::stop_key(self, &event) {
            return cmd;
        }
        match self.overlays.handle(&event) {
            Routed::ToApp => {}
            Routed::Taken(None) => return Cmd::None,
            Routed::Taken(Some(msg)) => return self.update(msg),
        }
        match event {
            Event::Key(key) => {
                // bn-1vd: keys — a bound key runs its action; Ctrl-C is
                // bound to quit in the table.
                if let Some(cmd) = actions::on_key(self, key) {
                    return cmd;
                }
                // bn-2kd: a key nothing is bound to reaches here, for the
                // view with the focus.
            }

            Event::Mouse(_mouse) => {
                // bn-2ws: mouse — route by `_mouse.hit`.
            }

            Event::Tick => {
                // bn-381: tick — adapt the period.
            }

            Event::Dirty => {
                // bn-3tu: Dirty — acknowledge, then read the view store.
                self.bridge.on_dirty();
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
            // bn-1vd: actions and their replies.
            msg @ (Msg::Action(_) | Msg::ActionConfirmed(_) | Msg::CommandDone(_)) => {
                actions::update(self, msg)
            }
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        // bn-2kd: shell — header, view, footer. Until then, a title line.
        surface.print(0, 0, "teapot", Role::Header.style());

        self.overlays.view(surface);
    }

    // bn-3tu: the engine bridge's Dirty thread (same id every call).
    fn subscriptions(
        &self,
    ) -> Vec<Box<dyn crate::render_backend::subscription::Subscription<Msg>>> {
        vec![self.bridge.subscription()]
    }
}
