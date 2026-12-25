//! Running the program: teapot's [`Model`] trait, [`Cmd`], and [`run`], which
//! does `App::new(model).screen_mode(AltScreen).with_mouse().run()` through
//! an adapter from teapot's model to ftui's `Model`.
//!
//! The loop is Elm-style. `update` takes a message and returns a [`Cmd`]
//! (something for the runtime to do); `view` draws the model on a
//! [`Surface`]. Terminal input reaches `update` as `Msg::from(Event)`.
//!
//! Facts about the 0.7.0 loop that views must know (spike 2):
//!
//! - The loop wakes on terminal input, on its tick, or every 100 ms. A
//!   message from a subscription or a [`Cmd::Task`] result does **not** wake
//!   it, so it is handled at the next wake. The tick period is therefore the
//!   delay before an engine event shows (bn-381 sets it).
//! - Every tick calls `update(Tick)` and redraws.
//! - Alt-screen only: inline mode has scrollback bugs upstream. ftui turns
//!   off synchronized output (DEC 2026) inside tmux, screen, zellij and the
//!   `WezTerm` mux, so expect some tearing there; it is cosmetic.
//! - Type-ahead before the first frame is discarded, on purpose (lead
//!   decision, bn-2nfo): ftui-tty enters raw mode with `tcsetattr(TCSAFLUSH)`.
//!   Single keys act here (forward, drop, quit, confirm), and a key typed
//!   before anyone has seen the screen, or meant for the shell, is typed
//!   blind. Keys typed after raw-mode entry (also during the capability
//!   probe) are kept. Tests wait for the first frame before they type.
//!
//! Before [`run`], route logging away from the terminal
//! ([`super::log_sink::install`]).
//!
//! Owner: bn-12r.

use std::cell::RefCell;
use std::fmt;
use std::time::Duration;

use ftui_core::event::Event as FtuiEvent;
use ftui_render::budget::FrameBudgetConfig;
use ftui_render::frame::Frame;
use ftui_render::frame_guardrails::{GuardrailsConfig, QueueConfig};
use ftui_runtime::subscription::Subscription as RuntimeSubscription;
use ftui_runtime::{Program, ProgramConfig};

use super::event::{self, Event};
use super::subscription::{Adapted, Subscription};
use super::surface::{HitTable, Surface};

/// A teapot screen program. See the module docs.
pub trait Model: Sized + 'static {
    /// The model's messages. Terminal and engine events arrive as
    /// `Msg::from(Event)`.
    type Msg: From<Event> + Send + 'static;

    /// Runs once, before the first frame.
    fn init(&mut self) -> Cmd<Self::Msg> {
        Cmd::None
    }

    /// Handles one message.
    fn update(&mut self, msg: Self::Msg) -> Cmd<Self::Msg>;

    /// Draws the model. Takes `&self`: state a widget changes while drawing
    /// lives in a [`super::cells::RenderCell`].
    fn view(&self, surface: &mut Surface<'_, '_>);

    // bn-3tu: `fn subscriptions(&self) -> Vec<..>` with a default of none,
    // over the `Subscription` type in `subscription.rs`; the adapter's
    // `subscriptions` below forwards it.
    /// The threads that send this model messages (the engine bridge). Called
    /// after every `update`; the runtime reconciles by
    /// [`super::subscription::SubId`], so return the same ids each time
    /// (see [`super::subscription`]). Default: none.
    fn subscriptions(&self) -> Vec<Box<dyn Subscription<Self::Msg>>> {
        Vec::new()
    }
}

/// Something for the runtime to do after `init` or `update`.
pub enum Cmd<M> {
    /// Nothing.
    None,
    /// Stop the program: restore the terminal and return from [`run`].
    Quit,
    /// Deliver a message to `update`.
    Msg(M),
    /// Run these, in order.
    Batch(Vec<Self>),
    /// Set the tick period: `update` gets `Event::Tick` this often until the
    /// next `Tick` command. Each tick redraws.
    Tick(Duration),
    /// Run `f` on a worker thread; its result goes to `update` (at the next
    /// wake of the loop, see the module docs). For fetching flow details.
    Task(Box<dyn FnOnce() -> M + Send>),
}

impl<M> Cmd<M> {
    /// Runs `f` on a worker thread ([`Cmd::Task`]).
    #[must_use]
    pub fn task(f: impl FnOnce() -> M + Send + 'static) -> Self {
        Self::Task(Box::new(f))
    }

    /// Whether this is [`Cmd::None`].
    #[must_use]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

impl<M> fmt::Debug for Cmd<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Quit => f.write_str("Quit"),
            Self::Msg(_) => f.write_str("Msg(..)"),
            Self::Batch(cmds) => f.debug_tuple("Batch").field(cmds).finish(),
            Self::Tick(d) => f.debug_tuple("Tick").field(d).finish(),
            Self::Task(_) => f.write_str("Task(..)"),
        }
    }
}

/// The program could not run.
#[derive(Debug, thiserror::Error)]
pub enum ProgramError {
    /// The terminal could not be opened, set up or restored (no controlling
    /// terminal, I/O error).
    #[error("terminal: {0}")]
    Terminal(#[from] std::io::Error),
}

/// Runs `model` on the controlling terminal in the alternate screen with the
/// mouse on, until it returns [`Cmd::Quit`]. Blocks.
///
/// # Errors
///
/// [`ProgramError::Terminal`] when there is no usable terminal.
pub fn run<M: Model>(model: M) -> Result<(), ProgramError> {
    // The terminal library's own signal handling is off: on SIGHUP, SIGINT or
    // SIGTERM it restores the terminal and then exits the whole process, which
    // would take an in-process engine (and its paused flows) with it. The
    // binary registers the signals itself and the model quits on its own
    // terms (`app::quit`, bn-1cq).
    // bn-3ahk: one border for every overlay, from this terminal's glyphs.
    super::surface::BorderGlyphs::detect().set();
    Program::open(Adapter::new(model), terminal_config())?.run()?;
    Ok(())
}

/// The frame budget teapot gives ftui: long enough that no frame is ever
/// over it (bn-38jm1).
///
/// ftui 0.7.0 does not present a frame whose drawing took longer than its
/// budget (16 ms by default), and keeps the screen as it was. A screen that
/// takes longer than that to draw (a slow or loaded machine, a debug build, a
/// large terminal) then never changes at all. A late frame is still the
/// truth; drawing it late is always better than not at all.
const FRAME_BUDGET: Duration = Duration::from_secs(10);

fn terminal_config() -> ProgramConfig {
    ProgramConfig::fullscreen()
        .with_mouse()
        .with_signal_interception(false)
        // bn-38jm1: every frame is drawn and presented in full, however long
        // it takes (see FRAME_BUDGET). The load governor's target is the
        // budget, so it does not degrade a slow frame either.
        .with_budget(FrameBudgetConfig {
            total: FRAME_BUDGET,
            allow_frame_skip: false,
            ..FrameBudgetConfig::default()
        })
        // bn-38jm1: off, ftui's conformal frame-time gate. It degrades one
        // level on each frame it predicts over budget, past the governor's
        // floor, to a blank screen (`Skeleton`) and then to skipped frames; a
        // skipped frame adds no sample, so the screen stayed blank for good
        // (the remote TUI on a slow CI runner).
        .without_conformal()
        // bn-280fe: off, ftui's queue guardrail. It simplifies frames and at
        // 16 draws none at all, to relieve a queue of frames; but what it
        // counts is the tasks in flight, and teapot's are reads that wait for
        // the engine. Skipping frames ends none of them: with a slow engine,
        // opening a few views froze the screen until it answered.
        .with_guardrails(GuardrailsConfig {
            queue: QueueConfig {
                warn_depth: u32::MAX,
                max_depth: u32::MAX,
                emergency_depth: u32::MAX,
                ..QueueConfig::default()
            },
            ..GuardrailsConfig::default()
        })
}

/// ftui's message for an adapted model: a raw terminal event (converted and
/// hit-tested in `update`) or one of the model's own messages.
pub(in crate::render_backend) enum Envelope<T> {
    Raw(FtuiEvent),
    App(T),
}

impl<T> From<FtuiEvent> for Envelope<T> {
    fn from(e: FtuiEvent) -> Self {
        Self::Raw(e)
    }
}

/// teapot's model as ftui's.
pub(in crate::render_backend) struct Adapter<M: Model> {
    pub(in crate::render_backend) model: M,
    /// The regions the last frame recorded, for mouse hit testing.
    hits: RefCell<HitTable>,
}

impl<M: Model> Adapter<M> {
    pub(in crate::render_backend) fn new(model: M) -> Self {
        Self {
            model,
            hits: RefCell::new(HitTable::default()),
        }
    }

    fn convert(&self, raw: &FtuiEvent) -> Option<Event> {
        let mut ev = event::from_ftui(raw)?;
        if let Event::Mouse(m) = &mut ev {
            m.hit = self.hits.try_borrow().ok().and_then(|h| h.at(m.x, m.y));
        }
        Some(ev)
    }
}

pub(in crate::render_backend) fn cmd_to_ftui<T: Send + 'static>(
    cmd: Cmd<T>,
) -> ftui_runtime::Cmd<Envelope<T>> {
    match cmd {
        Cmd::None => ftui_runtime::Cmd::none(),
        Cmd::Quit => ftui_runtime::Cmd::quit(),
        Cmd::Msg(m) => ftui_runtime::Cmd::msg(Envelope::App(m)),
        Cmd::Batch(cmds) => ftui_runtime::Cmd::batch(cmds.into_iter().map(cmd_to_ftui).collect()),
        Cmd::Tick(d) => ftui_runtime::Cmd::tick(d),
        Cmd::Task(f) => ftui_runtime::Cmd::task(move || Envelope::App(f())),
    }
}

impl<M: Model> ftui_runtime::Model for Adapter<M> {
    type Message = Envelope<M::Msg>;

    fn init(&mut self) -> ftui_runtime::Cmd<Self::Message> {
        cmd_to_ftui(self.model.init())
    }

    fn update(&mut self, msg: Self::Message) -> ftui_runtime::Cmd<Self::Message> {
        let msg = match msg {
            Envelope::App(m) => m,
            Envelope::Raw(raw) => match self.convert(&raw) {
                Some(ev) => M::Msg::from(ev),
                None => return ftui_runtime::Cmd::none(),
            },
        };
        cmd_to_ftui(self.model.update(msg))
    }

    fn view(&self, frame: &mut Frame) {
        let mut hits = HitTable::default();
        self.model.view(&mut Surface::new(frame, &mut hits));
        if let Ok(mut last) = self.hits.try_borrow_mut() {
            *last = hits;
        }
    }

    // bn-3tu: `fn subscriptions(&self)` forwarding the model's.
    fn subscriptions(&self) -> Vec<Box<dyn RuntimeSubscription<Self::Message>>> {
        self.model
            .subscriptions()
            .into_iter()
            .map(|s| Box::new(Adapted(s)) as Box<dyn RuntimeSubscription<Self::Message>>)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ftui_render::frame_guardrails::FrameGuardrails;

    #[test]
    fn reads_in_flight_do_not_reduce_render_quality() {
        let mut guardrails = FrameGuardrails::new(terminal_config().guardrails);
        for waiting in [7, 8, 12, 16, 10_000] {
            assert!(guardrails.check_frame(0, waiting).is_clear(), "{waiting}");
        }
    }
}
