//! `ProgramSimulator` behind teapot's types, for the simulator tests
//! (`tests/sim/`).
//!
//! A [`Simulator`] runs a [`Model`] with no terminal: events go in, frames
//! come out as [`Screen`]s of text and styles. Time does not pass on its own:
//! [`Simulator::advance`] moves the virtual clock and fires the ticks due.
//! `Cmd::Task`s run at once, on the calling thread.
//!
//! ```
//! use teapot_tui::render_backend::{Cmd, Event, Key, Model, Simulator, Surface};
//!
//! struct Counter(u32);
//! enum Msg { Event(Event) }
//! impl From<Event> for Msg { fn from(e: Event) -> Self { Self::Event(e) } }
//!
//! impl Model for Counter {
//!     type Msg = Msg;
//!     fn update(&mut self, Msg::Event(e): Msg) -> Cmd<Msg> {
//!         match e {
//!             Event::Key(k) if k.typed() == Some('+') => self.0 += 1,
//!             Event::Key(k) if k.typed() == Some('q') => return Cmd::Quit,
//!             _ => {}
//!         }
//!         Cmd::None
//!     }
//!     fn view(&self, s: &mut Surface<'_, '_>) {
//!         s.print(0, 0, &format!("count {}", self.0), Default::default());
//!     }
//! }
//!
//! let mut sim = Simulator::new(Counter(0));
//! sim.keys(&[Key::char('+'), Key::char('+')]);
//! assert!(sim.screen(20, 2).contains("count 2"));
//! sim.key(Key::char('q'));
//! assert!(!sim.is_running());
//! ```
//!
//! Mouse events are hit-tested against the last frame drawn, as in a real
//! run, so take a [`Simulator::screen`] before clicking.
//!
//! Owner: bn-12r.

use std::fmt;
use std::time::Duration;

use ftui_runtime::simulator::ProgramSimulator;

use super::event::{self, Event, Key, Mouse, MouseButton, MouseKind};
use super::program::{Adapter, Envelope, Model};
use super::style::{self, Style};

/// A model running without a terminal. See the module docs.
pub struct Simulator<M: Model> {
    inner: ProgramSimulator<Adapter<M>>,
}

impl<M: Model> fmt::Debug for Simulator<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Simulator")
            .field("running", &self.inner.is_running())
            .finish_non_exhaustive()
    }
}

impl<M: Model> Simulator<M> {
    /// Starts `model` (runs its `init`).
    #[must_use]
    pub fn new(model: M) -> Self {
        let mut inner = ProgramSimulator::new(Adapter::new(model));
        inner.init();
        Self { inner }
    }

    /// Delivers one event, as the terminal (or, for `Dirty`, the bridge)
    /// would.
    pub fn event(&mut self, ev: &Event) {
        match event::to_ftui(ev) {
            Some(raw) => self.inner.inject_event(raw),
            None => self.inner.send(Envelope::App(M::Msg::from(ev.clone()))),
        }
    }

    /// Delivers a message straight to `update`.
    pub fn send(&mut self, msg: M::Msg) {
        self.inner.send(Envelope::App(msg));
    }

    /// Presses a key.
    pub fn key(&mut self, key: Key) {
        self.event(&Event::Key(key));
    }

    /// Presses keys in order.
    pub fn keys(&mut self, keys: &[Key]) {
        for k in keys {
            self.key(*k);
        }
    }

    /// Types `text`, one character key each.
    pub fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.key(Key::char(c));
        }
    }

    /// Left-clicks the cell `(x, y)` (button down, then up).
    pub fn click(&mut self, x: u16, y: u16) {
        self.event(&Event::Mouse(Mouse::new(
            MouseKind::Down(MouseButton::Left),
            x,
            y,
        )));
        self.event(&Event::Mouse(Mouse::new(
            MouseKind::Up(MouseButton::Left),
            x,
            y,
        )));
    }

    /// Moves the virtual clock by `by` and fires the ticks that fall due.
    /// Returns how many fired.
    pub fn advance(&mut self, by: Duration) -> usize {
        self.inner.advance_time(by)
    }

    /// The tick period the model asked for, if any.
    #[must_use]
    pub fn tick_period(&self) -> Option<Duration> {
        self.inner.tick_rate()
    }

    /// Draws the model at `width` x `height` and returns what it drew.
    pub fn screen(&mut self, width: u16, height: u16) -> Screen {
        self.inner.capture_frame(width, height);
        let screen = self.inner.last_frame().map_or_else(Screen::default, |buf| {
            Screen::from_buffer(buf, self.inner.pool())
        });
        // Frames are kept by ProgramSimulator; drop them so long tests stay flat.
        self.inner.clear_frames();
        screen
    }

    /// Whether the model has not quit.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.inner.is_running()
    }

    /// The model.
    #[must_use]
    pub fn model(&self) -> &M {
        &self.inner.model().model
    }

    /// The model, mutably (to set up a test).
    pub fn model_mut(&mut self) -> &mut M {
        &mut self.inner.model_mut().model
    }
}

/// One frame as text and styles, for assertions and snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Screen {
    width: u16,
    height: u16,
    /// Per cell, row-major: the cell's text ("" for the right half of a wide
    /// character) and style.
    cells: Vec<(String, Style)>,
}

impl Screen {
    fn from_buffer(
        buf: &ftui_render::buffer::Buffer,
        pool: &ftui_render::grapheme_pool::GraphemePool,
    ) -> Self {
        let (width, height) = (buf.width(), buf.height());
        let mut cells = Vec::with_capacity(usize::from(width) * usize::from(height));
        for y in 0..height {
            for x in 0..width {
                let Some(cell) = buf.get(x, y) else {
                    cells.push((" ".to_owned(), Style::new()));
                    continue;
                };
                let text = if cell.is_continuation() {
                    String::new()
                } else if cell.is_empty() {
                    " ".to_owned()
                } else if let Some(c) = cell.content.as_char() {
                    c.to_string()
                } else {
                    cell.content
                        .grapheme_id()
                        .and_then(|g| pool.get(g))
                        .map_or_else(|| "?".to_owned(), str::to_owned)
                };
                cells.push((text, style::from_cell(cell)));
            }
        }
        Self {
            width,
            height,
            cells,
        }
    }

    /// Columns.
    #[must_use]
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// Rows.
    #[must_use]
    pub const fn height(&self) -> u16 {
        self.height
    }

    /// Row `y` as text (trailing blanks kept; empty past the bottom).
    #[must_use]
    pub fn row(&self, y: u16) -> String {
        if y >= self.height {
            return String::new();
        }
        let w = usize::from(self.width);
        let start = usize::from(y) * w;
        self.cells[start..start + w]
            .iter()
            .map(|(t, _)| t.as_str())
            .collect()
    }

    /// The whole screen as text: rows joined by `\n`, trailing blanks trimmed.
    #[must_use]
    pub fn text(&self) -> String {
        (0..self.height)
            .map(|y| self.row(y).trim_end().to_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whether `needle` appears within one row.
    #[must_use]
    pub fn contains(&self, needle: &str) -> bool {
        self.find(needle).is_some()
    }

    /// The cell `(x, y)` where `needle` first appears within one row.
    #[must_use]
    pub fn find(&self, needle: &str) -> Option<(u16, u16)> {
        (0..self.height).find_map(|y| Some((self.find_in_row(y, needle)?, y)))
    }

    /// The column where `needle` first appears in row `y` (the columns the
    /// cells before it take, so a wide character counts two).
    #[must_use]
    pub fn find_in_row(&self, y: u16, needle: &str) -> Option<u16> {
        if y >= self.height {
            return None;
        }
        let w = usize::from(self.width);
        let row = &self.cells[usize::from(y) * w..usize::from(y + 1) * w];
        let text: String = row.iter().map(|(t, _)| t.as_str()).collect();
        let byte = text.find(needle)?;
        // Back from a byte offset to a column.
        let mut seen = 0;
        for (x, (t, _)) in row.iter().enumerate() {
            if seen >= byte {
                return u16::try_from(x).ok();
            }
            seen += t.len();
        }
        None
    }

    /// The text of the cell `(x, y)`: "" for the right half of a wide
    /// character, `None` off the screen.
    #[must_use]
    pub fn cell(&self, x: u16, y: u16) -> Option<&str> {
        if x >= self.width || y >= self.height {
            return None;
        }
        self.cells
            .get(usize::from(y) * usize::from(self.width) + usize::from(x))
            .map(|(t, _)| t.as_str())
    }

    /// The style of the cell `(x, y)`.
    #[must_use]
    pub fn style_at(&self, x: u16, y: u16) -> Option<Style> {
        if x >= self.width || y >= self.height {
            return None;
        }
        self.cells
            .get(usize::from(y) * usize::from(self.width) + usize::from(x))
            .map(|(_, s)| *s)
    }
}

impl fmt::Display for Screen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}
