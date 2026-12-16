//! The render backend (plan 10): the only module where `ftui_*` paths appear.
//!
//! Views and widgets use teapot's own [`Event`], [`Style`] and [`Surface`]
//! types, so a move to the lower-layer crates or to ratatui stays inside this
//! module. A test (`tests/sim/backend.rs`) fails if an `ftui_*` path appears
//! anywhere else in the crate.
//!
//! What a view needs, all re-exported here:
//!
//! | Need | Use |
//! |---|---|
//! | the program | [`Model`] (`init`, `update`, `view`), [`Cmd`], [`run`] |
//! | input | [`Event`], [`Key`], [`KeyCode`], [`Mods`], [`Mouse`], [`MouseKind`] |
//! | drawing | [`Surface`] (`print`, `line`, `text`, `fill`, `panel`), [`Line`], [`Span`], [`Wrap`], [`Rect`] |
//! | look | [`Role`] (`Role::Warning.style()`), [`Style`], [`Color`] |
//! | layout | [`layout::rows`], [`layout::columns`], [`Constraint`], [`Split`] |
//! | mouse | [`Surface::record_hit`] in `view`, [`Mouse::hit`] in `update` |
//! | state a render changes | [`RenderCell`] |
//! | overlays and confirm dialogs | [`ModalStack`], [`Modal`], [`Confirm`] |
//! | logs | [`LogBuffer`] (never print to the terminal) |
//! | tests | [`Simulator`], [`Screen`] |
//!
//! Each ftui widget adapter has its own file here, owned by the bone that
//! first needs it (`list.rs`, `chrome.rs`, `input.rs`, ...). An adapter takes
//! teapot types, keeps the ftui state in a [`RenderCell`], and draws through
//! `Surface::frame` (visible inside this module only). The guide in
//! `notes/m2-layout.md` ("Writing a view against `render_backend`") explains
//! the rules; the example below is the one it shows, kept compiling here.
//!
//! # Example: a view, its events and its test
//!
//! ```
//! use teapot_tui::render_backend::{
//!     Cmd, Constraint, Event, KeyCode, Line, Model, MouseButton, MouseKind, Rect, Role,
//!     Simulator, Span, Surface, layout,
//! };
//!
//! /// A list of hosts: Up/Down or a click selects one.
//! struct Hosts {
//!     hosts: Vec<String>,
//!     selected: usize,
//! }
//!
//! /// The hit target of a row; the index is the row's host.
//! const ROW: &str = "hosts.row";
//!
//! impl Hosts {
//!     /// Returns true if the event was for this view.
//!     fn on_event(&mut self, event: &Event) -> bool {
//!         match event {
//!             Event::Key(k) if k.code == KeyCode::Down => {
//!                 self.selected = (self.selected + 1).min(self.hosts.len().saturating_sub(1));
//!             }
//!             Event::Key(k) if k.code == KeyCode::Up => {
//!                 self.selected = self.selected.saturating_sub(1);
//!             }
//!             Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
//!                 Some(hit) if hit.target == ROW => self.selected = hit.index,
//!                 _ => return false,
//!             },
//!             _ => return false,
//!         }
//!         true
//!     }
//!
//!     /// Draws the view in `area` (the shell gives each view its area).
//!     fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
//!         let [title, body] = layout::rows(area, &[Constraint::Fixed(1), Constraint::Fill])[..]
//!         else {
//!             return;
//!         };
//!         let count = format!("{} hosts", self.hosts.len()); // format first, then draw
//!         surface.line(
//!             title,
//!             &Line::from_spans([Span::role("Hosts ", Role::Header), Span::role(count, Role::Muted)]),
//!         );
//!         for (i, host) in self.hosts.iter().enumerate() {
//!             let Ok(y) = u16::try_from(i) else { break };
//!             let row = body.row(y);
//!             if row.is_empty() {
//!                 break; // past the bottom: a real list is virtualized (list.rs)
//!             }
//!             let role = if i == self.selected { Role::Selected } else { Role::Text };
//!             surface.line(row, &Line::from_spans([Span::role(host.as_str(), role)]));
//!             surface.record_hit(row, ROW, i);
//!         }
//!     }
//! }
//!
//! // In teapot the view lives inside `app::App`; a test can wrap it alone.
//! enum Msg {
//!     Event(Event),
//! }
//! impl From<Event> for Msg {
//!     fn from(e: Event) -> Self {
//!         Self::Event(e)
//!     }
//! }
//! impl Model for Hosts {
//!     type Msg = Msg;
//!     fn update(&mut self, Msg::Event(event): Msg) -> Cmd<Msg> {
//!         self.on_event(&event);
//!         Cmd::None
//!     }
//!     fn view(&self, surface: &mut Surface<'_, '_>) {
//!         let area = surface.area();
//!         self.draw(surface, area);
//!     }
//! }
//!
//! let hosts = ["example.com", "api.example.com", "cdn.example.net"];
//! let mut sim = Simulator::new(Hosts { hosts: hosts.map(String::from).to_vec(), selected: 0 });
//! sim.key(teapot_tui::render_backend::Key::new(KeyCode::Down));
//! let screen = sim.screen(40, 6);
//! assert!(screen.contains("Hosts 3 hosts"));
//! let (x, y) = screen.find("api.example.com").unwrap();
//! assert!(screen.style_at(x, y).unwrap().attrs.contains(teapot_tui::render_backend::Attrs::REVERSE));
//! // Clicks are hit-tested against the frame just drawn.
//! let (x, y) = screen.find("cdn.example.net").unwrap();
//! sim.click(x, y);
//! assert_eq!(sim.model().selected, 2);
//! ```
//!
//! Owner: bn-12r.

pub mod cells;
pub mod chrome;
pub mod clipboard;
pub mod cols;
pub mod event;
// bn-1tuw (M4, notes/m4-layout.md): the grid adapter.
pub mod grid;
pub mod help;
pub mod highlight;
pub mod hit;
pub mod input;
pub mod keys;
pub mod layout;
pub mod list;
pub mod log_sink;
pub mod modal;
pub mod palette;
pub mod program;
pub mod simulator;
pub mod style;
pub mod subscription;
pub mod surface;
pub mod text_area;
pub mod tick;
// bn-1ygk (M4, notes/m4-layout.md): the tree adapter.
pub mod tree;

pub use cells::RenderCell;
pub use event::{Event, Key, KeyCode, Mods, Mouse, MouseButton, MouseKind};
pub use layout::{Constraint, Direction, Split};
pub use log_sink::{Level, LogBuffer, LogLine};
pub use modal::{Confirm, Handled, Modal, ModalStack, Routed};
pub use program::{Cmd, Model, ProgramError, run};
pub use simulator::{Screen, Simulator};
pub use style::{Attrs, Color, Role, Style};
pub use surface::{Hit, Line, Rect, Span, Surface, Wrap};
