//! Overlays (plan 10.1): pushed on the overlay stack by a UI action, drawn over
//! the view, closed by Escape.
//!
//! An overlay is a type in its own file here that implements
//! [`Modal<Msg>`](crate::render_backend::Modal) for the app's
//! [`Msg`](crate::app::Msg):
//!
//! - `name` is its key context (`"filter"`, `"palette"`, `"help"`);
//! - `handle` gets every key, mouse and paste event while it is on top and
//!   returns [`Handled`]: `Consumed`, `Close`, or `Emit`/`CloseWith` a message
//!   for `App::update`. Returning `Ignored` for Escape closes it;
//! - `view` draws it over the screen and records its clickable parts with
//!   `Surface::record_hit`.
//!
//! An action in `app/actions.rs` opens it with `App::open`. A yes/no question
//! needs no file: `App::confirm(Confirm::new(title, question, msg_on_yes))`.
//!
//! Owner: bn-12r.

pub mod command_line;
pub mod command_values;
pub mod completion;
pub mod diff;
pub mod filter_bar;
pub mod help;
pub mod intercept;
pub mod log_view;
pub mod palette;
pub mod request_editor;
pub mod result;
pub mod scan_dialog;
pub mod scope;

pub use crate::render_backend::{Confirm, Handled, Modal};

// M6 (notes/m6-layout.md): ownership in each module.
pub mod tour;
pub mod websocket_intercept;

// M6.5 (notes/m6-5-layout.md): ownership in each module.
// bn-2zg9: the runtime override offer on a refused send.
pub mod override_offer;
