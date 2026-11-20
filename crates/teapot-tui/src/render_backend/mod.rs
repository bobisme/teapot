//! The render backend (plan 10): the only module where `ftui_*` paths appear.
//!
//! Views and widgets use teapot's own `Event`, `Style` and surface types, so a
//! move to the lower-layer crates or to ratatui stays inside this module. Each
//! widget adapter has its own file, owned by the bone that first needs it.
//!
//! Owner: bn-12r. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod cells;
pub mod chrome;
pub mod clipboard;
pub mod event;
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
