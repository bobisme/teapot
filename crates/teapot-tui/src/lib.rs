//! Views, widgets and the engine bridge. This is the only crate that may depend
//! on frankentui. It must not contain proxy, storage or protocol logic; it
//! drives the program through `teapot-api` commands.

// M2 modules (notes/m2-layout.md, bn-1apv). Only `render_backend` may name an
// `ftui_*` path (plan 10); everything else uses its types.

pub mod app;
pub mod bridge;
pub mod overlays;
pub mod render_backend;
pub mod shell;
pub mod views;
