//! Script discovery and the atomic load into both states (plan 8.3;
//! bn-3vtc).
//!
//! Finds scripts in load order (bundled, then `~/.config/teapot/scripts/`,
//! then `.teapot/scripts/`; a later file of the same name overrides), runs
//! each file's top level in both states inside its own `_ENV`
//! (`require("teapot")` gives `t`), collects its
//! [`crate::registrations::Registrations`], and swaps the whole set in as
//! one new [`crate::script::Generation`]. A load error in either state
//! leaves that script out of both and keeps its previous revision. The
//! standard library stays whole (scripts are trusted code, plan 8); only C
//! module loading is off (`package.cpath` empty). Which project files may
//! load at all is decided by the engine before a file reaches here
//! (bn-2o5i).
//!
//! Owner: bn-3vtc (this directory: `discover.rs`, `bundled.rs`, and the
//! bundled scripts in `crates/teapot-lua/bundled/`).

pub mod bundled;
pub mod discover;
