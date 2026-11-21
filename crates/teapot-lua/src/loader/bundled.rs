//! The scripts compiled into the binary (plan 8.3; bn-3vtc), from
//! `crates/teapot-lua/bundled/*.lua` with `include_str!` (no new
//! dependency).
//!
//! A user or project file of the same name overrides one. Bundled scripts
//! are trusted as teapot's own: they need no approval.
//!
//! [`ALL`] is the scripts (loaded like any other, first); [`LIBRARY`] is the
//! bundled modules a script may `require` by name. Both are empty in M3:
//! the first bundled checks arrive with `t.check` in M5. To add one, put the
//! file in `crates/teapot-lua/bundled/` and a row here:
//!
//! ```text
//! Bundled { name: "security-headers", text: include_str!("../../bundled/security-headers.lua") },
//! ```
//!
//! Owner: bn-3vtc.

/// One file compiled into the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bundled {
    /// The script's name (its file stem) or the module's `require` name.
    pub name: &'static str,
    /// The Lua source.
    pub text: &'static str,
}

/// The bundled scripts, in load order.
pub const ALL: &[Bundled] = &[];

/// The bundled modules (`require("<name>")` from any script).
pub const LIBRARY: &[Bundled] = &[];

/// The bundled module called `name`.
#[must_use]
pub fn library(name: &str) -> Option<&'static Bundled> {
    LIBRARY.iter().find(|b| b.name == name)
}
