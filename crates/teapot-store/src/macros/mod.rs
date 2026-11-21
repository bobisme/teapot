//! Macro files.
//!
//! Under `.teapot/macros/` (plan 6.6, 9.8): read, list and
//! write `<name>.toml` atomically (temporary file, sync, rename), owner-only
//! (0600 in the 0700 directory `ProjectDir::acquire` makes), never following
//! a link. The model and its TOML form are `teapot_core::macros`; a file
//! with a literal credential value is refused on load.
//!
//! Owner: bn-3k9g (M4, notes/m4-layout.md).
