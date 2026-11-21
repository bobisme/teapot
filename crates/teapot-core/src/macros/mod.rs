//! The macro model.
//!
//! Plan 9.8, 13: `Macro { name, steps, verified }`, `Step
//! { request, extract, substitute, state_changing, compute }`, TOML to and
//! from text with unknown keys rejected. Credential values are never in a
//! macro: a cookie, `Authorization`, a configured sensitive field or a
//! value matching a session secret becomes a reference
//! (`{{session.cookie.sid}}`, `{{secret:alice.password}}`); a literal one is
//! refused on load. `verified.digest` is over the canonical TOML. Files are
//! read and written by `teapot_store::macros` (core touches no files).
//!
//! Owner: bn-3k9g (M4, notes/m4-layout.md).
