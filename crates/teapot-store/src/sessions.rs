//! Session state.
//!
//! In `project.db` (plan 6.6, 9.3, 13): the live part of each
//! session (`sessions`: jar, extra headers with values, CSRF state, paused
//! state and evidence, login generation) and credential values
//! (`session_secrets`, referenced by name from macros and config as
//! `{{secret:<session>.<name>}}`). Both tables are schema version 6
//! (`sql/v6_m4.sql`). Nothing here is ever written to `config.toml` or a
//! macro file; the declared part of a session is
//! `crate::config::sessions`.
//!
//! Owner: bn-39r3 (M4, notes/m4-layout.md).
