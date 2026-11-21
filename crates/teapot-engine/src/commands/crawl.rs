//! Handlers of `crawl start|status|stop`.
//!
//! `start` dispatches on the mode: HTTP to `crate::crawl::http` (bn-32p3),
//! browser to `crate::crawl::browser` (bn-11yf, one match arm under its
//! slot), and with no `--mode` the guess (bn-3572: fetch the seed once,
//! `teapot_core::crawl::shell`, print what was guessed and the override).
//! Sequential edits of this file: bn-32p3, then bn-11yf's arm, then
//! bn-3572's guess.
//!
//! Owner: bn-32p3 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::crawl`.
