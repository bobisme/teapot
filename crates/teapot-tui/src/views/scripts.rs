//! The Scripts view (plan 10.1; bn-1904).
//!
//! One row per script with state,
//! hooks, commands, calls, errors, p95 and the last error (escaped); keys for
//! reload and for showing the trust command (trust needs a terminal
//! confirmation: the view prints the exact CLI command, it never approves).
//! Reads `scripts list` through the command client and refreshes on the
//! `ScriptsChanged` bus event.
//!
//! Owner: bn-1904. bn-1904 adds `View::Scripts` and its lines in
//! `views/mod.rs`, its context in `app/actions.rs`, and its field in
//! `app/mod.rs`, each under its slot.
