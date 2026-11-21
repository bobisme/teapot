//! The `[sessions]` config section.
//!
//! `[sessions]` and `[sessions.<name>]` (plan 6.6, 9.3): what a person
//! declares about a session, never a value: the login macro's name, the
//! logged-out rule text, the extra header NAMES. Values live in
//! `crate::sessions` (`project.db`). A test writes a marker value through
//! every session path and finds it nowhere in `config.toml`.
//!
//! `[sessions] default` (bn-4rt6, `sessions use`): the project default
//! session for originated sends, visible in `config list`, the TUI header
//! and every sending command's output; `--session` overrides it.
//!
//! Owner: bn-39r3; bn-4rt6 adds `default`. Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.
