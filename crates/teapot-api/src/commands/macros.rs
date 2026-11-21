//! `macros list|show|remove`: types (plan 7.1, 9.8).
//!
//! `list` (name, steps, state-changing steps, verified or unverified, last
//! run), `show <name>` (steps, rules, substitutions, references; never a
//! value), `remove <name>` (level 2; a session whose login is the macro is
//! named in the refusal). Offline. The other verbs of the noun have their
//! own files: `macros_record.rs` (record, stop, create; bn-1752),
//! `macros_check.rs` (bn-211n), `macros_run.rs` (bn-3v8u),
//! `macros_verify.rs` (bn-1ocx). Handlers: `teapot-engine::commands::macros`.
//!
//! Owner: bn-2mm2 (M4, notes/m4-layout.md).
