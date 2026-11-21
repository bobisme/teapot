//! `macros run <name> [--session] [--until <step>]`: types (plan 9.3, 9.8).
//!
//! A job: each step's status, class and flow; a missing extraction fails
//! with `extract-missing` naming step and rule; an unknown outcome stops
//! the run and is never retried; `--dry-run` lists the steps and units.
//! Handlers: `teapot-engine::commands::macros_run`.
//!
//! Owner: bn-3v8u (M4, notes/m4-layout.md).
