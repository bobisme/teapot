//! Handlers of `scan start|status|stop`.
//!
//! `start` runs `crate::scan::run`;
//! with `--passive` it calls bn-hga0's history replay in
//! `crate::checks::passive` as a job (bn-8gw9 wires it; bn-hga0 lands
//! first); `--macro` runs the steps before the base request inside the job
//! (bn-2ouu). Sequential edits of this file: bn-8gw9, then bn-2ouu.
//!
//! Owner: bn-8gw9 (M5, notes/m5-layout.md). Types:
//! `teapot_api::commands::scan`.
