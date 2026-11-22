//! The probe-first stage.
//!
//! Per point, a baseline pair and harmless probes (a
//! unique alphanumeric canary, a canary with quote and angle characters, a
//! type-changing value), each judged with `teapot_core::baseline` into
//! `Probe { reflects: contexts, errors, changes, blocked }`, stored for
//! `ctx.point` and the planner. The job result counts points skipped as
//! silent.
//!
//! Owner: bn-2x8g (M5, notes/m5-layout.md).
