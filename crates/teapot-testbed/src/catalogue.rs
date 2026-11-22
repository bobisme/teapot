//! The testbed's catalogue (plan 12, M5).
//!
//! The findings a full scan must
//! report, each as (check id, method, path template, point id), and the
//! clean set that must report none. Tests read it (the false-positive
//! suite bn-nrr8, the exit bn-1vd4) and compare findings to it exactly.
//!
//! One chain of per-group tables, so the three testbed bones never edit
//! the same lines: `endpoints::app::passive::EXPECTED` (bn-1pxa),
//! `endpoints::app::active::EXPECTED` (bn-1pp7),
//! `endpoints::app::race::EXPECTED` (bn-22hg), and the same for `CLEAN`.
//! bn-1pxa writes the chain with one slot line per group.
//!
//! Owner: bn-1pxa (M5, notes/m5-layout.md).
