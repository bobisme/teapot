//! The fuzzer (plan 9.8).
//!
//! A job of kind `fuzz` (`JOB_KIND = "fuzz"`, flows
//! of origin `fuzz`) over one or more positions with `--mode
//! sniper|pitchfork|cluster`, payloads from `teapot_core::fuzz::payloads`,
//! each request through `JobRef::admit` and `ctx.sessions`, judged against a
//! baseline (`teapot_core::baseline`), match and extract rules
//! (`teapot_core::fuzz::rules`), rows to `teapot_store::fuzz`.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | the job | bn-1hcj |
//! | `content.rs` | `--preset content`: a path segment after a directory, `common-paths`, a soft-404 baseline | bn-2b2e |
//!
//! Owner: bn-1hcj. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

pub mod content;
