//! The active scanner (plan 9.2): a job of kind `scan` (`JOB_KIND =
//! "scan"`, flows of origin `scan`).
//!
//! Every request goes through `ctx.sessions` and, first, the job's
//! `JobRef::admit` (`crate::jobs`): the per-host rate and concurrency of
//! `crate::jobs::lanes` are already in it (bn-32mb). Only the timing lane
//! (bn-2umc's `Lanes::exclusive`) is new.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `run.rs` | the job: plan, probe stage, active checks per point as check-state coroutines, findings, result | bn-8gw9 |
//! | `probe.rs` | the probe-first stage: baseline pair and harmless probes per point | bn-2x8g |
//! | `timing.rs` | `ctx:timing`: confirm a delay alone on the exclusive lane | bn-bgg0 |
//! | `repro.rs` | minimised reproductions at scan end, inside the scan budget | bn-zjj3 |
//! | `fresh.rs` | `--macro NAME --step N`: the earlier steps in the job, every send with current values, the expiry control | bn-3w0b |
//! | `readback.rs` | the pages second-order checks read back (`ctx:readback`), and the scan's cap | bn-3bhm |
//!
//! Owner: bn-8gw9. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

pub mod fresh;
pub mod probe;
pub mod readback;
pub mod repro;
pub mod run;
pub mod timing;
