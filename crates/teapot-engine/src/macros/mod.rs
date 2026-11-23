//! Macros in the engine (plan 9.8).
//!
//! | File | What | Bone |
//! |---|---|---|
//! | `record.rs` | the recording mark (one at a time), `macros stop` and `create --from` | bn-1752 |
//! | `run.rs` | the runner: steps in order as a job, extraction, substitution, `{{session.*}}` and `{{secret:*}}` at send time, `compute` through a Lua-defined command | bn-3v8u |
//! | `verify.rs` | two runs and the report; the `verified` marker | bn-1ocx |
//! | `step.rs` | one step as another job's base request: the earlier steps in that job, the step built fresh (`fuzz`/`scan start --macro`) | bn-2ouu, bn-3w0b |
//!
//! The runner is also what the session sender calls for a login (bn-k64x)
//! and what `flows replay --macro` runs the earlier steps with (bn-wyh7).
//!
//! M4, notes/m4-layout.md (bn-1d7b wrote this list).

pub mod record;
pub mod run;
pub mod step;
pub mod verify;
