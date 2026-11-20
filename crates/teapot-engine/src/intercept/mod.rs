//! Intercept (plan 3.1, 6.5, 12): pause, edit, resume and drop, by filter, for
//! requests and responses, as the pipeline's `StageSlot::Intercept` stage.
//!
//! Streamed messages are not paused and the flow says so.
//!
//! Owner: bn-1he. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod queue;
pub mod stage;
