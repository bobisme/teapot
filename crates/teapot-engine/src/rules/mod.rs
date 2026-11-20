//! Match-and-replace rules (plan 3.1, 6.5):
//!
//! `block`, `map-remote`, `map-local`, `set-header`, `replace`, as the
//! pipeline's `StageSlot::Rules` stage, configured in `[[rules]]`. Matched
//! rules are recorded on the flow.
//!
//! Owner: bn-g4f. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod map_local;
pub mod map_remote;
pub mod replace;
pub mod stage;
