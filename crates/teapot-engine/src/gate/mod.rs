//! The hallpass gate (plan 1.5, 9.5). Needs the hallpass dependency, which
//! arrives with bn-32n; until then bn-3e1 works in its own workspace.
//!
//! Owner: bn-3e1.

pub mod decide;
pub mod load;
pub mod refusal;
pub mod relay;
