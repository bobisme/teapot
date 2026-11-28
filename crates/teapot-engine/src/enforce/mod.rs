//! `--enforce`: the engine under playpen (plan 1.5, 9.5 "Under playpen").
//!
//! - [`launcher`]: the outside half. Decides whether to enforce, prepares
//!   the exposed socket directory, runs playpen, and turns its exit into
//!   teapot's.
//! - [`shutdown`]: the inside half. The marker, the capped grace and the
//!   self-stop before the window ends.
//! - [`report`]: playpen's exit report, its drop list and the kept copy.
//!
//! Owner: bn-wzw.

pub(crate) mod broker;
pub mod launcher;
pub mod report;
pub mod shutdown;
