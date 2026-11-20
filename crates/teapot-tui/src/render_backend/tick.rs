//! Setting the tick period: nothing beyond [`super::Cmd::Tick`].
//!
//! The adapter forwards it to the runtime's `Cmd::tick`. The switching rule
//! (33 ms active, 250 ms idle) lives in `crate::app::tick`, because it reads
//! the bridge and the input clock.
//!
//! Owner: bn-381.
