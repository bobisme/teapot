//! The timing lane.
//!
//! `ctx:timing{ control = p0, delays = { {p, s}, ... } }`
//! takes the exclusive lane (`crate::jobs::lanes`, bn-2umc), measures the
//! host's latency (median and spread of the control), sends control and
//! two delays in a seeded random order, repeats once, and confirms only when
//! each delay exceeds control by its requested delay minus tolerance and the
//! two order correctly. Times come from the `SharedClock`. A timing request
//! is never retried (plan 9.3). Returns the measurements for the evidence.
//!
//! Owner: bn-bgg0 (M5, notes/m5-layout.md).
