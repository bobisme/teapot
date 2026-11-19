//! Flow pipeline (plan 6.5): headers phase, buffered body phase; stage slots for
//! rules, sessions, Lua and intercept left for M2 and M3.
//!
//! Owner: bn-3ad.

pub mod body_phase;
pub mod headers_phase;
pub mod provenance;
pub mod stage;
