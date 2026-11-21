//! Section `noise`: additions to and exceptions from the bundled noise list
//! (plan 4; bn-272e).
//!
//! `noise.extra` (hosts or paths to treat as noise, with a class) and
//! `noise.never` (hosts never treated as noise). The classifier itself is
//! pure, in `teapot_core::noise`. bn-272e adds `entry::<noise::Noise>()` to
//! `SECTIONS` under its slot.
//!
//! Owner: bn-272e.
