//! The race and timing endpoints (plan 12, M5).
//!
//! A one-time coupon that
//! checks then marks with a window between the two (in memory, reset with
//! the rest), a safe atomic coupon control, a jitter endpoint (100 to 400
//! ms from a seeded RNG in the testbed state) with a parameter that looks
//! injectable, and a sleeper that sleeps for an injected `SLEEP(n)`
//! (bounded). Catalogue rows: `EXPECTED` and `CLEAN` here.
//!
//! Owner: bn-22hg (M5, notes/m5-layout.md).
