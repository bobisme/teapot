//! The `[scan]` config section (plan 9.2).
//!
//! ```toml
//! [scan]
//! profile = "standard"     # quick | standard | thorough, unless --profile says
//! headers = ["User-Agent", "Referer", "X-Forwarded-For"]  # header points scanned
//! repro-max = 32           # findings minimised at scan end (bn-zjj3)
//! ```
//!
//! The rate and concurrency are `[jobs] rate` and `[jobs] concurrency`
//! (one limiter for every job; notes/m5-plan-fixes.md question 16), not
//! keys here.
//!
//! Owner: bn-z0m3 (`profile`, `headers`); bn-zjj3 adds `repro-max` after
//! it (sequential edit). Registered in `super::SECTIONS` under bn-z0m3's
//! slot. M5, notes/m5-layout.md.
