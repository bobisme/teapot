//! Fuzz positions, attack modes, match and extract rules.
//!
//! One or more positions (`--at`
//! specs or `§markers§`, `crate::points::spec`) combined by `--mode
//! sniper|pitchfork|cluster`; match rules in the filter language on the
//! response (`status:200 res.body:"admin"`); extract rules (regex, linear
//! time, or a JSON path) whose values go to `fuzz_results.extracted`
//! redacted.
//!
//! Owner: bn-1hcj (M5, notes/m5-layout.md).
