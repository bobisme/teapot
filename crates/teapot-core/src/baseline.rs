//! Baselines (plan 9.2, 9.7): what varies on its own between responses to
//! the same request, and baseline-aware similarity.
//!
//! `Baseline::of(responses)` from two or three responses records the
//! status, the length range, the header names and body regions (lines,
//! JSON paths, HTML text nodes) that varied, and timing (median and
//! spread). `Baseline::differs(response) -> Verdict`: same, different (with
//! the regions that changed outside the varying ones), or blocked. Sans-io
//! and deterministic: times are durations given by the caller, never read
//! from a clock.
//!
//! Used by `ctx:differs` (bn-2hj1), the probe stage (bn-2x8g), the fuzz
//! similarity column (bn-1hcj, `fuzz_results.similarity` 0 to 1) and the
//! minimiser's judge (bn-ouj1).
//!
//! Owner: bn-bwr2 (M5, notes/m5-layout.md).
