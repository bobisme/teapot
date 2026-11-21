//! The scope suggestion: candidate origins ranked from captured traffic
//! (plan 4; bn-1wd5).
//!
//! Pure ranking: the first navigated document host first, then hosts by
//! non-noise request count, plus hosts named by the pass (marked as such).
//! Each candidate is the exact origin, with "and its subdomains" as a
//! separate choice. A suggestion is never scope: gates read only the
//! confirmed scope (lead decision). The engine keeps the live snapshot
//! (`engine/scope_suggest.rs`) for view colouring and `in:suggested`.
//!
//! Owner: bn-1wd5.
