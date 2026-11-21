//! Correlation: explain later values from earlier responses.
//!
//! Plan 9.8, 12; pure: `correlate(steps: &[(Request,
//! Response)]) -> Correlation { rules, unexplained }`. A value in a later
//! request that is long or random enough is searched for in the earlier
//! responses (Set-Cookie, headers, JSON leaves, hidden fields through
//! `crate::html`, Location, inline script data; url-encoded, base64 and
//! JSON-escaped forms too) and becomes an extraction rule plus a
//! substitution; a value found nowhere is reported unexplained with its
//! step and location. Fuzz target: `fuzz/fuzz_targets/correlate.rs`.
//!
//! Owner: bn-2wyh (M4, notes/m4-layout.md).
