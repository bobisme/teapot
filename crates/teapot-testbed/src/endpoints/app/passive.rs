//! Planted passive issues (plan 12, M5).
//!
//! One planted instance per passive
//! check (missing and weak security headers, cookie flags, a permissive
//! CORS policy, a version banner, a stack trace, an internal IP, a source
//! map, a directory listing, a fake-format secret, mixed content, a form
//! over HTTP, a cacheable authenticated page, JWT issues, a POST form with
//! no CSRF token) and clean control pages that do everything right.
//! `ROUTES` and `serve` as every group; its catalogue rows are `EXPECTED`
//! and `CLEAN` here, chained by `crate::catalogue`.
//!
//! Owner: bn-1pxa (M5, notes/m5-layout.md).
