//! The crawl frontier (plan 9.1), shared by HTTP and browser mode: pure and
//! deterministic (the same input gives the same order).
//!
//! `Frontier::push(url, depth, source)` and `next(now) -> Option<Item>`,
//! honouring the per-host rate (`[crawl] rate`) on the time the caller
//! passes in, the depth limit, scope (out-of-scope counted, not queued),
//! shape deduplication (`crate::shape`, at most `[crawl] per-shape`
//! samples) and the avoid list (logout, delete, ...; counted and listed).
//! GET forms are submitted with typed dummy values; POST forms only with
//! `--forms all` (plan 9.1, lead decision).
//!
//! Owner: bn-3n26. `shell.rs` (the JavaScript-shell guess that picks the
//! crawl mode) is bn-3572's. M4, notes/m4-layout.md.

pub mod shell;
