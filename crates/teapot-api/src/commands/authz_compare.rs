//! `authz compare <filter> --sessions a,b,anon`: types (plan 7, 9.3).
//!
//! A job: one representative flow per endpoint shape (unless `--all`), the
//! reference sent twice, each listed session once, every response
//! classified (`same`, `different`, `denied`, `blocked`; a paused session
//! is `skipped`). GET and HEAD only unless `--methods all --yes` (level 2,
//! the count of state-changing sends shown; lead decision). `--dry-run`
//! prints the request count beside the pass ceiling left. Exit 0 (findings
//! are M5). Handlers: `teapot-engine::commands::authz_compare`.
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md). `authz matrix` is
//! `authz_matrix.rs` (bn-10kq).
