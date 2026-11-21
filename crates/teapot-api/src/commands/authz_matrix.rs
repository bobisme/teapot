//! `authz matrix [filter] [--sessions ...]`: types (plan 9.3, 10.2).
//!
//! Rows are endpoint shapes, columns sessions, each cell the latest class
//! (`untested` when none), with a `surprising` flag and its reason (a shape
//! seen only in one session's traffic that another session or `anon` gets
//! `same`); surprising rows first. The text grid fits 80 columns. Offline,
//! from `authz_results` and the site map. Handlers:
//! `teapot-engine::commands::authz_matrix`.
//!
//! Owner: bn-10kq (M4, notes/m4-layout.md).
