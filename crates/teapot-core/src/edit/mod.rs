//! Request edit language (plan 7.1, 7.3):
//!
//! `--set <location>:<path>=<value>`, `--header 'Name: value'` and `--body`,
//! parsed into a typed edit list and applied to a stored request, which is
//! re-serialised with `Content-Length` corrected (bn-2u3). One model for
//! replay, intercept resume and the TUI editors.
//!
//! Sans-io like the rest of core: `@file` and `-` are read by the caller (CLI or
//! engine) and handed in as bytes.
//!
//! Owner: bn-29j. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod apply;
pub mod json_path;
pub mod parse;
