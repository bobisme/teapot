//! `authz compare` as a job.
//!
//! Plan 9.3: select flows by filter, keep one per
//! endpoint shape unless `--all`, send the reference twice as its own
//! session (or `--reference`) and once as each listed session through
//! `SessionSend`, classify each with `teapot_core::authz`, store
//! `authz_results`. GET and HEAD only unless `--methods all --yes`.
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md).
