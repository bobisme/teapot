//! Authorization results.
//!
//! Plan 9.3; on `authz_results`, schema version 6
//! (`sql/v6_m4.sql`): one row per selected flow and session of an `authz
//! compare` job, with the shape key, class (`same`, `different`, `denied`,
//! `blocked`, `skipped`), status, length, similarity, reason and the
//! evidence flows. `authz compare` (bn-yur1) writes them; `authz matrix`
//! (bn-10kq) reads the latest per shape and session, offline.
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md).
