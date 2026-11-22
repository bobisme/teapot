//! The built-in active check `authz.idor` (plan 9.3).
//!
//! With `scan start
//! --sessions a,b`, M4's per-flow comparison (`crate::authz`) runs inside
//! the scan job (its admit, its budget) and a `same` answer for a resource
//! owned by another session is a finding with both flows as evidence.
//! Registered in the check registry (`super`) as a Rust check; without
//! `--sessions` it is skipped with that reason (notes/m5-plan-fixes.md
//! question 15).
//!
//! Owner: bn-3twn (M5, notes/m5-layout.md).
