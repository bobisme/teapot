//! The engine bridge (plan 10.3).
//!
//! A thread that applies engine notices to the view store and keeps at most one
//! `Dirty` outstanding; the UI acks before it reads.
//!
//! Owner: bn-3tu. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod store;
