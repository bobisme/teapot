//! The leads engine (plan 9.6).
//!
//! It takes leads from per-flow Lua rules
//! (`t.lead`, bn-3jf5) and cross-flow rules (`cross`), merges by rule,
//! shape and point, ranks with `teapot_core::leads`, re-ranks when
//! `endpoint_tests` change, applies dismissals, and promotes a lead to the
//! findings recorder (`crate::findings`) with the note and its evidence.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | merge, rank, dismiss, promote | bn-2l53 |
//! | `cross.rs` | cross-flow rules in the engine | bn-mnn6 |
//!
//! Owner: bn-2l53. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

pub mod cross;
