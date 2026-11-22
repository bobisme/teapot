//! The fuzzer's sans-io parts (plan 9.8).
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `payloads.rs` | `--payloads` sources, streamed; bundled lists in `crates/teapot-core/payloads/` | bn-3ihl |
//! | `rules.rs` | attack modes (`sniper`, `pitchfork`, `cluster`), match rules (the filter language on a response) and extract rules (regex or JSON path) | bn-1hcj |
//!
//! Owner: bn-3ihl (this list). M5, notes/m5-layout.md (bn-2qw2 wrote it).

pub mod payloads;
pub mod rules;
