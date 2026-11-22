//! Checks (plan 8, 9.2): the one check registry and the passive runner.
//!
//! The registry (bn-2324) maps a check id to where it runs: a Lua check
//! (script and function, from `teapot_lua::registrations::CheckReg`,
//! bundled, user or project) or a built-in Rust check (`authz.idor`,
//! bn-3twn). A later source overrides an earlier one by id and by file
//! name (plan 8.3: project over user over bundled). Each entry carries
//! kind (`passive`, `active`), title, severity, confidence default, point
//! classes, methods, profile, source, and state (enabled, or disabled with
//! a reason from `Health::disabled`, bn-gmw9). `checks list|show` and the
//! scan planner read it; the findings recorder (bn-89xq) fills a report's
//! title, severity, description and remediation from it.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | the registry | bn-2324 |
//! | `passive.rs` | the passive follower behind the writer | bn-hga0 |
//! | `authz.rs` | the built-in `authz.idor` active check | bn-3twn |
//!
//! Owner: bn-2324. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

pub mod authz;
pub mod passive;
