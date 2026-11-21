//! `macros verify <name> [--session] --yes`: types (plan 7, 9.8).
//!
//! Level 2: two runs (each state-changing step named, "will run 2
//! times"), then the values that differed and no rule covers, and the steps
//! whose response class changed; on success the `verified` marker (the
//! file's digest) is written. Exit 3 on a failed verification. Handlers:
//! `teapot-engine::commands::macros_verify`.
//!
//! Owner: bn-1ocx (M4, notes/m4-layout.md).
