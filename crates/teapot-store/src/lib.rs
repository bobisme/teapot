//! SQLite schema, the writer thread, queries, and HAR import and export. It runs
//! on plain threads and owns its own connections. It must not use the async
//! runtime (asupersync), and it must not depend on the engine, the TUI or Lua.
//!
//! Module owners for M1 are listed in `notes/m1-layout.md`. Each module defines
//! its own error type; there is no crate-wide error enum to edit.

pub mod annotate;
// bn-3hnr (M6.5, notes/m6-5-layout.md): supplied API descriptions (v13).
pub mod api_docs;
pub mod audit;
// M4 (notes/m4-layout.md, bn-1d7b): authz, jobs, macros, sessions, sitemap;
// owners in each file.
// M5 (notes/m5-layout.md, bn-2qw2): findings, fuzz, leads; owners in each
// file.
pub mod authz;
pub mod backup;
pub mod blob;
pub mod budget;
pub mod config;
pub mod delete;
pub mod export;
pub mod filter_sql;
pub mod findings;
pub mod fuzz;
pub mod header_blob;
pub mod import;
pub mod index;
pub mod jobs;
pub mod leads;
pub mod lock;
pub mod macros;
pub mod oob;
pub mod open;
pub mod param_discoveries;
pub mod passive;
pub mod progress;
pub mod project;
pub mod query;
pub mod queue;
pub mod record;
pub mod recovery;
pub mod schema;
pub mod script_store;
pub mod selector;
// bn-1gah: caller references of `requests send --ref`.
pub mod send_refs;
// bn-u4h5: snapshots of caller-grouped referenced sends and jobs.
pub mod runs;
// bn-i3c1 (M6.5, notes/m6-5-layout.md): CI run baselines (v14).
pub mod run_baselines;
pub mod sessions;
pub mod sitemap;
pub mod verify;
pub mod writer;

// M6 (notes/m6-layout.md): ownership in each module.
pub mod clearances;
