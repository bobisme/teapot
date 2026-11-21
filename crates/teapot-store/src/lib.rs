//! SQLite schema, the writer thread, queries, and HAR import and export. It runs
//! on plain threads and owns its own connections. It must not use the async
//! runtime (asupersync), and it must not depend on the engine, the TUI or Lua.
//!
//! Module owners for M1 are listed in `notes/m1-layout.md`. Each module defines
//! its own error type; there is no crate-wide error enum to edit.

pub mod annotate;
pub mod audit;
pub mod backup;
pub mod blob;
pub mod budget;
pub mod config;
pub mod delete;
pub mod export;
pub mod filter_sql;
pub mod header_blob;
pub mod import;
pub mod index;
pub mod lock;
pub mod open;
pub mod project;
pub mod query;
pub mod queue;
pub mod record;
pub mod recovery;
pub mod schema;
pub mod script_store;
pub mod selector;
pub mod verify;
pub mod writer;
