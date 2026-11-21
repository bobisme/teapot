//! `sitemap show [host]`: types (plan 3.2, 7.1, 7.2).
//!
//! A tree of host, template path and method with count, statuses, origins,
//! sessions seen and blocked/refused counts; `--filter`, `--in-scope`
//! (default when the scope is non-empty, stated), `--depth`. Each node's
//! JSON carries its shape key and the command that lists its flows.
//! Sensitive samples masked unless `--values` (lead decision). Offline.
//! Handlers: `teapot-engine::commands::sitemap`.
//!
//! Owner: bn-ybs6 (M4, notes/m4-layout.md).
