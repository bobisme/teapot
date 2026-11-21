//! `sessions create|list|show|use|remove`: types (plan 7.1, 9.3, 13).
//!
//! `create <name> [--cookie k=v]... [--header 'K: v']... [--login <macro>]
//! [--logged-out '<filter>']` takes values from `@file` or `-` so they stay
//! out of shell history and the audit row (which records references);
//! `show` masks values unless `--values`; `remove` is level 2; `use
//! <name>|--none` sets `[sessions] default` in config.toml, visible
//! everywhere (lead decision). `sessions capture` is `sessions_capture.rs`
//! (bn-17hn), `sessions check` is `sessions_check.rs` (bn-2pcb).
//! Handlers: `teapot-engine::commands::sessions`.
//!
//! Owner: bn-4rt6 (M4, notes/m4-layout.md).
