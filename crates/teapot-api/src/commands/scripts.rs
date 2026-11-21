//! `scripts list`, `scripts reload [name]`, `scripts run FILE [args]`: types
//! (plan 7.1, 8.3; bn-3j1u).
//!
//! `scripts list` works offline (files and the approval store; no
//! counters); `reload` and `run` need an engine. A row: name, source
//! (bundled, user, project), state (running, untrusted, changed, error,
//! disabled, with why), the hooks and commands it registered, calls,
//! errors, p95. Handlers: `teapot-engine::commands::scripts`.
//!
//! Owner: bn-3j1u. `scripts check` is `scripts_check.rs` (bn-26nu),
//! `scripts new` is `scripts_new.rs` (bn-2wv9), `scripts trust|untrust` is
//! `scripts_trust.rs` (bn-1s43); the noun is the same (`scripts.*`).
