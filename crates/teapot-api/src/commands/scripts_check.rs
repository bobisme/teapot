//! `scripts check [name...]`: types (plan 8.3; bn-26nu).
//!
//! Offline and read-only: syntax and API errors per file (file, line,
//! message, a suggestion), the registrations found, and the warnings of the
//! global-sharing heuristic. Exit 1 on any error. Handler:
//! `teapot-engine::commands::scripts_check` over `teapot_lua::lint`.
//!
//! Owner: bn-26nu.
