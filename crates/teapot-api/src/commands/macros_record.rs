//! `macros record <name>`, `macros stop`, `macros create <name> --from
//! <ids>`: types (plan 9.8).
//!
//! `record` marks the engine as recording (one at a time; status and the
//! TUI show it); `stop` takes the main-listener flows since the mark, drops
//! noise and non-document assets, correlates, writes the file and prints
//! steps, rules and unexplained values; `create --from` does the same from
//! given flows, offline. Handlers:
//! `teapot-engine::commands::macros_record`.
//!
//! Owner: bn-1752 (M4, notes/m4-layout.md).
