//! Fuzz payload sources.
//!
//! `--payloads <file>|range:1-1000[:step]|list:<name>|cmd:<name>`
//! parsed and streamed lazily (a 1 GB file is never read whole); bundled
//! lists in `crates/teapot-core/payloads/` (traversal, xss, sqli, numbers,
//! common-paths) by `include_str!`; `cmd:<name>` is a Lua-defined command
//! the engine runs, capped at 100,000 payloads (notes/m5-plan-fixes.md
//! question 14). A third-party list needs its licence in
//! THIRD-PARTY-NOTICES and a line in notes/m5-layout.md.
//!
//! Owner: bn-3ihl (M5, notes/m5-layout.md).
