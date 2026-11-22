//! `findings repro`: types.
//!
//! `findings repro <n> [-o <file>] [--verify]`: types (plan 9.7). Prints
//! the reproduction as curl and raw HTTP, complete (credentials included,
//! with a notice on stderr; `-o` writes 0600). `--verify` sends once
//! through `SessionSend` with the finding's session (level 2 for a
//! non-GET/HEAD request) and answers `reproduces`, `fixed` or `blocked`.
//!
//! Owner: bn-29js (M5, notes/m5-layout.md).
