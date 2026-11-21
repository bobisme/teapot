//! `sessions check <name>`: types (plan 9.3).
//!
//! Sends the probe (one GET as the session and one as `anon`: 2 units,
//! stated by `--dry-run`) and answers `logged-in`, `logged-out` with the
//! matching rule, or `unknown`; proposes a logged-out rule when none is
//! set. Handlers: `teapot-engine::commands::sessions_check`.
//!
//! Owner: bn-2pcb (M4, notes/m4-layout.md).
