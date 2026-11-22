//! `findings list [<filter>]`, `findings show <n>`, `findings dismiss <n>
//! --reason <text>`: types (plan 9.15, 7.1).
//!
//! `list` filters by severity, check, host, state, job; grouped by default
//! (`--ungrouped`), `--fail-on <severity>` exits 3, `--limit`. `show`:
//! description, remediation, point, evidence flows, reproduction, next
//! commands (`findings repro <n>`, `flows show <id>`). `dismiss` is level 1;
//! a dismissed fingerprint stays dismissed. No credential value in any
//! output (bn-3srj's suite).
//!
//! Owner: bn-2abw (M5, notes/m5-layout.md).
