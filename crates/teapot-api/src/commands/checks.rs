//! `checks list|show`: types.
//!
//! `checks list [--kind passive|active] [--profile <p>]`, `checks show
//! <id>`: types (plan 8, 8.3). Each row: id, kind, title, severity,
//! source (`bundled`, `user`, `project`, `builtin`), state (`enabled`, or
//! `disabled` with the reason from `Health::disabled`), profile, the
//! script and line; `show` adds description, remediation, point classes,
//! methods and the health counters (bn-gmw9). Offline: from the scripts on
//! disk with no health.
//!
//! Owner: bn-2324 (M5, notes/m5-layout.md); bn-gmw9 adds the health fields
//! after it (sequential edit).
