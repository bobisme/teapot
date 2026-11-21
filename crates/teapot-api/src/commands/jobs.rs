//! `jobs list` and `jobs stop <id>|--all`: types (plan 7.1, 7.2, 9.5).
//!
//! `list` (id, kind, state, started, elapsed, sent/budget, refused, blocked,
//! units, end reason; `--state`, `--kind`) works offline from the store and
//! live from the engine. `stop` is mutating (audit row; `NOT_LOCKED`: it halts
//! originated traffic); a finished job is a no-op with advice; an unknown id
//! exits 1 with the nearest id. Handlers: `teapot-engine::commands::jobs`.
//!
//! Owner: bn-19mi (M4, notes/m4-layout.md).
