//! `t.sessions`: the project's sessions from scripts.
//!
//! Plan 8.2; M4: `list()`, `get(name)` (name, state, cookie
//! names, header names; values only in the check state and only with
//! `values = true`), `check(name)` (check state, yields), and `session =
//! "<name>"` on `t.http.send`. In hooks: a read-only snapshot of names and
//! states, never values. Replaces M3's "not available in this version"
//! (`super::NOT_YET`). The engine side of `check` is
//! `teapot_engine::lua::ops::sessions`; the read access is a trait in
//! `crate::access` (an addition named in the report).
//!
//! Owner: bn-1vwh (M4, notes/m4-layout.md).
