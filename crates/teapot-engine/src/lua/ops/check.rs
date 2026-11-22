//! The active check context's operations (plan 8.2, 9.2).
//!
//! `ctx:send(edited)`
//! (through the scan job's `JobRef::admit` and `ctx.sessions`, flows of
//! origin `scan`; a response object with status, headers, capped body text,
//! time, `blocked`, `class`), `ctx:baseline()` (the point's baseline from
//! the probe stage), `ctx:report{...}` (to the findings recorder,
//! `crate::findings`). `ctx:differs` runs in the check state
//! (`teapot_core::baseline`), not here. `ctx:timing` is bn-bgg0's
//! (`crate::scan::timing`), added after bn-2hj1 (sequential edit).
//!
//! Owner: bn-2hj1 (M5, notes/m5-layout.md).
