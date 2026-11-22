//! The active check's `ctx` (plan 8.2, 9.2).
//!
//! `ctx.point` (location, name,
//! class, original value, probe result), `ctx.flow` (read only),
//! `ctx:send(edited)` (yields `OpRequest::Check`), `ctx:baseline()`,
//! `ctx:differs(a, b)` (in the state, `teapot_core::baseline`),
//! `ctx:report{ title?, severity?, confidence, evidence = {responses},
//! detail }`. `ctx:timing{...}` is declared by bn-2hj1 (raises
//! `not-available`) and filled by bn-bgg0. Errors use bn-kmq3's one shape
//! `{code, reason, message, fix}`.
//!
//! Owner: bn-2hj1, then bn-bgg0 (`ctx:timing`, sequential edit). M5,
//! notes/m5-layout.md.
