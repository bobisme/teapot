//! The macro runner.
//!
//! Plan 9.3, 9.8, 16.1: runs the steps in order as a job
//! (`crate::jobs`), each through `SessionSend`, extracting into variables
//! and substituting into the next request; resolves `{{session.*}}` and
//! `{{secret:*}}` at send time; `compute = "<command>"` calls a Lua-defined
//! command (M3 `t.command`) through the registry with the variables. A
//! missing extraction fails the run (`extract-missing`); an unknown outcome
//! stops it and is never retried; each step spends one unit.
//!
//! Owner: bn-3v8u (M4, notes/m4-layout.md).
