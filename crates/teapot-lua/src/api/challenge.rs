//! `t.challenge`: challenge signatures from scripts.
//!
//! `t.challenge.signature{ id, vendor, status, header, body }` (plan 8,
//! 9.4; M4): data only, collected at load into the script's registrations
//! (`crate::registrations`, an addition named in the report) and compiled
//! by the engine into the core matcher (`teapot_engine::challenge::signatures`).
//! No Lua runs per flow. A bad regex fails the script's load with line and
//! message.
//!
//! Owner: bn-1jao (M4, notes/m4-layout.md).
