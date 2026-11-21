//! The engine's `teapot_lua::access` implementations (plan 8; bn-1gbx).
//!
//! `ScriptStore`: an in-memory map per script behind a lock, readable from
//! the hook thread without waiting on I/O, written through to the
//! project's `script_store` table off the hot path (caps 1 MiB per script,
//! 64 KiB per value). `ScopeView`: reads `ctx.scope` (the confirmed scope).
//!
//! Owner: bn-1gbx.
