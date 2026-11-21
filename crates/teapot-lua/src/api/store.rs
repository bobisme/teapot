//! `t.store.get/set/delete/keys`: per-script key/value, the only state the
//! two states share (plan 8; bn-1gbx).
//!
//! Both roles, through [`crate::access::ScriptStore`]; values are
//! JSON-compatible (mlua `serialize`), capped at 64 KiB per value and 1 MiB
//! per script; a cap raises a Lua error naming it
//! ([`crate::access::StoreError`]).
//!
//! Owner: bn-1gbx. Installed from `api/mod.rs` under its slot.
