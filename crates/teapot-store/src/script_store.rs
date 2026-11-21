//! The `script_store` table: `t.store` written through to the project, so
//! values survive `scripts reload` and an engine restart (plan 8; bn-1gbx).
//!
//! One row per (script, key), the value as JSON; at most 1 MiB per script
//! and 64 KiB per value (the engine enforces the caps before it writes).
//! Written off the hot path through the store writer; read once at engine
//! start into the engine's in-memory map. The table comes from a migration
//! file (`sql/vN_script_store.sql`: take the next number after syncing,
//! notes/m3-layout.md rule 9), never from run-time `CREATE`.
//!
//! Owner: bn-1gbx.
