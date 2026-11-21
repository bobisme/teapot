//! Challenge signatures from config and Lua.
//!
//! Signatures from `[challenge] signatures` and from Lua
//! (`t.challenge.signature{...}`, data only, collected at script load) are
//! compiled into the core matcher beside the bundled table; one with the
//! same id replaces the bundled one. A reload that removes a script removes
//! its signatures. Untrusted project scripts' signatures are not loaded.
//!
//! Owner: bn-1jao (M4, notes/m4-layout.md).
