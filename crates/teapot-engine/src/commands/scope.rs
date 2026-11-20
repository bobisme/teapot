//! `scope add|remove|list|clear` handlers.
//!
//! Rewrite `[[scope]]` atomically and swap the engine's scope snapshot
//! (`gate::scope`, bn-1xl); offline, write the file directly.
//!
//! Each change is an audit entry.
//!
//! Owner: bn-3hf. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
