//! Stream trait bounds and I/O error rules.
//!
//! Bounds shared by all connection code. Rules:
//! `Interrupted` means stop, never retry; `UnexpectedEof` between messages is a
//! clean end.
//!
//! Owner: bn-1kw.
