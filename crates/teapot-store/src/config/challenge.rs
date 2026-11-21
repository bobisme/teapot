//! The `[challenge]` config section.
//!
//! Plan 9.4: `host-limit` (consecutive blocked responses
//! after which a job stops work on a host, default 3; bn-175c) and
//! `signatures` (extra or replacing signatures as data, the shape of
//! `teapot_core::challenge::Signature`; bn-1jao).
//!
//! Owner: bn-175c; bn-1jao adds `signatures`. Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.
