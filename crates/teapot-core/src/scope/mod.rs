//! Scope (plan 3.2, 4, 9.5): the operator's statement of what is interesting
//! and, for originated traffic, of what teapot may touch.
//!
//! A `Scope` answers "is this request in scope" for every canonical wire name
//! (bn-2mk), port, scheme and path of a request. Empty scope matches nothing.
//! The filter term `in:scope` reads a scope snapshot passed in.
//!
//! Owner: bn-1dh. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod entry;
pub mod matcher;
