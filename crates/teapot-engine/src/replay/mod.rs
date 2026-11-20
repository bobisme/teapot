//! The replay client (plan 5.2, 6.2, 6.5): the one originated-send path every
//! M2 sender uses.
//!
//! Order: completeness, stop generation, window, resolve, scope gate, pass
//! gate, allocator unit, connect, write, read, store with origin, parent and
//! both request forms.
//!
//! Owner: bn-2gv. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod outcome;
pub mod raw;
pub mod send;
