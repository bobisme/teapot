//! The grid widget adapter.
//!
//! Plan 10.2: column and row headers, virtualized
//! rows (a contiguous slice, as `list.rs`), cell selection by arrows and
//! click (a hit target per cell), a role per cell, horizontal scroll when
//! the columns exceed the width. Generic: the authorization matrix uses it
//! in M4, the fuzz and race tables in M5.
//!
//! Owner: bn-1tuw (M4, notes/m4-layout.md).
