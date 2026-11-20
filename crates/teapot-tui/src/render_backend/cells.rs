//! Widget state a render mutates.
//!
//! Widget state a render mutates (`VirtualizedListState`, `TabsState`,
//! `JsonViewState`, scrollbars), held in `RefCell`/`Cell` because `view` takes
//! `&self`.
//!
//! Owner: bn-12r. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
