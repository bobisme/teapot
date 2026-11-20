//! The scope gate for originated traffic (plan 6.5, 9.5).
//!
//! Every wire name and the path of the final request must be in scope, beside
//! the pass check, including on a pooled connection and after each redirect.
//!
//! Holds the `Arc` scope snapshot the engine swaps when `teapot scope` changes
//! it (bn-3hf). Relayed traffic is not scope-bound.
//!
//! Owner: bn-1xl. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
