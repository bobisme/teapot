//! Cross-flow lead rules.
//!
//! Plan 9.6, in the engine (notes/m5-plan-fixes.md):
//! values that differ between sessions on one endpoint, and endpoints named
//! in a bundle (`teapot_core::discover`) never requested. Run after the
//! site-map follower and after each `authz compare` or scan; leads go to
//! `super`.
//!
//! Owner: bn-mnn6 (M5, notes/m5-layout.md).
