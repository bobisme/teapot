//! The application model: messages, `init`, `update`, `view`, `subscriptions`,
//! and the overlay stack.
//!
//! Foundation bones add one line each in their marked slot (bn-3tu Dirty,
//! bn-381 tick, bn-1vd keys, bn-2ws mouse, bn-2kd shell); views and overlays
//! plug in through `actions` and `crate::overlays`, not here.
//!
//! Owner: bn-12r. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod actions;
pub mod attach;
pub mod client;
pub mod keymap;
pub mod quit;
pub mod tick;
