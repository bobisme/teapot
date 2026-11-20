//! The shared request allocator (plan 5.4, 9.5 Ceilings).
//!
//! One engine-wide allocator that spends the pass's `requests` counter in
//! blocks and hands out exact units; nothing is spent when the pass sets no
//! `requests` ceiling.
//!
//! Units for generated requests and destination changes only, never for content
//! edits.
//!
//! Owner: bn-ppz. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.

pub mod spender;
pub mod thread;
