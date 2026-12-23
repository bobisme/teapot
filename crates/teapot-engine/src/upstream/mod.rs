//! The one place teapot opens outbound connections (plan 6.3, 9.5).
//!
//! Owner: bn-3as, except `resolve.rs` (bn-4nt) and `dial.rs` (bn-1kw).

pub mod connector;
// bn-20hlw: requests one task carries end together.
pub(crate) mod cut_group;
pub mod dial;
pub mod egress;
pub mod gate_hook;
pub mod pool;
// bn-24i0 (M4, notes/m4-layout.md): upstream proxy mode's dial.
pub mod proxy;
pub mod resolve;
pub mod system_resolver;
pub mod tcp_dial;

// M6 (notes/m6-layout.md): ownership in each module.
pub mod backend;
#[cfg(feature = "impersonate")]
pub mod impersonate;
