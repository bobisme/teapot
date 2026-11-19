//! The one place teapot opens outbound connections (plan 6.3, 9.5).
//!
//! Owner: bn-3as, except `resolve.rs` (bn-4nt) and `dial.rs` (bn-1kw).

pub mod connector;
pub mod dial;
pub mod egress;
pub mod gate_hook;
pub mod pool;
pub mod resolve;
pub mod system_resolver;
pub mod tcp_dial;
