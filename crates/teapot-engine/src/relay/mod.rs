//! The HTTP/1 relay: read request, pipeline, connect through the gate, write the
//! next-hop request, read response, pipeline, reply.
//!
//! Owner: bn-2g9, except `streaming.rs` (bn-25s).

pub mod client_watch;
pub mod http1;
pub mod local_reply;
pub mod loop_guard;
pub mod streaming;
pub mod timeouts;

// M6 (notes/m6-layout.md): ownership in each module.
pub mod h2;

mod h2_upstream;
