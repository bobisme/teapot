//! Endpoints, one file per kind of behaviour.
//!
//! Owner: bn-9tg (part 1). Later milestones add files here.

// bn-11nm (M4, notes/m4-layout.md): part 2, the routed `/app/` group.
pub mod app;
pub mod bomb;
pub mod chunked;
pub mod interop;
pub mod malformed;
pub mod orders;
pub mod plain;
pub mod slow;
pub mod sse;
pub mod websocket;
