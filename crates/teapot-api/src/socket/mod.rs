//! Control socket (plan 5.1, 13).
//!
//! Unix socket in a per-project directory under
//! `$XDG_RUNTIME_DIR/teapot/<project-id>/`, directory 0700, socket 0600; no TCP.
//!
//! Owner: bn-2rt.

pub mod client;
pub mod discovery;
pub mod handshake;
pub mod protocol;
pub mod server;
