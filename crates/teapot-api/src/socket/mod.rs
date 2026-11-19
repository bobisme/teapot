//! Control socket (plan 5.1, 13).
//!
//! Unix socket in a per-project directory under
//! `$XDG_RUNTIME_DIR/teapot/<project-id>/`, directory 0700, socket 0600; no TCP.
//!
//! - [`protocol`]: the NDJSON frames, sans-io (encode and decode over byte
//!   slices).
//! - [`handshake`]: the identity checks both sides make before any command.
//! - [`dir`]: the socket path from the project ID, the directory and mode
//!   checks, the peer-uid check.
//! - [`server`]: the engine side, on asupersync.
//! - [`client`]: the CLI side, on plain std.
//! - [`discovery`]: from a project to its engine, or a clear reason why not.
//!
//! Owner: bn-2rt.

pub mod client;
pub mod dir;
pub mod discovery;
pub mod handshake;
pub mod protocol;
pub mod server;

#[cfg(test)]
mod tests;
