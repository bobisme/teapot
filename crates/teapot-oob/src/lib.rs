//! teapot's out-of-band interaction server (plan 9.12, bn-gwy8; the design
//! is notes/oob-layout.md).
//!
//! Blind server-side request forgery and the other blind classes show
//! themselves only when the target calls out. `teapot oob serve` is the
//! place it calls: its own process on a host the operator controls, with
//! no engine, no project and no proxy.
//!
//! - [`server`]: the interaction listener (`--http`), which records every
//!   request carrying a minted label with its raw bytes and their SHA-256,
//!   and answers each with the same fixed `ok`.
//! - [`api`]: the API listener (`--api`), HTTPS with a self-signed
//!   certificate clients pin ([`cert`]), authenticated per client
//!   ([`secret`]): mint, poll, raw export, health.
//! - [`store`]: the data directory and its SQLite store.
//! - [`http`]: requests read off a socket with teapot-core's codec, bounded.
//! - [`wire`]: the API's JSON types, shared with the engine binding
//!   (bn-a4rr).
//!
//! Owner: bn-gwy8.

pub mod api;
pub mod cert;
pub mod http;
pub mod label;
pub mod secret;
pub mod server;
pub mod store;
pub mod ulid;
pub mod wire;

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
