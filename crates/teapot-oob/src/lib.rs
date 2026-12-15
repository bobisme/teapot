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
//! - [`limits`]: every bound the server enforces, the table `/v1/health`
//!   renders (bn-3fzd).
//!
//! With `--domain` (bn-bze7, notes/oob-layout.md section 8):
//!
//! - [`dns`]: the DNS wire format, bounded: queries read, answers built.
//! - [`dns_listener`]: the authoritative-only DNS listener (`--dns`), with
//!   its rate bounds.
//! - [`delegation`]: the NS delegation check, through an injectable
//!   resolver.
//! - [`server`] also matches the label in the `Host` and serves `--https`
//!   with the operator's certificate ([`cert::supplied_server_config`]).
//!
//! Owner: bn-gwy8; the `--domain` part, bn-bze7.

pub mod api;
pub mod cert;
pub mod client_hello;
pub mod delegation;
pub mod dns;
pub mod dns_listener;
pub mod http;
pub mod label;
pub mod limits;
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
