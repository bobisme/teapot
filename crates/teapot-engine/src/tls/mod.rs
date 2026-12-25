//! TLS on both legs, through asupersync's `TlsAcceptor` and `TlsConnector` with
//! teapot's own rustls configs.
//!
//! Owners: bn-3cn (client side), bn-3as (upstream side).

pub mod client_config;
pub mod client_failures;
pub mod intercept;
pub mod kx_hints;
pub mod verify;
