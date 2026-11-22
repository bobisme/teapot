//! A deliberately awkward and vulnerable local web app for end-to-end tests. It
//! must only ever listen on loopback, and nothing else in the workspace may
//! depend on it outside of tests.
//!
//! Endpoints are asupersync tasks generic over the stream type, so the same code
//! serves loopback sockets and `VirtualTcpStream` in the lab.

// bn-1pxa (M5, notes/m5-layout.md): the expected findings and the clean set.
pub mod catalogue;
pub mod endpoints;
pub mod routes;
pub mod server;
pub mod tls;
