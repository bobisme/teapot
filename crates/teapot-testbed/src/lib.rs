//! A deliberately awkward and vulnerable local web app for end-to-end tests. It
//! must only ever listen on loopback, and nothing else in the workspace may
//! depend on it outside of tests.
//!
//! Endpoints are asupersync tasks generic over the stream type, so the same code
//! serves loopback sockets and `VirtualTcpStream` in the lab.

pub mod endpoints;
pub mod routes;
pub mod server;
pub mod tls;
