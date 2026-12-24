//! bn-1l2l1: teapot's own TLS sends a `ClientHello` of a browser's shape.
//!
//! [`Hello`] reads a hello a browser sent, [`Template`] keeps what a server can
//! tell a browser by, and [`Template::configure`] puts a newly drawn hello of
//! that shape on a rustls configuration for one connection. The fork of rustls
//! only writes what it is given; every rule about browsers is here.
//!
//! Never taken from the browser's hello: its random, session id, key shares,
//! tickets, pre-shared keys, cookie, and the content of its ECH extension.

mod explain;
mod extra;
mod hello;
mod template;

pub use explain::explain;
pub use extra::{DECOMPRESSORS, SECP521R1};
pub use hello::{Hello, is_grease, numbers};
pub use template::{Order, Template};
