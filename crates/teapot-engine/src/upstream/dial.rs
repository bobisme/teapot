//! The `Dial` trait: connect to a checked `SocketAddr`, never to a name.
//!
//! The production dialer is `tcp_dial.rs` (bn-3as); the virtual one is teapot-lab
//! `vnet` (bn-2sl).
//!
//! Owner: bn-1kw (stream genericity). Read by bn-3as and bn-2sl.
