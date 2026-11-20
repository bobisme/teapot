//! Production `Dial` over asupersync TCP.
//!
//! The production dialer is [`TcpDialer`] in `dial.rs` (bn-1kw): it opens a
//! `TcpSocket` and connects it to a `SocketAddr`, so no lookup can happen
//! there. Egress classification (`EHOSTUNREACH`, `ENETUNREACH`, `EPERM` under
//! enforcement) is not done inside the dialer but by the connector on the
//! returned [`DialError`](super::dial::DialError), with `super::egress`, so
//! the lab's dialers are classified by the same code.
//!
//! Owner: bn-3as.

pub use super::dial::TcpDialer;
