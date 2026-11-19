//! Listener.
//!
//! Loopback by default, non-loopback explicit and warned, next free port if 8080
//! is taken, explicit backlog (1,024 or more) through `TcpSocket`,
//! concurrent-connection cap.
//!
//! Owner: bn-1kw.
