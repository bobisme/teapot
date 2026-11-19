//! The proxy engine: listener, TLS and CA, connection tasks, upstream pool with
//! the hallpass gate, replay client, crawler, scanner, fuzzer, sessions, macros
//! and the event bus. This is the only crate that does proxy network I/O, and it
//! does so on asupersync. It must not depend on frankentui or contain UI code.
use asupersync as _; // Linked now so the licence tooling covers it; first real use lands with the listener.
