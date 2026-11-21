//! The proxy engine: listener, TLS and CA, connection tasks, upstream pool with
//! the hallpass gate, replay client, crawler, scanner, fuzzer, sessions, macros
//! and the event bus. This is the only crate that does proxy network I/O, and it
//! does so on asupersync. It must not depend on frankentui or contain UI code.
//!
//! Production code depends on the `Clock`, `Resolve` and `Dial` traits in
//! `clock`, `upstream::resolve` and `upstream::dial`; teapot-lab implements them
//! for tests. Lab-runtime tests live in `tests/lab/` (see `Cargo.toml`). Module
//! owners for M1 are listed in `notes/m1-layout.md`.

pub mod allocator;
pub mod approval;
pub mod browser;
pub mod ca;
pub mod capture;
pub mod child_env;
pub mod clock;
pub mod commands;
pub mod connect;
pub mod dispatch;
pub mod enforce;
pub mod engine;
pub mod gate;
pub mod intercept;
pub mod listener;
// M3 (notes/m3-layout.md): the Lua host (bn-3pqx; files owned per its table).
pub mod lua;
// bn-272e: noise classification at capture.
pub mod noise;
pub mod obs;
pub mod passthrough;
pub mod pipeline;
pub mod policy_lock;
pub mod prefixed;
pub mod relay;
pub mod replay;
pub mod rules;
pub mod runtime;
// bn-1wd5: the scope suggestion.
pub mod scope_suggest;
pub mod setup_page;
mod spawn_retry;
pub mod stop;
pub mod stream;
pub mod tls;
pub mod tunnel;
pub mod upstream;
pub mod websocket;
