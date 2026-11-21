//! `teapot_lua::ops::OpRunner` on asupersync (plan 5.4; spike 3; bn-1qnr).
//!
//! Each job gets its own region, so cancelling the job (`teapot stop`, a
//! reload, the caller gone) stops its sockets; operations are started with
//! `RuntimeHandle::spawn_with_cx` inside it and dispatched by `ops/mod.rs`.
//! Every job registers with the stop path (`crate::stop`), so `teapot stop`
//! cuts them.
//!
//! Owner: bn-1qnr.
