//! `t.flows.list(filter, {limit = n})` and `t.flows.get(id)` (plan 8.2, 8.1;
//! bn-2ps4).
//!
//! Check role: yields [`crate::ops::OpRequest::FlowsList`] /
//! [`crate::ops::OpRequest::FlowsGet`]. A list offers `map`, `filter`,
//! `each` and `#`; default limit 1,000 rows, and the result says when it
//! was cut. Hook role: raises [`crate::error::NOT_IN_HOOK`] (a store query
//! can take long; hooks use `t.store`; lead decision).
//!
//! Owner: bn-2ps4. Installed from `api/mod.rs` under its slot. The engine
//! side is `engine/lua/ops/flows.rs`.
