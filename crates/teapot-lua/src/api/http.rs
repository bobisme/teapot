//! `t.http.send{method, url, headers, body, follow, timeout}` (plan 8.2;
//! bn-33ca).
//!
//! Check role: yields [`crate::ops::OpRequest::HttpSend`] and returns a
//! response object plus the new flow id; refusals are raised as tables with
//! the reason and the fix. The send is originated: origin `script`, scope,
//! pass, window, stop and one unit per request and redirect hop, through the
//! replay client only (lead decision). Hook role: raises
//! [`crate::error::NOT_IN_HOOK`]. Outside a coroutine:
//! [`crate::error::OUTSIDE_COROUTINE`].
//!
//! Owner: bn-33ca. Installed from `api/mod.rs` under its slot. The engine
//! side is `engine/lua/ops/http.rs`.
