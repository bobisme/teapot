//! A hook's `teapot_lua::handoff::FlowChange` as the engine's own change
//! types (plan 6.5, 8.2; bn-1plx).
//!
//! `RequestOut` into `crate::intercept::queue::RequestChange`, `ResponseOut`
//! into `ResponseChange`, `FlowAction` into a `StageOutcome` (drop: the same
//! local error as an intercept drop; respond: a local reply, nothing sent
//! upstream). `Content-Length` is corrected as rules do. An empty change
//! leaves the flow relayed and byte-identical. Edits to a response never
//! change what is stored as received from the server.
//!
//! Owner: bn-1plx.
