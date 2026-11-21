//! `t.http.send` in the engine (plan 8.2; bn-33ca).
//!
//! No second network path: builds a `Message::Request` and calls
//! `ctx.replay.send` (bn-2gv's replay client: stop, window, scope, pass,
//! allocator, ticket) with origin `script` and the script's name. One unit
//! per request and per redirect hop, as for `requests send`. The send lives
//! in the job's region, so cancelling the job cuts it. A refusal becomes a
//! `teapot_lua::ops::OpError` carrying the reason and the `scope add` fix.
//!
//! Owner: bn-33ca.
