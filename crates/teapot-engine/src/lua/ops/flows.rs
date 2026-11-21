//! `t.flows.list` and `t.flows.get` in the engine (plan 8.2; bn-2ps4).
//!
//! Store reads on the job's task (never on the hook thread): the filter in
//! the M1 language through the store's query, default limit 1,000 with a
//! `cut` flag; `get` returns the flow with its bodies as a
//! `teapot_lua::handoff::FlowSnapshot`.
//!
//! Owner: bn-2ps4.
