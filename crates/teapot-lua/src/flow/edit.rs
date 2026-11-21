//! Write access to flow objects (plan 6.5, 8.2; bn-1plx).
//!
//! `headers:set/add/remove`, method, URL parts, `set_body`, `set_json`,
//! `set_form`, `flow:tag`, `flow:note`, `flow:drop()`, `flow:respond{status,
//! headers, body}`, `flow:intercept()`. Edits are recorded in order and
//! turned into a [`crate::handoff::FlowChange`]; no edit gives an empty
//! change, and the flow stays relayed and byte-identical. A host, port or
//! scheme edit sets `destination` (a new request: one unit). The engine
//! turns the change into its own `RequestChange` / `ResponseChange`
//! (`engine/lua/change.rs`, also bn-1plx).
//!
//! Owner: bn-1plx.
