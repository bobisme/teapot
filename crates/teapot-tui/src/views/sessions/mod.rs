//! The Sessions view.
//!
//! Plan 9.3, 10.1: the sessions (state, paused evidence,
//! logged-out rule, default marker), the authorization matrix
//! (`render_backend::grid`; Enter on a cell opens the diff overlay on its
//! reference and candidate flows) and the macros (steps, verified or not).
//! Actions: `sessions check`, `authz compare` on the Flows filter (confirm
//! naming the request count and units), `macros run` (confirm naming the
//! state-changing steps), `sessions use`.
//!
//! Owner: bn-1upj (M4, notes/m4-layout.md).
