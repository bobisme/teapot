//! Page states and one-deep exploration.
//!
//! Plan 9.1, 12: a state is the
//! route plus a hash of its sorted interactive elements; for each state,
//! wait quiet (bounded by `[crawl] quiet-max`), record links and routes,
//! then click or fill-and-submit each element not on the avoid list, record
//! what it caused, and return to the state. Budgets: `--max-actions`,
//! `--max-time`, a per-state action cap. Deterministic order per page.
//!
//! Owner: bn-1gy3 (M4, notes/m4-layout.md).
