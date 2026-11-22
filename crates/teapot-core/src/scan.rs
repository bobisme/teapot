//! The scan planner (plan 9.2), sans-io.
//!
//! `ScanPlan::build(flows, checks, options) -> ScanPlan`: an ordered work
//! list (shape, point, check, payload count by profile: `quick`,
//! `standard`, `thorough`), the skipped list with reasons (method, class,
//! ambient already covered, out of scope, a foreign-Host check on a
//! name-restricted destination), one entry per endpoint shape (dedup), and
//! `estimate()` of requests (probe stage, payloads, baselines, timing
//! confirmations, reproductions up to `[scan] repro-max`).
//!
//! Lead decision (notes/m5-plan-fixes.md): only GET and HEAD unless
//! `--methods all --yes`; the plan always counts the points skipped for
//! their method, and the scan result and status print them with the exact
//! command that includes them.
//!
//! Owner: bn-z0m3 (M5, notes/m5-layout.md).
