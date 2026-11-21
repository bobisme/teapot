//! The Lua pipeline stage, `StageSlot::Lua` (plan 6.5; bn-39op, bn-s57n).
//!
//! Request: rules, then Lua `request` hooks, then intercept, then the pass
//! and scope decision. Response: rules, Lua `response` hooks, intercept,
//! client. Only hooks whose filter matches cause a hand-off (bn-2430's
//! compiled filters, evaluated here). An edited request is originated:
//! `permit_for` with the edit's scope (content: scope and pass, no unit;
//! destination: one unit; the CONNECT-tunnel rule of bn-etr1). Timeout,
//! Busy or error: the flow goes on unedited and is tagged
//! (`script-error:<name>`, `script-timeout:<name>`). A streamed flow skips
//! body hooks and says so on the flow.
//!
//! **Open seam for bn-39op.** `pipeline::stage::Stage` methods are
//! synchronous, and a hook reply is awaited with a deadline
//! (`super::call`). The stage must not block an async worker on the hook
//! thread. The pipeline already has one way for a stage to wait: the
//! intercept stage returns `StageOutcome::Hold` and the driver yields
//! `driver::Action::Hold`, then resumes on `driver::Input::Decision`
//! (`pipeline/driver.rs`). bn-39op adds the Lua equivalent there (a
//! `StageOutcome` variant and its driver action, or a generalised hold),
//! owning those additions to `pipeline/stage.rs` and `pipeline/driver.rs`.
//!
//! Owner: bn-39op (body phase, this file). bn-s57n adds the headers phase
//! (`request_headers`, `response_headers`, `flow:stream()`) here after
//! bn-39op merges.
