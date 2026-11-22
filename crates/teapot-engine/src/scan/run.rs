//! The scan job.
//!
//! Build the plan (`teapot_core::scan`) from history (URL
//! seeds come from history; no implicit crawl), run the probe stage
//! (`super::probe`), then each active check per point as a check-state
//! coroutine under the job's id (`run(ctx)` once per endpoint and point),
//! record findings (`crate::findings`), write `endpoint_tests`, run the
//! reproductions (`super::repro`), and end with a result: endpoints,
//! points tested and skipped by reason (always the method count and the
//! exact command that includes them), requests, refused, blocked hosts,
//! findings by severity, completeness. `--wait` and `--fail-on`.
//!
//! Owner: bn-8gw9 (M5, notes/m5-layout.md).
