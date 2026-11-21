//! Lab tests of bn-241n (M4, notes/m4-layout.md), at byte-counting peers:
//! in-scope requests sent with origin crawl and the job id; off-scope,
//! off-pass (also with `pass.relay = allow`) and redirect-off-scope
//! requests refused and listed; Google own-traffic CONNECTs never dialled
//! and outside budgets; `job-budget` 403; job stop closes the listener.
