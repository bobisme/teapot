//! The per-job proxy listener.
//!
//! Plan 6.3, 6.5, 9.1: `JobListener::open(job) -> port`, on the browser listener's pattern (a
//! `ConnContext::sibling`, in `loop_guard::OwnListeners`, listed in status,
//! closed with the job), with `ListenerRole::Job(origin)`: every request is
//! originated, with the job's origin (`crawl`) and `JobId` (`flows.job`).
//!
//! Each request goes through the job's `admit()`, the scope gate and the
//! pass gate on the final request. Refused ones (out of scope, off the
//! pass, a redirect off scope) get a local 403 with the reason, are
//! recorded refused and listed in the job's result, and are never dialled.
//! The browser's own traffic (`crate::browser::own_traffic`) is refused
//! before `admit()`: no budget, no unit, counted in `own_traffic_refused`,
//! tagged `browser-own`, never in the site map, params or findings; on a
//! job listener a host the pass lists is still refused. `teapot browser`
//! keeps its relayed listener unchanged.
//!
//! Owner: bn-241n (M4, notes/m4-layout.md).
