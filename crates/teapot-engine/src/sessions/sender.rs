//! Retry rules.
//!
//! Plan 9.3, 16.1 change 5; inside `SessionSend`: on a clear
//! logged-out response, run the session's login macro once (`login.rs`)
//! and retry the request once; logged out again within the same login
//! generation pauses the session with both flows as evidence, and a job
//! stops work for that session. Each login step and each retry spends its
//! own unit.
//!
//! An unknown outcome is never retried by `flows replay`, `requests send`
//! or a macro step; a job (the crawl) may send a GET or HEAD once more, as a
//! new flow linked to the first; nothing else is ever retried (lead
//! decision).
//!
//! Owner: bn-k64x (M4, notes/m4-layout.md).
