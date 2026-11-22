//! Lab tests of bn-yur1 (M4, notes/m4-layout.md).
//!
//! The bone's criteria (the planted IDOR `same` and marked `check`, the
//! invoice and admin controls `denied`, the challenge fixture `blocked`
//! with no candidate sent, `--dry-run`'s units, `--max-requests` ending
//! the job with the rest `job-ended`, a paused session's column `skipped`,
//! `--methods all` asking first, a 10 MiB answer within bounds, and no
//! cookie, header value or password in text, JSON, errors, audit rows, job
//! rows or result rows) run through a real engine on loopback against the
//! real testbed, in `crates/teapot/tests/cli/authz_compare.rs`: the
//! comparison needs the whole engine (jobs, the session sender, the
//! challenge matcher, the store for result and job rows), and the CLI test
//! reads what a person and an agent see. The pure parts (units, notes,
//! methods, escaping) have unit tests in `teapot-engine::authz`; the
//! classifier's own are in `teapot-core::authz`.
