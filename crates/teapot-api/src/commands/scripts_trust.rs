//! `scripts trust [name...]`, `scripts trust --follow`, `scripts untrust`:
//! types (plan 7, 8.3, 13; bn-1s43).
//!
//! Shows each file, its digest and what it registers, then records the
//! approval outside the project. First trust of a project: level 3 (typed
//! confirmation at a terminal; no flag skips it; off a terminal exit 4 and
//! the error says a person must run it). Re-trusting a changed script in a
//! project trusted before: level 2 (`--yes`), with a diff summary.
//! `--follow` is held by the running engine only. Locked policy: `trust` and
//! `--follow` refused (exit 4), `untrust` allowed.
//!
//! Owner: bn-1s43.
