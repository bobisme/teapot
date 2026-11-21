//! The `[crawl]` config section.
//!
//! Plan 9.1: `rate` (requests per second per host, default 10),
//! `per-shape` (samples per endpoint shape, default 3), `avoid` (the avoid
//! list, default logout, log-out, signout, sign-out, delete, remove,
//! destroy, unsubscribe, deactivate, cancel), `robots` (obey Disallow;
//! default off: Disallow paths are candidates), and `quiet-max` (browser
//! mode: how long to wait for the network to go quiet, default 5 s; added
//! by bn-1gy3).
//!
//! Owner: bn-3n26; bn-1gy3 adds `quiet-max`. Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.
