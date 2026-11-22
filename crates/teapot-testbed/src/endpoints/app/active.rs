//! Planted active issues (plan 12, M5).
//!
//! One instance each, with a safe
//! control beside it: reflected XSS in each context (HTML, attribute,
//! script, URL), SQL injection error-based, boolean and time-based (an
//! in-memory table, no real database), command injection that only sleeps
//! (no shell), path traversal over an in-memory file tree, SSTI, open
//! redirect, CRLF injection, host header injection, CORS origin
//! reflection, in-band XXE over a bounded parser, exposed `.git/HEAD` and
//! `.env`, a hidden admin path for content discovery. A `fix` switch per
//! issue (`POST /app/_fix/{issue}`, reset with the rest) makes `findings
//! repro --verify` answer `fixed`. Sleeps are on the testbed's clock and
//! bounded. Catalogue rows: `EXPECTED` and `CLEAN` here. The IDOR is M4's
//! (`super::planted`).
//!
//! Owner: bn-1pp7 (M5, notes/m5-layout.md).
