//! Logged-out rules.
//!
//! Plan 9.3: `LoggedOutRule`, a filter-language expression
//! over the response (`status:401 or res.header:location=*/login*`), and
//! the inference that proposes one from an authenticated and an `anon`
//! response to the same request (core `diff`). A challenged response is
//! never logged-out (it is blocked, `crate::challenge`).
//!
//! Owner: bn-2pcb (M4, notes/m4-layout.md).
