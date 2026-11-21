//! Response classes for authorization testing.
//!
//! Plan 9.3, 9.4; pure:
//! `classify(reference, candidate, ctx) -> Class { Same, Different {
//! similarity }, Denied { why }, Blocked { why } }`. `ctx` carries the
//! candidate session's logged-out rule, the challenge class and an
//! optional second reference response, so parts that vary on their own
//! (timestamps, tokens) are masked before comparing (core `diff`). The
//! threshold default lives here; `[authz] same-similarity` overrides it.
//!
//! Owner: bn-1tjd (M4, notes/m4-layout.md).
