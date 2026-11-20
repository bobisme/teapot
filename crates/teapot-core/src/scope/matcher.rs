//! Matching a request against a scope.
//!
//! Every wire name must match (two Host headers that disagree are out unless
//! both match); IP literals match only an entry naming that literal;
//! `example.com` with subdomains never matches `badexample.com` or
//! `example.com.evil.test`.
//!
//! Property tests live here.
//!
//! Owner: bn-1dh. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
