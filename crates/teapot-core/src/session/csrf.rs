//! CSRF tokens.
//!
//! Plan 4, 9.3: discovery in responses (hidden inputs named like
//! csrf, xsrf, `_token`, `authenticity_token`,
//! `__RequestVerificationToken`; `<meta name=csrf-token>`; an `XSRF-TOKEN`
//! cookie echoed as `X-XSRF-TOKEN`; JSON leaves named like csrf) and
//! substitution of the latest value into an outgoing request (form field,
//! header, JSON leaf, query). HTML is read through `crate::html`.
//!
//! Owner: bn-1143 (M4, notes/m4-layout.md).
