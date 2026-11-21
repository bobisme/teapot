//! `Set-Cookie` parsing and a cookie jar (RFC 6265 section 5; plan 9.3).
//!
//! Parsing: Domain, Path, Expires, Max-Age (wins over Expires), Secure,
//! `HttpOnly`, `SameSite`, host-only cookies, the `__Host-` and `__Secure-`
//! prefixes; a bad attribute is ignored, never an error for the cookie. The
//! jar matches by domain, path, secure and expiry on a time the caller
//! passes in (core reads no clock) and gives `cookie_header(url)`.
//!
//! `Set-Cookie` values come from servers: hostile input with caps on count
//! and size.
//!
//! Owner: bn-39r3 (M4, notes/m4-layout.md).
