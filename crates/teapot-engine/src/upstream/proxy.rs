//! Upstream proxy mode's dial.
//!
//! Plan 6.3, 9.5: for every upstream
//! connection, resolve and gate-check the target as today, then dial the
//! proxy (its own address must be permitted by the pass too: lead
//! decision), send `CONNECT <checked ip>:<port>` (never the name; no
//! fallback to asking by name), and for HTTPS run TLS with the target's
//! server name over the tunnel. The proxy joins the pool key. Credentials
//! only from `TEAPOT_UPSTREAM_PROXY_AUTH` (Basic), masked in logs.
//!
//! Owner: bn-24i0 (M4, notes/m4-layout.md).
