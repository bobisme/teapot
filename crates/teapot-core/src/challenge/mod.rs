//! Challenge detection.
//!
//! Plan 9.4: `Signature { id, vendor, status, header,
//! body_prefix, prefix_bytes }` as data, the bundled table (Cloudflare,
//! Akamai, `DataDome`, `PerimeterX`, Imperva; markers from interloper) and
//! `classify(status, headers, body_prefix) -> Option<Challenge>`, which
//! reads at most the first 16 KiB of the decoded body. Signatures from
//! config and Lua (bn-1jao) are the same data, compiled to the same
//! matcher: no Lua runs per flow.
//!
//! Owner: bn-p1a5 (M4, notes/m4-layout.md).
