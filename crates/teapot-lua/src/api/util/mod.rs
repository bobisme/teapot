//! `t.util`: encoders and decoders, hashing, JWT parsing, regular
//! expressions, JSON (plan 8.2; bn-4z0j).
//!
//! base64/base64url/hex/url/html encode and decode reuse the M2 codecs in
//! `teapot_core::codec_text`; `sha1`, `sha256`, `md5`, `hmac`; `jwt.parse`
//! (structure only, no trust); `re.match/find/gmatch/gsub` on the Rust
//! `regex` crate with a size limit; `json.encode/decode`. Decoded output is
//! size-limited like the CLI's. Malformed input gives an error value, never
//! a panic. HTML query by CSS selector is M5 (lead decision).
//!
//! Owner: bn-4z0j (this directory; add private submodules here). Installed
//! from `api/mod.rs` under its slot.
