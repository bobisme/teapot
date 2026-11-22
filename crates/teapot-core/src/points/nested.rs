//! Nested insertion points.
//!
//! A value that decodes (base64, base64url, URL
//! encoding, JSON in a string, a JWT payload) yields inner points with the
//! chain of encodings recorded, so a payload written there is re-encoded
//! outwards in the same encodings and padding. A JWT payload is read-only
//! unless the check asks. Depth and count are bounded (the 512-point cap of
//! `super` includes nested points).
//!
//! Owner: bn-1cea (M5, notes/m5-layout.md).
