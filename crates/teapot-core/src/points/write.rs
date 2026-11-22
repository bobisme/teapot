//! Writing a payload at a point.
//!
//! `Point::with(payload) -> EditedRequest`
//! for every location, through `crate::edit` (new edit locations as
//! needed: a path segment by index, an XML leaf, a multipart part, a nested
//! chain), with `Content-Length` corrected. The scanner (`ctx:send`), the
//! fuzzer and the probe stage all write through this one function.
//!
//! Owner: bn-3ig5 (M5, notes/m5-layout.md).
