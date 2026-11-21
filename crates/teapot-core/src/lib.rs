//! Sans-io core: flow model, HTTP/1 codec, body decoding, filter language, scope,
//! insertion points, diffing and inference heuristics. Everything that parses
//! hostile input lives here so it can be fuzzed and property-tested directly.
//! It must stay free of async code, sockets and files, and must not depend on
//! asupersync, frankentui or rusqlite.
//!
//! Module owners for M1 are listed in `notes/m1-layout.md`. Add code inside the
//! module your bone owns; do not add modules here unless your bone's row says so.

pub mod codec;
pub mod codec_text;
pub mod decode;
pub mod diff;
pub mod dirs;
pub mod edit;
pub mod filter;
pub mod flow;
pub mod names;
// bn-272e (M3, notes/m3-layout.md): noise classification.
pub mod noise;
pub mod scope;
pub mod sniff;
