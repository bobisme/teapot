//! Applying an edit list to a request on decoded content (bn-3tf).
//!
//! A gzip JSON body is decoded, edited and re-sent uncompressed with
//! `Content-Encoding` removed.
//!
//! Untouched headers keep order, casing and duplicates. No edits gives the
//! original bytes. Also the whole-request form the TUI editor sends
//! (`--request`), parsed with the M1 codec.
//!
//! Owner: bn-29j. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
