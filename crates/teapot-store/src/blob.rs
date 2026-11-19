//! Blob store: bodies over 256 KB as files named by BLAKE3 hash, smaller ones
//! inline and deduplicated by hash.
//!
//! Write order: temp name, sync, rename, sync the directory, then commit the row.
//!
//! Owner: bn-2qj.
