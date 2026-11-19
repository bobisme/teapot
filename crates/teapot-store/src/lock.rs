//! The engine lock: an exclusive lock file held for the engine's life
//! (`std::fs::File::lock`).
//!
//! Owner: bn-2my. Used by bn-2qj (recovery under the lock) and bn-2rt (start-up
//! and stale-socket removal under the lock).
