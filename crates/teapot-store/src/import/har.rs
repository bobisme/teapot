//! HAR 1.2 parsing with limits (file size, entry count, body size up to the
//! capture cap).
//!
//! Hostile input: no panic, bounded memory. Headers kept in HAR order; base64
//! bodies decoded; a missing or cut body gets the completeness state that is
//! true (never implied).
//!
//! Owner: bn-2p7. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
