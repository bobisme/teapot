//! Flow state, origin and provenance.
//!
//! State (live, intercepted, complete, error, passthrough, malformed,
//! interrupted), origin (proxy, replay, crawl, scan, fuzz, script) with parent,
//! and provenance (relayed or originated; unknown is originated).
//!
//! Owner: bn-2at. Provenance rules are applied by bn-3ad.
