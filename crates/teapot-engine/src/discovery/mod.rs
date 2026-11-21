//! The site-map follower.
//!
//! Plan 6.6: a thread behind the writer that folds
//! every completed flow (proxy, replay, crawl, script, import) into
//! `sitemap_nodes` and `params` (`teapot_store::sitemap`), batch by batch
//! from the `sitemap_state` watermark, never inside a capture commit; its
//! backlog is in `proxy status`. Started and stopped like the text indexer.
//!
//! Owner: bn-2de1 (M4, notes/m4-layout.md).
