//! The site map and parameter inventory.
//!
//! Plan 3.2, 6.6: `sitemap_nodes`
//! (one row per endpoint shape) and `params` (per node, location and name,
//! at most 5 distinct sample values), schema version 6 (`sql/v6_m4.sql`).
//!
//! Filled by a follower behind the writer, like the text index
//! (`crate::index`): batch by batch from the `sitemap_state` watermark, never
//! inside a capture commit, deterministic for the same flows. After the
//! migration the watermark is 0, so an old project is folded from its
//! first flow (the "automatic rebuild"). Excluded: flows tagged
//! `browser-own`, refused flows (a refused count on the node), malformed
//! ones; challenged flows count as `blocked`, never as a status. Sample
//! values are stored whole (the store is private, plan 13); outputs mask
//! them (`params list`, `sitemap show`).
//!
//! Owner: bn-2de1 (M4, notes/m4-layout.md). The engine side (the follower
//! thread) is `teapot_engine::discovery`.
