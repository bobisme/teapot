//! The Sitemap view.
//!
//! Plan 10.1: the tree of hosts, template paths and
//! methods with counts, statuses and blocked/refused marks
//! (`render_backend::tree`); the right pane lists the node's flows (the
//! flow table); Enter on a flow opens it in Flows; a key filters Flows by
//! the node; in-scope only by default, with a toggle. Data from
//! `sitemap.show` through the command client, refreshed on Dirty.
//!
//! Owner: bn-1ygk (M4, notes/m4-layout.md).
