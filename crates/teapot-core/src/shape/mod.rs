//! Endpoint shapes and parameter locations (plan 4, 9.1, 9.11), sans-io.
//!
//! `Shape::of(method, scheme, host, port, path, query, content_type, body)`
//! gives a stable `key()` (method, scheme, canonical host, port, path
//! template, sorted parameter names, never values) and a `template`
//! (`/v1/orders/{id}`); `params(..)` lists each parameter with its location
//! (`query`, `form`, `json` with a `$.a[0].b` path in the edit language's
//! form, `multipart`, `cookie`, `header`, `path`), name and value.
//!
//! The key is a contract: the site map (`sitemap_nodes.shape_key`), the
//! crawl frontier, `authz compare` and M5's scans store and compare it, so
//! the same input gives the same key in every run and every version that
//! does not bump the store. Fuzz target: `fuzz/fuzz_targets/shape.rs`.
//!
//! Owner: bn-2s3i (M4, notes/m4-layout.md).
