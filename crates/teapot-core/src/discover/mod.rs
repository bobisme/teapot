//! URL discovery without a browser.
//!
//! Plan 9.1: `from_script(text)` (path and
//! URL literals, template-literal prefixes, `fetch(`/`axios.` arguments,
//! router `path:` entries), `from_json(value)`, `from_source_map(json)`,
//! `robots(text)` (Allow, Disallow and Sitemap lines; Disallow paths are
//! candidates, obeying is the frontier's `[crawl] robots` option) and
//! `sitemap_xml(text)`. Size caps on every input. Fuzz target:
//! `fuzz/fuzz_targets/discover.rs`.
//!
//! Owner: bn-1fvj (M4, notes/m4-layout.md).
