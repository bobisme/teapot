//! `t.html.parse(text)` (plan 8.2).
//!
//! A document with `:select(css)` (nodes
//! with `text`, `attr(name)`, `html`, `select`) and `links()`, `forms()`,
//! over `teapot_core::html` (scraper and html5ever, already in the tree),
//! in both states. Bounded: at most 2 MiB of text and 10,000 nodes
//! (notes/m5-plan-fixes.md question 10); past either, an error with
//! reason `too-large`.
//!
//! Owner: bn-hpz2 (M5, notes/m5-layout.md).
