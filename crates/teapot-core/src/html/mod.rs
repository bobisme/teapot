//! HTML (plan 5.3, 9.1, 9.8): the one parser wrapper, over `scraper`
//! (html5ever), with a size cap and a depth cap; captured HTML is hostile.
//!
//! Gives links (`a[href]`, `area`, `link[href]` with rel, `iframe`/`frame`
//! `src`, `script[src]`, meta refresh, `form[action]`) resolved against the
//! base URL and `<base href>` with the `url` crate; `javascript:` and
//! `mailto:` dropped; forms (method, action, enctype, inputs with name,
//! type, value, required, options, hidden fields) with a typed dummy-value
//! plan; and lookup by CSS selector (`input[name=x]`) for correlation and
//! CSRF discovery. Nothing else in teapot names `scraper`. Lua's `t.html`
//! stays M5. Fuzz target: `fuzz/fuzz_targets/html.rs`.
//!
//! Owner: bn-4914 (M4, notes/m4-layout.md).
