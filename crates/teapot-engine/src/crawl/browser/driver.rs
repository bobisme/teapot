//! CDP for crawling.
//!
//! Plan 9.1; over the product client
//! `crate::browser::cdp::Cdp`: `Network.enable` with an in-flight request
//! count (`wait_quiet(idle, max)`), `interactive_elements()` by one
//! `Runtime.evaluate` script (a checked-in `.js` file beside this one, with
//! a size limit on its result), `routes()`, `click`, `fill`, `back`, route
//! change events (`Page.frameNavigated`, `Page.navigatedWithinDocument`), a
//! DOM mutation count, and `set_cookies(jar)` via `Network.setCookie`.
//!
//! Owner: bn-2x2x (M4, notes/m4-layout.md).
