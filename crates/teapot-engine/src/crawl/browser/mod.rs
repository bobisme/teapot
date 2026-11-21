//! Browser-mode crawl.
//!
//! Plan 9.1, 9.5: opens a job listener
//! (`crate::jobs::listener`), launches Chromium on it with the `teapot
//! browser` launcher (headless by default, `--headed`), puts the session's
//! cookies in with `driver::set_cookies` (CDP `Network.setCookie`) before
//! the first navigation, explores from the seed (`explore.rs`), feeds
//! learned routes back to the frontier, and ends the browser and its
//! profile with the job (also after `teapot stop` and a budget end).
//!
//! Owner: bn-11yf. `driver.rs` is bn-2x2x's, `explore.rs` bn-1gy3's. M4,
//! notes/m4-layout.md.

pub mod driver;
pub mod explore;
