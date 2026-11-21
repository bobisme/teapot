//! The crawl mode guess.
//!
//! Plan 2, 9.1: `is_js_shell(html) -> Option<Reason>`
//! (little visible text, a mount element such as `#root`, `#app` or
//! `[data-reactroot]`, module or bundle scripts). `crawl start` picks
//! browser mode on a shell when a Chromium is installed and says what it
//! guessed and how to override it.
//!
//! Owner: bn-3572 (M4, notes/m4-layout.md).
