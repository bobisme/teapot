//! `teapot browser` (plan 9.1): started by the engine so it is inside an enforced
//! sandbox.
//!
//! - [`discover`]: which browser.
//! - [`flags`]: the spike 5 flag set, `browser.args` merged.
//! - [`profile`]: the throwaway profile and its sweep.
//! - [`cdp`]: `DevTools` over `--remote-debugging-pipe`.
//! - [`launch`]: one browser session on its own thread.
//! - [`sandbox`]: renderer seccomp modes from `/proc`.
//! - [`approval`]: the user's approval of `browser.path` and `browser.args`.
//!
//! Owner: bn-1a5. Discovery is read by bn-2sw (doctor).

pub mod approval;
pub mod cdp;
pub mod discover;
pub mod flags;
pub mod launch;
pub mod profile;
pub mod sandbox;
