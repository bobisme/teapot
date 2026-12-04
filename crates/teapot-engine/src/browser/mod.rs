//! `teapot browser` (plan 9.1): started by the engine so it is inside an enforced
//! sandbox.
//!
//! - [`discover`]: which browser.
//! - [`flags`]: the spike 5 flag set, `browser.args` merged.
//! - [`profile`]: the throwaway profile and its sweep.
//! - [`cdp`]: `DevTools` over `--remote-debugging-pipe`.
//! - [`launch`]: one browser session on its own thread.
//! - [`sandbox`]: renderer seccomp modes from `/proc`.
//! - [`gate`]: the sandbox gate between a browser and its listener
//!   (bn-3a3c).
//! - [`gate_listener`]: a browser listener that listens only while its gate
//!   is open (bn-3a3c).
//! - [`approval`]: the user's approval of `browser.path` and `browser.args`.
//! - [`listener`]: each session's own proxy listener (bn-2bfz).
//! - [`own_traffic`]: the browser's own service calls, refused on that
//!   listener (bn-2bfz).
//!
//! Owner: bn-1a5; `listener` and `own_traffic` bn-2bfz. Discovery is read by
//! bn-2sw (doctor).

pub mod approval;
pub mod cdp;
pub mod census;
pub mod discover;
pub mod flags;
pub mod gate;
pub mod gate_listener;
pub mod launch;
pub mod listener;
pub mod own_traffic;
pub mod profile;
pub mod sandbox;
