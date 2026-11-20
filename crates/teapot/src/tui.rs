//! `teapot` with no command on a terminal opens the TUI (plan 5.1).
//!
//! Start the engine in process under the engine lock, or attach through the
//! socket with the handshake; then run `teapot_tui`.
//!
//! A live but unresponsive socket is "engine busy or unreachable", never
//! absent.
//!
//! Owner: bn-1nb. Stub from bn-1apv (notes/m2-layout.md); nothing is implemented yet.
