//! Script commands over the socket: how a client learns which Lua-defined
//! commands a running engine has (plan 2, 8.2; bn-6keo).
//!
//! The CLI resolves a name it does not know by asking the engine (so
//! `teapot orders.dump --json` and `teapot orders.dump --help` work while
//! the engine runs); with no engine it exits 2 and says to start one. The
//! TUI palette asks the same (bn-1904). Whether this is a command (a hidden
//! `commands.list`) or a socket request is bn-6keo's choice; if it needs no
//! types, bn-6keo deletes this file and its `pub mod` line.
//!
//! Owner: bn-6keo.
