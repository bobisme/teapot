//! `t.cmd` in the engine (plan 8.2; bn-125r).
//!
//! Runs the command through the engine's registry with its middleware
//! (policy lock, levels, audit), as a client with no terminal: kind
//! `ClientKind::Lua`, id `script:<name>`. Level 2 needs `yes = true` in the
//! arguments; level 3 is refused with the reason; commands that need a
//! terminal or stdin are refused; script commands may call script commands
//! to depth 8. A refusal becomes a `teapot_lua::ops::OpError` (code,
//! reason, message, fix).
//!
//! Owner: bn-125r.
