//! `t.cmd(name, args)`: call any command from the check state (plan 8.2;
//! bn-125r).
//!
//! Check role: yields [`crate::ops::OpRequest::Cmd`]; the result is the
//! command's result table, or a raised error table (`code`, `reason`,
//! `message`, `fix`) from [`crate::ops::OpError`]. Runs with the rules of a
//! client with no terminal: level 2 needs `yes = true` in `args`, level 3 is
//! refused, the policy lock applies, the audit row's client is
//! `script:<name>` (lead decision). Depth limit 8 for script commands that
//! call script commands. Hook role: raises [`crate::error::NOT_IN_HOOK`].
//! Outside a coroutine: [`crate::error::OUTSIDE_COROUTINE`].
//!
//! Owner: bn-125r. Installed from `api/mod.rs` under its slot. The engine
//! side is `engine/lua/ops/cmd.rs`.
