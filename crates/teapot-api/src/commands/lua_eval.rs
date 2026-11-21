//! `lua eval '<code>'` (or `-` for stdin): types (plan 7.1, 13, 14; bn-hnd4).
//!
//! Runs the chunk as a job in the running engine's check state and prints
//! its value like a script command's result. Level 2 off a terminal
//! (`--yes`); refused with exit 4 while the policy is locked (`LOCKED` has
//! `lua.eval` since M1).
//!
//! Owner: bn-hnd4.
