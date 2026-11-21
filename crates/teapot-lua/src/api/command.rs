//! `t.command(name, {help, args, level}, fn)`: Lua-defined commands (plan
//! 8.2; bn-6keo).
//!
//! Records a [`crate::registrations::CommandReg`]; the handler runs as a
//! [`crate::ops::JobKind::Command`] job in the check state. Names are
//! `<script>.<name>` or any dotted name that is not a built-in; a collision
//! fails the script's load with a message (lead decision). Level is 0
//! unless declared `1` or `2`; level 3 cannot be declared. The returned Lua
//! value becomes the JSON result (`{"result": ...}`).
//!
//! Owner: bn-6keo. Installed from `api/mod.rs` under its slot. The engine
//! side (registry, socket, CLI) is `engine/lua/commands.rs`.
