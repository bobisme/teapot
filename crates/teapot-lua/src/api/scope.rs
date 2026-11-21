//! `t.scope.contains(url_or_host)` and `t.scope.list()` (plan 8.2; bn-1gbx).
//!
//! Both roles, through [`crate::access::ScopeView`]: the confirmed scope
//! only, never the suggestion (bn-1wd5). Read-only: a script cannot change
//! the scope (`t.cmd("scope.add", ...)` goes through the command's rules).
//! Both read the engine's current snapshot without waiting, so a change
//! made with `teapot scope add` shows at the next call.
//!
//! In `scripts check`'s state, and a state with no engine, the scope is
//! empty.
//!
//! Owner: bn-1gbx. Installed from `api/mod.rs` under its slot.

use mlua::{Lua, LuaSerdeExt, Table, Value};

use crate::access;
use crate::api::Role;
use crate::api::reference::{ApiEntry, Availability};

/// Most bytes of the argument of `contains`.
pub const ARG_MAX: usize = 8 * 1024;

/// The reference rows (`api/reference.rs`, slot bn-1gbx).
pub const REFERENCE: [ApiEntry; 2] = [
    ApiEntry {
        name: "t.scope.contains",
        availability: Availability::Both,
        signature: "t.scope.contains(url_or_host)",
        summary: "True when the confirmed scope covers it: a URL (http:// or https://) is judged as a GET to it would be (host, scheme, port, path); a bare host (or host:port) is in scope when an entry covers the host. False for anything that does not parse.",
    },
    ApiEntry {
        name: "t.scope.list",
        availability: Availability::Both,
        signature: "t.scope.list()",
        summary: "The confirmed scope's entries, in order, as strings like `teapot scope list` shows them. Read-only.",
    },
];

/// Installs `t.scope` into `t` for a state of `role`.
///
/// # Errors
///
/// A Lua error while making the table (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let scope = lua.create_table()?;
    scope.set(
        "contains",
        lua.create_function(move |lua, arg: Value| contains(lua, role, &arg))?,
    )?;
    scope.set("list", lua.create_function(move |lua, ()| list(lua, role))?)?;
    t.set("scope", scope)
}

fn view(lua: &Lua, role: Role) -> Option<access::EngineAccess> {
    if role == Role::Lint {
        return None;
    }
    access::of(lua)
}

fn contains(lua: &Lua, role: Role, arg: &Value) -> mlua::Result<bool> {
    let Value::String(s) = arg else {
        return Err(mlua::Error::runtime(format!(
            "t.scope.contains: give a URL or a host (a string), not {}",
            arg.type_name()
        )));
    };
    let bytes = s.as_bytes();
    if bytes.len() > ARG_MAX {
        return Err(mlua::Error::runtime(format!(
            "t.scope.contains: the URL or host is {} bytes; at most {ARG_MAX}",
            bytes.len()
        )));
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(false);
    };
    Ok(view(lua, role).is_some_and(|engine| engine.scope.contains(text)))
}

fn list(lua: &Lua, role: Role) -> mlua::Result<Table> {
    let entries = view(lua, role).map_or_else(Vec::new, |engine| engine.scope.list());
    let table = lua.create_sequence_from(entries)?;
    table.set_metatable(Some(lua.array_metatable()))?;
    Ok(table)
}
