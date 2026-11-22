//! The `teapot` Lua module: the table `require("teapot")` returns (`t`).
//!
//! [`module`] builds it for one state. Each API bone installs its fields in
//! its own file and adds one call under its slot below; nothing else in
//! this file changes. Which fields exist in which [`Role`], and what each
//! does, is also listed in [`reference::REFERENCE`] (one entry per field),
//! which `scripts check` (bn-26nu) and `teapot guide lua-api` (bn-61zf)
//! read.
//!
//! In the hook state a waiting call (`t.http.send`, `t.cmd`, `t.flows`)
//! raises [`crate::error::NOT_IN_HOOK`]. The APIs of later milestones exist
//! only to raise [`crate::error::NOT_AVAILABLE`] (lead decision, bn-3pqx);
//! none is left since M5 made `t.check`, `t.lead` and `t.findings` real, and
//! `t.later` is a reserved name that keeps the path tested. `t.sessions`
//! (M4, bn-1vwh) is real: `list` and `get` in both states (no values in a
//! hook), `check` and `get` with values in the check state.
//!
//! Owner: bn-3pqx (this file, `reference.rs`'s type). The fields: see the
//! slots.

// bn-1jao (M4, notes/m4-layout.md): t.challenge.
pub mod challenge;
// M5 (notes/m5-layout.md, bn-2qw2): t.check (bn-2324), the active check's
// ctx (bn-2hj1, then bn-bgg0), t.findings and t.lead (bn-3jf5), t.html
// (bn-hpz2).
pub mod check;
pub mod check_ctx;
pub mod cmd;
pub mod command;
pub mod findings;
pub mod flows;
pub mod html;
pub mod http;
pub mod lead;
pub mod log;
pub mod on;
pub mod reference;
pub mod scope;
// bn-1vwh (M4, notes/m4-layout.md): t.sessions.
pub mod sessions;
pub mod store;
pub mod util;

use mlua::{Lua, Table};

use crate::error::{Reason, api_error, install_raised, thrower};

/// Which state a module is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The hook state: proxy hooks on live traffic; nothing may wait.
    Hook,
    /// The check state: commands and jobs, as coroutines.
    Check,
    /// `scripts check`'s throwaway state: registrations are recorded and
    /// checked, nothing reaches an engine (bn-26nu).
    Lint,
}

impl Role {
    /// The name `start` and `stop` hooks see (`role = "hook" | "check"`,
    /// bn-2nel).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Check => "check",
            Self::Lint => "lint",
        }
    }
}

/// The APIs of later milestones: each raises [`crate::error::NOT_AVAILABLE`]
/// when indexed or called.
pub const NOT_YET: &[&str] = &[
    // M5 (notes/m5-layout.md): each bone deletes only its own line, never the
    // comment line between them, so the two deletions never touch.
    // (Untouched: keeps the two deletions apart.)
    // bn-3jf5: `t.lead` and `t.findings` are real; no later API is left, so
    // `later` is a name kept for the purpose (`t.later`, documented as
    // reserved): the not-available path of `unavailable`, the lint's
    // `not-available` finding and the guide's `works_in: later` stay tested.
    "later",
];

/// Builds `t` for one state.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn module(lua: &Lua, role: Role) -> mlua::Result<Table> {
    tracing::trace!(role = role.as_str(), "building the teapot module");
    // bn-kmq3: the errors Rust callbacks raise index like the error table.
    install_raised(lua)?;
    let t = lua.create_table()?;
    for name in NOT_YET {
        t.set(*name, unavailable(lua, &format!("t.{name}"))?)?;
    }
    // M3 (notes/m3-layout.md): one call per bone, under its own slot.
    // bn-2430: t.on (hook registration).
    on::install(lua, &t, role)?;
    // bn-6keo: t.command (registration).
    command::install(lua, &t, role)?;
    // bn-125r: t.cmd (check: yields; hook: raises NOT_IN_HOOK).
    cmd::install(lua, &t, role)?;
    // bn-33ca: t.http.send (check: yields; hook: raises NOT_IN_HOOK).
    http::install(lua, &t, role)?;
    // bn-2ps4: t.flows.list, t.flows.get (check: yields; hook: raises NOT_IN_HOOK).
    flows::install(lua, &t, role)?;
    // bn-1gbx: t.store, t.log, t.scope.
    store::install(lua, &t, role)?;
    log::install(lua, &t, role)?;
    scope::install(lua, &t, role)?;
    // bn-4z0j: t.util.
    util::install(lua, &t)?;
    // M4 (notes/m4-layout.md): one call per bone, under its own slot.
    // bn-1vwh: t.sessions (list, get: both states; check: check state).
    sessions::install(lua, &t, role)?;

    // bn-1jao: t.challenge.signature (data only).
    challenge::install(lua, &t, role)?;
    // M5 (notes/m5-layout.md): one call per bone, under its own slot.
    // bn-2324: t.check.passive, t.check.active (registration; both states).
    check::install(lua, &t, role)?;

    // bn-3jf5: t.lead (registration) and t.findings.list, get (check state).
    lead::install(lua, &t, role)?;
    findings::install(lua, &t, role)?;

    // bn-hpz2: t.html.parse (both states).
    html::install(lua, &t, role)?;
    Ok(t)
}

/// bn-2mrh: the `t` of a `lua eval` on a locked engine (`--allow-eval`),
/// built in that eval's own state (`check::locked`): only what reads.
///
/// `t.flows.list` and `t.flows.get` (they wait, as in the check state),
/// `t.scope.contains` and `t.scope.list`, `t.util`, and the not-yet tables.
/// Nothing that sends, writes, trusts, widens or registers: no `t.on`,
/// `t.command`, `t.cmd`, `t.http`, `t.store` or `t.log`; and no
/// `t.sessions` (bn-1vwh: credentials are not read from a locked engine's
/// eval).
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn read_only_module(lua: &Lua) -> mlua::Result<Table> {
    install_raised(lua)?;
    let t = lua.create_table()?;
    for name in NOT_YET {
        t.set(*name, unavailable(lua, &format!("t.{name}"))?)?;
    }
    flows::install(lua, &t, Role::Check)?;
    scope::install(lua, &t, Role::Check)?;
    util::install(lua, &t)?;
    Ok(t)
}

/// A table that raises "not available in this version" for `name` whatever
/// is done with it: indexed (`t.check.passive`) or called (`t.lead{...}`).
fn unavailable(lua: &Lua, name: &str) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    let meta = lua.create_table()?;
    let error = api_error(Reason::NotAvailable, name);
    meta.set("__index", thrower(lua, error.clone())?)?;
    meta.set("__call", thrower(lua, error)?)?;
    table.set_metatable(Some(meta))?;
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn later_apis_raise_not_available_and_pcall_catches_it() {
        let lua = Lua::new();
        lua.globals()
            .set("t", module(&lua, Role::Check).expect("module"))
            .expect("set");
        let (ok, message): (bool, String) = lua
            .load(
                r#"local ok, e = pcall(function() return t.later.list("x") end)
                return ok, tostring(e)"#,
            )
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(
            message.contains("t.later is not available in this version of teapot"),
            "{message}"
        );
        let (ok, message): (bool, String) = lua
            .load(r#"local ok, e = pcall(t.later, { id = "x" }); return ok, tostring(e)"#)
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(message.contains("t.later is not available"), "{message}");
    }
}
