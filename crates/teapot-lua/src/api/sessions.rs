//! `t.sessions`: the project's sessions from scripts (plan 8.2; bn-1vwh).
//!
//! ```lua
//! for _, s in ipairs(t.sessions.list()) do print(s.name, s.state) end
//! local alice = t.sessions.get("alice")            -- nil when there is none
//! print(alice.state, #alice.cookies, alice.origins[1])
//! local with = t.sessions.get("alice", { values = true })   -- check state only
//! local verdict = t.sessions.check("alice")        -- check state, waits
//! ```
//!
//! # What a script sees
//!
//! `list()` and `get(name)` give, in both states, a table per session:
//! `name`, `state` (`active` or `paused`), `reason` and `evidence` (flow
//! numbers) when paused, `origins` (array of strings: where the session's
//! headers and secrets may go), `cookies` (array of `{name, domain, path,
//! host_only, secure, http_only, expires}`; `expires` is Unix seconds or
//! nil for a session cookie), `headers` (array of `{name}`) and `secrets`
//! (array of `{name}`; only in the check state, because the names are read
//! from the project and a hook may not wait). **Never a value.**
//!
//! # Values
//!
//! `get(name, {values = true})` adds a `value` string to every cookie,
//! header and secret entry. It works only in the check state, only for a
//! script the trust rules already let run (an untrusted project script is
//! not loaded at all, so it cannot ask), and each such read is counted and
//! written to the audit log as `lua.sessions.values` (script, session and
//! the NAMES read, never a value). In a hook, `values = true` raises
//! [`crate::error::values_in_hook`]. A value handed to Lua is a plain Lua
//! string (it has to be, to be usable): from that moment **the script
//! holds the secret**, and what `t.log`, a command's result, `t.store` or a
//! request it sends do with it is the script author's responsibility.
//!
//! # What a script cannot do
//!
//! A script cannot create or change a session, set its cookies or headers,
//! or set its origins through this API in M4: `t.sessions` reads, and
//! `session = "<name>"` on `t.http.send` sends (`api/http.rs`).
//!
//! # `check`
//!
//! `t.sessions.check(name)` (check state, waits) runs the engine's
//! logged-out probe for the session, as `teapot sessions check` does, and
//! returns `{verdict = "logged-in" | "logged-out" | "unknown", message =
//! "...", flow = <number or nil>}`. An unknown session raises
//! `{reason = "session-unknown"}` as a table like any failed operation.
//!
//! Errors in the arguments name the field and, for an option, the nearest
//! known one ("did you mean `values`?").
//!
//! Owner: bn-1vwh (M4, notes/m4-layout.md). The engine side is
//! `teapot_engine::lua::ops::sessions`; the hook's read access is
//! [`crate::access::SessionView`].

use mlua::{Function, Lua, MultiValue, Table, Value};

use super::Role;
use super::reference::{ApiEntry, Availability};
use crate::access::{self, NamedInfo, SessionInfo};
use crate::check::yielding;
#[cfg(test)]
use crate::error::not_in_hook;
use crate::error::{Reason, api_error, raised, thrower, values_in_hook};
use crate::ops::{OpRequest, OpValue, SessionsOp};

/// The options `t.sessions.get(name, {...})` reads.
const GET_OPTIONS: &[&str] = &["values"];

/// Longest session name a call takes (the session model's own bound).
const MAX_NAME: usize = teapot_core::session::MAX_NAME_LEN;

/// The rows of this API for `REFERENCE`.
pub const REFERENCE: &[ApiEntry] = &[
    ApiEntry {
        name: "t.sessions.list",
        availability: Availability::Both,
        signature: "local sessions = t.sessions.list()",
        summary: "Every session as a table, sorted by name: name, state (active or paused), reason and evidence when paused, origins (strings), cookies ({name, domain, path, host_only, secure, http_only, expires}), headers ({name}) and secrets ({name}; check state only). Names only, never a value. In a hook it is a read-only snapshot from memory; in a command it waits.",
    },
    ApiEntry {
        name: "t.sessions.get",
        availability: Availability::Both,
        signature: "local session = t.sessions.get(name, {values = false})",
        summary: "One session as t.sessions.list gives it, or nil when there is none. With values = true (check state only; in a hook it raises) every cookie, header and secret entry also has a `value` string: the script then holds the secret as a plain Lua string, and what t.log, a command's result or t.store do with it is the script author's responsibility (the engine counts and audits each such read: script, session and the names read, never a value). A script cannot create or change a session, its cookies or its headers; t.http.send{session = name} sends as one.",
    },
    ApiEntry {
        name: "t.sessions.check",
        availability: Availability::CheckOnly,
        signature: "local result = t.sessions.check(name)",
        summary: "Runs the logged-out probe for the session (as `teapot sessions check`) and waits for it inside a command: returns {verdict = \"logged-in\" | \"logged-out\" | \"unknown\", message, flow}. An unknown session raises {reason = \"session-unknown\"}; in a hook it raises an error.",
    },
];

/// Installs `t.sessions` for `role`.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let sessions = lua.create_table()?;
    match role {
        Role::Hook => {
            sessions.set("list", hook_list(lua)?)?;
            sessions.set("get", hook_get(lua)?)?;
            sessions.set("check", hook_error(lua, "t.sessions.check")?)?;
        }
        Role::Check | Role::Lint => {
            sessions.set(
                "list",
                yielding(
                    lua,
                    "t.sessions.list",
                    |_, args| {
                        if !args.is_empty() {
                            return Err(mlua::Error::runtime(
                                "t.sessions.list takes no arguments: t.sessions.list()",
                            ));
                        }
                        Ok(OpRequest::Sessions(SessionsOp::List))
                    },
                    |lua, value| match value {
                        OpValue::SessionList(list) => infos(lua, &list).map(Value::Table),
                        _ => Err(unexpected("t.sessions.list")),
                    },
                )?,
            )?;
            sessions.set(
                "get",
                yielding(
                    lua,
                    "t.sessions.get",
                    |lua, args| {
                        let (name, values) = get_args(args)?;
                        Ok(OpRequest::Sessions(SessionsOp::Get {
                            name,
                            values,
                            script: crate::check::current_script(lua),
                        }))
                    },
                    |lua, value| match value {
                        OpValue::Session(Some(info)) => info_table(lua, &info).map(Value::Table),
                        OpValue::Session(None) => Ok(Value::Nil),
                        _ => Err(unexpected("t.sessions.get")),
                    },
                )?,
            )?;
            sessions.set(
                "check",
                yielding(
                    lua,
                    "t.sessions.check",
                    |lua, args| {
                        let name = name_arg(args, "t.sessions.check")?;
                        Ok(OpRequest::Sessions(SessionsOp::Check {
                            name,
                            script: crate::check::current_script(lua),
                        }))
                    },
                    |lua, value| match value {
                        OpValue::SessionCheck(found) => {
                            let out = lua.create_table()?;
                            out.set("verdict", found.verdict)?;
                            out.set("message", found.message)?;
                            out.set("flow", found.flow.map(|f| f.0))?;
                            Ok(Value::Table(out))
                        }
                        _ => Err(unexpected("t.sessions.check")),
                    },
                )?,
            )?;
        }
    }
    t.set("sessions", sessions)
}

fn unexpected(api: &str) -> mlua::Error {
    mlua::Error::runtime(format!("{api}: the engine answered with something else"))
}

/// What a waiting call is in the hook state: it raises [`not_in_hook`].
fn hook_error(lua: &Lua, api: &'static str) -> mlua::Result<Function> {
    thrower(lua, api_error(Reason::NotInHook, api))
}

/// A hook's `list`: a snapshot from memory, no waiting, no values.
fn hook_list(lua: &Lua) -> mlua::Result<Function> {
    lua.create_function(|lua, args: MultiValue| {
        if !args.is_empty() {
            return Err(mlua::Error::runtime(
                "t.sessions.list takes no arguments: t.sessions.list()",
            ));
        }
        let list = access::of(lua)
            .and_then(|a| a.sessions)
            .map_or_else(Vec::new, |view| view.list());
        infos(lua, &list)
    })
}

/// A hook's `get`: one session from memory; asking for values raises.
fn hook_get(lua: &Lua) -> mlua::Result<Function> {
    lua.create_function(|lua, args: MultiValue| {
        let (name, values) = get_args(args)?;
        if values {
            return Err(raised(Reason::ValuesInHook.error(values_in_hook(), None)));
        }
        let found = access::of(lua)
            .and_then(|a| a.sessions)
            .and_then(|view| view.get(&name));
        found.map_or(Ok(Value::Nil), |info| {
            info_table(lua, &info).map(Value::Table)
        })
    })
}

/// The session name argument of a call.
fn name_arg(args: MultiValue, api: &str) -> mlua::Result<String> {
    let mut args = args.into_iter();
    let name = match args.next() {
        Some(Value::String(s)) => s
            .to_str()
            .map_err(|_| mlua::Error::runtime(format!("{api}: the session name is not UTF-8")))?
            .to_owned(),
        _ => {
            return Err(mlua::Error::runtime(format!(
                "{api} takes the session's name: {api}(\"alice\")"
            )));
        }
    };
    if name.len() > MAX_NAME {
        return Err(mlua::Error::runtime(format!(
            "{api}: a session name is at most {MAX_NAME} bytes"
        )));
    }
    if args.next().is_some() && api == "t.sessions.check" {
        return Err(mlua::Error::runtime(format!(
            "{api} takes only the session's name"
        )));
    }
    Ok(name)
}

/// `get(name, {values = bool})`.
fn get_args(args: MultiValue) -> mlua::Result<(String, bool)> {
    const API: &str = "t.sessions.get";
    let mut args = args.into_iter();
    let first = args.next().into_iter().collect::<MultiValue>();
    let name = name_arg(first, API)?;
    let values = match args.next() {
        None | Some(Value::Nil) => false,
        Some(Value::Table(options)) => values_option(&options)?,
        Some(_) => {
            return Err(mlua::Error::runtime(format!(
                "{API}: the options must be a table: {API}(name, {{values = true}})"
            )));
        }
    };
    if args.next().is_some() {
        return Err(mlua::Error::runtime(format!(
            "{API} takes a name and an options table"
        )));
    }
    Ok((name, values))
}

fn values_option(options: &Table) -> mlua::Result<bool> {
    for pair in options.pairs::<Value, Value>() {
        let (key, _) = pair?;
        let known = matches!(&key, Value::String(s) if GET_OPTIONS.iter().any(|f| s.as_bytes().as_ref() == f.as_bytes()));
        if !known {
            return Err(unknown_option(&key));
        }
    }
    match options.get::<Value>("values")? {
        Value::Nil => Ok(false),
        Value::Boolean(b) => Ok(b),
        _ => Err(mlua::Error::runtime(
            "t.sessions.get: `values` must be true or false",
        )),
    }
}

/// The error of an option that is not one of [`GET_OPTIONS`], with the
/// nearest known one when it is close.
fn unknown_option(key: &Value) -> mlua::Error {
    let name = match key {
        Value::String(s) => s.to_string_lossy(),
        other => other.type_name().to_owned(),
    };
    // bn-13yf: never cut before the record.
    let shown = teapot_core::redact::cut_for_message(&name, 64);
    let hint = GET_OPTIONS
        .iter()
        .map(|known| (distance(&shown, known), *known))
        .filter(|(d, _)| *d <= 2)
        .min()
        .map_or_else(String::new, |(_, known)| {
            format!(" (did you mean `{known}`?)")
        });
    mlua::Error::runtime(format!(
        "t.sessions.get: unknown option `{shown}`{hint} (options: {})",
        GET_OPTIONS.join(", ")
    ))
}

/// Levenshtein distance of two short words.
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            let next = (row[j] + 1).min(row[j + 1] + 1).min(prev + cost);
            prev = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}

fn infos(lua: &Lua, list: &[SessionInfo]) -> mlua::Result<Table> {
    let out = lua.create_table_with_capacity(list.len(), 0)?;
    for info in list {
        out.push(info_table(lua, info)?)?;
    }
    Ok(out)
}

fn named(lua: &Lua, list: &[NamedInfo]) -> mlua::Result<Table> {
    let out = lua.create_table_with_capacity(list.len(), 0)?;
    for item in list {
        let entry = lua.create_table()?;
        entry.set("name", item.name.as_str())?;
        if let Some(value) = &item.value {
            entry.set("value", lua.create_string(value.expose_secret())?)?;
        }
        out.push(entry)?;
    }
    Ok(out)
}

/// One session as the table a script reads. The one place a value is put
/// into Lua: `expose_secret`, for an entry the engine gave a value to.
fn info_table(lua: &Lua, info: &SessionInfo) -> mlua::Result<Table> {
    let out = lua.create_table()?;
    out.set("name", info.name.as_str())?;
    out.set("state", info.state.as_str())?;
    if let Some(reason) = &info.reason {
        out.set("reason", reason.as_str())?;
        out.set("evidence", info.evidence.clone())?;
    }
    out.set("origins", info.origins.clone())?;
    let cookies = lua.create_table_with_capacity(info.cookies.len(), 0)?;
    for cookie in &info.cookies {
        let entry = lua.create_table()?;
        entry.set("name", cookie.name.as_str())?;
        entry.set("domain", cookie.domain.as_str())?;
        entry.set("path", cookie.path.as_str())?;
        entry.set("host_only", cookie.host_only)?;
        entry.set("secure", cookie.secure)?;
        entry.set("http_only", cookie.http_only)?;
        entry.set("expires", cookie.expires)?;
        if let Some(value) = &cookie.value {
            entry.set("value", lua.create_string(value.expose_secret())?)?;
        }
        cookies.push(entry)?;
    }
    out.set("cookies", cookies)?;
    out.set("headers", named(lua, &info.headers)?)?;
    if let Some(secrets) = &info.secrets {
        out.set("secrets", named(lua, secrets)?)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use teapot_core::session::Secret;

    use super::*;
    use crate::access::{CookieInfo, EngineAccess, SessionView};

    struct View(Vec<SessionInfo>);

    impl SessionView for View {
        fn list(&self) -> Vec<SessionInfo> {
            self.0.clone()
        }
        fn get(&self, name: &str) -> Option<SessionInfo> {
            self.0.iter().find(|s| s.name == name).cloned()
        }
    }

    fn alice() -> SessionInfo {
        SessionInfo {
            name: "alice".to_owned(),
            state: "active".to_owned(),
            reason: None,
            evidence: Vec::new(),
            origins: vec!["https://app.example.test".to_owned()],
            cookies: vec![CookieInfo {
                name: "sid".to_owned(),
                domain: "app.example.test".to_owned(),
                path: "/".to_owned(),
                host_only: true,
                secure: true,
                http_only: true,
                expires: None,
                value: None,
            }],
            headers: vec![NamedInfo {
                name: "X-Api-Key".to_owned(),
                value: None,
            }],
            secrets: None,
        }
    }

    struct Nothing;
    impl crate::access::ScriptStore for Nothing {
        fn get(&self, _: &str, _: &str) -> Option<serde_json::Value> {
            None
        }
        fn set(&self, _: &str, _: &str, _: serde_json::Value) -> Result<(), access::StoreError> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str) -> bool {
            false
        }
        fn keys(&self, _: &str) -> Vec<String> {
            Vec::new()
        }
    }
    impl crate::access::ScopeView for Nothing {
        fn contains(&self, _: &str) -> bool {
            false
        }
        fn list(&self) -> Vec<String> {
            Vec::new()
        }
    }
    impl crate::access::ScriptLog for Nothing {
        fn log(&self, _: &str, _: crate::access::LogLevel, _: &[u8]) {}
    }

    fn state(role: Role, sessions: Vec<SessionInfo>) -> Lua {
        let lua = Lua::new();
        let t = lua.create_table().expect("t");
        install(&lua, &t, role).expect("install");
        lua.globals().set("t", t).expect("set");
        let nothing = Arc::new(Nothing);
        access::attach(
            &lua,
            EngineAccess {
                store: nothing.clone(),
                scope: nothing.clone(),
                log: nothing,
                sessions: Some(Arc::new(View(sessions))),
            },
        );
        lua
    }

    fn error_of(lua: &Lua, chunk: &str) -> String {
        let (ok, message): (bool, String) = lua
            .load(format!(
                "local ok, e = pcall(function() {chunk} end) return ok, tostring(e)"
            ))
            .eval()
            .expect("runs");
        assert!(!ok, "{chunk} did not raise");
        message
    }

    #[test]
    fn a_hook_reads_names_states_and_origins_and_never_a_value() {
        let lua = state(Role::Hook, vec![alice()]);
        let (name, state, origin, cookie, header, secrets): (
            String,
            String,
            String,
            String,
            String,
            bool,
        ) = lua
            .load(
                r#"local s = t.sessions.list()[1]
                local g = t.sessions.get("alice")
                return s.name, g.state, g.origins[1], g.cookies[1].name .. "@" .. g.cookies[1].domain,
                  g.headers[1].name, g.secrets == nil and g.cookies[1].value == nil and g.headers[1].value == nil"#,
            )
            .eval()
            .expect("runs");
        assert_eq!(
            (name.as_str(), state.as_str(), origin.as_str()),
            ("alice", "active", "https://app.example.test")
        );
        assert_eq!(cookie, "sid@app.example.test");
        assert_eq!(header, "X-Api-Key");
        assert!(secrets);
        let none: bool = lua
            .load(r#"return t.sessions.get("nobody") == nil"#)
            .eval()
            .expect("runs");
        assert!(none);
    }

    #[test]
    fn a_hook_asking_for_values_gets_the_documented_error() {
        let lua = state(Role::Hook, vec![alice()]);
        let message = error_of(&lua, r#"return t.sessions.get("alice", { values = true })"#);
        assert!(message.contains(&values_in_hook()), "{message}");
        assert!(message.contains("hook"), "{message}");
        // `values = false` is a plain read.
        let ok: bool = lua
            .load(r#"return t.sessions.get("alice", { values = false }).name == "alice""#)
            .eval()
            .expect("runs");
        assert!(ok);
    }

    #[test]
    fn check_is_not_available_in_a_hook() {
        let lua = state(Role::Hook, vec![alice()]);
        let message = error_of(&lua, r#"return t.sessions.check("alice")"#);
        assert!(
            message.contains(&not_in_hook("t.sessions.check")),
            "{message}"
        );
    }

    #[test]
    fn bad_arguments_name_the_field_and_the_nearest_option() {
        let lua = state(Role::Hook, vec![alice()]);
        let message = error_of(&lua, r#"return t.sessions.get("alice", { valeus = true })"#);
        assert!(
            message.contains("unknown option `valeus` (did you mean `values`?)"),
            "{message}"
        );
        let message = error_of(&lua, r#"return t.sessions.get("alice", { zzz = true })"#);
        assert!(
            message.contains("unknown option `zzz` (options: values)"),
            "{message}"
        );
        assert!(
            error_of(&lua, "return t.sessions.get()").contains("takes the session's name"),
            "no name"
        );
        assert!(
            error_of(
                &lua,
                r#"return t.sessions.get("alice", { values = "yes" })"#
            )
            .contains("`values` must be true or false")
        );
        assert!(error_of(&lua, "return t.sessions.list(1)").contains("takes no arguments"));
    }

    #[test]
    fn a_value_is_a_lua_string_only_when_the_engine_gave_one() {
        let mut with = alice();
        with.cookies[0].value = Some(Secret::new("cookie-value"));
        with.secrets = Some(vec![NamedInfo {
            name: "password".to_owned(),
            value: Some(Secret::new("hunter2")),
        }]);
        let lua = state(Role::Check, Vec::new());
        let table = info_table(&lua, &with).expect("table");
        lua.globals().set("s", table).expect("set");
        let (cookie, secret): (String, String) = lua
            .load("return s.cookies[1].value, s.secrets[1].value")
            .eval()
            .expect("runs");
        assert_eq!(
            (cookie.as_str(), secret.as_str()),
            ("cookie-value", "hunter2")
        );
        // The Debug of the info prints no value.
        let shown = format!("{with:?}");
        assert!(
            !shown.contains("cookie-value") && !shown.contains("hunter2"),
            "{shown}"
        );
    }

    #[test]
    fn the_check_state_functions_raise_outside_a_coroutine() {
        let lua = state(Role::Check, vec![alice()]);
        for call in [
            "t.sessions.list()",
            r#"t.sessions.get("alice")"#,
            r#"t.sessions.check("alice")"#,
        ] {
            let message = error_of(&lua, &format!("return {call}"));
            assert!(
                message.contains("must be called inside a command"),
                "{call}: {message}"
            );
        }
    }

    #[test]
    fn the_levenshtein_distance_is_right() {
        assert_eq!(distance("values", "values"), 0);
        assert_eq!(distance("valeus", "values"), 2);
        assert_eq!(distance("value", "values"), 1);
        assert_eq!(distance("", "values"), 6);
    }
}
