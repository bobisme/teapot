//! `t.log.debug/info/warn/error` (plan 8.2; bn-1gbx).
//!
//! Both roles. Each call is one line of the running script
//! ([`super::store::current_script`]) for the engine's
//! [`crate::access::ScriptLog`]: the engine's log (target `teapot::script`,
//! with the script's name as a field) and the script's health record
//! (bn-30oe). The arguments are joined with spaces as `print` joins them
//! (strings as they are, other values through `tostring`), cut at
//! [`INPUT_MAX`] bytes. The engine escapes the text like captured data
//! (only printable ASCII passes; the rest is `\xNN`), so the line cannot
//! forge another one or carry a terminal escape into the log file or the
//! TUI's log view, and rate-limits each script so a hook in a loop cannot
//! flood the log. A call never fails and never waits.
//!
//! In `scripts check`'s state, and a state with no engine, nothing is
//! logged.
//!
//! Owner: bn-1gbx. Installed from `api/mod.rs` under its slot.

use mlua::{Lua, MultiValue, Table, Value};

use crate::access::{self, LogLevel};
use crate::api::Role;
use crate::api::reference::{ApiEntry, Availability};

/// Most bytes of one line handed to the engine; the rest is cut and the
/// line ends with `...`.
pub const INPUT_MAX: usize = 4 * 1024;

/// The script name of a line logged with no script running (cannot happen
/// from a script; kept so a line is never lost).
pub const NO_SCRIPT: &str = "(no script)";

/// The reference rows (`api/reference.rs`, slot bn-1gbx).
pub const REFERENCE: [ApiEntry; 4] = [
    entry(
        "t.log.debug",
        "t.log.debug(...)",
        "A debug line in the engine's log, with this script's name.",
    ),
    entry(
        "t.log.info",
        "t.log.info(...)",
        "An info line in the engine's log (and the TUI's log view), with this script's name. Arguments are joined with spaces like print; control characters and other non-ASCII bytes are escaped (\\xNN); a line is cut at 1 KiB shown (4 KiB taken). At most 10 lines a second per script after a burst of 50: lines past that are dropped and counted in the next line.",
    ),
    entry(
        "t.log.warn",
        "t.log.warn(...)",
        "A warning line in the engine's log, with this script's name.",
    ),
    entry(
        "t.log.error",
        "t.log.error(...)",
        "An error line in the engine's log, with this script's name; it does not raise.",
    ),
];

const fn entry(name: &'static str, signature: &'static str, summary: &'static str) -> ApiEntry {
    ApiEntry {
        name,
        availability: Availability::Both,
        signature,
        summary,
    }
}

/// Installs `t.log` into `t` for a state of `role`.
///
/// # Errors
///
/// A Lua error while making the table (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let log = lua.create_table()?;
    for level in LogLevel::ALL {
        log.set(
            level.as_str(),
            lua.create_function(move |lua, args: MultiValue| line(lua, role, level, &args))?,
        )?;
    }
    t.set("log", log)
}

fn line(lua: &Lua, role: Role, level: LogLevel, args: &MultiValue) -> mlua::Result<()> {
    if role == Role::Lint {
        return Ok(());
    }
    let Some(access) = access::of(lua) else {
        return Ok(());
    };
    let message = join(args)?;
    let script = super::store::current_script(lua, role).unwrap_or_else(|| NO_SCRIPT.to_owned());
    access.log.log(&script, level, &message);
    Ok(())
}

/// The arguments joined with spaces, at most [`INPUT_MAX`] bytes.
fn join(args: &MultiValue) -> mlua::Result<Vec<u8>> {
    let mut out = Vec::new();
    for (i, value) in args.iter().enumerate() {
        if out.len() >= INPUT_MAX {
            break;
        }
        if i > 0 {
            out.push(b' ');
        }
        match value {
            Value::String(s) => out.extend_from_slice(&s.as_bytes()),
            other => out.extend_from_slice(other.to_string()?.as_bytes()),
        }
    }
    if out.len() > INPUT_MAX {
        out.truncate(INPUT_MAX);
        out.extend_from_slice(b"...");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_joined_like_print_and_cut() {
        let lua = Lua::new();
        let args: MultiValue = lua
            .load(r#"return "a", 1, 2.5, true, nil, {}"#)
            .eval()
            .expect("values");
        let text = join(&args).expect("join");
        let text = String::from_utf8(text).expect("utf-8");
        assert!(text.starts_with("a 1 2.5 true nil table: "), "{text}");

        let long: MultiValue = lua
            .load(r#"return string.rep("x", 5000), "more""#)
            .eval()
            .expect("values");
        let cut = join(&long).expect("join");
        assert_eq!(cut.len(), INPUT_MAX + 3);
        assert!(cut.ends_with(b"x..."));
    }
}
