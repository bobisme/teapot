//! `t.cmd(name, args)`: call any command from the check state (plan 2, 8.2;
//! bn-125r).
//!
//! One vocabulary (plan 2): a script reaches the engine through the same
//! registry commands as the CLI, with the same checks. `name` is the dotted
//! command name (`"flows.replay"`, `"scope.list"`, a script command such as
//! `"orders.dump"`); `args` is a table of the command's arguments by field
//! name, as `teapot schema <name>` lists them (`{ flow = "12", times = 2 }`),
//! or nil for none.
//!
//! Check role: yields [`OpRequest::Cmd`] with the running job's script and
//! call depth; the engine (`engine/lua/ops/cmd.rs`) runs it through the
//! registry and its middleware (policy lock, audit) as the client
//! `script:<name>`, a client with no terminal:
//!
//! - level 2 needs `yes = true` in `args` (taken out of the arguments as the
//!   confirmation, like the CLI's `--yes`); level 3 is always refused;
//! - the policy lock applies as to any client;
//! - a few commands are never run for a script (trust and approval, scope
//!   widening, code that trust did not load, a person's terminal; the list
//!   and the reasons are in the reference and the engine's `SCRIPT_REFUSED`);
//! - a script command it calls runs as a job one deeper, at most
//!   [`crate::ops::Caller::MAX_DEPTH`] (8) deep.
//!
//! The result is the command's result as Lua values (what `--json` prints
//! under the command's collection key). A streaming command's result is
//! `{ items = {...}, cut = bool, result = ... }` with at most 1,000 items.
//! Any refusal or failure is raised as the table `{code, reason, message,
//! fix}` (the CLI's exit code and reason), which `pcall` catches.
//!
//! Hook role: raises [`crate::error::NOT_IN_HOOK`] for `t.cmd` (a command
//! could wait on the hook thread and stop every connection; plan 8).
//! Outside a coroutine: [`crate::error::OUTSIDE_COROUTINE`].
//!
//! Owner: bn-125r. Installed from `api/mod.rs` under its slot. The engine
//! side is `engine/lua/ops/cmd.rs`.

use mlua::{Lua, LuaSerdeExt, MultiValue, Table, Value};

use super::Role;
use crate::check::{current_depth, current_script, yielding};
#[cfg(test)]
use crate::error::not_in_hook;
use crate::error::{Reason, api_error, thrower};
use crate::ops::{OpRequest, OpValue};

/// The API's name, in errors.
const API: &str = "t.cmd";

/// The reason of a command [`SCRIPT_REFUSED`] lists (exit 4).
pub const REFUSED_REASON: &str = "not-from-script";

/// The reason of a `-` (standard input) argument ([`STDIN_ARGS`], exit 1).
pub const STDIN_REASON: &str = "needs-stdin";

/// The reason of a script command call deeper than
/// [`crate::ops::Caller::MAX_DEPTH`] (exit 1).
pub const DEPTH_REASON: &str = "call-too-deep";

/// One command `t.cmd` never runs, whatever the arguments, the level or
/// `yes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// The dotted name.
    pub command: &'static str,
    /// Why, for the error and the reference.
    pub why: &'static str,
}

/// The commands a script may not call (bn-125r).
///
/// A script is code a person
/// trusted once, not a person at a terminal: it must not be able to trust
/// scripts, approve what a person approves, widen the scope a person set,
/// run code that was not loaded and trusted as a script, or drive a
/// person's terminal or desktop. The policy lock and the levels apply on
/// top of this to every other command, as for any client. A refusal is
/// exit 4 with [`REFUSED_REASON`] and a fix naming the CLI command a
/// person runs.
pub const SCRIPT_REFUSED: &[Refused] = &[
    Refused {
        command: "scripts.trust",
        why: "trusting scripts is a person's approval (plan 8.3): a script could approve scripts, its own changes too",
    },
    Refused {
        command: "scripts.new",
        why: "it writes a file into the script directories: a script must not plant scripts",
    },
    Refused {
        command: "rules.approve",
        why: "approving a map-local rule is a person's approval: a script could approve the files it then reads",
    },
    Refused {
        command: "browser.approve",
        why: "approving browser.path is a person's approval: a script could approve the program teapot then runs",
    },
    Refused {
        command: "ca.install",
        why: "it puts teapot's CA in the system's trust stores: a person's decision on their machine",
    },
    Refused {
        command: "scope.add",
        why: "it widens the scope that sent traffic may reach: a script works inside the scope a person set",
    },
    Refused {
        command: "lua.eval",
        why: "it runs code that was not loaded, checked and trusted as a script",
    },
    Refused {
        command: "scripts.run",
        why: "it runs code that was not loaded, checked and trusted as a script",
    },
    Refused {
        command: "browser",
        why: "it opens a browser window for a person",
    },
    Refused {
        command: "clients.attach",
        why: "it registers a terminal UI with the engine; a script is not one",
    },
    Refused {
        command: "proxy.start",
        why: "it starts an engine from a terminal; the script's engine is already running",
    },
    // bn-1wcr: exposing a listener on the network is the operator's consent.
    Refused {
        command: "proxy.setup",
        why: "it opens a listener on a network address: a person chooses and confirms that",
    },
    // bn-2id7: the setup URL holds a secret, for a person to scan.
    Refused {
        command: "proxy.qr",
        why: "it shows the secret setup URL, which is for a person to scan",
    },
];

/// Arguments whose value `-` means "read standard input" in the CLI. A
/// script has none: the value is refused ([`STDIN_REASON`]); a script puts
/// the text itself in the argument.
pub const STDIN_ARGS: &[(&str, &[&str])] = &[
    ("flows.replay", &["request", "body"]),
    ("intercept.queue.resume", &["request", "response", "body"]),
    ("decode", &["text"]),
    ("encode", &["text"]),
];

/// The [`SCRIPT_REFUSED`] entry for `command`, if any.
#[must_use]
pub fn refused(command: &str) -> Option<&'static Refused> {
    SCRIPT_REFUSED.iter().find(|r| r.command == command)
}

/// The first argument of `command` in `args` that is `-` where the CLI
/// would read standard input.
#[must_use]
pub fn stdin_arg(command: &str, args: &serde_json::Value) -> Option<&'static str> {
    let (_, names) = STDIN_ARGS.iter().find(|(c, _)| *c == command)?;
    names
        .iter()
        .copied()
        .find(|name| args.get(*name).and_then(serde_json::Value::as_str) == Some("-"))
}

/// Installs `t.cmd` for one state.
///
/// # Errors
///
/// A Lua error while making the function (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let cmd = match role {
        Role::Hook => thrower(lua, api_error(Reason::NotInHook, API))?,
        Role::Check | Role::Lint => yielding(lua, API, request, |lua, value| match value {
            OpValue::Json(json) => lua.to_value(&json),
            OpValue::Unit => Ok(Value::Nil),
            _ => Err(mlua::Error::runtime("t.cmd: unexpected result")),
        })?,
    };
    t.set("cmd", cmd)
}

/// `t.cmd(name, args)` as an [`OpRequest::Cmd`].
fn request(lua: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    let mut args = args.into_iter();
    let name = match args.next() {
        Some(Value::String(s)) => s
            .to_str()
            .map_err(|_| mlua::Error::runtime("t.cmd: the command name is not valid UTF-8"))?
            .to_owned(),
        other => {
            return Err(mlua::Error::runtime(format!(
                "t.cmd: the first argument is the command's dotted name, such as \"flows.replay\", got {}",
                other.as_ref().map_or("no value", Value::type_name)
            )));
        }
    };
    if name.is_empty() {
        return Err(mlua::Error::runtime(
            "t.cmd: the command name is empty; give a dotted name such as \"flows.list\"",
        ));
    }
    let json = match args.next() {
        None | Some(Value::Nil) => serde_json::Value::Object(serde_json::Map::new()),
        Some(table @ Value::Table(_)) => match lua.from_value::<serde_json::Value>(table) {
            Ok(serde_json::Value::Object(map)) => serde_json::Value::Object(map),
            // An empty table reads as an empty array.
            Ok(serde_json::Value::Array(items)) if items.is_empty() => {
                serde_json::Value::Object(serde_json::Map::new())
            }
            Ok(_) => {
                return Err(mlua::Error::runtime(format!(
                    "t.cmd: the arguments of {name} are a table keyed by argument name, such as {{ flow = \"12\" }}, not a list"
                )));
            }
            Err(e) => {
                return Err(mlua::Error::runtime(format!(
                    "t.cmd: the arguments of {name} cannot be sent: {e}"
                )));
            }
        },
        Some(other) => {
            return Err(mlua::Error::runtime(format!(
                "t.cmd: the arguments of {name} are a table (or nil), got {}",
                other.type_name()
            )));
        }
    };
    Ok(OpRequest::Cmd {
        name,
        args: json,
        script: current_script(lua),
        depth: current_depth(lua),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NOT_IN_HOOK;

    fn state(role: Role) -> Lua {
        let lua = Lua::new();
        let t = lua.create_table().expect("t");
        install(&lua, &t, role).expect("install");
        lua.globals().set("t", t).expect("set");
        lua
    }

    #[test]
    fn in_a_hook_t_cmd_raises_the_documented_error_and_pcall_catches_it() {
        let lua = state(Role::Hook);
        let (ok, message): (bool, String) = lua
            .load(r#"local ok, e = pcall(t.cmd, "flows.replay", { flow = "1" }); return ok, tostring(e)"#)
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(message.contains(&not_in_hook("t.cmd")), "{message}");
        assert!(NOT_IN_HOOK.contains("$api"));
    }

    #[test]
    fn outside_a_coroutine_t_cmd_raises_and_does_not_yield() {
        let lua = state(Role::Check);
        let (ok, message): (bool, String) = lua
            .load(r#"local ok, e = pcall(t.cmd, "scope.list"); return ok, tostring(e)"#)
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(message.contains("t.cmd"), "{message}");
    }

    /// Whether `call` yields an operation: the coroutine is resumed once
    /// without a host. A bad call raises instead.
    fn yields(lua: &Lua, call: &str) -> mlua::Result<bool> {
        let f: mlua::Function = lua
            .load(format!("return function() return {call} end"))
            .eval()?;
        let thread = lua.create_thread(f)?;
        let values: MultiValue = thread.resume(())?;
        Ok(matches!(
            values.into_iter().next(),
            Some(Value::UserData(_))
        ))
    }

    #[test]
    fn bad_arguments_raise_before_anything_is_yielded() {
        let lua = state(Role::Check);
        for (call, needle) in [
            ("t.cmd()", "dotted name"),
            ("t.cmd(42)", "dotted name"),
            ("t.cmd('')", "empty"),
            ("t.cmd('flows.list', 'x')", "are a table"),
            ("t.cmd('flows.list', { 'a', 'b' })", "not a list"),
        ] {
            let error = yields(&lua, call).expect_err(call).to_string();
            assert!(error.contains(needle), "{call}: {error}");
        }
        for call in [
            "t.cmd('scope.list')",
            "t.cmd('flows.list', {})",
            "t.cmd('flows.replay', { flow = '1', yes = true })",
        ] {
            assert!(yields(&lua, call).expect(call), "{call}");
        }
    }

    #[test]
    fn the_reference_names_every_refused_command() {
        let entry = crate::api::reference::REFERENCE
            .iter()
            .find(|e| e.name == "t.cmd")
            .expect("t.cmd has a row");
        for r in SCRIPT_REFUSED {
            assert!(entry.summary.contains(r.command), "{}", r.command);
        }
        assert!(refused("scripts.trust").is_some());
        assert!(refused("flows.replay").is_none());
        assert_eq!(
            stdin_arg(
                "flows.replay",
                &serde_json::json!({"flow": "1", "body": "-"})
            ),
            Some("body")
        );
        assert_eq!(
            stdin_arg(
                "flows.replay",
                &serde_json::json!({"flow": "-", "body": "x"})
            ),
            None
        );
    }

    #[test]
    fn the_request_carries_the_arguments_as_an_object() {
        let lua = Lua::new();
        let args: MultiValue = lua
            .load(r#"return "flows.replay", { flow = "3", times = 2, yes = true }"#)
            .eval()
            .expect("args");
        let req = request(&lua, args).expect("request");
        assert_eq!(
            req,
            OpRequest::Cmd {
                name: "flows.replay".into(),
                args: serde_json::json!({"flow": "3", "times": 2, "yes": true}),
                script: None,
                depth: 0,
            }
        );
        let args: MultiValue = lua.load(r#"return "scope.list", {}"#).eval().expect("args");
        let OpRequest::Cmd { args, .. } = request(&lua, args).expect("request") else {
            panic!("not a cmd");
        };
        assert_eq!(args, serde_json::json!({}));
    }
}
