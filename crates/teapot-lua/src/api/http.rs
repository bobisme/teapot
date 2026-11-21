//! `t.http.send{method, url, headers, body, follow, timeout}` (plan 8.2;
//! bn-33ca).
//!
//! Check role: yields [`crate::ops::OpRequest::HttpSend`] and returns a
//! response object plus the new flow id; refusals are raised as tables with
//! the reason and the fix. The send is originated: origin `script`, scope,
//! pass, window, stop and one unit per request and redirect hop, through the
//! replay client only (lead decision). Hook role: raises
//! [`crate::error::NOT_IN_HOOK`]. Outside a coroutine:
//! [`crate::error::OUTSIDE_COROUTINE`].
//!
//! ```lua
//! local response, id = t.http.send{
//!   method = "POST",                       -- default "GET"
//!   url = "https://app.example.test/api",  -- required, http or https
//!   headers = { {"Content-Type", "application/json"} }, -- or { name = value }
//!   body = '{"a":1}',                      -- bytes; default none
//!   follow = true,                         -- or a number of redirects; default 0
//!   timeout = 10,                          -- seconds for the response; default the pass's
//! }
//! print(response.status, response.body, id)
//! ```
//!
//! The response is the read-only `flow.response` object of `flow/read.rs`
//! (status, reason, ordered headers, body, `:text()`, `:json()`); `id` is
//! the stored flow's id (`t.flows.get(id)`, `teapot flows show <id>`), or
//! `nil` when capture is off. After redirects it is the last hop's. Headers
//! as a list keep their order and duplicates; as a map they are sent sorted
//! by name. A `Host` or `User-Agent` header replaces teapot's own.
//!
//! What the engine refuses, and a send that does not end with a complete
//! response (cut by `teapot stop`, connection lost after writing), is raised
//! as the table `{code, reason, message, fix}` (`check::error_table`):
//! `reason` is the command reason (`out-of-scope` with `fix` the exact
//! `teapot scope add`, `operator` for a stop, `outcome-unknown`, ...). Bad
//! arguments raise a plain error naming the field.
//!
//! Owner: bn-33ca. Installed from `api/mod.rs` under its slot. The engine
//! side is `engine/lua/ops/http.rs`.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use mlua::{Function, Lua, MultiValue, Table, Value};

use crate::api::Role;
use crate::check::{current_script, yielding};
use crate::error::{not_in_hook, outside_coroutine};
use crate::flow::edit::{Access, View};
use crate::flow::read::{MessageObject, Side};
use crate::ops::{HttpSend, OpRequest, OpValue};

/// The function's name in messages.
pub const API: &str = "t.http.send";

/// Most header fields one send takes.
pub const MAX_HEADERS: usize = 256;

/// Largest body one send takes (the state's memory limit bounds it anyway).
pub const MAX_BODY: usize = 16 * 1024 * 1024;

/// Most redirects `follow = n` asks for (the replay client's own bound).
pub const MAX_FOLLOW: u8 = 20;

/// Longest `timeout`, in seconds.
pub const MAX_TIMEOUT_SECS: f64 = 600.0;

/// Longest method token.
const MAX_METHOD: usize = 32;

/// The fields `t.http.send{...}` reads.
const FIELDS: &[&str] = &["method", "url", "headers", "body", "follow", "timeout"];

/// Installs `t.http` with `send` for `role`.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let http = lua.create_table()?;
    let send = match role {
        Role::Hook => lua.create_function(|_, _: MultiValue| -> mlua::Result<()> {
            Err(mlua::Error::runtime(not_in_hook(API)))
        })?,
        Role::Check | Role::Lint => check_send(lua)?,
    };
    http.set("send", send)?;
    t.set("http", http)
}

/// The Lua side of the check role: the waiting call returns
/// `{response, id}`, this wrapper returns them as two values.
const WRAPPER: &str = r"
local inner, isyieldable, message = ...
return function(...)
  if not isyieldable() then error(message, 2) end
  local r = inner(...)
  return r.response, r.id
end
";

fn check_send(lua: &Lua) -> mlua::Result<Function> {
    let inner = yielding(
        lua,
        API,
        |lua, args| request(lua, args).map(OpRequest::HttpSend),
        finish,
    )?;
    let isyieldable: Function = lua
        .globals()
        .get::<Table>("coroutine")?
        .get("isyieldable")?;
    lua.load(WRAPPER)
        .set_name(format!("={API}"))
        .call((inner, isyieldable, outside_coroutine(API)))
}

/// `{response = <flow.response or nil>, id = <flow id or nil>}`.
fn finish(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Flow(snapshot) = value else {
        return Err(mlua::Error::runtime(format!(
            "{API}: the engine answered with something that is not a flow"
        )));
    };
    let out = lua.create_table()?;
    let id = snapshot.flow.id.0;
    if id != 0 {
        out.set("id", id)?;
    }
    if snapshot.flow.response.is_some() {
        out.set(
            "response",
            lua.create_userdata(MessageObject {
                view: Rc::new(RefCell::new(View::new(*snapshot, Access::ReadOnly))),
                side: Side::Response,
            })?,
        )?;
    }
    Ok(Value::Table(out))
}

fn bad(field: &str, why: &str) -> mlua::Error {
    mlua::Error::runtime(format!("{API}: `{field}` {why}"))
}

/// Reads `t.http.send{...}`'s table into an [`HttpSend`].
fn request(lua: &Lua, args: MultiValue) -> mlua::Result<HttpSend> {
    let mut args = args.into_iter();
    let Some(Value::Table(spec)) = args.next() else {
        return Err(mlua::Error::runtime(format!(
            "{API} takes one table: {API}{{method = \"GET\", url = \"https://...\"}}"
        )));
    };
    for pair in spec.pairs::<Value, Value>() {
        let (key, _) = pair?;
        let known = match &key {
            Value::String(s) => FIELDS.iter().any(|f| s.as_bytes().as_ref() == f.as_bytes()),
            _ => false,
        };
        if !known {
            let name = match &key {
                Value::String(s) => s.to_string_lossy(),
                other => other.type_name().to_owned(),
            };
            return Err(mlua::Error::runtime(format!(
                "{API}: unknown field `{}` (fields: {})",
                name.chars().take(64).collect::<String>(),
                FIELDS.join(", ")
            )));
        }
    }
    let url = match spec.get::<Value>("url")? {
        Value::String(s) => s
            .to_str()
            .map_err(|_| bad("url", "is not UTF-8"))?
            .to_owned(),
        Value::Nil => return Err(bad("url", "is required")),
        _ => return Err(bad("url", "must be a string")),
    };
    let method = match spec.get::<Value>("method")? {
        Value::Nil => "GET".to_owned(),
        Value::String(s) => {
            let bytes = s.as_bytes();
            if bytes.is_empty() || bytes.len() > MAX_METHOD || !bytes.iter().all(|&b| is_tchar(b)) {
                return Err(bad(
                    "method",
                    "must be an HTTP method token (GET, POST, ...)",
                ));
            }
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => return Err(bad("method", "must be a string")),
    };
    let headers = match spec.get::<Value>("headers")? {
        Value::Nil => Vec::new(),
        Value::Table(table) => headers(&table)?,
        _ => return Err(bad("headers", "must be a table")),
    };
    let body = match spec.get::<Value>("body")? {
        Value::Nil => None,
        Value::String(s) => {
            let bytes = s.as_bytes();
            if bytes.len() > MAX_BODY {
                return Err(bad("body", &format!("is over {MAX_BODY} bytes")));
            }
            Some(bytes.to_vec())
        }
        _ => return Err(bad("body", "must be a string")),
    };
    let follow = match spec.get::<Value>("follow")? {
        Value::Nil | Value::Boolean(false) => 0,
        Value::Boolean(true) => HttpSend::FOLLOW_DEFAULT,
        Value::Integer(n) => u8::try_from(n)
            .ok()
            .filter(|n| *n <= MAX_FOLLOW)
            .ok_or_else(|| bad("follow", &format!("must be 0 to {MAX_FOLLOW}")))?,
        _ => return Err(bad("follow", "must be a boolean or a number of redirects")),
    };
    let timeout = match spec.get::<Value>("timeout")? {
        Value::Nil => None,
        Value::Integer(n) => Some(seconds(f64::from(u32::try_from(n).unwrap_or(u32::MAX)))?),
        Value::Number(n) => Some(seconds(n)?),
        _ => return Err(bad("timeout", "must be a number of seconds")),
    };
    Ok(HttpSend {
        method,
        url,
        headers,
        body,
        follow,
        timeout,
        script: current_script(lua),
    })
}

fn seconds(n: f64) -> mlua::Result<Duration> {
    if n.is_finite() && n > 0.0 && n <= MAX_TIMEOUT_SECS {
        Ok(Duration::from_secs_f64(n))
    } else {
        Err(bad(
            "timeout",
            &format!("must be more than 0 and at most {MAX_TIMEOUT_SECS} seconds"),
        ))
    }
}

/// `{ {"Name", "value"}, ... }` in order, or `{ Name = "value" | {"v1", "v2"} }`
/// sorted by name.
fn headers(table: &Table) -> mlua::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut list = Vec::new();
    let mut named = Vec::new();
    for pair in table.pairs::<Value, Value>() {
        let (key, value) = pair?;
        match key {
            Value::Integer(_) => {
                let Value::Table(field) = value else {
                    return Err(bad("headers", "list items must be {name, value} pairs"));
                };
                let (Value::String(name), Value::String(value)) =
                    (field.get::<Value>(1)?, field.get::<Value>(2)?)
                else {
                    return Err(bad("headers", "list items must be {name, value} pairs"));
                };
                list.push((
                    key_index(&key),
                    name.as_bytes().to_vec(),
                    value.as_bytes().to_vec(),
                ));
            }
            Value::String(name) => match value {
                Value::String(value) => {
                    named.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
                }
                Value::Table(values) => {
                    for value in values.sequence_values::<Value>() {
                        let Value::String(value) = value? else {
                            return Err(bad("headers", "values must be strings"));
                        };
                        named.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
                    }
                }
                _ => return Err(bad("headers", "values must be strings")),
            },
            _ => return Err(bad("headers", "keys must be names or list positions")),
        }
        if list.len() + named.len() > MAX_HEADERS {
            return Err(bad(
                "headers",
                &format!("has more than {MAX_HEADERS} fields"),
            ));
        }
    }
    list.sort_by_key(|(at, _, _)| *at);
    // A stable sort: a name's values keep their order.
    named.sort_by(|a, b| a.0.cmp(&b.0));
    let out: Vec<(Vec<u8>, Vec<u8>)> = list
        .into_iter()
        .map(|(_, name, value)| (name, value))
        .chain(named)
        .collect();
    for (name, value) in &out {
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(bad("headers", "has a name that is not an HTTP token"));
        }
        if value.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(bad("headers", "has a value with CR, LF or NUL"));
        }
    }
    Ok(out)
}

const fn key_index(key: &Value) -> i64 {
    match key {
        Value::Integer(n) => *n,
        _ => 0,
    }
}

/// RFC 9110 `tchar`.
const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::not_in_hook;

    fn state(role: Role) -> Lua {
        let lua = Lua::new();
        let t = lua.create_table().expect("t");
        install(&lua, &t, role).expect("install");
        lua.globals().set("t", t).expect("set");
        lua
    }

    #[test]
    fn in_a_hook_it_raises_the_documented_error_and_pcall_catches_it() {
        let lua = state(Role::Hook);
        let (ok, message): (bool, String) = lua
            .load(
                r#"local ok, e = pcall(t.http.send, { url = "http://a.test/" })
                return ok, tostring(e)"#,
            )
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(message.contains(&not_in_hook(API)), "{message}");
    }

    #[test]
    fn at_top_level_it_raises_the_outside_coroutine_error() {
        let lua = state(Role::Check);
        let (ok, message): (bool, String) = lua
            .load(
                r#"local ok, e = pcall(t.http.send, { url = "http://a.test/" })
                return ok, tostring(e)"#,
            )
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(message.contains(&outside_coroutine(API)), "{message}");
    }

    fn parse(lua: &Lua, chunk: &str) -> mlua::Result<HttpSend> {
        let value: Value = lua.load(chunk).eval()?;
        request(lua, MultiValue::from_vec(vec![value]))
    }

    #[test]
    fn the_table_becomes_the_request() {
        let lua = Lua::new();
        let send = parse(
            &lua,
            r#"return {
                method = "POST", url = "http://a.test/x?y=1",
                headers = { {"X-B", "2"}, {"X-A", "1"}, {"X-B", "3"} },
                body = "a\0b", follow = true, timeout = 2.5 }"#,
        )
        .expect("parses");
        assert_eq!(send.method, "POST");
        assert_eq!(send.url, "http://a.test/x?y=1");
        assert_eq!(
            send.headers,
            vec![
                (b"X-B".to_vec(), b"2".to_vec()),
                (b"X-A".to_vec(), b"1".to_vec()),
                (b"X-B".to_vec(), b"3".to_vec()),
            ]
        );
        assert_eq!(send.body.as_deref(), Some(&b"a\0b"[..]));
        assert_eq!(send.follow, HttpSend::FOLLOW_DEFAULT);
        assert_eq!(send.timeout, Some(Duration::from_millis(2500)));
        assert_eq!(send.script, None);

        let send = parse(
            &lua,
            r#"return { url = "http://a.test/", headers = { b = "2", a = {"1", "0"} }, follow = 3 }"#,
        )
        .expect("parses");
        assert_eq!(send.method, "GET");
        assert_eq!(
            send.headers,
            vec![
                (b"a".to_vec(), b"1".to_vec()),
                (b"a".to_vec(), b"0".to_vec()),
                (b"b".to_vec(), b"2".to_vec()),
            ]
        );
        assert_eq!((send.follow, send.body, send.timeout), (3, None, None));
    }

    #[test]
    fn bad_arguments_name_the_field() {
        let lua = Lua::new();
        for (chunk, needle) in [
            ("return 1", "takes one table"),
            ("return {}", "`url` is required"),
            ("return { url = 1 }", "`url` must be a string"),
            (
                r#"return { url = "u", methd = "GET" }"#,
                "unknown field `methd`",
            ),
            (r#"return { url = "u", method = "GE T" }"#, "`method`"),
            (
                r#"return { url = "u", headers = { {"X", "a\r\nY: b"} } }"#,
                "CR, LF",
            ),
            (
                r#"return { url = "u", headers = { {"X Y", "a"} } }"#,
                "not an HTTP token",
            ),
            (
                r#"return { url = "u", headers = { "x" } }"#,
                "{name, value} pairs",
            ),
            (
                r#"return { url = "u", follow = 99 }"#,
                "`follow` must be 0 to 20",
            ),
            (r#"return { url = "u", timeout = 0 }"#, "`timeout`"),
            (r#"return { url = "u", timeout = 0/0 }"#, "`timeout`"),
            (
                r#"return { url = "u", body = {} }"#,
                "`body` must be a string",
            ),
        ] {
            let error = parse(&lua, chunk).expect_err(chunk).to_string();
            assert!(error.contains(needle), "{chunk}: {error}");
        }
        let many = "{\"X\", \"v\"},".repeat(MAX_HEADERS + 1);
        let error = parse(
            &lua,
            &format!("return {{ url = \"u\", headers = {{ {many} }} }}"),
        )
        .expect_err("too many")
        .to_string();
        assert!(error.contains("more than 256"), "{error}");
    }
}
