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
//!   session = "alice",                     -- bn-1vwh: send as this session; "anon": as none
//! }
//! print(response.status, response.body, id)
//! ```
//!
//! `session` (bn-1vwh) sends through the engine's session sender exactly as
//! `teapot requests send --session` does: the session's cookies (cookie
//! matching, every redirect hop), its extra headers only to its origins
//! (the origin rule, asked again on every hop), the flow's `session` is the
//! session, and the scope, pass, units and the job apply as for any send.
//! `"anon"` sends no `Cookie`, no `Authorization` and none of any session's
//! headers. An unknown session raises `session-unknown`, a paused one
//! `session-paused` (the same reason words as the CLI). A send with a
//! session returns a third value, `{session = "alice", withheld = {names}}`:
//! the session used and the header NAMES the origin rule left off (no
//! values); it is `nil` without `session`. In `send_all` each entry has the
//! same `session` and `withheld` fields. A script cannot set a session's
//! cookies or headers through this API: `t.sessions` reads, and `session =`
//! sends.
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
//! `t.http.send_all(requests, {concurrency = n})` (bn-3adi) sends many in
//! one operation: `requests` is a list of the tables `t.http.send` takes
//! (at most [`HttpSendAll::MAX_REQUESTS`]); `concurrency` is how many are in
//! flight at once (default [`HttpSendAll::CONCURRENCY_DEFAULT`], at most
//! [`HttpSendAll::MAX_CONCURRENCY`]). It returns a list in request order,
//! each entry `{response = <response>, id = <flow id or nil>}` or
//! `{error = {code, reason, message, fix}}`: a refused or failed send is
//! its own entry and never fails the batch. Each send is exactly a
//! `t.http.send` (scope, pass, window, stop, one unit each). A bad request
//! table raises, naming its position and field, before anything is sent.
//!
//! ```lua
//! local results = t.http.send_all({
//!   { url = "https://app.example.test/a" },
//!   { url = "https://app.example.test/b", method = "POST", body = "x" },
//! }, { concurrency = 20 })
//! for i, r in ipairs(results) do
//!   if r.error then print(i, r.error.reason) else print(i, r.response.status, r.id) end
//! end
//! ```
//!
//! Owner: bn-33ca, bn-3adi (`send_all`). Installed from `api/mod.rs` under its slot. The engine
//! side is `engine/lua/ops/http.rs`.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use mlua::{Function, Lua, MultiValue, Table, Value};
use teapot_core::session::SessionRef;

use crate::api::Role;
use crate::check::{current_script, error_table, yielding};
#[cfg(test)]
use crate::error::outside_coroutine;
use crate::error::{Reason, api_error, thrower, thrower_at};
use crate::flow::edit::{Access, View};
use crate::flow::read::{MessageObject, Side};
use crate::ops::{HttpSend, HttpSendAll, OpRequest, OpValue};

/// The function's name in messages.
pub const API: &str = "t.http.send";

/// The batch function's name in messages (bn-3adi).
pub const API_ALL: &str = "t.http.send_all";

/// The options `t.http.send_all(requests, {...})` reads.
const OPTIONS: &[&str] = &["concurrency"];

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
const FIELDS: &[&str] = &[
    "method", "url", "headers", "body", "follow", "timeout", "session",
];

/// Installs `t.http` with `send` for `role`.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let http = lua.create_table()?;
    let (send, send_all) = match role {
        Role::Hook => (hook_error(lua, API)?, hook_error(lua, API_ALL)?),
        Role::Check | Role::Lint => (check_send(lua)?, check_send_all(lua)?),
    };
    http.set("send", send)?;
    http.set("send_all", send_all)?;
    t.set("http", http)
}

/// What a waiting call is in the hook state: it raises the `not-in-hook`
/// table ([`crate::error::not_in_hook`] is its message).
fn hook_error(lua: &Lua, api: &'static str) -> mlua::Result<Function> {
    thrower(lua, api_error(Reason::NotInHook, api))
}

/// The Lua side of the check role: the waiting call returns
/// `{response, id}`, this wrapper returns them as two values.
const WRAPPER: &str = r"
local inner, isyieldable, message = ...
return function(...)
  if not isyieldable() then message() end
  local r = inner(...)
  local sent
  if r.session then sent = { session = r.session, withheld = r.withheld } end
  return r.response, r.id, sent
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
    lua.load(WRAPPER).set_name(format!("={API}")).call((
        inner,
        isyieldable,
        thrower_at(lua, api_error(Reason::OutsideCoroutine, API), Some(3))?,
    ))
}

/// `t.http.send_all`: the outside-coroutine check is `yielding`'s own.
fn check_send_all(lua: &Lua) -> mlua::Result<Function> {
    yielding(
        lua,
        API_ALL,
        |lua, args| batch(lua, args).map(OpRequest::HttpSendAll),
        finish_all,
    )
}

/// `{response = <flow.response or nil>, id = <flow id or nil>}`.
fn finish(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    response_table(lua, value, API).map(Value::Table)
}

/// The batch's list: one `{response, id}` or `{error = {...}}` per request,
/// in request order.
fn finish_all(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Batch(results) = value else {
        return Err(mlua::Error::runtime(format!(
            "{API_ALL}: the engine answered with something that is not a batch"
        )));
    };
    let out = lua.create_table_with_capacity(results.len(), 0)?;
    for result in results {
        let entry = match result {
            Ok(value) => response_table(lua, value, API_ALL)?,
            Err(error) => {
                let entry = lua.create_table()?;
                entry.set("error", error_table(lua, &error)?)?;
                entry
            }
        };
        out.push(entry)?;
    }
    Ok(Value::Table(out))
}

fn response_table(lua: &Lua, value: OpValue, api: &str) -> mlua::Result<Table> {
    let out = lua.create_table()?;
    let snapshot = match value {
        OpValue::Flow(snapshot) => snapshot,
        // bn-1vwh: sent as a session: which one, and what was left off.
        OpValue::Sent(sent) => {
            let sent = *sent;
            out.set("session", sent.session)?;
            let withheld = lua.create_table_with_capacity(sent.withheld.len(), 0)?;
            for name in sent.withheld {
                withheld.push(name)?;
            }
            out.set("withheld", withheld)?;
            Box::new(sent.flow)
        }
        _ => {
            return Err(mlua::Error::runtime(format!(
                "{api}: the engine answered with something that is not a flow"
            )));
        }
    };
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
    Ok(out)
}

/// `what` is where the table came from in messages: `t.http.send`, or
/// `t.http.send_all: request 3`.
fn bad(what: &str, field: &str, why: &str) -> mlua::Error {
    mlua::Error::runtime(format!("{what}: `{field}` {why}"))
}

/// Reads `t.http.send{...}`'s table into an [`HttpSend`].
fn request(lua: &Lua, args: MultiValue) -> mlua::Result<HttpSend> {
    let mut args = args.into_iter();
    let Some(Value::Table(spec)) = args.next() else {
        return Err(mlua::Error::runtime(format!(
            "{API} takes one table: {API}{{method = \"GET\", url = \"https://...\"}}"
        )));
    };
    send_spec(lua, &spec, API)
}

/// Reads `t.http.send_all(requests, {concurrency = n})` into an
/// [`HttpSendAll`]: every request table is read (and checked) before
/// anything is sent.
fn batch(lua: &Lua, args: MultiValue) -> mlua::Result<HttpSendAll> {
    let mut args = args.into_iter();
    let Some(Value::Table(list)) = args.next() else {
        return Err(mlua::Error::runtime(format!(
            "{API_ALL} takes a list of request tables: {API_ALL}({{ {{url = \"https://...\"}}, ... }}, {{concurrency = 10}})"
        )));
    };
    let concurrency = match args.next() {
        None | Some(Value::Nil) => HttpSendAll::CONCURRENCY_DEFAULT,
        Some(Value::Table(options)) => concurrency(&options)?,
        Some(_) => return Err(bad(API_ALL, "options", "must be a table")),
    };
    let max = HttpSendAll::MAX_REQUESTS;
    let len = list.raw_len();
    if len > max {
        return Err(bad(
            API_ALL,
            "requests",
            &format!("has {len} entries; at most {max}"),
        ));
    }
    // A list and nothing else: no holes, no named keys. Every key must be
    // a distinct position in 1..=len, so at most `len` pairs are read.
    for pair in list.pairs::<Value, Value>() {
        let (key, _) = pair?;
        let at = match key {
            Value::Integer(n) => usize::try_from(n).ok(),
            _ => None,
        };
        if !at.is_some_and(|at| (1..=len).contains(&at)) {
            return Err(bad(
                API_ALL,
                "requests",
                "must be a list of request tables (no holes, no named keys)",
            ));
        }
    }
    let mut requests = Vec::with_capacity(len);
    for at in 1..=len {
        let what = format!("{API_ALL}: request {at}");
        let Value::Table(spec) = list.raw_get::<Value>(at)? else {
            return Err(mlua::Error::runtime(format!(
                "{what} is not a table (each request is a table as {API} takes)"
            )));
        };
        requests.push(send_spec(lua, &spec, &what)?);
    }
    Ok(HttpSendAll {
        requests,
        concurrency,
    })
}

/// `{concurrency = n}`: 1 to [`HttpSendAll::MAX_CONCURRENCY`].
fn concurrency(options: &Table) -> mlua::Result<u8> {
    for pair in options.pairs::<Value, Value>() {
        let (key, _) = pair?;
        let known = matches!(&key, Value::String(s) if OPTIONS.iter().any(|f| s.as_bytes().as_ref() == f.as_bytes()));
        if !known {
            return Err(unknown(API_ALL, &key, OPTIONS));
        }
    }
    let max = HttpSendAll::MAX_CONCURRENCY;
    let wrong = || bad(API_ALL, "concurrency", &format!("must be 1 to {max}"));
    match options.get::<Value>("concurrency")? {
        Value::Nil => Ok(HttpSendAll::CONCURRENCY_DEFAULT),
        Value::Integer(n) => u8::try_from(n)
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(wrong),
        _ => Err(wrong()),
    }
}

/// The error of a key that is not one of `fields`.
fn unknown(what: &str, key: &Value, fields: &[&str]) -> mlua::Error {
    let name = match key {
        Value::String(s) => s.to_string_lossy(),
        other => other.type_name().to_owned(),
    };
    mlua::Error::runtime(format!(
        "{what}: unknown field `{}` (fields: {})",
        // bn-13yf: never cut before the record.
        teapot_core::redact::cut_for_message(&name, 64),
        fields.join(", ")
    ))
}

/// Reads one request table (`t.http.send`'s, or one entry of
/// `t.http.send_all`'s list) into an [`HttpSend`]; `what` names it in
/// errors.
fn send_spec(lua: &Lua, spec: &Table, what: &str) -> mlua::Result<HttpSend> {
    let bad = |field: &str, why: &str| bad(what, field, why);
    for pair in spec.pairs::<Value, Value>() {
        let (key, _) = pair?;
        let known = match &key {
            Value::String(s) => FIELDS.iter().any(|f| s.as_bytes().as_ref() == f.as_bytes()),
            _ => false,
        };
        if !known {
            return Err(unknown(what, &key, FIELDS));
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
        Value::Table(table) => headers(&table, what)?,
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
        Value::Integer(n) => Some(seconds(
            f64::from(u32::try_from(n).unwrap_or(u32::MAX)),
            what,
        )?),
        Value::Number(n) => Some(seconds(n, what)?),
        _ => return Err(bad("timeout", "must be a number of seconds")),
    };
    // bn-1vwh: `session = "<name>"` or `"anon"`; the name is checked here,
    // whether a session of that name exists is the engine's answer.
    let session = match spec.get::<Value>("session")? {
        Value::Nil => None,
        Value::String(s) => {
            let text = s
                .to_str()
                .map_err(|_| bad("session", "is not UTF-8"))?
                .to_owned();
            SessionRef::parse(&text)
                .map_err(|_| bad("session", "must be a session name (or \"anon\")"))?;
            Some(text)
        }
        _ => return Err(bad("session", "must be a session name (a string)")),
    };
    Ok(HttpSend {
        method,
        url,
        headers,
        body,
        follow,
        timeout,
        script: current_script(lua),
        session,
    })
}

fn seconds(n: f64, what: &str) -> mlua::Result<Duration> {
    if n.is_finite() && n > 0.0 && n <= MAX_TIMEOUT_SECS {
        Ok(Duration::from_secs_f64(n))
    } else {
        Err(bad(
            what,
            "timeout",
            &format!("must be more than 0 and at most {MAX_TIMEOUT_SECS} seconds"),
        ))
    }
}

/// `{ {"Name", "value"}, ... }` in order, or `{ Name = "value" | {"v1", "v2"} }`
/// sorted by name.
fn headers(table: &Table, what: &str) -> mlua::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let bad = |field: &str, why: &str| bad(what, field, why);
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
    fn session_names_a_session_or_anon_and_nothing_else() {
        let lua = Lua::new();
        for (chunk, want) in [
            (r#"return { url = "u" }"#, None),
            (r#"return { url = "u", session = "alice" }"#, Some("alice")),
            (r#"return { url = "u", session = "anon" }"#, Some("anon")),
        ] {
            let send = parse(&lua, chunk).expect(chunk);
            assert_eq!(send.session.as_deref(), want, "{chunk}");
        }
        for chunk in [
            r#"return { url = "u", session = 1 }"#,
            r#"return { url = "u", session = "a b" }"#,
            r#"return { url = "u", session = "" }"#,
        ] {
            let error = parse(&lua, chunk).expect_err(chunk).to_string();
            assert!(error.contains("`session`"), "{chunk}: {error}");
        }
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

    // ---- t.http.send_all (bn-3adi) ----

    #[test]
    fn send_all_in_a_hook_raises_the_documented_error_and_pcall_catches_it() {
        let lua = state(Role::Hook);
        let (ok, message): (bool, String) = lua
            .load(
                r#"local ok, e = pcall(t.http.send_all, { { url = "http://a.test/" } })
                return ok, tostring(e)"#,
            )
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(message.contains(&not_in_hook(API_ALL)), "{message}");
    }

    #[test]
    fn send_all_at_top_level_raises_the_outside_coroutine_error() {
        let lua = state(Role::Check);
        let (ok, message): (bool, String) = lua
            .load(
                r#"local ok, e = pcall(t.http.send_all, { { url = "http://a.test/" } })
                return ok, tostring(e)"#,
            )
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(message.contains(&outside_coroutine(API_ALL)), "{message}");
    }

    fn parse_all(lua: &Lua, chunk: &str) -> mlua::Result<HttpSendAll> {
        let values: MultiValue = lua.load(chunk).eval()?;
        batch(lua, values)
    }

    #[test]
    fn the_list_becomes_the_batch_in_order_with_the_shared_parsing() {
        let lua = Lua::new();
        let all = parse_all(
            &lua,
            r#"return {
                { url = "http://a.test/1" },
                { url = "http://a.test/2", method = "POST", body = "x", follow = 2 },
            }"#,
        )
        .expect("parses");
        assert_eq!(all.concurrency, HttpSendAll::CONCURRENCY_DEFAULT);
        assert_eq!(all.requests.len(), 2);
        assert_eq!(all.requests[0].url, "http://a.test/1");
        assert_eq!(all.requests[0].method, "GET");
        assert_eq!(all.requests[1].url, "http://a.test/2");
        assert_eq!(all.requests[1].method, "POST");
        assert_eq!(all.requests[1].body.as_deref(), Some(&b"x"[..]));
        assert_eq!(all.requests[1].follow, 2);

        for (n, want) in [(1, 1), (50, 50)] {
            let all = parse_all(
                &lua,
                &format!("return {{ {{ url = \"u\" }} }}, {{ concurrency = {n} }}"),
            )
            .expect("parses");
            assert_eq!(all.concurrency, want);
        }
        let empty = parse_all(&lua, "return {}").expect("an empty batch");
        assert_eq!(empty.requests, []);
    }

    #[test]
    fn send_all_bounds_and_bad_arguments_name_the_request_and_field() {
        let lua = Lua::new();
        for (chunk, needle) in [
            ("return 1", "takes a list of request tables"),
            (
                r#"return { { url = "u" } }, { concurrency = 0 }"#,
                "`concurrency` must be 1 to 50",
            ),
            (
                r#"return { { url = "u" } }, { concurrency = 51 }"#,
                "`concurrency` must be 1 to 50",
            ),
            (
                r#"return { { url = "u" } }, { concurrency = 2.5 }"#,
                "`concurrency` must be 1 to 50",
            ),
            (
                r#"return { { url = "u" } }, { concurency = 2 }"#,
                "unknown field `concurency`",
            ),
            (
                r#"return { { url = "u" } }, 3"#,
                "`options` must be a table",
            ),
            (
                r#"return { { url = "u" }, { methd = "GET", url = "u" } }"#,
                "t.http.send_all: request 2: unknown field `methd`",
            ),
            (
                r#"return { { url = "u" }, {} }"#,
                "t.http.send_all: request 2: `url` is required",
            ),
            (
                r#"return { { url = "u", headers = { {"X", "a\r\nY: b"} } } }"#,
                "request 1: `headers` has a value with CR, LF",
            ),
            (
                r#"return { { url = "u", timeout = 0 } }"#,
                "request 1: `timeout`",
            ),
            (r#"return { "http://a.test/" }"#, "request 1 is not a table"),
            (
                r#"return { { url = "u" }, x = { url = "u" } }"#,
                "no holes, no named keys",
            ),
            (
                r#"return { [1] = { url = "u" }, [3] = { url = "u" } }"#,
                "no holes, no named keys",
            ),
        ] {
            let error = parse_all(&lua, chunk).expect_err(chunk).to_string();
            assert!(error.contains(needle), "{chunk}: {error}");
        }
        let max = HttpSendAll::MAX_REQUESTS;
        let full = parse_all(
            &lua,
            &format!("local l = {{}} for i = 1, {max} do l[i] = {{ url = \"u\" }} end return l"),
        )
        .expect("the cap itself is allowed");
        assert_eq!(full.requests.len(), max);
        let error = parse_all(
            &lua,
            &format!(
                "local l = {{}} for i = 1, {} do l[i] = {{ url = \"u\" }} end return l",
                max + 1
            ),
        )
        .expect_err("over the cap")
        .to_string();
        assert!(error.contains("has 1001 entries; at most 1000"), "{error}");
    }

    #[test]
    fn the_batch_answer_is_a_list_of_responses_and_error_entries_in_order() {
        use crate::ops::{OpError, OpResult};
        let lua = Lua::new();
        let results: Vec<OpResult> = vec![
            Err(OpError {
                code: 4,
                reason: "out-of-scope".to_owned(),
                message: "not in scope".to_owned(),
                fix: Some("teapot scope add x".to_owned()),
            }),
            Ok(OpValue::Unit),
        ];
        // An entry that is not a flow is the engine's bug: raised, not hidden.
        assert!(finish_all(&lua, OpValue::Batch(results)).is_err());
        let Value::Table(list) = finish_all(
            &lua,
            OpValue::Batch(vec![Err(OpError {
                code: 4,
                reason: "out-of-scope".to_owned(),
                message: "not in scope".to_owned(),
                fix: Some("teapot scope add x".to_owned()),
            })]),
        )
        .expect("a list") else {
            panic!("not a table");
        };
        assert_eq!(list.raw_len(), 1);
        let entry: Table = list.get(1).expect("entry");
        assert!(entry.get::<Value>("response").expect("get").is_nil());
        let error: Table = entry.get("error").expect("error");
        assert_eq!(error.get::<i32>("code").expect("code"), 4);
        assert_eq!(
            error.get::<String>("reason").expect("reason"),
            "out-of-scope"
        );
        assert_eq!(
            error.get::<String>("fix").expect("fix"),
            "teapot scope add x"
        );
        assert!(finish_all(&lua, OpValue::Unit).is_err());
    }
}
