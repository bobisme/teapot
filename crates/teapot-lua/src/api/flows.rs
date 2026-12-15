//! `t.flows.list(filter, {limit = n, after = cursor})` and `t.flows.get(id)`
//! (plan 8.2, 8.1; bn-2ps4).
//!
//! Check role: yields [`OpRequest::FlowsList`] / [`OpRequest::FlowsGet`].
//! In a hook, and for the lint state's outside-a-coroutine call, the waiting
//! variants raise [`crate::error::NOT_IN_HOOK`] /
//! [`crate::error::OUTSIDE_COROUTINE`] (a store query can take long and a
//! hook may not wait; hooks use `t.store`; lead decision).
//!
//! # `t.flows.list`
//!
//! `filter` is the text of the CLI's filter language (`teapot flows list`),
//! `nil` or `""` for every flow; the engine parses it and runs the same
//! store query as the CLI, newest first. A bad filter raises a table
//! `{code, reason = "invalid-filter", message, fix}` like any failed
//! operation. Options:
//!
//! - `limit`: 1 to [`MAX_LIMIT`], default [`DEFAULT_LIMIT`] (1,000), so a
//!   script cannot pull a whole project into Lua memory;
//! - `after`: the `next` of an earlier list, to continue it.
//!
//! The result is a *list*: an array of flow objects (`#list`, `list[i]`,
//! `ipairs`) with `list.cut` (true when more flows match than were
//! returned, or a scan limit stopped the query), `list.next` (the cursor
//! that continues it, or nil), and the methods `map(f)`, `filter(f)` and
//! `each(f)`; `f` is called with `(flow, index)`. `map` skips nil results;
//! `map` and `filter` return a list again (with `cut` and `next` carried
//! over), so calls chain. Flows from a list carry the record and its
//! heads, not the bodies: their `body_state` is `not_read`; `t.flows.get(id)`
//! fetches a flow with its bodies.
//!
//! # `t.flows.get`
//!
//! `id` is the flow's number. Returns the flow object with its bodies
//! (decoded, and `raw_body` when a content-coding was removed); a body above
//! 20 MB reads as `too_large`. A flow that does not exist raises
//! `{reason = "no-such-flow"}`.
//!
//! # The request a script sees (bn-gg6g)
//!
//! Both show a flow's request as a replay starts from it (the engine's
//! `replay::script_snapshot`, through `replay::withhold_clearance_identity`,
//! the rule `replay_source` uses), as do `ctx.flow`, the flow a passive
//! check or lead rule gets, and every hook's flow. For a request sent under
//! a clearance there is no `Cookie`, `User-Agent` or `Sec-CH-UA*`: a script
//! that copies its headers into `t.http.send` cannot send the captured
//! identity again. Any other request is shown as it is. The response is
//! shown as it is.
//!
//! Owner: bn-2ps4. Installed from `api/mod.rs` under its slot. The engine
//! side is `engine/lua/ops/flows.rs`.

use mlua::{Lua, MultiValue, Table, Value};
use teapot_core::flow::FlowId;

use super::Role;
use crate::check::yielding;
use crate::error::{Reason, api_error, thrower};
use crate::flow::read::flow_object;
use crate::ops::{OpRequest, OpValue};

/// Rows `t.flows.list` returns when `limit` is not given.
pub const DEFAULT_LIMIT: u32 = 1_000;
/// Most rows one `t.flows.list` call returns.
pub const MAX_LIMIT: u32 = 10_000;

/// The list type's methods, in Lua. `self` carries `cut` and `next`.
const LIST: &str = r#"
local meta = {}
meta.__index = meta
meta.__name = "teapot.flows.list"

local function derive(self, items)
  items.cut = self.cut
  items.next = self.next
  return setmetatable(items, meta)
end

local function need_function(f, what)
  if type(f) ~= "function" then
    error(what .. " needs a function, got " .. type(f), 3)
  end
end

function meta:map(f)
  need_function(f, "flows:map")
  local out, n = {}, 0
  for i = 1, #self do
    local v = f(self[i], i)
    if v ~= nil then n = n + 1; out[n] = v end
  end
  return derive(self, out)
end

function meta:filter(f)
  need_function(f, "flows:filter")
  local out, n = {}, 0
  for i = 1, #self do
    if f(self[i], i) then n = n + 1; out[n] = self[i] end
  end
  return derive(self, out)
end

function meta:each(f)
  need_function(f, "flows:each")
  for i = 1, #self do f(self[i], i) end
  return self
end

return meta
"#;

/// Installs `t.flows` for one state.
///
/// # Errors
///
/// A Lua error while making the functions (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let flows = lua.create_table()?;
    if role == Role::Hook {
        for name in ["list", "get"] {
            let error = api_error(Reason::NotInHook, &format!("t.flows.{name}"));
            flows.set(name, thrower(lua, error)?)?;
        }
    } else {
        let meta: Table = lua.load(LIST).set_name("=teapot.flows.list").eval()?;
        flows.set(
            "list",
            yielding(
                lua,
                "t.flows.list",
                |_, args| list_request(args),
                move |lua, value| list_value(lua, &meta, value),
            )?,
        )?;
        flows.set(
            "get",
            yielding(
                lua,
                "t.flows.get",
                |_, args| get_request(args),
                |lua, value| match value {
                    OpValue::Flow(snapshot) => Ok(Value::UserData(flow_object(lua, *snapshot)?)),
                    _ => Err(mlua::Error::runtime("t.flows.get: unexpected result")),
                },
            )?,
        )?;
    }
    t.set("flows", flows)
}

fn list_request(args: MultiValue) -> mlua::Result<OpRequest> {
    let mut args = args.into_iter();
    let filter = match args.next() {
        None | Some(Value::Nil) => String::new(),
        Some(Value::String(s)) => s
            .to_str()
            .map_err(|_| mlua::Error::runtime("t.flows.list: the filter is not valid UTF-8"))?
            .to_owned(),
        Some(other) => {
            return Err(mlua::Error::runtime(format!(
                "t.flows.list: the filter is a string (or nil for every flow), got {}",
                other.type_name()
            )));
        }
    };
    let mut limit = DEFAULT_LIMIT;
    let mut after = None;
    match args.next() {
        None | Some(Value::Nil) => {}
        Some(Value::Table(options)) => {
            if let Value::Integer(n) = options.get::<Value>("limit")? {
                limit = u32::try_from(n)
                    .ok()
                    .filter(|n| (1..=MAX_LIMIT).contains(n))
                    .ok_or_else(|| {
                        mlua::Error::runtime(format!(
                            "t.flows.list: limit must be 1 to {MAX_LIMIT}, got {n}"
                        ))
                    })?;
            } else if !options.get::<Value>("limit")?.is_nil() {
                return Err(mlua::Error::runtime(format!(
                    "t.flows.list: limit must be an integer from 1 to {MAX_LIMIT}"
                )));
            }
            match options.get::<Value>("after")? {
                Value::Nil => {}
                Value::String(s) => after = Some(s.to_str()?.to_owned()),
                _ => {
                    return Err(mlua::Error::runtime(
                        "t.flows.list: after is the `next` of an earlier list (a string)",
                    ));
                }
            }
        }
        Some(other) => {
            return Err(mlua::Error::runtime(format!(
                "t.flows.list: the options are a table like {{limit = 50}}, got {}",
                other.type_name()
            )));
        }
    }
    Ok(OpRequest::FlowsList {
        filter,
        limit,
        after,
    })
}

fn get_request(args: MultiValue) -> mlua::Result<OpRequest> {
    let id = match args.into_iter().next() {
        Some(Value::Integer(n)) => FlowId::from_rowid(n),
        Some(Value::String(s)) => s
            .to_str()
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(FlowId::from_rowid),
        _ => None,
    };
    id.map(|id| OpRequest::FlowsGet { id }).ok_or_else(|| {
        mlua::Error::runtime("t.flows.get: the id is a flow number, such as 42 (from flow.id)")
    })
}

fn list_value(lua: &Lua, meta: &Table, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Flows { flows, cut, next } = value else {
        return Err(mlua::Error::runtime("t.flows.list: unexpected result"));
    };
    let list = lua.create_table_with_capacity(flows.len(), 2)?;
    for (i, snapshot) in flows.into_iter().enumerate() {
        list.raw_set(i + 1, flow_object(lua, snapshot)?)?;
    }
    list.set("cut", cut)?;
    list.set("next", next)?;
    list.set_metatable(Some(meta.clone()))?;
    Ok(Value::Table(list))
}

#[cfg(test)]
mod tests;
