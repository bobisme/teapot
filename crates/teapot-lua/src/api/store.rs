//! `t.store.get/set/delete/keys`: per-script key/value, the only state the
//! two states share (plan 8; bn-1gbx).
//!
//! Both roles, through [`crate::access::ScriptStore`]; values are
//! JSON-compatible (mlua `serialize`), capped at 64 KiB per value and 1 MiB
//! per script; a cap raises a Lua error naming it
//! ([`crate::access::StoreError`]).
//!
//! # Whose store
//!
//! Each script has its own store, named by the script: the one whose top
//! level, hook or command is running when `t.store` is called
//! ([`current_script`]). At a top level that is the script loading (`t.on`'s
//! collector, both states); in the hook state the script whose hook the
//! dispatcher runs ([`running_hook`], set before each hook function); in the
//! check state the job's script ([`crate::check::current_script`]; `lua eval`
//! is `eval`).
//!
//! # What a read sees
//!
//! The engine keeps every store in memory and a write changes that memory
//! before `t.store.set` returns, from either state. So a hook sees its own
//! write at once, and sees a write the check state made as soon as that
//! `set` returned (and the other way round). The write reaches the project's
//! database later, off the hot path; the engine writes what is left when it
//! stops. Nothing here waits on I/O: a hook may call `t.store` freely.
//!
//! # Values and caps
//!
//! A value is anything JSON can hold: nil (deletes the key), booleans,
//! numbers (not NaN or infinite), UTF-8 strings, and tables of those. A table
//! with only keys 1..n is an array (an empty table is stored as `[]`, the
//! holes of an array as null); a table with any other key needs string keys
//! only. Functions, userdata,
//! coroutines, tables that contain themselves and strings that are not
//! UTF-8 raise. Caps: a key is 1 to [`KEY_MAX`] bytes of text; a value is at
//! most [`VALUE_MAX`] bytes as JSON; a script's store holds at most
//! [`SCRIPT_MAX`] bytes, counting for each key its length, its value's JSON
//! size and [`ENTRY_OVERHEAD`]. A value is measured while it is converted,
//! so an oversized table raises before it is copied whole.
//!
//! In `scripts check`'s state ([`Role::Lint`]) nothing is stored: `get`
//! returns nil and `keys` an empty list; arguments are still checked.
//!
//! Owner: bn-1gbx. Installed from `api/mod.rs` under its slot.

use std::cell::{Cell, RefCell};
use std::fmt;

use mlua::serde::{DeserializeOptions, Deserializer};
use mlua::{Lua, LuaSerdeExt, Table, Value};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value as Json};

use crate::access::{self, EngineAccess, StoreError};
use crate::api::Role;
use crate::api::reference::{ApiEntry, Availability};

/// Most bytes of one key.
pub const KEY_MAX: usize = 256;

/// Most bytes of one value, as JSON.
pub const VALUE_MAX: usize = 64 * 1024;

/// Most bytes of one script's store (see [`entry_size`]).
pub const SCRIPT_MAX: usize = 1024 * 1024;

/// What each key costs besides its length and its value's size, so the
/// number of keys is bounded too (at most 32,768 keys per script).
pub const ENTRY_OVERHEAD: usize = 32;

/// Most levels of nested tables in one value.
pub const DEPTH_MAX: usize = 64;

/// What one key with a value of `value_len` JSON bytes counts against
/// [`SCRIPT_MAX`].
#[must_use]
pub const fn entry_size(key_len: usize, value_len: usize) -> usize {
    key_len + value_len + ENTRY_OVERHEAD
}

/// The reference rows (`api/reference.rs`, slot bn-1gbx).
pub const REFERENCE: [ApiEntry; 4] = [
    ApiEntry {
        name: "t.store.get",
        availability: Availability::Both,
        signature: "t.store.get(key)",
        summary: "This script's value for key (a copy), or nil. Reads memory, never waits: a hook sees its own set at once, and a set from the check state (or from a hook, in a command) as soon as that set returned.",
    },
    ApiEntry {
        name: "t.store.set",
        availability: Availability::Both,
        signature: "t.store.set(key, value)",
        summary: "Stores a JSON-compatible value (nil deletes) for this script, visible at once to both states and kept across scripts reload and engine restarts (written to the project off the hot path). Keys are 1 to 256 bytes of text; a value is at most 64 KiB (65536 bytes) as JSON, a script's store at most 1 MiB (1048576 bytes, each key costing its length + its value's size + 32): past a cap it raises an error naming the cap.",
    },
    ApiEntry {
        name: "t.store.delete",
        availability: Availability::Both,
        signature: "t.store.delete(key)",
        summary: "Removes this script's key; returns true when it was there.",
    },
    ApiEntry {
        name: "t.store.keys",
        availability: Availability::Both,
        signature: "t.store.keys()",
        summary: "This script's keys, sorted, as an array of strings.",
    },
];

/// Installs `t.store` into `t` for a state of `role`.
///
/// # Errors
///
/// A Lua error while making the table (out of memory).
pub fn install(lua: &Lua, t: &Table, role: Role) -> mlua::Result<()> {
    let store = lua.create_table()?;
    store.set(
        "get",
        lua.create_function(move |lua, key: Value| get(lua, role, &key))?,
    )?;
    store.set(
        "set",
        lua.create_function(move |lua, (key, value): (Value, Value)| set(lua, role, &key, value))?,
    )?;
    store.set(
        "delete",
        lua.create_function(move |lua, key: Value| delete(lua, role, &key))?,
    )?;
    store.set("keys", lua.create_function(move |lua, ()| keys(lua, role))?)?;
    t.set("store", store)
}

/// The script whose hook the hook state is running (Lua app data).
struct RunningHook(String);

/// Records that the hook dispatcher is about to run a hook of `script`
/// (called before each hook function, `api/on.rs`).
pub fn running_hook(lua: &Lua, script: &str) {
    let same = lua
        .app_data_ref::<RunningHook>()
        .is_some_and(|r| r.0 == script);
    if !same {
        lua.set_app_data(RunningHook(script.to_owned()));
    }
}

/// The script running now in `lua` (see the module doc), `None` when none
/// is known.
#[must_use]
pub fn current_script(lua: &Lua, role: Role) -> Option<String> {
    if let Some(loading) = crate::api::on::loading(lua) {
        return Some(loading);
    }
    match role {
        Role::Hook => lua.app_data_ref::<RunningHook>().map(|r| r.0.clone()),
        Role::Check => crate::check::current_script(lua),
        Role::Lint => None,
    }
}

/// The engine and the script for a call of `api`; `None` in the lint
/// state, where nothing is stored.
fn engine(lua: &Lua, role: Role, api: &str) -> mlua::Result<Option<(EngineAccess, String)>> {
    if role == Role::Lint {
        return Ok(None);
    }
    let access = access::of(lua)
        .ok_or_else(|| mlua::Error::runtime(format!("{api}: this Lua state has no engine")))?;
    let script = current_script(lua, role).ok_or_else(|| {
        mlua::Error::runtime(format!(
            "{api}: no script is running (call it from a script's top level, a hook or a command)"
        ))
    })?;
    Ok(Some((access, script)))
}

/// Checks a key: 1 to [`KEY_MAX`] bytes, no control characters.
///
/// # Errors
///
/// [`StoreError::BadKey`] saying what is wrong.
pub fn check_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() {
        return Err(StoreError::BadKey("the key is empty".to_owned()));
    }
    if key.len() > KEY_MAX {
        return Err(StoreError::BadKey(format!(
            "the key is {} bytes; a key may be at most {KEY_MAX} bytes",
            key.len()
        )));
    }
    if key.chars().any(char::is_control) {
        return Err(StoreError::BadKey(
            "the key has a control character".to_owned(),
        ));
    }
    Ok(())
}

fn raise(error: &StoreError) -> mlua::Error {
    mlua::Error::runtime(error.to_string())
}

fn key_arg(api: &str, key: &Value) -> mlua::Result<String> {
    let Value::String(s) = key else {
        return Err(mlua::Error::runtime(format!(
            "{api}: the key must be a string, not {}",
            key.type_name()
        )));
    };
    let key = s
        .to_str()
        .map_err(|_| raise(&StoreError::BadKey("the key is not UTF-8 text".to_owned())))?;
    check_key(&key).map_err(|e| raise(&e))?;
    Ok(key.to_owned())
}

fn get(lua: &Lua, role: Role, key: &Value) -> mlua::Result<Value> {
    let key = key_arg("t.store.get", key)?;
    let Some((engine, script)) = engine(lua, role, "t.store.get")? else {
        return Ok(Value::Nil);
    };
    engine
        .store
        .get(&script, &key)
        .map_or(Ok(Value::Nil), |value| lua.to_value(&value))
}

fn set(lua: &Lua, role: Role, key: &Value, value: Value) -> mlua::Result<()> {
    let key = key_arg("t.store.set", key)?;
    if value.is_nil() {
        delete_key(lua, role, &key, "t.store.set")?;
        return Ok(());
    }
    let json = encode(value).map_err(|e| raise(&e))?;
    let Some((engine, script)) = engine(lua, role, "t.store.set")? else {
        return Ok(());
    };
    engine.store.set(&script, &key, json).map_err(|e| raise(&e))
}

fn delete(lua: &Lua, role: Role, key: &Value) -> mlua::Result<bool> {
    let key = key_arg("t.store.delete", key)?;
    delete_key(lua, role, &key, "t.store.delete")
}

fn delete_key(lua: &Lua, role: Role, key: &str, api: &str) -> mlua::Result<bool> {
    let Some((engine, script)) = engine(lua, role, api)? else {
        return Ok(false);
    };
    Ok(engine.store.delete(&script, key))
}

fn keys(lua: &Lua, role: Role) -> mlua::Result<Table> {
    let keys = match engine(lua, role, "t.store.keys")? {
        Some((engine, script)) => engine.store.keys(&script),
        None => Vec::new(),
    };
    let list = lua.create_sequence_from(keys)?;
    list.set_metatable(Some(lua.array_metatable()))?;
    Ok(list)
}

/// Converts a Lua value to JSON for the store, measuring it as it goes: an
/// oversized value fails before it is copied whole.
///
/// # Errors
///
/// [`StoreError::ValueTooLarge`] past [`VALUE_MAX`] bytes of JSON,
/// [`StoreError::NotStorable`] for what JSON cannot hold (module doc).
pub fn encode(value: Value) -> Result<Json, StoreError> {
    let budget = Budget::default();
    let options = DeserializeOptions::new()
        .deny_unsupported_types(true)
        .deny_recursive_tables(true)
        .detect_mixed_tables(true)
        .recursion_limit(DEPTH_MAX);
    let converted = AnyValue(&budget).deserialize(Deserializer::new_with_options(value, options));
    let json = match converted {
        Ok(json) => json,
        Err(e) => {
            return Err(budget.failure.take().unwrap_or_else(|| {
                StoreError::NotStorable(format!("the value cannot be stored as JSON: {e}"))
            }));
        }
    };
    let size = serde_json::to_vec(&json).map_or(usize::MAX, |b| b.len());
    if size > VALUE_MAX {
        return Err(StoreError::ValueTooLarge {
            size,
            cap: VALUE_MAX,
        });
    }
    Ok(json)
}

/// The bytes of JSON counted so far, and why the conversion stopped.
#[derive(Default)]
struct Budget {
    used: Cell<usize>,
    failure: RefCell<Option<StoreError>>,
}

impl Budget {
    /// Counts `n` bytes; fails past [`VALUE_MAX`].
    fn charge<E: de::Error>(&self, n: usize) -> Result<(), E> {
        let used = self.used.get().saturating_add(n);
        self.used.set(used);
        if used > VALUE_MAX {
            return Err(self.fail(StoreError::ValueTooLarge {
                size: used,
                cap: VALUE_MAX,
            }));
        }
        Ok(())
    }

    fn fail<E: de::Error>(&self, error: StoreError) -> E {
        let text = error.to_string();
        self.failure.borrow_mut().get_or_insert(error);
        E::custom(text)
    }

    fn not_storable<E: de::Error>(&self, why: &str) -> E {
        self.fail(StoreError::NotStorable(why.to_owned()))
    }
}

/// Decimal digits of `n` (a JSON number's length, for the budget).
const fn digits(mut n: u64) -> usize {
    let mut d = 1;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

/// Any JSON value, charged to the budget.
struct AnyValue<'a>(&'a Budget);

impl<'de> DeserializeSeed<'de> for AnyValue<'_> {
    type Value = Json;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Json, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for AnyValue<'_> {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON-compatible value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Json, E> {
        self.0.charge(5)?;
        Ok(Json::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Json, E> {
        self.0
            .charge(digits(v.unsigned_abs()) + usize::from(v < 0))?;
        Ok(Json::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Json, E> {
        self.0.charge(digits(v))?;
        Ok(Json::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Json, E> {
        self.0.charge(3)?;
        Number::from_f64(v).map(Json::Number).ok_or_else(|| {
            self.0
                .not_storable("a number that is NaN or infinite cannot be stored as JSON")
        })
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Json, E> {
        self.0.charge(v.len() + 2)?;
        Ok(Json::String(v.to_owned()))
    }

    fn visit_bytes<E: de::Error>(self, _: &[u8]) -> Result<Json, E> {
        Err(self.0.not_storable(
            "a string that is not UTF-8 text cannot be stored as JSON; encode it first (t.util.base64.encode)",
        ))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
        self.0.charge(4)?;
        Ok(Json::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Json, E> {
        self.visit_unit()
    }

    fn visit_some<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Json, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        self.0.charge(2)?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(AnyValue(self.0))? {
            self.0.charge(1)?;
            items.push(item);
        }
        Ok(Json::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        self.0.charge(2)?;
        let mut object = Map::new();
        while let Some(key) = map.next_key_seed(KeyName(self.0))? {
            self.0.charge(key.len() + 4)?;
            let value = map.next_value_seed(AnyValue(self.0))?;
            object.insert(key, value);
        }
        Ok(Json::Object(object))
    }
}

/// A table key: a string, nothing else.
struct KeyName<'a>(&'a Budget);

impl<'de> DeserializeSeed<'de> for KeyName<'_> {
    type Value = String;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl KeyName<'_> {
    fn refuse<E: de::Error>(&self, what: &str) -> E {
        self.0.not_storable(&format!(
            "a table key that is {what} cannot be stored as JSON: use string keys, or keys 1..n for an array"
        ))
    }
}

impl Visitor<'_> for KeyName<'_> {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string key")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
        Ok(v.to_owned())
    }

    fn visit_bytes<E: de::Error>(self, _: &[u8]) -> Result<String, E> {
        Err(self.refuse("not UTF-8 text"))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<String, E> {
        Err(self.refuse("a boolean"))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<String, E> {
        Err(self.refuse("a number"))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<String, E> {
        Err(self.refuse("a number"))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<String, E> {
        Err(self.refuse("a number"))
    }
}

#[cfg(test)]
mod tests;
