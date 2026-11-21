//! `t.store`, `t.log` and `t.scope` on the Lua side, against in-memory
//! fakes of the engine's services (the engine's own are tested in
//! `teapot-engine`, `lua/access.rs` and `tests/lab/lua_store.rs`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::json;

use super::*;
use crate::access::{LogLevel, ScopeView, ScriptLog, ScriptStore};
use crate::api::on;

#[derive(Default)]
struct Fake {
    values: Mutex<BTreeMap<(String, String), Json>>,
    lines: Mutex<Vec<(String, LogLevel, Vec<u8>)>>,
}

impl ScriptStore for Fake {
    fn get(&self, script: &str, key: &str) -> Option<Json> {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(script.to_owned(), key.to_owned()))
            .cloned()
    }
    fn set(&self, script: &str, key: &str, value: Json) -> Result<(), StoreError> {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((script.to_owned(), key.to_owned()), value);
        Ok(())
    }
    fn delete(&self, script: &str, key: &str) -> bool {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(script.to_owned(), key.to_owned()))
            .is_some()
    }
    fn keys(&self, script: &str) -> Vec<String> {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .filter(|(s, _)| s == script)
            .map(|(_, k)| k.clone())
            .collect()
    }
}

impl ScopeView for Fake {
    fn contains(&self, url_or_host: &str) -> bool {
        url_or_host.contains("in.example")
    }
    fn list(&self) -> Vec<String> {
        vec!["in.example (with subdomains)".to_owned()]
    }
}

impl ScriptLog for Fake {
    fn log(&self, script: &str, level: LogLevel, message: &[u8]) {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((script.to_owned(), level, message.to_vec()));
    }
}

fn state(role: Role, fake: &Arc<Fake>) -> Lua {
    let lua = Lua::new();
    let t = crate::api::module(&lua, role).expect("module");
    lua.globals().set("t", t).expect("t");
    access::attach(
        &lua,
        EngineAccess {
            store: Arc::clone(fake) as Arc<dyn ScriptStore>,
            scope: Arc::clone(fake) as Arc<dyn ScopeView>,
            log: Arc::clone(fake) as Arc<dyn ScriptLog>,
            sessions: None,
        },
    );
    lua
}

/// Runs `chunk` as the top level of `script`.
fn top_level<R: mlua::FromLuaMulti>(lua: &Lua, script: &str, chunk: &str) -> mlua::Result<R> {
    on::begin(lua, script);
    let result = lua.load(chunk).eval();
    let _ = on::finish(lua);
    result
}

fn error_of(lua: &Lua, script: &str, chunk: &str) -> String {
    let (ok, message): (bool, String) = top_level(
        lua,
        script,
        &format!("local ok, e = pcall(function() {chunk} end) return ok, tostring(e)"),
    )
    .expect("runs");
    assert!(!ok, "{chunk} did not raise");
    message
}

#[test]
fn values_round_trip_and_stores_are_per_script() {
    let fake = Arc::new(Fake::default());
    let lua = state(Role::Hook, &fake);
    top_level::<()>(
        &lua,
        "a",
        r#"t.store.set("n", 42)
           t.store.set("doc", { name = "x", list = { 1, 2.5, "three", true }, empty = {},
                                null = t.util.json.null, nested = { deep = { er = 1 } } })
           t.store.set("arr", t.util.json.decode("[]"))"#,
    )
    .expect("set");
    assert_eq!(fake.get("a", "n"), Some(json!(42)));
    assert_eq!(
        fake.get("a", "doc"),
        Some(
            json!({"name": "x", "list": [1, 2.5, "three", true], "empty": [],
                    "null": null, "nested": {"deep": {"er": 1}}})
        )
    );
    assert_eq!(fake.get("a", "arr"), Some(json!([])));
    let (n, three, null, arr, missing): (i64, String, bool, String, bool) = top_level(
        &lua,
        "a",
        r#"local d = t.store.get("doc")
           return t.store.get("n"), d.list[3], d.null == t.util.json.null,
                  t.util.json.encode(t.store.get("arr")), t.store.get("nope") == nil"#,
    )
    .expect("get");
    assert_eq!(
        (n, three.as_str(), null, arr.as_str(), missing),
        (42, "three", true, "[]", true)
    );
    // Another script sees none of it.
    let (n, keys): (Value, i64) =
        top_level(&lua, "b", r#"return t.store.get("n"), #t.store.keys()"#).expect("b");
    assert!(n.is_nil());
    assert_eq!(keys, 0);
    let keys: Vec<String> = top_level(&lua, "a", "return t.store.keys()").expect("keys");
    assert_eq!(keys, ["arr", "doc", "n"]);
    let (was, again, after): (bool, bool, bool) = top_level(
        &lua,
        "a",
        r#"local was = t.store.delete("n")
           local again = t.store.delete("n")
           t.store.set("doc", nil)
           return was, again, t.store.get("doc") == nil"#,
    )
    .expect("delete");
    assert_eq!((was, again, after), (true, false, true));
}

#[test]
fn the_two_states_share_the_store_through_the_engine() {
    // Two states with no globals in common: what one sets, the other reads.
    let fake = Arc::new(Fake::default());
    let hook = state(Role::Hook, &fake);
    let check = state(Role::Check, &fake);
    running_hook(&hook, "s");
    hook.load(r#"t.store.set("seen", "/login")"#)
        .exec()
        .expect("hook set");
    let seen: String = top_level(&check, "s", r#"return t.store.get("seen")"#).expect("read");
    assert_eq!(seen, "/login");
    top_level::<()>(&check, "s", r#"t.store.set("token", "abc")"#).expect("check set");
    let token: String = hook
        .load(r#"return t.store.get("token")"#)
        .eval()
        .expect("hook read");
    assert_eq!(token, "abc");
}

#[test]
fn the_caps_and_bad_values_raise_errors_naming_them() {
    let fake = Arc::new(Fake::default());
    let lua = state(Role::Check, &fake);
    let big = error_of(&lua, "a", r#"t.store.set("k", string.rep("x", 70000))"#);
    assert!(big.contains("65536 bytes"), "{big}");
    // A huge table is refused while it is measured, not after.
    let huge = error_of(
        &lua,
        "a",
        r#"local t2 = {} for i = 1, 100000 do t2[i] = "abcdefgh" end t.store.set("k", t2)"#,
    );
    assert!(huge.contains("at most 65536 bytes"), "{huge}");
    // Exactly at the cap is fine.
    top_level::<()>(&lua, "a", r#"t.store.set("k", string.rep("x", 65534))"#).expect("at the cap");
    let key = error_of(
        &lua,
        "a",
        &format!(r#"t.store.set("{}", 1)"#, "k".repeat(257)),
    );
    assert!(key.contains("at most 256 bytes"), "{key}");
    let empty = error_of(&lua, "a", r#"t.store.get("")"#);
    assert!(empty.contains("the key is empty"), "{empty}");
    let number_key = error_of(&lua, "a", "t.store.get(1)");
    assert!(number_key.contains("must be a string"), "{number_key}");
    for (chunk, why) in [
        ("t.store.set('k', function() end)", "function"),
        ("local c = {} c.c = c t.store.set('k', c)", "recursive"),
        ("t.store.set('k', 0/0)", "NaN"),
        ("t.store.set('k', '\\xff\\xfe')", "not UTF-8"),
        (
            "t.store.set('k', { 1, 2, x = 3 })",
            "table key that is a number",
        ),
        ("t.store.set('k', { [true] = 1 })", "a boolean"),
    ] {
        let message = error_of(&lua, "a", chunk);
        assert!(message.contains(why), "{chunk}: {message}");
        assert!(message.contains("t.store:"), "{chunk}: {message}");
    }
    // An array with holes keeps its length: the holes are null.
    top_level::<()>(&lua, "a", "t.store.set('sparse', { [1] = 'a', [3] = 'b' })").expect("sparse");
    assert_eq!(fake.get("a", "sparse"), Some(json!(["a", null, "b"])));
    let mut deep = String::from("1");
    for _ in 0..100 {
        deep = format!("{{{deep}}}");
    }
    let deep = error_of(&lua, "a", &format!("t.store.set('k', {deep})"));
    assert!(deep.contains("t.store:"), "{deep}");
    assert_eq!(fake.get("a", "k"), Some(json!("x".repeat(65534))));
}

#[test]
fn the_script_is_the_one_running() {
    let fake = Arc::new(Fake::default());
    let hook = state(Role::Hook, &fake);
    // At a top level: the script loading; in a hook: the hook's script.
    top_level::<()>(&hook, "loader", "t.store.set('k', 1) t.log.info('hi')").expect("top");
    running_hook(&hook, "hooked");
    hook.load("t.store.set('k', 2) t.log.warn('there', 3)")
        .exec()
        .expect("hook");
    assert_eq!(fake.get("loader", "k"), Some(json!(1)));
    assert_eq!(fake.get("hooked", "k"), Some(json!(2)));
    let lines = fake
        .lines
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(
        lines,
        [
            ("loader".to_owned(), LogLevel::Info, b"hi".to_vec()),
            ("hooked".to_owned(), LogLevel::Warn, b"there 3".to_vec()),
        ]
    );
    // In the check state outside a job and a load, there is no script.
    let check = state(Role::Check, &fake);
    let message = check
        .load("t.store.get('k')")
        .exec()
        .expect_err("no script")
        .to_string();
    assert!(message.contains("no script is running"), "{message}");
}

#[test]
fn scope_reads_the_engines_view() {
    let fake = Arc::new(Fake::default());
    let lua = state(Role::Hook, &fake);
    let (yes, no, list): (bool, bool, Vec<String>) = lua
        .load(
            r#"return t.scope.contains("https://in.example/x"), t.scope.contains("out.example"),
                      t.scope.list()"#,
        )
        .eval()
        .expect("scope");
    assert!(yes);
    assert!(!no);
    assert_eq!(list, ["in.example (with subdomains)"]);
    let message = lua
        .load("t.scope.contains(1)")
        .exec()
        .expect_err("not a string")
        .to_string();
    assert!(message.contains("give a URL or a host"), "{message}");
    // Read-only: there is nothing to change it with.
    let (add, set): (bool, bool) = lua
        .load("return t.scope.add == nil, t.scope.set == nil")
        .eval()
        .expect("fields");
    assert!(add && set);
}

#[test]
fn the_lint_state_stores_and_logs_nothing() {
    let fake = Arc::new(Fake::default());
    let lua = state(Role::Lint, &fake);
    let (got, keys, scoped): (Value, i64, bool) = top_level(
        &lua,
        "a",
        r#"t.store.set("k", 1) t.log.info("x")
           return t.store.get("k"), #t.store.keys(), t.scope.contains("in.example")"#,
    )
    .expect("lint");
    assert!(got.is_nil());
    assert_eq!(keys, 0);
    assert!(!scoped);
    assert!(
        fake.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
    assert!(
        fake.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
    // Arguments are still checked.
    let message = error_of(&lua, "a", "t.store.set('k', function() end)");
    assert!(message.contains("function"), "{message}");
}

#[test]
fn every_installed_field_has_a_reference_row() {
    for name in [
        "t.store.get",
        "t.store.set",
        "t.store.delete",
        "t.store.keys",
        "t.log.debug",
        "t.log.info",
        "t.log.warn",
        "t.log.error",
        "t.scope.contains",
        "t.scope.list",
    ] {
        let entry = crate::api::reference::entry(name).expect(name);
        assert_eq!(entry.availability, Availability::Both);
    }
}
