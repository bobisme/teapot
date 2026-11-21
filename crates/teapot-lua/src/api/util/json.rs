//! `t.util.json.encode(value)` and `t.util.json.decode(text)`.
//!
//! `decode` yields Lua tables, strings, numbers and booleans; JSON `null`
//! becomes `t.util.json.null` (a sentinel that is not `nil`, so arrays and
//! objects keep their shape). `encode` takes the same, writes compact JSON
//! and refuses cycles, functions and non-UTF-8 strings. Both are bounded:
//! 20 MB of text, and nesting of 128 levels.

use mlua::{Lua, LuaSerdeExt, Table, Value};

use super::{MAX_BYTES, error};

pub(super) fn install(lua: &Lua, util: &Table) -> mlua::Result<()> {
    let table = lua.create_table()?;
    table.set("null", lua.null())?;
    table.set(
        "encode",
        lua.create_function(|lua, value: Value| {
            let api = "t.util.json.encode";
            let json: serde_json::Value = lua.from_value(value).map_err(|e| error(api, e))?;
            let text = serde_json::to_vec(&json).map_err(|e| error(api, e))?;
            if text.len() > MAX_BYTES {
                return Err(error(
                    api,
                    format!("the output is larger than the limit of {MAX_BYTES} bytes"),
                ));
            }
            lua.create_string(text)
        })?,
    )?;
    table.set(
        "decode",
        lua.create_function(|lua, text: mlua::LuaString| {
            let api = "t.util.json.decode";
            let bytes = text.as_bytes();
            if bytes.len() > MAX_BYTES {
                return Err(error(
                    api,
                    format!("the input is larger than the limit of {MAX_BYTES} bytes"),
                ));
            }
            // serde_json stops at 128 levels of nesting, so hostile input cannot
            // exhaust the stack.
            let json: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|e| error(api, e))?;
            lua.to_value(&json)
        })?,
    )?;
    util.set("json", table)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_lua;

    fn run<T: mlua::FromLuaMulti>(code: &str) -> T {
        test_lua().load(code).eval().expect("runs")
    }

    #[test]
    fn decodes_and_encodes() {
        let v: (i64, String, bool, bool) = run(
            r#"local v = t.util.json.decode('{"a":[1,2],"b":"x","c":true,"d":null}')
               return v.a[2], v.b, v.c, v.d == t.util.json.null"#,
        );
        assert_eq!(v, (2, "x".into(), true, true));
        let s: String = run(r#"return t.util.json.encode({1, "two", {x = true}})"#);
        assert_eq!(s, r#"[1,"two",{"x":true}]"#);
        let s: String = run(r"return t.util.json.encode({n = t.util.json.null})");
        assert_eq!(s, r#"{"n":null}"#);
        // Text with escapes and non-ASCII survives.
        let s: String = run(r#"return t.util.json.decode('"a\\u00e9\\n"')"#);
        assert_eq!(s, "a\u{e9}\n");
    }

    #[test]
    fn malformed_input_and_unencodable_values_raise() {
        for code in [
            r#"t.util.json.decode("{")"#,
            r#"t.util.json.decode("")"#,
            r#"t.util.json.decode("\xff")"#,
            r#"t.util.json.decode(string.rep("[", 100000))"#,
            r"t.util.json.encode(function() end)",
            r"local a = {} a.a = a t.util.json.encode(a)",
            r#"t.util.json.encode("\xff\xfe")"#,
        ] {
            let (ok, e): (bool, String) = run(&format!(
                "local ok, e = pcall(function() {code} end) return ok, tostring(e)"
            ));
            assert!(!ok, "{code}");
            assert!(e.contains("t.util.json"), "{code}: {e}");
        }
    }
}
