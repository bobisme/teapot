//! `t.util.<format>.encode/decode` for base64, base64url, hex, url and html:
//! the codecs of `teapot decode|encode` (`teapot_core::codec_text`), not a
//! second implementation. Output is bounded by the same limits (20 MB and an
//! expansion ratio of 100).

use mlua::{Lua, Table};
use teapot_core::codec_text::{self, Format, Limits};

use super::error;

/// The formats `t.util` exposes, with their Lua names.
const FORMATS: [(Format, &str); 5] = [
    (Format::Base64, "base64"),
    (Format::Base64Url, "base64url"),
    (Format::Hex, "hex"),
    (Format::Url, "url"),
    (Format::Html, "html"),
];

pub(super) fn install(lua: &Lua, util: &Table) -> mlua::Result<()> {
    for (format, name) in FORMATS {
        let table = lua.create_table()?;
        let api = format!("t.util.{name}.encode");
        table.set(
            "encode",
            lua.create_function(move |lua, input: mlua::LuaString| {
                let out = codec_text::encode(format, &input.as_bytes(), &Limits::default())
                    .map_err(|e| error(&api, e))?;
                lua.create_string(out)
            })?,
        )?;
        let api = format!("t.util.{name}.decode");
        table.set(
            "decode",
            lua.create_function(move |lua, input: mlua::LuaString| {
                let bytes = input.as_bytes();
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| error(&api, "the input is not valid UTF-8 text"))?;
                let decoded = codec_text::decode(format, text, &Limits::default())
                    .map_err(|e| error(&api, e))?;
                lua.create_string(decoded.output)
            })?,
        )?;
        util.set(name, table)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::test_lua;

    fn call(code: &str) -> (bool, Vec<u8>) {
        let lua = test_lua();
        let (ok, v): (bool, mlua::LuaString) = lua
            .load(format!(
                "local ok, v = pcall(function() {code} end) return ok, tostring(v)"
            ))
            .eval()
            .expect("runs");
        (ok, v.as_bytes().to_vec())
    }

    #[test]
    fn known_values() {
        assert_eq!(
            call(r#"return t.util.base64.encode("hi!")"#),
            (true, b"aGkh".to_vec())
        );
        assert_eq!(
            call(r#"return t.util.base64.decode("aGkh")"#),
            (true, b"hi!".to_vec())
        );
        assert_eq!(
            call(r#"return t.util.base64url.encode("\xfb\xff")"#),
            (true, b"-_8".to_vec())
        );
        assert_eq!(
            call(r#"return t.util.hex.encode("\0\xff")"#),
            (true, b"00ff".to_vec())
        );
        assert_eq!(
            call(r#"return t.util.hex.decode("00FF")"#),
            (true, vec![0, 0xff])
        );
        assert_eq!(
            call(r#"return t.util.url.encode("a b&")"#),
            (true, b"a%20b%26".to_vec())
        );
        assert_eq!(
            call(r#"return t.util.url.decode("%00%ff")"#),
            (true, vec![0, 0xff])
        );
        assert_eq!(
            call(r#"return t.util.html.encode("<a>")"#),
            (true, b"&lt;a&gt;".to_vec())
        );
        assert_eq!(
            call(r#"return t.util.html.decode("&amp;&#65;")"#),
            (true, b"&A".to_vec())
        );
    }

    #[test]
    fn malformed_input_raises_a_catchable_error() {
        for code in [
            r#"return t.util.base64.decode("a$b")"#,
            r#"return t.util.hex.decode("abc")"#,
            r#"return t.util.hex.decode("zz")"#,
            r#"return t.util.html.decode("\xff")"#,
            r#"return t.util.html.encode("\xff")"#,
        ] {
            let (ok, message) = call(code);
            assert!(!ok, "{code}");
            assert!(
                String::from_utf8_lossy(&message).contains("t.util."),
                "{code}: {}",
                String::from_utf8_lossy(&message)
            );
        }
    }

    #[test]
    fn decode_output_is_limited_like_the_cli() {
        // 100 hex digits cannot decode past the ratio, but a base64 of 60 MiB of
        // 'A' passes the 20 MB cap before any byte is produced.
        let (ok, message) =
            call(r#"return t.util.base64.decode(string.rep("A", 30 * 1024 * 1024))"#);
        assert!(!ok);
        assert!(String::from_utf8_lossy(&message).contains("larger than the limit"));
        let (ok, message) =
            call(r#"return t.util.base64.encode(string.rep("A", 15 * 1024 * 1024))"#);
        assert!(ok, "{}", String::from_utf8_lossy(&message));
        let (ok, _) = call(r#"return t.util.hex.encode(string.rep("A", 11 * 1024 * 1024))"#);
        assert!(!ok);
    }

    proptest! {
        #[test]
        fn encode_then_decode_returns_the_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let lua = test_lua();
            let s = lua.create_string(&bytes).expect("string");
            lua.globals().set("input", s).expect("set");
            // url and html encode text, base64 and hex any bytes.
            for name in ["base64", "base64url", "hex", "url"] {
                let got: mlua::LuaString = lua
                    .load(format!("return t.util.{name}.decode(t.util.{name}.encode(input))"))
                    .eval()
                    .expect("round trip");
                prop_assert_eq!(got.as_bytes().to_vec(), bytes.clone(), "{}", name);
            }
        }
    }
}
