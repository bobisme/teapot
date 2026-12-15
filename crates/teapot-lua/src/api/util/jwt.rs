//! `t.util.jwt.parse(token)`: the structure of a JSON Web Token, never its
//! trust. Reuses the codec of `teapot decode` (`codec_text::jwt`), so the
//! two agree on what a token is. Nothing is verified or signed: any party
//! can write any claim. The header and claims are read by the token
//! reader of `token decode`: a key twice, or nesting past 32 levels, raises
//! with `token decode`'s words, never gives the last of two keys (bn-1yzh).

use mlua::{Lua, LuaSerdeExt, Table};
use teapot_core::codec_text::{Limits, jwt};

use super::error;

pub(super) fn install(lua: &Lua, util: &Table) -> mlua::Result<()> {
    let table = lua.create_table()?;
    table.set(
        "parse",
        lua.create_function(|lua, token: mlua::LuaString| {
            let api = "t.util.jwt.parse";
            let bytes = token.as_bytes();
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| error(api, "the token is not valid UTF-8 text"))?;
            let limits = Limits::default();
            let parsed = jwt::parse(text, limits.bound(text.len())).map_err(|e| error(api, e))?;
            let out = lua.create_table()?;
            out.set("header", lua.to_value(&parsed.header)?)?;
            out.set("payload", lua.to_value(&parsed.payload)?)?;
            out.set("signature_len", parsed.signature_len)?;
            out.set("alg", parsed.alg())?;
            out.set("typ", parsed.typ())?;
            out.set("exp", parsed.exp())?;
            Ok(out)
        })?,
    )?;
    util.set("jwt", table)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_lua;

    const TOKEN: &str =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwiZXhwIjoxNzAwMDAwMDAwfQ.c2ln";

    #[test]
    fn parses_structure() {
        let lua = test_lua();
        lua.globals().set("token", TOKEN).expect("set");
        let (alg, sub, exp, len): (String, String, i64, usize) = lua
            .load(
                "local j = t.util.jwt.parse(token) \
                 return j.header.alg, j.payload.sub, j.exp, j.signature_len",
            )
            .eval()
            .expect("runs");
        assert_eq!(
            (alg.as_str(), sub.as_str(), exp, len),
            ("HS256", "1", 1_700_000_000, 3)
        );
    }

    #[test]
    fn malformed_tokens_raise() {
        let lua = test_lua();
        for bad in ["", "a.b", "a.b.c.d", "\\xff.\\xff.\\xff", "bm90.e30.x"] {
            let (ok, e): (bool, String) = lua
                .load(format!(
                    "local ok, e = pcall(t.util.jwt.parse, \"{bad}\") return ok, tostring(e)"
                ))
                .eval()
                .expect("runs");
            assert!(!ok, "{bad}");
            assert!(e.contains("t.util.jwt.parse"), "{e}");
        }
    }

    /// bn-1yzh: a claim twice raises with `token decode`'s words.
    #[test]
    fn a_duplicate_claim_raises() {
        let e = |t: &str| {
            teapot_core::codec_text::b64::encode(t.as_bytes(), true, 1 << 10).expect("small")
        };
        let token = format!(
            "{}.{}.c2ln",
            e(r#"{"alg":"HS256"}"#),
            e(r#"{"sub":"alice","sub":"admin"}"#)
        );
        let lua = test_lua();
        lua.globals().set("token", token).expect("set");
        let (ok, e): (bool, String) = lua
            .load("local ok, e = pcall(t.util.jwt.parse, token) return ok, tostring(e)")
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(
            e.contains("the token's payload has a duplicate key in an object"),
            "{e}"
        );
    }
}
