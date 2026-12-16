//! `t.util.jwt.parse(token)`: the structure of a JSON Web Token, never its
//! trust. Reuses the codec of `teapot decode` (`codec_text::jwt`), so the
//! two agree on what a token is. Nothing is verified or signed: any party
//! can write any claim. The header and claims are read by the token
//! reader of `token decode`: a key twice, or nesting past 32 levels, raises
//! with `token decode`'s words, never gives the last of two keys (bn-1yzh).
//!
//! `t.util.jwt.find(text, limits)` lists the tokens inside a text: the one
//! recognizer of `codec_text::jwt` (`jwt::find`), so a script finds what
//! the reader would accept or refuse wherever it stands, with no prefix
//! (`eyJ`) assumed: a header with white space before its `{`, padded
//! segments (bn-1u5ys). It reads the text in every view of the one token
//! search (bn-h6veh: as written, then behind percent, base64 and JSON
//! escapes, composed, as `token select`, `flows show` and the record
//! redactor read it), so a token behind an encoding is found too, after
//! the ones written as they are, with `encoded = true` and `start`/`stop`
//! the exact bytes of the text that hold it (a percent or JSON escape whole,
//! base64 by whole groups of four characters; review cr-1ys756). Each entry is the parsed token, or
//! the reader's word for a refused one (`jwt-refused-duplicate-key`,
//! `jwt-refused-too-deep`) and its sentence. A script records the word (a
//! passive check's coverage, a lead), so a refusal is never a clean pass;
//! and it says when a bound left text unread (`cut`: the decoding bounds
//! too).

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
            parsed_table(lua, &parsed)
        })?,
    )?;
    table.set(
        "find",
        lua.create_function(|lua, (text, limits): (mlua::LuaString, Option<Table>)| {
            let limits = find_limits(limits.as_ref())?;
            let found = jwt::find(&text.as_bytes(), &limits);
            let list = lua.create_table()?;
            for c in found.found {
                let entry = lua.create_table()?;
                entry.set("start", c.start + 1)?;
                entry.set("stop", c.end)?;
                entry.set("text", c.text)?;
                entry.set("encoded", c.encoded)?;
                match c.token {
                    Ok(token) => entry.set("token", parsed_table(lua, &token)?)?,
                    Err(refusal) => {
                        entry.set("refused", refusal.reason())?;
                        entry.set("said", refusal.to_string())?;
                    }
                }
                list.push(entry)?;
            }
            Ok((list, found.cut, found.long))
        })?,
    )?;
    util.set("jwt", table)?;
    Ok(())
}

/// The table `parse` returns, and each found token's `token`.
fn parsed_table(lua: &Lua, parsed: &jwt::Jwt) -> mlua::Result<Table> {
    let out = lua.create_table()?;
    out.set("header", lua.to_value(&parsed.header)?)?;
    out.set("payload", lua.to_value(&parsed.payload)?)?;
    out.set("signature_len", parsed.signature_len)?;
    out.set("alg", parsed.alg())?;
    out.set("typ", parsed.typ())?;
    out.set("exp", parsed.exp())?;
    Ok(out)
}

/// `find`'s bounds: `max` tokens listed (default 16, at most 64), `tries`
/// windows read (default 64, at most 1024), `token` bytes of one token
/// (default 4096, at most 65536).
const FIND_BOUNDS: [(&str, usize, usize); 3] =
    [("max", 16, 64), ("tries", 64, 1024), ("token", 4096, 65536)];

fn find_limits(given: Option<&Table>) -> mlua::Result<jwt::FindLimits> {
    let api = "t.util.jwt.find";
    let mut values = [0usize; 3];
    for (value, (name, default, most)) in values.iter_mut().zip(FIND_BOUNDS) {
        let set: Option<i64> = match given {
            Some(t) => t
                .get(name)
                .map_err(|_| error(api, format!("limits.{name} is a whole number")))?,
            None => None,
        };
        *value = match set {
            None => default,
            Some(n) => usize::try_from(n)
                .ok()
                .filter(|&n| (1..=most).contains(&n))
                .ok_or_else(|| error(api, format!("limits.{name} is from 1 to {most}")))?,
        };
    }
    if let Some(t) = given {
        for pair in t.pairs::<mlua::Value, mlua::Value>() {
            let (key, _) = pair?;
            let known = key
                .as_string()
                .and_then(|k| {
                    k.to_str()
                        .ok()
                        .map(|k| FIND_BOUNDS.iter().any(|b| b.0 == &*k))
                })
                .unwrap_or(false);
            if !known {
                return Err(error(api, "limits takes max, tries and token only"));
            }
        }
    }
    let [max_found, max_tries, max_text] = values;
    Ok(jwt::FindLimits {
        max_found,
        max_tries,
        max_text,
    })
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

    /// bn-1u5ys: `find` lists every token inside a text, wherever it
    /// stands and however its header starts: a token's table, or the
    /// reader's word and sentence for a refused one, and says when a bound
    /// left text unread.
    #[test]
    fn find_lists_tokens_and_refusals_with_the_readers_word() {
        let lua = test_lua();
        // The reviewer's tokens (cr-2weoxo): white space before the
        // header's `{`, and padded segments; then a well-formed one.
        let text = format!(
            "{{\"a\":\"IHsiYWxnIjoibm9uZSJ9.eyJzdWIiOiJhbGljZSIsInN1YiI6ImFkbWluIn0.\"}} \
             b=eyJhbGciOiJub25lIn0=.eyJzdWIiOiJhbGljZSIsInN1YiI6ImFkbWluIn0=.&c={TOKEN}"
        );
        lua.globals().set("text", text).expect("set");
        let (n, words, sub, cut, long): (usize, String, String, bool, bool) = lua
            .load(
                "local list, cut, long = t.util.jwt.find(text) \
                 local words = {} \
                 for _, e in ipairs(list) do \
                   words[#words + 1] = (e.refused or 'ok') .. '@' .. e.start .. '-' .. e.stop \
                     .. (e.said and (':' .. e.said) or '') \
                     .. (text:sub(e.start, e.stop) == e.text and '' or '!') \
                 end \
                 return #list, table.concat(words, ' '), list[3].token.payload.sub, cut, long",
            )
            .eval()
            .expect("runs");
        assert_eq!(n, 3);
        assert_eq!(
            words,
            "jwt-refused-duplicate-key@7-67:the token's payload has a duplicate key in an object \
             jwt-refused-duplicate-key@73-134:the token's payload has a duplicate key in an object \
             ok@138-217"
        );
        assert_eq!(sub, "1");
        assert!(!cut && !long);
        let (n, cut, n2, long): (usize, bool, usize, bool) = lua
            .load(
                "local a, cut = t.util.jwt.find(text, { max = 1 }) \
                 local b, _, long = t.util.jwt.find(text, { token = 20 }) \
                 return #a, cut, #b, long",
            )
            .eval()
            .expect("runs");
        assert_eq!((n, cut, n2, long), (1, true, 0, true));
        for bad in [
            "{ max = 0 }",
            "{ tries = 2000 }",
            "{ token = 'x' }",
            "{ other = 1 }",
        ] {
            let (ok, e): (bool, String) = lua
                .load(format!(
                    "local ok, e = pcall(t.util.jwt.find, text, {bad}) return ok, tostring(e)"
                ))
                .eval()
                .expect("runs");
            assert!(!ok && e.contains("t.util.jwt.find"), "{bad}: {e}");
        }
    }

    /// bn-h6veh: `find` reads every view of the one token search: a token
    /// behind base64 or a JSON escape is listed after the ones written as
    /// they are, with `encoded` and the part of the text that holds it.
    #[test]
    fn find_lists_a_token_behind_an_encoding_after_the_others() {
        let blob =
            teapot_core::codec_text::b64::encode(TOKEN.as_bytes(), true, 1 << 10).expect("small");
        // Another signature, so each entry's token is told apart.
        let escaped = format!("{TOKEN}Mg").replace('.', "\\u002e");
        let text = format!(r#"{{"a":"{blob}","b":"{escaped}","c":"{TOKEN}"}}"#);
        let lua = test_lua();
        lua.globals().set("text", text.as_str()).expect("set");
        let (words, cut): (String, bool) = lua
            .load(
                "local list, cut = t.util.jwt.find(text) \
                 local words = {} \
                 for _, e in ipairs(list) do \
                   words[#words + 1] = tostring(e.encoded) .. ':' .. text:sub(e.start, e.stop):sub(1, 6) \
                     .. ':' .. e.token.payload.sub .. ':' .. tostring(e.text == text:sub(e.start, e.stop)) \
                 end \
                 return table.concat(words, ' '), cut",
            )
            .eval()
            .expect("runs");
        assert!(!cut);
        assert_eq!(
            words,
            format!(
                "false:{}:1:true true:{}:1:false true:{}:1:false",
                &TOKEN[..6],
                &escaped[..6],
                &blob[..6]
            )
        );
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
