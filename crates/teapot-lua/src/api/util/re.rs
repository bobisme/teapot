//! `t.util.re`: regular expressions on the Rust `regex` crate (bytes mode).
//!
//! Matching is linear in the haystack whatever the pattern (no
//! backtracking), so a script cannot hang the hook thread with a
//! catastrophic pattern such as `(a+)+$`. Compiling is bounded too: a pattern
//! over [`MAX_PATTERN`] bytes, or one that compiles to more than
//! [`SIZE_LIMIT`] bytes of program (`(a{1000}){1000}`), is refused with an
//! error. Haystacks are Lua strings, so any bytes; use `(?-u)` for byte-level
//! classes. Positions are 1-based and inclusive, like `string.find`.
//!
//! - `re.find(pattern, s [, init])` returns `start, stop` or `nil`.
//! - `re.match(pattern, s [, init])` returns a match table or `nil`:
//!   `m[0]` the whole match, `m[1..n]` the groups (`false` for a group that
//!   did not take part), `m.named` a table of named groups, `m.start`,
//!   `m.stop`.
//! - `re.gmatch(pattern, s)` returns an iterator of match tables.
//! - `re.gsub(pattern, s, repl [, max])` returns the new string and the
//!   count. `repl` is a string (`$1`, `${name}`, `$$` for a dollar sign), a
//!   function taking the match table (a string result replaces, `nil` or
//!   `false` keeps the match), or a table indexed by the whole match.

use std::cell::Cell;
use std::rc::Rc;

use mlua::{Function, Lua, Table, Value};
use regex::bytes::{Captures, Regex, RegexBuilder};

use super::{MAX_BYTES, error};

/// Longest pattern text accepted, in bytes.
pub const MAX_PATTERN: usize = 64 * 1024;
/// Largest compiled program, in bytes (the regex crate's default is 10 MiB).
pub const SIZE_LIMIT: usize = 1 << 20;
/// Largest lazy-DFA cache, in bytes.
const DFA_LIMIT: usize = 2 << 20;
/// Deepest nesting of groups in a pattern.
const NEST_LIMIT: u32 = 100;

fn compile(api: &str, pattern: &mlua::LuaString) -> mlua::Result<Regex> {
    let bytes = pattern.as_bytes();
    if bytes.len() > MAX_PATTERN {
        return Err(error(
            api,
            format!(
                "the pattern is {} bytes; the limit is {MAX_PATTERN}",
                bytes.len()
            ),
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        error(
            api,
            "the pattern is not valid UTF-8 (write other bytes as \\xNN under (?-u))",
        )
    })?;
    RegexBuilder::new(text)
        .size_limit(SIZE_LIMIT)
        .dfa_size_limit(DFA_LIMIT)
        .nest_limit(NEST_LIMIT)
        .build()
        .map_err(|e| error(api, e))
}

/// The 0-based offset for a 1-based `init` (negative counts from the end),
/// clamped to the haystack.
fn offset(init: Option<i64>, len: usize) -> usize {
    let len_i = i64::try_from(len).unwrap_or(i64::MAX);
    let start = match init {
        None | Some(0) => 1,
        Some(n) if n < 0 => (len_i + n + 1).max(1),
        Some(n) => n,
    };
    usize::try_from(start - 1).unwrap_or(0).min(len)
}

fn position(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn group(lua: &Lua, m: Option<regex::bytes::Match<'_>>) -> mlua::Result<Value> {
    m.map_or(Ok(Value::Boolean(false)), |m| {
        Ok(Value::String(lua.create_string(m.as_bytes())?))
    })
}

fn match_table(lua: &Lua, re: &Regex, caps: &Captures<'_>) -> mlua::Result<Table> {
    let out = lua.create_table()?;
    for i in 0..caps.len() {
        out.set(i, group(lua, caps.get(i))?)?;
    }
    let named = lua.create_table()?;
    for name in re.capture_names().flatten() {
        named.set(name, group(lua, caps.name(name))?)?;
    }
    out.set("named", named)?;
    if let Some(whole) = caps.get(0) {
        out.set("start", position(whole.start() + 1))?;
        out.set("stop", position(whole.end()))?;
    }
    Ok(out)
}

fn too_large(api: &str) -> mlua::Error {
    error(
        api,
        format!("the result is larger than the limit of {MAX_BYTES} bytes"),
    )
}

pub(super) fn install(lua: &Lua, util: &Table) -> mlua::Result<()> {
    let table = lua.create_table()?;

    table.set(
        "find",
        lua.create_function(
            |_, (pattern, s, init): (mlua::LuaString, mlua::LuaString, Option<i64>)| {
                let re = compile("t.util.re.find", &pattern)?;
                let hay = s.as_bytes();
                let from = offset(init, hay.len());
                Ok(re.find_at(&hay, from).map_or((None, None), |m| {
                    (Some(position(m.start() + 1)), Some(position(m.end())))
                }))
            },
        )?,
    )?;

    table.set(
        "match",
        lua.create_function(
            |lua, (pattern, s, init): (mlua::LuaString, mlua::LuaString, Option<i64>)| {
                let re = compile("t.util.re.match", &pattern)?;
                let hay = s.as_bytes();
                let from = offset(init, hay.len());
                re.captures_at(&hay, from)
                    .map(|caps| match_table(lua, &re, &caps))
                    .transpose()
            },
        )?,
    )?;

    table.set(
        "gmatch",
        lua.create_function(|lua, (pattern, s): (mlua::LuaString, mlua::LuaString)| {
            let re = Rc::new(compile("t.util.re.gmatch", &pattern)?);
            let hay: Rc<[u8]> = Rc::from(&*s.as_bytes());
            let next = Cell::new(0usize);
            lua.create_function_mut(move |lua, ()| {
                let at = next.get();
                if at > hay.len() {
                    return Ok(None);
                }
                let Some(caps) = re.captures_at(&hay, at) else {
                    next.set(hay.len() + 1);
                    return Ok(None);
                };
                let whole = caps.get(0).map_or(at..at, |m| m.range());
                // An empty match advances one byte so the iterator ends.
                next.set(if whole.is_empty() {
                    whole.end + 1
                } else {
                    whole.end
                });
                match_table(lua, &re, &caps).map(Some)
            })
        })?,
    )?;

    table.set(
        "gsub",
        lua.create_function(
            |lua, (pattern, s, repl, max): (mlua::LuaString, mlua::LuaString, Value, Option<i64>)| {
                const API: &str = "t.util.re.gsub";
                let re = compile(API, &pattern)?;
                let hay = s.as_bytes();
                let limit = max.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(0));
                let replacer = Replacer::new(API, repl)?;
                let mut out: Vec<u8> = Vec::with_capacity(hay.len().min(MAX_BYTES));
                let (mut last, mut count) = (0usize, 0usize);
                // The walk of `Regex::replace_all`: an empty match is allowed,
                // but not right where the previous match ended.
                let mut prev_end: Option<usize> = None;
                let mut at = 0usize;
                while count < limit && at <= hay.len() {
                    let Some(caps) = re.captures_at(&hay, at) else {
                        break;
                    };
                    let Some(whole) = caps.get(0) else { break };
                    if whole.is_empty() && prev_end == Some(whole.start()) {
                        at = whole.start() + 1;
                        continue;
                    }
                    out.extend_from_slice(&hay[last..whole.start()]);
                    replacer.write(lua, &re, &caps, &mut out)?;
                    if out.len() > MAX_BYTES {
                        return Err(too_large(API));
                    }
                    last = whole.end();
                    prev_end = Some(whole.end());
                    at = if whole.is_empty() {
                        whole.end() + 1
                    } else {
                        whole.end()
                    };
                    count += 1;
                }
                out.extend_from_slice(&hay[last..]);
                if out.len() > MAX_BYTES {
                    return Err(too_large(API));
                }
                Ok((lua.create_string(out)?, position(count)))
            },
        )?,
    )?;

    util.set("re", table)?;
    Ok(())
}

/// What `gsub` replaces a match with.
enum Replacer {
    Template(Vec<u8>),
    Func(Function),
    Lookup(Table),
}

impl Replacer {
    fn new(api: &str, repl: Value) -> mlua::Result<Self> {
        match repl {
            Value::String(s) => Ok(Self::Template(s.as_bytes().to_vec())),
            Value::Function(f) => Ok(Self::Func(f)),
            Value::Table(t) => Ok(Self::Lookup(t)),
            other => Err(error(
                api,
                format!(
                    "the replacement must be a string, function or table, not {}",
                    other.type_name()
                ),
            )),
        }
    }

    fn write(
        &self,
        lua: &Lua,
        re: &Regex,
        caps: &Captures<'_>,
        out: &mut Vec<u8>,
    ) -> mlua::Result<()> {
        let whole = caps.get(0).map_or(&[][..], |m| m.as_bytes());
        let value = match self {
            Self::Template(t) => {
                caps.expand(t, out);
                return Ok(());
            }
            Self::Func(f) => f.call::<Value>(match_table(lua, re, caps)?)?,
            Self::Lookup(t) => t.get::<Value>(lua.create_string(whole)?)?,
        };
        match value {
            Value::Nil | Value::Boolean(false) => out.extend_from_slice(whole),
            Value::String(s) => out.extend_from_slice(&s.as_bytes()),
            Value::Integer(_) | Value::Number(_) => {
                if let Some(s) = lua.coerce_string(value)? {
                    out.extend_from_slice(&s.as_bytes());
                }
            }
            other => {
                return Err(error(
                    "t.util.re.gsub",
                    format!("the replacement gave {}, not a string", other.type_name()),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::test_lua;

    fn run<T: mlua::FromLuaMulti>(code: &str) -> T {
        test_lua().load(code).eval().expect("runs")
    }

    fn raises(code: &str) -> String {
        let (ok, e): (bool, String) = run(&format!(
            "local ok, e = pcall(function() {code} end) return ok, tostring(e)"
        ));
        assert!(!ok, "{code}");
        e
    }

    #[test]
    fn find_and_match() {
        let (a, b): (i64, i64) = run(r#"return t.util.re.find("b+", "aabbbcc")"#);
        assert_eq!((a, b), (3, 5));
        let none: Option<i64> = run(r#"return (t.util.re.find("z", "abc"))"#);
        assert_eq!(none, None);
        let (whole, one, two, named, start, stop): (String, String, bool, String, i64, i64) = run(
            r#"local m = t.util.re.match("(?P<k>\\w+)=(\\d+)?x", "id=x", 1)
               return m[0], m[1], m[2], m.named.k, m.start, m.stop"#,
        );
        assert_eq!(
            (whole.as_str(), one.as_str(), two, named.as_str()),
            ("id=x", "id", false, "id")
        );
        assert_eq!((start, stop), (1, 4));
        // init is 1-based; negative counts from the end.
        let a: i64 = run(r#"return (t.util.re.find("a", "aXa", 2))"#);
        assert_eq!(a, 3);
        let a: i64 = run(r#"return (t.util.re.find("a", "aXa", -1))"#);
        assert_eq!(a, 3);
    }

    #[test]
    fn binary_haystacks() {
        let n: i64 = run(r#"return (t.util.re.find("(?-u)\\xff\\x00", "ab\xff\x00cd"))"#);
        assert_eq!(n, 3);
        let lua = test_lua();
        let s: mlua::LuaString = lua
            .load(r#"return t.util.re.match("(?-u)[\\x80-\\xff]+", "a\xfe\xffb")[0]"#)
            .eval()
            .expect("runs");
        assert_eq!(&*s.as_bytes(), b"\xfe\xff");
    }

    #[test]
    fn gmatch_walks_every_match_including_empty_ones() {
        let s: String = run(r#"local out = {}
               for m in t.util.re.gmatch("\\d+", "a1b22c333") do out[#out+1] = m[0] end
               return table.concat(out, ",")"#);
        assert_eq!(s, "1,22,333");
        let n: i64 =
            run(r#"local n = 0 for _ in t.util.re.gmatch("x*", "abc") do n = n + 1 end return n"#);
        assert_eq!(n, 4);
    }

    #[test]
    fn gsub_with_string_function_and_table() {
        let (s, n): (String, i64) =
            run(r#"return t.util.re.gsub("(\\w)(\\d)", "a1 b2 c3", "$2$1")"#);
        assert_eq!((s.as_str(), n), ("1a 2b 3c", 3));
        let (s, n): (String, i64) = run(r#"return t.util.re.gsub("\\d", "a1b2c3", "<$0>", 2)"#);
        assert_eq!((s.as_str(), n), ("a<1>b<2>c3", 2));
        let (s, _): (String, i64) = run(
            r#"return t.util.re.gsub("\\d+", "a1b22", function(m) return tostring(m[0] * 2) end)"#,
        );
        assert_eq!(s, "a2b44");
        let (s, _): (String, i64) = run(r#"return t.util.re.gsub("[ab]", "abc", { a = "A" })"#);
        assert_eq!(s, "Abc");
        let (s, n): (String, i64) = run(r#"return t.util.re.gsub("x*", "abc", "-")"#);
        assert_eq!((s.as_str(), n), ("-a-b-c-", 4));
        let lua = test_lua();
        let s: mlua::LuaString = lua
            .load(r#"return (t.util.re.gsub("a", "a\0a", "$$"))"#)
            .eval()
            .expect("runs");
        assert_eq!(&*s.as_bytes(), b"$\0$");
    }

    #[test]
    fn bad_patterns_and_arguments_raise_never_panic() {
        assert!(raises(r#"t.util.re.find("(", "x")"#).contains("t.util.re.find"));
        assert!(raises(r#"t.util.re.find("\xff", "x")"#).contains("not valid UTF-8"));
        assert!(raises(r#"t.util.re.gsub("a", "a", 5)"#).contains("replacement"));
        assert!(
            raises(r#"t.util.re.gsub("a", "a", function() return {} end)"#)
                .contains("not a string")
        );
        assert_ne!(raises(r#"t.util.re.match(nil, "x")"#), "");
    }

    #[test]
    fn an_over_large_pattern_is_refused() {
        let e = raises(r#"t.util.re.find("(a{1000}){1000}", "a")"#);
        assert!(e.contains("t.util.re.find"), "{e}");
        let e = raises(r#"t.util.re.find(string.rep("a", 70000), "a")"#);
        assert!(e.contains("the limit is"), "{e}");
        // Deep nesting is refused as well.
        let e =
            raises(r#"t.util.re.find(string.rep("(", 500) .. "a" .. string.rep(")", 500), "a")"#);
        assert!(e.contains("t.util.re.find"), "{e}");
    }

    #[test]
    fn catastrophic_patterns_run_in_linear_time() {
        // `(a+)+$` on "aaaa...ab" takes exponential time in a backtracking
        // engine; here it is one pass. Proved by completing at all over
        // 100,000 bytes, which a backtracker cannot (a hang is caught by the
        // test runner), not by a clock.
        let n: Option<i64> =
            run(r#"return (t.util.re.find("(a+)+$", string.rep("a", 100000) .. "b"))"#);
        assert_eq!(n, None);
        let n: i64 = run(r#"return (t.util.re.find("(x+x+)+y", string.rep("x", 100000) .. "y"))"#);
        assert_eq!(n, 1);
    }

    #[test]
    fn gsub_output_is_bounded() {
        let e = raises(r#"t.util.re.gsub(".", string.rep("a", 1024 * 1024), string.rep("b", 64))"#);
        assert!(e.contains("larger than the limit"), "{e}");
    }

    proptest! {
        #[test]
        fn find_agrees_with_plain_search(needle in "[a-c]{1,3}", hay in "[a-c]{0,40}") {
            let lua = test_lua();
            lua.globals().set("needle", needle.as_str()).expect("set");
            lua.globals().set("hay", hay.as_str()).expect("set");
            let got: Option<i64> = lua
                .load("return (t.util.re.find(needle, hay))")
                .eval()
                .expect("runs");
            let want = hay.find(&needle).map(|i| i64::try_from(i + 1).expect("small"));
            prop_assert_eq!(got, want);
        }

        #[test]
        fn arbitrary_patterns_never_panic(pattern in proptest::collection::vec(any::<u8>(), 0..40)) {
            let lua = test_lua();
            let p = lua.create_string(&pattern).expect("string");
            lua.globals().set("p", p).expect("set");
            let _ = lua
                .load("return pcall(t.util.re.gsub, p, 'abc\\xff', 'x')")
                .eval::<mlua::MultiValue>()
                .expect("pcall never raises");
        }
    }
}
