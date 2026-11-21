//! `t.challenge`: challenge signatures from scripts.
//!
//! `t.challenge.signature{ id, vendor, status, header, body, prefix_bytes }`
//! (plan 8, 9.4; M4): data only, collected while a script's top level runs
//! into its registrations ([`crate::registrations::SignatureReg`]) and
//! compiled by the engine, with the bundled and config signatures, into one
//! matcher (`teapot_engine::challenge::signatures`). No Lua runs per flow.
//!
//! ```lua
//! local t = require("teapot")
//! t.challenge.signature{
//!   id = "acme-wall", vendor = "acme",
//!   status = { 403 },                       -- required with `body`
//!   header = { name = "x-acme", value = "blocked*" },  -- a glob
//!   body = "acme shield",                   -- a regex over the body start
//!   prefix_bytes = 512,                     -- how much body `body` reads
//! }
//! ```
//!
//! # Rules checked at the call (a broken one fails the script's load, at
//! the line of the call; the previous revision of the script keeps running)
//!
//! - Only at a script's top level: from a hook or a command it raises.
//! - At most [`MAX_USER_PER_SOURCE`] (64) signatures per script (64 in the
//!   config, 250 user signatures in all, 256 with the 6 bundled); an id used
//!   twice in a script, or the id of a bundled signature, is refused (a
//!   user signature never replaces or disables a bundled one). A later
//!   script that reuses an earlier script's id fails in the loader, and a
//!   config id in the engine, each naming both places.
//! - [`Signature::check_user`]: id and vendor are 1 to 32 bytes of `a-z`,
//!   `0-9` and `-`; a body pattern needs a `status`; the pattern is at most
//!   1 KiB and compiles within the matcher's size limit; the header name is
//!   a token; `prefix_bytes` is 1 to 16 KiB.
//!
//! Owner: bn-1jao (M4, notes/m4-layout.md).

use std::collections::BTreeSet;

use mlua::{Lua, MultiValue, Table, Value};
use teapot_core::challenge::{
    DEFAULT_PREFIX_BYTES, HeaderMatch, MAX_USER_PER_SOURCE, Signature, is_bundled_id,
};
use teapot_core::filter::error::nearest;

use crate::api::Role;
use crate::api::on::OnError;
use crate::api::reference::{ApiEntry, Availability};
use crate::registrations::SignatureReg;

/// The keys of the options table.
pub const OPTIONS: &[&str] = &["id", "vendor", "status", "header", "body", "prefix_bytes"];

/// The reference row of `t.challenge.signature` (`api/reference.rs`, slot bn-1jao).
pub const REFERENCE: ApiEntry = ApiEntry {
    name: "t.challenge.signature",
    availability: Availability::Both,
    signature: "t.challenge.signature{ id = \"acme-wall\", vendor = \"acme\", status = {403}, header = {name = \"x-acme\", value = \"blocked*\"}, body = \"acme shield\", prefix_bytes = 512 }",
    summary: "Declare a challenge signature at a script's top level (a call from a hook raises): data only, added to the bundled ones and the config's, never replacing one. A response matching it is tagged challenge and challenge:<vendor>. id and vendor are 1 to 32 bytes of a-z, 0-9 and -; at most 64 per script and 64 in the config, 250 user signatures in all (256 with the 6 bundled); an id already used by a bundled signature, the config or another script fails the load. status (a list of codes) is required with body; body is a regex over the first prefix_bytes (1 to 16384, default 2048) of the decoded body, ASCII case-insensitive, linear time, at most 1 KiB; header is {name, value} with a glob value. At least one of header and body. A bad one fails the load with the line and the reason. An untrusted project script is not loaded, so its signatures are not either; removing a script removes its signatures at the reload.",
};

/// The per-state collector (Lua app data).
struct Collector {
    loading: Option<(String, Vec<SignatureReg>)>,
}

/// Installs `t.challenge` into `t`.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn install(lua: &Lua, t: &Table, _role: Role) -> mlua::Result<()> {
    if lua.app_data_ref::<Collector>().is_none() {
        lua.set_app_data(Collector { loading: None });
    }
    let challenge = lua.create_table()?;
    challenge.set(
        "signature",
        lua.create_function(|lua, args: MultiValue| signature(lua, args))?,
    )?;
    t.set("challenge", challenge)
}

/// Starts collecting the signatures of `script`, whose top level runs next.
pub fn begin(lua: &Lua, script: &str) {
    match lua.app_data_mut::<Collector>() {
        Some(mut c) => c.loading = Some((script.to_owned(), Vec::new())),
        None => {
            lua.set_app_data(Collector {
                loading: Some((script.to_owned(), Vec::new())),
            });
        }
    }
}

/// Ends the collection [`begin`] started: the signatures, in call order.
#[must_use]
pub fn finish(lua: &Lua) -> Vec<SignatureReg> {
    lua.app_data_mut::<Collector>()
        .and_then(|mut c| c.loading.take())
        .map_or_else(Vec::new, |(_, sigs)| sigs)
}

/// What `t.challenge.signature` raises outside a script's top level.
const NOT_LOADING: &str = "t.challenge.signature can only be called while a script loads (at its top level), not from a hook or a command";

/// The most status codes read from one table (the range 100 to 599 has 500).
const MAX_STATUS_ENTRIES: usize = 600;

fn signature(lua: &Lua, args: MultiValue) -> mlua::Result<()> {
    // The closure must be generic over the `Debug` lifetime; a method path is not.
    #[allow(
        clippy::redundant_closure_for_method_calls,
        reason = "higher-ranked lifetime"
    )]
    let line = lua
        .inspect_stack(1, |d| d.current_line())
        .flatten()
        .and_then(|l| u32::try_from(l).ok());
    let refuse = |message: String| mlua::Error::external(OnError { message, line });
    let mut args = args.into_iter();
    let Some(Value::Table(options)) = args.next() else {
        return Err(refuse(
            "t.challenge.signature needs one table: t.challenge.signature{ id = \"acme-wall\", vendor = \"acme\", status = {403}, body = \"acme shield\" }".to_owned(),
        ));
    };
    let signature = read(&options).map_err(&refuse)?;
    if is_bundled_id(&signature.id) {
        return Err(refuse(format!(
            "t.challenge.signature: id `{}` is the id of a bundled signature; a script's signature never replaces one, choose another id",
            signature.id
        )));
    }
    // A hook's or command's error has no position of its own: say the line.
    let not_loading = || {
        refuse(line.map_or_else(
            || NOT_LOADING.to_owned(),
            |l| format!("{NOT_LOADING} (the call is at line {l})"),
        ))
    };
    let Some(mut collector) = lua.app_data_mut::<Collector>() else {
        return Err(not_loading());
    };
    let Some((_, loading)) = collector.loading.as_mut() else {
        drop(collector);
        return Err(not_loading());
    };
    if let Some(earlier) = loading.iter().find(|s| s.signature.id == signature.id) {
        let at = earlier
            .line
            .map_or_else(String::new, |l| format!(" at line {l}"));
        drop(collector);
        return Err(refuse(format!(
            "t.challenge.signature: id `{}` is used twice in this script (first{at})",
            signature.id
        )));
    }
    if loading.len() >= MAX_USER_PER_SOURCE {
        drop(collector);
        return Err(refuse(format!(
            "t.challenge.signature: a script may declare at most {MAX_USER_PER_SOURCE} signatures"
        )));
    }
    loading.push(SignatureReg { signature, line });
    drop(collector);
    Ok(())
}

fn unknown_key(key: &str) -> String {
    let hint = nearest(key, OPTIONS.iter().copied())
        .map_or_else(String::new, |n| format!(" Did you mean `{n}`?"));
    format!(
        "t.challenge.signature: unknown key `{}`.{hint} Keys are: {}",
        key.escape_default(),
        OPTIONS.join(", ")
    )
}

fn text(key: &str, value: &Value) -> Result<String, String> {
    match value {
        Value::String(s) => s
            .to_str()
            .map(|s| s.to_string())
            .map_err(|_| format!("t.challenge.signature: `{key}` must be valid UTF-8 text")),
        other => Err(format!(
            "t.challenge.signature: `{key}` must be a string, not {}",
            other.type_name()
        )),
    }
}

fn statuses(value: &Value) -> Result<BTreeSet<u16>, String> {
    let Value::Table(table) = value else {
        return Err(format!(
            "t.challenge.signature: `status` must be a list of codes such as {{403, 503}}, not {}",
            value.type_name()
        ));
    };
    let mut set = BTreeSet::new();
    for (n, item) in table.sequence_values::<Value>().enumerate() {
        if n >= MAX_STATUS_ENTRIES {
            return Err("t.challenge.signature: `status` has too many entries".to_owned());
        }
        let item = item.map_err(|e| e.to_string())?;
        let code = match item {
            Value::Integer(i) => i64::from(i32::try_from(i).unwrap_or(-1)),
            Value::Number(f) if f.fract() == 0.0 && (0.0..1e6).contains(&f) => {
                // Checked integral and in range just above.
                #[allow(clippy::cast_possible_truncation, reason = "range checked above")]
                {
                    f as i64
                }
            }
            other => {
                return Err(format!(
                    "t.challenge.signature: `status` holds codes (whole numbers), not {}",
                    other.type_name()
                ));
            }
        };
        let code = u16::try_from(code)
            .ok()
            .filter(|c| (100..=599).contains(c))
            .ok_or_else(|| {
                format!("t.challenge.signature: status code {code} is outside 100 to 599")
            })?;
        set.insert(code);
    }
    if set.is_empty() {
        return Err("t.challenge.signature: `status` is empty; leave it out to match any status (a body pattern needs one)".to_owned());
    }
    Ok(set)
}

fn header(value: &Value) -> Result<HeaderMatch, String> {
    let Value::Table(table) = value else {
        return Err(format!(
            "t.challenge.signature: `header` must be {{name = \"x-acme\", value = \"blocked*\"}}, not {}",
            value.type_name()
        ));
    };
    let (mut name, mut glob) = (None, None);
    for pair in table.pairs::<Value, Value>() {
        let (key, value) = pair.map_err(|e| e.to_string())?;
        let Value::String(key) = key else {
            return Err(
                "t.challenge.signature: `header` has the keys `name` and `value`".to_owned(),
            );
        };
        match key.to_string_lossy().as_str() {
            "name" => name = Some(text("header.name", &value)?),
            "value" => glob = Some(text("header.value", &value)?),
            other => {
                return Err(format!(
                    "t.challenge.signature: `header` has the keys `name` and `value`, not `{}`",
                    other.escape_default()
                ));
            }
        }
    }
    match (name, glob) {
        (Some(name), Some(value)) => Ok(HeaderMatch { name, value }),
        _ => Err("t.challenge.signature: `header` needs both `name` and `value` (`value = \"*\"` for any value)".to_owned()),
    }
}

/// The signature `options` describes, checked as [`Signature::check_user`]
/// checks it. The error is the message the load fails with.
fn read(options: &Table) -> Result<Signature, String> {
    let mut sig = Signature {
        id: String::new(),
        vendor: String::new(),
        status: None,
        header: None,
        body_prefix: None,
        prefix_bytes: DEFAULT_PREFIX_BYTES,
    };
    let (mut has_id, mut has_vendor) = (false, false);
    for pair in options.pairs::<Value, Value>() {
        let (key, value) = pair.map_err(|e| e.to_string())?;
        let Value::String(key) = key else {
            return Err(format!(
                "t.challenge.signature: keys are names ({}), not {}",
                OPTIONS.join(", "),
                key.type_name()
            ));
        };
        let key = key.to_string_lossy();
        match key.as_str() {
            "id" => {
                sig.id = text("id", &value)?;
                has_id = true;
            }
            "vendor" => {
                sig.vendor = text("vendor", &value)?;
                has_vendor = true;
            }
            "status" => sig.status = Some(statuses(&value)?),
            "header" => sig.header = Some(header(&value)?),
            "body" => sig.body_prefix = Some(text("body", &value)?),
            "prefix_bytes" => {
                sig.prefix_bytes = match value {
                    Value::Integer(i) => usize::try_from(i).unwrap_or(0),
                    other => {
                        return Err(format!(
                            "t.challenge.signature: `prefix_bytes` must be a whole number, not {}",
                            other.type_name()
                        ));
                    }
                };
            }
            other => return Err(unknown_key(other)),
        }
    }
    if !has_id || !has_vendor {
        return Err("t.challenge.signature needs `id` and `vendor`".to_owned());
    }
    sig.check_user()
        .map_err(|e| format!("t.challenge.signature: {e}"))?;
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn run(text: &str) -> Result<Vec<SignatureReg>, String> {
        let lua = Lua::new();
        let t = lua.create_table().expect("t");
        install(&lua, &t, Role::Check).expect("install");
        lua.globals().set("t", t).expect("global");
        begin(&lua, "mine");
        let ran = lua.load(text).set_name("=mine").exec();
        let found = finish(&lua);
        match ran {
            Ok(()) => Ok(found),
            Err(e) => Err(crate::api::on::load_error("mine", &e).to_string()),
        }
    }

    #[test]
    fn a_signature_is_recorded_as_data_with_its_line() {
        let regs = run(
            r#"
t.challenge.signature{ id = "acme-wall", vendor = "acme", status = {403, 503}, body = "acme shield", prefix_bytes = 512 }
t.challenge.signature{ id = "acme-header", vendor = "acme", header = { name = "x-acme", value = "blocked*" } }
"#,
        )
        .expect("loads");
        assert_eq!(regs.len(), 2);
        assert_eq!(regs[0].line, Some(2));
        assert_eq!(regs[0].signature.status, Some([403, 503].into()));
        assert_eq!(regs[0].signature.prefix_bytes, 512);
        assert_eq!(
            regs[1].signature.header.as_ref().map(|h| h.name.as_str()),
            Some("x-acme")
        );
        assert_eq!(regs[1].signature.prefix_bytes, DEFAULT_PREFIX_BYTES);
    }

    #[test]
    fn a_bad_signature_fails_the_load_with_the_line_and_the_reason() {
        for (text, wants) in [
            (
                "t.challenge.signature{ id = \"a\", vendor = \"b\", status = {403}, body = \"(\" }",
                "does not compile",
            ),
            (
                "t.challenge.signature{ id = \"a\", vendor = \"b\", body = \"x\" }",
                "needs `status`",
            ),
            (
                "t.challenge.signature{ id = \"A\", vendor = \"b\", status = {403}, body = \"x\" }",
                "a-z",
            ),
            (
                "t.challenge.signature{ id = \"a\", vendor = \"b\", status = {99}, body = \"x\" }",
                "outside 100 to 599",
            ),
            (
                "t.challenge.signature{ id = \"a\", vendor = \"b\", status = {403}, body = \"x\", prefix_bytes = 99999 }",
                "prefix_bytes",
            ),
            (
                "t.challenge.signature{ id = \"a\", vendor = \"b\", status = {403}, bodyy = \"x\" }",
                "Did you mean `body`",
            ),
            (
                "t.challenge.signature{ id = \"a\", vendor = \"b\", status = {403}, body = \"a{1000}{1000}\" }",
                "does not compile",
            ),
            (
                "t.challenge.signature{ id = \"cloudflare-mitigated\", vendor = \"b\", header = {name = \"x\", value = \"*\"} }",
                "bundled",
            ),
            (
                "t.challenge.signature{ id = \"a\", vendor = \"b\", header = {name = \"x y\", value = \"*\"} }",
                "header name",
            ),
        ] {
            let e = run(&format!("\n{text}")).expect_err(text);
            assert!(e.contains(wants), "{text}: {e}");
            assert!(e.contains(":2"), "the line is named: {e}");
        }
        let e = run("t.challenge.signature{ id = \"a\", vendor = \"b\", status = {403}, body = \"x\" }\nt.challenge.signature{ id = \"a\", vendor = \"c\", status = {403}, body = \"y\" }").expect_err("twice");
        assert!(
            e.contains("used twice") && e.contains("first at line 1"),
            "{e}"
        );
    }

    #[test]
    fn at_most_sixty_four_per_script_and_none_outside_a_load() {
        let many = (0..65).fold(String::new(), |mut text, i| {
            let _ = writeln!(text, "t.challenge.signature{{ id = \"s{i}\", vendor = \"v\", header = {{name = \"x\", value = \"*\"}} }}");
            text
        });
        assert!(run(&many).expect_err("65").contains("at most 64"));
        let first: String = many.lines().take(64).collect::<Vec<_>>().join("\n");
        assert_eq!(run(&first).expect("64").len(), 64);

        let lua = Lua::new();
        let t = lua.create_table().expect("t");
        install(&lua, &t, Role::Hook).expect("install");
        lua.globals().set("t", t).expect("global");
        let e = lua
            .load(r#"t.challenge.signature{ id = "a", vendor = "b", header = {name = "x", value = "*"} }"#)
            .exec()
            .expect_err("not loading");
        assert!(
            e.to_string()
                .contains("only be called while a script loads"),
            "{e}"
        );
    }
}
