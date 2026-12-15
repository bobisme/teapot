//! `t.util`: encoders and decoders, hashing, JWT parsing, regular
//! expressions, JSON (plan 8.2; bn-4z0j).
//!
//! base64/base64url/hex/url/html encode and decode reuse the M2 codecs in
//! `teapot_core::codec_text`; `sha1`, `sha256`, `md5`, `hmac`; `jwt.parse`, `jwt.find`
//! (structure only, no trust); `re.match/find/gmatch/gsub` on the Rust
//! `regex` crate with a size limit; `json.encode/decode`. Decoded output is
//! size-limited like the CLI's. Malformed input gives an error value, never
//! a panic. HTML query by CSS selector is M5 (lead decision).
//!
//! Owner: bn-4z0j (this directory; add private submodules here). Installed
//! from `api/mod.rs` under its slot.

mod codec;
mod hash;
mod json;
mod jwt;
mod re;

use mlua::{Lua, Table};

/// Largest input `t.util` takes for the functions that read a whole value
/// (JSON, regex haystack, replacement output): the CLI's output cap.
pub const MAX_BYTES: usize = teapot_core::codec_text::MAX_OUTPUT;

/// Builds `t.util` (plan 8.2): `base64`, `base64url`, `hex`, `url`, `html`
/// (each with `encode` and `decode`), `sha1`, `sha256`, `md5`, `hmac`,
/// `jwt.parse`, `jwt.find`, `re`, `json`.
///
/// Every function takes and returns Lua strings as exact bytes and raises a
/// catchable Lua error with a clear message on bad input; none panics.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn install(lua: &Lua, t: &Table) -> mlua::Result<()> {
    let util = lua.create_table()?;
    codec::install(lua, &util)?;
    hash::install(lua, &util)?;
    jwt::install(lua, &util)?;
    re::install(lua, &util)?;
    json::install(lua, &util)?;
    t.set("util", util)?;
    Ok(())
}

/// A Lua error naming the API that failed.
pub(crate) fn error(api: &str, message: impl std::fmt::Display) -> mlua::Error {
    mlua::Error::runtime(format!("{api}: {message}"))
}

#[cfg(test)]
pub(crate) fn test_lua() -> Lua {
    let lua = Lua::new();
    let t = lua.create_table().expect("table");
    install(&lua, &t).expect("install");
    lua.globals().set("t", t).expect("global");
    lua
}
