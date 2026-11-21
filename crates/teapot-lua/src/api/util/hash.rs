//! `t.util.sha1/sha256/md5(data [, raw])` and `t.util.hmac(alg, key, data
//! [, raw])`. The result is lowercase hex (the CLI's hex encoder), or the raw
//! digest bytes when `raw` is true. `alg` is `"sha1"`, `"sha256"` or `"md5"`.
//! These are for testing other people's systems (signatures, cache keys), not
//! for protecting anything.

use hmac::{Hmac, KeyInit, Mac};
use mlua::{Lua, Table};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use teapot_core::codec_text::hex;

use super::{MAX_BYTES, error};

#[derive(Clone, Copy)]
enum Alg {
    Sha1,
    Sha256,
    Md5,
}

impl Alg {
    fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "md5" => Some(Self::Md5),
            _ => None,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Md5 => md5::Md5::digest(data).to_vec(),
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        // HMAC accepts a key of any length, so `new_from_slice` cannot fail.
        fn run<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
            M::new_from_slice(key).map_or_else(
                |_| Vec::new(),
                |mut m| {
                    m.update(data);
                    m.finalize().into_bytes().to_vec()
                },
            )
        }
        match self {
            Self::Sha1 => run::<Hmac<Sha1>>(key, data),
            Self::Sha256 => run::<Hmac<Sha256>>(key, data),
            Self::Md5 => run::<Hmac<md5::Md5>>(key, data),
        }
    }
}

fn out(lua: &Lua, api: &str, digest: &[u8], raw: bool) -> mlua::Result<mlua::LuaString> {
    if raw {
        lua.create_string(digest)
    } else {
        lua.create_string(hex::encode(digest, MAX_BYTES).map_err(|e| error(api, e))?)
    }
}

pub(super) fn install(lua: &Lua, util: &Table) -> mlua::Result<()> {
    for (name, alg) in [
        ("sha1", Alg::Sha1),
        ("sha256", Alg::Sha256),
        ("md5", Alg::Md5),
    ] {
        let api = format!("t.util.{name}");
        util.set(
            name,
            lua.create_function(move |lua, (data, raw): (mlua::LuaString, Option<bool>)| {
                out(
                    lua,
                    &api,
                    &alg.digest(&data.as_bytes()),
                    raw.unwrap_or(false),
                )
            })?,
        )?;
    }
    util.set(
        "hmac",
        lua.create_function(
            |lua, (alg, key, data, raw): (String, mlua::LuaString, mlua::LuaString, Option<bool>)| {
                let api = "t.util.hmac";
                let alg = Alg::parse(&alg).ok_or_else(|| {
                    error(
                        api,
                        format!("unknown algorithm {alg:?} (use \"sha1\", \"sha256\" or \"md5\")"),
                    )
                })?;
                out(
                    lua,
                    api,
                    &alg.hmac(&key.as_bytes(), &data.as_bytes()),
                    raw.unwrap_or(false),
                )
            },
        )?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::test_lua;

    fn s(code: &str) -> String {
        test_lua().load(code).eval::<String>().expect("runs")
    }

    #[test]
    fn known_digests() {
        assert_eq!(
            s(r#"return t.util.md5("")"#),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            s(r#"return t.util.sha1("abc")"#),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            s(r#"return t.util.sha256("abc")"#),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn known_hmacs() {
        // RFC 2202 / RFC 4231 test case 2.
        assert_eq!(
            s(r#"return t.util.hmac("sha256", "Jefe", "what do ya want for nothing?")"#),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            s(r#"return t.util.hmac("SHA1", "Jefe", "what do ya want for nothing?")"#),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(
            s(r#"return t.util.hmac("md5", "Jefe", "what do ya want for nothing?")"#),
            "750c783e6ab0b503eaa86e310a5db738"
        );
    }

    #[test]
    fn binary_input_raw_output_and_long_keys() {
        assert_eq!(
            s(r#"return tostring(#t.util.sha256("\0\xff\0", true))"#),
            "32"
        );
        assert_eq!(
            s(r#"return t.util.hex.encode(t.util.md5("\0\xff", true))"#),
            s(r#"return t.util.md5("\0\xff")"#)
        );
        // A key longer than the block size is hashed first, not an error.
        assert_eq!(
            s(r#"return tostring(#t.util.hmac("sha1", string.rep("k", 1000), "x"))"#),
            "40"
        );
    }

    #[test]
    fn bad_arguments_are_errors() {
        let lua = test_lua();
        let (ok, e): (bool, String) = lua
            .load(r#"local ok, e = pcall(t.util.hmac, "sha512", "k", "d") return ok, tostring(e)"#)
            .eval()
            .expect("runs");
        assert!(!ok);
        assert!(e.contains("unknown algorithm"), "{e}");
        let ok: bool = lua
            .load(r"return (pcall(t.util.sha256, nil))")
            .eval()
            .expect("runs");
        assert!(!ok);
    }
}
