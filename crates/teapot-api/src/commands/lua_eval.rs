//! `lua eval '<code>'` (or `-` for stdin): types (plan 7.1, 13, 14; bn-hnd4).
//!
//! Runs the chunk as a job in the running engine's check state and prints
//! its value like a script command's result. Level 2 off a terminal
//! (`--yes`); refused with exit 4 while the policy is locked (`LOCKED` has
//! `lua.eval` since M1). The code is a [`Digested`]: the audit row holds its
//! SHA-256 and byte length, not the text (the code may hold a token), so a
//! run can be matched to what was typed; the result carries the same.
//!
//! Owner: bn-hnd4. Handler: `teapot-engine::commands::lua_eval`.

use std::io::Read;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::{
    ArgHint, Command, CommandError, CommandSpec, Destructive, Digested, Example,
};

/// The dotted name of `lua eval`.
pub const NAME: &str = "lua.eval";

/// The most bytes of code `lua eval` takes, from an argument or standard
/// input (a longer program belongs in a file: `scripts run`).
pub const MAX_CODE_BYTES: usize = 64 * 1024;

/// Arguments of `teapot lua eval`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LuaEvalArgs {
    /// The Lua chunk, or `-` to read it from standard input. At most
    /// 65,536 bytes. Not in the audit log: it holds the SHA-256 and length.
    pub code: Digested,
}

/// What `lua eval` returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvalResult {
    /// What the chunk returned, as JSON (null for nothing; the first value
    /// when it returns several).
    pub result: Value,
    /// Bytes of code that ran.
    pub length: u64,
    /// SHA-256 of the code, lowercase hex.
    pub digest: String,
}

/// `teapot lua eval`.
#[derive(Debug)]
pub struct LuaEval;

impl Command for LuaEval {
    type Args = LuaEvalArgs;
    type Output = EvalResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "lua.eval",
        "Run a Lua chunk once in the running engine and print what it returns",
        "eval",
    )
    .needs_engine("runs the chunk in the Lua state of a running engine")
    .about(
        "Runs the chunk as a job in the engine's check state (the one script \
         commands and `scripts run` use), with `t` available in the chunk as a local \
         (`require(\"teapot\")` gives it too). The chunk may wait on `t.http.send`, \
         `t.flows` and the like; what it sends is originated traffic and meets \
         the scope, the pass and the ceiling like any other. Its return value \
         is the result (JSON; null for nothing). An error in it is exit 1 with \
         the line and message (`eval:1: ...`). Pass `-` to read the chunk \
         from standard input (at most 64 KiB). Level 2: a chunk can do \
         anything a script can, including change the project, so it needs \
         `--yes` when not at a terminal. Refused with exit 4 while the \
         engine's policy is locked, unless the engine was started with \
         `--allow-eval`; then the chunk runs in a Lua state of its own, made \
         for it and dropped after it, with no `io`, `os`, `debug`, `package`, \
         `dofile` or `loadfile`, `load` of text only, and only the reading \
         part of `t` (`t.flows`, `t.scope`, `t.util`), so nothing it does \
         reaches the loaded scripts. Ctrl-C, or a closed connection, cancels the chunk. \
         The run is recorded in the audit log without the code: the row \
         holds its SHA-256 and byte length (the result has them too). The API is in `teapot guide lua-api`. Needs a running engine.",
    )
    .mutating()
    .destructive(Destructive::Confirm)
    .args(&[ArgHint::positional("code").value_name("CODE")])
    .examples(&[
        Example::new(
            "Count the flows in scope",
            "teapot lua eval 'return #t.flows.list(\"in:scope\")' --yes",
        ),
        Example::new(
            "Read the chunk from standard input (pipe it in)",
            "teapot lua eval - --yes --json",
        ),
    ])
    .workflow(&[
        Example::new(
            "Try the idea once",
            "teapot lua eval 'return 1 + 1' --yes --json",
        )
        .output(r#"{"eval":{"result":2,"length":12,"digest":"..."},"advice":[...]}"#),
        Example::new(
            "Keep it: start a script from a template",
            "teapot scripts new --help",
        ),
    ]);
}

/// Replaces a `code` of `-` by standard input, read in the caller's process
/// (a running engine has not the caller's stdin). Called by the CLI before
/// the request is sent.
///
/// # Errors
///
/// Exit 1 when standard input is unreadable, not UTF-8 or over
/// [`MAX_CODE_BYTES`].
pub fn resolve_input(args: &mut Value, stdin: &mut dyn Read) -> Result<(), CommandError> {
    if args.get("code").and_then(Value::as_str) != Some("-") {
        return Ok(());
    }
    let mut bytes = Vec::new();
    stdin
        .take(MAX_CODE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CommandError::system("stdin-unreadable", format!("reading standard input: {e}"))
        })?;
    if bytes.len() > MAX_CODE_BYTES {
        return Err(CommandError::usage(
            "code-too-large",
            format!("the code is longer than {MAX_CODE_BYTES} bytes; put it in a file and use `scripts run`"),
        )
        .with_fix("teapot scripts run ./file.lua"));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| CommandError::usage("stdin-not-text", "standard input is not UTF-8 text"))?;
    if let Some(map) = args.as_object_mut() {
        map.insert("code".to_owned(), Value::String(text));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn dash_reads_stdin_and_other_text_is_left_alone() {
        let mut args = json!({"code": "-"});
        resolve_input(&mut args, &mut &b"return 1"[..]).expect("read");
        assert_eq!(args["code"], "return 1");
        let mut args = json!({"code": "return 2"});
        resolve_input(&mut args, &mut &b"ignored"[..]).expect("left");
        assert_eq!(args["code"], "return 2");
    }

    #[test]
    fn stdin_is_bounded_and_must_be_text() {
        let big = vec![b'a'; MAX_CODE_BYTES + 1];
        let mut args = json!({"code": "-"});
        let err = resolve_input(&mut args, &mut &big[..]).expect_err("too large");
        assert!(err.message().contains("longer than"), "{}", err.message());
        let mut args = json!({"code": "-"});
        assert!(resolve_input(&mut args, &mut &[0xff, 0xfe][..]).is_err());
    }
}
