//! `decode` and `encode` (plan 3.2, 7.1, 7.2).
//!
//! Types and the handler, written once for every context like `guide` (it reads
//! no project), over `teapot_core::codec_text`.
//!
//! Owner: bn-3g0.
//!
//! The handlers take the text itself. `-` (standard input) and `@file` are the
//! command line's convenience and are resolved by the CLI before the call is
//! sent ([`resolve_input`]), because a running engine has neither the user's
//! standard input nor their working directory.

use std::fmt::Write as _;
use std::future::{Future, ready};
use std::io::Read;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use teapot_core::codec_text::detect::{self, Stop};
use teapot_core::codec_text::{self, CodecError, Format, Kind, Limits};

use crate::registry::{
    Advice, AdviceLevel, ArgHint, Command, CommandError, CommandSpec, Example, Handler, Reply,
};

/// The dotted name of `decode`.
pub const DECODE: &str = "decode";
/// The dotted name of `encode`.
pub const ENCODE: &str = "encode";

/// Reasons the two commands fail with (kebab-case, stable).
pub mod reasons {
    /// The input is not valid in the format asked for.
    pub const UNDECODABLE: &str = "undecodable";
    /// A JWT whose header or claims are nested too deep: the reason `token
    /// decode` gives (bn-1u5ys).
    pub use super::super::token::reasons::BAD_TOKEN;
    /// A JWT whose header or claims have a key twice: the reason `token
    /// decode` gives (bn-1yzh).
    pub use super::super::token::reasons::DUPLICATE_KEY;
    /// The output would pass the 20 MB limit.
    pub const OUTPUT_TOO_LARGE: &str = "output-too-large";
    /// The format cannot do this (a JWT is never made here).
    pub const NOT_SUPPORTED: &str = "not-supported";
    /// Input from `-` or `@file` is not UTF-8 text.
    pub const INPUT_NOT_UTF8: &str = "input-not-utf8";
    /// Input from `-` or `@file` is longer than 20 MB.
    pub const INPUT_TOO_LARGE: &str = "input-too-large";
    /// `@file` cannot be read.
    pub const INPUT_UNREADABLE: &str = "input-unreadable";
}

/// A format `decode --as` and `encode --as` take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CodecFormat {
    /// Base64, standard alphabet, padded. Decoding takes either alphabet,
    /// padded or not.
    #[serde(rename = "base64")]
    Base64,
    /// Base64, URL-safe alphabet; encoded without padding, as JWTs are.
    #[serde(rename = "base64url")]
    Base64Url,
    /// URL percent-encoding.
    #[serde(rename = "url")]
    Url,
    /// Hexadecimal.
    #[serde(rename = "hex")]
    Hex,
    /// HTML entities (the five markup characters when encoding).
    #[serde(rename = "html")]
    Html,
    /// JSON Web Token. Decode only: shows the header, payload, `alg` and
    /// expiry without verifying anything.
    #[serde(rename = "jwt")]
    Jwt,
}

impl From<CodecFormat> for Format {
    fn from(f: CodecFormat) -> Self {
        match f {
            CodecFormat::Base64 => Self::Base64,
            CodecFormat::Base64Url => Self::Base64Url,
            CodecFormat::Url => Self::Url,
            CodecFormat::Hex => Self::Hex,
            CodecFormat::Html => Self::Html,
            CodecFormat::Jwt => Self::Jwt,
        }
    }
}

/// Arguments of `teapot decode`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DecodeArgs {
    /// The text to decode; `-` reads standard input, `@FILE` reads a file (one
    /// trailing newline is dropped), `@@` starts literal text that begins
    /// with `@`.
    pub text: String,
    /// Decode as this format only: `base64`, `base64url`, `url`, `hex`,
    /// `html` or `jwt`. Without it, every format is tried and the plausible
    /// decodings are listed, most likely first.
    #[serde(rename = "as", default)]
    pub format: Option<CodecFormat>,
}

/// Arguments of `teapot encode`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EncodeArgs {
    /// The text to encode; `-` reads standard input, `@FILE` reads a file (one
    /// trailing newline is dropped), `@@` starts literal text that begins
    /// with `@`.
    pub text: String,
    /// The format: `base64`, `base64url`, `url`, `hex` or `html`. A JWT is not
    /// made here.
    #[serde(rename = "as")]
    pub format: CodecFormat,
}

/// The unverified claims of a decoded token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JwtSummary {
    /// The `alg` header, if any. Nothing was verified: any party can write it.
    pub alg: Option<String>,
    /// The `typ` header, if any.
    pub typ: Option<String>,
    /// The `exp` claim, seconds since the epoch.
    pub exp: Option<i64>,
    /// `exp` as a UTC date and time.
    pub expires_at: Option<String>,
    /// The `iat` claim as a UTC date and time.
    pub issued_at: Option<String>,
    /// The `nbf` claim as a UTC date and time.
    pub not_before: Option<String>,
    /// Size of the signature in bytes (0: none).
    pub signature_bytes: usize,
    /// Always false: this command never checks a signature.
    pub verified: bool,
}

/// One way to read the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Decoding {
    /// Rank, 1 for the most likely.
    pub id: u32,
    /// The formats peeled off, outermost first, joined by `>`: `base64>url`.
    pub format: String,
    /// The same as a list.
    pub chain: Vec<String>,
    /// How likely this reading is, 0 to 100. 100 when `--as` was given.
    pub confidence: u8,
    /// `json`, `text` or `binary`.
    pub kind: String,
    /// Size of the decoded data in bytes.
    pub bytes: usize,
    /// The decoded data. Bytes that are not UTF-8 are written `\xNN`, so a
    /// binary result is a preview; `hex` holds it exactly.
    pub output: String,
    /// The decoded data as hex, for binary results only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    /// The token's header and claims, when the last layer is a JWT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<JwtSummary>,
    /// `depth-limit` or `size-limit` when a limit ended the chain early:
    /// the output is not fully decoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

/// The result of `teapot encode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Encoded {
    /// The format.
    pub format: String,
    /// Size of the input in bytes.
    pub bytes_in: usize,
    /// Size of the output in bytes.
    pub bytes_out: usize,
    /// The encoded text.
    pub output: String,
}

const EXAMPLE_JSON: &str = r#"{"decoded":[{"id":1,"format":"base64","chain":["base64"],"confidence":95,"kind":"json","bytes":13,"output":"{\"a\":[1,2,3]}"}],"advice":[]}"#;

/// `teapot decode`.
#[derive(Debug)]
pub struct Decode;

impl Command for Decode {
    type Args = DecodeArgs;
    type Output = Vec<Decoding>;
    const SPEC: CommandSpec = CommandSpec::new(
        DECODE,
        "Decode text, detecting the encoding unless told",
        "decoded",
    )
    .about(
        "Decodes base64 (standard or URL-safe, padded or not), URL percent-encoding, hex, \
         HTML entities and JWTs. Without --as it tries every format and lists the plausible \
         readings, most likely first, each with a confidence from 0 to 100; a reading is \
         followed through up to three nested layers (base64 of base64 of JSON). Output is \
         limited to 20 MB and 100 times the input; a result cut short by a limit says so in \
         `stopped`. A JWT is shown, never verified; one whose header or claims have a key \
         twice, or nest too deep, is refused as `token decode` refuses it (`duplicate-key`, \
         `bad-token`), and no value of it is shown; without --as such a token in any layer \
         (base64 of a JWT) is said in a warning (`jwt-refused-duplicate-key`). Bytes that \
         are not UTF-8 are written \
         `\\xNN` (and given exactly as `hex` in JSON); other control characters are escaped at \
         a terminal unless --raw. The text may be `-` for standard input or `@FILE`. Read-only; \
         works with no engine running.",
    )
    .args(&[ArgHint::positional("text").value_name("TEXT|-|@FILE")])
    .columns(&["id", "format", "confidence", "kind", "output"])
    .examples(&[
        Example::new(
            "Detect the encoding",
            "teapot decode eyJ1c2VyIjoiYWxpY2UifQ==",
        ),
        Example::new(
            "A token's header and claims",
            "teapot decode eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3MDAwMDAwMDB9.c2ln --as jwt",
        ),
        Example::new(
            "Force one format, as JSON",
            "teapot decode 'a%20b' --as url --json",
        ),
    ])
    .workflow(&[
        Example::new(
            "Decode an unknown value",
            "teapot decode eyJhIjpbMSwyLDNdfQ== --json",
        )
        .output(EXAMPLE_JSON),
        Example::new(
            "Encode a changed value again",
            "teapot encode '{\"a\":2}' --as base64",
        ),
    ]);
}

/// `teapot encode`.
#[derive(Debug)]
pub struct Encode;

impl Command for Encode {
    type Args = EncodeArgs;
    type Output = Encoded;
    const SPEC: CommandSpec = CommandSpec::new(
        ENCODE,
        "Encode text as base64, URL, hex or HTML",
        "encoded",
    )
    .about(
        "Encodes with --as base64 (standard, padded), base64url (URL-safe, unpadded), url (every \
         byte but A-Z a-z 0-9 - . _ ~ is escaped), hex (lowercase) or html (& < > \" ' are \
         escaped). Output is limited to 20 MB. A JWT is not made here: signing is the token \
         workbench's job (1.1). Text output prints the result alone. The text may be `-` for \
         standard input or `@FILE`. Read-only; works with no engine running.",
    )
    .args(&[ArgHint::positional("text").value_name("TEXT|-|@FILE")])
    .document("output")
    .examples(&[
        Example::new("Base64", "teapot encode 'user:secret' --as base64"),
        Example::new("A query value", "teapot encode 'a b&c' --as url"),
        Example::new("Markup characters", "teapot encode '<b>x</b>' --as html"),
    ])
    .workflow(&[
        Example::new("Decode", "teapot decode dXNlcjpzZWNyZXQ= --json"),
        Example::new("Encode the edited value", "teapot encode 'admin:secret' --as base64 --json")
            .output(r#"{"encoded":{"format":"base64","bytes_in":12,"bytes_out":16,"output":"YWRtaW46c2VjcmV0"},"advice":[]}"#),
    ]);
}

fn failure(error: &CodecError) -> CommandError {
    match error {
        CodecError::Invalid { .. } => CommandError::usage(reasons::UNDECODABLE, error.to_string())
            .with_fix("teapot decode <text>  (without --as, to detect the format)"),
        CodecError::TooLarge { .. } => {
            CommandError::usage(reasons::OUTPUT_TOO_LARGE, error.to_string())
        }
        CodecError::Unsupported { .. } => {
            CommandError::usage(reasons::NOT_SUPPORTED, error.to_string())
                .with_fix("teapot decode <token> --as jwt")
        }
        // bn-1yzh: the refusal `token decode` makes, in its words and with
        // its reason for a key twice.
        CodecError::Refused(refusal) => {
            CommandError::usage(refused_reason(*refusal), error.to_string())
                .with_fix("teapot guide tokens")
        }
    }
}

/// The reason for a JWT the shared token reader refuses: the one `token
/// decode` gives (`duplicate-key` for a key twice, `bad-token` for nesting
/// too deep; bn-1u5ys).
const fn refused_reason(refusal: codec_text::jwt::Refusal) -> &'static str {
    super::token::reasons::of_json(refusal.error)
}

/// `\xNN` for each byte that is not UTF-8; valid text as it is.
fn preview(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

fn jwt_summary(t: &codec_text::jwt::Jwt) -> JwtSummary {
    JwtSummary {
        alg: t.alg().map(str::to_owned),
        typ: t.typ().map(str::to_owned),
        exp: t.exp(),
        expires_at: t.time("exp"),
        issued_at: t.time("iat"),
        not_before: t.time("nbf"),
        signature_bytes: t.signature_len,
        verified: false,
    }
}

fn entry(
    id: u32,
    chain: &[Format],
    confidence: u8,
    kind: Kind,
    output: &[u8],
    token: Option<&codec_text::jwt::Jwt>,
    stopped: Option<Stop>,
) -> Decoding {
    let names: Vec<String> = chain.iter().map(|f| f.name().to_owned()).collect();
    Decoding {
        id,
        format: names.join(">"),
        chain: names,
        confidence,
        kind: kind.name().to_owned(),
        bytes: output.len(),
        output: preview(output),
        // Within the 20 MB output limit the hex is at most twice that, and only
        // for binary results.
        hex: (kind == Kind::Binary)
            .then(|| codec_text::hex::encode(output, usize::MAX).unwrap_or_default()),
        jwt: token.map(jwt_summary),
        stopped: stopped.map(|s| s.name().to_owned()),
    }
}

/// Answers `teapot decode`.
///
/// # Errors
///
/// Exit 1 `undecodable` when `--as` names a format the text is not valid in,
/// `output-too-large` when the result would pass the limit, and `token
/// decode`'s reason for a JWT the shared reader refuses (`duplicate-key`,
/// `bad-token`).
pub fn decode(args: &DecodeArgs) -> Result<Reply<Vec<Decoding>>, CommandError> {
    let limits = Limits::default();
    if let Some(format) = args.format {
        let format = Format::from(format);
        let d = codec_text::decode(format, &args.text, &limits).map_err(|e| failure(&e))?;
        return Ok(Reply::new(vec![entry(
            1,
            &[format],
            100,
            d.kind,
            &d.output,
            d.jwt.as_ref(),
            None,
        )]));
    }
    let found = detect::detect(&args.text, &limits);
    let mut reply = Reply::new(
        found
            .candidates
            .iter()
            .zip(1..)
            .map(|(c, id)| {
                entry(
                    id,
                    &c.chain,
                    c.confidence,
                    c.kind,
                    &c.output,
                    c.jwt.as_ref(),
                    c.stopped,
                )
            })
            .collect::<Vec<_>>(),
    );
    // bn-1yzh: a token the shared reader refuses is said, never left out
    // without a word.
    if let Some(refusal) = found.refused {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            refused_reason(refusal),
            format!(
                "not read as a JWT: {refusal}; no value of it is shown ({})",
                refusal.reason()
            ),
        ));
    }
    if reply.value.is_empty() && found.refused.is_none() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "nothing-detected",
            "no format fits this text; force one with --as",
        ));
    }
    let stopped = found
        .limited
        .or_else(|| found.candidates.iter().find_map(|c| c.stopped));
    if let Some(stop) = stopped {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "limit-reached",
            match stop {
                Stop::Depth => "stopped at three nested layers; decode the output again to go on",
                Stop::Size => "stopped at the output limit of 20 MB or 100 times the input",
            },
        ));
    }
    Ok(reply)
}

/// Answers `teapot encode`.
///
/// # Errors
///
/// Exit 1 `output-too-large` past 20 MB, `not-supported` for a JWT.
pub fn encode(args: &EncodeArgs) -> Result<Reply<Encoded>, CommandError> {
    let format = Format::from(args.format);
    let output = codec_text::encode(format, args.text.as_bytes(), &Limits::default())
        .map_err(|e| failure(&e))?;
    Ok(Reply::new(Encoded {
        format: format.name().to_owned(),
        bytes_in: args.text.len(),
        bytes_out: output.len(),
        output,
    }))
}

impl<C: Sync> Handler<C> for Decode {
    fn run(
        _ctx: &C,
        args: DecodeArgs,
    ) -> impl Future<Output = Result<Reply<Vec<Decoding>>, CommandError>> + Send {
        ready(decode(&args))
    }
}

impl<C: Sync> Handler<C> for Encode {
    fn run(
        _ctx: &C,
        args: EncodeArgs,
    ) -> impl Future<Output = Result<Reply<Encoded>, CommandError>> + Send {
        ready(encode(&args))
    }
}

/// Reads at most [`codec_text::MAX_OUTPUT`] bytes as text, minus one trailing
/// newline.
fn read_text(reader: &mut dyn Read, what: &str) -> Result<String, CommandError> {
    let cap = codec_text::MAX_OUTPUT as u64;
    let mut bytes = Vec::new();
    reader.take(cap + 1).read_to_end(&mut bytes).map_err(|e| {
        CommandError::usage(
            reasons::INPUT_UNREADABLE,
            format!("cannot read {what}: {e}"),
        )
    })?;
    if bytes.len() as u64 > cap {
        return Err(CommandError::usage(
            reasons::INPUT_TOO_LARGE,
            format!("{what} is longer than 20 MB"),
        ));
    }
    let mut text = String::from_utf8(bytes).map_err(|_| {
        CommandError::usage(reasons::INPUT_NOT_UTF8, format!("{what} is not UTF-8 text"))
    })?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}

/// Resolves the `text` argument of `decode` or `encode`.
///
/// `-` is standard input, `@FILE` a file (relative to the working directory)
/// and `@@...` literal text starting with `@`. The CLI calls this before it
/// sends the command, so the engine never reads the user's input or files.
///
/// # Errors
///
/// Exit 1 when the input cannot be read, is not UTF-8 or is over 20 MB.
pub fn resolve_input(args: &mut Value, stdin: &mut dyn Read) -> Result<(), CommandError> {
    let Some(Value::String(text)) = args.get("text") else {
        return Ok(());
    };
    let resolved = if text == "-" {
        read_text(stdin, "standard input")?
    } else if let Some(literal) = text.strip_prefix("@@") {
        format!("@{literal}")
    } else if let Some(path) = text.strip_prefix('@') {
        let mut file = std::fs::File::open(Path::new(path)).map_err(|e| {
            CommandError::usage(
                reasons::INPUT_UNREADABLE,
                format!("cannot open {path}: {e}"),
            )
        })?;
        read_text(&mut file, path)?
    } else {
        return Ok(());
    };
    if let Some(map) = args.as_object_mut() {
        let _: &mut Map<String, Value> = map;
        map.insert("text".to_owned(), Value::String(resolved));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn args(text: &str, format: Option<CodecFormat>) -> DecodeArgs {
        DecodeArgs {
            text: text.to_owned(),
            format,
        }
    }

    #[test]
    fn detects_base64_json() {
        let reply = decode(&args("eyJ1c2VyIjoiYWxpY2UifQ==", None)).expect("ok");
        let first = &reply.value[0];
        assert_eq!(
            (first.id, first.format.as_str(), first.kind.as_str()),
            (1, "base64", "json")
        );
        assert_eq!(first.output, r#"{"user":"alice"}"#);
    }

    #[test]
    fn binary_is_escaped_and_exact_in_hex() {
        let reply = decode(&args("/+8=", Some(CodecFormat::Base64))).expect("ok");
        let d = &reply.value[0];
        assert_eq!(
            (d.output.as_str(), d.hex.as_deref(), d.kind.as_str()),
            ("\\xff\\xef", Some("ffef"), "binary")
        );
    }

    #[test]
    fn explicit_formats_report_errors_as_usage() {
        let e = decode(&args("zz", Some(CodecFormat::Hex)))
            .map(|_| ())
            .expect_err("bad");
        assert_eq!(e.reason(), reasons::UNDECODABLE);
        let e = encode(&EncodeArgs {
            text: "x".into(),
            format: CodecFormat::Jwt,
        })
        .map(|_| ())
        .expect_err("never");
        assert_eq!(e.reason(), reasons::NOT_SUPPORTED);
    }

    #[test]
    fn input_forms() {
        let mut a = json!({"text": "-"});
        resolve_input(&mut a, &mut &b"a%20b\r\n"[..]).expect("stdin");
        assert_eq!(a["text"], "a%20b");
        let mut a = json!({"text": "@@name"});
        resolve_input(&mut a, &mut std::io::empty()).expect("literal");
        assert_eq!(a["text"], "@name");
        let mut a = json!({"text": "plain"});
        resolve_input(&mut a, &mut std::io::empty()).expect("unchanged");
        assert_eq!(a["text"], "plain");
        let mut a = json!({"text": "@/nonexistent/teapot-input"});
        assert_eq!(
            resolve_input(&mut a, &mut std::io::empty())
                .expect_err("missing")
                .reason(),
            reasons::INPUT_UNREADABLE
        );
        let mut a = json!({"text": "-"});
        assert_eq!(
            resolve_input(&mut a, &mut &[0xffu8, 0xfe][..])
                .expect_err("binary")
                .reason(),
            reasons::INPUT_NOT_UTF8
        );
    }
}
