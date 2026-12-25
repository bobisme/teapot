//! `token decode` (plan 9.14): types, and the CLI-side reading of `-` and
//! `@FILE`. The handler is `teapot_engine::commands::token`; the decoding
//! and the choice of a flow's token are `teapot_core::token`.
//!
//! Owner: bn-1645.
//!
//! # One input for every `token` command
//!
//! A token command takes its token in one of two ways (notes/m6-5-layout.md,
//! "Token input"); later token bones reuse the fields and [`TokenInput`]:
//!
//! - `TOKEN`: the text, `-` for standard input or `@FILE` for a file. The
//!   CLI reads `-` and `@FILE` before it sends the call ([`resolve_input`]).
//! - `--from FLOW`, with `--occurrence N` when the flow holds more than one
//!   token. The order that numbers them is in `teapot_core::token::select`
//!   and in `teapot guide tokens`.
//!
//! # A token is a credential
//!
//! `token` is a [`Secret`]: the audit log, job rows and log lines record
//! `{"secret": "token"}`, never the text. Errors name the segment and what
//! is wrong, never the bytes. Output never holds the token's text or its
//! signature, only the signature's size. The decoded header and claims are
//! the output the caller asked for, marked unverified.
//!
//! # Only redacted wire text in output
//!
//! Everything else a reply says that the wire wrote is a fixed word or went
//! through one helper (review cr-2k9x6g): every name in a `location` is
//! `teapot_core::token::select::wire_label`, `typ` too, an `alg` is a
//! known JWS name or `other` (`select::alg_label`). One test,
//! `select::withheld`, decides for every label: text with a `.` between
//! base64url characters, or an escape (`%`, `\`), or in which the token
//! guard's search finds a token in any view (base64 too), is shown as
//! `(withheld: may hold a token)`. It withholds some harmless text (a host
//! name, a URL), never a token. The chosen token's own header and claims
//! go through `select::withhold_tokens`: a string or key that holds the
//! text of another candidate token of the flow, or its signature, in any
//! view the guard reads, is withheld, the rest is shown as decoded.

use std::io::Read;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use teapot_core::token::MAX_TOKEN_TEXT;

use crate::registry::{
    ArgHint, Command, CommandError, CommandSpec, Example, Secret, reason as registry_reason,
};

/// The dotted name of `token decode`.
pub const DECODE: &str = "token.decode";

/// What every decoded token says about trust.
pub const UNVERIFIED: &str = "UNVERIFIED: decoded only; the signature was not checked, so any party could have written these claims";

/// Reasons the token commands fail with (kebab-case, stable).
pub mod reasons {
    /// The text is not a signed JWT (segments, base64url or JSON), or its
    /// header or claims are nested past 32 levels.
    pub const BAD_TOKEN: &str = "bad-token";
    /// The token is longer than 64 KiB.
    pub const TOKEN_TOO_LARGE: &str = "token-too-large";
    /// The flow holds no JWT.
    pub const NO_TOKEN: &str = "no-token";
    /// The flow holds no JWT that can be read, but the mask teapot stores in
    /// place of a secret, such as a token `token attack` or `--apply` used.
    pub const TOKEN_MASKED: &str = "token-masked";
    /// The flow holds several different tokens and no `--occurrence`.
    pub const AMBIGUOUS_TOKEN: &str = "ambiguous-token";
    /// Not every token of the flow could be checked (too many, a body not
    /// read whole) and no `--occurrence`: none is taken by itself.
    pub const TOKEN_SEARCH_INCOMPLETE: &str = "token-search-incomplete";
    /// `--occurrence` names no token of the flow.
    pub const NO_SUCH_OCCURRENCE: &str = "no-such-occurrence";
    /// `-` or `@FILE` reached the handler unread (only the CLI reads them).
    pub const INPUT_NOT_READ: &str = "input-not-read";
    /// Input from `-` or `@FILE` is not UTF-8 text.
    pub const INPUT_NOT_UTF8: &str = "input-not-utf8";
    /// `@FILE` cannot be read.
    pub const INPUT_UNREADABLE: &str = "input-unreadable";
    /// The token's header or claims hold a key twice (at any depth): the
    /// last one would win in one parser and the first in another, so the
    /// token is refused, by `token decode`, `edit` and `sign` alike.
    pub const DUPLICATE_KEY: &str = "duplicate-key";
    /// The flow holds no SAML message (`--saml`).
    pub const NO_SAML: &str = "no-saml";
    /// The flow holds several SAML messages and no `--occurrence`.
    pub const AMBIGUOUS_SAML: &str = "ambiguous-saml";
    /// A SAML message is not base64, not deflate data, not UTF-8 XML, has a
    /// DOCTYPE, or is over a limit.
    pub const BAD_SAML: &str = "bad-saml";
    /// The header has `crit`, or `b64` other than `true`: a JWS extension
    /// that is refused, not misread (`token decode`, `edit` and `sign`).
    pub const UNSUPPORTED_HEADER: &str = "unsupported-header";

    /// The reason for a header or claims the shared JSON reader refuses.
    ///
    /// [`DUPLICATE_KEY`] for a key twice, [`BAD_TOKEN`] for nesting too
    /// deep. `token decode`, `edit`, `sign` and `teapot decode --as jwt`
    /// all give this one (bn-1u5ys).
    #[must_use]
    pub const fn of_json(error: teapot_core::token::sign::json::JsonError) -> &'static str {
        use teapot_core::token::sign::json::JsonError;
        match error {
            JsonError::Duplicate => DUPLICATE_KEY,
            JsonError::NotJson | JsonError::TooDeep => BAD_TOKEN,
        }
    }
}

/// Arguments of `teapot token decode`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenDecodeArgs {
    /// The token: its text, `-` to read standard input or `@FILE` to read a
    /// file (one trailing newline is dropped). Leave it out with --from.
    /// Kept out of the audit log and every log line.
    #[serde(default)]
    pub token: Option<Secret<String>>,
    /// Take the token from this stored flow: an ID, `@last`, `@-N` or
    /// `@sel`.
    #[serde(default)]
    pub from: Option<String>,
    /// Which token of the flow, from 1, when it holds more than one. The
    /// order: request headers, request path and query, request body,
    /// response headers, response body.
    #[serde(default)]
    pub occurrence: Option<u32>,
    /// With --from: read the flow's SAML message (`SAMLRequest` or
    /// `SAMLResponse`) even when it also holds a JWT. Without it a flow
    /// that holds no JWT but a SAML message shows the message.
    #[serde(default)]
    pub saml: bool,
}

impl TokenDecodeArgs {
    /// The token input of this call.
    #[must_use]
    pub fn input(&self) -> TokenInput<'_> {
        TokenInput {
            token: self.token.as_ref(),
            from: self.from.as_deref(),
            occurrence: self.occurrence,
        }
    }
}

/// The token input every `token` command takes (borrowed from its
/// arguments).
#[derive(Debug, Clone, Copy)]
pub struct TokenInput<'a> {
    /// The text given (already read from `-` or `@FILE` by the CLI).
    pub token: Option<&'a Secret<String>>,
    /// The flow selector of `--from`.
    pub from: Option<&'a str>,
    /// `--occurrence`.
    pub occurrence: Option<u32>,
}

/// One token of a flow, as a candidate: its number and place, never its
/// text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenCandidate {
    /// Its number, for `--occurrence`.
    pub occurrence: u32,
    /// Where it is: `request header authorization`, `request cookie sid`,
    /// `response body json access_token`, ... A name from the wire is
    /// printable ASCII through the record redactor, or withheld when it may
    /// hold a token (a `.` between base64url characters, or an escape) or
    /// is over 64 bytes.
    pub location: String,
    /// Its `alg` header, if a string: a JWS name (`HS256`, `RS256`, `none`,
    /// ...) or `other`. Unverified.
    pub alg: Option<String>,
    /// The size of its text in bytes.
    pub bytes: usize,
    /// Whether this is the token decoded.
    pub selected: bool,
}

/// A decoded SAML message (`token decode --from FLOW` on a flow that holds
/// one). Nothing in it was verified: a signature is reported as present or
/// absent, never checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is a separate fact of the wire message, output as JSON booleans"
)]
pub struct DecodedSaml {
    /// `SAMLRequest` or `SAMLResponse`.
    pub parameter: String,
    /// `redirect` (deflated, in a URL) or `post` (in a form).
    pub binding: String,
    /// Where in the flow: `request query`, `request form`,
    /// `response location` or `response page form`.
    pub place: String,
    /// Whether the document was deflated on the wire.
    pub deflated: bool,
    /// Whether the query also carries `Signature` and `SigAlg` (the
    /// redirect binding signs the query, not the document).
    pub query_signed: bool,
    /// Whether a `RelayState` stood beside it.
    pub relay_state: bool,
    /// Whether any `Signature` element is in the document.
    pub signed: bool,
    /// Its number among the flow's SAML messages, from 1.
    pub occurrence: u32,
    /// How many SAML messages the flow holds.
    pub messages: u32,
    /// What the document says. Strings are cut at 256 characters and pass
    /// the export rules' redaction; signature values, certificates,
    /// encrypted blocks and attribute values are never copied.
    pub message: teapot_core::token::saml::Summary,
}

/// A decoded token. Nothing in it was verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DecodedToken {
    /// Always false: no signature is checked here.
    pub verified: bool,
    /// What that means, in words: starts with `UNVERIFIED`.
    pub trust: String,
    /// `supplied` (given as text) or `flow` (taken with --from).
    pub source: String,
    /// The flow it was taken from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<u64>,
    /// Where in the flow, as a candidate's `location` says it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Its number among the flow's tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<u32>,
    /// The `alg` header, if a string: a JWS name (`HS256`, `RS256`, `none`,
    /// ...) or `other`; `header` shows the text. Any party can write it.
    pub alg: Option<String>,
    /// The `typ` header, if a string, as a location's names are shown.
    pub typ: Option<String>,
    /// The `exp` claim, seconds since the epoch.
    pub exp: Option<i64>,
    /// `exp` as a UTC date and time.
    pub expires_at: Option<String>,
    /// The `iat` claim as a UTC date and time.
    pub issued_at: Option<String>,
    /// The `nbf` claim as a UTC date and time.
    pub not_before: Option<String>,
    /// For a token from a flow: whether `exp` had passed when the request
    /// was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired_when_sent: Option<bool>,
    /// The size of the signature in bytes (0: none, as with `alg: none`).
    /// The signature itself is never shown.
    pub signature_bytes: usize,
    /// The header, a JSON object. Unverified. A string or key that holds
    /// the text of another token of the flow reads
    /// `(withheld: may hold a token)`.
    pub header: Value,
    /// The claims (payload), a JSON object. Unverified. A string or key that
    /// holds the text of another token of the flow reads
    /// `(withheld: may hold a token)`.
    pub claims: Value,
    /// With --from: every token of the flow, by number and place.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<TokenCandidate>,
    /// With --from: whether every place of the flow was searched whole, so
    /// that no token can be missing from `candidates`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_complete: Option<bool>,
    /// With --from: what was not searched, in words (empty when complete).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_gaps: Vec<String>,
    /// For a SAML message (`--saml`, or a flow with no JWT): what it says.
    /// Then `header` and `claims` are null and `alg` and `typ` are null.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<DecodedSaml>,
}

/// `teapot token decode`.
#[derive(Debug)]
pub struct TokenDecode;

impl Command for TokenDecode {
    type Args = TokenDecodeArgs;
    type Output = DecodedToken;
    const SPEC: CommandSpec = CommandSpec::new(
        DECODE,
        "Show a JWT's header and claims, unverified",
        "token",
    )
    .about(
        "Decodes a signed JWT given as TOKEN (text, `-` for standard input or @FILE) or taken \
         from a stored flow with --from. Nothing is verified: the signature is not checked, so \
         the header and claims are what any party could have written, and the output says \
         UNVERIFIED. The signature is never shown, only its size. A flow's tokens are numbered \
         from 1 in a fixed order: request headers (Authorization, each cookie, any header that \
         is a token), the request path and query, the request body, the response headers \
         (Set-Cookie), the response body (the first 1 MiB). A token is any text the decoder \
         accepts, padded, percent-encoded or JSON-escaped too. A token behind base64 or JSON \
         escapes (composed, up to 8 steps) is listed too, after every other, at its place \
         followed by `, encoded`; a token nested in another token is that token's content \
         and is not listed. --occurrence N picks one; \
         without it a token is taken only when the search was complete and every token found \
         is the same, else the call fails and lists them by number and place, never by their \
         text. The same token in two fields counts twice. The search is incomplete when a \
         body was not read whole or while the flow is still open. A flow with more than 32 \
         tokens (refused ones count) is refused whole, with or without --occurrence, because \
         the text of every other token is withheld from the output and a longer list cannot \
         be kept. \
         A SAML message (a `SAMLRequest` or `SAMLResponse` in the query, a URL-encoded form, a \
         redirect's `Location` or a response page's form) is shown instead, as `saml`, when the \
         flow holds no JWT, or always with --saml: its binding (redirect: deflated, post: \
         base64), whether it is signed, and each assertion's subject, conditions and audience, \
         unverified like a JWT. --occurrence numbers the flow's SAML messages from 1. A DOCTYPE, \
         an entity declaration, more than 20000 nodes, nesting past 64, an attribute over 16 KiB \
         or a document over 1 MiB is refused; nothing is fetched. Signature values, \
         certificates and attribute values are not shown. \
         Limits: 64 KiB of token text, three \
         segments (an encrypted JWT is refused), 16 KiB per decoded segment. A header with \
         crit, or b64 other than true, uses a JWS extension that is not implemented and is \
         refused (unsupported-header) rather than misread. A header or claims with a key twice \
         (parsers disagree on which wins) is refused (duplicate-key, as `token edit` and \
         `token sign` refuse it), and so is nesting past 32 levels (bad-token). In a flow, \
         such a token is not a candidate: the search is incomplete and says so, and its text \
         is withheld like any other token of the flow. The token is kept \
         out of the audit log, every log line and every error. A name or `typ` with a dot \
         between base64url characters (or a % or \\ escape) may hold a token and is shown as \
         withheld, a host name too. The header and claims are shown as decoded, except a \
         string that holds another token of the flow. Read-only; a supplied token \
         needs no project, and --from works with no engine running.",
    )
    .args(&[
        ArgHint::positional("token").value_name("TOKEN|-|@FILE"),
        ArgHint::flag("from").flow().value_name("FLOW"),
        ArgHint::flag("occurrence").value_name("N"),
        ArgHint::flag("saml"),
    ])
    .facts_as_lines()
    .examples(&[
        Example::new(
            "A token you have",
            "teapot token decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsImV4cCI6MTcwMDAwMDAwMH0.c2lnbmF0dXJl",
        ),
        Example::new("The token of the newest flow", "teapot token decode --from @last"),
        Example::new("The SAML message of flow 77", "teapot token decode --from 77 --saml"),
        Example::new(
            "The second token of flow 412",
            "teapot token decode --from 412 --occurrence 2 --json",
        ),
    ])
    .workflow(&[
        Example::new("Find a flow that carries a token", "teapot flows list --limit 20"),
        Example::new("Decode it", "teapot token decode --from 412 --json").output(
            r#"{"token":{"verified":false,"trust":"UNVERIFIED: ...","source":"flow","flow":412,"location":"request header authorization","occurrence":1,"alg":"HS256","typ":"JWT","exp":1700000000,"expires_at":"2023-11-14T22:13:20Z","issued_at":null,"not_before":null,"expired_when_sent":true,"signature_bytes":9,"header":{"alg":"HS256","typ":"JWT"},"claims":{"exp":1700000000,"sub":"alice"},"candidates":[...]},"advice":[...]}"#,
        ),
    ]);
}

/// Reads a text argument from `-` or `@FILE`: one trailing newline (`\n`
/// or `\r\n`) is dropped, then the rest is at most `max` bytes, else the
/// usage error `too_large`. The error never holds the bytes.
fn read_text(
    reader: &mut dyn Read,
    what: &str,
    max: usize,
    too_large: &'static str,
) -> Result<String, CommandError> {
    // The cap, plus room for the newline that is dropped, plus one byte to
    // tell "more" from "exactly that".
    let room = max as u64 + 3;
    let mut bytes = Vec::new();
    reader.take(room).read_to_end(&mut bytes).map_err(|e| {
        CommandError::usage(
            reasons::INPUT_UNREADABLE,
            format!("cannot read {what}: {}", e.kind()),
        )
    })?;
    if bytes.ends_with(b"\n") {
        bytes.pop();
        if bytes.ends_with(b"\r") {
            bytes.pop();
        }
    }
    if bytes.len() > max {
        return Err(CommandError::usage(
            too_large,
            format!("{what} is longer than the limit of {max} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        CommandError::usage(reasons::INPUT_NOT_UTF8, format!("{what} is not UTF-8 text"))
    })
}

/// Resolves the `token` argument of a token command.
///
/// `-` is standard input, `@FILE` a file (relative to the working
/// directory), `@@...` literal text starting with `@`. The CLI calls this
/// before it sends the call, so the engine never reads the user's input or
/// files.
///
/// # Errors
///
/// Exit 1 when the input cannot be read, is not UTF-8 or is over 64 KiB.
/// No error holds the token's text.
pub fn resolve_input(args: &mut Value, stdin: &mut dyn Read) -> Result<(), CommandError> {
    resolve_text(
        args,
        "token",
        MAX_TOKEN_TEXT,
        reasons::TOKEN_TOO_LARGE,
        stdin,
    )
}

/// bn-2znx: resolves the text argument `field` as [`resolve_input`] does
/// the token (`-`, `@FILE`, `@@...`), at most `max` bytes, else the usage
/// error `too_large`. `token sign` reads its `--key` with it.
///
/// # Errors
///
/// As [`resolve_input`]; no error holds the text.
pub fn resolve_text(
    args: &mut Value,
    field: &str,
    max: usize,
    too_large: &'static str,
    stdin: &mut dyn Read,
) -> Result<(), CommandError> {
    let Some(Value::String(text)) = args.get(field) else {
        return Ok(());
    };
    let resolved = if text == "-" {
        read_text(stdin, "standard input", max, too_large)?
    } else if let Some(literal) = text.strip_prefix("@@") {
        format!("@{literal}")
    } else if let Some(path) = text.strip_prefix('@') {
        let mut file = std::fs::File::open(Path::new(path)).map_err(|e| {
            CommandError::usage(
                reasons::INPUT_UNREADABLE,
                format!("cannot open {path}: {}", e.kind()),
            )
        })?;
        read_text(&mut file, path, max, too_large)?
    } else {
        return Ok(());
    };
    if let Some(map) = args.as_object_mut() {
        map.insert(field.to_owned(), Value::String(resolved));
    }
    Ok(())
}

/// The usage error for a call that gives no token, or two.
#[must_use]
pub fn input_error(message: &str) -> CommandError {
    CommandError::usage(registry_reason::INVALID_ARGUMENTS, message.to_owned())
        .with_fix("teapot token decode --from @last")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn input_forms_and_limits() {
        let mut a = json!({"token": "-"});
        resolve_input(&mut a, &mut &b"eyJ.e30.\r\n"[..]).expect("stdin");
        assert_eq!(a["token"], "eyJ.e30.");
        let mut a = json!({"token": "@@x"});
        resolve_input(&mut a, &mut std::io::empty()).expect("literal");
        assert_eq!(a["token"], "@x");
        let mut a = json!({"from": "@last"});
        resolve_input(&mut a, &mut std::io::empty()).expect("nothing to read");
        assert_eq!(a, json!({"from": "@last"}));
        // Review cr-2k9x6g (th-3hbqlt): the newline is dropped before the
        // size is checked, so the largest token fits with one.
        for end in [&b"\n"[..], b"\r\n", b""] {
            let mut exact = vec![b'a'; MAX_TOKEN_TEXT];
            exact.extend_from_slice(end);
            let mut a = json!({"token": "-"});
            resolve_input(&mut a, &mut &exact[..]).expect("exactly the limit");
            assert_eq!(a["token"].as_str().map(str::len), Some(MAX_TOKEN_TEXT));
        }
        for big in [
            vec![b'a'; MAX_TOKEN_TEXT + 1],
            [vec![b'a'; MAX_TOKEN_TEXT + 1], b"\n".to_vec()].concat(),
            [vec![b'a'; MAX_TOKEN_TEXT], b"\n\n".to_vec()].concat(),
            vec![b'a'; MAX_TOKEN_TEXT * 2],
        ] {
            let mut a = json!({"token": "-"});
            let e = resolve_input(&mut a, &mut &big[..]).expect_err("too large");
            assert_eq!(e.reason(), reasons::TOKEN_TOO_LARGE);
            assert!(!e.message().contains("aaaa"), "{}", e.message());
        }
        let mut a = json!({"token": "-"});
        let e = resolve_input(&mut a, &mut &[0xffu8, b'S', b'E', b'C'][..]).expect_err("binary");
        assert_eq!(e.reason(), reasons::INPUT_NOT_UTF8);
        assert!(!e.message().contains("SEC"));
        let mut a = json!({"token": "@/nonexistent/teapot-token"});
        let e = resolve_input(&mut a, &mut std::io::empty()).expect_err("missing");
        assert_eq!(e.reason(), reasons::INPUT_UNREADABLE);
    }

    #[test]
    fn the_example_token_decodes() {
        let line = TokenDecode::SPEC.examples[0].command;
        let token = line.rsplit(' ').next().expect("a word");
        assert!(teapot_core::token::decode(token).is_ok(), "{line}");
    }
}
