//! `token crack` (plan 9.14): types. The handler is
//! `teapot_engine::commands::token_crack`; the word loop is
//! `teapot_core::token::crack`.
//!
//! Owner: bn-1r3d (notes/m6-5-layout.md).
//!
//! # Input
//!
//! The token comes as `token decode` takes it ([`super::token`]): `TOKEN`
//! (text, `-` or `@FILE`), or `--from FLOW` with `--occurrence N`. The word
//! list is `--wordlist FILE`, a local file the operator names; the CLI makes
//! a relative path absolute, and the handler opens it, streams it and never
//! loads it whole. Nothing is downloaded and nothing is sent.
//!
//! # Results
//!
//! Exit 0 whatever the run found; `outcome` says which: `found` (with its
//! `line`), `not-found` (the whole list was read) or `stopped` (`stopped_by`
//! `max-words`, `max-bytes`, `max-time` or `cancelled`, and `line`, the first
//! line not tried). A token that cannot be cracked is an error with its own
//! reason (`alg-not-hmac`, `signature-size`, and those of `token decode`).
//!
//! # Secrets
//!
//! `token` is a [`Secret`]. No word tried is ever printed, logged or
//! audited. The secret found is printed only with `--show-secret`; without
//! it the reply gives its line and size, and `secret` is null.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::token::TokenInput;
use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, Secret, ValueHint};

/// The dotted name of `token crack`.
pub const CRACK: &str = "token.crack";

/// Seconds a run takes at most by default.
pub const DEFAULT_MAX_TIME_SECS: u64 = 600;
/// The most `--max-time` may be: a day.
pub const MAX_MAX_TIME_SECS: u64 = 86_400;

/// Reasons `token crack` fails with (kebab-case, stable), besides those of
/// `token decode` ([`super::token::reasons`]).
pub mod reasons {
    /// The token's `alg` is not HS256, HS384 or HS512: `none`, RS*, PS*,
    /// ES*, another name or none at all.
    pub const ALG_NOT_HMAC: &str = "alg-not-hmac";
    /// The signature's size is not the algorithm's, so no secret matches.
    pub const SIGNATURE_SIZE: &str = "signature-size";
    /// The word list cannot be opened or read, is not a regular file, or is
    /// inside a project's `.teapot/` directory.
    pub const WORDLIST_UNREADABLE: &str = "wordlist-unreadable";
}

/// Arguments of `teapot token crack`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenCrackArgs {
    /// The token: its text, `-` to read standard input or `@FILE` to read a
    /// file (one trailing newline is dropped). Leave it out with --from.
    /// Kept out of the audit log and every log line.
    #[serde(default)]
    pub token: Option<Secret<String>>,
    /// Take the token from this stored flow: an ID, `@last`, `@-N` or
    /// `@sel`.
    #[serde(default)]
    pub from: Option<String>,
    /// Which token of the flow, from 1, when it holds more than one (as
    /// `token decode` numbers them).
    #[serde(default)]
    pub occurrence: Option<u32>,
    /// The word list: a local file, one candidate secret per line.
    pub wordlist: String,
    /// The most words tried (default 50,000,000; at most 1,000,000,000).
    #[serde(default)]
    pub max_words: Option<u64>,
    /// The most bytes of the word list read (default 1 GiB; at most 64 GiB).
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// The most seconds the run takes (default 600; at most 86400; 0 stops
    /// before the first word).
    #[serde(default)]
    pub max_time: Option<u64>,
    /// Print the secret found. Without it the output gives its line in the
    /// word list and its size, never its bytes.
    #[serde(default)]
    pub show_secret: bool,
}

impl TokenCrackArgs {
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

/// The bounds a run had.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrackLimits {
    /// The most words tried.
    pub max_words: u64,
    /// The most bytes read.
    pub max_bytes: u64,
    /// The most seconds.
    pub max_time_secs: u64,
    /// The longest word tried, in bytes; a longer line is skipped.
    pub max_word_bytes: usize,
}

/// The result of `token crack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrackResult {
    /// `found`, `not-found` (the whole list was read) or `stopped` (a bound
    /// ended the run first).
    pub outcome: String,
    /// Whether a word signs the token.
    pub found: bool,
    /// The token's `alg`: `HS256`, `HS384` or `HS512`.
    pub alg: String,
    /// `found`: the line of the word that signs the token. `stopped`: the
    /// first line not tried. Lines count from 1, blank and long ones too.
    pub line: Option<u64>,
    /// `stopped`: `max-words`, `max-bytes`, `max-time` or `cancelled`.
    pub stopped_by: Option<String>,
    /// Words tried.
    pub words_tried: u64,
    /// Lines read to their end.
    pub lines_read: u64,
    /// Bytes of the word list read.
    pub bytes_read: u64,
    /// Blank lines skipped (not tried).
    pub blank_lines: u64,
    /// Lines longer than `limits.max_word_bytes` skipped (not tried).
    pub long_lines: u64,
    /// The first of them.
    pub first_long_line: Option<u64>,
    /// Whether the secret is printed here (`--show-secret`).
    pub secret_shown: bool,
    /// `found`: the secret's size in bytes.
    pub secret_bytes: Option<usize>,
    /// With --show-secret, when found: the secret as text, if it is UTF-8
    /// without control characters (else only `secret_hex`).
    pub secret: Option<String>,
    /// With --show-secret, when found: the secret's bytes in hex.
    pub secret_hex: Option<String>,
    /// `supplied` (given as text) or `flow` (taken with --from).
    pub source: String,
    /// The flow it was taken from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<u64>,
    /// Where in the flow, as `token decode` names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Its number among the flow's tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<u32>,
    /// The bounds of the run.
    pub limits: CrackLimits,
}

/// `teapot token crack`.
#[derive(Debug)]
pub struct TokenCrack;

impl Command for TokenCrack {
    type Args = TokenCrackArgs;
    type Output = CrackResult;
    const SPEC: CommandSpec = CommandSpec::new(
        CRACK,
        "Look for a JWT's HMAC secret in your word list, offline",
        "token",
    )
    .about(
        "Tries each word of --wordlist FILE, a local file you name, as the HMAC secret of one \
         JWT given as TOKEN (text, `-` or @FILE) or taken from a flow with --from (and \
         --occurrence, as `token decode` numbers a flow's tokens). Only HS256, HS384 and \
         HS512 tokens: alg none (no signature), RS*, PS* and ES* (a private key no word list \
         holds) and any other alg are refused as alg-not-hmac, and a signature of the wrong \
         size as signature-size. Each word is checked with ring's constant-time HMAC verify. \
         The list is read as bytes, streamed and never loaded whole: one word per line, the \
         `\\n` and one `\\r` before it dropped and nothing else (no other white space is \
         trimmed); a word need not be UTF-8. A blank line is skipped, not tried as an empty \
         secret; a line over 1024 bytes is skipped and counted, never cut. Lines are numbered \
         from 1, blank and long ones too. One thread, words in file order, so the first \
         match by line number is the one found. Bounds: --max-words (default 50,000,000), \
         --max-bytes (default 1 GiB) and --max-time in seconds (default 600; 0 checks the \
         token and the file and tries nothing); the first one reached stops the run, and the \
         output names it and the first line not tried. No byte past --max-bytes is read, \
         so a list exactly that long ends as stopped, and a line the cap cuts is not tried. Exit 0 whatever was found; outcome \
         says found, not-found or stopped. No word tried is ever printed, logged or \
         audited. The secret found is printed only with --show-secret (as text when it is \
         printable UTF-8, and in hex); without it the output gives its line and size, so \
         `sed -n 'Np' FILE` shows it. A word list inside a project's .teapot directory is \
         refused. Nothing is sent, nothing is downloaded and no flow changes. Read-only; a \
         supplied token needs no project, and --from works with no engine running.",
    )
    .args(&[
        ArgHint::positional("token").value_name("TOKEN|-|@FILE"),
        ArgHint::flag("from").flow().value_name("FLOW"),
        ArgHint::flag("occurrence").value_name("N"),
        ArgHint::flag("wordlist")
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
        ArgHint::flag("max_words").value_name("N"),
        ArgHint::flag("max_bytes").value_name("BYTES"),
        ArgHint::flag("max_time").value_name("SECS"),
        ArgHint::flag("show_secret"),
    ])
    .document("token")
    .facts_as_lines()
    .examples(&[
        Example::new(
            "Try a word list against a token you have",
            "teapot token crack eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.c3brGQkxoiCgrl5LGiV0go9qgN0MtrdnDBCCfJ45f_Q --wordlist words.txt",
        ),
        Example::new(
            "The newest flow's token, and print the secret when found",
            "teapot token crack --from @last --wordlist words.txt --show-secret",
        ),
        Example::new(
            "At most a million words and a minute, as JSON",
            "teapot token crack --from 412 --wordlist words.txt --max-words 1000000 --max-time 60 --json",
        ),
    ])
    .workflow(&[
        Example::new("Read the token first", "teapot token decode --from 412 --json"),
        Example::new(
            "Look for its secret",
            "teapot token crack --from 412 --wordlist words.txt --json",
        )
        .output(
            r#"{"token":{"outcome":"found","found":true,"alg":"HS256","line":1234,"stopped_by":null,"words_tried":1234,"lines_read":1234,"bytes_read":10871,"blank_lines":0,"long_lines":0,"first_long_line":null,"secret_shown":false,"secret_bytes":6,"secret":null,"secret_hex":null,"source":"flow","flow":412,"location":"request header authorization","occurrence":1,"limits":{...}},"advice":[...]}"#,
        ),
        Example::new(
            "Sign a changed token with it",
            "teapot token sign --from 412 --set '/role=\"admin\"' --key @secret.txt",
        ),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_token_decodes_and_is_hs256() {
        let line = TokenCrack::SPEC.examples[0].command;
        let token = line.split(' ').nth(3).expect("a word");
        let jwt = teapot_core::token::decode(token).expect("decodes");
        assert_eq!(jwt.alg(), Some("HS256"));
        assert_eq!(jwt.signature_len, 32);
    }
}
