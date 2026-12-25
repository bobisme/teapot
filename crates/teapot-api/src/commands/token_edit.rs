//! `token edit` and `token sign` (plan 9.14): types, and the CLI-side
//! reading of `-` and `@FILE`. The handlers are
//! `teapot_engine::commands::token_edit`; the editing and signing are
//! `teapot_core::token::sign`.
//!
//! Owner: bn-2znx (notes/m6-5-layout.md). bn-2r2w adds `--apply FLOW`
//! (below).
//!
//! # Input
//!
//! The token comes as `token decode` takes it ([`super::token`]): `TOKEN`
//! (text, `-` or `@FILE`), or `--from FLOW` with `--occurrence N`. `token
//! sign`'s `--key` is read the same way (`-`, `@FILE`, or the text, which a
//! shell keeps in its history). Standard input gives one of them, not both.
//!
//! # Changes
//!
//! `--set-header PATH=JSON`, `--unset-header PATH`, `--set PATH=JSON`
//! (claims) and `--unset PATH` (claims), each flag's values in order, the
//! flags in that order. A path is a JSON Pointer (`/user/role`); a value is
//! JSON, so a string is quoted (`/role="admin"`). The path ends at the
//! first `=`, so a key holding `=` cannot be named.
//!
//! # Trust, in the output
//!
//! An edited token is [`EDITED`] ([`UNCHANGED`] when its header and claims
//! are the input's bytes): it keeps the old signature, which no
//! longer matches. A signed one is [`SIGNED`]: it is signed with the key
//! given, which says nothing about what a server accepts.
//!
//! # Secrets
//!
//! `token` and `key` are [`Secret`]s: the record keeps a reference, never
//! the text. The made token is the output asked for: on standard output,
//! or with `--output FILE` in that file alone, mode 0600, and not in the
//! reply. No error holds a byte of the token, a value or the key. The key
//! is used for the one call and never stored.
//!
//! # `--apply FLOW` (bn-2r2w)
//!
//! Sends FLOW's request once with the made token in place of the token
//! taken from it. Without `--apply` nothing is sent. The token is FLOW's,
//! chosen as `token decode --from FLOW` chooses it (`--occurrence N` when
//! it holds several); `--from`, if given, must name the same flow, and a
//! TOKEN given as text is refused. No output shows the token taken, the made
//! token or the key (a refusal and `--plan` too). Before the send they are
//! registered with the literal masker, as `token attack` registers its own.
//!
//! The checks before a send are `token attack`'s, with its reason words:
//! the token must be in the request (`token-not-in-request`), as its exact
//! text in one header value or in the target, once (`token-not-placed`; a
//! second exact copy is `token-elsewhere`); once that one byte range is
//! replaced, the token search finds no other copy in any view it reads
//! (`token-in-body`, `token-elsewhere`) and reads every part whole
//! (`token-unchecked-part`). So the request sent is the flow's
//! (`replay_source`) with that one range changed. Every `jku` and `x5u`
//! of the made token is checked against the scope when the plan is made
//! (`inherited-key-url-off-scope` for one kept from the token taken,
//! `key-url-off-scope` for one the edit put there) and again just before
//! the send.
//!
//! `--plan` shows the destination, the occurrence and the changes (field
//! names, never a token), sends nothing and writes no `--output`. Without `--plan` the call needs
//! `--yes` (or a yes at the terminal), and is asked for it only when
//! nothing above, the scope of the destination, the file of `--output` or
//! a stop refuses it: that refusal is the answer then. The send is one job of kind
//! [`JOB_KIND`] with a budget of one request: admitted by the job (scope,
//! the pass, the window, stop), sent as recorded (no session) to the flow's
//! own destination through the session sender, with origin `replay`, the
//! tag [`TAG`] and FLOW as its parent, following no redirect. The reply
//! holds no token: [`MadeToken::token`], `header` and `claims` are empty;
//! run the command without `--apply` to read them.
//!
//! | Outcome | Exit | When |
//! |---|---|---|
//! | `planned` | 0 | `--plan` |
//! | `sent` | 0 | the request was written and its answer came whole; the status is in the result, not judged |
//! | `inconclusive` | 3 | the request was written and its answer tells nothing: a challenge, an answer not whole, a stop in flight |
//! | blocked | 4 | nothing was written: the reason is the refusal's (`out-of-scope`, `pass-stop`, `stopped`, `key-url-off-scope`, ...) |
//!
//! A refusal before the plan is exit 1 (the reasons above), as in `token
//! attack`.

use std::io::Read;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use teapot_core::token::sign::MAX_KEY_TEXT;

use super::token::{self, TokenInput};
use crate::registry::{
    ArgHint, Command, CommandError, CommandSpec, Destructive, Effect, Example, PathForm, Redaction,
    Secret, ValueHint, reason as registry_reason,
};

/// The dotted name of `token edit`.
pub const EDIT: &str = "token.edit";
/// The dotted name of `token sign`.
pub const SIGN: &str = "token.sign";

/// What an edited, unsigned token is.
pub const EDITED: &str = "UNVERIFIED: edited and not signed. It keeps the old signature, which no longer matches the header and claims, so a server that checks signatures refuses it; sign it with `teapot token sign`";

/// What an unsigned token whose header and claims are byte for byte the
/// input's is.
pub const UNCHANGED: &str = "UNVERIFIED: unchanged and not signed. The header and claims are the same bytes as the token given, so it carries its original signature, which was not checked";

/// What a signed token is.
pub const SIGNED: &str = "SIGNED WITH YOUR KEY: the signature is valid for the key you gave, which proves nothing about whether a server accepts this token or trusts that key";

/// The JWS names `--alg` takes (and the record keeps).
pub const ALGS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256",
    "ES384",
];

/// Reasons `token edit` and `token sign` fail with (kebab-case, stable),
/// besides those of `token decode` ([`token::reasons`]).
pub mod reasons {
    /// A change that cannot be made: a bad path, a value that is not JSON,
    /// a member that is not there.
    pub const BAD_EDIT: &str = "bad-edit";
    /// Too many changes, too many bytes of new values, or a part or the
    /// token past its cap.
    pub const EDIT_TOO_LARGE: &str = "edit-too-large";
    /// The token's header or claims hold a key twice (one reason for every
    /// `token` command: [`token::reasons::DUPLICATE_KEY`]).
    pub use super::token::reasons::DUPLICATE_KEY;
    /// `none`, an algorithm not signed here, no `alg`, or a change to `alg`
    /// that disagrees with the signing algorithm.
    pub const ALG_REFUSED: &str = "alg-refused";
    /// The key is of the wrong kind for the algorithm (an HMAC secret for
    /// RS256, any key material for HS256, an RSA key for ES256, a public
    /// key).
    pub const KEY_MISMATCH: &str = "key-mismatch";
    /// The key does not read (bad PEM, encrypted, SEC1, refused by ring).
    pub const BAD_KEY: &str = "bad-key";
    /// The key is longer than 64 KiB.
    pub const KEY_TOO_LARGE: &str = "key-too-large";
    /// `--output` cannot be written.
    pub const WRITE_FAILED: &str = "token-write-failed";
    // bn-2r2w: `--apply`. The words `token attack` uses where the meaning
    // is the same.
    pub use crate::commands::token_attack::reasons::{
        INCONCLUSIVE, INHERITED_KEY_URL_OFF_SCOPE, MASK_FULL, TOKEN_ELSEWHERE, TOKEN_IN_BODY,
        TOKEN_NOT_IN_REQUEST, TOKEN_NOT_PLACED, TOKEN_UNCHECKED_PART, UNMASKABLE_SECRET,
    };
    /// A `jku` or `x5u` the edit put in the made token's header is not in
    /// scope.
    pub const KEY_URL_OFF_SCOPE: &str = "key-url-off-scope";
}

/// The kind of the job `--apply` runs (`jobs.kind`).
pub const JOB_KIND: &str = "token-apply";

/// The tag on the flow `--apply` sends.
pub const TAG: &str = "token-apply";

/// The outcomes of `--apply` (module doc).
pub mod outcomes {
    /// `--plan`: nothing was sent.
    pub const PLANNED: &str = "planned";
    /// Written, and its answer came whole.
    pub const SENT: &str = "sent";
    /// Written, and its answer tells nothing.
    pub const INCONCLUSIVE: &str = "inconclusive";
}

/// The changes of an edit or a sign (borrowed from its arguments).
#[derive(Debug, Clone, Copy)]
pub struct TokenChanges<'a> {
    /// `--set-header PATH=JSON`.
    pub set_header: &'a [String],
    /// `--unset-header PATH`.
    pub unset_header: &'a [String],
    /// `--set PATH=JSON` (claims).
    pub set: &'a [String],
    /// `--unset PATH` (claims).
    pub unset: &'a [String],
}

impl TokenChanges<'_> {
    /// How many changes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.set_header.len() + self.unset_header.len() + self.set.len() + self.unset.len()
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Arguments of `teapot token edit`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenEditArgs {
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
    /// Put a claim: PATH=JSON, the path a JSON Pointer (`/role`,
    /// `/user/role`, `/roles/0`, `/roles/-` to add to a list), the value
    /// JSON (`/role="admin"`, `/exp=4102444800`). Repeat it.
    #[serde(default)]
    pub set: Vec<String>,
    /// Remove a claim at a path, which must be there. Repeat it.
    #[serde(default)]
    pub unset: Vec<String>,
    /// Put a header field: PATH=JSON (`/kid="key-2"`). Repeat it.
    #[serde(default)]
    pub set_header: Vec<String>,
    /// Remove a header field at a path, which must be there. Repeat it.
    #[serde(default)]
    pub unset_header: Vec<String>,
    /// Write the token to this file, mode 0600, instead of standard output.
    #[serde(default)]
    pub output: Option<String>,
    /// Send this stored flow's request once with the made token in place of
    /// its token (an ID, `@last`, `@-N` or `@sel`). The token is taken from
    /// it, as --from takes it. Needs --yes, a running engine, and a flow in
    /// scope.
    #[serde(default)]
    pub apply: Option<String>,
    /// With --apply: show the destination, the occurrence and the changes,
    /// and send nothing.
    #[serde(default)]
    pub plan: bool,
}

impl TokenEditArgs {
    /// The token input of this call.
    #[must_use]
    pub fn input(&self) -> TokenInput<'_> {
        TokenInput {
            token: self.token.as_ref(),
            from: self.from.as_deref(),
            occurrence: self.occurrence,
        }
    }

    /// The changes of this call.
    #[must_use]
    pub fn changes(&self) -> TokenChanges<'_> {
        TokenChanges {
            set_header: &self.set_header,
            unset_header: &self.unset_header,
            set: &self.set,
            unset: &self.unset,
        }
    }

    /// The `--apply` of this call.
    #[must_use]
    pub fn applying(&self) -> Applying<'_> {
        Applying {
            flow: self.apply.as_deref(),
            plan: self.plan,
        }
    }
}

/// Arguments of `teapot token sign`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenSignArgs {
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
    /// The signing key: `@FILE` (best), `-` for standard input, or the
    /// text. An HMAC secret's text for HS*, a PEM private key for RS*,
    /// PS* and ES*. Kept out of the audit log, every log line, every error
    /// and every file; used for this call only.
    pub key: Secret<String>,
    /// The algorithm: HS256, HS384, HS512, RS256, RS384, RS512, PS256,
    /// PS384, PS512, ES256 or ES384. Default: the token's own `alg`. The
    /// header's `alg` is set to it.
    #[serde(default)]
    pub alg: Option<String>,
    /// Put a claim before signing: PATH=JSON (`/role="admin"`). Repeat it.
    #[serde(default)]
    pub set: Vec<String>,
    /// Remove a claim at a path before signing. Repeat it.
    #[serde(default)]
    pub unset: Vec<String>,
    /// Put a header field before signing: PATH=JSON (`/kid="key-2"`).
    /// Repeat it.
    #[serde(default)]
    pub set_header: Vec<String>,
    /// Remove a header field before signing. Repeat it.
    #[serde(default)]
    pub unset_header: Vec<String>,
    /// Write the token to this file, mode 0600, instead of standard output.
    #[serde(default)]
    pub output: Option<String>,
    /// Send this stored flow's request once with the made token in place of
    /// its token (an ID, `@last`, `@-N` or `@sel`). The token is taken from
    /// it, as --from takes it. Needs --yes, a running engine, and a flow in
    /// scope.
    #[serde(default)]
    pub apply: Option<String>,
    /// With --apply: show the destination, the occurrence and the changes,
    /// and send nothing.
    #[serde(default)]
    pub plan: bool,
}

impl TokenSignArgs {
    /// The token input of this call.
    #[must_use]
    pub fn input(&self) -> TokenInput<'_> {
        TokenInput {
            token: self.token.as_ref(),
            from: self.from.as_deref(),
            occurrence: self.occurrence,
        }
    }

    /// The changes of this call.
    #[must_use]
    pub fn changes(&self) -> TokenChanges<'_> {
        TokenChanges {
            set_header: &self.set_header,
            unset_header: &self.unset_header,
            set: &self.set,
            unset: &self.unset,
        }
    }

    /// The `--apply` of this call.
    #[must_use]
    pub fn applying(&self) -> Applying<'_> {
        Applying {
            flow: self.apply.as_deref(),
            plan: self.plan,
        }
    }
}

/// `--apply FLOW` and `--plan` of a call (borrowed from its arguments).
#[derive(Debug, Clone, Copy)]
pub struct Applying<'a> {
    /// The flow to send again.
    pub flow: Option<&'a str>,
    /// Show the send and send nothing.
    pub plan: bool,
}

impl Applying<'_> {
    /// The effect of a call: mutating only when it may send.
    #[must_use]
    pub const fn effect(self) -> Effect {
        if self.flow.is_some() {
            Effect::Mutating
        } else {
            Effect::ReadOnly
        }
    }

    /// The level of a call: a send needs a confirmation.
    #[must_use]
    pub const fn destructive(self) -> Destructive {
        if self.flow.is_some() && !self.plan {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}

/// What `--apply` did, or with `--plan` would do. It holds no token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenApplied {
    /// `planned` (`--plan`), `sent` or `inconclusive` (module doc; a send
    /// that was blocked is an error, exit 4).
    pub outcome: String,
    /// Why it is inconclusive: `challenged`, `outcome-unknown`, `stopped`,
    /// `pass-stop`, ... Null otherwise.
    pub reason: Option<String>,
    /// The job; null with `--plan`.
    pub job: Option<u64>,
    /// `planned`, or the job's end state.
    pub state: String,
    /// The flow sent again (the parent of the flow written).
    pub flow: u64,
    /// Where the request goes: the flow's own destination,
    /// `scheme://host:port`.
    pub destination: String,
    /// Its method.
    pub method: String,
    /// Its path and query (at most 200 characters; a part that holds a
    /// token is `(token)`).
    pub path: String,
    /// The token's number among the flow's tokens.
    pub occurrence: u32,
    /// Where it is, as `token decode` names it.
    pub location: String,
    /// The made token's `jku` and `x5u` URLs, each checked against the scope
    /// (a part that holds a token is `(token)`).
    pub key_urls: Vec<String>,
    /// Requests the send may make (always 1).
    pub estimate: u64,
    /// Units of the pass's `requests` ceiling left; null when the pass has
    /// no `requests` ceiling.
    pub units_left: Option<u64>,
    /// Whether the one request fits the ceiling left; null when not
    /// metered.
    pub within_ceiling: Option<bool>,
    /// Requests written: 0 or 1.
    pub sent: u64,
    /// The flow written (a child of `flow`).
    pub sent_flow: Option<u64>,
    /// Its answer's status. Not judged: whether the server took the token
    /// is for you to read.
    pub status: Option<u16>,
}

/// One change made, as output shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenChange {
    /// `header` or `claims`.
    pub part: String,
    /// `set` or `unset`.
    pub op: String,
    /// The path given (printable ASCII; withheld when it may hold a token,
    /// as a location's names are).
    pub path: String,
    /// `signing` for the header's `alg` set by `token sign`, else `you`.
    pub by: String,
}

/// A token made by `token edit` or `token sign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MadeToken {
    /// The new token's text, a credential. Left out with --output, whose
    /// file holds it instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Whether it was signed here.
    pub signed: bool,
    /// Always false: nothing here checks what a server accepts.
    pub verified: bool,
    /// What it is, in words: starts with `UNVERIFIED` (edited) or `SIGNED
    /// WITH YOUR KEY` (signed).
    pub trust: String,
    /// The header's `alg`: a JWS name or `other`.
    pub alg: Option<String>,
    /// Signed: the key, in words (`an RSA key of 2048 bits`); never a byte
    /// of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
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
    /// The changes made, in order.
    pub changes: Vec<TokenChange>,
    /// The new header. A string or key that holds the text of another token
    /// of the flow reads `(withheld: may hold a token)`.
    pub header: Value,
    /// The new claims, withheld the same way.
    pub claims: Value,
    /// The size of the signature in bytes.
    pub signature_bytes: usize,
    /// The size of the token's text in bytes.
    pub bytes: usize,
    /// The file written, with --output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The file's mode, with --output: always `0600`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// With --apply: the send (then `token` is left out and `header` and
    /// `claims` are null).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<TokenApplied>,
}

/// The argument hints both commands share, `key` and `alg` aside.
macro_rules! token_args {
    ($($extra:expr),* $(,)?) => {
        &[
            ArgHint::positional("token").value_name("TOKEN|-|@FILE"),
            ArgHint::flag("from").flow().value_name("FLOW"),
            ArgHint::flag("occurrence").value_name("N"),
            $($extra,)*
            ArgHint::flag("set").value_name("PATH=JSON").redact(Redaction::Set),
            ArgHint::flag("unset").value_name("PATH"),
            ArgHint::flag("set_header")
                .value_name("PATH=JSON")
                .redact(Redaction::Set),
            ArgHint::flag("unset_header").value_name("PATH"),
            ArgHint::flag("output")
                .short('o')
                .value_name("FILE")
                .hint(ValueHint::FilePath)
                .path(PathForm::File),
            ArgHint::flag("apply").flow().value_name("FLOW"),
            ArgHint::flag("plan"),
        ]
    };
}

/// `teapot token edit`.
#[derive(Debug)]
pub struct TokenEdit;

impl Command for TokenEdit {
    type Args = TokenEditArgs;
    type Output = MadeToken;
    const SPEC: CommandSpec = CommandSpec::new(
        EDIT,
        "Change a JWT's claims or header; the result is unsigned",
        "token",
    )
    .about(
        "Edits a signed JWT given as TOKEN (text, `-` for standard input or @FILE) or taken from \
         a stored flow with --from (and --occurrence, as `token decode` numbers a flow's tokens). \
         --set PATH=JSON and --unset PATH change the claims, --set-header and --unset-header the \
         header: a path is a JSON Pointer (`/role`, `/user/role`, `/roles/0`, `/roles/-` to add \
         to a list; `~1` is a / and `~0` a ~ in a name) and a value is JSON, so a string is \
         quoted: --set '/role=\"admin\"'. Every step of a path but the last must be there; \
         --unset needs the member to be there. The changes apply in the order --set-header, \
         --unset-header, --set, --unset, each in the order given. Everything else is kept: a \
         part with no change keeps its exact text, and an untouched value its text and place. \
         The result is UNVERIFIED and unsigned: it keeps the old signature, which no longer \
         matches, so a server that checks signatures refuses it; `token sign` signs. When the \
         header and claims come out as the same bytes, the token is the one given, and the \
         output says it is unchanged. Refused: a header with crit, or b64 other than true \
         (JWS extensions not implemented), given or made by an edit; \
         a header or claims with a key twice (parsers disagree on which wins), nesting past 32 \
         levels, more than 64 changes, more than 16 KiB of new values, a part over 16 KiB or a \
         token over 64 KiB. The token goes to standard output alone (the notes to standard \
         error), with no line break after it in a pipe or file, or with --output to a file, mode 0600, and not into the reply. The token is \
         kept out of the audit log, every log line and every error. Without --apply nothing is \
         sent and no flow changes: read-only, a supplied token needs no project, and --from \
         works with no engine running. --apply FLOW sends FLOW's request once with the made token in place of \
         the token taken from it (as --from FLOW takes it; --from, if given, names the same \
         flow). Refused before a send, as token attack refuses: a token not in the request \
         (token-not-in-request), not once as its exact text in a header value or the target \
         (token-not-placed; a second copy is token-elsewhere), a copy left in any view the \
         token search reads (token-in-body, token-elsewhere) or a part it cannot read whole \
         (token-unchecked-part), a jku or x5u of the made token not in scope \
         (inherited-key-url-off-scope when kept from the token, key-url-off-scope when the \
         edit put it there). So the request sent is the flow's with that one byte range \
         changed. --plan shows the destination, the occurrence and the changes and sends \
         nothing and writes no --output; otherwise --yes is needed. The send is one job (kind token-apply, a budget of \
         one request): scope, the pass, the window and stop decide, a unit is spent, it goes as \
         recorded (no session) to the flow's own destination, follows no redirect, and the \
         flow written is a child of FLOW (tag token-apply); FLOW is not changed. The token \
         taken, the made token and the key are masked in stored flows, the audit log, log \
         lines and exports, and the reply holds none of them (no token, header or claims). \
         Outcome sent (exit 0, the status shown and not judged), inconclusive (exit 3: written, \
         and a challenge, an answer not whole or a stop), or blocked (exit 4: nothing written, \
         the refusal's reason). --apply needs a running engine.",
    )
    .mutating()
    .sends()
    .offline()
    .destructive(Destructive::Confirm)
    .args(token_args!())
    .document("token")
    .facts_as_lines()
    .examples(&[
        Example::new(
            "Make yourself admin (unsigned)",
            "teapot token edit eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.c2lnbmF0dXJl --set '/role=\"admin\"'",
        ),
        Example::new(
            "A nested claim and a header field, as JSON",
            "teapot token edit eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjp7InJvbGUiOiJ1c2VyIn19.c2lnbmF0dXJl --set '/user/role=\"admin\"' --set-header '/kid=\"key-2\"' --json",
        ),
        Example::new(
            "The newest flow's token, a day longer, into a private file",
            "teapot token edit --from @last --set /exp=4102444800 --output /tmp/token.txt",
        ),
        Example::new(
            "What sending flow 412 with the edited token would do",
            "teapot token edit --apply 412 --set '/role=\"admin\"' --plan",
        ),
    ])
    .workflow(&[
        Example::new("Read the token first", "teapot token decode --from 412 --json"),
        Example::new(
            "Edit it",
            "teapot token edit --from 412 --set '/role=\"admin\"' --json",
        )
        .output(
            r#"{"token":{"token":"eyJ...","signed":false,"verified":false,"trust":"UNVERIFIED: edited and not signed. ...","alg":"HS256","source":"flow","flow":412,"location":"request header authorization","occurrence":1,"changes":[{"part":"claims","op":"set","path":"/role","by":"you"}],"header":{"alg":"HS256","typ":"JWT"},"claims":{"sub":"alice","role":"admin"},"signature_bytes":32,"bytes":120},"advice":[...]}"#,
        ),
        Example::new(
            "Sign it with a key you have",
            "teapot token sign --from 412 --set '/role=\"admin\"' --key @secret.txt",
        ),
        Example::new(
            "See the send",
            "teapot token edit --apply 412 --set '/role=\"admin\"' --plan --json",
        ),
        Example::new(
            "Send flow 412 once with it",
            "teapot token edit --apply 412 --set '/role=\"admin\"' --yes --json",
        ),
    ]);

    fn effect(args: &TokenEditArgs) -> Effect {
        args.applying().effect()
    }

    fn destructive(args: &TokenEditArgs) -> Destructive {
        args.applying().destructive()
    }
}

/// `teapot token sign`.
#[derive(Debug)]
pub struct TokenSign;

impl Command for TokenSign {
    type Args = TokenSignArgs;
    type Output = MadeToken;
    const SPEC: CommandSpec = CommandSpec::new(
        SIGN,
        "Sign a JWT with a key you supply, after any changes",
        "token",
    )
    .about(
        "Signs a JWT given as TOKEN (text, `-` or @FILE) or taken from a flow with --from, \
         with the key given as --key @FILE (best), `-` for standard input, or text. It takes \
         the changes `token edit` takes (--set, --unset, --set-header, --unset-header) and \
         makes them first. --alg picks the algorithm (default: the token's own alg) and the \
         header's alg is set to it; a change to alg that disagrees is refused. The key must \
         fit the algorithm: HS256, HS384 and HS512 take an HMAC secret, its text as given; \
         RS256, RS384, RS512, PS256, PS384 and PS512 an RSA private key of 2048 to 4096 \
         bits, PEM PKCS#8 (BEGIN PRIVATE KEY) or PKCS#1 (BEGIN RSA PRIVATE KEY); ES256 and ES384 a \
         P-256 or P-384 private key, PEM PKCS#8 (convert a BEGIN EC PRIVATE KEY with `openssl \
         pkcs8 -topk8 -nocrypt`). An HMAC secret is never read as an RSA or EC key, and no \
         key, public or private, is ever an HMAC secret: PEM (after a preamble too), an \
         OpenSSH or RFC 4716 key, a JWK or JWKS, or DER, raw or base64, is refused as \
         key-mismatch; a public key, an encrypted key or a file of two keys is \
         refused. `none` is refused: a token with no signature is not signed. ES512, ES256K \
         and EdDSA are not signed here. The output says SIGNED WITH YOUR KEY: the signature is \
         valid for your key, which proves nothing about what a server accepts. The token goes \
         to standard output alone, with no line break after it in a pipe or file, or with \
         --output to a file, mode 0600, and not into the reply. The key is used for this call only: never stored, logged, audited or put in \
         an error; a key on the command line stays in your shell history, so prefer @FILE. \
         Without --apply nothing is sent and no flow changes: read-only, and a supplied token \
         needs no project. --apply FLOW sends FLOW's request once with the made token in place of \
         the token taken from it (as --from FLOW takes it; --from, if given, names the same \
         flow). Refused before a send, as token attack refuses: a token not in the request \
         (token-not-in-request), not once as its exact text in a header value or the target \
         (token-not-placed; a second copy is token-elsewhere), a copy left in any view the \
         token search reads (token-in-body, token-elsewhere) or a part it cannot read whole \
         (token-unchecked-part), a jku or x5u of the made token not in scope \
         (inherited-key-url-off-scope when kept from the token, key-url-off-scope when the \
         edit put it there). So the request sent is the flow's with that one byte range \
         changed. --plan shows the destination, the occurrence and the changes and sends \
         nothing and writes no --output; otherwise --yes is needed. The send is one job (kind token-apply, a budget of \
         one request): scope, the pass, the window and stop decide, a unit is spent, it goes as \
         recorded (no session) to the flow's own destination, follows no redirect, and the \
         flow written is a child of FLOW (tag token-apply); FLOW is not changed. The token \
         taken, the made token and the key are masked in stored flows, the audit log, log \
         lines and exports, and the reply holds none of them (no token, header or claims). \
         Outcome sent (exit 0, the status shown and not judged), inconclusive (exit 3: written, \
         and a challenge, an answer not whole or a stop), or blocked (exit 4: nothing written, \
         the refusal's reason). --apply needs a running engine.",
    )
    .mutating()
    .sends()
    .offline()
    .destructive(Destructive::Confirm)
    .args(token_args!(
        ArgHint::flag("key").value_name("@FILE|-|KEY"),
        ArgHint::flag("alg").value_name("ALG").words(ALGS),
    ))
    .document("token")
    .facts_as_lines()
    .examples(&[
        Example::new(
            "Sign with an HMAC secret kept in a file",
            "teapot token sign eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl --key @secret.txt",
        ),
        Example::new(
            "Change a claim and sign with an RSA private key",
            "teapot token sign eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl --set '/sub=\"admin\"' --alg RS256 --key @private.pem --json",
        ),
        Example::new(
            "The newest flow's token, re-signed, into a private file",
            "teapot token sign --from @last --key @secret.txt --output /tmp/token.txt",
        ),
        Example::new(
            "Send flow 412 once with its token changed and signed",
            "teapot token sign --apply 412 --set '/role=\"admin\"' --key @secret.txt --yes",
        ),
    ])
    .workflow(&[
        Example::new("Read the token first", "teapot token decode --from 412 --json"),
        Example::new(
            "Change it and sign it",
            "teapot token sign --from 412 --set '/role=\"admin\"' --key @secret.txt --json",
        )
        .output(
            r#"{"token":{"token":"eyJ...","signed":true,"verified":false,"trust":"SIGNED WITH YOUR KEY: ...","alg":"HS256","key":"an HMAC secret of 28 bytes","source":"flow","flow":412,"location":"request header authorization","occurrence":1,"changes":[{"part":"claims","op":"set","path":"/role","by":"you"}],"header":{"alg":"HS256","typ":"JWT"},"claims":{"sub":"alice","role":"admin"},"signature_bytes":32,"bytes":120},"advice":[...]}"#,
        ),
        Example::new(
            "Send flow 412 once with it",
            "teapot token sign --apply 412 --set '/role=\"admin\"' --key @secret.txt --yes --json",
        ),
        Example::new("Read the answer", "teapot flows show @last"),
    ]);

    fn effect(args: &TokenSignArgs) -> Effect {
        args.applying().effect()
    }

    fn destructive(args: &TokenSignArgs) -> Destructive {
        args.applying().destructive()
    }
}

/// Resolves `token sign`'s `token` and `key` given as `-` or `@FILE`, as
/// [`token::resolve_input`] does; standard input gives one of them only.
///
/// # Errors
///
/// Exit 1: both `-`, or an input that cannot be read, is not UTF-8 or is
/// over its limit (64 KiB). No error holds the text.
pub fn resolve_sign_input(args: &mut Value, stdin: &mut dyn Read) -> Result<(), CommandError> {
    let stdin_for = |field: &str| args.get(field).and_then(Value::as_str) == Some("-");
    if stdin_for("token") && stdin_for("key") {
        return Err(CommandError::usage(
            registry_reason::INVALID_ARGUMENTS,
            "standard input gives the token or the key, not both; give the key as @FILE",
        )
        .with_fix("teapot token sign --help"));
    }
    token::resolve_input(args, stdin)?;
    token::resolve_text(args, "key", MAX_KEY_TEXT, reasons::KEY_TOO_LARGE, stdin)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_key_is_read_like_the_token_and_stdin_gives_one() {
        let mut a = json!({"token": "-", "key": "-"});
        let e = resolve_sign_input(&mut a, &mut &b"x"[..]).expect_err("both");
        assert_eq!(e.reason(), registry_reason::INVALID_ARGUMENTS);
        let mut a = json!({"token": "@@t", "key": "-"});
        resolve_sign_input(&mut a, &mut &b"PUBLIC-TEST-secret\n"[..]).expect("stdin key");
        assert_eq!(a, json!({"token": "@t", "key": "PUBLIC-TEST-secret"}));
        let mut big = vec![b'k'; MAX_KEY_TEXT + 1];
        big.push(b'\n');
        let mut a = json!({"key": "-"});
        let e = resolve_sign_input(&mut a, &mut &big[..]).expect_err("too large");
        assert_eq!(e.reason(), reasons::KEY_TOO_LARGE);
        assert!(!e.message().contains("kkkk"), "{}", e.message());
    }

    #[test]
    fn the_example_tokens_decode() {
        for spec in [TokenEdit::SPEC, TokenSign::SPEC] {
            for example in spec.examples {
                let Some(token) = example.command.split(' ').nth(3) else {
                    continue;
                };
                if token.starts_with("eyJ") {
                    assert!(teapot_core::token::decode(token).is_ok(), "{token}");
                }
            }
        }
    }
}
