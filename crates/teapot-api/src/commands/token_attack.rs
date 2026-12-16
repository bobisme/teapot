//! `token attack FLOW`: types (plan 9.14).
//!
//! Sends the known JWT forgeries ([`teapot_core::token::attack::CASES`]) in
//! place of the token of one recorded flow, and says which the endpoint
//! accepts. A job of kind [`JOB_KIND`].
//!
//! # The run
//!
//! 1. **The token** is the flow's, chosen as `token decode --from FLOW`
//!    chooses it (`--occurrence N` when it holds several). It must be in
//!    the request: in a header value or the request target, as its exact
//!    text. Every copy of it there is replaced. The request is then searched
//!    again for the token and its signature on its own, by the one search
//!    `token edit|sign --apply` uses too (`select::left_in`: every header
//!    name and value, the path, the query and the body, the body's content
//!    coding undone; percent, JSON and base64 decoded again and again
//!    until nothing changes, at most 8 steps and 4 MiB): a copy found is
//!    refused before a send (`token-in-body`, `token-elsewhere` naming the
//!    part), and so is a part the search cannot read whole
//!    (`token-unchecked-part`, past a bound too).
//! 2. **The oracle** says what an accepted token's answer looks like, and
//!    must be given: `--accept-status`, `--accept-body`, `--accept-header`
//!    (every one given must hold), or `--oracle reference`: the status
//!    class of the flow's own recorded answer. There is no guess.
//! 3. **Controls**, [`CONTROLS`] times each: the request with the token as
//!    recorded (valid), with its signature changed (invalid) and with a
//!    non-token in its place (base64url text of its length, no dots).
//!    - Valid accepted, invalid and non-token refused: the cases are sent.
//!    - Valid and invalid accepted, non-token refused: the endpoint does
//!      not verify signatures. One finding, `token.signature-not-verified`,
//!      with the control flows as evidence; no case is sent (each would
//!      prove nothing more).
//!    - Anything else (a non-token accepted, a valid control refused,
//!      mixed answers): the oracle cannot tell an accepted token from a
//!      refused one. The run is inconclusive, with the reason, and no case
//!      is sent.
//! 4. **Cases**, in [`teapot_core::token::attack::CASES`] order, each one
//!    request: `accepted` (the oracle holds), `rejected`, `blocked` (a
//!    `jku` or `x5u` URL in its header, its own or one kept from the
//!    token, is not in scope, so it is never sent; or a challenge
//!    answered) or `inconclusive` (the controls did not agree,
//!    or the run ended before it: a stop, the pass, a refused send).
//!
//! Every accepted case is a finding (`token.<mistake>`) with its flow as
//! evidence and the controls beside it.
//!
//! # Units and the preview
//!
//! [`TokenAttacked::estimate`] is the controls (3 kinds, [`CONTROLS`] of
//! each) plus one request per case
//! that can be sent, computed before the job starts; it is the job's
//! request budget. Each send is one unit, admitted by the job like any job
//! send (scope, the pass, the window, the per-host limiter, stop, audit).
//! `--plan` lists every case by name, the ones skipped and why, and the
//! sends beside the units the pass has left, and sends nothing.
//!
//! # The send path
//!
//! The request is the flow's as a replay starts from it (a flow of
//! clearance provenance goes without its captured cookie and browser
//! identity), with the token replaced. It goes as recorded (no session),
//! to the flow's own destination, through the session sender, with origin
//! `token-attack` and the tag [`TAG`]; it follows no redirect. teapot never
//! fetches a `jku` or `x5u` URL and starts no service. Every `jku` and
//! `x5u` of every token sent (the controls' own, each case's, kept or
//! added, JSON-escaped or not) is checked against the scope when the plan
//! is made and again just before its send: one in the token's own header
//! that is not in scope refuses the run (`inherited-key-url-off-scope`),
//! one in a case blocks that case.
//!
//! # Secrets
//!
//! The token (its text, and its claims and signature on their own, so a
//! copy with its dots encoded is masked too), `--key`, `--own-key` and
//! `--public-key` are registered with the literal masker as soon as the
//! token is taken, before any output (`--plan` and a refusal too), and
//! every forged token before the plan is shown: no stored flow, audit
//! row, log line, finding or export holds them (a masked copy keeps its
//! length). They are never in the output: every field shown that comes
//! from the request or a key URL (the method, the path, the location, a
//! key URL) has each part that holds a token, in any view the token
//! search reads, shown as `(token)`. The keys are [`Secret`]s: the audit
//! log records a reference.
//!
//! # Refusals before a send
//!
//! | Reason | When | Exit |
//! |---|---|---|
//! | `no-oracle` | no `--accept-*` and no `--oracle reference` | 1 |
//! | `oracle-conflict` | `--oracle reference` with an `--accept-*` | 1 |
//! | `bad-oracle` | `--accept-status` not status codes, `--accept-header` without a name, `--oracle` not `reference`, a flow with no answer for `reference` | 1 |
//! | `state-changing` | the method is not GET or HEAD and `--methods all` was not given | 1 |
//! | `token-not-in-request` | the token is in the answer, not the request | 1 |
//! | `token-not-placed` | the token's exact text is in no header value and not in the target | 1 |
//! | `token-in-body` | the request body holds the token too, in any view the search reads | 1 |
//! | `token-elsewhere` | another part (a header name, an encoded copy in the target or a header) still holds the token | 1 |
//! | `token-unchecked-part` | a part the search cannot read whole (a body cut or still encoded, JSON that does not parse, a flow still open, too many tokens, still decoding after 8 steps, more than 4 MiB decoded) may hold it | 1 |
//! | `inherited-key-url-off-scope` | the token's own header names a `jku` or `x5u` that is not in scope (or not a URL) | 1 |
//! | `bad-key-url` | `--jku` or `--x5u` is not an http or https URL | 1 |
//! | `unmaskable-secret` | a key's text is too short, or spaced, for the masker to hold | 1 |
//! | `mask-full` | the masker holds as many secrets as it can | 2 |
//!
//! # Exit codes
//!
//! | Exit | When |
//! |---|---|
//! | 0 | the controls agreed and every case was judged, the endpoint does not verify signatures (`signature-not-verified`, one finding), or `--plan` |
//! | 1 | usage (table above) |
//! | 2 | no engine, or `mask-full` (restart the engine) |
//! | 3 | the controls did not agree (`inconclusive`), or the run ended early (`incomplete`, also when a key URL of the token left the scope during the run): the result is printed and says what was not judged |
//! | 4 | `body-incomplete`, or the job could not start (scope, the pass, the window) |
//!
//! Handlers: `teapot-engine::commands::token_attack`; the job is
//! `teapot-engine::token_attack`.
//!
//! Owner: bn-1hvi (M6.5, notes/m6-5-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use super::authz_compare::Methods;
use crate::registry::{
    ArgHint, Command, CommandSpec, Destructive, Example, Kept, Redaction, Secret,
};

/// The dotted name.
pub const NAME: &str = "token.attack";

/// The kind of the job (`jobs.kind`).
pub const JOB_KIND: &str = "token-attack";

/// The tag on every flow the job sends.
pub const TAG: &str = "token-attack";

/// Sends of each control (valid, invalid, then non-token) before any case.
pub const CONTROLS: u64 = 3;

/// The words `--oracle` takes.
pub const ORACLES: &[&str] = &["reference"];

/// Reason words of this command (kebab-case, stable).
pub mod reasons {
    /// No oracle was given.
    pub const NO_ORACLE: &str = "no-oracle";
    /// `--oracle reference` and an `--accept-*` flag.
    pub const ORACLE_CONFLICT: &str = "oracle-conflict";
    /// An oracle flag that does not read.
    pub const BAD_ORACLE: &str = "bad-oracle";
    /// The method changes state and `--methods all` was not given.
    pub const STATE_CHANGING: &str = "state-changing";
    /// The chosen token is in the answer, not the request.
    pub const TOKEN_NOT_IN_REQUEST: &str = "token-not-in-request";
    /// The request body holds the token too, in any view the search reads.
    pub const TOKEN_IN_BODY: &str = "token-in-body";
    /// Another part of the request still holds the token.
    pub const TOKEN_ELSEWHERE: &str = "token-elsewhere";
    /// A part of the request the search cannot read whole.
    pub const TOKEN_UNCHECKED_PART: &str = "token-unchecked-part";
    /// The token's own header names a key URL that is not in scope.
    pub const INHERITED_KEY_URL_OFF_SCOPE: &str = "inherited-key-url-off-scope";
    /// The token's exact text is in no header value and not in the target.
    pub const TOKEN_NOT_PLACED: &str = "token-not-placed";
    /// `--jku` or `--x5u` is not an http or https URL.
    pub const BAD_KEY_URL: &str = "bad-key-url";
    /// A secret the masker cannot hold.
    pub const UNMASKABLE_SECRET: &str = "unmaskable-secret";
    /// The masker is full.
    pub const MASK_FULL: &str = "mask-full";
    /// The controls cannot tell accepted from rejected: no case was sent.
    pub const INCONCLUSIVE: &str = "inconclusive";
    /// The run ended before every case was judged.
    pub const INCOMPLETE: &str = "incomplete";
}

/// Arguments of `teapot token attack`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TokenAttackArgs {
    /// The reference flow, whose request carries the token: an ID, `@last`,
    /// `@-n` or `@sel`.
    pub flow: String,
    /// Which token of the flow, from 1, when it holds more than one (as
    /// `token decode` numbers them).
    #[serde(default)]
    pub occurrence: Option<u32>,
    /// `reference`: a token is accepted when the answer's status class is
    /// that of the flow's own recorded answer.
    #[serde(default)]
    pub oracle: Option<String>,
    /// Accepted when the status is one of these, comma-separated
    /// (`200,204`).
    #[serde(default)]
    pub accept_status: Option<String>,
    /// Accepted when the answer's body holds this text.
    #[serde(default)]
    pub accept_body: Option<String>,
    /// Accepted when the answer has this header: `Name`, or `Name: text`
    /// for one whose value holds the text.
    #[serde(default)]
    pub accept_header: Option<String>,
    /// The server's RSA or EC public key, PEM (`@FILE`): the key-confusion
    /// cases sign with its text as an HMAC secret. Never fetched.
    #[serde(default)]
    pub public_key: Option<Secret<String>>,
    /// The key the server signs with, if you have it (`@FILE`): the
    /// `exp:expired` case is signed with it.
    #[serde(default)]
    pub key: Option<Secret<String>>,
    /// Your own RSA or EC private key, PEM (`@FILE`): the `jwk`, `jku` and
    /// `x5u` cases are signed with it.
    #[serde(default)]
    pub own_key: Option<Secret<String>>,
    /// The URL of your key set (JWKS) holding --own-key's public half, put
    /// in the `jku` case. It must be in scope; teapot never fetches it.
    #[serde(default)]
    pub jku: Option<String>,
    /// The URL of your certificate for --own-key, put in the `x5u` case. It
    /// must be in scope; teapot never fetches it.
    #[serde(default)]
    pub x5u: Option<String>,
    /// `get` (default): only a GET or HEAD request. `all`: any method;
    /// every control and case repeats the request.
    #[serde(default)]
    pub methods: Methods,
    /// List the cases, the ones skipped and why, and the sends beside the
    /// units left; send nothing.
    #[serde(default)]
    pub plan: bool,
}

/// One case: what it tests and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaseResult {
    /// Its name (`alg:none`, `key-confusion`, `kid:traversal`, ...).
    pub name: String,
    /// The check its finding is (`token.alg-none`, ...).
    pub check: String,
    /// The mistake an accepted case shows.
    pub mistake: String,
    /// `planned` (`--plan`), `accepted`, `rejected`, `blocked` or
    /// `inconclusive`.
    pub outcome: String,
    /// Why it is blocked or inconclusive: `off-scope`, `challenged`,
    /// `controls-disagree`, `signature-not-verified`, `valid-not-accepted`,
    /// `non-token-accepted`, `invalid-mixed`, `stopped`, `pass-stop`, `budget`,
    /// `send-refused`, `outcome-unknown`, `inherited-key-url-off-scope`.
    /// Null otherwise.
    pub reason: Option<String>,
    /// The URL its `jku` or `x5u` header names.
    pub key_url: Option<String>,
    /// The flow that sent it.
    pub flow: Option<u64>,
    /// Its answer's status.
    pub status: Option<u16>,
    /// The finding an accepted case recorded.
    pub finding: Option<u64>,
}

/// A case not built, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkippedCase {
    /// Its name.
    pub name: String,
    /// `needs-public-key`, `not-asymmetric`, `same-as-given`, `needs-key`,
    /// `needs-own-key`, `needs-jku` or `needs-x5u`.
    pub reason: String,
}

/// The controls' flows and what they said.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Controls {
    /// Sends of each kind.
    pub each: u64,
    /// The valid controls' flows (the token as recorded).
    pub valid: Vec<u64>,
    /// How many of them the oracle accepted.
    pub valid_accepted: u64,
    /// The invalid controls' flows (the signature changed).
    pub invalid: Vec<u64>,
    /// How many of them the oracle accepted.
    pub invalid_accepted: u64,
    /// The non-token controls' flows (base64url text of the token's length,
    /// no dots: not a JWT).
    pub non_token: Vec<u64>,
    /// How many of them the oracle accepted.
    pub non_token_accepted: u64,
    /// `agree` (valid accepted, invalid and non-token refused: the cases
    /// are sent), `signature-not-verified` (valid and invalid accepted,
    /// non-token refused: one finding, no case sent), `inconclusive`, or
    /// null when they did not all come back.
    pub verdict: Option<String>,
    /// Why they are inconclusive: `valid-not-accepted`,
    /// `non-token-accepted` or `invalid-mixed`.
    pub reason: Option<String>,
    /// The `token.signature-not-verified` finding.
    pub finding: Option<u64>,
}

/// What `token attack` did, or with `--plan` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenAttacked {
    /// The job; null with `--plan`.
    pub job: Option<u64>,
    /// `planned` (`--plan`), or the job's end state: `completed`,
    /// `stopped`, `pass-stop`, `budget`, `failed`.
    pub state: String,
    /// Nothing was sent.
    pub plan: bool,
    /// The reference flow.
    pub flow: u64,
    /// Its method.
    pub method: String,
    /// Its path and query, as captured (at most 200 characters, the token
    /// masked).
    pub path: String,
    /// The token's number among the flow's tokens.
    pub occurrence: u32,
    /// Where it is, as `token decode` names it.
    pub location: String,
    /// Its `alg`, a JWS name or `other`. Unverified.
    pub alg: Option<String>,
    /// Copies of the token the request carries (each one replaced).
    pub copies: u64,
    /// The oracle, in words.
    pub oracle: String,
    /// The most requests the run sends (controls and every case that can be
    /// sent), and the job's request budget.
    pub estimate: u64,
    /// Sends that count against a ceiling: with `--plan` the estimate;
    /// after a run, the sends made.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when the pass has
    /// no `requests` ceiling.
    pub units_left: Option<u64>,
    /// Whether `units` fits the ceiling left; null when not metered.
    pub within_ceiling: Option<bool>,
    /// Requests written.
    pub sent: u64,
    /// `completed` (also when the controls show `signature-not-verified`),
    /// `inconclusive` (the controls cannot tell accepted from rejected) or why the
    /// run ended early (`stopped`, `pass-stop`, `budget`, `send-refused`,
    /// `challenged`, `outcome-unknown`, `inherited-key-url-off-scope`); null
    /// with `--plan`.
    pub end: Option<String>,
    /// The controls.
    pub controls: Controls,
    /// Every case built, in order.
    pub cases: Vec<CaseResult>,
    /// The cases not built, and why.
    pub skipped: Vec<SkippedCase>,
    /// One line: `accepted alg:none, signature-removed; 7 rejected`.
    pub summary: String,
}

/// `teapot token attack`.
#[derive(Debug)]
pub struct TokenAttack;

impl Command for TokenAttack {
    type Args = TokenAttackArgs;
    type Output = TokenAttacked;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Send the known JWT forgeries to one flow's endpoint and see which it accepts",
        "attacked",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .about(
        "Runs a job (`jobs list`; kind token-attack) that sends the request of FLOW again with \
         its token replaced by each known forgery: alg none in four spellings, the signature \
         removed, key confusion (alg HS* signed with --public-key's text as the HMAC secret, \
         as given and with a newline added), kid path traversal to /dev/null and an empty kid \
         (both signed with an empty secret), an expired exp (signed with --key, the server's \
         own key), and jwk, jku and x5u headers (signed with --own-key, your own private key; \
         jku and x5u name --jku and --x5u). Every token is built here; a case whose material \
         is not given is skipped, with the reason. The token is the flow's, chosen as `token \
         decode --from` chooses it (--occurrence N), and must be in a header value or the \
         request target as its exact text. A copy the token search still finds once those are \
         replaced (in the body: token-in-body; a header name or an encoded copy: \
         token-elsewhere) or a part it cannot read whole (token-unchecked-part) is refused, \
         and so is a token whose own jku or x5u is not in scope \
         (inherited-key-url-off-scope). An oracle is \
         required: --accept-status, --accept-body and --accept-header (each one given must \
         hold), or --oracle reference, the status class of the flow's own answer. First three \
         controls are sent 3 times each: the token as recorded, the token with its signature \
         changed, and a non-token (random base64url of the token's length, no dots). Every \
         valid control must be accepted and every non-token refused. When every invalid one \
         is refused the cases run; when every invalid one is accepted the endpoint does not \
         verify signatures: one finding (token.signature-not-verified) with the control flows \
         as evidence, and no case is sent. Anything else is inconclusive (exit 3), with the \
         reason, and no case is sent. Then each case is sent once: accepted, \
         rejected, blocked (a jku or x5u URL in its header not in scope, checked again just \
         before the send, is never sent; a challenge) or \
         inconclusive (a stop, the pass or a refused send ended the run, exit 3). Each \
         accepted case is a finding with its flow as evidence. Each send is one unit, \
         admitted by the job (scope, the pass, the window, the per-host rate, stop, audit); \
         --plan lists every case and the sends and sends nothing. Requests go as recorded (no \
         session) to the flow's own destination and follow no redirect. teapot never \
         fetches a jku or x5u URL and starts no service. The token, every forged token and \
         every key are masked in stored flows, the audit log, log lines, findings and exports \
         (registered before any output, --plan too); none is printed, and a part of a path or \
         URL shown that holds a token is shown as (token). A request that is not GET or HEAD is refused (state-changing) unless \
         --methods all (off a terminal it needs --yes). Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .columns(&["job", "state", "estimate", "units", "summary"])
    .ascii_text()
    .args(&[
        ArgHint::positional("flow").flow().value_name("FLOW"),
        ArgHint::flag("occurrence").value_name("N"),
        ArgHint::flag("oracle")
            .value_name("reference")
            .kept(Kept::WordList(ORACLES)),
        ArgHint::flag("accept_status")
            .value_name("CODES")
            .redact(Redaction::Kept),
        ArgHint::flag("accept_body")
            .value_name("TEXT")
            .redact(Redaction::Body),
        ArgHint::flag("accept_header")
            .value_name("NAME[: TEXT]")
            .redact(Redaction::Header),
        ArgHint::flag("public_key").value_name("@FILE|-|PEM"),
        ArgHint::flag("key").value_name("@FILE|-|KEY"),
        ArgHint::flag("own_key").value_name("@FILE|-|PEM"),
        ArgHint::flag("jku").value_name("URL").redact(Redaction::Url),
        ArgHint::flag("x5u").value_name("URL").redact(Redaction::Url),
        ArgHint::flag("plan"),
    ])
    .examples(&[
        Example::new(
            "The cases and the sends, nothing sent",
            "teapot token attack 412 --accept-status 200 --plan",
        ),
        Example::new(
            "Accepted means the body names the user",
            "teapot token attack 412 --accept-body '\"sub\":\"alice\"'",
        ),
        Example::new(
            "Every case: the server's public key, its secret and your own key at an in-scope URL",
            "teapot token attack 412 --oracle reference --public-key @server.pub.pem --key @secret.txt --own-key @mine.pem --jku https://app.example.test/uploads/jwks.json --json",
        ),
    ])
    .workflow(&[
        Example::new("A flow that carries the token", "teapot flows list host:api.example.com --limit 5"),
        Example::new("Read the token", "teapot token decode --from 412"),
        Example::new("Count the sends", "teapot token attack 412 --accept-status 200 --plan --json"),
        Example::new("Run it", "teapot token attack 412 --accept-status 200 --json").output(
            r#"{"attacked":{"job":9,"state":"completed","plan":false,"flow":412,"method":"GET","path":"/api/me","occurrence":1,"location":"request header authorization","alg":"HS256","copies":1,"oracle":"status 200","estimate":16,"units":16,"units_left":null,"within_ceiling":null,"sent":16,"end":"completed","controls":{"each":3,"valid":[413,414,415],"valid_accepted":3,"invalid":[416,417,418],"invalid_accepted":0,"non_token":[419,420,421],"non_token_accepted":0,"verdict":"agree","reason":null,"finding":null},"cases":[{"name":"alg:none","check":"token.alg-none","mistake":"...","outcome":"accepted","reason":null,"key_url":null,"flow":422,"status":200,"finding":3},...],"skipped":[...],"summary":"accepted alg:none; 6 rejected"},"advice":[...]}"#,
        ),
        Example::new("The accepted case", "teapot flows show 422"),
        Example::new("Its finding", "teapot findings show 3"),
    ]);

    fn destructive(args: &TokenAttackArgs) -> Destructive {
        if args.plan || args.methods == Methods::Get {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}

/// Reads `--public-key`, `--key` and `--own-key` given as `-` or `@FILE`,
/// at most 64 KiB each, as `token sign` reads `--key`; standard input gives
/// at most one of them. The CLI calls it before the call is sent.
///
/// # Errors
///
/// Exit 1: two read from standard input, or an input that cannot be read,
/// is not UTF-8 or is over its limit. No error holds the text.
pub fn resolve_input(
    args: &mut serde_json::Value,
    stdin: &mut dyn std::io::Read,
) -> Result<(), crate::registry::CommandError> {
    use teapot_core::token::sign::MAX_KEY_TEXT;

    const FIELDS: [&str; 3] = ["public_key", "key", "own_key"];
    let from_stdin = FIELDS
        .iter()
        .filter(|f| args.get(**f).and_then(serde_json::Value::as_str) == Some("-"))
        .count();
    if from_stdin > 1 {
        return Err(crate::registry::CommandError::usage(
            crate::registry::reason::INVALID_ARGUMENTS,
            "standard input gives one key, not two; give the others as @FILE",
        )
        .with_fix("teapot token attack --help"));
    }
    for field in FIELDS {
        super::token::resolve_text(
            args,
            field,
            MAX_KEY_TEXT,
            super::token_edit::reasons::KEY_TOO_LARGE,
            stdin,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn keys_are_read_like_token_signs_key_and_stdin_gives_one() {
        let mut a = json!({"flow": "412", "key": "-", "own_key": "-"});
        let e = resolve_input(&mut a, &mut &b"x"[..]).expect_err("two from stdin");
        assert_eq!(e.reason(), crate::registry::reason::INVALID_ARGUMENTS);
        let mut a = json!({"flow": "412", "key": "-", "public_key": "@@pem"});
        resolve_input(&mut a, &mut &b"PUBLIC-TEST-secret\n"[..]).expect("read");
        assert_eq!(
            a,
            json!({"flow": "412", "key": "PUBLIC-TEST-secret", "public_key": "@pem"})
        );
    }
}
