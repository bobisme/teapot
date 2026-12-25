//! Handler of `token attack` over `crate::token_attack`.
//!
//! Job kind `token-attack`. Owner: bn-1hvi (M6.5, notes/m6-5-layout.md).
//! Types: `teapot_api::commands::token_attack`; its module doc is the
//! contract.
//!
//! 1. The oracle: `--accept-*` or `--oracle reference`, one of the two
//!    ways; none is refused (`no-oracle`).
//! 2. The flow (`@last` waits for the store), its request whole, as a new
//!    send starts from it (`replay_source`), its method (not GET or HEAD
//!    needs `--methods all`).
//! 3. The token, as `token decode --from FLOW --occurrence N` takes it
//!    (`super::token::take`). At once, before any output: the token, its
//!    claims and signature on their own, and every key are registered with
//!    the literal masker (`teapot_core::redact::literal`).
//! 4. Its exact text in a header value or the target; once those copies
//!    are replaced, the same search over the request finds no other copy
//!    in any view and reads every part whole (`select::left_in`).
//! 5. Every `jku` and `x5u` of the token's own header in scope; the cases
//!    (`teapot_core::token::attack::cases`), each placed in the request; a
//!    case with any `jku` or `x5u` not in scope is `blocked` and not sent.
//!    Every forged token is registered too. The estimate is the job's
//!    request budget. `--plan` stops here.
//! 6. A job of kind `token-attack` runs [`crate::token_attack::run`]; each
//!    accepted case is recorded as a finding; the command waits for the
//!    store.
//!
//! Engine-only: it sends.

use std::fmt::Write as _;
use std::future::Future;

use asupersync::Cx;
use serde_json::json;
use teapot_api::commands::token::TokenInput;
use teapot_api::commands::token_attack::{
    CONTROLS, CaseResult, Controls, JOB_KIND, Methods, SkippedCase, TokenAttack, TokenAttackArgs,
    TokenAttacked, reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, CommandLine, Failure as _, Handler, Reply, Withheld, reason,
};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, Severity,
};
use teapot_core::flow::{ConnectionFacts, Destination, FlowId, Request};
use teapot_core::redact::literal::{self, LiteralError};
use teapot_core::scope::Scope;
use teapot_core::shape::{Input, Shape};
use teapot_core::token::attack::{self, AttackError, Material, Oracle};
use teapot_core::token::select::{self, Left};

use super::flows::{open_reader, written};
use super::flows_minimise::request_body;
use super::flows_replay::{destination, resolve};
use super::jobs::challenge_result;
use super::token::{Origin as TokenOrigin, RequestView, take};
use super::token_edit::make_error;
use crate::authz::is_safe_method;
use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport};
use crate::gate::scope::dry_check;
use crate::jobs::{JobOutcome, JobSpec, StartError};
use crate::replay::{Message, body_note, noted, replay_source};
use crate::token_attack::{Env, Plan, PlannedCase, RunOutcome, Target, Verdict, run, url_in_scope};

/// Most characters of the path shown.
const PATH_SHOWN: usize = 200;

/// The fix of a usage error.
const FIX: &str = "teapot token attack --help";

/// The controls' verdict when the endpoint does not verify signatures.
const SIGNATURE_NOT_VERIFIED: &str = "signature-not-verified";

/// Its finding's check.
const CHECK_NOT_VERIFIED: &str = "token.signature-not-verified";

/// Who runs the shared checks before a send (bn-2r2w: `token edit|sign
/// --apply` runs them too): the fix of a refusal, and what goes in the
/// token's place, in words.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Caller {
    /// The fix of a usage refusal.
    pub(crate) fix: &'static str,
    /// What is sent in the token's place: `every forged one`.
    pub(crate) sent: &'static str,
    /// What carries the token's own key URLs to the endpoint.
    pub(crate) carries: &'static str,
}

/// `token attack`.
const ATTACK: Caller = Caller {
    fix: FIX,
    sent: "every forged one",
    carries: "every valid and invalid control carries it",
};

/// Captured text (the flow's method, path, a key URL): every part that
/// holds a token, or a secret of `known`, withheld ([`Withheld::text`], the
/// one withholding function), then recorded and fitted for the output: in
/// that order, as a secret that was cut is not found any more.
pub(crate) fn shown(text: &str, max: usize, known: &Withheld) -> String {
    let recorded = teapot_api::registry::message_for_record(&known.text(text));
    let text = recorded.as_str();
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

fn usage(reason: &'static str, message: impl Into<String>) -> CommandError {
    CommandError::usage(reason, message.into()).with_fix(FIX)
}

/// The oracle the flags give, without the reference class (read from the
/// flow later); `true` when it is `--oracle reference`.
fn oracle_of(args: &TokenAttackArgs, known: &Withheld) -> Result<(Oracle, bool), CommandError> {
    let explicit =
        args.accept_status.is_some() || args.accept_body.is_some() || args.accept_header.is_some();
    let reference = match args.oracle.as_deref() {
        None => false,
        Some("reference") => true,
        Some(_) => {
            return Err(usage(
                reasons::BAD_ORACLE,
                "--oracle takes one word, reference: the status class of the flow's own answer",
            ));
        }
    };
    if reference && explicit {
        return Err(usage(
            reasons::ORACLE_CONFLICT,
            "--oracle reference and --accept-status, --accept-body or --accept-header are two oracles: give one of them",
        ));
    }
    if !reference && !explicit {
        return Err(CommandError::usage(
            reasons::NO_ORACLE,
            "say what an accepted token's answer looks like: --accept-status 200, --accept-body TEXT or --accept-header 'Name: text' (each one given must hold), or --oracle reference for the status class of the flow's own answer; nothing is guessed",
        )
        .with_fix("teapot token attack @last --accept-status 200 --plan"));
    }
    let mut oracle = Oracle::default();
    if let Some(list) = &args.accept_status {
        for word in list.split(',').map(str::trim) {
            let code = word
                .parse::<u16>()
                .ok()
                .filter(|c| (100..=599).contains(c))
                .ok_or_else(|| {
                    usage(
                        reasons::BAD_ORACLE,
                        format!(
                            "--accept-status takes status codes 100 to 599, comma-separated; `{}` is not one",
                            teapot_core::redact::cut_for_message(&known.text(word), 16)
                        ),
                    )
                })?;
            oracle.statuses.push(code);
        }
    }
    if let Some(body) = &args.accept_body {
        if body.is_empty() {
            return Err(usage(
                reasons::BAD_ORACLE,
                "--accept-body is empty: every answer holds the empty text",
            ));
        }
        oracle.body = Some(body.as_bytes().to_vec());
    }
    if let Some(header) = &args.accept_header {
        let (name, value) = match header.split_once(':') {
            Some((n, v)) => (n.trim(), Some(v.trim())),
            None => (header.trim(), None),
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(usage(
                reasons::BAD_ORACLE,
                "--accept-header is `Name` or `Name: text`, with a header name before the colon",
            ));
        }
        let value = value
            .filter(|v| !v.is_empty())
            .map(|v| v.as_bytes().to_vec());
        oracle.header = Some((name.to_owned(), value));
    }
    Ok((oracle, reference))
}

fn attack_error(error: &AttackError) -> CommandError {
    use teapot_api::commands::token_edit::reasons as edit;
    match error {
        // The case's name is in the advice of a plan; the reason is the
        // edit's.
        AttackError::Token(e) | AttackError::Key(e) | AttackError::Case { error: e, .. } => {
            make_error(e, FIX)
        }
        AttackError::PublicKey(_) => usage(edit::KEY_MISMATCH, error.to_string()),
        AttackError::OwnKey(k) => usage(
            if k.is_mismatch() {
                edit::KEY_MISMATCH
            } else {
                edit::BAD_KEY
            },
            error.to_string(),
        ),
    }
}

/// Refuses a `--jku` or `--x5u` that is not a URL a case may name. The
/// message names the flag, never the URL: it is the operator's text and
/// may hold a token.
fn key_url(flag: &str, url: Option<&str>) -> Result<(), CommandError> {
    let Some(url) = url else {
        return Ok(());
    };
    super::requests::parse_url(url).map(|_| ()).map_err(|_| {
        usage(
            reasons::BAD_KEY_URL,
            format!(
                "{flag} takes an http or https URL with a host, no user information (user@host), no space and no control character"
            ),
        )
    })
}

/// Refuses a secret the literal masker could not hold whole. `pem`: a PEM
/// key, whose banners and a short last line are not secret enough to
/// refuse it for. Run on every secret before any is registered, and by
/// `--plan`, so a refusal leaves nothing registered.
fn check_mask(what: &str, secret: &str, pem: bool) -> Result<(), CommandError> {
    check_mask_for(what, secret, pem, FIX)
}

/// [`check_mask`] with the caller's fix.
fn check_mask_for(
    what: &str,
    secret: &str,
    pem: bool,
    fix: &'static str,
) -> Result<(), CommandError> {
    let bytes = secret.as_bytes();
    if attack::maskable(bytes).is_empty() || (!pem && attack::unmaskable(bytes) > 0) {
        return Err(CommandError::usage(
            reasons::UNMASKABLE_SECRET,
            format!(
                "{what} is too short, or broken by spaces into words too short, for the masker to keep it out of stored flows and logs: every run of its characters must be at least {} long",
                attack::MIN_PART
            ),
        )
        .with_fix(fix));
    }
    Ok(())
}

/// Whether `secret` is a PEM key: its banners and a short last line are
/// not secret enough to refuse it for ([`check_mask`]).
pub(crate) fn is_pem(secret: &str) -> bool {
    secret.trim_start().starts_with("-----BEGIN")
}

/// A secret, its parts registered with the literal masker.
fn mask(what: &str, secret: &str, pem: bool) -> Result<(), CommandError> {
    check_mask(what, secret, pem)?;
    for part in attack::maskable(secret.as_bytes()) {
        literal::register(part).map_err(|e| match e {
            LiteralError::Full => CommandError::system(
                reasons::MASK_FULL,
                format!("{e}: restart the engine to send more tokens"),
            ),
            LiteralError::Shape => CommandError::system(reason::INTERNAL, e.to_string()),
        })?;
    }
    Ok(())
}

/// The endpoint of the reference request: its shape. No part of it holds
/// a token or a secret of `known`.
fn endpoint_of(destination: &Destination, request: &Request, known: &Withheld) -> Option<Endpoint> {
    let shape = Shape::of(&Input::from_request(destination, request, &[])?);
    // A finding's endpoint comes from the request too: no part of it may
    // hold a token.
    Some(Endpoint {
        shape_key: known.text(shape.key().as_str()),
        scheme: shape.scheme().to_owned(),
        host: known.text(shape.host()),
        port: shape.port(),
        method: known.text(shape.method()),
        template: known.text(shape.template()),
    })
}

/// What would refuse `message` to `target` once the call is confirmed, as far as that can
/// be told without sending: the scope, and whether a job may start.
pub(crate) fn may_send(
    ctx: &EngineCtx,
    message: &Message,
    target: &Target,
) -> Result<(), CommandError> {
    if let Message::Request { request, .. } = message {
        let (scope, facts) = (ctx.scope.current(), ConnectionFacts::default());
        dry_check(&scope, request, &facts, &target.destination)
            .map_err(|refusal| CommandError::from(&refusal))?;
    }
    ctx.jobs.may_start().map_err(|e| start_error(&e))
}

/// Everything decided before a send.
struct Planned {
    /// What [`hold`] registers before it.
    held: Secrets,
    /// What to say of the stored request ([`body_note`]).
    notes: Vec<Advice>,
    target: Target,
    plan: Plan,
    endpoint: Option<Endpoint>,
    out: TokenAttacked,
}

/// The secrets of one attack, each `(what, text, pem)`.
pub(crate) type Secrets = Vec<(String, String, bool)>;

/// Adds `secrets` to `known` as [`hold`] registers them: whole, and in the parts the
/// masker holds them in, such as a line of a PEM key. And the start of each part, as a
/// message may have cut what was typed. One too short to be held is left out: it would
/// match any text.
pub(crate) fn know(known: &mut Withheld, secrets: &Secrets) {
    for (_, secret, _) in secrets {
        let parts = attack::maskable(secret.as_bytes());
        if !parts.is_empty() {
            known.add(&**secret);
        }
        for part in parts {
            known.add(String::from_utf8_lossy(part));
            known.add(String::from_utf8_lossy(&part[..attack::MIN_PART]));
        }
    }
}

/// A token as [`hold`] takes it: whole, its claims and its signature. A claims or a
/// signature too short to be held is left out, such as the empty one of `alg: none`.
pub(crate) fn token_secrets(what: &str, token: &str) -> Secrets {
    let masks = attack::token_masks(token).into_iter();
    masks
        .map(|t| (what.to_owned(), t.to_owned(), false))
        .collect()
}

/// Refuses secrets that [`hold`] could not register whole. Registers none.
pub(crate) fn check_hold(secrets: &Secrets, caller: Caller) -> Result<(), CommandError> {
    for (what, secret, pem) in secrets {
        check_mask_for(what, secret, *pem, caller.fix)?;
    }
    Ok(())
}

/// Every secret checked first, then every one registered, so a refusal
/// leaves none of this list half held. The one way `token attack` and
/// `token edit|sign --apply` register a token or a key.
///
/// Only a call that sends does it, just before: a registered value stays for the life of
/// the process, and there is room for `literal::MAX_LITERALS`, so a plan, or a call that
/// was not confirmed, must take none of it (cr-3b3odd). A value it has already takes no
/// other place. Of the 4,096 places, `token attack` with every case and RSA keys takes 106
/// for a usual RS256 token, keys included, and 699 for the largest token that is read.
pub(crate) fn hold(secrets: &Secrets, caller: Caller) -> Result<(), CommandError> {
    check_hold(secrets, caller)?;
    for (what, secret, pem) in secrets {
        mask(what, secret, *pem)?;
    }
    Ok(())
}

/// The key URLs `token`'s header names, when every one is in `scope`;
/// otherwise the field of the first that is not (or cannot be read).
pub(crate) fn key_urls_in_scope(scope: &Scope, token: &str) -> Result<Vec<String>, &'static str> {
    let urls = attack::key_urls(token)?;
    match urls
        .iter()
        .find(|(_, url)| !matches!(url_in_scope(scope, url), Ok(true)))
    {
        Some((field, _)) => Err(field),
        None => Ok(urls.into_iter().map(|(_, url)| url).collect()),
    }
}

/// Refuses a request that still holds the token once every copy the
/// caller replaces is replaced, or that the search cannot read whole: the
/// search `token decode --from` uses, over the request as each send
/// carries it (`select::left_in`). The one test of where a token is left,
/// for `token attack` and `token edit|sign --apply`. Where a copy is is
/// shown withheld as every field beside the token is (`known`).
pub(crate) fn refuse_left(
    id: FlowId,
    left: Result<(), Left>,
    caller: Caller,
    known: &Withheld,
) -> Result<(), CommandError> {
    let refused =
        |reason, message: String| CommandError::usage(reason, message).with_fix(caller.fix);
    let sent = caller.sent;
    match left {
        Ok(()) => Ok(()),
        Err(Left::Copy(at)) if at.starts_with("request body") => Err(refused(
            reasons::TOKEN_IN_BODY,
            format!(
                "flow {id}'s request body holds the token too, and a token in the body is not replaced, so it would go beside {sent}; it is at {}",
                known.text(&at)
            ),
        )),
        Err(Left::Copy(at)) => Err(refused(
            reasons::TOKEN_ELSEWHERE,
            format!(
                "flow {id}'s request still holds the token once its copies in header values and the target are replaced, and only its exact text there is replaced, so it would go beside {sent}; it is at {}",
                known.text(&at)
            ),
        )),
        Err(Left::Unchecked(gap)) => Err(refused(
            reasons::TOKEN_UNCHECKED_PART,
            format!(
                "flow {id}'s request cannot be searched whole for another copy of the token ({}), and a part that cannot be read may hold one: nothing is sent",
                gap.describe()
            ),
        )),
    }
}

/// The token's own header names a key URL that is not in scope.
pub(crate) fn inherited_off_scope(id: FlowId, field: &str, caller: Caller) -> CommandError {
    let what = if field == "header" {
        "a header that cannot be read to check its jku and x5u".to_owned()
    } else {
        format!("a {field} that is not an in-scope URL")
    };
    CommandError::usage(
        reasons::INHERITED_KEY_URL_OFF_SCOPE,
        format!(
            "the token of flow {id} has {what}: {} to a verifier that may fetch it, so nothing is sent (add the URL's host to the scope, or take another token)",
            caller.carries
        ),
    )
    .with_fix(caller.fix)
}

#[allow(clippy::too_many_lines, reason = "the checks of one plan, in order")]
async fn plan(
    ctx: &EngineCtx,
    args: &TokenAttackArgs,
    known: &mut Withheld,
) -> Result<Planned, CommandError> {
    let given = [
        ("--public-key", &args.public_key),
        ("--key", &args.key),
        ("--own-key", &args.own_key),
    ];
    let given = given.into_iter().filter_map(|(what, secret)| {
        let secret = secret.as_ref()?.expose();
        Some((what.to_owned(), secret.clone(), is_pem(secret)))
    });
    let mut keys: Secrets = given.collect();
    know(known, &keys);
    let (mut oracle, reference) = oracle_of(args, known)?;
    key_url("--jku", args.jku.as_deref())?;
    key_url("--x5u", args.x5u.as_deref())?;
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let (id, flow, _) = resolve(&reader, &written, &args.flow)?;
    let body = request_body(&reader, id, &flow)?;
    let view = RequestView::of(&reader, id, &flow)?;
    drop(reader);
    let from = id.0.to_string();
    let taken = take(
        ctx,
        TokenInput {
            token: None,
            from: Some(&from),
            occurrence: args.occurrence,
        },
    )
    .await?;
    let text = taken.text.as_str();
    let material = Material {
        public_key: args.public_key.as_ref().map(|s| s.expose().as_str()),
        key: args.key.as_ref().map(|s| s.expose().as_str()),
        own_key: args.own_key.as_ref().map(|s| s.expose().as_str()),
        jku: args.jku.as_deref(),
        x5u: args.x5u.as_deref(),
    };
    // Held before the first send: the token, its claims and signature on their
    // own, and every key.
    let mut held = token_secrets("the token", text);
    know(known, &held);
    held.append(&mut keys);
    check_hold(&held, ATTACK)?;
    let (method, target_text) = flow.request.line.as_ref().map_or_else(
        || (String::new(), String::new()),
        |l| {
            (
                String::from_utf8_lossy(l.method.as_bytes()).into_owned(),
                String::from_utf8_lossy(l.target.as_bytes()).into_owned(),
            )
        },
    );
    if args.methods == Methods::Get && !is_safe_method(&method) {
        return Err(CommandError::usage(
            reasons::STATE_CHANGING,
            format!(
                "flow {id} is a {} request: every control and case would repeat it, and a method other than GET or HEAD may change state on the target each time",
                shown(&method, 16, known)
            ),
        )
        .with_fix(CommandLine::with_ids(
            "teapot token attack {} --accept-status 200 --methods all --yes",
            &[&id],
        )));
    }
    if reference {
        let class = flow
            .response
            .as_ref()
            .and_then(teapot_core::flow::Response::status)
            .map(|s| s / 100)
            .ok_or_else(|| {
                usage(
                    reasons::BAD_ORACLE,
                    format!("--oracle reference: flow {id} has no answer, so it has no status class to compare with"),
                )
            })?;
        oracle.class = Some(class);
    }
    let destination = destination(id, &flow)?;
    let TokenOrigin::Flow {
        occurrence,
        location,
        ..
    } = &taken.origin
    else {
        return Err(CommandError::system(
            reason::INTERNAL,
            "the token was not taken from the flow",
        ));
    };
    let (occurrence, location) = (*occurrence, known.text(location));
    if !location.starts_with("request ") {
        return Err(CommandError::usage(
            reasons::TOKEN_NOT_IN_REQUEST,
            format!(
                "token {occurrence} of flow {id} is in the answer ({location}), not the request: the attack replaces the token the request sends"
            ),
        )
        .with_fix(CommandLine::with_ids("teapot token decode --from {}", &[&id])));
    }
    let request = replay_source(&flow)?;
    let copies = attack::place(&request, text, text).count;
    if copies == 0 {
        return Err(usage(
            reasons::TOKEN_NOT_PLACED,
            format!(
                "token {occurrence} of flow {id} ({location}) is not in a header value or the request target as its exact text (it may be encoded, in the body or in a header name), so no forged token could take its place"
            ),
        ));
    }
    let garbage = attack::non_token_control(text).ok_or_else(|| {
        CommandError::system(
            reason::INTERNAL,
            "the system gave no random bytes for the non-token control",
        )
    })?;
    // Every part the attack does not replace, searched as `--from` did.
    let placed = attack::place(&request, text, &garbage).request;
    refuse_left(
        id,
        select::left_in(
            view.message(
                &placed.headers,
                placed.line.as_ref().map(|l| l.target.as_bytes()),
            ),
            text,
        ),
        ATTACK,
        known,
    )?;
    let (built, skipped) = attack::cases(text, &material).map_err(|e| attack_error(&e))?;
    let invalid = attack::invalid_control(text).map_err(|e| make_error(&e, FIX))?;
    let mut forged = token_secrets("the invalid control", &invalid);
    for case in &built {
        forged.append(&mut token_secrets(
            &format!("case {}", case.info.name),
            &case.token,
        ));
    }
    know(known, &forged);
    // The token's own key URLs: the valid and invalid controls carry them.
    let scope = ctx.scope.current();
    let mut key_urls = Vec::new();
    for token in [text, invalid.as_str()] {
        key_urls =
            key_urls_in_scope(&scope, token).map_err(|f| inherited_off_scope(id, f, ATTACK))?;
    }

    let message = |token: &str| Message::Request {
        request: Box::new(attack::place(&request, text, token).request),
        body: body.clone(),
    };
    let mut cases = Vec::new();
    let mut rows = Vec::new();
    // Of the forged tokens those that are sent are held, and each one's claims and
    // signature on their own: a server may repeat one of them (cr-6ova8z).
    let mut sent = token_secrets("the invalid control", &invalid);
    for case in &built {
        // Every key URL of the case's header, its own and the token's.
        let urls = key_urls_in_scope(&scope, &case.token).ok();
        rows.push(CaseResult {
            name: case.info.name.to_owned(),
            check: case.info.check.to_owned(),
            mistake: case.info.mistake.to_owned(),
            outcome: if urls.is_some() { "planned" } else { "blocked" }.to_owned(),
            reason: urls.is_none().then(|| "off-scope".to_owned()),
            key_url: case.key_url.as_deref().map(|u| shown(u, PATH_SHOWN, known)),
            flow: None,
            status: None,
            finding: None,
        });
        if let Some(urls) = urls {
            sent.append(&mut token_secrets(
                &format!("case {}", case.info.name),
                &case.token,
            ));
            cases.push((
                rows.len() - 1,
                PlannedCase {
                    info: case.info,
                    message: message(&case.token),
                    key_urls: urls,
                },
            ));
        }
    }
    check_hold(&sent, ATTACK)?;
    held.append(&mut sent);
    let estimate = 3 * CONTROLS + cases.len() as u64;
    let units_left = ctx.jobs.plan(estimate, Some(estimate)).ceiling_left;
    let path = shown(&target_text, PATH_SHOWN, known);
    let listed = format!("{} {path}", shown(&method, 16, known));
    let out = TokenAttacked {
        job: None,
        state: "planned".to_owned(),
        plan: false,
        flow: id.0,
        method: shown(&method, 16, known),
        path,
        occurrence,
        location,
        alg: select::alg_label(&taken.token).map(str::to_owned),
        copies: copies as u64,
        oracle: known.text(&oracle.describe()),
        estimate,
        units: estimate,
        units_left,
        within_ceiling: units_left.map(|left| estimate <= left),
        sent: 0,
        end: None,
        controls: Controls {
            each: CONTROLS,
            ..Controls::default()
        },
        cases: rows,
        skipped: skipped
            .iter()
            .map(|s| SkippedCase {
                name: s.info.name.to_owned(),
                reason: s.reason.to_owned(),
            })
            .collect(),
        summary: String::new(),
    };
    let endpoint = endpoint_of(&destination, &request, known);
    let plan = Plan {
        valid: message(text),
        invalid: message(&invalid),
        garbage: message(&garbage),
        key_urls,
        cases: cases.iter().map(|(_, c)| c.clone()).collect(),
        oracle,
    };
    let mut out = out;
    // Which output row each planned case fills.
    let order: Vec<usize> = cases.iter().map(|(i, _)| *i).collect();
    out.summary = format!(
        "{} cases planned, {} skipped, {} blocked; {} requests",
        order.len(),
        out.skipped.len(),
        out.cases.len() - order.len(),
        estimate
    );
    Ok(Planned {
        held,
        notes: body_note(&flow).into_iter().collect(),
        target: Target {
            flow: id,
            destination,
            listed,
        },
        plan,
        endpoint,
        out,
    })
}

fn rows_of(out: &TokenAttacked) -> Vec<usize> {
    out.cases
        .iter()
        .enumerate()
        .filter(|(_, c)| c.outcome == "planned")
        .map(|(i, _)| i)
        .collect()
}

/// `--plan`: the cases and the sends beside what is left.
fn planned_reply(mut out: TokenAttacked) -> Reply<TokenAttacked> {
    out.plan = true;
    let names: Vec<&str> = out
        .cases
        .iter()
        .filter(|c| c.outcome == "planned")
        .map(|c| c.name.as_str())
        .collect();
    let mut words = format!(
        "nothing was sent: {} requests ({} valid, {} invalid and {} non-token controls, then {}: {}); {} units left of the pass ceiling",
        out.estimate,
        CONTROLS,
        CONTROLS,
        CONTROLS,
        names.len(),
        names.join(", "),
        out.units_left
            .map_or_else(|| "unmetered".to_owned(), |n| n.to_string()),
    );
    // Every case not planned, by name and why.
    let blocked: Vec<String> = out
        .cases
        .iter()
        .filter(|c| c.outcome == "blocked")
        .map(|c| format!("{} ({})", c.name, c.reason.as_deref().unwrap_or("blocked")))
        .collect();
    let skipped: Vec<String> = out
        .skipped
        .iter()
        .map(|s| format!("{} ({})", s.name, s.reason))
        .collect();
    for (what, list) in [("blocked", blocked), ("skipped", skipped)] {
        if !list.is_empty() {
            let _ = write!(words, "; {what}: {}", list.join(", "));
        }
    }
    let over = out.units_left.filter(|left| out.estimate > *left);
    let bound = out.estimate;
    let mut reply = Reply::new(out).advise(Advice::new(AdviceLevel::Info, "plan", words));
    if let Some(left) = over {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-over-pass",
            format!(
                "the {bound} requests are more than the {left} units the pass has left: the run would end at the ceiling (pass-stop) with cases not judged"
            ),
        ));
    }
    reply
}

pub(crate) fn start_error(e: &StartError) -> CommandError {
    CommandError::new(e.class(), e.reason(), e.to_string()).with_failure_fix(&e)
}

fn spec(p: &Planned) -> JobSpec {
    JobSpec::new(
        JOB_KIND,
        json!({
            "flow": p.out.flow,
            "occurrence": p.out.occurrence,
            "cases": p.plan.cases.iter().map(|c| c.info.name).collect::<Vec<_>>(),
            "estimate": p.out.estimate,
        }),
    )
    .max_requests(p.out.estimate)
}

fn fill(out: &mut TokenAttacked, done: &RunOutcome) {
    let ids = |sent: &[crate::token_attack::ControlSent]| -> Vec<u64> {
        sent.iter().filter_map(|c| c.flow.map(|f| f.0)).collect()
    };
    out.controls.valid = ids(&done.valid);
    out.controls.invalid = ids(&done.invalid);
    out.controls.non_token = ids(&done.garbage);
    let accepted = |sent: &[crate::token_attack::ControlSent]| -> u64 {
        sent.iter().filter(|c| c.accepted).count() as u64
    };
    out.controls.valid_accepted = accepted(&done.valid);
    out.controls.invalid_accepted = accepted(&done.invalid);
    out.controls.non_token_accepted = accepted(&done.garbage);
    out.controls.verdict = done.verdict.map(|v| v.as_str().to_owned());
    out.controls.reason = done.verdict.and_then(Verdict::reason).map(str::to_owned);
    for (row, case) in rows_of(out).into_iter().zip(&done.cases) {
        let r = &mut out.cases[row];
        case.judged.as_str().clone_into(&mut r.outcome);
        r.reason = case.judged.reason().map(str::to_owned);
        r.flow = case.flow.map(|f| f.0);
        r.status = case.status;
    }
    out.sent = done.sent;
    out.units = done.sent;
    out.end = Some(
        match (&done.stop, done.verdict) {
            (Some(stop), _) => stop.reason(),
            (None, Some(Verdict::Agree | Verdict::SignatureNotVerified)) => "completed",
            (None, _) => reasons::INCONCLUSIVE,
        }
        .to_owned(),
    );
    out.summary = summary(out);
}

/// `accepted alg:none, signature-removed; 5 rejected; 1 blocked`.
fn summary(out: &TokenAttacked) -> String {
    if out.controls.verdict.as_deref() == Some(SIGNATURE_NOT_VERIFIED) {
        return "signature not verified: the token with its signature changed passed the oracle and a non-token did not; no case sent".to_owned();
    }
    let named = |outcome: &str| -> Vec<&str> {
        out.cases
            .iter()
            .filter(|c| c.outcome == outcome)
            .map(|c| c.name.as_str())
            .collect()
    };
    let accepted = named("accepted");
    let mut parts = vec![if accepted.is_empty() {
        "none accepted".to_owned()
    } else {
        format!("accepted {}", accepted.join(", "))
    }];
    for word in ["rejected", "blocked", "inconclusive"] {
        let n = named(word).len();
        if n > 0 {
            parts.push(format!("{n} {word}"));
        }
    }
    parts.join("; ")
}

/// The job's stored result: names and counts, never a token.
fn stored(out: &TokenAttacked) -> serde_json::Value {
    json!({
        "flow": out.flow,
        "sent": out.sent,
        "estimate": out.estimate,
        "end": out.end,
        "controls": out.controls.verdict,
        "cases": out.cases.iter().map(|c| json!({
            "name": c.name,
            "outcome": c.outcome,
            "flow": c.flow,
        })).collect::<Vec<_>>(),
    })
}

fn title(check: &str) -> &'static str {
    match check {
        "token.alg-none" => "A JWT with alg none is accepted",
        "token.signature-not-checked" => "A JWT without a signature is accepted",
        "token.key-confusion" => "A JWT signed with the public key as an HMAC secret is accepted",
        "token.kid-injection" => "A JWT whose kid names an empty key is accepted",
        "token.expired-accepted" => "An expired JWT is accepted",
        "token.jwk-trusted" => "A JWT signed with the key its own jwk header holds is accepted",
        "token.jku-trusted" => "A JWT whose jku header names another key set is accepted",
        CHECK_NOT_VERIFIED => "A JWT with a changed signature is accepted",
        _ => "A JWT whose x5u header names another certificate is accepted",
    }
}

fn remediation(check: &str) -> &'static str {
    match check {
        "token.expired-accepted" => {
            "Check exp (and nbf) on every token, with at most a small, fixed leeway."
        }
        CHECK_NOT_VERIFIED => {
            "Verify every token's signature with the server's own key before reading its claims; refuse the request when it does not verify."
        }
        "token.kid-injection" => {
            "Look kid up in a fixed set of known keys; never use it as a path or a query, and refuse a token whose kid names no key."
        }
        _ => {
            "Verify with a fixed algorithm and key chosen by the server, never by the token: refuse alg none, an empty signature, an alg other than the expected one, and any key or key URL the token names (jwk, jku, x5u) that is not on a server-side allow list."
        }
    }
}

/// The controls as evidence: the valid ones as the baseline, the invalid
/// ones in `invalid` (the evidence itself when they are what was accepted)
/// and the non-token ones as controls.
fn control_evidence(c: &Controls, invalid: EvidenceRole) -> Vec<Evidence> {
    let invalid_first = matches!(invalid, EvidenceRole::Evidence);
    let valid = c
        .valid
        .iter()
        .map(|f| (*f, EvidenceRole::Baseline, "valid control"));
    let changed = c.invalid.iter().map(|f| (*f, invalid, "invalid control"));
    let non_token = c
        .non_token
        .iter()
        .map(|f| (*f, EvidenceRole::Control, "non-token control"));
    let rows: Vec<_> = if invalid_first {
        changed.chain(valid).chain(non_token).collect()
    } else {
        valid.chain(changed).chain(non_token).collect()
    };
    rows.into_iter()
        .map(|(flow, role, what)| Evidence {
            flow: Some(FlowId(flow)),
            role,
            note: json!({ "control": what }),
        })
        .collect()
}

/// Records the one `signature-not-verified` finding, with the control
/// flows as its evidence; the controls get its id.
async fn record_not_verified(
    ctx: &EngineCtx,
    cx: &Cx,
    endpoint: &Endpoint,
    out: &mut TokenAttacked,
    job: u64,
) -> Result<(), String> {
    let info = CheckInfo {
        id: CHECK_NOT_VERIFIED.to_owned(),
        title: title(CHECK_NOT_VERIFIED).to_owned(),
        description: format!(
            "token attack sent the request of flow {} {CONTROLS} times each with the token as recorded, with its signature changed and with a non-token in its place: the first two passed the oracle ({}) and the non-token did not, so the endpoint reads the token without verifying its signature.",
            out.flow, out.oracle
        ),
        remediation: remediation(CHECK_NOT_VERIFIED).to_owned(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        source: FindingSource::Builtin,
    };
    let mut report = CheckReport::new(endpoint.clone());
    report.detail = json!({
        "case": SIGNATURE_NOT_VERIFIED,
        "oracle": out.oracle,
        "location": out.location,
        "alg": out.alg,
    });
    report.evidence = control_evidence(&out.controls, EvidenceRole::Evidence);
    report.job = Some(job);
    let done = ctx
        .findings
        .record(cx, &info, report)
        .await
        .map_err(|e| e.reason().to_owned())?;
    out.controls.finding = u64::try_from(done.recorded.id).ok();
    Ok(())
}

/// Records a finding for each accepted case; the row of each gets its id.
async fn record_findings(
    ctx: &EngineCtx,
    cx: &Cx,
    p: &Planned,
    out: &mut TokenAttacked,
    job: u64,
) -> Vec<String> {
    let mut failures = Vec::new();
    let Some(endpoint) = &p.endpoint else {
        if out.cases.iter().any(|c| c.outcome == "accepted")
            || out.controls.verdict.as_deref() == Some(SIGNATURE_NOT_VERIFIED)
        {
            failures.push("the request has no endpoint shape".to_owned());
        }
        return failures;
    };
    let controls = control_evidence(&out.controls, EvidenceRole::Control);
    if out.controls.verdict.as_deref() == Some(SIGNATURE_NOT_VERIFIED)
        && let Err(e) = record_not_verified(ctx, cx, endpoint, out, job).await
    {
        failures.push(format!("{SIGNATURE_NOT_VERIFIED}: {e}"));
    }
    for row in &mut out.cases {
        if row.outcome != "accepted" {
            continue;
        }
        let Some(flow) = row.flow else { continue };
        let severity = if row.check == "token.expired-accepted" {
            Severity::Medium
        } else {
            Severity::High
        };
        let info = CheckInfo {
            id: row.check.clone(),
            title: title(&row.check).to_owned(),
            description: format!(
                "token attack sent the request of flow {} with the token replaced by the {} forgery, and the answer passed the oracle ({}) as the token as recorded did and the token with its signature changed did not: {}.",
                out.flow, row.name, out.oracle, row.mistake
            ),
            remediation: remediation(&row.check).to_owned(),
            severity,
            confidence: Confidence::Firm,
            source: FindingSource::Builtin,
        };
        let mut report = CheckReport::new(endpoint.clone());
        report.detail = json!({
            "case": row.name,
            "status": row.status,
            "oracle": out.oracle,
            "location": out.location,
            "alg": out.alg,
            "key_url": row.key_url,
        });
        report.evidence = std::iter::once(Evidence {
            flow: Some(FlowId(flow)),
            role: EvidenceRole::Evidence,
            note: json!({ "case": row.name, "status": row.status }),
        })
        .chain(controls.iter().cloned())
        .collect();
        report.job = Some(job);
        match ctx.findings.record(cx, &info, report).await {
            Ok(done) => row.finding = u64::try_from(done.recorded.id).ok(),
            Err(e) => failures.push(format!("{}: {}", row.name, e.reason())),
        }
    }
    failures
}

fn end_job(job: crate::jobs::JobHandle, out: &TokenAttacked, done: &RunOutcome) -> JobOutcome {
    let result = stored(out);
    match &done.stop {
        Some(crate::token_attack::Stop::Blocked { .. }) => {
            job.fail("challenged", "a challenge answered", result)
        }
        Some(crate::token_attack::Stop::Unknown { .. }) => {
            job.fail("outcome-unknown", "an answer did not come whole", result)
        }
        _ => job.finish(result),
    }
}

fn finished(
    mut out: TokenAttacked,
    done: &RunOutcome,
    ended: &JobOutcome,
    late: Option<Advice>,
    failures: &[String],
) -> Reply<TokenAttacked> {
    out.job = Some(ended.id);
    ended.state.as_str().clone_into(&mut out.state);
    out.within_ceiling = out.units_left.map(|_| true);
    let first = out.controls.finding.or_else(|| {
        out.cases
            .iter()
            .find(|c| c.outcome == "accepted")
            .and_then(|c| c.finding)
    });
    let mut reply = Reply::new(out.clone()).advise(Advice::new(
        AdviceLevel::Info,
        "attacked",
        format!(
            "job {} ended {}: {} requests sent of at most {}; {}",
            ended.id,
            ended.state.as_str(),
            out.sent,
            out.estimate,
            out.summary
        ),
    ));
    if let Some(late) = late {
        reply = reply.advise(late);
    }
    if !failures.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "finding-not-recorded",
            format!(
                "a finding was not recorded, so the flows in the result are the evidence: {}",
                failures.join(", ")
            ),
        ));
    }
    if let Some(stop) = &done.stop {
        return reply.fail_gate(
            reasons::INCOMPLETE,
            format!(
                "the run ended early, so every case not sent is inconclusive (reason {})",
                stop.reason()
            ),
        );
    }
    if let Some(Verdict::Disagree(why)) = done.verdict {
        let what = match why {
            "valid-not-accepted" => {
                "the token as recorded did not pass the oracle every time; check the oracle against the flow's answer"
            }
            "non-token-accepted" => {
                "a non-token in the token's place passed the oracle, so the oracle does not tell an accepted token from a refused one (the endpoint may not read the token at all)"
            }
            _ => {
                "the token with its signature changed passed the oracle only some of the times, so the oracle does not tell an accepted token from a refused one"
            }
        };
        return reply.fail_gate(
            reasons::INCONCLUSIVE,
            format!(
                "the controls did not agree with the oracle and no case was sent: {what} (valid {}, invalid {} and non-token {} of {CONTROLS} accepted)",
                out.controls.valid_accepted,
                out.controls.invalid_accepted,
                out.controls.non_token_accepted,
            ),
        );
    }
    match first {
        Some(f) => reply.next(CommandLine::with_ids("teapot findings show {}", &[&f])),
        None => reply,
    }
}

/// Whatever the attack answers shows no token and no key of it.
async fn attack_flow(
    ctx: &EngineCtx,
    args: TokenAttackArgs,
) -> Result<Reply<TokenAttacked>, CommandError> {
    let mut known = Withheld::default();
    let answer = attack_knowing(ctx, args, &mut known).await;
    known.answer(answer)
}

async fn attack_knowing(
    ctx: &EngineCtx,
    args: TokenAttackArgs,
    known: &mut Withheld,
) -> Result<Reply<TokenAttacked>, CommandError> {
    let planned = plan(ctx, &args, known).await?;
    if args.plan {
        return Ok(noted(planned_reply(planned.out), &planned.notes));
    }
    hold(&planned.held, ATTACK)?;
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "token attack has no runtime context")
    })?;
    let job = ctx
        .jobs
        .start(&cx, spec(&planned))
        .await
        .map_err(|e| start_error(&e))?;
    let env = Env {
        sender: &ctx.sessions,
        matcher: ctx.challenges.matcher(),
        scope: ctx.scope.clone(),
    };
    let done = Box::pin(run(
        &cx,
        &env,
        &job.job_ref(),
        &planned.target,
        &planned.plan,
    ))
    .await;
    if done.sent > 0 {
        ctx.replay.committed().await;
    }
    let mut out = planned.out.clone();
    fill(&mut out, &done);
    let failures = record_findings(ctx, &cx, &planned, &mut out, job.id().0).await;
    out.units_left = ctx.jobs.plan(0, None).ceiling_left;
    let ended = end_job(job, &out, &done);
    let late = ctx.jobs.end_written(&cx, ended.id).await.advice(ended.id);
    challenge_result(
        ctx,
        ended.id,
        Ok(noted(
            finished(out, &done, &ended, late, &failures),
            &planned.notes,
        )),
    )
}

impl Handler<EngineCtx> for TokenAttack {
    fn run(
        ctx: &EngineCtx,
        args: TokenAttackArgs,
    ) -> impl Future<Output = Result<Reply<TokenAttacked>, CommandError>> + Send {
        attack_flow(ctx, args)
    }

    async fn confirm_check(
        ctx: &EngineCtx,
        args: &TokenAttackArgs,
        known: &mut Withheld,
    ) -> Result<(), CommandError> {
        let planned = plan(ctx, args, known).await?;
        may_send(ctx, &planned.plan.valid, &planned.target)
    }

    fn confirm_detail(_ctx: &EngineCtx, args: &TokenAttackArgs) -> Option<String> {
        if args.methods != Methods::All || args.plan {
            return None;
        }
        Some(format!(
            "token attack --methods all sends flow {}'s request again for every control and case (--plan counts them): a method other than GET or HEAD repeats its action on the target each time",
            args.flow
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: serde_json::Value) -> TokenAttackArgs {
        let mut v = json!({"flow": "1"});
        if let (Some(m), serde_json::Value::Object(e)) = (v.as_object_mut(), extra) {
            m.extend(e);
        }
        serde_json::from_value(v).expect("args")
    }

    #[test]
    fn an_oracle_is_required_and_read_strictly() {
        let reason = |a| {
            oracle_of(&args(a), &Withheld::default())
                .map(|_| ())
                .expect_err("refused")
                .reason()
                .to_owned()
        };
        assert_eq!(reason(json!({})), reasons::NO_ORACLE);
        assert_eq!(
            reason(json!({"oracle": "reference", "accept_status": "200"})),
            reasons::ORACLE_CONFLICT
        );
        for bad in [
            json!({"oracle": "guess"}),
            json!({"accept_status": "ok"}),
            json!({"accept_status": "99"}),
            json!({"accept_status": "200,"}),
            json!({"accept_body": ""}),
            json!({"accept_header": ": x"}),
        ] {
            assert_eq!(reason(bad.clone()), reasons::BAD_ORACLE, "{bad}");
        }
        let explicit = args(json!({
            "accept_status": "200, 204",
            "accept_body": "alice",
            "accept_header": "X-User: alice"
        }));
        let (o, reference) = oracle_of(&explicit, &Withheld::default()).expect("oracle");
        assert!(!reference);
        assert_eq!(o.statuses, [200, 204]);
        assert_eq!(o.body.as_deref(), Some(&b"alice"[..]));
        assert_eq!(
            o.header,
            Some(("X-User".to_owned(), Some(b"alice".to_vec())))
        );
        let (o, reference) =
            oracle_of(&args(json!({"oracle": "reference"})), &Withheld::default()).expect("oracle");
        assert!(reference && o.is_empty());
    }

    /// How many places of the mask an attack takes on an RS256 token with these claims,
    /// with every key given.
    fn places(claims: &str) -> usize {
        let b64 = |bytes: &[u8]| teapot_core::codec_text::b64::encode(bytes, true, 1 << 16);
        let read = |name: &str| {
            let keys = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../teapot-core/tests/token_keys/"
            );
            let key = std::fs::read_to_string(format!("{keys}{name}")).expect("a key");
            key.trim_end().to_owned() // with a newline there is one case less
        };
        let (public, private) = (read("rsa2048-public.pem"), read("rsa2048-pkcs8.pem"));
        let own = read("rsa2048-pkcs1.pem");
        let parts = [
            br#"{"alg":"RS256","typ":"JWT"}"#,
            claims.as_bytes(),
            &[7; 256],
        ];
        let token = parts.map(|part| b64(part).expect("base64")).join(".");
        let material = Material {
            public_key: Some(&public),
            key: Some(&private),
            own_key: Some(&own),
            jku: Some("http://app.example.test/jwks.json"),
            x5u: Some("http://app.example.test/cert.pem"),
        };
        let (cases, skipped) = attack::cases(&token, &material).expect("the cases");
        let skipped: Vec<_> = skipped.iter().map(|s| (s.info.name, s.reason)).collect();
        assert_eq!(skipped, [("", ""); 0]);

        let mut held = token_secrets("the token", &token);
        held.extend([&public, &private, &own].map(|key| ("a key".to_owned(), key.clone(), true)));
        let invalid = attack::invalid_control(&token).expect("a control");
        held.append(&mut token_secrets("the invalid control", &invalid));
        for case in &cases {
            held.append(&mut token_secrets(case.info.name, &case.token));
        }
        check_hold(&held, ATTACK).expect("a part too short is left out");
        let values = held
            .iter()
            .flat_map(|(_, s, _)| attack::maskable(s.as_bytes()));
        values.collect::<std::collections::BTreeSet<_>>().len()
    }

    /// The numbers in the comment of [`hold`].
    #[test]
    fn an_attack_leaves_room_in_the_mask() {
        let usual = r#"{"sub":"alice","role":"user","iss":"https://app.example.test","aud":"web","iat":1767225600,"nbf":1767225600,"exp":1767229200}"#;
        let long = (0..1500).fold(String::new(), |mut long, n| {
            let _ = write!(long, "{n:08}");
            long
        });
        let largest = format!(r#"{{"sub":"{long}","exp":1767229200}}"#);
        assert_eq!([places(usual), places(&largest)], [106, 699]);
    }

    #[test]
    fn a_short_or_spaced_secret_is_refused_before_it_is_registered() {
        for bad in ["changeme", "a short secret", ""] {
            let e = check_mask("--key", bad, false).expect_err(bad);
            assert_eq!(e.reason(), reasons::UNMASKABLE_SECRET);
            let e = mask("--key", bad, false).expect_err(bad);
            assert!(!literal::is_registered(bad.as_bytes()) || bad.is_empty());
            assert_eq!(e.reason(), reasons::UNMASKABLE_SECRET);
            assert!(
                bad.is_empty() || !e.message().contains(bad),
                "{}",
                e.message()
            );
        }
        let good = "PUBLIC-TEST-a-long-enough-secret-1hvi";
        mask("--key", good, false).expect("maskable");
        assert!(literal::is_registered(good.as_bytes()));
    }
}
