//! `token decode` handler (plan 9.14), offline and on the engine.
//!
//! Owner: bn-1645. [`take`] is the one way a `token` command gets its token
//! (text, or `--from FLOW` with `--occurrence N`); later token bones call
//! it. The choice among a flow's tokens is `teapot_core::token::select`.
//!
//! A token is a credential: no error, advice or log line here holds its
//! text or its signature. Candidates are named by number, place, `alg` and
//! size. Every other string of a reply that the wire wrote is redacted
//! first (review cr-2k9x6g): locations and `typ` by `select::wire_label`,
//! `alg` by `select::alg_label`, a string or key of the header or claims
//! that holds another candidate's text by `select::withhold_tokens`; the
//! rest are fixed words and numbers.

use std::fmt::Write as _;
use std::future::Future;

use teapot_api::commands::token::{
    self as api, DecodedSaml, DecodedToken, TokenCandidate, TokenDecode, TokenDecodeArgs,
    TokenInput, UNVERIFIED, reasons,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, CommandLine, Handler, Reply};
use teapot_core::codec_text::jwt::Jwt;
use teapot_core::flow::{Completeness, FlowId};
use teapot_core::token::saml;
use teapot_core::token::select::{self, Found, Gap, MAX_BODY_SCAN, Message, SelectError};
use teapot_core::token::sign::json::JsonError;
use teapot_core::token::{self, TokenError};
use teapot_store::query::{BodyRead, Decoding, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::selector::Selector;

use super::Offline;
use super::flows::{Settle, open_reader, query_error, selector_error, written};
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;

/// Where a taken token came from.
#[derive(Debug, Clone)]
pub(crate) enum Origin {
    /// Given as text.
    Supplied,
    /// Taken from a flow.
    Flow {
        /// The flow.
        id: FlowId,
        /// When its request started, seconds since the epoch.
        sent_at: i64,
        /// The token picked.
        occurrence: u32,
        /// Where it is.
        location: String,
        /// Every token of the flow, by number and place.
        candidates: Vec<TokenCandidate>,
        /// What the search could not look at (empty: complete).
        gaps: Vec<String>,
    },
}

/// A token a `token` command works on.
pub(crate) struct Taken {
    /// The decoded token. Unverified.
    pub(crate) token: Jwt,
    /// The token's text: a credential, never logged or shown.
    pub(crate) text: String,
    /// Where it came from.
    pub(crate) origin: Origin,
    /// The texts of the flow's other candidates (credentials, never shown):
    /// a string of the header or claims that holds one is withheld.
    pub(crate) others: Vec<String>,
}

/// A token whose header uses a JWS extension
/// ([`token::unsupported_header`]): refused by decode, edit and sign alike.
pub(crate) fn unsupported_header() -> CommandError {
    CommandError::usage(reasons::UNSUPPORTED_HEADER, token::UNSUPPORTED_HEADER)
        .with_fix("teapot guide tokens")
}

/// The reason for a header or claims the shared JSON reader refuses
/// (`reasons::of_json`, shared with `teapot decode`).
pub(crate) use reasons::of_json as json_reason;

pub(crate) fn token_error(error: &TokenError) -> CommandError {
    if let TokenError::Json { error: json, .. } = error {
        return CommandError::usage(json_reason(*json), error.to_string())
            .with_fix("teapot guide tokens");
    }
    let reason = match error {
        TokenError::TooLarge { .. } => reasons::TOKEN_TOO_LARGE,
        _ => reasons::BAD_TOKEN,
    };
    CommandError::usage(reason, format!("not a signed JWT: {error}"))
        .with_fix("teapot guide tokens")
}

/// What a search found only refused tokens of (and nothing else went
/// wrong): the refusal, with the reason decode gives for the text of such a
/// token. `None` when anything else is in the way, or a token was found.
fn refusal(found: &Found, id: FlowId) -> Option<CommandError> {
    if !found.occurrences.is_empty() {
        return None;
    }
    let mut refused = None;
    for gap in found.gaps() {
        let Gap::Refused(error) = gap else {
            return None;
        };
        // A duplicate key outranks a bound: it is the one to fix first.
        if refused != Some(JsonError::Duplicate) {
            refused = Some(*error);
        }
    }
    let error = refused?;
    Some(
        CommandError::usage(
            json_reason(error),
            format!("flow {id}: {}", Gap::Refused(error).describe()),
        )
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])),
    )
}

/// The candidates of `found`, the picked one marked.
fn candidates(found: &Found, picked: Option<u32>) -> Vec<TokenCandidate> {
    found
        .occurrences
        .iter()
        .map(|o| TokenCandidate {
            occurrence: o.index,
            location: o.at.clone(),
            alg: select::alg_label(&o.token).map(str::to_owned),
            bytes: o.text().len(),
            selected: picked == Some(o.index),
        })
        .collect()
}

/// `1 request header authorization (HS256, 120 bytes); 2 ...`: never the
/// text.
fn listed(found: &Found) -> String {
    let mut out = String::new();
    for o in &found.occurrences {
        if !out.is_empty() {
            out.push_str("; ");
        }
        let _ = write!(
            out,
            "{} {} ({}, {} bytes)",
            o.index,
            o.at,
            select::alg_label(&o.token).unwrap_or("no alg"),
            o.text().len()
        );
    }
    if found.gaps().contains(&select::Gap::TooMany) {
        out.push_str("; more not listed");
    }
    out
}

/// `the request body was not read whole ...; more than 32 tokens`.
fn gaps(found: &Found) -> Vec<String> {
    found.gaps().iter().map(|g| g.describe()).collect()
}

/// `masked`: where a mask of the store is, looked for when no token was found.
fn select_error(
    error: SelectError,
    id: FlowId,
    found: &Found,
    masked: Option<&str>,
) -> CommandError {
    // A flow whose only token is one the decoder refuses is that refusal,
    // not "no token" or "incomplete".
    if matches!(
        error,
        SelectError::None | SelectError::Incomplete { count: 0 }
    ) && let Some(refused) = refusal(found, id)
    {
        return refused;
    }
    if let Some(at) = masked {
        let unchecked = if found.complete() {
            String::new()
        } else {
            format!(
                " (not every part could be checked: {})",
                gaps(found).join("; ")
            )
        };
        return CommandError::usage(
            reasons::TOKEN_MASKED,
            format!(
                "flow {id} holds no JWT that can be read, but its {at} is masked: teapot stores [REDACTED---] in place of a secret it used itself, such as a token of token attack or --apply, in every flow after that until the engine stops. If it was a token, give its text instead (TOKEN, - or @FILE), or use a flow stored before it was used{unchecked}"
            ),
        )
        .with_fix("teapot guide tokens");
    }
    let pick_first =
        || CommandLine::with_ids("teapot token decode --from {} --occurrence 1", &[&id]);
    match error {
        SelectError::None => CommandError::usage(
            reasons::NO_TOKEN,
            if found.complete() {
                format!("flow {id} holds no JWT in its headers, request target or bodies")
            } else {
                format!(
                    "no JWT was found in the parts of flow {id} that could be checked ({})",
                    gaps(found).join("; ")
                )
            },
        )
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])),
        SelectError::TooMany { .. } => CommandError::usage(
            reasons::TOKEN_SEARCH_INCOMPLETE,
            format!(
                "flow {id} holds more than {} tokens (or tokens the decoder refuses): too many tokens to withhold safely, \
                 so no token of it is decoded, edited or signed, with or without --occurrence",
                select::MAX_OCCURRENCES
            ),
        )
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])),
        SelectError::Ambiguous { count } => CommandError::usage(
            reasons::AMBIGUOUS_TOKEN,
            format!(
                "flow {id} holds {count} different tokens; say which with --occurrence N: {}",
                listed(found)
            ),
        )
        .with_fix(pick_first()),
        SelectError::Incomplete { count } => CommandError::usage(
            reasons::TOKEN_SEARCH_INCOMPLETE,
            format!(
                "not every token in flow {id} could be checked ({}), so none is taken by itself; \
                 pick one with --occurrence N. Found {count}: {}",
                gaps(found).join("; "),
                if count == 0 { "none".to_owned() } else { listed(found) }
            ),
        )
        .with_fix(pick_first()),
        SelectError::OutOfRange { given, count } if !found.complete() => CommandError::usage(
            reasons::TOKEN_SEARCH_INCOMPLETE,
            format!(
                "flow {id} holds at least {count} tokens but not every token could be checked ({}), so token {given} may exist beyond what was read: {}",
                gaps(found).join("; "),
                listed(found)
            ),
        )
        .with_fix(pick_first()),
        SelectError::OutOfRange { given, count } => CommandError::usage(
            reasons::NO_SUCH_OCCURRENCE,
            format!(
                "flow {id} holds {count} tokens, so --occurrence takes 1 to {count}, not {given}: {}",
                listed(found)
            ),
        )
        .with_fix(pick_first()),
    }
}

/// Reads up to [`MAX_BODY_SCAN`] bytes of a body, decoded; and whether
/// that is the whole body as sent: not cut here, not cut when captured
/// (`Completeness::Complete`), its content coding undone.
fn body(
    reader: &FlowReader,
    id: FlowId,
    kind: MessageKind,
) -> Result<(Option<Vec<u8>>, bool), CommandError> {
    let read = BodyRead {
        decode: true,
        max_bytes: MAX_BODY_SCAN,
    };
    Ok(reader
        .read_body(id, kind, read)
        .map_err(query_error)?
        .map_or((None, true), |b| {
            let whole = !b.cut
                && b.completeness == Completeness::Complete
                && !matches!(b.decoding, Decoding::Unsupported { .. });
            (Some(b.bytes), whole)
        }))
}

/// A flow's request as the token search reads it: its body decoded (at
/// most [`MAX_BODY_SCAN`] bytes), whether that is the whole body, and
/// whether more may arrive. The one reading of it, so `token attack`'s test
/// of where a token is left (`select::left_in`) reads what `--from` read.
pub(crate) struct RequestView {
    body: Option<Vec<u8>>,
    whole: bool,
    pending: bool,
}

impl RequestView {
    /// Reads flow `id`'s request body.
    pub(crate) fn of(
        reader: &FlowReader,
        id: FlowId,
        flow: &teapot_core::flow::Flow,
    ) -> Result<Self, CommandError> {
        let (body, whole) = body(reader, id, MessageKind::Request)?;
        // More may arrive while the flow is not finished, or while a message
        // with a body section has no stored piece of it (review cr-2k9x6g).
        let pending = !flow.state.is_final() || (flow.request.body.is_some() && body.is_none());
        Ok(Self {
            body,
            whole,
            pending,
        })
    }

    /// The search's view of the request with these headers and target.
    pub(crate) fn message<'a>(
        &'a self,
        headers: &'a teapot_core::flow::Headers,
        target: Option<&'a [u8]>,
    ) -> Message<'a> {
        Message {
            headers,
            target,
            body: self.body.as_deref(),
            body_whole: self.whole,
            pending: self.pending,
        }
    }
}

/// A stored flow with its bodies read as the token search reads them.
struct Loaded {
    id: FlowId,
    flow: teapot_core::flow::Flow,
    request: RequestView,
    response_body: Option<Vec<u8>>,
    response_whole: bool,
}

impl Loaded {
    async fn open(ctx: &(impl ProjectCtx + Settle), from: &str) -> Result<Self, CommandError> {
        let written = written(ctx).await?;
        let reader = open_reader(ctx)?;
        let selector: Selector = from.parse().map_err(|e| selector_error(&e, "show"))?;
        let id = written
            .resolve(&reader, selector)
            .map_err(|e| selector_error(&e, "show"))?;
        let flow = reader.get(id).map_err(query_error)?.ok_or_else(|| {
            CommandError::usage("no-such-flow", format!("flow {id} does not exist"))
                .with_fix("teapot flows list")
        })?;
        let request = RequestView::of(&reader, id, &flow)?;
        let (response_body, response_whole) = match flow.response {
            Some(_) => body(&reader, id, MessageKind::Response)?,
            None => (None, true),
        };
        Ok(Self {
            id,
            flow,
            request,
            response_body,
            response_whole,
        })
    }

    /// The flow's two messages as the searches read them.
    fn messages(&self) -> (Message<'_>, Option<Message<'_>>) {
        let flow = &self.flow;
        let target = flow.request.line.as_ref().map(|l| l.target.as_bytes());
        let open = !flow.state.is_final();
        (
            self.request.message(&flow.request.headers, target),
            flow.response.as_ref().map(|r| Message {
                headers: &r.headers,
                target: None,
                body: self.response_body.as_deref(),
                body_whole: self.response_whole,
                pending: open || (r.body.is_some() && self.response_body.is_none()),
            }),
        )
    }
}

async fn from_flow(
    ctx: &(impl ProjectCtx + Settle),
    from: &str,
    occurrence: Option<u32>,
) -> Result<Taken, CommandError> {
    let loaded = Loaded::open(ctx, from).await?;
    let (id, flow) = (loaded.id, &loaded.flow);
    let (request, response) = loaded.messages();
    let found = select::find(request, response);
    let picked = select::pick(&found, occurrence).map_err(|e| {
        let is_none = found.occurrences.is_empty();
        let masked = is_none.then(|| select::masked_at(request, response));
        select_error(e, id, &found, masked.flatten().as_deref())
    })?;
    // Every other token of the flow is withheld from the output, the ones
    // the decoder refused as well: each is a credential.
    let others = found.other_texts(picked.text());
    Ok(Taken {
        token: picked.token.clone(),
        text: picked.text().to_owned(),
        others,
        origin: Origin::Flow {
            id,
            sent_at: flow.request.timing.start.unix_timestamp(),
            occurrence: picked.index,
            location: picked.at.clone(),
            candidates: candidates(&found, Some(picked.index)),
            gaps: gaps(&found),
        },
    })
}

/// The token of a `token` command: the text given, or the one `--from`
/// and `--occurrence` name.
///
/// # Errors
///
/// Exit 1: no token or two ways given; `-` or `@FILE` unread; a text that
/// is not a signed JWT; a header with `crit`, or `b64` other than `true`
/// (`unsupported-header`); a flow that does not exist, holds no token, or
/// holds several and no `--occurrence` picks one. No error holds the text.
pub(crate) async fn take(
    ctx: &(impl ProjectCtx + Settle),
    input: TokenInput<'_>,
) -> Result<Taken, CommandError> {
    let taken = take_any(ctx, input).await?;
    // A JWS extension changes how the claims read: refused, not misread.
    if token::unsupported_header(&taken.token.header) {
        return Err(unsupported_header());
    }
    Ok(taken)
}

async fn take_any(
    ctx: &(impl ProjectCtx + Settle),
    input: TokenInput<'_>,
) -> Result<Taken, CommandError> {
    match (input.token, input.from) {
        (Some(_), Some(_)) => Err(api::input_error(
            "give the token's text or take it from a flow with --from, not both",
        )),
        (None, None) => Err(api::input_error(
            "say which token: give its text (or - for standard input, @FILE for a file), or take it from a flow with --from",
        )),
        (Some(_), None) if input.occurrence.is_some() => Err(api::input_error(
            "--occurrence picks among the tokens of a flow; it goes with --from FLOW",
        )),
        (Some(text), None) => {
            let text = text.expose();
            if text == "-" || text.starts_with('@') {
                return Err(CommandError::usage(
                    reasons::INPUT_NOT_READ,
                    "`-` and `@FILE` are read by the teapot command line; send the token's text",
                )
                .with_fix("teapot token decode --from @last"));
            }
            let token = token::decode(text).map_err(|e| token_error(&e))?;
            Ok(Taken {
                token,
                text: text.clone(),
                origin: Origin::Supplied,
                others: Vec::new(),
            })
        }
        (None, Some(from)) => from_flow(ctx, from, input.occurrence).await,
    }
}

fn decoded(taken: Taken) -> Reply<DecodedToken> {
    let t = &taken.token;
    let others: Vec<&str> = taken.others.iter().map(String::as_str).collect();
    let mut out = DecodedToken {
        verified: false,
        trust: UNVERIFIED.to_owned(),
        source: "supplied".to_owned(),
        flow: None,
        location: None,
        occurrence: None,
        alg: select::alg_label(t).map(str::to_owned),
        typ: t.typ().map(|typ| select::wire_label(typ.as_bytes())),
        exp: t.exp(),
        expires_at: t.time("exp"),
        issued_at: t.time("iat"),
        not_before: t.time("nbf"),
        expired_when_sent: None,
        signature_bytes: t.signature_len,
        header: select::withhold_tokens(&t.header, &others),
        claims: select::withhold_tokens(&t.payload, &others),
        candidates: Vec::new(),
        search_complete: None,
        search_gaps: Vec::new(),
        saml: None,
    };
    let mut advice = vec![Advice::new(AdviceLevel::Warn, "unverified", UNVERIFIED)];
    if let Origin::Flow {
        id,
        sent_at,
        occurrence,
        location,
        candidates,
        gaps,
    } = taken.origin
    {
        "flow".clone_into(&mut out.source);
        out.flow = Some(id.0);
        out.expired_when_sent = t.exp().map(|exp| exp < sent_at);
        out.location = Some(location);
        out.occurrence = Some(occurrence);
        if candidates.len() > 1 {
            advice.push(
                Advice::new(
                    AdviceLevel::Info,
                    "more-tokens",
                    format!(
                        "flow {id} holds {} tokens; this is number {occurrence} (see candidates)",
                        candidates.len()
                    ),
                )
                .with_command(CommandLine::with_ids(
                    "teapot token decode --from {} --occurrence {}",
                    &[&id, &(if occurrence == 1 { 2 } else { 1 })],
                )),
            );
        }
        out.candidates = candidates;
        out.search_complete = Some(gaps.is_empty());
        if !gaps.is_empty() {
            advice.push(Advice::new(
                AdviceLevel::Warn,
                "search-incomplete",
                format!(
                    "not every token in flow {id} could be checked ({}); the candidates may miss some",
                    gaps.join("; ")
                ),
            ));
        }
        out.search_gaps = gaps;
    }
    let mut reply = Reply::new(out);
    for a in advice {
        reply = reply.advise(a);
    }
    reply
}

/// `1 request query SAMLRequest (redirect, 220 bytes); 2 ...`: never the
/// text.
fn saml_listed(search: &saml::Search) -> String {
    search
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            format!(
                "{} {} {} ({}, {} bytes)",
                i + 1,
                c.place.label(),
                c.param.name(),
                c.place.binding().label(),
                c.raw.len()
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Which of the flow's SAML messages `occurrence` names (from 1).
fn saml_number(
    id: FlowId,
    search: &saml::Search,
    occurrence: Option<u32>,
) -> Result<u32, CommandError> {
    let count = search.candidates.len();
    let pick_first = || {
        CommandLine::with_ids(
            "teapot token decode --from {} --saml --occurrence 1",
            &[&id],
        )
    };
    if count == 0 {
        return Err(CommandError::usage(
            reasons::NO_SAML,
            if search.gaps.is_empty() {
                format!("flow {id} holds no SAMLRequest or SAMLResponse in its query, forms, redirects or pages")
            } else {
                format!(
                    "no SAML message was found in the parts of flow {id} that could be checked ({})",
                    search.gaps.join("; ")
                )
            },
        )
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])));
    }
    // A search that stopped (the cap, a body not read whole, a flow still
    // open) read at least `count` messages: say so, and never call a number
    // past them absent.
    let cut = !search.gaps.is_empty();
    let held = if cut {
        format!("at least {count}")
    } else {
        count.to_string()
    };
    let number = match occurrence {
        None if count == 1 && !cut => 1,
        None => {
            return Err(CommandError::usage(
                reasons::AMBIGUOUS_SAML,
                format!(
                    "flow {id} holds {held} SAML messages{}; say which with --occurrence N: {}",
                    if cut { " (the search was cut)" } else { "" },
                    saml_listed(search)
                ),
            )
            .with_fix(pick_first()));
        }
        Some(n) if (1..=count).contains(&(n as usize)) => n,
        Some(n) if cut => {
            return Err(CommandError::usage(
                reasons::TOKEN_SEARCH_INCOMPLETE,
                format!(
                    "flow {id} holds at least {count} SAML messages but the search was cut ({}), so message {n} may exist beyond what was read; at most {} are listed: {}",
                    search.gaps.join("; "),
                    saml::MAX_MESSAGES,
                    saml_listed(search)
                ),
            )
            .with_fix(pick_first()));
        }
        Some(n) => {
            return Err(CommandError::usage(
                reasons::NO_SUCH_OCCURRENCE,
                format!(
                    "flow {id} holds {count} SAML messages, so --occurrence takes 1 to {count}, not {n}: {}",
                    saml_listed(search)
                ),
            )
            .with_fix(pick_first()));
        }
    };
    Ok(number)
}

/// The SAML message of a flow, shown as a decoded token with `saml` set.
fn saml_reply(
    id: FlowId,
    search: &saml::Search,
    occurrence: Option<u32>,
) -> Result<Reply<DecodedToken>, CommandError> {
    let count = search.candidates.len();
    let number = saml_number(id, search, occurrence)?;
    let picked = &search.candidates[number as usize - 1];
    let bad = |e: saml::SamlError| {
        CommandError::usage(reasons::BAD_SAML, format!("flow {id}: {e}"))
            .with_fix("teapot guide tokens")
    };
    let message = picked.decode().map_err(bad)?;
    let summary = message.summary().map_err(bad)?;
    // A cap reached in the document is a gap of the read, as one of the
    // search is.
    let mut gaps = search.gaps.clone();
    if summary.truncated {
        gaps.push(format!(
            "the message holds more than {} items of a list; only that many are shown (see signature_count and assertion_count)",
            saml::MAX_ITEMS
        ));
    }
    let trust = format!(
        "{UNVERIFIED}. A SAML signature is reported as present or absent, never checked here"
    );
    let candidates = search
        .candidates
        .iter()
        .enumerate()
        .map(|(i, c)| TokenCandidate {
            occurrence: u32::try_from(i + 1).unwrap_or(u32::MAX),
            location: format!("{} {}", c.place.label(), c.param.name()),
            alg: None,
            bytes: c.raw.len(),
            selected: i + 1 == number as usize,
        })
        .collect();
    let out = DecodedToken {
        verified: false,
        trust: trust.clone(),
        source: "flow".to_owned(),
        flow: Some(id.0),
        location: Some(format!("{} {}", picked.place.label(), picked.param.name())),
        occurrence: Some(number),
        alg: None,
        typ: None,
        exp: None,
        expires_at: None,
        issued_at: None,
        not_before: None,
        expired_when_sent: None,
        signature_bytes: 0,
        header: serde_json::Value::Null,
        claims: serde_json::Value::Null,
        candidates,
        search_complete: Some(gaps.is_empty()),
        search_gaps: gaps.clone(),
        saml: Some(DecodedSaml {
            parameter: picked.param.name().to_owned(),
            binding: message.binding().label().to_owned(),
            place: picked.place.label().to_owned(),
            deflated: message.deflated,
            query_signed: message.query_signed,
            relay_state: message.relay_state,
            signed: summary.signature_count > 0,
            occurrence: number,
            messages: u32::try_from(count).unwrap_or(u32::MAX),
            message: summary,
        }),
    };
    let mut reply = Reply::new(out).advise(Advice::new(AdviceLevel::Warn, "unverified", trust));
    if !gaps.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "search-incomplete",
            format!(
                "not every part of flow {id} could be checked ({}); the list of messages may miss some",
                gaps.join("; ")
            ),
        ));
    }
    Ok(reply)
}

async fn decode(
    ctx: &(impl ProjectCtx + Settle),
    args: TokenDecodeArgs,
) -> Result<Reply<DecodedToken>, CommandError> {
    let Some(from) = args.from.as_deref().filter(|_| args.token.is_none()) else {
        if args.saml {
            return Err(api::input_error(
                "--saml reads the SAML message of a flow; take it from a flow with --from",
            ));
        }
        return take(ctx, args.input()).await.map(decoded);
    };
    let loaded = Loaded::open(ctx, from).await?;
    let (request, response) = loaded.messages();
    let search = saml::find(request, response);
    if args.saml {
        return saml_reply(loaded.id, &search, args.occurrence);
    }
    match take(ctx, args.input()).await {
        Ok(taken) => {
            let mut reply = decoded(taken);
            if !search.candidates.is_empty() {
                reply = reply.advise(
                    Advice::new(
                        AdviceLevel::Info,
                        "also-saml",
                        format!(
                            "flow {} also holds {} SAML message(s); --saml shows one",
                            loaded.id,
                            search.candidates.len()
                        ),
                    )
                    .with_command(CommandLine::with_ids(
                        "teapot token decode --from {} --saml",
                        &[&loaded.id],
                    )),
                );
            }
            Ok(reply)
        }
        Err(e)
            if [reasons::NO_TOKEN, reasons::TOKEN_MASKED].contains(&e.reason())
                && !search.candidates.is_empty() =>
        {
            saml_reply(loaded.id, &search, args.occurrence)
        }
        Err(e) => Err(e),
    }
}

macro_rules! decode_handler {
    ($ctx:ty) => {
        impl Handler<$ctx> for TokenDecode {
            fn run(
                ctx: &$ctx,
                args: TokenDecodeArgs,
            ) -> impl Future<Output = Result<Reply<DecodedToken>, CommandError>> + Send {
                decode(ctx, args)
            }
        }
    };
}

decode_handler!(Offline);
decode_handler!(EngineCtx);

#[cfg(test)]
mod tests {
    use serde_json::json;
    use teapot_core::flow::{Body, FlowState};
    use teapot_store::record::{BodyEnd, FlowEnd, Record};

    use super::*;
    use crate::commands::flows::tests::{Project, block_on, plain};

    fn run(p: &Project, from: FlowId) -> Result<Reply<DecodedToken>, CommandError> {
        let args: TokenDecodeArgs =
            serde_json::from_value(json!({"from": from.to_string()})).expect("args");
        block_on(decode(&p.offline(), args))
    }

    /// bn-1yp7x: a flow whose token the store masked is not one without a token.
    #[test]
    fn a_masked_token_is_told_from_none() {
        let p = Project::new();
        let mask = |len: usize| {
            let mut mask = vec![b'x'; len];
            teapot_core::redact::literal::fill(&mut mask);
            String::from_utf8(mask).expect("ASCII")
        };
        let refused = |change: &dyn Fn(&mut teapot_core::flow::Flow)| {
            let mut flow = plain("/", 200);
            change(&mut flow);
            let e = run(&p, p.store(&flow)).expect_err("no token");
            (e.reason().to_owned(), e.message().to_owned())
        };
        let header = |value: String| {
            refused(&|flow| {
                let name = b"Authorization".to_vec();
                flow.request.headers.push(name, value.clone().into_bytes());
            })
        };

        let (reason, message) = header(format!("Bearer {}", mask(180)));
        assert_eq!(reason, reasons::TOKEN_MASKED, "{message}");
        assert!(
            message.contains("its request header authorization is masked"),
            "{message}"
        );
        assert!(message.contains("@FILE"), "{message}");
        // Its claims alone, in a token signed again.
        let part = format!("Bearer eyJhbGciOiJIUzI1NiJ9.{}.c2lnbmF0dXJl", mask(40));
        let (reason, message) = header(part);
        assert_eq!(reason, reasons::TOKEN_MASKED, "{message}");
        assert!(
            !message.contains("eyJ") && !message.contains("c2ln"),
            "{message}"
        );
        let (reason, message) = refused(&|flow| {
            let body = format!("{{\"token\":\"{}\"}}", mask(180));
            let response = flow.response.as_mut().expect("a response");
            response.body = Some(Body::complete_bytes(body.into_bytes()));
        });
        assert_eq!(reason, reasons::TOKEN_MASKED, "{message}");
        assert!(message.contains("its response body is masked"), "{message}");
        // An export's mask, and nothing.
        for value in ["Bearer [REDACTED]", "Basic YTpi"] {
            let (reason, message) = header(value.to_owned());
            assert_eq!(reason, reasons::NO_TOKEN, "{message}");
        }
    }

    /// Review cr-2k9x6g round 2 (th-17uwuf): a flow whose response head is
    /// stored and whose body is not yet is not searched whole, so no token
    /// is taken by itself; once the body (B) is stored and the flow ends,
    /// the same flow is ambiguous.
    #[test]
    fn an_open_flow_is_not_searched_whole_until_it_ends() {
        let p = Project::new();
        let mut open = plain("/", 200);
        open.state = FlowState::Live;
        open.request
            .headers
            .push(b"Authorization".to_vec(), b"Bearer e30.e30.cw".to_vec());
        let response = open.response.as_mut().expect("a response");
        response
            .headers
            .push(b"content-length".to_vec(), b"10".to_vec());
        response.body = None;
        response.timing.body_done = None;
        let id = p.store(&open);
        let e = run(&p, id).expect_err("refused while open");
        assert_eq!(
            e.reason(),
            reasons::TOKEN_SEARCH_INCOMPLETE,
            "{}",
            e.message()
        );
        assert!(e.message().contains("still open"), "{}", e.message());

        let tx = p.sender();
        let body = Body::complete_bytes(b"e30.e30.dA".to_vec());
        let end = BodyEnd::from_body(id, MessageKind::Response, &body, None, None).expect("body");
        tx.send_blocking(Record::Body(Box::new(end))).expect("send");
        tx.send_blocking(Record::FlowEnd(FlowEnd {
            flow: id,
            state: FlowState::Complete,
            ended_at: open.request.timing.start + time::Duration::seconds(1),
            error: None,
            tunnel: None,
        }))
        .expect("send");
        p.committed();
        let e = run(&p, id).expect_err("ambiguous once whole");
        assert_eq!(e.reason(), reasons::AMBIGUOUS_TOKEN, "{}", e.message());
    }
}
