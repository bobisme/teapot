//! Handler of `macros check`, offline and live; sends nothing.
//!
//! Owner: bn-211n (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::macros_check`.
//!
//! # What it reads
//!
//! The macro, through `MacroDir::load` (the loader that refuses a hostile
//! file); the flows named by `--flows`, through `FlowReader` (a read-only
//! connection: with or without a running engine); and `project.db`'s
//! sessions and secret names, through a read-only connection. It holds no
//! sender, no socket and no clock: a check cannot send, and the same code
//! serves the engine and the CLI's own process.
//!
//! # What "the recorded responses" are
//!
//! A macro file does not record which flows its steps came from, and this
//! module invents no second storage for responses: the flows are the ids
//! `--flows` names, one per step in step order (the ids `macros create
//! --from` takes, and the ones `macros stop|create` print in their `Next:`
//! line).
//!
//! # What it reports
//!
//! By step and location, never by value. Correlation runs on the recorded
//! exchanges ([`teapot_core::correlate::correlate`]). A value it cannot
//! explain is reported unless the file already deals with it: the step has a
//! substitution at that location (a `compute` step or a secret fills it) or
//! the value is no longer written in the step's request (a reference took
//! its place). Each rule of the file is read back against its recorded
//! response with [`teapot_core::correlate::extract_value`]; a rule that
//! reads nothing is broken. Variables used before they are defined are
//! refused by `MacroDir::load` already (a usage error naming the step), so
//! no finding exists for them.
//!
//! The check fails (gate, exit 3) with anything found, with a recorded flow
//! that is gone, and when it is incomplete (a bound of correlation was
//! reached or a body was cut at the read limit): an incomplete check must
//! not pass a gate. Nothing in a finding is a credential value: values are
//! shown as `<N bytes>`, names are escaped and clipped.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::macros_check::{
    BODY_BUDGET, CheckFinding, MAX_FLOWS, MacroChecked, MacrosCheck, MacrosCheckArgs,
    StateChangingStep, kinds, reasons,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::correlate::{
    self, Exchange, Explained, MAX_BODY, Reply as Recorded, Unexplained, Why,
};
use teapot_core::flow::{Destination, Flow, FlowId};
use teapot_core::macros::{Body, Macro, Reference, Step, decode_base64};
use teapot_core::session::{Session, SessionName};
use teapot_store::open::{OpenError, open_read};
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::selector::{Selector, SelectorError};
use teapot_store::sessions;

use super::Offline;
use super::flows::{Settle, Written, open_reader, query_error, written};
use super::macros::{esc, load_macro};
use super::projects::{ProjectCtx, existing};
use crate::engine::EngineCtx;

// The macro file keeps no flow ids (bn-1752): `macros stop|create` print them
// in their `Next:` line, `macros check NAME --flows <id,...>`; `--flows` is the only source.

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn finding(step: Option<usize>, kind: &str, detail: String) -> CheckFinding {
    CheckFinding {
        step: step.map(count),
        kind: kind.to_owned(),
        location: None,
        name: None,
        why: None,
        size: None,
        rule_kind: None,
        rule_step: None,
        detail,
        fix: None,
    }
}

/// bn-2u5h: what to do, when it is not a command, goes in the finding's
/// line; `fix` holds only a command that runs as printed.
fn to_do(f: &mut CheckFinding, what: &str) {
    f.detail.push_str("; ");
    f.detail.push_str(what);
}

// ---- flows ----------------------------------------------------------------------

/// The selectors of `--flows`, `--from` and `--again`: flow IDs, `@last` or
/// `@-n`, separated by commas or repeated, in the order given (bn-aaw1).
fn parse_flows(items: &[String]) -> Result<Vec<Selector>, CommandError> {
    let mut selectors = Vec::new();
    for item in items {
        for word in item.split(',').map(str::trim).filter(|w| !w.is_empty()) {
            let selector = word.parse::<Selector>().map_err(|_| {
                CommandError::usage(
                    reasons::BAD_FLOW_ID,
                    format!(
                        "`{}` is not a flow id (a number from 1, `@last` or `@-n`)",
                        esc(word)
                    ),
                )
                .with_fix("teapot flows list")
            })?;
            if matches!(selector, Selector::Selection) {
                return Err(super::flows::selector_error(
                    &SelectorError::NeedsTui,
                    "list",
                ));
            }
            if selectors.len() >= MAX_FLOWS {
                return Err(CommandError::usage(
                    reasons::FLOWS_MISMATCH,
                    format!("more than {MAX_FLOWS} flows: a macro has at most {MAX_FLOWS} steps"),
                )
                // bn-slr6: `macros show` needs a name: the list gives each
                // macro's steps.
                .with_fix("teapot macros list"));
            }
            selectors.push(selector);
        }
    }
    Ok(selectors)
}

/// The flows the selectors name, in the order given. `@last` and `@-n`
/// resolve as `flows show` resolves them, behind its write barrier; a plain
/// ID is kept as given, and the check reports one that is not stored.
fn resolve_flows(
    ctx: &impl ProjectCtx,
    written: &Written,
    selectors: &[Selector],
) -> Result<Vec<FlowId>, CommandError> {
    let mut reader = None;
    let mut ids = Vec::with_capacity(selectors.len());
    for &selector in selectors {
        if let Selector::Id(id) = selector {
            ids.push(id);
            continue;
        }
        if reader.is_none() {
            reader = Some(open_reader(ctx)?);
        }
        let reader = reader.as_ref().expect("opened above");
        ids.push(
            written
                .resolve(reader, selector)
                .map_err(|e| super::flows::selector_error(&e, "list"))?,
        );
    }
    Ok(ids)
}

/// One recorded flow, read: its request and response with bodies decoded
/// and bounded.
pub(crate) struct Loaded {
    pub(crate) flow: Flow,
    pub(crate) destination: Destination,
    pub(crate) request_body: Vec<u8>,
    pub(crate) response_body: Option<Vec<u8>>,
    /// A body was longer than the read limit.
    pub(crate) cut: bool,
}

/// What reading one flow gave.
pub(crate) enum Read {
    Ok(Box<Loaded>),
    /// Not in the store, or not usable; why.
    Gone(String),
}

/// The total of body bytes one `macros check` or `macros verify` call may
/// hold (bn-2pgl): counted as bodies are read; once spent, later bodies are
/// read as cut.
#[derive(Debug, Clone)]
pub(crate) struct Budget {
    total: usize,
    left: usize,
    /// The step (from 1) at which the budget first cut a body.
    pub(crate) ended_at: Option<usize>,
}

impl Budget {
    /// A budget of `total` bytes.
    pub(crate) const fn new(total: usize) -> Self {
        Self {
            total,
            left: total,
            ended_at: None,
        }
    }

    /// Bytes read so far.
    pub(crate) const fn read(&self) -> usize {
        self.total - self.left
    }

    /// The `incomplete` text for a budget that ended: how much was read and
    /// where.
    pub(crate) fn note(&self) -> Option<String> {
        self.ended_at.map(|step| {
            format!(
                "the budget of {} bytes of bodies per call was spent ({} read) and later bodies are not read: it ended at step {step}",
                self.total,
                self.read()
            )
        })
    }
}

fn read_body(
    reader: &FlowReader,
    id: FlowId,
    kind: MessageKind,
    cut: &mut bool,
    budget: &mut Budget,
    step: usize,
) -> Result<Vec<u8>, CommandError> {
    let max_bytes = MAX_BODY.min(budget.left);
    let limited = max_bytes < MAX_BODY;
    if max_bytes == 0 {
        *cut = true;
        budget.ended_at.get_or_insert(step);
        return Ok(Vec::new());
    }
    let read = BodyRead {
        decode: true,
        max_bytes,
    };
    match reader.read_body(id, kind, read).map_err(query_error)? {
        Some(body) => {
            if body.cut && limited {
                budget.ended_at.get_or_insert(step);
            }
            *cut |= body.cut;
            budget.left = budget.left.saturating_sub(body.bytes.len());
            Ok(body.bytes)
        }
        None => Ok(Vec::new()),
    }
}

/// Also what `macros verify` (bn-1ocx) reads its runs' flows with. `step`
/// (from 1) names the step in the budget's note.
pub(crate) fn read_flow(
    reader: &FlowReader,
    id: FlowId,
    budget: &mut Budget,
    step: usize,
) -> Result<Read, CommandError> {
    let Some(flow) = reader.get(id).map_err(query_error)? else {
        return Ok(Read::Gone(format!(
            "flow {} is not in the store (deleted or never there)",
            id.0
        )));
    };
    let Some(destination) = flow.destination.clone() else {
        return Ok(Read::Gone(format!(
            "flow {} has no destination: it was never sent anywhere",
            id.0
        )));
    };
    if flow.request.line.is_none() {
        return Ok(Read::Gone(format!(
            "flow {} has no parsable request line",
            id.0
        )));
    }
    let mut cut = false;
    let request_body = read_body(reader, id, MessageKind::Request, &mut cut, budget, step)?;
    let response_body = if flow.response.is_some() {
        Some(read_body(
            reader,
            id,
            MessageKind::Response,
            &mut cut,
            budget,
            step,
        )?)
    } else {
        None
    };
    Ok(Read::Ok(Box::new(Loaded {
        flow,
        destination,
        request_body,
        response_body,
        cut,
    })))
}

/// The flow's method must be the step's: a flow list in the wrong order or
/// of another macro is a usage error, not a finding.
fn check_methods(mac: &Macro, flows: &[(FlowId, Read)]) -> Result<(), CommandError> {
    for (i, ((id, read), step)) in flows.iter().zip(&mac.steps).enumerate() {
        let Read::Ok(loaded) = read else { continue };
        let method = loaded
            .flow
            .request
            .line
            .as_ref()
            .map_or_else(String::new, |l| {
                String::from_utf8_lossy(&l.method.0).into_owned()
            });
        if !method.eq_ignore_ascii_case(&step.request.method) {
            return Err(CommandError::usage(
                reasons::FLOWS_MISMATCH,
                format!(
                    "step {} is a {} but flow {} is a {}: --flows names one flow per step, in step order",
                    i + 1,
                    esc(&step.request.method),
                    id.0,
                    esc(&method)
                ),
            )
            .with_fix(CommandLine::with_classed("teapot macros show {}", &[(ArgClass::Filter, &esc(&mac.name))])));
        }
    }
    Ok(())
}

// ---- values the file already deals with ------------------------------------------

/// `text` with every byte outside the unreserved set as `%XX`.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The literal text a step sends: URL, header values, body.
fn literal_text(step: &Step) -> Vec<u8> {
    let mut out = step.request.url.literal_text().into_bytes();
    for header in &step.request.headers {
        out.push(b'\n');
        out.extend_from_slice(header.1.literal_text().as_bytes());
    }
    match &step.request.body {
        Some(Body::Text(t)) => {
            out.push(b'\n');
            out.extend_from_slice(t.literal_text().as_bytes());
        }
        Some(Body::Base64(b)) => {
            out.push(b'\n');
            if let Ok(bytes) = decode_base64(b) {
                out.extend(bytes);
            }
        }
        None => {}
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// The name of a JSON leaf as a substitution writes it: without the root.
fn plain_name(name: &str) -> &str {
    name.strip_prefix("$.").unwrap_or(name)
}

/// Whether the step's file already fills `u`'s location with a
/// substitution.
pub(crate) fn substituted(step: &Step, u: &Unexplained) -> bool {
    substituted_at(step, u.location.as_str(), &u.name)
}

/// [`substituted`] for a location word (`json`) and a parameter name.
pub(crate) fn substituted_at(step: &Step, location: &str, name: &str) -> bool {
    step.substitute.iter().any(|s| {
        let at = s.at.location().name();
        let same_kind = at == location || (at == "json+" && location == "json");
        same_kind && s.at.path().eq_ignore_ascii_case(plain_name(name))
    })
}

/// Whether the file still writes the value itself in the step's request: a
/// value a reference or a substitution replaced is dealt with; one left
/// literal is sent as recorded and goes stale.
pub(crate) fn written_literally(step: &Step, value: &str) -> bool {
    let text = literal_text(step);
    contains(&text, value.as_bytes()) || contains(&text, percent_encode(value).as_bytes())
}

// ---- reporting ---------------------------------------------------------------------

/// bn-32pm: the advice at the end of a create or check that left values
/// unexplained: the usual cause, the `flows list` that finds the flow whose
/// response carries the first such name (not a cookie), and the recording
/// that captures the whole sequence. `values`: `(location, name)` of each,
/// names escaped. `None` when there is none.
pub(crate) fn unexplained_advice(
    values: &[(&str, &str)],
    name: &str,
    session: Option<&str>,
) -> Option<Advice> {
    if values.is_empty() {
        return None;
    }
    let mut names: Vec<&str> = Vec::new();
    for (_, n) in values {
        if !names.contains(n) {
            names.push(n);
        }
    }
    let record = session.map_or_else(
        || CommandLine::with_classed("teapot macros record {}", &[(ArgClass::Filter, &name)]),
        |s| {
            CommandLine::with_classed(
                "teapot macros record {} --session {}",
                &[(ArgClass::Filter, &name), (ArgClass::Filter, &s)],
            )
        },
    );
    // The word a response body carries: a JSON path's last member; a value
    // of the body or the query first (a page's form field), then a header.
    let rank = |location: &str| usize::from(location == "header");
    let mut ranked: Vec<&(&str, &str)> = values
        .iter()
        .filter(|(location, _)| *location != "cookie")
        .collect();
    ranked.sort_by_key(|(location, _)| rank(location));
    let searchable = ranked.into_iter().find_map(|(_, n)| {
        let word = n.rsplit('.').next()?.split('[').next()?;
        (!word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .then_some(word)
    });
    let cause = format!(
        "{} unexplained ({}); usually the response that issued the value is not one of the \
         steps (a rotating token comes in the page before the form), and a cookie comes from \
         the session",
        if names.len() == 1 {
            "a value is"
        } else {
            "values are"
        },
        names.join(", ")
    );
    Some(match searchable {
        Some(word) => {
            let find = CommandLine::with_classed(
                "teapot flows list res.body:{}",
                &[(ArgClass::Filter, &word)],
            );
            Advice::new(
                AdviceLevel::Info,
                "unexplained-values",
                format!(
                    "{cause}; find the flow whose response carries `{word}` ({find}) and put it among the steps, or record the whole sequence: {record}"
                ),
            )
            .with_command(find)
        }
        None => Advice::new(
            AdviceLevel::Info,
            "unexplained-values",
            format!("{cause}; record the whole sequence: {record}"),
        )
        .with_command(record),
    })
}

const fn why_word(why: Why) -> &'static str {
    match why {
        Why::NotFound => "not-found",
        Why::Encoded { .. } => "encoded",
        Why::NoRule { .. } => "no-rule",
        Why::NoSubstitution => "no-substitution",
        Why::Limit => "limit",
        _ => "other",
    }
}

fn why_text(why: Why) -> String {
    match why {
        Why::NotFound => {
            "appeared in no earlier response (usually a value made by script in the browser)"
                .to_owned()
        }
        Why::Encoded { step, encoding } => format!(
            "appears in the response of step {} only {} (no extract rule decodes it)",
            step + 1,
            match encoding {
                correlate::Encoding::UrlEncoded => "url-encoded",
                correlate::Encoding::Base64 => "base64-encoded",
                correlate::Encoding::JsonEscaped => "JSON-escaped",
            }
        ),
        Why::NoRule { step } => format!(
            "is in the response of step {} where no rule reads it exactly",
            step + 1
        ),
        Why::NoSubstitution => "is in a place no substitution can write".to_owned(),
        Why::Limit => "was not reached before a bound of the check".to_owned(),
        _ => "could not be explained".to_owned(),
    }
}

const fn why_fix(why: Why) -> &'static str {
    match why {
        Why::NotFound => {
            "make the value with a `compute` step (a Lua command that returns it) and put {{name}} in its place; a credential belongs in a session secret, written {{secret:<session>.<name>}}"
        }
        Why::Encoded { .. } => "add a `compute` step that decodes it: no extract rule can",
        Why::NoRule { .. } => "add an extract rule by hand that reads it from that response",
        Why::NoSubstitution => "set it with a `compute` step",
        Why::Limit => "check fewer steps at once",
        _ => "look at the step",
    }
}

fn unexplained_finding(u: &Unexplained) -> CheckFinding {
    let size = u.preview();
    let name = esc(&u.name);
    CheckFinding {
        step: Some(count(u.step + 1)),
        kind: kinds::UNEXPLAINED.to_owned(),
        location: Some(u.location.as_str().to_owned()),
        name: Some(name.clone()),
        why: Some(why_word(u.why).to_owned()),
        size: Some(size.clone()),
        rule_kind: None,
        rule_step: None,
        detail: format!(
            "step {} sends {} `{name}` ({size}), which {}; {}",
            u.step + 1,
            u.location.as_str(),
            why_text(u.why),
            why_fix(u.why)
        ),
        fix: None,
    }
}

// ---- sessions ------------------------------------------------------------------------

/// `scheme`, `host` (as on the wire) and port of the step's literal URL.
fn origin_of(step: &Step) -> Option<(&'static str, String, u16)> {
    let url = step.request.url.as_str();
    let (scheme, rest, default) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r, 443)
    } else {
        ("http", url.strip_prefix("http://")?, 80)
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let port = authority[end + 1..].strip_prefix(':');
        (&authority[..=end], port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() || host.contains("{{") {
        return None;
    }
    let port = match port {
        Some(p) => p.parse::<u16>().ok()?,
        None => default,
    };
    Some((scheme, host.to_owned(), port))
}

/// The origin as `sessions set --origin` writes it.
fn origin_text(scheme: &str, host: &str, port: u16) -> String {
    let default = if scheme == "https" { 443 } else { 80 };
    if port == default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn session_error(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system("sessions-unreadable", esc(&error.to_string()))
        .with_fix("teapot projects verify")
}

/// The static checks of every credential reference: session, secret,
/// header, origin.
#[allow(
    clippy::too_many_lines,
    reason = "one pass over the references, one finding per rule"
)]
fn check_references(
    ctx: &impl ProjectCtx,
    mac: &Macro,
    session: Option<&str>,
    out: &mut Vec<CheckFinding>,
) -> Result<usize, CommandError> {
    let references = mac.references();
    let wants_db = session.is_some()
        || references
            .iter()
            .any(|(_, r)| matches!(r, Reference::Secret { .. } | Reference::SessionHeader(_)));
    if !wants_db {
        return Ok(0);
    }
    let conn = open_read(&existing(ctx)?).map_err(|e| match e {
        OpenError::NotFound { .. } => CommandError::usage(
            "no-project",
            "there is no project database to look sessions up in".to_owned(),
        )
        .with_fix("teapot projects init"),
        other => session_error(&other),
    })?;
    // The named session, for session.header references.
    let named: Option<(String, Option<Session>)> = match session {
        None => None,
        Some(text) => {
            let found = SessionName::new(text)
                .ok()
                .map(|n| sessions::load(&conn, &n))
                .transpose()
                .map_err(|e| session_error(&e))?
                .flatten();
            if found.is_none() {
                return Err(CommandError::usage(
                    "no-such-session",
                    format!("there is no session named `{}`", esc(text)),
                )
                .with_fix("teapot sessions list"));
            }
            Some((text.to_owned(), found))
        }
    };
    let mut seen: BTreeSet<(usize, String, String)> = BTreeSet::new();
    let mut unchecked = 0usize;
    let mut loaded: Vec<(String, Option<Session>)> = Vec::new();
    for (site, reference) in references {
        let Some(step_no) = site.step else { continue };
        let step = &mac.steps[step_no - 1];
        let (session_name, secret, header) = match reference {
            Reference::Secret { session, name } => (session.clone(), Some(name.clone()), None),
            Reference::SessionHeader(h) => {
                if let Some((n, _)) = &named {
                    (n.clone(), None, Some(h.clone()))
                } else {
                    unchecked += 1;
                    continue;
                }
            }
            _ => continue,
        };
        if !seen.insert((step_no, session_name.clone(), reference.to_string())) {
            continue;
        }
        let shown = esc(&reference.to_string());
        let found = if let Some(pos) = loaded.iter().position(|(n, _)| *n == session_name) {
            loaded[pos].1.clone()
        } else {
            let value = SessionName::new(&session_name)
                .ok()
                .map(|n| sessions::load(&conn, &n))
                .transpose()
                .map_err(|e| session_error(&e))?
                .flatten();
            loaded.push((session_name.clone(), value.clone()));
            value
        };
        let Some(found) = found else {
            let mut f = finding(
                Some(step_no),
                kinds::NO_SUCH_SESSION,
                format!(
                    "step {step_no}: {shown} names the session `{}`, which does not exist in the project",
                    esc(&session_name)
                ),
            );
            f.location = Some(esc(&site.field));
            f.name = Some(esc(&session_name));
            to_do(
                &mut f,
                "create the session, or take the reference out of the macro",
            );
            out.push(f);
            continue;
        };
        if let Some(secret) = &secret {
            let held = sessions::secret_names(&conn, &found.name).map_err(|e| session_error(&e))?;
            if !held.iter().any(|n| n.as_str() == secret) {
                let mut f = finding(
                    Some(step_no),
                    kinds::NO_SUCH_SECRET,
                    format!(
                        "step {step_no}: {shown}: the session `{}` has no secret named `{}`",
                        found.name.as_str(),
                        esc(secret)
                    ),
                );
                f.location = Some(esc(&site.field));
                f.name = Some(esc(secret));
                to_do(
                    &mut f,
                    "add the secret to the session, or take the reference out of the macro",
                );
                out.push(f);
            }
        }
        if let Some(header) = &header
            && !found
                .headers()
                .iter()
                .any(|h| h.name().eq_ignore_ascii_case(header))
        {
            let mut f = finding(
                Some(step_no),
                kinds::NO_SUCH_HEADER,
                format!(
                    "step {step_no}: {shown}: the session `{}` has no extra header `{}`",
                    found.name.as_str(),
                    esc(header)
                ),
            );
            f.location = Some(esc(&site.field));
            f.name = Some(esc(header));
            to_do(
                &mut f,
                "set the header on the session, or take the reference out",
            );
            out.push(f);
        }
        if let Some((scheme, host, port)) = origin_of(step)
            && !found.sends_credentials_to(scheme, &host, port)
        {
            let origin = origin_text(scheme, &host, port);
            let mut f = finding(
                Some(step_no),
                kinds::SESSION_ORIGIN,
                format!(
                    "step {step_no}: {shown} would go to {}, which the session `{}` does not send credentials to (reason session-origin): add the origin to the session, or remove the reference",
                    esc(&origin),
                    found.name.as_str()
                ),
            );
            f.location = Some(esc(&site.field));
            f.name = Some(esc(&session_name));
            // bn-slr6: a command only, so it runs as printed.
            f.fix = Some(CommandLine::with_classed(
                "teapot sessions set {} --add-origin {}",
                &[
                    (ArgClass::Filter, &found.name.as_str()),
                    (ArgClass::Url, &esc(&origin)),
                ],
            ));
            out.push(f);
        }
    }
    Ok(unchecked)
}

// ---- the command -----------------------------------------------------------------------

/// Reads the recorded responses and compares them with the file.
#[allow(
    clippy::too_many_lines,
    reason = "read, rules, correlation: one sequence"
)]
fn check_recording(
    ctx: &impl ProjectCtx,
    mac: &Macro,
    ids: &[FlowId],
    second: Option<&[FlowId]>,
    fix: &CommandLine,
    findings: &mut Vec<CheckFinding>,
    budget_total: usize,
) -> Result<bool, CommandError> {
    let reader = open_reader(ctx)?;
    let mut flows: Vec<(FlowId, Read)> = Vec::new();
    let mut budget = Budget::new(budget_total);
    for (i, id) in ids.iter().enumerate() {
        flows.push((*id, read_flow(&reader, *id, &mut budget, i + 1)?));
    }
    check_methods(mac, &flows)?;
    let mut complete = true;
    let mut all_there = true;
    for (i, (_, read)) in flows.iter().enumerate() {
        match read {
            Read::Gone(why) => {
                all_there = false;
                complete = false;
                let mut f = finding(
                    Some(i + 1),
                    kinds::FLOW_GONE,
                    format!(
                        "step {}: {why}; the check cannot vouch for this step",
                        i + 1
                    ),
                );
                to_do(
                    &mut f,
                    "record the macro again from flows that are still there",
                );
                findings.push(f);
            }
            Read::Ok(loaded) if loaded.cut => {
                complete = false;
                let detail = budget
                    .note()
                    .filter(|_| budget.ended_at == Some(i + 1))
                    .map_or_else(
                        || {
                            format!(
                                "step {}: a recorded body is longer than the {MAX_BODY} bytes the check reads",
                                i + 1
                            )
                        },
                        |note| format!("step {}: {note}", i + 1),
                    );
                findings.push(finding(Some(i + 1), kinds::INCOMPLETE, detail));
            }
            Read::Ok(_) => {}
        }
    }
    // The rules of the file against their recorded responses.
    for (i, ((_, read), step)) in flows.iter().zip(&mac.steps).enumerate() {
        let Read::Ok(loaded) = read else { continue };
        let reply = loaded
            .flow
            .response
            .as_ref()
            .zip(loaded.response_body.as_deref())
            .map(|(r, body)| Recorded {
                headers: &r.headers,
                body,
            });
        for rule in &step.extract {
            let reads = reply
                .as_ref()
                .is_some_and(|r| correlate::extract_value(rule, r).is_some());
            if reads {
                continue;
            }
            let mut f = finding(
                Some(i + 1),
                kinds::BROKEN_RULE,
                format!(
                    "step {}: the rule `{}` ({}) reads nothing from the recorded response{}",
                    i + 1,
                    esc(&rule.name),
                    rule.from.name(),
                    if reply.is_none() {
                        " (the flow has no response)"
                    } else {
                        ""
                    }
                ),
            );
            f.location = Some(rule.from.name().to_owned());
            f.name = Some(esc(&rule.name));
            to_do(&mut f, "record the step again, or write the rule by hand");
            findings.push(f);
        }
    }
    // Correlation over exchanges that are all there: a missing one would
    // shift every later step.
    if !all_there {
        return Ok(complete);
    }
    let exchanges = match exchanges_of(&flows) {
        Ok(e) => e,
        Err(f) => {
            findings.push(*f);
            return Ok(false);
        }
    };
    let correlation = correlate::correlate(&exchanges);
    if correlation.stats.limited {
        complete = false;
        findings.push(finding(
            None,
            kinds::INCOMPLETE,
            "a bound of correlation was reached (too many exchanges, candidates or bytes): the check did not look at everything".to_owned(),
        ));
    }
    for u in &correlation.unexplained {
        let Some(step) = mac.steps.get(u.step) else {
            continue;
        };
        if substituted(step, u) {
            continue;
        }
        if !written_literally(step, u.value().expose_secret()) {
            continue;
        }
        findings.push(unexplained_finding(u));
    }
    // bn-36pg: values correlation explains that the file writes literally.
    let again = match second {
        Some(ids) => match second_recording(&reader, ids, &mut budget, findings)? {
            Some(values) => Some(values),
            None => return Ok(false),
        },
        None => None,
    };
    let constant = again.as_ref();
    for e in &correlation.explained {
        let Some(step) = mac.steps.get(e.step) else {
            continue;
        };
        if substituted_at(step, e.location.as_str(), &e.name)
            || !written_literally(step, e.value().expose_secret())
        {
            continue;
        }
        if constant.is_some_and(|c| is_constant(e, c)) {
            continue;
        }
        findings.push(stale_finding(e, again.is_some(), fix));
    }
    Ok(complete)
}

/// The exchanges of the flows read, in step order; the finding for the
/// first flow that cannot be read as a request otherwise.
fn exchanges_of(flows: &[(FlowId, Read)]) -> Result<Vec<Exchange<'_>>, Box<CheckFinding>> {
    let mut exchanges: Vec<Exchange<'_>> = Vec::new();
    for (i, (id, read)) in flows.iter().enumerate() {
        let Read::Ok(loaded) = read else { continue };
        let response = loaded
            .flow
            .response
            .as_ref()
            .zip(loaded.response_body.as_deref());
        let Some(exchange) = Exchange::from_flow(
            &loaded.destination,
            &loaded.flow.request,
            &loaded.request_body,
            response,
        ) else {
            return Err(Box::new(finding(
                Some(i + 1),
                kinds::FLOW_GONE,
                format!("step {}: flow {} cannot be read as a request", i + 1, id.0),
            )));
        };
        exchanges.push(exchange);
    }
    Ok(exchanges)
}

/// The values the second recording explains, by place: what a value of the
/// first recording is compared with to tell a constant. The values stay in
/// memory and are never printed.
struct Second {
    /// `(step, location, name, occurrence)` and the value.
    values: Vec<((usize, String, String, usize), String)>,
}

/// Reads `--again`'s flows and correlates them. `None` (a finding added)
/// when a flow is gone, cut or not a request: the check fails already.
fn second_recording(
    reader: &FlowReader,
    ids: &[FlowId],
    budget: &mut Budget,
    findings: &mut Vec<CheckFinding>,
) -> Result<Option<Second>, CommandError> {
    let mut flows: Vec<(FlowId, Read)> = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        flows.push((*id, read_flow(reader, *id, budget, i + 1)?));
    }
    let mut usable = true;
    for (i, (_, read)) in flows.iter().enumerate() {
        match read {
            Read::Gone(why) => {
                usable = false;
                let mut f = finding(
                    Some(i + 1),
                    kinds::FLOW_GONE,
                    format!("step {}: --again: {why}", i + 1),
                );
                to_do(
                    &mut f,
                    "name flows that are still there, or leave --again out",
                );
                findings.push(f);
            }
            Read::Ok(loaded) if loaded.cut => {
                usable = false;
                findings.push(finding(
                    Some(i + 1),
                    kinds::INCOMPLETE,
                    format!(
                        "step {}: --again: a recorded body was cut at the read limit",
                        i + 1
                    ),
                ));
            }
            Read::Ok(_) => {}
        }
    }
    if !usable {
        return Ok(None);
    }
    let exchanges = match exchanges_of(&flows) {
        Ok(e) => e,
        Err(f) => {
            findings.push(*f);
            return Ok(None);
        }
    };
    let correlation = correlate::correlate(&exchanges);
    let values = correlation
        .explained
        .iter()
        .map(|e| {
            (
                (
                    e.step,
                    e.location.as_str().to_owned(),
                    e.name.clone(),
                    e.occurrence,
                ),
                e.value().expose_secret().to_owned(),
            )
        })
        .collect();
    Ok(Some(Second { values }))
}

/// Whether the second recording holds the same value at the same place: the
/// server sends it every time, so a literal is not stale.
fn is_constant(e: &Explained, second: &Second) -> bool {
    second
        .values
        .iter()
        .any(|((step, location, name, occurrence), value)| {
            *step == e.step
                && location == e.location.as_str()
                && *name == e.name
                && *occurrence == e.occurrence
                && value == e.value().expose_secret()
        })
}

/// The finding for a value the file writes literally that a response of
/// step `explained.source_step + 1` issued.
fn stale_finding(e: &Explained, compared: bool, fix: &CommandLine) -> CheckFinding {
    let size = format!("<{} bytes>", e.len);
    let name = esc(&e.name);
    let kind = e.from.name();
    let source = e.source_step + 1;
    let mut f = CheckFinding {
        step: Some(count(e.step + 1)),
        kind: kinds::STALE_LITERAL.to_owned(),
        location: Some(e.location.as_str().to_owned()),
        name: Some(name.clone()),
        why: None,
        size: Some(size.clone()),
        rule_kind: Some(kind.to_owned()),
        rule_step: Some(count(source)),
        detail: format!(
            "step {} sends {} `{name}` ({size}) written literally, but the response of step {source} issued it (a `{kind}` rule would read it); the replay sends the old value",
            e.step + 1,
            e.location.as_str(),
        ),
        fix: Some(fix.clone()),
    };
    if !compared {
        to_do(
            &mut f,
            "a second recording (--again) tells a constant the server always sends from a value that rotates",
        );
    }
    f
}

#[allow(
    clippy::too_many_lines,
    reason = "the command: checks, then the reply's advice"
)]
async fn check(
    ctx: &(impl ProjectCtx + Settle),
    args: &MacrosCheckArgs,
) -> Result<Reply<MacroChecked>, CommandError> {
    let name = args.name.as_str();
    let (_, loaded) = load_macro(ctx, name)?;
    let mac = &loaded.mac;
    if !args.flows.is_empty() && !args.from.is_empty() {
        return Err(CommandError::usage(
            "duplicate-flows",
            "give the recording's flows with --flows or --from",
        ));
    }
    let ids = parse_flows(if args.from.is_empty() {
        &args.flows
    } else {
        &args.from
    })?;
    let again = parse_flows(&args.again)?;
    // bn-y9m6: the barrier `flows show` waits on, so `@last` names the newest flow.
    let written = written(ctx).await?;
    let ids = resolve_flows(ctx, &written, &ids)?;
    let again = resolve_flows(ctx, &written, &again)?;
    if !again.is_empty() && (ids.is_empty() || again.len() != mac.steps.len()) {
        return Err(CommandError::usage(
            reasons::FLOWS_MISMATCH,
            format!(
                "--again takes one flow per step ({} for macro `{}`), together with --flows",
                mac.steps.len(),
                esc(name)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot macros show {}",
            &[(ArgClass::Filter, &esc(name))],
        )));
    }
    if !ids.is_empty() && ids.len() != mac.steps.len() {
        return Err(CommandError::usage(
            reasons::FLOWS_MISMATCH,
            format!(
                "macro `{}` has {} steps and {} flows were named: --flows takes one flow per step, in step order",
                esc(name),
                mac.steps.len(),
                ids.len()
            ),
        )
        .with_fix(CommandLine::with_classed("teapot macros show {}", &[(ArgClass::Filter, &esc(name))])));
    }
    if args.no_responses && !ids.is_empty() {
        return Err(CommandError::usage(
            reasons::FLOWS_MISMATCH,
            "--no-responses and --flows contradict each other: name flows to check responses, or none to skip them".to_owned(),
        )
        .with_fix(CommandLine::with_classed("teapot macros check {}", &[(ArgClass::Filter, &esc(name))])));
    }
    let mut findings: Vec<CheckFinding> = Vec::new();
    let responses_checked = !ids.is_empty();
    // bn-36pg: the fix of a stale literal: the rules `macros create` would
    // write from these flows, shown without writing anything.
    let from = ids
        .iter()
        .map(|i| i.0.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut fix = CommandLine::with_classed(
        "teapot macros create {} --from {} --dry-run",
        &[(ArgClass::Filter, &esc(name)), (ArgClass::Kept, &from)],
    );
    if let Some(s) = &args.session {
        fix = fix.with_tail_classed("--session {}", &[(ArgClass::Filter, s)]);
    }
    let mut complete = if responses_checked {
        let second = (!again.is_empty()).then_some(again.as_slice());
        check_recording(ctx, mac, &ids, second, &fix, &mut findings, BODY_BUDGET)?
    } else {
        true
    };
    let unchecked = check_references(ctx, mac, args.session.as_deref(), &mut findings)?;
    if !responses_checked && !args.no_responses {
        // No response was looked at: that is not a pass.
        let mut f = finding(
            None,
            kinds::INCOMPLETE,
            "no recorded responses were available, so no extraction was tried and no value was compared".to_owned(),
        );
        f.why = Some("responses-not-checked".to_owned());
        to_do(
            &mut f,
            "name the recorded flows, one per step, with --flows <ids>, or check only the file with --no-responses",
        );
        findings.push(f);
    }
    findings.sort_by_key(|f| f.step.unwrap_or(0));
    let state_changing: Vec<StateChangingStep> = mac
        .steps
        .iter()
        .enumerate()
        .filter(|(_, s)| s.state_changing)
        .map(|(i, s)| StateChangingStep {
            step: count(i + 1),
            method: esc(&s.request.method),
            url: esc(s.request.url.as_str()),
        })
        .collect();
    complete &= !findings.iter().any(|f| f.kind == kinds::INCOMPLETE);
    let ok = findings.is_empty() && complete;
    let checked = MacroChecked {
        name: mac.name.clone(),
        step_count: count(mac.steps.len()),
        responses_checked,
        complete,
        ok,
        findings,
        state_changing,
    };
    let mut reply = Reply::new(checked.clone());
    let unexplained: Vec<(&str, &str)> = checked
        .findings
        .iter()
        .filter(|f| f.kind == kinds::UNEXPLAINED)
        .filter_map(|f| Some((f.location.as_deref()?, f.name.as_deref()?)))
        .collect();
    if let Some(advice) = unexplained_advice(&unexplained, &mac.name, args.session.as_deref()) {
        reply = reply.advise(advice);
    }
    if !responses_checked && args.no_responses {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "responses-not-checked",
            "--no-responses: only the file was checked (sessions, secrets, origins, state-changing steps); unexplained values and broken rules were not looked for",
        ));
    }
    if mac
        .references()
        .iter()
        .any(|(_, r)| matches!(r, Reference::SessionCookie(_)))
    {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "cookie-references-not-checked",
            "{{session.cookie.<name>}} references were not checked: cookies are resolved at send time by cookie matching, and `macros verify` checks them, not this command",
        ));
    }
    if unchecked > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "session-headers-unchecked",
            format!(
                "{unchecked} {{{{session.header.<name>}}}} reference{} not checked: name the session the macro runs in with --session",
                if unchecked == 1 { " was" } else { "s were" }
            ),
        ));
    }
    if !checked.state_changing.is_empty() {
        let steps: Vec<String> = checked
            .state_changing
            .iter()
            .map(|s| s.step.to_string())
            .collect();
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "state-changing",
            format!(
                "step{} {} change{} state on the target: running the macro repeats them",
                if steps.len() == 1 { "" } else { "s" },
                steps.join(", "),
                if steps.len() == 1 { "s" } else { "" }
            ),
        ));
    }
    if !checked.ok {
        let n = checked.findings.len();
        reply = reply.fail_gate(
            reasons::FINDINGS,
            format!(
                "{n} finding{}{}",
                if n == 1 { "" } else { "s" },
                if checked.complete {
                    ""
                } else {
                    "; the check is incomplete"
                }
            ),
        );
    }
    // bn-36pg: with a stale literal, the next step is the one that shows the
    // rules; else the macro.
    let stale = checked
        .findings
        .iter()
        .any(|f| f.kind == kinds::STALE_LITERAL);
    Ok(reply.next(
        stale
            .then(|| CommandLine::stored(&fix))
            .flatten()
            .unwrap_or_else(|| {
                CommandLine::with_classed(
                    "teapot macros show {}",
                    &[(ArgClass::Filter, &esc(name))],
                )
            }),
    ))
}

impl Handler<Offline> for MacrosCheck {
    async fn run(
        ctx: &Offline,
        args: MacrosCheckArgs,
    ) -> Result<Reply<MacroChecked>, CommandError> {
        check(ctx, &args).await
    }
}

impl Handler<EngineCtx> for MacrosCheck {
    async fn run(
        ctx: &EngineCtx,
        args: MacrosCheckArgs,
    ) -> Result<Reply<MacroChecked>, CommandError> {
        check(ctx, &args).await
    }
}

#[cfg(test)]
mod selector_tests {
    use super::*;

    #[test]
    fn selection_without_an_engine_has_the_shared_structured_error() {
        let error =
            parse_flows(&["3,@sel:tui-2".to_owned()]).expect_err("selection needs the engine");
        assert_eq!(error.reason(), "needs-tui");
        assert_eq!(error.fix(), Some("teapot flows list"));
    }
}
