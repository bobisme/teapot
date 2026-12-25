//! Handler of `sessions capture` (`crate::sessions::capture` builds the
//! macro; `--from` works on a stored flow with or without an engine,
//! `--wait` needs one).
//!
//! Owner: bn-17hn (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::sessions_capture`.
//!
//! # Order of writes
//!
//! Everything is checked first (the session and macro names, an existing
//! session or macro, the origin rule, the macro's text for any value the
//! capture saw). Then: the session row and its secrets in one writer job
//! (a new session is removed again if a secret fails), the macro file, and
//! `config.toml` (`Sessions::declare`: the login macro and the header
//! names). A failure after the row rolls a new session back; a `--replace`
//! that fails half way says what was written.
//!
//! # `--wait`
//!
//! It reads the store from the highest flow ID when the command started:
//! each finished flow after it that was captured through the proxy on the
//! main listener (`EngineCtx::listener`) is recognised, oldest first, and
//! the first login is captured. A tick of [`WAIT_TICK`] on the engine
//! clock; at most [`WAIT_FLOWS_PER_TICK`] flows a tick; `--timeout` on the
//! engine's monotonic clock.

use std::future::Future;
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use teapot_api::commands::flows::FlowDetail;
use teapot_api::commands::sessions_capture::{
    MAX_EARLIER_FLOWS, REPLAYS_LIKELY, REPLAYS_UNLIKELY, SessionCaptured, SessionsCapture,
    SessionsCaptureArgs, TIMED_OUT, WAIT_DEFAULT_SECS, WAIT_MAX_SECS,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::flow::{BodyGap, BodyPresence, Flow, FlowId};
use teapot_core::session::login::{Flag, bearer_token, fingerprint};
use teapot_core::session::{
    ExtraHeader, LoggedOutRule, MacroName, OriginPattern, Secret, SecretName, Session, SessionName,
};
use teapot_store::annotate::Connection;
use teapot_store::config::{ConfigLock, replace_file};
use teapot_store::export::redact::Redactor;
use teapot_store::macros::{MacroDir, MacroError, SecretValue, WriteMode, canonical_toml};
use teapot_store::query::{BodyRead, Decoding, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::selector::{Selector, SelectorError};
use teapot_store::sessions::{self as store, SessionStoreError};

use super::Offline;
use super::flows::{Written, open_reader, query_error, selector_error, written};
use super::projects::existing;
use super::sessions::{
    SessionHost, config_lock, config_text_with, declared, edit_declarations,
    edit_declarations_checked, load_config, load_session, origin_texts, origins_changed, reader,
    refuse_dropping_declared_headers, sends, session_error, session_name, store_error,
    with_declared,
};
use crate::engine::EngineCtx;
use crate::replay::SendError;
use crate::sessions::capture::{
    self, CaptureError, Loaded, MAX_BODY, MAX_SCAN, Options, StoredSecret,
};
use crate::sessions::expiry::{self, Marks, Proposal};

/// How often `--wait` looks for new flows.
pub const WAIT_TICK: Duration = Duration::from_millis(200);

/// Most new flows `--wait` reads in one tick.
pub const WAIT_FLOWS_PER_TICK: u64 = 256;

/// The login macro's name for a session.
fn macro_name(session: &SessionName) -> String {
    format!("login-{session}")
}

fn capture_error(error: &CaptureError, flow: FlowId) -> CommandError {
    match error {
        CaptureError::NotALogin(_) => CommandError::usage("not-a-login", error.to_string())
            .with_fix(CommandLine::with_ids("teapot flows show {}", &[&flow])),
        CaptureError::Unparsed(_)
        | CaptureError::Unwritable { .. }
        | CaptureError::TooLong { .. }
        | CaptureError::Invalid(_) => {
            CommandError::usage("login-not-capturable", error.to_string())
                .with_fix(CommandLine::with_ids("teapot flows show {}", &[&flow]))
        }
    }
}

/// One text teapot persists for a session (bn-1yqm review th-3inyd0), by
/// where it goes (`kind`, for the refusal), and whether it is JSON.
struct Persisted {
    kind: &'static str,
    text: Vec<u8>,
    json: bool,
}

/// Every text column of the `sessions` row `session` is written as, exactly
/// as the store writes it ([`store::persisted_row`]): every key and value
/// of its jar, headers, CSRF tokens (names, values, sources, pages),
/// origins and state, and whatever field it gains later.
fn row_persisted(session: &Session) -> Result<Vec<Persisted>, CommandError> {
    Ok(store::persisted_row(session)
        .map_err(|e| store_error(&e))?
        .into_iter()
        .map(|c| Persisted {
            kind: match c.column {
                "jar" => "cookie",
                "headers" => "header",
                "csrf" => "CSRF token",
                "origins" => "origin",
                _ => "session row",
            },
            text: c.text.into_bytes(),
            json: c.json,
        })
        .collect())
}

/// A `session_secrets` row: its name and its value.
fn secret_persisted(name: &SecretName, value: &[u8]) -> [Persisted; 2] {
    [
        Persisted {
            kind: "secret name",
            text: name.as_str().as_bytes().to_vec(),
            json: false,
        },
        Persisted {
            kind: "secret",
            text: value.to_vec(),
            json: false,
        },
    ]
}

/// Where a copy in `config.toml` is reported.
const CONFIG_KIND: &str = "declaration (config.toml)";

/// True when `text`, the exact bytes `config.toml` will hold (bn-1yqm
/// review th-29ge74: the whole file, not the session's table, and never a
/// re-encoding of it), may hold a removed value: the bytes as they are, or
/// any key or string in them read through TOML's escapes; or text that
/// does not parse as TOML.
fn toml_holds(check: &capture::RemovedCheck, text: &[u8]) -> Result<bool, capture::OverBudget> {
    if check.holds(text)? {
        return Ok(true);
    }
    let Ok(doc) = std::str::from_utf8(text).map(str::parse::<toml_edit::DocumentMut>) else {
        return Ok(true);
    };
    let Ok(doc) = doc else {
        return Ok(true);
    };
    let mut texts: Vec<String> = Vec::new();
    toml_texts(doc.as_item(), &mut texts);
    for t in &texts {
        if check.holds(t.as_bytes())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every key and string of `item`, at any depth, after TOML's escapes.
fn toml_texts(item: &toml_edit::Item, out: &mut Vec<String>) {
    match item {
        toml_edit::Item::None => {}
        toml_edit::Item::Value(v) => toml_value_texts(v, out),
        toml_edit::Item::Table(t) => {
            for (k, v) in t {
                out.push(k.to_owned());
                toml_texts(v, out);
            }
        }
        toml_edit::Item::ArrayOfTables(a) => {
            for t in a {
                for (k, v) in t {
                    out.push(k.to_owned());
                    toml_texts(v, out);
                }
            }
        }
    }
}

fn toml_value_texts(value: &toml_edit::Value, out: &mut Vec<String>) {
    match value {
        toml_edit::Value::String(s) => out.push(s.value().clone()),
        toml_edit::Value::Array(a) => a.iter().for_each(|v| toml_value_texts(v, out)),
        toml_edit::Value::InlineTable(t) => {
            for (k, v) in t {
                out.push(k.to_owned());
                toml_value_texts(v, out);
            }
        }
        _ => {}
    }
}

/// The kind of the first of `items` that holds a removed redirect value
/// ([`capture::RemovedCheck`]: plain text as is, JSON as is and through its
/// escapes), or the budget spent.
fn first_holding(
    check: &capture::RemovedCheck,
    items: impl IntoIterator<Item = Persisted>,
) -> Result<Option<&'static str>, capture::OverBudget> {
    for item in items {
        let holds = if item.json {
            check.holds_json(&item.text)?
        } else {
            check.holds(&item.text)?
        };
        if holds {
            return Ok(Some(item.kind));
        }
    }
    Ok(None)
}

/// The refusal of a capture whose session would keep a removed redirect
/// value in a `kind` (`Ok`), or whose work budget is spent (`Err`).
fn session_refusal(flow: FlowId, found: Result<&'static str, capture::OverBudget>) -> CommandError {
    let why = found.map_or_else(
        |_| format!(
            "flow {flow}: macro: work budget: the capture is too large to check for every value it removed; nothing was written"
        ),
        |kind| format!(
            "flow {flow}: redirect fields: a redirect value was left out, and the session as it would be stored holds a copy of it in a {kind}; nothing was written"
        ),
    );
    CommandError::usage("login-not-capturable", why)
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&flow]))
}

/// Puts `config.toml` at `path` back to `before` (removes it when there was
/// none) after a capture failed past its declaration write (review
/// th-30yu3f), but only when the file still holds `written`, the bytes the
/// capture wrote: any other bytes are a later change, and are left as they
/// are. The compare and the write are one critical section under the
/// capture's [`ConfigLock`] (`_held`): the file is read once, and put back
/// by an atomic rename, never truncated in place. `None` when it was put
/// back; otherwise the error to report in place of the failure, which
/// names no value.
fn restore_config(
    _held: &ConfigLock,
    path: &std::path::Path,
    before: Option<&[u8]>,
    written: Option<&[u8]>,
) -> Option<CommandError> {
    if std::fs::read(path).ok().as_deref() != written {
        return Some(CommandError::system(
            "config-changed",
            "the capture failed after it declared the session, and config.toml changed after that write, so teapot left the file as it is; check the session's declaration with `teapot sessions show`",
        ));
    }
    let put = before.map_or_else(
        || std::fs::remove_file(path).map_err(|e| e.to_string()),
        |bytes| replace_file(path, bytes).map_err(|e| e.to_string()),
    );
    put.err().map(|e| {
        CommandError::system(
            "config-unrestored",
            format!("the capture failed after it declared the session, and config.toml could not be put back: {e}"),
        )
    })
}

/// After the capture wrote the session and its macro (review th-30yu3f),
/// still under its [`ConfigLock`] (`_held`): `config.toml` read once more
/// must hold exactly `written`, the bytes the capture saved. When it does
/// not, a writer outside teapot's lock changed it during the capture; the
/// database and macro are written, and the error says so, naming no value.
fn config_unchanged(
    _held: &ConfigLock,
    path: &std::path::Path,
    written: Option<&[u8]>,
) -> Result<(), CommandError> {
    if std::fs::read(path).ok().as_deref() == written {
        return Ok(());
    }
    Err(CommandError::system(
        "config-changed",
        "config.toml changed during the capture, outside teapot's lock; the session and its login macro were written, but teapot cannot vouch for the declaration; check the session with `teapot sessions show`",
    ))
}

/// The kind of the first thing the session persists, as `conn` holds it
/// now and as the capture writes it, that holds a removed redirect value
/// (bn-1yqm, reviews th-30yu3f, th-3inyd0): the row the capture writes
/// (`stored`, every column as written), the secrets it writes (`new`), and
/// every other secret row of the session, name and value, read here.
fn written_holding(
    conn: &Connection,
    flow: FlowId,
    check: &capture::RemovedCheck,
    stored: &Session,
    new: &[(SecretName, StoredSecret)],
) -> Result<Option<&'static str>, CommandError> {
    let mut items = row_persisted(stored)?;
    for (name, s) in new {
        items.extend(secret_persisted(name, s.value.expose_secret().as_bytes()));
    }
    if store::exists(conn, &stored.name).map_err(|e| store_error(&e))? {
        for secret in store::secret_names(conn, &stored.name).map_err(|e| store_error(&e))? {
            if new.iter().any(|(n, _)| *n == secret) {
                continue;
            }
            let value = store::secret(conn, &stored.name, &secret).map_err(|e| store_error(&e))?;
            let value = value
                .as_ref()
                .map_or(&b""[..], |v| v.expose_secret().as_bytes());
            items.extend(secret_persisted(&secret, value));
        }
    }
    first_holding(check, items).map_err(|e| session_refusal(flow, Err(e)))
}

fn macro_error(error: &MacroError) -> CommandError {
    // A macro error names a path and a site, never a value.
    CommandError::system("macro-write", error.to_string()).with_fix("teapot macros list")
}

/// Refuses a login of which not all is there: one without its request body
/// is another request, and an answer still arriving may bring the token.
fn whole_login(flow: &Flow) -> Result<(), CommandError> {
    let answer = flow.response_body_presence() == BodyPresence::Open;
    let (gap, side) = match crate::replay::check_body(flow, &flow.request) {
        Err(SendError::BodyNotKnown(gap)) => (gap, "request"),
        _ if answer => (BodyGap::Open, "response"),
        _ => return Ok(()),
    };
    let id = flow.id;
    let then = if gap == BodyGap::Open {
        "capture it when it has ended"
    } else {
        "log in again through teapot and capture that flow"
    };
    let why = format!("flow {id}: {}; {then}; nothing was written", gap.note(side));
    Err(CommandError::usage("login-not-capturable", why)
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])))
}

/// A flow and its bodies, decoded, at most [`MAX_BODY`] bytes each.
fn load(reader: &FlowReader, id: FlowId) -> Result<Option<Loaded>, CommandError> {
    let Some(flow) = reader.get(id).map_err(query_error)? else {
        return Ok(None);
    };
    with_bodies(reader, flow).map(Some)
}

/// For `flows show` (and through it the TUI flow detail): when the flow
/// looks like a login, sets `detail.login` to a dry run of its capture, by
/// flow ID only, and returns the `login-seen` advice that offers it (the
/// start of the advice list). Empty when it is not one, or its bodies
/// cannot be read.
pub(crate) fn login_seen(
    reader: &FlowReader,
    flow: &teapot_core::flow::Flow,
    detail: &mut FlowDetail,
) -> Vec<Advice> {
    let mut advice = Vec::new();
    if flow.request.line.is_none() {
        return advice;
    }
    let Ok(loaded) = with_bodies(reader, flow.clone()) else {
        return advice;
    };
    if capture::recognise_flow(&loaded).is_none() {
        return advice;
    }
    let id = flow.id;
    let command = CommandLine::with_ids(
        "teapot sessions capture flow-{} --from {} --dry-run",
        &[&id, &id],
    );
    advice.push(
        Advice::new(
            AdviceLevel::Info,
            "login-seen",
            format!(
                "flow {id} looks like a login: `sessions capture` can make it a session and its login macro"
            ),
        )
        .with_command(command.clone()),
    );
    detail.login = Some(command);
    advice
}

fn with_bodies(reader: &FlowReader, flow: teapot_core::flow::Flow) -> Result<Loaded, CommandError> {
    let id = flow.id;
    let read = BodyRead {
        decode: true,
        max_bytes: MAX_BODY,
    };
    let (request_body, request_decoded) = match reader
        .read_body(id, MessageKind::Request, read)
        .map_err(query_error)?
    {
        Some(b) if b.cut => {
            return Err(CommandError::usage(
                    "login-not-capturable",
                    format!(
                        "flow {id}: its request body is larger than {MAX_BODY} bytes, more than a login macro holds"
                    ),
                )
                .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])));
        }
        Some(b) => (b.bytes, matches!(b.decoding, Decoding::Decoded { .. })),
        None => (Vec::new(), false),
    };
    let response_body = reader
        .read_body(id, MessageKind::Response, read)
        .map_err(query_error)?
        .map_or_else(Vec::new, |b| b.bytes);
    Ok(Loaded {
        flow,
        request_body,
        request_decoded,
        response_body,
    })
}

/// bn-hke6: the flows before a login that were not taken and why a person
/// may expect them to be: most IDs listed in the advice.
const NEAR_MISSES_LISTED: usize = 5;

/// The candidates before `login`, oldest first (`capture::is_candidate`),
/// and the IDs of the flows that match in everything but how they were
/// captured (`capture::is_near_miss`), newest first, when there is no
/// candidate.
fn earlier(reader: &FlowReader, login: &Loaded) -> Result<(Vec<Loaded>, Vec<u64>), CommandError> {
    let mut out = Vec::new();
    let mut missed = Vec::new();
    let top = login.id().0;
    let floor = top.saturating_sub(MAX_SCAN).max(1);
    let mut id = top;
    while id > floor && out.len() < MAX_EARLIER_FLOWS {
        id -= 1;
        let Some(flow) = reader.get(FlowId(id)).map_err(query_error)? else {
            continue;
        };
        if capture::is_candidate(&login.flow, &flow) {
            out.push(with_bodies(reader, flow)?);
        } else if capture::is_near_miss(&login.flow, &flow) && missed.len() < NEAR_MISSES_LISTED {
            missed.push(id);
        }
    }
    out.reverse();
    if !out.is_empty() {
        missed.clear();
    }
    Ok((out, missed))
}

/// bn-oy72: most flow IDs after the login read for the probe page.
const MAX_LATER_SCAN: u64 = 200;

/// bn-oy72: most later flows kept for the probe page.
const MAX_LATER: usize = 50;

/// bn-oy72: the flows after `login` captured the way its earlier steps
/// are (`capture::on_listener`, same destination), oldest first, heads
/// only: where the first authenticated GET is looked for.
fn later(reader: &FlowReader, login: &Loaded) -> Result<Vec<Flow>, CommandError> {
    let mut out = Vec::new();
    let from = login.id().0;
    for id in from + 1..=from.saturating_add(MAX_LATER_SCAN) {
        if out.len() >= MAX_LATER {
            break;
        }
        let Some(flow) = reader.get(FlowId(id)).map_err(query_error)? else {
            continue;
        };
        if flow.destination == login.flow.destination
            && flow.response.is_some()
            && capture::on_listener(&flow, login.flow.connection.listener_addr)
        {
            out.push(flow);
        }
    }
    Ok(out)
}

/// bn-oy72: the probe page and logged-out rule for the session, set on it
/// when it has none (module `crate::sessions::expiry`). Returns what was
/// set: `(rule from, probe from)`. The probe URL is checked once more
/// against `values` (what the capture saw) before it is set, printed or
/// written.
fn propose_expiry(
    session: &mut Session,
    proposal: &Proposal,
    values: &[Vec<u8>],
) -> (Option<&'static str>, Option<&'static str>) {
    // The one check before a rule or URL is set, printed or written: one
    // that fails it gives the path-free `status:401`, and no probe.
    let (text, from) = match (&proposal.rule, proposal.rule_from) {
        (Some(text), Some(from)) if expiry::rule_is_safe(text, values) => {
            (text.as_str(), from.as_str())
        }
        (Some(_), Some(_)) => ("status:401", expiry::RuleFrom::Status401.as_str()),
        _ => ("", ""),
    };
    let rule_from = if session.logged_out.is_none()
        && !text.is_empty()
        && let Ok(rule) = LoggedOutRule::new(text)
    {
        session.logged_out = Some(rule);
        Some(from)
    } else {
        None
    };
    let probe_from = if session.probe.is_none()
        && let Some(probe) = &proposal.probe
        && teapot_core::session::check_probe(&probe.url).is_ok()
        && expiry::url_is_safe(&probe.url, values)
    {
        session.probe = Some(probe.url.clone());
        Some(probe.from.as_str())
    } else {
        None
    };
    (rule_from, probe_from)
}

/// bn-oy72: what the capture chose for telling the session has stopped
/// holding, in words; `None` when it set nothing.
fn expiry_advice(
    name: &SessionName,
    session: &Session,
    proposal: &Proposal,
    set: (Option<&'static str>, Option<&'static str>),
    dry_run: bool,
) -> Option<Advice> {
    let (rule_from, probe_from) = set;
    let withheld = proposal.probe_withheld && session.probe.is_none();
    if rule_from.is_none() && probe_from.is_none() && !withheld {
        return None;
    }
    let mut parts = Vec::new();
    if let (Some(from), Some(rule)) = (rule_from, &session.logged_out) {
        let why = match from {
            "anon-answer" => format!(
                "the probe page's answers with and without the session compared (flow {})",
                proposal
                    .anon_flow
                    .map_or_else(String::new, |f| f.to_string())
            ),
            "login-page" => "a 401, or a redirect to the login page".to_owned(),
            _ => "a 401".to_owned(),
        };
        parts.push(format!("the logged-out rule `{}` ({why})", rule.as_str()));
    }
    if let (Some(_), Some(url), Some(probe)) = (probe_from, &session.probe, &proposal.probe) {
        let flow = probe
            .flow
            .map_or_else(String::new, |f| format!(", flow {f}"));
        parts.push(format!(
            "the probe page {url} ({}{flow})",
            probe.from.words()
        ));
    }
    let verb = if dry_run { "would set" } else { "set" };
    let mut message = if parts.is_empty() {
        "set no logged-out rule".to_owned()
    } else {
        format!("{verb} {}", parts.join(" and "))
    };
    if session.probe.is_some() {
        message.push_str("; `sessions check ");
        message.push_str(name.as_str());
        message.push_str("` asks that page with no --url");
    } else if withheld {
        // No path: it is the reason it was not used.
        message.push_str(
            "; no probe page was set: the candidate page path may carry a credential, so give `sessions check --url`",
        );
    } else {
        message.push_str(
            "; no probe page was found (no redirect after the login and no later authenticated GET stored), so name one with `sessions check --url`",
        );
    }
    let advice = Advice::new(AdviceLevel::Info, "expiry-proposed", message);
    Some(if dry_run || session.probe.is_none() {
        advice
    } else {
        advice.with_command(CommandLine::with_classed(
            "teapot sessions check {}",
            &[(ArgClass::Filter, &name)],
        ))
    })
}

/// bn-hke6: what `--from` does and does not take as steps before the login,
/// and how to name flows by hand. No value in it.
fn no_candidate_text(flow: FlowId, name: &SessionName, missed: &[u64]) -> String {
    let skipped = if missed.is_empty() {
        String::new()
    } else {
        let ids: Vec<String> = missed.iter().map(u64::to_string).collect();
        format!(
            " Flows {} are GET or HEAD to the same destination but were not captured through the proxy on that listener (for instance `requests send` flows), so they were not considered.",
            ids.join(", ")
        )
    };
    format!(
        "no earlier flow was taken as a step before flow {flow}: only flows captured through the proxy on the login's listener, to the same scheme, host and port, with a completed response, by GET or HEAD, are taken.{skipped} To use other saved flows (a headless login), name them yourself: `teapot macros create login-{name} --from ID,ID,{flow} --session {name} --replace` (IDs from `teapot flows list`)"
    )
}

fn timeout_of(args: &SessionsCaptureArgs) -> Result<Duration, CommandError> {
    let secs = args.timeout.unwrap_or(WAIT_DEFAULT_SECS);
    if secs == 0 || secs > WAIT_MAX_SECS {
        return Err(CommandError::usage(
            "invalid-timeout",
            format!("--timeout is a number of seconds from 1 to {WAIT_MAX_SECS}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions capture {} --wait --timeout {}",
            &[
                (ArgClass::Filter, &args.name),
                (ArgClass::Filter, &WAIT_DEFAULT_SECS),
            ],
        )));
    }
    Ok(Duration::from_secs(secs))
}

/// Checks the arguments that do not need the project.
fn check_args(args: &SessionsCaptureArgs) -> Result<SessionName, CommandError> {
    let name = session_name(&args.name)?;
    if MacroName::new(&macro_name(&name)).is_err() {
        return Err(CommandError::usage(
            "bad-session-name",
            format!(
                "session {name} is too long for its login macro `login-{name}`: a session name for capture is at most 58 bytes"
            ),
        )
        .with_fix("teapot sessions list"));
    }
    match (&args.from, args.wait) {
        (Some(_), true) => Err(CommandError::usage(
            "invalid-arguments",
            "give --from FLOW or --wait, not both",
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions capture {} --from @last --dry-run",
            &[(ArgClass::Filter, &name)],
        ))),
        (None, false) => Err(CommandError::usage(
            "invalid-arguments",
            "say which login: --from FLOW (a stored flow) or --wait (the next one seen)",
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions capture {} --from @last --dry-run",
            &[(ArgClass::Filter, &name)],
        ))),
        (None, true) if args.timeout.is_some() => timeout_of(args).map(|_| name),
        (Some(_), false) if args.timeout.is_some() => Err(CommandError::usage(
            "invalid-arguments",
            "--timeout goes with --wait",
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions capture {} --wait --timeout 60",
            &[(ArgClass::Filter, &name)],
        ))),
        _ => Ok(name),
    }
}

fn resolve_from(
    reader: &FlowReader,
    written: &Written,
    from: &str,
) -> Result<FlowId, CommandError> {
    let selector: Selector = from.parse().map_err(|e| selector_error(&e, "show"))?;
    written
        .resolve(reader, selector)
        .map_err(|e| selector_error(&e, "show"))
}

/// How many of the newest flows a refused capture looks through for a login
/// (bn-y9m6).
pub const LOOK_BACK: u64 = 50;

/// bn-y9m6: `flow` is not a login. The fix captures the newest flow among
/// the last [`LOOK_BACK`] that the capture would accept, named in the
/// message; with none, a `flows list` of the POST requests, newest first.
fn not_a_login(
    error: &CaptureError,
    flows: &FlowReader,
    written: &Written,
    name: &SessionName,
    flow: FlowId,
) -> CommandError {
    let top = written
        .resolve(flows, Selector::Back(1))
        .map_or(flow.0, |id| id.0.max(flow.0));
    let floor = top.saturating_sub(LOOK_BACK);
    let found = (floor + 1..=top).rev().find_map(|id| {
        if id == flow.0 {
            return None;
        }
        let candidate = flows.get(FlowId(id)).ok()??;
        candidate.request.line.as_ref()?;
        let loaded = with_bodies(flows, candidate).ok()?;
        capture::recognise_flow(&loaded)?;
        Some((id, login_label(&loaded)?))
    });
    let refused = CommandError::usage("not-a-login", error.to_string());
    match found {
        Some((id, what)) => CommandError::usage(
            "not-a-login",
            format!("{error}; flow {id} looks like the login: {what}"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot sessions capture {} --from {}",
            &[(ArgClass::Filter, &name), (ArgClass::Filter, &id)],
        )),
        None => refused.with_fix("teapot flows list method:POST --limit 20"),
    }
}

/// bn-oy72: a login's method and path as a hint names them. The method
/// goes through the offer's label (a standard method that passes the
/// disclosure gate, else `other`); the path is shown only when it passes
/// the gate (whole and each segment) against the login's values, else it is
/// left out.
fn login_label(loaded: &Loaded) -> Option<String> {
    let what = loaded.method_path()?;
    let (method, path) = what.split_once(' ')?;
    let values = capture::login_values(loaded);
    let method = crate::sessions::offer::method_label(method, &values);
    Some(if expiry::disclosed_safely(path, &values) {
        format!("{method} {path}")
    } else {
        format!("{method} {}", capture::HIDDEN_PATH)
    })
}

/// bn-oy72: refuses a capture whose target origin fails the disclosure gate
/// against `values` (what the session would hold or send): the origin is
/// what the session is bound to send its secrets to, so it cannot be
/// replaced by a label. The refusal names no origin and no value.
fn refuse_unsafe_origin(
    origin: &str,
    values: &[Vec<u8>],
    flow: FlowId,
) -> Result<(), CommandError> {
    if expiry::disclosed_safely(origin, values) {
        return Ok(());
    }
    Err(CommandError::system(
        "capture-leak",
        "the target's origin holds a value the session sends (a credential, a cookie or a token); nothing was written",
    )
    .with_fix(CommandLine::with_ids("teapot flows show {}", &[&flow])))
}

/// The origin rule of a capture: the login's origin set when the session
/// has none (true), never widened (a refusal when its origins do not cover
/// the login).
fn settle_origin(
    session: &mut Session,
    name: &SessionName,
    scheme: &str,
    host: &str,
    port: u16,
) -> Result<bool, CommandError> {
    let origin = capture::origin_text(scheme, host, port);
    if session.origins().is_empty() {
        let pattern = OriginPattern::parse(&origin).map_err(|e| {
            CommandError::usage("invalid-session", format!("the login's origin: {e}"))
        })?;
        session
            .set_origins(vec![pattern])
            .map_err(|e| session_error(&e))?;
        return Ok(true);
    }
    if !session
        .origins()
        .iter()
        .any(|o| o.matches(scheme, host, port))
    {
        return Err(CommandError::usage(
            "session-origin-mismatch",
            format!(
                "session {name} sends its headers and secrets only to {}, and the login is to {origin}; capture does not widen a session's origins",
                origin_texts(session).join(", ")
            ),
        )
        .with_fix(CommandLine::with_classed("teapot sessions set {} --add-origin {}", &[(ArgClass::Filter, &name), (ArgClass::Filter, &origin)])));
    }
    Ok(false)
}

/// A stored flow's decoded response body, at most [`MAX_BODY`] bytes.
fn response_body(reader: &FlowReader, flow: &Flow) -> Option<Vec<u8>> {
    let read = BodyRead {
        decode: true,
        max_bytes: MAX_BODY,
    };
    reader
        .read_body(flow.id, MessageKind::Response, read)
        .ok()?
        .map(|b| b.bytes)
}

/// bn-oy72: the probe page and rule of a header session made from
/// `loaded` (its `Authorization` value is what the session sends).
/// Also the values no proposed path may hold (the token and the cookies
/// the flow sends).
fn header_proposal(
    flows: &FlowReader,
    loaded: &Loaded,
    before: &[Loaded],
    after: &[Flow],
) -> (Proposal, Vec<Vec<u8>>) {
    let marks = Marks {
        cookies: Vec::new(),
        authorization: loaded
            .flow
            .request
            .headers
            .get(b"authorization")
            .map(|v| Secret::new(String::from_utf8_lossy(v.trim_ascii()).as_ref())),
    };
    let known: Vec<Secret> = loaded
        .flow
        .request
        .headers
        .get_all(b"cookie")
        .flat_map(|line| line.split(|&b| b == b';'))
        .filter_map(|pair| {
            let (name, value) = std::str::from_utf8(pair).ok()?.split_once('=')?;
            // bn-u8x9: a short value of a plain cookie is no secret.
            (!capture::plain_cookie(name, value.trim().as_bytes()))
                .then(|| Secret::new(value.trim()))
        })
        .collect();
    let values = expiry::known_values(&known, &marks);
    let proposal = expiry::propose(
        expiry::Input {
            flow: loaded,
            marks: &marks,
            login_page: None,
            earlier: before,
            later: after,
            known: &known,
        },
        |f| response_body(flows, f),
    );
    (proposal, values)
}

/// bn-oy72: a flow that is no login but sends `Authorization: Bearer
/// <token>`, captured as a header session: that header (its value in
/// project.db, its name in config.toml), the flow's origin, no login macro,
/// and the probe page and rule [`propose_expiry`] sets. The token is shown
/// only as its fingerprint.
#[allow(
    clippy::too_many_lines,
    reason = "the checks, the one write and the output of one header session"
)]
async fn capture_header(
    ctx: &impl SessionHost,
    args: &SessionsCaptureArgs,
    name: &SessionName,
    loaded: &Loaded,
    proposal: Proposal,
    values: &[Vec<u8>],
) -> Result<Reply<SessionCaptured>, CommandError> {
    let flow = loaded.id();
    let destination = loaded
        .flow
        .destination
        .clone()
        .ok_or_else(|| capture_error(&CaptureError::Unparsed(flow), flow))?;
    let scheme = destination.scheme.to_string();
    let origin = capture::origin_text(&scheme, &destination.host, destination.port);
    // bn-oy72: before anything is read, set, written or shown.
    refuse_unsafe_origin(&origin, values, flow)?;
    let value = loaded
        .flow
        .request
        .headers
        .get(b"authorization")
        .map_or_default(|v| String::from_utf8_lossy(v.trim_ascii()).into_owned());
    let print = bearer_token(&loaded.flow.request.headers).map_or_else(String::new, fingerprint);

    let config = load_config(ctx)?;
    let mut sessions = declared(&config)?;
    let conn = reader(ctx)?;
    let found = store::exists(&conn, name).map_err(|e| store_error(&e))?;
    if found && !args.replace {
        return Err(CommandError::usage(
            "session-exists",
            format!("session {name} exists already; --replace updates it"),
        )
        .with_fix(replace_fix(name, flow)));
    }
    let now = ctx.clock().now_utc();
    // bn-34z43: a table with no row yet (written by hand) keeps its login,
    // rule, probe and principal: the new session starts from them, so the
    // capture keeps a hand-set probe and rule and writes them back.
    let mut session = if found {
        load_session(&conn, name, &sessions)?
    } else {
        with_declared(Session::new(name.clone(), now), &sessions)?
    };
    drop(conn);
    let previous_origins = session.origins().to_vec();
    let origin_set = settle_origin(
        &mut session,
        name,
        &scheme,
        &destination.host,
        destination.port,
    )?;
    let header = ExtraHeader::new("Authorization", Secret::new(value.as_str()))
        .map_err(|e| session_error(&e))?;
    session.set_header(header).map_err(|e| session_error(&e))?;
    session.state = teapot_core::session::SessionState::Active;
    if !found {
        refuse_dropping_declared_headers(&config, &session)?;
    }
    let expiry_set = propose_expiry(&mut session, &proposal, values);
    sessions.declare(&session);
    sessions.resolve().map_err(|e| session_error(&e))?;

    if !args.dry_run {
        let stored = session.clone();
        let declaration = session.clone();
        let changed = name.clone();
        ctx.mutate(move |ctx| {
            ctx.write(move |conn| {
                if found {
                    let current = store::load(conn, &stored.name)
                        .map_err(|e| store_error(&e))?
                        .ok_or_else(|| super::sessions::no_such_session(stored.name.as_str()))?;
                    if current.origins() != previous_origins {
                        return Err(origins_changed(&stored.name));
                    }
                    // bn-20g8: a capture over an existing session is a new
                    // life of it, whatever the captured bytes.
                    store::save_new_life(conn, &stored)
                        .map(|_| ())
                        .map_err(|e| store_error(&e))
                } else {
                    store::create(conn, &stored).map_err(|e| store_error(&e))
                }
            })??;
            if let Err(e) = edit_declarations(ctx, |sessions| {
                sessions.declare(&declaration);
                ((), true)
            }) {
                if !found {
                    let gone = changed.clone();
                    let _ = ctx.write(move |conn| store::remove(conn, &gone));
                }
                ctx.changed(Some(&changed));
                return Err(e);
            }
            ctx.changed(Some(&changed));
            Ok(())
        })
        .await?;
    }

    let result = SessionCaptured {
        name: name.to_string(),
        saved: !args.dry_run,
        replaced: found,
        flow: flow.0,
        waited: false,
        recognised: vec!["bearer-header".to_owned()],
        flags: Vec::new(),
        origin: origin.clone(),
        origin_set,
        sends: sends(&session).to_owned(),
        origins: origin_texts(&session),
        cookies: session.jar.iter().map(|c| c.name.clone()).collect(),
        headers: session
            .headers()
            .iter()
            .map(|h| h.name().to_owned())
            .collect(),
        secrets: Vec::new(),
        login: session
            .login
            .as_ref()
            .map_or_else(String::new, ToString::to_string),
        file: String::new(),
        replays: "no-login".to_owned(),
        gaps: Vec::new(),
        steps: Vec::new(),
        login_identity: None,
        logged_out: session.logged_out.as_ref().map(|r| r.as_str().to_owned()),
        logged_out_from: expiry_set.0.map(str::to_owned),
        probe: session.probe.clone(),
        probe_from: expiry_set.1.map(str::to_owned),
    };
    let mut reply = Reply::new(result).advise(Advice::new(
        AdviceLevel::Info,
        "header-session",
        format!(
            "flow {flow} is no login but sends a bearer token (fingerprint {print}); session {name} {} it as its Authorization header to {origin}; there is no login macro, so when the token stops working capture a fresh one",
            if args.dry_run { "would send" } else { "sends" }
        ),
    ));
    if origin_set {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "origin-set",
            format!(
                "session {name} had no origin: it now sends its headers and secrets to {origin}, the flow's origin"
            ),
        ));
    }
    if let Some(advice) = expiry_advice(name, &session, &proposal, expiry_set, args.dry_run) {
        reply = reply.advise(advice);
    }
    if args.dry_run {
        let mut command = CommandLine::with_classed(
            "teapot sessions capture {} --from {}",
            &[(ArgClass::Filter, &name), (ArgClass::Filter, &flow)],
        );
        if args.replace {
            command = command.with_tail("--replace");
        }
        Ok(reply.next(command))
    } else {
        Ok(reply.next(CommandLine::with_classed(
            "teapot sessions show {}",
            &[(ArgClass::Filter, &name)],
        )))
    }
}

/// The fix of a refusal: the same capture with `--replace`.
fn replace_fix(name: &SessionName, flow: FlowId) -> CommandLine {
    CommandLine::with_classed(
        "teapot sessions capture {} --from {} --replace",
        &[(ArgClass::Filter, name), (ArgClass::Filter, &flow)],
    )
}

#[allow(clippy::too_many_lines)]
async fn capture_flow(
    ctx: &impl SessionHost,
    written: &Written,
    args: &SessionsCaptureArgs,
    name: &SessionName,
    flow: FlowId,
    waited: bool,
) -> Result<Reply<SessionCaptured>, CommandError> {
    let flows = open_reader(ctx)?;
    let login = load(&flows, flow)?
        .ok_or_else(|| selector_error(&SelectorError::NoSuchFlow(flow), "show"))?;
    whole_login(&login.flow)?;
    let (before, missed) = earlier(&flows, &login)?;
    let after = later(&flows, &login)?;
    let mac_name = macro_name(name);
    let built = match capture::build(
        &login,
        &before,
        Options {
            session: name.as_str(),
            macro_name: &mac_name,
            secret_fields: &args.hide_field,
            work_budget: capture::WORK_BUDGET,
        },
    ) {
        Ok(built) => built,
        // bn-oy72: no login, but a bearer token: a header session.
        Err(CaptureError::NotALogin(_))
            if bearer_token(&login.flow.request.headers).is_some() && !waited =>
        {
            let (proposal, values) = header_proposal(&flows, &login, &before, &after);
            return capture_header(ctx, args, name, &login, proposal, &values).await;
        }
        Err(e @ CaptureError::NotALogin(_)) => {
            return Err(not_a_login(&e, &flows, written, name, flow));
        }
        Err(e) => return Err(capture_error(&e, flow)),
    };
    let origin = built.origin();
    // bn-oy72: the values the session would hold or send, and the gate on
    // the origin it would be bound to, before anything is read, set,
    // written or shown.
    let marks = Marks::of(
        login.flow.response.as_ref(),
        &built.login.session_cookies,
        built.bearer.clone(),
    );
    let values = expiry::known_values(built.seen(), &marks);
    refuse_unsafe_origin(&origin, &values, flow)?;

    // What exists.
    let dir = existing(ctx)?;
    let macros = MacroDir::of(&dir);
    let file = macros.path_of(&mac_name).map_err(|e| macro_error(&e))?;
    let macro_exists = std::fs::symlink_metadata(&file).is_ok();
    let config = load_config(ctx)?;
    let mut sessions = declared(&config)?;
    let conn = reader(ctx)?;
    let found = store::exists(&conn, name).map_err(|e| store_error(&e))?;
    if found && !args.replace {
        return Err(CommandError::usage(
            "session-exists",
            format!(
                "session {name} exists already; --replace updates it and replaces its login macro"
            ),
        )
        .with_fix(replace_fix(name, flow)));
    }
    if macro_exists && !args.replace {
        return Err(CommandError::usage(
            "macro-exists",
            format!("the macro {mac_name} exists already; --replace replaces it"),
        )
        .with_fix(replace_fix(name, flow)));
    }
    let now = ctx.clock().now_utc();
    // bn-34z43: a table with no row yet (written by hand) keeps its login,
    // rule, probe and principal: the new session starts from them, so the
    // capture keeps a hand-set probe and rule and writes them back.
    let mut session = if found {
        load_session(&conn, name, &sessions)?
    } else {
        with_declared(Session::new(name.clone(), now), &sessions)?
    };
    let old_secrets = if found {
        store::secret_names(&conn, name).map_err(|e| store_error(&e))?
    } else {
        Vec::new()
    };
    // bn-1yqm (review th-mfkfi6): the values of the secrets a replaced
    // session keeps, read only when a redirect value was removed, for the
    // check of the session as it will be stored.
    let mut old_values: Vec<(SecretName, Secret)> = Vec::new();
    if built.removed_any() {
        for secret in &old_secrets {
            let value = store::secret(&conn, name, secret).map_err(|e| store_error(&e))?;
            old_values.push((secret.clone(), value.unwrap_or_else(|| Secret::new(""))));
        }
    }
    drop(conn);

    // The origin rule: set when there is none, never widened.
    let previous_origins = session.origins().to_vec();
    let origin_set = settle_origin(&mut session, name, &built.scheme, &built.host, built.port)?;

    // bn-ptz7: the count of cookies the login's responses stored (a cookie
    // that replaces one the session held counts), not the jar's size: a
    // replaced `sid` leaves the size unchanged.
    let cookies_stored = built.learn_into(&mut session.jar, now);
    // bn-k64x: a new login captured makes a paused session active again
    // (the `Fix:` of `session-paused`).
    session.state = teapot_core::session::SessionState::Active;
    if let Some(bearer) = &built.bearer {
        let header =
            ExtraHeader::new("Authorization", bearer.clone()).map_err(|e| session_error(&e))?;
        session.set_header(header).map_err(|e| session_error(&e))?;
    }
    let login_name = MacroName::new(&mac_name).map_err(|e| session_error(&e))?;
    session.login = Some(login_name);
    // bn-oy72: how the session will tell it stopped holding.
    let proposal = expiry::propose(
        expiry::Input {
            flow: &login,
            marks: &marks,
            login_page: login
                .method_path()
                .as_deref()
                .and_then(|mp| mp.split_once(' '))
                .map(|(_, p)| p),
            earlier: &before,
            later: &after,
            known: built.seen(),
        },
        |f| response_body(&flows, f),
    );
    if !found {
        refuse_dropping_declared_headers(&config, &session)?;
    }
    let expiry_set = propose_expiry(&mut session, &proposal, &values);
    sessions.declare(&session);
    sessions.resolve().map_err(|e| session_error(&e))?;

    let secret_names: Vec<SecretName> = built
        .secrets
        .iter()
        .map(|s| SecretName::new(&s.name).map_err(|e| session_error(&e)))
        .collect::<Result<_, _>>()?;
    let total = old_secrets
        .iter()
        .filter(|s| !secret_names.contains(s))
        .count()
        + secret_names.len();
    if total > teapot_core::session::MAX_SECRETS {
        return Err(store_error(&SessionStoreError::TooManySecrets));
    }

    // The macro, checked for any value before anything is written.
    let mut mac = built.mac.clone();
    // `write` drops it when the macro changed: a changed login macro is no
    // longer verified.
    if macro_exists && let Ok(old) = macros.load(&mac_name, &Redactor::standard()) {
        mac.verified = old.mac.verified;
    }
    let text = canonical_toml(&mac).map_err(|e| macro_error(&e))?;
    if built.short_credential() {
        return Err(CommandError::system(
            "capture-leak",
            "a captured credential (a password, a hidden field, a token or an Authorization value) is shorter than 4 bytes, so teapot cannot prove it is absent from the macro; nothing was written",
        )
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&flow])));
    }
    if built.leaks(&mac, text.as_bytes()) {
        return Err(CommandError::system(
            "capture-leak",
            "the login macro would hold a value the capture saw (a credential, a cookie or a token, in a path, a query, a header or a body); nothing was written. Capture the login again against an endpoint that holds no such value",
        )
        .with_fix(CommandLine::with_ids("teapot flows show {}", &[&flow])));
    }
    // bn-1yqm (review th-mfkfi6): the session as it will be stored (its
    // jar, extra headers, CSRF tokens, every secret it keeps, its probe,
    // rule, origins and declared identity, old and new alike) holds no
    // removed redirect value, raw or in a form the macro check reads.
    // This is the early answer, on what was read above (a dry run gets it
    // too); the proof is made again where the session is written, on the
    // state read there (review th-30yu3f).
    let values: Vec<SecretValue> = built
        .secrets
        .iter()
        .map(|s| SecretValue {
            session: name.to_string(),
            name: s.name.clone(),
            value: s.value.expose_secret().as_bytes().to_vec(),
        })
        .collect();
    let check = built.removed_check();
    if built.removed_any() {
        let mut items = row_persisted(&session)?;
        for (secret, name) in built.secrets.iter().zip(&secret_names) {
            items.extend(secret_persisted(
                name,
                secret.value.expose_secret().as_bytes(),
            ));
        }
        for (name, value) in old_values.iter().filter(|(n, _)| !secret_names.contains(n)) {
            items.extend(secret_persisted(name, value.expose_secret().as_bytes()));
        }
        let config_text = config_text_with(&config, &sessions)?;
        let mac_text = MacroDir::file_text(&mac, &Redactor::standard(), &values)
            .map_err(|e| macro_error(&e))?;
        let found = (|| {
            if let Some(kind) = first_holding(&check, items)? {
                return Ok(Some(kind));
            }
            if toml_holds(&check, config_text.as_bytes())? {
                return Ok(Some(CONFIG_KIND));
            }
            Ok(toml_holds(&check, mac_text.as_bytes())?.then_some("macro"))
        })();
        match found {
            Ok(None) => {}
            Ok(Some(kind)) => return Err(session_refusal(flow, Ok(kind))),
            Err(e) => return Err(session_refusal(flow, Err(e))),
        }
    }

    let verified_kept = if args.dry_run {
        false
    } else {
        let stored = session.clone();
        let declaration = session.clone();
        let changed = name.clone();
        let pairs: Vec<(SecretName, StoredSecret)> = secret_names
            .iter()
            .cloned()
            .zip(built.secrets.iter().cloned())
            .collect();
        let mode = if args.replace {
            WriteMode::Replace
        } else {
            WriteMode::Create
        };
        let removed = built.removed_any();
        ctx.mutate(move |ctx| {
            // bn-1yqm (reviews th-30yu3f): the proof that the session keeps
            // no removed redirect value is made where it is written, on the
            // state read there, under one lock. The project's `config.toml`
            // lock ([`ConfigLock`], which every command that changes the
            // file takes from its read to its write) is taken before the
            // file is read again and held to the end: the declaration
            // check, its write, the database check and write, and the
            // macro. No declaration can change in between. `config.toml`
            // and `project.db` cannot be written atomically together, so in
            // this order:
            // 1. the declaration: `config.toml` read again, the declaration
            //    (with the identity it keeps) checked, then written; a hit
            //    writes nothing;
            // 2. the database, in the writer: every secret row the session
            //    keeps read again and checked with the row and secrets the
            //    capture writes, before any write; a hit writes nothing to
            //    the database, and the declaration goes back to what it was;
            // 3. the macro; a failure takes the session and the declaration
            //    back as before.
            let declared_check = check.clone();
            let config_path = existing(ctx)?.config_path();
            let held = config_lock(ctx)?;
            // The file as it was, put back when a later step fails, but only
            // over the bytes this capture wrote.
            let config_before = std::fs::read(&config_path).ok();
            edit_declarations_checked(
                ctx,
                &held,
                |sessions| {
                    sessions.declare(&declaration);
                    ((), true)
                },
                |text| {
                    // The exact bytes the save writes: the whole file.
                    match removed.then(|| toml_holds(&declared_check, text)) {
                        None | Some(Ok(false)) => Ok(()),
                        Some(Ok(true)) => Err(session_refusal(flow, Ok(CONFIG_KIND))),
                        Some(Err(e)) => Err(session_refusal(flow, Err(e))),
                    }
                },
            )?;
            let config_written = std::fs::read(&config_path).ok();
            let restore = |failure: CommandError| -> CommandError {
                restore_config(
                    &held,
                    &config_path,
                    config_before.as_deref(),
                    config_written.as_deref(),
                )
                .unwrap_or(failure)
            };
            let wrote = ctx.write(move |conn| {
                if found {
                    let current = store::load(conn, &stored.name)
                        .map_err(|e| store_error(&e))?
                        .ok_or_else(|| super::sessions::no_such_session(stored.name.as_str()))?;
                    if current.origins() != previous_origins {
                        return Err(origins_changed(&stored.name));
                    }
                }
                if removed && let Some(kind) = written_holding(conn, flow, &check, &stored, &pairs)?
                {
                    return Err(session_refusal(flow, Ok(kind)));
                }
                if found {
                    // bn-20g8: a capture over an existing session is a new
                    // life of it, whatever the captured bytes.
                    store::save_new_life(conn, &stored).map_err(|e| store_error(&e))?;
                } else {
                    store::create(conn, &stored).map_err(|e| store_error(&e))?;
                }
                for (secret, value) in &pairs {
                    if let Err(e) = store::set_secret(conn, &stored.name, secret, &value.value, now)
                    {
                        if !found {
                            let _ = store::remove(conn, &stored.name);
                        }
                        return Err(store_error(&e));
                    }
                }
                Ok(())
            });
            if let Err(e) = wrote.and_then(|w| w) {
                return Err(restore(e));
            }
            // A new session's row goes again when a later write fails, so a
            // retry starts clean.
            let rollback = || {
                if !found {
                    let gone = changed.clone();
                    let _ = ctx.write(move |conn| store::remove(conn, &gone));
                }
                ctx.changed(Some(&changed));
            };
            let written = macros.write(&mac, mode, &Redactor::standard(), &values);
            let written = match written {
                Ok(m) => m,
                Err(e) => {
                    rollback();
                    return Err(restore(macro_error(&e)));
                }
            };
            ctx.changed(Some(&changed));
            config_unchanged(&held, &config_path, config_written.as_deref())?;
            drop(held);
            Ok(written.verified.is_some())
        })
        .await?
    };

    let result = SessionCaptured {
        name: name.to_string(),
        saved: !args.dry_run,
        replaced: found,
        flow: flow.0,
        waited,
        recognised: built
            .login
            .signals
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect(),
        flags: built
            .login
            .flags
            .iter()
            .map(|f| f.as_str().to_owned())
            .collect(),
        origin: origin.clone(),
        origin_set,
        sends: sends(&session).to_owned(),
        origins: origin_texts(&session),
        cookies: session.jar.iter().map(|c| c.name.clone()).collect(),
        headers: session
            .headers()
            .iter()
            .map(|h| h.name().to_owned())
            .collect(),
        secrets: built.secrets.iter().map(|s| s.info.clone()).collect(),
        login: mac_name.clone(),
        file: file.display().to_string(),
        replays: if built.gaps.is_empty() {
            REPLAYS_LIKELY
        } else {
            REPLAYS_UNLIKELY
        }
        .to_owned(),
        gaps: built.gaps.clone(),
        steps: built.steps.clone(),
        login_identity: built.identity.clone(),
        logged_out: session.logged_out.as_ref().map(|r| r.as_str().to_owned()),
        logged_out_from: expiry_set.0.map(str::to_owned),
        probe: session.probe.clone(),
        probe_from: expiry_set.1.map(str::to_owned),
    };

    let mut reply = Reply::new(result);
    // bn-y9m6: who the login logged in as, so a session named for one user
    // holding another's login is visible. Names are free: info only.
    if let Some(identity) = &built.identity {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "login-identity",
            format!("login sent {}: {}", identity.field, identity.value),
        ));
        if !identity.value.eq_ignore_ascii_case(name.as_str()) {
            reply = reply.advise(Advice::new(
                AdviceLevel::Info,
                "identity-differs",
                format!(
                    "the login logged in as {}; this session is named {name}",
                    identity.value
                ),
            ));
        }
    }
    if waited {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "login-taken",
            format!("took flow {flow}, the first login seen on the main listener"),
        ));
    }
    if origin_set {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "origin-set",
            format!(
                "session {name} had no origin: it now sends its headers and secrets to {origin}, the login's origin"
            ),
        ));
    }
    if let Some(advice) = expiry_advice(name, &session, &proposal, expiry_set, args.dry_run) {
        reply = reply.advise(advice);
    }
    if cookies_stored == 0 && built.bearer.is_none() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "no-session-value",
            format!(
                "flow {flow}'s response stored no cookie and returned no token, so the session holds nothing from this login; the login may have failed"
            ),
        ));
    }
    for gap in &built.gaps {
        // bn-oy72: a name that failed the disclosure gate is not quoted.
        let field = if gap.name == capture::HIDDEN_FIELD {
            format!("a {} value whose name is not shown", gap.location)
        } else {
            format!("the {} value `{}`", gap.location, gap.name)
        };
        let advice = Advice::new(
            AdviceLevel::Warn,
            "will-not-replay",
            format!(
                "the login macro will probably not replay: step {} sends {field} ({} bytes) that no earlier response explains ({}); record the page that hands it out before the login and capture again, or edit the step in {} by hand",
                gap.step,
                gap.size,
                gap.why,
                file.display()
            ),
        );
        // `macros check` reads the written file; a dry run writes none.
        reply = reply.advise(if args.dry_run {
            advice
        } else {
            advice.with_command(CommandLine::with_classed(
                "teapot macros check {}",
                &[(ArgClass::Filter, &mac_name)],
            ))
        });
    }
    for flag in &built.login.flags {
        let (level, text) = match flag {
            Flag::CredentialInUrl => (
                AdviceLevel::Warn,
                format!(
                    "flow {flow} sends a credential in its URL, where logs and history keep it"
                ),
            ),
            Flag::DuplicatePassword => (
                AdviceLevel::Info,
                format!(
                    "flow {flow} sends its password field more than once; the macro sends the first value once"
                ),
            ),
            Flag::Truncated => (
                AdviceLevel::Warn,
                format!(
                    "flow {flow} has more parameters than recognition reads; fields past the bound are sent as recorded"
                ),
            ),
            Flag::Refused => (
                AdviceLevel::Warn,
                format!(
                    "flow {flow}'s response is an error: the login probably failed, and the session may not be logged in"
                ),
            ),
            Flag::NoResponse => (
                AdviceLevel::Warn,
                format!("flow {flow} has no response, so no cookie or token was learned"),
            ),
        };
        reply = reply.advise(Advice::new(level, flag.as_str(), text));
    }
    if before.is_empty() && (!missed.is_empty() || !built.gaps.is_empty()) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-earlier-flows",
            no_candidate_text(flow, name, &missed),
        ));
    }
    for note in &built.notes {
        reply = reply.advise(Advice::new(AdviceLevel::Info, "check-step", note.clone()));
    }
    if verified_kept {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "verified-kept",
            format!("{mac_name} did not change, so it stays verified"),
        ));
    }
    if args.dry_run {
        let mut command = CommandLine::with_classed(
            "teapot sessions capture {} --from {}",
            &[(ArgClass::Filter, &name), (ArgClass::Filter, &flow)],
        );
        for field in &args.hide_field {
            command = command.with_tail_classed("--hide-field {}", &[(ArgClass::Filter, field)]);
        }
        if args.replace {
            command = command.with_tail("--replace");
        }
        Ok(reply.next(command))
    } else {
        Ok(reply
            .next(CommandLine::with_classed(
                "teapot sessions show {}",
                &[(ArgClass::Filter, &name)],
            ))
            .next(CommandLine::with_classed(
                "teapot macros show {}",
                &[(ArgClass::Filter, &mac_name)],
            )))
    }
}

async fn from_flow(
    ctx: &impl SessionHost,
    written: &Written,
    args: &SessionsCaptureArgs,
) -> Result<Reply<SessionCaptured>, CommandError> {
    let name = check_args(args)?;
    let from = args.from.as_deref().unwrap_or("@last");
    let flow = resolve_from(&open_reader(ctx)?, written, from)?;
    capture_flow(ctx, written, args, &name, flow, false).await
}

async fn offline(
    ctx: &Offline,
    written: &Written,
    args: &SessionsCaptureArgs,
) -> Result<Reply<SessionCaptured>, CommandError> {
    if args.wait {
        check_args(args)?;
        return Err(CommandError::system(
            "engine-not-running",
            "--wait watches the running engine's main listener, and no engine is running",
        )
        .with_fix("teapot proxy start --detach"));
    }
    from_flow(ctx, written, args).await
}

/// The highest flow ID now (0 when there is none).
fn highest(reader: &FlowReader, written: &Written) -> Result<u64, CommandError> {
    match written.resolve(reader, Selector::Back(1)) {
        Ok(id) => Ok(id.0),
        Err(SelectorError::NoSuchFlow(_) | SelectorError::NotEnoughFlows { .. }) => Ok(0),
        Err(e) => Err(selector_error(&e, "show")),
    }
}

async fn wait(
    ctx: &EngineCtx,
    args: SessionsCaptureArgs,
) -> Result<Reply<SessionCaptured>, CommandError> {
    let name = check_args(&args)?;
    // bn-y9m6: `@last` and the flow `--wait` starts after both see every
    // flow captured when the command arrived.
    let written = written(ctx).await?;
    if !args.wait {
        return from_flow(ctx, &written, &args).await;
    }
    let timeout = timeout_of(&args)?;
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system("internal", "sessions capture --wait has no runtime context")
    })?;
    let flows = open_reader(ctx)?;
    let mut next = highest(&flows, &written)? + 1;
    let deadline = ctx.clock.monotonic().saturating_add(timeout);
    loop {
        if ctx.shutdown.is_requested() || cx.is_cancel_requested() {
            return Err(CommandError::system(
                "engine-stopping",
                "the engine is stopping; no login was captured",
            ));
        }
        let top = highest(&flows, &written)?;
        let mut read = 0;
        while next <= top && read < WAIT_FLOWS_PER_TICK {
            let id = FlowId(next);
            read += 1;
            let Some(flow) = flows.get(id).map_err(query_error)? else {
                next += 1;
                continue;
            };
            if !flow.state.is_final() {
                // Wait for it: later flows are read after it ends.
                break;
            }
            next += 1;
            if !capture::on_listener(&flow, Some(ctx.listener)) {
                continue;
            }
            // A body too large to read is not a login this can capture.
            if let Ok(loaded) = with_bodies(&flows, flow)
                && capture::recognise_flow(&loaded).is_some()
            {
                return capture_flow(ctx, &written, &args, &name, id, true).await;
            }
        }
        if ctx.clock.monotonic() >= deadline {
            return Err(CommandError::system(
                TIMED_OUT,
                format!(
                    "no login was seen on the main listener within {} seconds",
                    timeout.as_secs()
                ),
            )
            .with_fix(CommandLine::with_classed(
                "teapot sessions capture {} --wait --timeout {}",
                &[
                    (ArgClass::Filter, &name),
                    (
                        ArgClass::Filter,
                        &(timeout.as_secs() * 2).min(WAIT_MAX_SECS),
                    ),
                ],
            )));
        }
        asupersync::time::sleep(cx.now(), WAIT_TICK).await;
    }
}

impl Handler<Offline> for SessionsCapture {
    async fn run(
        ctx: &Offline,
        args: SessionsCaptureArgs,
    ) -> Result<Reply<SessionCaptured>, CommandError> {
        // Offline there is no writer: `written` is ready at once.
        offline(ctx, &written(ctx).await?, &args).await
    }
}

impl Handler<EngineCtx> for SessionsCapture {
    fn run(
        ctx: &EngineCtx,
        args: SessionsCaptureArgs,
    ) -> impl Future<Output = Result<Reply<SessionCaptured>, CommandError>> + Send {
        wait(ctx, args)
    }
}

#[cfg(test)]
mod tests;
