//! Handlers of `macros record`, `macros stop` (`crate::macros::record`) and
//! `macros create --from` (offline too).
//!
//! Owner: bn-1752 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::macros_record`.
//!
//! # The order of a write
//!
//! `stop` and `create` read the flows and the session on a read-only
//! connection, build the macro (`crate::macros::record::build`, no I/O),
//! check it as the file writer will, and only then write:
//!
//! 1. the session first: the cookies the build put into its jar, the
//!    origins it is given when it had none, and each new secret, in one job
//!    of the store writer (with an engine) or under the engine lock (with
//!    none), as `sessions` does;
//! 2. then the file, with `MacroDir::write`, which checks again that no
//!    literal credential is in it.
//!
//! A refusal before step 1 changes nothing. A file write that fails after
//! step 1 leaves the secrets stored (they are the session's, named and
//! listed by `sessions show`), and says so.
//!
//! # The recording
//!
//! `stop` ends the recording only when it wrote the file (or with
//! `--discard`): a refusal (no session for the credentials, a session whose
//! origins do not cover the steps, an existing macro without `--replace`)
//! and `--dry-run` keep it, so the fixed command can follow.

use std::fmt::Write as _;
use std::fs;
use std::future::{Future, ready};
use std::str::FromStr;
use std::sync::Arc;
use teapot_api::registry::{ArgClass, CommandLine};

use crate::replay::{check_body, replay_head};
use teapot_api::commands::macros_record::{
    MAX_FROM, MAX_RECORD_FLOWS, MacroRecorded, MacrosCreate, MacrosCreateArgs, MacrosRecord,
    MacrosRecordArgs, MacrosStop, MacrosStopArgs, RECORD_TIME_LIMIT_SECS, RecordedStep,
    RecordingView, ValueNote,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::correlate::MAX_BODY as RESPONSE_BODY_MAX;
use teapot_core::flow::{FlowId, Scheme};
use teapot_core::macros::{MAX_BODY_BYTES, Macro, Step, check_name};
use teapot_core::noise::NoiseClass;
use teapot_core::session::{OriginPattern, Session, SessionName};
use teapot_store::annotate::Connection;
use teapot_store::export::redact::Redactor;
use teapot_store::macros::{MacroDir, MacroError, WriteMode};
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::selector::{Selector, SelectorError};
use teapot_store::sessions::{self as store, SessionStoreError};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::flows::{Settle, Written, open_reader, selector_error, written};
use super::projects::located;
use super::sessions::{SessionFill, SessionHost};
use crate::clock::Clock as _;
use crate::engine::EngineCtx;
use crate::macros::record::{
    self, BuildError, BuildOptions, Built, Candidate, Cut, CutReason, DropReason, Recorder,
    Recording, SessionView, StepFlow, Tally, asset_reason, build, drop_reason, origin_text,
};

/// Longest text from a file, a flow or an argument a message quotes.
const CLIP: usize = 300;

/// Flow IDs a message lists before `and N more`.
const LISTED: usize = 10;

/// `text` fit for a message: control characters escaped, clipped.
fn esc(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    let mut out = String::new();
    for c in text.chars().take(CLIP) {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if text.chars().count() > CLIP {
        out.push_str("...");
    }
    out
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn ids_text(ids: &[u64]) -> String {
    let mut text = ids
        .iter()
        .take(LISTED)
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if ids.len() > LISTED {
        let _ = write!(text, " and {} more", ids.len() - LISTED);
    }
    text
}

// ---- Errors ---------------------------------------------------------------------

fn sql_error(error: &impl std::fmt::Display) -> CommandError {
    CommandError::system("store-error", esc(&error.to_string())).with_fix("teapot projects verify")
}

fn store_error(error: &SessionStoreError) -> CommandError {
    match error {
        SessionStoreError::NotFound(name) => no_such_session(name),
        SessionStoreError::TooManySecrets => CommandError::usage(
            "session-bound",
            "the session holds as many secrets as it may; remove some first",
        )
        .with_fix("teapot sessions list"),
        SessionStoreError::SecretTooLong => CommandError::usage(
            "secret-too-long",
            "a value of the recording is longer than a session secret may be",
        ),
        _ => CommandError::system("session-store", esc(&error.to_string()))
            .with_fix("teapot projects verify"),
    }
}

fn no_such_session(name: &str) -> CommandError {
    CommandError::usage(
        "no-such-session",
        format!(
            "there is no session named {}; create it first (its secrets will hold the recording's credentials)",
            esc(name)
        ),
    )
    .with_fix(CommandLine::with_classed("teapot sessions create {}", &[(ArgClass::Filter, &name)]))
}

fn session_name(raw: &str) -> Result<SessionName, CommandError> {
    SessionName::new(raw).map_err(|e| {
        CommandError::usage("bad-session-name", esc(&e.to_string()))
            .with_fix("teapot sessions list")
    })
}

fn macro_name(name: &str) -> Result<(), CommandError> {
    check_name(name).map_err(|why| {
        CommandError::usage(
            "bad-macro-name",
            format!("`{}` is not a macro name: {}", esc(name), esc(&why)),
        )
        .with_fix("teapot macros list")
    })
}

fn macros_dir_error(error: &MacroError) -> CommandError {
    match error {
        MacroError::BadName(why) => {
            CommandError::usage("bad-macro-name", esc(why)).with_fix("teapot macros list")
        }
        MacroError::LiteralSecret { site, .. } => CommandError::refused(
            "literal-secret",
            format!(
                "{} would hold a literal credential value (not shown), so the file was not written",
                esc(&site.to_string())
            ),
        ),
        MacroError::Exists { .. } => CommandError::usage(
            "macro-exists",
            "a macro of that name was written meanwhile; nothing was replaced",
        )
        .with_fix("teapot macros list"),
        other => CommandError::refused("macros-directory", esc(&other.to_string()))
            .with_fix("teapot projects verify"),
    }
}

/// What the person is told for a [`BuildError`]; `fix` is the command to
/// run again with a session.
fn build_error(error: &BuildError, again: &str) -> CommandError {
    let text = esc(&error.to_string());
    match error {
        BuildError::NoSteps => {
            CommandError::usage("no-steps", text).with_fix("teapot flows list noise:none")
        }
        BuildError::TooManySteps(_) => CommandError::usage(
            "too-many-steps",
            format!("{text}; name the flows of the action with `macros create --from`"),
        )
        .with_fix("teapot macros create --help"),
        BuildError::BodyTooLarge { .. } => CommandError::usage("body-too-large", text),
        BuildError::BodyCut { .. } => CommandError::usage("body-cut", text),
        BuildError::DuplicateJsonKey { .. } => CommandError::usage("duplicate-json-key", text),
        BuildError::NotText { .. } => CommandError::usage("not-text", text),
        BuildError::BinaryWithReference { .. } => {
            CommandError::usage("binary-body-reference", text)
        }
        BuildError::NeedsSession(_) => CommandError::usage(
            "credentials-need-session",
            format!(
                "{text}. Name a session whose secrets will hold them: `{again} --session NAME` (`teapot sessions create NAME` makes one); values that look like no credential can stay with --keep-literals"
            ),
        )
        // bn-slr6: a fix runs as printed; the list gives the names.
        .with_fix("teapot sessions list"),
        BuildError::Unplaced(_) => CommandError::usage("value-not-placed", text),
        BuildError::TooManySubstitutes { .. } => CommandError::usage("too-many-substitutes", text),
        BuildError::NoSecretName(_) => {
            CommandError::usage("secret-names", text).with_fix("teapot sessions list")
        }
        BuildError::Literal(_) => CommandError::refused("literal-secret", text),
        _ => CommandError::usage("macro-invalid", text),
    }
}

// ---- Reading the flows ------------------------------------------------------------

const CANDIDATE_COLUMNS: &str =
    "id, origin, job IS NOT NULL, state, error, COALESCE(noise, 'none'), websocket";

/// The [`Raw`] of row `$r` of [`CANDIDATE_COLUMNS`], in a `query_map`
/// closure.
macro_rules! candidate_row {
    ($r:ident) => {
        Raw {
            id: $r.get(0)?,
            origin: $r.get(1)?,
            job: $r.get(2)?,
            state: $r.get(3)?,
            error: $r.get(4)?,
            noise: $r.get(5)?,
            websocket: $r.get(6)?,
        }
    };
}

/// A row of [`CANDIDATE_COLUMNS`].
struct Raw {
    id: i64,
    origin: String,
    job: bool,
    state: String,
    error: Option<String>,
    noise: String,
    websocket: i64,
}

impl From<Raw> for Candidate {
    fn from(raw: Raw) -> Self {
        Self {
            id: u64::try_from(raw.id).unwrap_or_default(),
            origin: raw.origin,
            job: raw.job,
            state: raw.state,
            error: raw.error,
            noise: NoiseClass::from_str(&raw.noise).unwrap_or(NoiseClass::None),
            websocket: raw.websocket != 0,
        }
    }
}

fn ns(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

/// The flows of a recording, and why it was cut, if it was.
struct Window {
    candidates: Vec<Candidate>,
    not_browser: (u32, Vec<u64>),
    cut: Option<Cut>,
}

fn window(reader: &FlowReader, recording: &Recording) -> Result<Window, CommandError> {
    let conn = reader.connection();
    let after = i64::try_from(recording.after_flow).unwrap_or(i64::MAX);
    let from = ns(recording.started_at);
    let until =
        ns(recording.started_at + time::Duration::seconds(i64::from(RECORD_TIME_LIMIT_SECS)));
    let limit = i64::try_from(MAX_RECORD_FLOWS + 1).unwrap_or(i64::MAX);
    let browser = "id > ?1 AND started_at >= ?2 AND origin = 'proxy' AND job IS NULL";
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {CANDIDATE_COLUMNS}, started_at FROM flows WHERE {browser} \
             ORDER BY id LIMIT ?3"
        ))
        .map_err(|e| sql_error(&e))?;
    let rows: Vec<(Candidate, OffsetDateTime)> = stmt
        .query_map([after, from, limit], |r| {
            let raw = candidate_row!(r);
            let started: i64 = r.get(7)?;
            Ok((raw, started))
        })
        .map_err(|e| sql_error(&e))?
        .map(|r| {
            r.map(|(raw, started)| {
                (
                    Candidate::from(raw),
                    OffsetDateTime::from_unix_timestamp_nanos(i128::from(started))
                        .unwrap_or(recording.started_at),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql_error(&e))?;
    let total: i64 = conn
        .query_row(
            &format!("SELECT count(*) FROM flows WHERE {browser}"),
            [after, from],
            |r| r.get(0),
        )
        .map_err(|e| sql_error(&e))?;
    let (candidates, cut) = record::cut(rows, u64::try_from(total).unwrap_or_default(), recording);
    // The other flows of the same span: counted, never steps.
    let top = if cut.is_some() {
        candidates
            .last()
            .map_or(after, |c| i64::try_from(c.id).unwrap_or(i64::MAX))
    } else {
        i64::MAX
    };
    let span = "id > ?1 AND id <= ?2 AND started_at >= ?3 AND started_at < ?4 \
                AND NOT (origin = 'proxy' AND job IS NULL)";
    let others: i64 = conn
        .query_row(
            &format!("SELECT count(*) FROM flows WHERE {span}"),
            [after, top, from, until],
            |r| r.get(0),
        )
        .map_err(|e| sql_error(&e))?;
    let first: Vec<u64> = conn
        .prepare(&format!(
            "SELECT id FROM flows WHERE {span} ORDER BY id LIMIT {}",
            teapot_api::commands::macros_record::DROPPED_LISTED
        ))
        .map_err(|e| sql_error(&e))?
        .query_map([after, top, from, until], |r| r.get::<_, i64>(0))
        .map_err(|e| sql_error(&e))?
        .filter_map(Result::ok)
        .filter_map(|id| u64::try_from(id).ok())
        .collect();
    Ok(Window {
        candidates,
        not_browser: (count(usize::try_from(others).unwrap_or_default()), first),
        cut,
    })
}

fn bad_from(why: String) -> CommandError {
    CommandError::usage("bad-from", why).with_fix("teapot macros create --help")
}

/// The selectors of `--from`: comma-separated flow IDs, `@last` or `@-n`,
/// each spelling once, in the order given (bn-aaw1).
fn parse_from(text: &str) -> Result<Vec<Selector>, CommandError> {
    let mut selectors: Vec<Selector> = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let selector: Selector = part
            .parse()
            .map_err(|_| bad_from(format!("`{}` in --from is not a flow ID", esc(part))))?;
        if matches!(selector, Selector::Selection) {
            return Err(selector_error(&SelectorError::NeedsTui, "list"));
        }
        if !selectors.contains(&selector) {
            selectors.push(selector);
        }
        if selectors.len() > MAX_FROM * 4 {
            break;
        }
    }
    if selectors.is_empty() {
        return Err(bad_from(
            "--from names no flow: give comma-separated flow IDs, such as --from 401,405,412"
                .to_owned(),
        ));
    }
    Ok(selectors)
}

/// The flow IDs the selectors name, in the order given, each once. `@last`
/// and `@-n` resolve as `flows show` resolves them; a plain ID goes to
/// [`named`], which reports the ones that do not exist.
fn resolve_from(
    selectors: &[Selector],
    written: &Written,
    reader: &FlowReader,
) -> Result<Vec<u64>, CommandError> {
    let mut ids: Vec<u64> = Vec::with_capacity(selectors.len());
    for &selector in selectors {
        let id = match selector {
            Selector::Id(id) => id.0,
            _ => {
                written
                    .resolve(reader, selector)
                    .map_err(|e| selector_error(&e, "create"))?
                    .0
            }
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    if ids.len() > MAX_FROM {
        return Err(bad_from(format!(
            "--from names {} flows or more; a macro is made from at most {MAX_FROM}",
            ids.len()
        )));
    }
    Ok(ids)
}

fn named(reader: &FlowReader, ids: &[u64]) -> Result<Vec<Candidate>, CommandError> {
    let conn = reader.connection();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {CANDIDATE_COLUMNS} FROM flows WHERE id = ?1"
        ))
        .map_err(|e| sql_error(&e))?;
    let mut found = Vec::with_capacity(ids.len());
    let mut missing = Vec::new();
    for &id in ids {
        let key = i64::try_from(id).unwrap_or(i64::MAX);
        let mut rows = stmt
            .query_map([key], |r| Ok(candidate_row!(r)))
            .map_err(|e| sql_error(&e))?;
        match rows.next() {
            Some(row) => found.push(Candidate::from(row.map_err(|e| sql_error(&e))?)),
            None => missing.push(id),
        }
    }
    if !missing.is_empty() {
        return Err(CommandError::usage(
            "no-such-flow",
            format!(
                "{} of the --from flows do not exist: {}",
                missing.len(),
                ids_text(&missing)
            ),
        )
        .with_fix("teapot flows list"));
    }
    Ok(found)
}

/// The flows that become steps, read in full; the rest counted in `tally`.
fn step_flows(
    reader: &FlowReader,
    candidates: &[Candidate],
    recording: bool,
    tally: &mut Tally,
) -> Result<Vec<StepFlow>, CommandError> {
    let mut out = Vec::new();
    let mut no_response = Vec::new();
    for c in candidates {
        if let Some(reason) = drop_reason(c, recording) {
            tally.add(reason, c.id);
            continue;
        }
        let Some(flow) = reader
            .get(FlowId(c.id))
            .map_err(|e| CommandError::system("store-error", esc(&e.to_string())))?
        else {
            continue;
        };
        if let Some(reason) = asset_reason(&flow.request, flow.response.as_ref()) {
            if reason == DropReason::NoResponse && !recording {
                no_response.push(c.id);
            } else {
                tally.add(reason, c.id);
            }
            continue;
        }
        let (Some(destination), Some(response)) = (flow.destination.clone(), flow.response.clone())
        else {
            tally.add(DropReason::Malformed, c.id);
            continue;
        };
        if no_response.is_empty() && out.len() <= teapot_core::macros::MAX_STEPS {
            let read = |kind, max_bytes| {
                reader
                    .read_body(
                        FlowId(c.id),
                        kind,
                        BodyRead {
                            decode: true,
                            max_bytes,
                        },
                    )
                    .map_err(|e| CommandError::system("store-error", esc(&e.to_string())))
            };
            let request_body = read(MessageKind::Request, MAX_BODY_BYTES + 1)?;
            let response_body = read(MessageKind::Response, RESPONSE_BODY_MAX)?;
            let known = check_body(&flow, &flow.request).is_ok();
            let (request_bytes, whole, decoded) =
                request_body.map_or((Vec::new(), known, false), |b| {
                    let whole =
                        !b.cut && b.completeness == teapot_core::flow::Completeness::Complete;
                    let decoded =
                        matches!(b.decoding, teapot_store::query::Decoding::Decoded { .. });
                    (b.bytes, whole, decoded)
                });
            out.push(StepFlow {
                id: c.id,
                destination,
                http_version: flow.request_http_version(),
                // bn-2phr: a step is sent again by every run of the macro,
                // so it starts from the replay source.
                request: replay_head(&flow),
                request_body: request_bytes,
                request_body_whole: whole,
                request_body_decoded: decoded,
                response,
                response_body: response_body.map_or_else(Vec::new, |b| b.bytes),
            });
        } else {
            // Past the step bound: counted for the error, not read.
            out.push(StepFlow {
                id: c.id,
                destination,
                http_version: flow.request_http_version(),
                request: replay_head(&flow),
                request_body: Vec::new(),
                request_body_whole: true,
                request_body_decoded: false,
                response,
                response_body: Vec::new(),
            });
        }
    }
    if !no_response.is_empty() {
        return Err(CommandError::usage(
            "flows-without-response",
            format!(
                "{} of the --from flows have no response, so the steps after them cannot be correlated: {}; leave them out of --from",
                no_response.len(),
                ids_text(&no_response)
            ),
        )
        .with_fix("teapot flows list"));
    }
    Ok(out)
}

// ---- Writing --------------------------------------------------------------------

/// The options of a `stop` or `create`.
struct Make<'a> {
    name: &'a str,
    session: Option<String>,
    keep_literals: bool,
    replace: bool,
    dry_run: bool,
    /// The command to run again, for fixes (`teapot macros stop`).
    again: CommandLine,
    /// The flows considered.
    flows: usize,
    cut: Option<Cut>,
}

/// The session as the build reads it.
fn session_view(
    conn: &Connection,
    name: &SessionName,
    now: OffsetDateTime,
) -> Result<(Session, SessionView), CommandError> {
    let session = store::load(conn, name)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| no_such_session(name.as_str()))?;
    let mut secrets = Vec::new();
    for secret in store::secret_names(conn, name).map_err(|e| store_error(&e))? {
        if let Some(value) = store::secret(conn, name, &secret).map_err(|e| store_error(&e))? {
            secrets.push((secret.as_str().to_owned(), value));
        }
    }
    let view = SessionView {
        name: name.as_str().to_owned(),
        jar: session.jar.clone(),
        headers: session
            .headers()
            .iter()
            .map(|h| (h.name().to_owned(), h.value().clone()))
            .collect(),
        secrets,
        now,
    };
    Ok((session, view))
}

/// The origins the session is given (it had none), or the refusal when it
/// has origins that do not cover the steps.
fn origins_for(
    session: &Session,
    needed: &[(Scheme, String, u16)],
) -> Result<Vec<OriginPattern>, CommandError> {
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let texts: Vec<String> = needed
        .iter()
        .map(|(scheme, host, port)| {
            origin_text(&teapot_core::flow::Destination {
                scheme: *scheme,
                host: host.clone(),
                port: *port,
            })
        })
        .collect();
    if session.origins().is_empty() {
        if needed.len() > teapot_core::session::MAX_ORIGINS {
            return Err(CommandError::usage(
                "session-origin",
                format!(
                    "the steps send the session's secrets to {} origins; a session names at most {}",
                    needed.len(),
                    teapot_core::session::MAX_ORIGINS
                ),
            ));
        }
        return texts
            .iter()
            .map(|t| {
                OriginPattern::parse(t).map_err(|e| {
                    CommandError::usage(
                        "session-origin",
                        format!(
                            "{} cannot be a session origin: {}",
                            esc(t),
                            esc(&e.to_string())
                        ),
                    )
                })
            })
            .collect();
    }
    let outside: Vec<&String> = needed
        .iter()
        .zip(&texts)
        .filter(|((scheme, host, port), _)| {
            !session.sends_credentials_to(scheme.as_str(), host, *port)
        })
        .map(|(_, t)| t)
        .collect();
    if let Some(first) = outside.first() {
        let name = session.name.as_str();
        return Err(CommandError::usage(
            "session-origin",
            format!(
                "session {name} sends its headers and secrets only to {}, and the steps would send them to {}; an origin is never added without being asked",
                session
                    .origins()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                outside.iter().map(|t| esc(t)).collect::<Vec<_>>().join(", ")
            ),
        )
        .with_fix(CommandLine::with_classed("teapot sessions set {} --add-origin {}", &[(ArgClass::Filter, &name), (ArgClass::Filter, &first)])));
    }
    Ok(Vec::new())
}

fn step_row(index: usize, flow: u64, step: &Step) -> RecordedStep {
    let mut references: Vec<String> = Vec::new();
    for (_, template) in step.templates(index) {
        for reference in template.references() {
            let text = reference.to_string();
            if !references.contains(&text) {
                references.push(text);
            }
        }
    }
    RecordedStep {
        step: count(index + 1),
        flow,
        method: step.request.method.clone(),
        url: step.request.url.as_str().to_owned(),
        state_changing: step.state_changing,
        extracts: step
            .extract
            .iter()
            .map(|e| format!("{} <- {} {}", e.name, e.from.name(), e.expr))
            .collect(),
        substitutes: step
            .substitute
            .iter()
            .map(|s| format!("{} = {}", s.at.as_str(), s.value.as_str()))
            .collect(),
        references,
    }
}

fn result_of(
    make: &Make<'_>,
    file: String,
    built: &Built,
    mac: &Macro,
    tally: &Tally,
    origins_set: &[OriginPattern],
) -> MacroRecorded {
    MacroRecorded {
        name: make.name.to_owned(),
        file,
        dry_run: make.dry_run,
        written: false,
        replaced: false,
        was_verified: false,
        discarded: false,
        session: make.session.clone(),
        origins_set: origins_set.iter().map(ToString::to_string).collect(),
        flows: count(make.flows),
        cut: make.cut.map(|c| c.reason.as_str().to_owned()),
        cut_left_out: make
            .cut
            .map_or(0, |c| u32::try_from(c.left_out).unwrap_or(u32::MAX)),
        dropped: tally.dropped(),
        steps: mac
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| step_row(i, built.flows.get(i).copied().unwrap_or_default(), s))
            .collect(),
        state_changing: mac.state_changing_steps().into_iter().map(count).collect(),
        rules: built.rules.clone(),
        secrets: built.secret_names.clone(),
        cookies: built
            .new_cookies
            .iter()
            .map(|c| format!("{} for {}://{}", c.name, c.scheme.as_str(), c.authority))
            .collect(),
        unexplained: built.notes.clone(),
        compute_needed: built.compute_needed.clone(),
    }
}

/// Passwords stored as secrets and values read from the running session
/// have a source. Rotating values kept as secrets may still need a rule.
fn supplied_by_reference(note: &ValueNote) -> bool {
    use teapot_core::macros::template::{Reference, Template};
    use teapot_core::session::login::{Role, leaf_name, role_of};
    use teapot_core::shape::Location;

    note.reference
        .as_deref()
        .and_then(|r| Template::parse(r).ok())
        .is_some_and(|t| {
            if !t.has_references() {
                return false;
            }
            if t.references().all(Reference::from_session) {
                return true;
            }
            let name = if note.location == "json" {
                leaf_name(Location::Json, &note.name)
            } else {
                note.name.clone()
            };
            role_of(&name) == Role::Password
                && t.references()
                    .all(|r| matches!(r, Reference::Secret { .. }))
        })
}

/// Builds the macro from `candidates` and, unless a dry run, writes it.
#[allow(
    clippy::too_many_lines,
    reason = "the steps of the write in the order the module doc gives them"
)]
async fn make(
    ctx: &impl SessionHost,
    reader: FlowReader,
    candidates: &[Candidate],
    recording: bool,
    mut tally: Tally,
    make: &Make<'_>,
    finish: impl FnOnce() + Send + 'static,
) -> Result<Reply<MacroRecorded>, CommandError> {
    let rules = Redactor::standard();
    let now = ctx.clock().now_utc();
    let dir = MacroDir::of(&located(ctx)?.dir);
    let path = dir.path_of(make.name).map_err(|e| macros_dir_error(&e))?;
    let file = esc(&path.display().to_string());
    let exists = fs::symlink_metadata(&path).is_ok();
    let was_verified = exists
        && dir
            .load(make.name, &rules)
            .is_ok_and(|l| l.mac.verified.is_some());
    if exists && !make.replace && !make.dry_run {
        return Err(CommandError::usage(
            "macro-exists",
            format!(
                "a macro named {} exists ({file}); --replace replaces it (level 2: --yes off a terminal)",
                make.name
            ),
        )
        .with_fix(make.again.clone().with_tail("--replace")));
    }
    let flows = step_flows(&reader, candidates, recording, &mut tally)?;
    let session = match &make.session {
        Some(raw) => {
            let name = session_name(raw)?;
            Some(session_view(reader.connection(), &name, now)?)
        }
        None => None,
    };
    drop(reader);
    let built = build(
        make.name,
        &flows,
        BuildOptions {
            session: session.as_ref().map(|(_, v)| v),
            keep_literals: make.keep_literals,
            rules: &rules,
        },
    )
    .map_err(|e| build_error(&e, make.again.as_str()))?;
    let origins_set = match &session {
        Some((s, _)) => origins_for(s, &built.origins)?,
        None => Vec::new(),
    };
    let mut view = result_of(make, file, &built, &built.mac, &tally, &origins_set);
    view.replaced = exists;
    view.was_verified = was_verified;
    let mut reply_advice = Vec::new();
    if !origins_set.is_empty() {
        reply_advice.push(Advice::new(
            AdviceLevel::Warn,
            "session-origins-set",
            format!(
                "session {} had no origin; its headers and secrets now go only to {}",
                make.session.as_deref().unwrap_or_default(),
                view.origins_set.join(", ")
            ),
        ));
    }
    for need in &built.compute_needed {
        reply_advice.push(Advice::new(AdviceLevel::Warn, "compute-needed", esc(need)));
    }
    // bn-32pm: values no rule reproduces: the usual cause and what to do.
    // bn-wg0a: a value the macro takes from the session, by the reference
    // the file has for it, is explained.
    let unexplained: Vec<(&str, &str)> = view
        .unexplained
        .iter()
        .filter(|n| !supplied_by_reference(n))
        .map(|n| (n.location.as_str(), n.name.as_str()))
        .collect();
    if let Some(advice) =
        super::macros_check::unexplained_advice(&unexplained, make.name, make.session.as_deref())
    {
        reply_advice.push(advice);
    }
    if let Some(cut) = make.cut {
        let left_out = cut.left_out;
        reply_advice.push(Advice::new(
            AdviceLevel::Warn,
            "recording-cut",
            match cut.reason {
                CutReason::MaxFlows => format!(
                    "the recording took its first {MAX_RECORD_FLOWS} flows; {left_out} later ones were left out"
                ),
                CutReason::TimeLimit => format!(
                    "the recording took flows for {RECORD_TIME_LIMIT_SECS} seconds after the mark; {left_out} later ones were left out"
                ),
            },
        ));
    }
    if exists {
        reply_advice.push(Advice::new(
            AdviceLevel::Warn,
            "macro-replaced",
            if make.dry_run {
                format!("{} exists; writing would replace it", make.name)
            } else if was_verified {
                format!(
                    "{} was replaced; it was verified, and the new file is not",
                    make.name
                )
            } else {
                format!("{} was replaced", make.name)
            },
        ));
    }
    if !make.dry_run {
        let session_updates = session.as_ref().map(|(s, _)| SessionFill {
            name: s.name.clone(),
            origins: origins_set,
            cookies: built.new_cookies.clone(),
            secrets: built.new_secrets.clone(),
            now,
        });
        let mode = if exists {
            WriteMode::Replace
        } else {
            WriteMode::Create
        };
        let mac = built.mac;
        let secret_values = built.secret_values;
        let has_new_secrets = !built.new_secrets.is_empty();
        let secret_names = built.secret_names;
        ctx.mutate(move |ctx| {
            if let Some(fill) = session_updates {
                ctx.fill(fill)?;
            }
            dir.write(&mac, mode, &rules, &secret_values).map_err(|e| {
                let error = macros_dir_error(&e);
                if has_new_secrets {
                    CommandError::refused(
                        "macro-not-written",
                        format!(
                            "{} (the session's new secrets were stored: {})",
                            error.message(),
                            secret_names.join(", ")
                        ),
                    )
                } else {
                    error
                }
            })?;
            finish();
            Ok(())
        })
        .await?;
        view.written = true;
    }
    let mut reply = Reply::new(view);
    for advice in reply_advice {
        reply = reply.advise(advice);
    }
    Ok(if make.dry_run {
        reply.next(make.again.clone())
    } else {
        // The recorded flows are not kept in the file: `macros check` is
        // given them, one per step in order.
        let flows = built
            .flows
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        reply.next(CommandLine::with_classed(
            "teapot macros check {} --flows {}",
            &[(ArgClass::Filter, &make.name), (ArgClass::Filter, &flows)],
        ))
    })
}

// ---- record ---------------------------------------------------------------------

fn record(ctx: &EngineCtx, args: &MacrosRecordArgs) -> Result<Reply<RecordingView>, CommandError> {
    let name = args.name.as_str();
    macro_name(name)?;
    let reader = open_reader(ctx)?;
    if let Some(raw) = &args.session {
        let session = session_name(raw)?;
        if !store::exists(reader.connection(), &session).map_err(|e| store_error(&e))? {
            return Err(no_such_session(session.as_str()));
        }
    }
    let after: i64 = reader
        .connection()
        .query_row("SELECT COALESCE(MAX(id), 0) FROM flows", [], |r| r.get(0))
        .map_err(|e| sql_error(&e))?;
    let dir = MacroDir::of(&located(ctx)?.dir);
    let exists = dir
        .path_of(name)
        .is_ok_and(|p| fs::symlink_metadata(p).is_ok());
    let recording = Recording {
        name: name.to_owned(),
        session: args.session.clone(),
        keep_literals: args.keep_literals,
        after_flow: u64::try_from(after).unwrap_or_default(),
        started_at: ctx.clock.now_utc(),
    };
    if let Err(running) = ctx.macro_recorder.start(recording.clone()) {
        return Err(CommandError::usage(
            "recording-running",
            format!(
                "macro {} is being recorded (since {}); one recording at a time: stop it first",
                running.name,
                running.started_at.format(&Rfc3339).unwrap_or_default()
            ),
        )
        .with_fix("teapot macros stop --discard"));
    }
    let view = RecordingView {
        name: recording.name.clone(),
        started_at: recording.started_at.format(&Rfc3339).unwrap_or_default(),
        after_flow: recording.after_flow,
        session: recording.session.clone(),
        keep_literals: recording.keep_literals,
        max_flows: count(MAX_RECORD_FLOWS),
        time_limit_secs: RECORD_TIME_LIMIT_SECS,
        exists,
    };
    let mut reply = Reply::new(view).advise(Advice::new(
        AdviceLevel::Info,
        "recording",
        "do the steps of the action in the browser; only its requests through the proxy listener are taken, and the recording is lost if the engine stops",
    ));
    if exists {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "macro-exists",
            format!(
                "a macro named {name} exists: `macros stop --replace` will be needed to replace it"
            ),
        ));
    }
    Ok(reply.next("teapot macros stop"))
}

// ---- stop -----------------------------------------------------------------------

/// `stop` in `ctx` (the engine's), with its recording slot `recorder`.
async fn stop(
    ctx: &impl SessionHost,
    recorder: &Arc<Recorder>,
    args: &MacrosStopArgs,
) -> Result<Reply<MacroRecorded>, CommandError> {
    let Some(recording) = recorder.current() else {
        return Err(CommandError::usage(
            "no-recording",
            "no macro is being recorded: none was started, or the engine restarted since `macros record` (a recording lives in the engine)",
        )
        .with_fix("teapot macros record --help"));
    };
    if args.discard {
        recorder.end(&recording);
        let view = MacroRecorded {
            name: recording.name.clone(),
            file: String::new(),
            dry_run: false,
            written: false,
            replaced: false,
            was_verified: false,
            discarded: true,
            session: recording.session.clone(),
            origins_set: Vec::new(),
            flows: 0,
            cut: None,
            cut_left_out: 0,
            dropped: Vec::new(),
            steps: Vec::new(),
            state_changing: Vec::new(),
            rules: Vec::new(),
            secrets: Vec::new(),
            cookies: Vec::new(),
            unexplained: Vec::new(),
            compute_needed: Vec::new(),
        };
        return Ok(Reply::new(view).next(CommandLine::with_classed(
            "teapot macros record {}",
            &[(ArgClass::Filter, &recording.name)],
        )));
    }
    let reader = open_reader(ctx)?;
    let span = window(&reader, &recording)?;
    let mut tally = Tally::default();
    tally.add_counted(
        DropReason::NotBrowser,
        span.not_browser.0,
        &span.not_browser.1,
    );
    let session = args.session.clone().or_else(|| recording.session.clone());
    let mut again = args.session.as_ref().map_or_else(
        || CommandLine::fixed("teapot macros stop"),
        |s| CommandLine::with_classed("teapot macros stop --session {}", &[(ArgClass::Filter, s)]),
    );
    if args.keep_literals {
        again = again.with_tail("--keep-literals");
    }
    let total = span.candidates.len() + usize::try_from(span.not_browser.0).unwrap_or_default();
    let options = Make {
        name: &recording.name,
        session,
        keep_literals: args.keep_literals || recording.keep_literals,
        replace: args.replace,
        dry_run: args.dry_run,
        again,
        flows: total,
        cut: span.cut,
    };
    let recorder = Arc::clone(recorder);
    let ended = recording.clone();
    make(
        ctx,
        reader,
        &span.candidates,
        true,
        tally,
        &options,
        move || {
            recorder.end(&ended);
        },
    )
    .await
}

// ---- create ---------------------------------------------------------------------

async fn create(
    ctx: &(impl SessionHost + Settle),
    args: &MacrosCreateArgs,
) -> Result<Reply<MacroRecorded>, CommandError> {
    macro_name(&args.name)?;
    let selectors = parse_from(&args.from)?;
    // bn-y9m6: the barrier `flows show` waits on, so `@last` names the newest flow.
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let given = resolve_from(&selectors, &written, &reader)?;
    let mut ids = given.clone();
    ids.sort_unstable();
    let candidates = named(&reader, &ids)?;
    let from = ids.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
    let mut again = CommandLine::with_classed(
        "teapot macros create {} --from {}",
        &[(ArgClass::Filter, &args.name), (ArgClass::Filter, &from)],
    );
    if let Some(s) = &args.session {
        again = again.with_tail_classed("--session {}", &[(ArgClass::Filter, s)]);
    }
    if args.keep_literals {
        again = again.with_tail("--keep-literals");
    }
    let options = Make {
        name: &args.name,
        session: args.session.clone(),
        keep_literals: args.keep_literals,
        replace: args.replace,
        dry_run: args.dry_run,
        again,
        flows: candidates.len(),
        cut: None,
    };
    let reply = make(
        ctx,
        reader,
        &candidates,
        false,
        Tally::default(),
        &options,
        || {},
    )
    .await?;
    // bn-32pm: the steps are in flow order (later steps use values from
    // earlier answers); say so when the order given was another.
    Ok(if given == ids {
        reply
    } else {
        reply.advise(Advice::new(
            AdviceLevel::Info,
            "steps-in-flow-order",
            format!(
                "the steps are in flow order, not the order --from gave ({}); {from}",
                given
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ))
    })
}

// ---- Handlers -------------------------------------------------------------------

impl Handler<EngineCtx> for MacrosRecord {
    fn run(
        ctx: &EngineCtx,
        args: MacrosRecordArgs,
    ) -> impl Future<Output = Result<Reply<RecordingView>, CommandError>> + Send {
        ready(record(ctx, &args))
    }
}

impl Handler<EngineCtx> for MacrosStop {
    async fn run(
        ctx: &EngineCtx,
        args: MacrosStopArgs,
    ) -> Result<Reply<MacroRecorded>, CommandError> {
        stop(ctx, &ctx.macro_recorder, &args).await
    }
}

macro_rules! create_handler {
    ($ctx:ty) => {
        impl Handler<$ctx> for MacrosCreate {
            async fn run(
                ctx: &$ctx,
                args: MacrosCreateArgs,
            ) -> Result<Reply<MacroRecorded>, CommandError> {
                create(ctx, &args).await
            }
        }
    };
}

create_handler!(Offline);
create_handler!(EngineCtx);

#[cfg(test)]
mod stop_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_is_parsed_folded_and_bounded() {
        let id = |n| Selector::Id(FlowId(n));
        assert_eq!(parse_from("5, 3,5,,9").expect("ids"), [id(5), id(3), id(9)]);
        assert_eq!(
            parse_from("@-3,@-2,@last,@-1").expect("selectors"),
            [Selector::Back(3), Selector::Back(2), Selector::Back(1)]
        );
        let unavailable = parse_from("3,@sel").expect_err("selection needs the engine");
        assert_eq!(unavailable.reason(), "needs-tui");
        assert_eq!(unavailable.fix(), Some("teapot flows list"));
        assert!(parse_from("").is_err());
        assert!(parse_from("1,x").is_err());
        assert!(parse_from("0").is_err());
        assert!(parse_from("@-0").is_err());
        let hostile = "1,".repeat(100_000);
        assert_eq!(parse_from(&hostile).expect("one id"), [id(1)]);
    }
}
