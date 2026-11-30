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

use asupersync::Cx;
use teapot_api::commands::flows::FlowDetail;
use teapot_api::commands::sessions_capture::{
    MAX_EARLIER_FLOWS, REPLAYS_LIKELY, REPLAYS_UNLIKELY, SessionCaptured, SessionsCapture,
    SessionsCaptureArgs, TIMED_OUT, WAIT_DEFAULT_SECS, WAIT_MAX_SECS,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::flow::FlowId;
use teapot_core::session::login::Flag;
use teapot_core::session::{
    ExtraHeader, MacroName, OriginPattern, SecretName, Session, SessionName,
};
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
    SessionHost, declared, edit_declarations, load_config, load_session, origin_texts,
    origins_changed, reader, sends, session_error, session_name, store_error,
};
use crate::engine::EngineCtx;
use crate::sessions::capture::{
    self, CaptureError, Loaded, MAX_BODY, MAX_SCAN, Options, StoredSecret,
};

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
            .with_fix(format!("teapot flows show {flow}")),
        CaptureError::Unparsed(_)
        | CaptureError::Unwritable { .. }
        | CaptureError::TooLong { .. }
        | CaptureError::Invalid(_) => {
            CommandError::usage("login-not-capturable", error.to_string())
                .with_fix(format!("teapot flows show {flow}"))
        }
    }
}

fn macro_error(error: &MacroError) -> CommandError {
    // A macro error names a path and a site, never a value.
    CommandError::system("macro-write", error.to_string()).with_fix("teapot macros list")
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
    let command = format!("teapot sessions capture flow-{id} --from {id} --dry-run");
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
                .with_fix(format!("teapot flows show {id}")));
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
        .with_fix(format!(
            "teapot sessions capture {} --wait --timeout {WAIT_DEFAULT_SECS}",
            args.name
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
        .with_fix(format!(
            "teapot sessions capture {name} --from @last --dry-run"
        ))),
        (None, false) => Err(CommandError::usage(
            "invalid-arguments",
            "say which login: --from FLOW (a stored flow) or --wait (the next one seen)",
        )
        .with_fix(format!(
            "teapot sessions capture {name} --from @last --dry-run"
        ))),
        (None, true) if args.timeout.is_some() => timeout_of(args).map(|_| name),
        (Some(_), false) if args.timeout.is_some() => {
            Err(
                CommandError::usage("invalid-arguments", "--timeout goes with --wait").with_fix(
                    format!("teapot sessions capture {name} --wait --timeout 60"),
                ),
            )
        }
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
        Some((id, loaded.method_path()?))
    });
    let refused = CommandError::usage("not-a-login", error.to_string());
    match found {
        Some((id, what)) => CommandError::usage(
            "not-a-login",
            format!("{error}; flow {id} looks like the login: {what}"),
        )
        .with_fix(format!("teapot sessions capture {name} --from {id}")),
        None => refused.with_fix("teapot flows list method:POST --limit 20"),
    }
}

/// The fix of a refusal: the same capture with `--replace`.
fn replace_fix(name: &SessionName, flow: FlowId) -> String {
    format!("teapot sessions capture {name} --from {flow} --replace")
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
    let (before, missed) = earlier(&flows, &login)?;
    let mac_name = macro_name(name);
    let built = capture::build(
        &login,
        &before,
        Options {
            session: name.as_str(),
            macro_name: &mac_name,
            secret_fields: &args.hide_field,
        },
    )
    .map_err(|e| match e {
        CaptureError::NotALogin(_) => not_a_login(&e, &flows, written, name, flow),
        _ => capture_error(&e, flow),
    })?;
    let origin = built.origin();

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
    let mut session = if found {
        load_session(&conn, name, &sessions)?
    } else {
        Session::new(name.clone(), now)
    };
    let old_secrets = if found {
        store::secret_names(&conn, name).map_err(|e| store_error(&e))?
    } else {
        Vec::new()
    };
    drop(conn);

    // The origin rule: set when there is none, never widened.
    let previous_origins = session.origins().to_vec();
    let origin_set = previous_origins.is_empty();
    if origin_set {
        let pattern = OriginPattern::parse(&origin).map_err(|e| {
            CommandError::usage("invalid-session", format!("the login's origin: {e}"))
        })?;
        session
            .set_origins(vec![pattern])
            .map_err(|e| session_error(&e))?;
    } else if !session
        .origins()
        .iter()
        .any(|o| o.matches(&built.scheme, &built.host, built.port))
    {
        return Err(CommandError::usage(
            "session-origin-mismatch",
            format!(
                "session {name} sends its headers and secrets only to {}, and the login is to {origin}; capture does not widen a session's origins",
                origin_texts(&session).join(", ")
            ),
        )
        .with_fix(format!("teapot sessions set {name} --add-origin {origin}")));
    }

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
    if built.leaks(text.as_bytes()) {
        return Err(CommandError::system(
            "capture-leak",
            "the login macro would hold a value the capture saw (a credential, a cookie or a token); nothing was written",
        )
        .with_fix(format!("teapot flows show {flow}")));
    }
    let values: Vec<SecretValue> = built
        .secrets
        .iter()
        .map(|s| SecretValue {
            session: name.to_string(),
            name: s.name.clone(),
            value: s.value.expose_secret().as_bytes().to_vec(),
        })
        .collect();

    let verified_kept = if args.dry_run {
        false
    } else {
        let stored = session.clone();
        let declaration = session.clone();
        let changed = name.clone();
        let macro_name = mac_name.clone();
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
        ctx.mutate(move |ctx| {
            ctx.write(move |conn| {
                if found {
                    let current = store::load(conn, &stored.name)
                        .map_err(|e| store_error(&e))?
                        .ok_or_else(|| super::sessions::no_such_session(stored.name.as_str()))?;
                    if current.origins() != previous_origins {
                        return Err(origins_changed(&stored.name));
                    }
                    store::save(conn, &stored).map_err(|e| store_error(&e))?;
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
            })??;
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
                    return Err(macro_error(&e));
                }
            };
            if let Err(e) = edit_declarations(ctx, |sessions| {
                sessions.declare(&declaration);
                ((), true)
            }) {
                rollback();
                if !found {
                    let _ = macros.remove(&macro_name);
                }
                return Err(e);
            }
            ctx.changed(Some(&changed));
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
        let advice = Advice::new(
            AdviceLevel::Warn,
            "will-not-replay",
            format!(
                "the login macro will probably not replay: step {} sends the {} value `{}` ({} bytes) that no earlier response explains ({}); record the page that hands it out before the login and capture again, or edit the step in {} by hand",
                gap.step,
                gap.location,
                gap.name,
                gap.size,
                gap.why,
                file.display()
            ),
        );
        // `macros check` reads the written file; a dry run writes none.
        reply = reply.advise(if args.dry_run {
            advice
        } else {
            advice.with_command(format!("teapot macros check {mac_name}"))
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
        let mut command = format!("teapot sessions capture {name} --from {flow}");
        for field in &args.hide_field {
            command.push_str(" --hide-field ");
            command.push_str(field);
        }
        if args.replace {
            command.push_str(" --replace");
        }
        Ok(reply.next(command))
    } else {
        Ok(reply
            .next(format!("teapot sessions show {name}"))
            .next(format!("teapot macros show {mac_name}")))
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
            .with_fix(format!(
                "teapot sessions capture {name} --wait --timeout {}",
                (timeout.as_secs() * 2).min(WAIT_MAX_SECS)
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
