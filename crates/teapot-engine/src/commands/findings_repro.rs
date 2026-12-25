//! Handler of `findings repro` and `--verify`. Owner: bn-29js (M5,
//! notes/m5-layout.md). Types: `teapot_api::commands::findings_repro`; its
//! module doc is the contract.
//!
//! # Printing (offline too)
//!
//! 1. The finding, by id or fingerprint (`findings show`'s resolution), read
//!    from the store.
//! 2. The request: the finding's reproduction flow (`repro_flow`), else its
//!    first evidence flow with a flow, whole (`not minimised`).
//! 3. The two lines. The `curl` text is `teapot_store::export::curl`'s, as
//!    `flows export --as curl` writes it, never redacted. The `teapot
//!    requests send` line is built from the same prepared request
//!    (`teapot_store::export::request::prepare`) and the same shell quoting,
//!    so a header value or a body cannot end an argument. Its `--session` is
//!    the finding's session, `--session` of the call, or `none`: never the
//!    project default.
//! 4. `-o FILE` writes both lines mode 0600 (`write_private_file`); a running
//!    engine takes absolute paths only. The reply always carries the
//!    `not-redacted` warning (standard error in text mode).
//!
//! # `--verify` (engine only)
//!
//! One send through `ctx.sessions` (`SendOptions::probe`: a logged-out answer
//! is reported and nothing is done about it, so there is no login and no
//! retry). Scope and the pass decide, one unit is spent, a refused send costs
//! nothing, and an unknown outcome is an error and is never sent again. It is
//! not a job. The level of the call is decided by the stored request's method
//! ([`Handler::confirm_level`]): `GET` and `HEAD` ask for nothing.
//!
//! The judge: the finding's `detail.verify` (a response rule as `flows
//! minimise --keep` reads) when it has one, else the baseline of the
//! reproduction's own recorded answer. A challenge or a logged-out answer is
//! `blocked`. The verdict, and `fixed` or `open` again, are written through
//! the engine's store writer in one job.

use std::future::{Future, ready};

use asupersync::Cx;
use teapot_api::commands::findings_repro::{
    FindingReproduced, FindingsRepro, FindingsReproArgs, LABEL, ReproVerified, reasons, verdicts,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Destructive, Handler, Reply, reason,
};
use teapot_core::baseline::{Baseline, Options as BaselineOptions, Sample};
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::findings::FindingState;
use teapot_core::flow::{Flow, FlowId, Headers, Origin};
use teapot_core::session::logged_out::CompiledRule;
use teapot_store::export::request::{BodyPlan, Prepared, is_header_name, is_method, prepare};
use teapot_store::export::shell::{CommandLine, comment, printf_command};
use teapot_store::export::{
    self as export, Bodies, ExportItem, ExportOptions, Format, write_private_file,
};
use teapot_store::findings::{self as store, FindingRow};
use time::OffsetDateTime;

use super::Offline;
use super::findings::{FindingsHost, Target, find, no_such_finding, reader, target};
use super::flows::{open_reader, query_error};
use super::flows_replay::{Built, build};
use super::projects::ProjectCtx;
use super::session_flag::choose;
use crate::authz::is_safe_method;
use crate::engine::EngineCtx;
use crate::findings::source as chooser;
use crate::replay::{Outcome, Send as ReplaySend};
use crate::sessions::{SendOptions, SessionRequest};
use crate::stop::WorkKind;

/// The tag on the flow a verification records.
const TAG: &str = "repro-verify";

/// The most characters of a method or a host shown in a message.
const SHOWN: usize = 64;

// ---- The request --------------------------------------------------------------

/// The flow the reproduction is read from.
struct Source {
    flow: FlowId,
    /// `reproduction` or `evidence`.
    kind: &'static str,
    /// bn-2gvy: the finding records a condition and none of this many
    /// evidence flows recorded an answer that meets it. `flow` is then the
    /// first evidence flow, shown and never judged.
    unmet: Option<chooser::Unmet>,
}

fn shown(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    match text.char_indices().nth(SHOWN) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// The stored reproduction, else the evidence flow
/// [`crate::findings::source`] chooses (the one rule every reproduction
/// follows).
fn source(
    ctx: &impl ProjectCtx,
    conn: &teapot_store::annotate::Connection,
    row: &FindingRow,
) -> Result<Source, CommandError> {
    if let Some(flow) = row.repro_flow {
        return Ok(Source {
            flow,
            kind: "reproduction",
            unmet: None,
        });
    }
    let evidence = store::evidence(conn, row.id, chooser::EVIDENCE_READ).map_err(|e| {
        CommandError::system("store-error", e.to_string()).with_fix("teapot projects verify")
    })?;
    let evidence_source = |flow, unmet| Source {
        flow,
        kind: "evidence",
        unmet,
    };
    match chooser::of_rows(ctx, row, &evidence)? {
        chooser::Source::Meets(flow) | chooser::Source::First(flow) => {
            Ok(evidence_source(flow, None))
        }
        chooser::Source::NoneMeets { first, unmet } => Ok(evidence_source(first, Some(unmet))),
        chooser::Source::NoFlow => Err(CommandError::usage(
            reasons::NO_REPRODUCTION,
            format!(
                "finding {} has no reproduction and no evidence flow in the store (the flows may have been deleted), so there is no request to print",
                row.id
            ),
        )
        .with_fix(teapot_api::registry::CommandLine::with_ids("teapot findings show {}", &[&row.id]))),
    }
}

/// A finding, its request's flow and everything the lines need.
struct Loaded {
    row: FindingRow,
    source: Source,
    flow: Flow,
    bodies: Bodies,
}

fn finding_row(
    ctx: &impl ProjectCtx,
    args: &FindingsReproArgs,
) -> Result<(FindingRow, Source), CommandError> {
    let wanted: Target = target(&args.target)?;
    let conn = reader(ctx)?;
    let row = find(&conn, &wanted)?.ok_or_else(|| no_such_finding(args.target.trim()))?;
    let source = source(ctx, &conn, &row)?;
    Ok((row, source))
}

fn load(ctx: &impl ProjectCtx, args: &FindingsReproArgs) -> Result<Loaded, CommandError> {
    let (row, source) = finding_row(ctx, args)?;
    let reader = open_reader(ctx)?;
    let flow = reader
        .get(source.flow)
        .map_err(query_error)?
        .ok_or_else(|| {
            CommandError::usage(
                reasons::NOT_SENDABLE,
                format!(
                    "flow {} (the {} of finding {}) is not in the store any more",
                    source.flow, source.kind, row.id
                ),
            )
            .with_fix(teapot_api::registry::CommandLine::with_ids(
                "teapot findings show {}",
                &[&row.id],
            ))
        })?;
    let bodies = export::load_bodies(&reader, &flow).map_err(query_error)?;
    Ok(Loaded {
        row,
        source,
        flow,
        bodies,
    })
}

/// The method of the stored request, for the confirmation level.
fn method_of(ctx: &impl ProjectCtx, args: &FindingsReproArgs) -> Option<String> {
    let (_, source) = finding_row(ctx, args).ok()?;
    if source.unmet.is_some() {
        // bn-2gvy: `--verify` sends nothing then.
        return None;
    }
    let reader = open_reader(ctx).ok()?;
    let flow = reader.get(source.flow).ok()??;
    flow.request
        .method()
        .map(|m| String::from_utf8_lossy(m).into_owned())
}

/// The level of one call: `--verify` of a `GET` or `HEAD` asks for nothing.
/// Anything the context cannot read is lowered too: the handler then reports
/// the real error.
fn level(ctx: &impl ProjectCtx, args: &FindingsReproArgs, declared: Destructive) -> Destructive {
    if !args.verify {
        return Destructive::Reversible;
    }
    match method_of(ctx, args) {
        Some(method) if !is_safe_method(&method) => declared,
        _ => Destructive::Reversible,
    }
}

// ---- The lines ----------------------------------------------------------------

/// The session the lines (and the send) use: the call's, the finding's, or
/// `none`.
fn session_text(args: &FindingsReproArgs, row: &FindingRow) -> String {
    args.session
        .clone()
        .or_else(|| row.session.clone())
        .unwrap_or_else(|| "none".to_owned())
}

/// `host[:port]` of a URL.
fn authority(url: &[u8]) -> &[u8] {
    let rest = url
        .windows(3)
        .position(|w| w == b"://")
        .map_or(url, |at| &url[at + 3..]);
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    &rest[..end]
}

/// Whether `--body TEXT` can carry `bytes`: plain text that `requests send`
/// does not read as a file (`@FILE`) or as standard input (`-`).
fn inline_body(bytes: &[u8]) -> bool {
    !bytes.starts_with(b"@") && bytes != b"-" && teapot_store::export::shell::is_plain_text(bytes)
}

/// The `teapot requests send` line of a prepared request, with what it
/// cannot say.
fn teapot_line(p: &Prepared, session: &str) -> Result<(Vec<u8>, Vec<String>), String> {
    let method = p
        .method
        .clone()
        .ok_or_else(|| "the request line was not captured".to_owned())?;
    if !is_method(&method) {
        return Err("the method is not a token".to_owned());
    }
    let located = p.target.as_ref().map_err(ToString::to_string)?;
    let mut notes = Vec::new();
    if located.request_target.is_some() {
        notes.push(
            "the request target is not expressible as a URL: the teapot line sends the nearest URL, `teapot flows replay` sends it exactly"
                .to_owned(),
        );
    }
    let mut cmd = CommandLine::new("teapot requests send");
    cmd.flag(&String::from_utf8_lossy(&method));
    if !cmd.arg(&located.url) {
        return Err("the URL holds a NUL".to_owned());
    }
    for (name, value) in &p.headers {
        let skip = name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"transfer-encoding")
            || (name.eq_ignore_ascii_case(b"host")
                && value.eq_ignore_ascii_case(authority(&located.url)));
        if skip {
            continue;
        }
        if !is_header_name(name)
            || value.is_empty()
            || value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'))
        {
            notes.push(
                "a header was left out of the teapot line: it cannot be written as --header"
                    .to_owned(),
            );
            continue;
        }
        let mut arg = name.clone();
        arg.extend_from_slice(b": ");
        arg.extend_from_slice(value);
        cmd.opt("--header", &arg);
    }
    let mut pipe = None;
    match &p.body {
        BodyPlan::None => {}
        BodyPlan::Missing => notes.push("the body is not in the teapot line".to_owned()),
        BodyPlan::Bytes(bytes) => {
            if inline_body(bytes) {
                cmd.opt("--body", bytes);
            } else {
                // `--body -` reads standard input: any bytes go through it.
                cmd.flag("--body -");
                pipe = Some(printf_command(bytes));
            }
        }
    }
    if !cmd.opt("--session", session.as_bytes()) {
        return Err("the session name holds a NUL".to_owned());
    }
    let mut out = Vec::new();
    if let Some(pipe) = pipe {
        out.extend_from_slice(&pipe);
        out.extend_from_slice(b" | \\\n");
    }
    out.extend_from_slice(&cmd.finish());
    Ok((out, notes))
}

fn text_of(bytes: &[u8], notes: &mut Vec<String>, what: &str) -> String {
    std::str::from_utf8(bytes).map_or_else(
        |_| {
            notes.push(format!(
                "the {what} holds bytes that are not UTF-8: the text shows them as U+FFFD; `-o FILE` writes them exactly"
            ));
            String::from_utf8_lossy(bytes).into_owned()
        },
        ToOwned::to_owned,
    )
}

/// What printing made.
struct Lines {
    method: String,
    teapot: Vec<u8>,
    curl: Vec<u8>,
    notes: Vec<String>,
}

fn lines(l: &Loaded, session: &str) -> Result<Lines, CommandError> {
    let options = ExportOptions::for_format(Format::Curl);
    let item = ExportItem {
        flow: &l.flow,
        bodies: &l.bodies,
    };
    let rendered = export::render(Format::Curl, &[item], &options).map_err(|e| {
        CommandError::system("export-failed", e.to_string()).with_fix(
            teapot_api::registry::CommandLine::with_classed(
                "teapot flows show {}",
                &[(teapot_api::registry::ArgClass::Filter, &l.source.flow)],
            ),
        )
    })?;
    let prepared = prepare(&item, &options);
    let mut notes: Vec<String> = rendered.notes;
    let (teapot, more) = teapot_line(&prepared, session).map_err(|why| {
        CommandError::usage(
            reasons::NOT_SENDABLE,
            format!(
                "flow {} cannot be written as a request: {why}",
                l.source.flow
            ),
        )
        .with_fix(teapot_api::registry::CommandLine::with_classed(
            "teapot flows show {}",
            &[(teapot_api::registry::ArgClass::Filter, &l.source.flow)],
        ))
    })?;
    notes.extend(more);
    let method = prepared
        .method
        .as_deref()
        .map_or_else(String::new, |m| String::from_utf8_lossy(m).into_owned());
    Ok(Lines {
        method,
        teapot,
        curl: rendered.bytes,
        notes,
    })
}

/// The page: a comment that says what it is, the teapot line, the curl
/// command.
fn page(l: &Loaded, lines: &Lines, race: Option<&str>) -> Vec<u8> {
    let mut out = comment(&format!(
        "finding {} {}: the {} (flow {}), one stored request with any credentials from the recording left intact",
        l.row.id, l.row.check_id, l.source.kind, l.source.flow
    ));
    if let Some(race) = race {
        // bn-26qq: the race first; the request lines are one of its sends.
        out.extend_from_slice(&comment(
            "the race itself (the lines below are one of its requests):",
        ));
        out.extend_from_slice(race.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(&lines.teapot);
    out.push(b'\n');
    out.extend_from_slice(&lines.curl);
    out
}

fn output_path(ctx: &impl ProjectCtx, arg: &str) -> Result<std::path::PathBuf, CommandError> {
    let path = std::path::Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!(
                "`{}` is relative, and the engine runs in another directory",
                teapot_api::registry::clipped_for_record(arg, 256).escape_debug()
            ),
        )
        .with_fix("teapot findings repro --help"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

/// bn-26qq: a race finding's recorded `flows race` command, when it has one
/// (a finding recorded before it was stored has none: one request only).
fn race_line(l: &Loaded) -> Option<String> {
    if l.row.check_id != teapot_api::commands::flows_race::CHECK_ID {
        return None;
    }
    l.row
        .repro_note
        .as_ref()?
        .get("command")?
        .as_str()
        .map(ToOwned::to_owned)
}

/// The output without a verdict: the lines, the file if asked, the notice.
fn printed(
    ctx: &impl ProjectCtx,
    args: &FindingsReproArgs,
    l: &Loaded,
) -> Result<Reply<FindingReproduced>, CommandError> {
    let session = session_text(args, &l.row);
    let path = args
        .output
        .as_deref()
        .map(|p| output_path(ctx, p))
        .transpose()?;
    let made = lines(l, &session)?;
    let race = race_line(l);
    let bytes = page(l, &made, race.as_deref());
    let mut notes = made.notes.clone();
    let mut out = FindingReproduced {
        id: l.row.id,
        fingerprint: l.row.fingerprint.to_string(),
        check: l.row.check_id.clone(),
        state: l.row.state.as_str().to_owned(),
        source: l.source.kind.to_owned(),
        repro_state: l.row.repro_state.clone(),
        flow: l.source.flow.0,
        method: shown(&made.method),
        session,
        complete: true,
        race: race.clone(),
        teapot: text_of(&made.teapot, &mut notes, "teapot line"),
        curl: text_of(&made.curl, &mut notes, "curl command"),
        notes,
        path: None,
        mode: None,
        verify: None,
        text: String::new(),
    };
    if let Some(path) = path {
        write_private_file(&path, &bytes).map_err(|e| {
            CommandError::system(
                "repro-write-failed",
                format!("cannot write {}: {e}", path.display()),
            )
        })?;
        out.path = Some(path.display().to_string());
        out.mode = Some("0600".to_owned());
        // The credentials go to the file and nowhere else: not into this
        // reply, a log of it or a terminal.
        out.teapot.clear();
        out.race = None;
        out.curl.clear();
        out.text = String::from_utf8_lossy(&comment(&format!(
            "finding {}: the {} (flow {}) was written to {}, mode 0600, complete (not redacted)",
            l.row.id,
            l.source.kind,
            l.source.flow,
            path.display()
        )))
        .into_owned();
    } else {
        out.text = String::from_utf8_lossy(&bytes).into_owned();
    }
    let notice = Format::Curl
        .completeness_notice(false)
        .map_or("this reproduction is complete, not redacted", |n| {
            n.strip_prefix("note: ").unwrap_or(n)
        });
    let mut reply = Reply::new(out).advise(Advice::new(AdviceLevel::Warn, "not-redacted", notice));
    if l.row.check_id == teapot_api::commands::flows_race::CHECK_ID {
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "recorded-race-evidence",
                if race.is_some() {
                    "The teapot and curl lines show one request of the race; the race line runs the race again."
                } else {
                    "This artifact shows one request. See the finding for the recorded race evidence."
                },
            )
            .with_command(teapot_api::registry::CommandLine::with_classed("teapot findings show {}", &[(teapot_api::registry::ArgClass::Filter, &l.row.id)])),
        );
    } else if l.source.kind == "evidence" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "not-minimised",
            format!(
                "not minimised ({}); this is the evidence request, whole; `teapot flows minimise {}` finds the smallest one",
                l.row.repro_state, l.source.flow
            ),
        ));
    }
    if let Some(unmet) = l.source.unmet {
        reply = reply.advise(unmet_advice(&l.row, unmet));
    }
    for note in &made.notes {
        reply = reply.advise(Advice::new(AdviceLevel::Warn, "repro-note", note.clone()));
    }
    Ok(reply)
}

/// bn-2gvy: the warning of a finding whose condition no evidence flow met.
fn unmet_advice(row: &FindingRow, unmet: chooser::Unmet) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        verdicts::CONDITION_NOT_IN_EVIDENCE,
        format!(
            "finding {} records a verify condition and none of its {} evidence flow(s) is known to have recorded an answer that meets it{}: this is its first evidence flow, which did not show the condition, so `--verify` will not judge by it",
            row.id,
            unmet.flows,
            unmet.unknown()
        ),
    )
    .with_command(teapot_api::registry::CommandLine::with_ids("teapot findings show {}", &[&row.id]))
}

// ---- --verify -----------------------------------------------------------------

/// The decoded body of a stored or received response.
fn decoded(headers: &Headers, wire: &[u8]) -> Vec<u8> {
    match decode_body(headers, wire, &DecodeLimits::default()) {
        Ok(d) => d.data,
        Err(_) => wire.to_vec(),
    }
}

/// How the answer is judged.
enum Judge {
    /// The finding's recorded condition.
    Condition(Box<CompiledRule>),
    /// The reproduction's recorded answer.
    Baseline(Box<Baseline>, Option<u16>),
}

// bn-zjj3: reproductions made at scan end should record their condition as
// `detail.verify`, so that a retest can answer `fixed`. Without it the
// baseline judge can only answer `reproduces`, `changed` or `blocked`.
fn judge(ctx: &EngineCtx, l: &Loaded) -> Result<Judge, CommandError> {
    if let Some(text) = l.row.detail.get("verify").and_then(|v| v.as_str()) {
        return CompiledRule::parse(text)
            .map(|rule| Judge::Condition(Box::new(rule)))
            .map_err(|e| {
                CommandError::usage(
                    reasons::BAD_CONDITION,
                    format!(
                        "finding {} records a verify condition that does not parse: {e}",
                        l.row.id
                    ),
                )
                .with_fix(teapot_api::registry::CommandLine::with_classed(
                    "teapot findings show {}",
                    &[(teapot_api::registry::ArgClass::Filter, &l.row.id)],
                ))
            });
    }
    let no_reference = |why: &str| {
        CommandError::usage(
            reasons::NO_REFERENCE,
            format!(
                "finding {} records no verify condition and flow {} has no usable recorded answer to compare with: {why}",
                l.row.id, l.source.flow
            ),
        )
        .with_fix(teapot_api::registry::CommandLine::with_classed("teapot flows show {}", &[(teapot_api::registry::ArgClass::Filter, &l.source.flow)]))
    };
    let response = l
        .flow
        .response
        .as_ref()
        .ok_or_else(|| no_reference("it has no response"))?;
    let wire = l.bodies.response.as_ref().map(|b| b.bytes.as_slice());
    let body = wire.map_or_else(Vec::new, |w| decoded(&response.headers, w));
    let status = response.line.as_ref().map(|s| s.status);
    let sample = Sample::new(status, &response.headers, &body);
    let matcher = ctx.challenges.matcher();
    let baseline = Baseline::of_with(
        &[sample],
        &BaselineOptions {
            challenge: Some(&matcher),
        },
    )
    .map_err(|e| no_reference(&e.to_string()))?;
    Ok(Judge::Baseline(Box::new(baseline), status))
}

/// What one send gave, as far as judging needs it.
struct Answer {
    flow: Option<FlowId>,
    status: Option<u16>,
    headers: Headers,
    response: Option<teapot_core::flow::Response>,
    body: Vec<u8>,
    has_body: bool,
}

/// The verdict of an answer.
struct Verdict {
    word: &'static str,
    judged_by: &'static str,
    summary: String,
    blocked_by: Option<&'static str>,
}

const fn blocked(by: &'static str, why: String) -> Verdict {
    Verdict {
        word: verdicts::BLOCKED,
        judged_by: "none",
        summary: why,
        blocked_by: Some(by),
    }
}

fn judged(ctx: &EngineCtx, judge: &Judge, answer: &Answer) -> Verdict {
    match judge {
        Judge::Condition(rule) => {
            let holds = answer
                .response
                .as_ref()
                .is_some_and(|r| rule.matches(r, &answer.body, answer.has_body));
            Verdict {
                word: if holds {
                    verdicts::REPRODUCES
                } else {
                    verdicts::FIXED
                },
                judged_by: "condition",
                summary: if holds {
                    "the answer still matches the condition the finding recorded".to_owned()
                } else {
                    "the answer no longer matches the condition the finding recorded".to_owned()
                },
                blocked_by: None,
            }
        }
        Judge::Baseline(baseline, _) => {
            let sample = Sample::new(answer.status, &answer.headers, &answer.body);
            let matcher = ctx.challenges.matcher();
            let verdict = baseline.differs_with(
                &sample,
                &BaselineOptions {
                    challenge: Some(&matcher),
                },
            );
            if verdict.is_blocked() {
                return blocked(
                    "challenge",
                    "the answer is a challenge page, not the application's".to_owned(),
                );
            }
            let same = verdict.is_same();
            Verdict {
                // One sample cannot tell a fix from a page that varies by
                // itself, so a difference never says `fixed`.
                word: if same {
                    verdicts::REPRODUCES
                } else {
                    verdicts::CHANGED
                },
                judged_by: "baseline",
                summary: if same {
                    "the answer is the same as the reproduction's recorded answer".to_owned()
                } else {
                    format!(
                        "the finding has no recorded condition, and the answer differs from the recorded one in {} place(s): this retest is inconclusive and the finding is unchanged",
                        verdict.changes().len()
                    )
                },
                blocked_by: None,
            }
        }
    }
}

/// The request a replay of the flow sends. The store reader is closed
/// before the send's first await.
fn built_request(ctx: &EngineCtx, l: &Loaded) -> Result<Built, CommandError> {
    let reader = open_reader(ctx)?;
    build(
        &reader,
        l.source.flow,
        &l.flow,
        &teapot_api::commands::flows_replay::FlowsReplayArgs::default(),
    )
}

/// The one send. `Ok(Err(verdict))` is a blocked answer; `Err` is an error.
async fn send_once(
    ctx: &EngineCtx,
    args: &FindingsReproArgs,
    l: &Loaded,
    built: Built,
) -> Result<Result<Answer, Verdict>, CommandError> {
    let session = session_text(args, &l.row);
    let chosen = choose(ctx.sessions.sessions(), Some(&session), false)?;
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "findings repro has no runtime context")
    })?;
    let mut outgoing = ReplaySend::replay(built.message, built.destination, Some(l.source.flow));
    outgoing.origin = Origin::Replay;
    outgoing.kind = WorkKind::Send;
    LABEL.clone_into(&mut outgoing.label);
    outgoing.follow = 0;
    outgoing.keep_answer = true;
    outgoing.tags = vec![TAG.to_owned()];
    // A probe: a logged-out answer is reported, and no login, retry or pause
    // follows (one send, one unit).
    let options = SendOptions {
        probe: true,
        ..SendOptions::default()
    };
    let request = SessionRequest::new(outgoing, chosen.reference).with_options(options);
    // bn-e3up: `send` in its two halves, so a refusal of the first carries
    // the proof of what was written before it (`requests-sent`).
    let prepared = match Box::pin(ctx.sessions.prepare(&cx, request)).await {
        Ok(prepared) => prepared,
        Err(refused) => {
            if let Some(why) = refused.error.blocked() {
                return Ok(Err(blocked("challenge", why.describe())));
            }
            return Err(refused.command());
        }
    };
    let sent = match Box::pin(ctx.sessions.send_prepared(&cx, prepared)).await {
        Ok(sent) => sent,
        Err(error) => {
            if let Some(why) = error.blocked() {
                return Ok(Err(blocked("challenge", why.describe())));
            }
            return Err(CommandError::from(&error));
        }
    };
    // Return only once the new flow is readable.
    if sent.replayed.hops.iter().any(|h| h.flow.is_some()) {
        ctx.replay.committed().await;
    }
    if let Some(why) = sent.blocked() {
        return Ok(Err(blocked("challenge", why.describe())));
    }
    if sent.is_logged_out() {
        return Ok(Err(blocked(
            "logged-out",
            "the session was logged out: the answer says nothing about the finding".to_owned(),
        )));
    }
    let Some(hop) = sent.replayed.hops.into_iter().next() else {
        return Err(CommandError::system(
            reasons::OUTCOME_UNKNOWN,
            "no request was written",
        ));
    };
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            let subject = hop
                .flow
                .map_or_else(|| "the request".to_owned(), |f| format!("flow {f}"));
            return Err(CommandError::system(
                reasons::OUTCOME_UNKNOWN,
                format!(
                    "{} and no whole answer came; it is not sent again",
                    crate::replay::physical_emission_description(
                        &subject,
                        hop.sent_bytes,
                        hop.sent_bytes_known,
                    )
                ),
            ));
        }
        Outcome::Stopped { interruption } => {
            return Err(CommandError::new(
                teapot_api::registry::ErrorClass::Refused,
                interruption.reason.as_str(),
                format!("a stop cut the send in flight: {}", hop.outcome),
            ));
        }
    }
    let answer = hop.answer.map(|a| *a);
    let response = answer.as_ref().and_then(|a| a.response.clone());
    let headers = response
        .as_ref()
        .map_or_else(Headers::default, |r| r.headers.clone());
    let wire = answer.and_then(|a| a.response_body);
    let has_body = wire.is_some();
    let body = wire.map_or_else(Vec::new, |w| decoded(&headers, &w));
    Ok(Ok(Answer {
        flow: hop.flow,
        status: hop.status,
        headers,
        response,
        body,
        has_body,
    }))
}

/// Stores the verdict and the state it leaves the finding in.
async fn record(
    ctx: &EngineCtx,
    row: &FindingRow,
    word: &'static str,
    at: OffsetDateTime,
) -> Result<&'static str, CommandError> {
    let id = row.id;
    let before = row.state;
    let after = match (word, before) {
        (verdicts::FIXED, FindingState::Open) => FindingState::Fixed,
        (verdicts::REPRODUCES, FindingState::Fixed) => FindingState::Open,
        _ => before,
    };
    ctx.write(move |conn| {
        store::set_verify(conn, id, word, at).map_err(|e| {
            CommandError::system("store-error", e.to_string()).with_fix("teapot projects verify")
        })?;
        let changed = match word {
            verdicts::FIXED => store::set_fixed(conn, id, true),
            verdicts::REPRODUCES => store::set_fixed(conn, id, false),
            _ => Ok(false),
        };
        changed
            .map(|changed| (after.as_str(), changed))
            .map_err(|e| {
                CommandError::system("store-error", e.to_string())
                    .with_fix("teapot projects verify")
            })
    })
    .await
}

async fn verify(
    ctx: &EngineCtx,
    args: &FindingsReproArgs,
    l: &Loaded,
) -> Result<ReproVerified, CommandError> {
    if let Some(unmet) = l.source.unmet {
        // bn-2gvy: replaying a flow that never showed the condition cannot
        // say `fixed`. Nothing is sent and the state does not change.
        let word = verdicts::CONDITION_NOT_IN_EVIDENCE;
        // bn-31z5n, th-3muvqv: where an answer had not ended, or its body
        // was lost, that is no verdict to keep.
        let state_after = if unmet.open + unmet.lost > 0 {
            l.row.state.as_str()
        } else {
            record(ctx, &l.row, word, ctx.clock.now_utc()).await?
        };
        return Ok(ReproVerified {
            verdict: word.to_owned(),
            judged_by: "condition".to_owned(),
            summary: format!(
                "none of the finding's {} evidence flow(s) is known to have recorded an answer that meets the condition it recorded, so no request is known to show it: nothing was sent and the finding is unchanged{}",
                unmet.flows,
                unmet.unknown()
            ),
            flow: None,
            status: None,
            reference_status: None,
            state_before: l.row.state.as_str().to_owned(),
            state_after: state_after.to_owned(),
            blocked_by: None,
        });
    }
    let judge = judge(ctx, l)?;
    let reference_status = match &judge {
        Judge::Baseline(_, status) => *status,
        Judge::Condition(_) => None,
    };
    let built = built_request(ctx, l)?;
    let (verdict, flow, status) = match send_once(ctx, args, l, built).await? {
        Ok(answer) => (judged(ctx, &judge, &answer), answer.flow, answer.status),
        Err(blocked) => (blocked, None, None),
    };
    let state_after = record(ctx, &l.row, verdict.word, ctx.clock.now_utc()).await?;
    Ok(ReproVerified {
        verdict: verdict.word.to_owned(),
        judged_by: verdict.judged_by.to_owned(),
        summary: verdict.summary,
        flow: flow.map(|f| f.0),
        status,
        reference_status,
        state_before: l.row.state.as_str().to_owned(),
        state_after: state_after.to_owned(),
        blocked_by: verdict.blocked_by.map(str::to_owned),
    })
}

fn verified_reply(
    mut reply: Reply<FindingReproduced>,
    done: ReproVerified,
) -> Reply<FindingReproduced> {
    let line = format!(
        "verify: {} ({}; status {}{})",
        done.verdict,
        done.summary,
        done.status
            .map_or_else(|| "none".to_owned(), |s| s.to_string()),
        done.flow
            .map_or_else(String::new, |f| format!(", flow {f}")),
    );
    reply
        .value
        .text
        .push_str(&String::from_utf8_lossy(&comment(&line)));
    let level = if matches!(
        done.verdict.as_str(),
        verdicts::BLOCKED | verdicts::CONDITION_NOT_IN_EVIDENCE
    ) {
        AdviceLevel::Warn
    } else {
        AdviceLevel::Info
    };
    let id = reply.value.id;
    reply = reply.advise(Advice::new(level, "verified", line));
    if done.state_before != done.state_after {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "finding-state",
            format!(
                "finding {id} is now {} (it was {})",
                done.state_after, done.state_before
            ),
        ));
    }
    if done.verdict == verdicts::CHANGED {
        // The diff shows what changed; `findings fix` closes the finding
        // by hand with a reason (bn-1nu2), and the line runs as printed.
        let mut look = Advice::new(
            AdviceLevel::Warn,
            "inconclusive",
            format!(
                "finding {id} was not marked fixed. Look at what changed with the command here; if you judge it fixed, close it with the `fix` line (change its reason to yours)"
            ),
        );
        if let Some(new) = done.flow {
            look = look.with_command(teapot_api::registry::CommandLine::with_classed(
                "teapot flows diff {} {}",
                &[
                    (teapot_api::registry::ArgClass::Filter, &reply.value.flow),
                    (teapot_api::registry::ArgClass::Filter, &new),
                ],
            ));
        }
        reply = reply.advise(look);
        reply = reply.advise(
            Advice::new(
                AdviceLevel::Info,
                "fix",
                format!("mark finding {id} fixed by hand, with your reason"),
            )
            .with_command(teapot_api::registry::CommandLine::with_ids(
                "teapot findings fix {} --reason 'judged fixed after reading the diff'",
                &[&id],
            )),
        );
    }
    reply.value.verify = Some(done);
    reply
}

async fn repro(
    ctx: &EngineCtx,
    args: FindingsReproArgs,
) -> Result<Reply<FindingReproduced>, CommandError> {
    let loaded = load(ctx, &args)?;
    let mut reply = printed(ctx, &args, &loaded)?;
    let id = loaded.row.id;
    if args.verify {
        let done = verify(ctx, &args, &loaded).await?;
        let notes = crate::replay::body_note(&loaded.flow);
        reply = crate::replay::noted(verified_reply(reply, done), notes.as_slice());
        return Ok(reply.next(teapot_api::registry::CommandLine::with_ids(
            "teapot findings show {}",
            &[&id],
        )));
    }
    Ok(reply.next(teapot_api::registry::CommandLine::with_ids(
        "teapot findings repro {} --verify",
        &[&id],
    )))
}

fn offline_repro(
    ctx: &Offline,
    args: &FindingsReproArgs,
) -> Result<Reply<FindingReproduced>, CommandError> {
    if args.verify {
        return Err(CommandError::system(
            reasons::NEEDS_ENGINE,
            "findings repro --verify sends a request, and no engine runs for this project",
        )
        .with_fix("teapot proxy start"));
    }
    let loaded = load(ctx, args)?;
    let id = loaded.row.id;
    Ok(
        printed(ctx, args, &loaded)?.next(teapot_api::registry::CommandLine::with_ids(
            "teapot findings repro {} --verify",
            &[&id],
        )),
    )
}

fn will_do(ctx: &impl ProjectCtx, args: &FindingsReproArgs) -> Option<String> {
    let (row, source) = finding_row(ctx, args).ok()?;
    let reader = open_reader(ctx).ok()?;
    let flow = reader.get(source.flow).ok()??;
    let method = flow
        .request
        .method()
        .map(|m| shown(&String::from_utf8_lossy(m)))?;
    Some(format!(
        "findings repro --verify sends finding {}'s {} request (flow {}) to {} once: a method other than GET or HEAD repeats its action on the target",
        row.id,
        method,
        source.flow,
        shown(&row.endpoint.host),
    ))
}

impl Handler<Offline> for FindingsRepro {
    fn run(
        ctx: &Offline,
        args: FindingsReproArgs,
    ) -> impl Future<Output = Result<Reply<FindingReproduced>, CommandError>> + Send {
        ready(offline_repro(ctx, &args))
    }

    fn confirm_detail(ctx: &Offline, args: &FindingsReproArgs) -> Option<String> {
        will_do(ctx, args)
    }

    fn confirm_level(
        ctx: &Offline,
        args: &FindingsReproArgs,
        declared: Destructive,
    ) -> Destructive {
        level(ctx, args, declared)
    }
}

impl Handler<EngineCtx> for FindingsRepro {
    fn run(
        ctx: &EngineCtx,
        args: FindingsReproArgs,
    ) -> impl Future<Output = Result<Reply<FindingReproduced>, CommandError>> + Send {
        repro(ctx, args)
    }

    fn confirm_detail(ctx: &EngineCtx, args: &FindingsReproArgs) -> Option<String> {
        will_do(ctx, args)
    }

    fn confirm_level(
        ctx: &EngineCtx,
        args: &FindingsReproArgs,
        declared: Destructive,
    ) -> Destructive {
        level(ctx, args, declared)
    }
}

#[cfg(test)]
mod tests {
    use super::{authority, inline_body};

    #[test]
    fn a_body_goes_inline_only_when_requests_send_would_read_it_as_text() {
        assert!(inline_body(b"id=1&q=a b"));
        assert!(inline_body(b""));
        assert!(inline_body(b"line one\nline two"));
        // `@FILE` and `-` are read as a file and as standard input.
        assert!(!inline_body(b"@/etc/passwd"));
        assert!(!inline_body(b"-"));
        // Control bytes and NUL cannot sit in an argument.
        assert!(!inline_body(b"a\x00b"));
        assert!(!inline_body(b"a\x1bb"));
        assert!(!inline_body(&[0xff, 0xfe]));
    }

    #[test]
    fn the_authority_of_a_url_is_what_a_host_header_repeats() {
        assert_eq!(authority(b"http://127.0.0.1:8080/a?b=c"), b"127.0.0.1:8080");
        assert_eq!(authority(b"https://example.test"), b"example.test");
        assert_eq!(authority(b"https://example.test?x=1"), b"example.test");
        assert_eq!(authority(b"/relative"), b"");
    }
}
