//! `oob status|mint|poll|show|export` handlers (bn-a4rr, plan 9.12,
//! notes/oob-layout.md section 5). Types: `teapot_api::commands::oob`.
//!
//! `status`, `mint` and `poll` reach the server, through the one client
//! in [`crate::oob`], and so run only in an engine: offline, `status`
//! says so and the mutating two are refused by the CLI before they get
//! here. `show` and `export` read the project store alone.
//!
//! # The project binding
//!
//! `mint` records each label in the project with the server and pin it came
//! from. `poll` copies an interaction only when its label is one of this
//! project's on that server ([`teapot_store::oob::insert_interaction`]
//! refuses any other), so a client shared by two projects still shows each
//! only its own. `show` and `export` read only what `poll` copied.
//!
//! # Bytes
//!
//! Each new interaction's raw bytes are fetched on their own, and kept only
//! when their SHA-256 matches the server's header and its listing, and
//! their length the listing's. A second poll finds the id stored and
//! fetches nothing; a stored id whose digest differs is refused, never
//! overwritten. `export` checks the digest again before it writes.
//!
//! Owner: bn-a4rr.

use std::collections::{BTreeSet, HashSet};
use std::future::{Future, ready};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};
use teapot_api::commands::oob::{
    OobCheck, OobDnsQuestion, OobExport, OobExportArgs, OobExported, OobInteraction, OobLabel,
    OobListener, OobMint, OobMintArgs, OobPoll, OobPollArgs, OobPolled, OobShow, OobShowArgs,
    OobShown, OobStatus, OobStatusReport,
};
use teapot_api::registry::{
    Advice, AdviceLevel, ArgClass, CommandError, CommandLine, Handler, NoArgs, Reply,
};
use teapot_oob::wire;
use teapot_store::annotate::Connection;
use teapot_store::budget::GcError;
use teapot_store::oob::{self as store, DnsRow, Filter, InteractionRow, LabelRow, OobStoreError};
use teapot_store::selector::Selector;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Offline;
use super::findings::reader;
use super::flows::{open_reader, selector_error, written};
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;
use crate::oob::{Api, Failure, MAX_ANSWER, PAGE};
use crate::text::display_safe;

/// Most interactions a reply lists.
const MAX_LISTED: usize = 1000;
/// Most pages one poll reads (100 each).
const MAX_PAGES: usize = 1000;

pub(crate) fn store_error(e: &OobStoreError) -> CommandError {
    match e {
        OobStoreError::Changed(id) => CommandError::system(
            "oob-interaction-changed",
            format!(
                "the server lists interaction {id} with other bytes than the project holds; nothing was overwritten"
            ),
        ),
        other => CommandError::system("store-error", other.to_string()),
    }
}

fn cx() -> Result<asupersync::Cx, CommandError> {
    super::writer::current_cx()
}

/// Runs `job` on the store writer in `cx`, in one transaction (bn-283t: a
/// scan job's context or the command's).
pub(crate) async fn write_in<R: Send + 'static>(
    cx: &asupersync::Cx,
    ctx: &EngineCtx,
    job: impl FnOnce(&Connection) -> Result<R, CommandError> + Send + 'static,
) -> Result<R, CommandError> {
    crate::capture::writer_wait(
        cx,
        ctx.capture.run_on_writer_async(move |conn, _, _, _| {
            let result = conn
                .transaction()
                .map_err(|e| CommandError::system("store-error", e.to_string()))
                .and_then(|tx| {
                    let out = job(&tx)?;
                    tx.commit()
                        .map_err(|e| CommandError::system("store-error", e.to_string()))?;
                    Ok(out)
                });
            teapot_store::writer::WriterJobOutcome::no_flow_change(result)
        }),
    )
    .await
    .map_err(|e| match e {
        GcError::WriterGone => CommandError::system(
            "capture-not-running",
            "the store writer is not running, so the engine cannot record out-of-band data",
        )
        .with_fix("teapot proxy capture resume"),
        GcError::Busy | GcError::Timeout => CommandError::system(
            "writer-busy",
            "the store writer did not take the change in time; try again",
        ),
        GcError::Blob(e) => CommandError::system("store-error", e.to_string()),
    })?
}

pub(crate) fn nanos(at: OffsetDateTime) -> i64 {
    i64::try_from(at.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

pub(crate) fn api_error(answer: &crate::oob::Answer, what: &str) -> CommandError {
    if answer.status == wire::STORE_FULL_STATUS {
        return CommandError::system(
            "oob-store-full",
            format!(
                "the out-of-band server's store is full, so it {what}; nothing was written. Its operator can raise --max-store"
            ),
        )
        .with_fix("teapot oob status");
    }
    let code = answer.error_code();
    CommandError::system(
        "oob-api-error",
        format!(
            "the out-of-band server answered {} ({}) when it {what}",
            answer.status,
            if code.is_empty() {
                "no error code"
            } else {
                &code
            }
        ),
    )
    .with_fix("teapot oob status")
}

fn label_view(row: &LabelRow) -> OobLabel {
    OobLabel {
        label: row.label.clone(),
        callback_http: row.callback_http.clone(),
        callback_host: row.callback_host.clone(),
        callback_https: row.callback_https.clone(),
        callback_dns: row.callback_dns.clone(),
        purpose: row.purpose.clone(),
        job: row.job,
        check: row.check.clone(),
        flow: row.flow,
        point: row.point.clone(),
        server: row.server.clone(),
        minted_at: row.minted_at.clone(),
    }
}

fn interaction_view(row: &InteractionRow, new: bool) -> OobInteraction {
    OobInteraction {
        id: row.id.clone(),
        label: row.label.clone(),
        received_at: row.received_at.clone(),
        protocol: row.protocol.clone(),
        source: row.source.clone(),
        local: row.local.clone(),
        method: row.method.clone(),
        target: row.target.clone(),
        host: row.host.clone(),
        head: STANDARD.encode(&row.head),
        head_truncated: row.head_truncated,
        body: STANDARD.encode(&row.body),
        body_truncated: row.body_truncated,
        raw_len: row.raw_len,
        raw_sha256: row.raw_sha256.clone(),
        source_verified: row.source_verified,
        sni: row.sni.clone(),
        dns: row.dns.as_ref().map(|d| OobDnsQuestion {
            name: d.name.clone(),
            qtype: d.qtype,
            type_name: d.type_name.clone(),
            qclass: d.qclass,
            transport: d.transport.clone(),
        }),
        note: row.note.clone(),
        no_request: row.no_request,
        request_unmatched: row.request_unmatched,
        cut: row.cut.clone(),
        new,
    }
}

// ---- status ---------------------------------------------------------------------

fn check(name: &str, state: &str, detail: impl Into<String>) -> OobCheck {
    OobCheck {
        check: name.to_owned(),
        state: state.to_owned(),
        detail: detail.into(),
        fix: None,
    }
}

fn failed(f: &Failure) -> OobCheck {
    OobCheck {
        check: f.check.to_owned(),
        state: "failed".to_owned(),
        detail: f.error.message().to_owned(),
        fix: f.error.fix_line(),
    }
}

const ORDER: [&str; 7] = [
    "config",
    "resolve",
    "connect",
    "pin",
    "credential",
    "listener",
    "delegation",
];

/// The report with `f` failed and every later check skipped.
fn ended(mut report: OobStatusReport, f: &Failure) -> Reply<OobStatusReport> {
    let at = ORDER.iter().position(|c| *c == f.check).unwrap_or(0);
    // Checks a call passes before the one that failed.
    for passed in ORDER.iter().take(at).skip(report.checks.len()) {
        report
            .checks
            .push(check(passed, "ok", "passed on the way to the next check"));
    }
    report.checks.push(failed(f));
    for later in ORDER.iter().skip(at + 1) {
        report
            .checks
            .push(check(later, "skipped", "an earlier check failed"));
    }
    let reason = match f.check {
        "config" => "oob-config-failed",
        "resolve" => "oob-resolve-failed",
        "connect" => "oob-connect-failed",
        "pin" => "oob-pin-failed",
        "credential" => "oob-credential-failed",
        _ => "oob-check-failed",
    };
    let mut reply = Reply::new(report).fail_gate(reason, f.error.message().to_owned());
    if let Some(fix) = f.error.fix_line() {
        reply = reply.next(fix);
    }
    reply
}

fn counts(ctx: &EngineCtx, origin: &str, pin: &str) -> (u64, u64) {
    let Ok(conn) = reader(ctx) else {
        return (0, 0);
    };
    let labels = store::labels_on(&conn, origin, pin).unwrap_or_default();
    let on = Some((origin.to_owned(), pin.to_owned()));
    let filter = Filter {
        on,
        ..Filter::default()
    };
    let interactions = store::interactions(&conn, &filter, 0).map_or(0, |(_, n)| n);
    (labels.len() as u64, interactions)
}

async fn status(ctx: &EngineCtx) -> Result<Reply<OobStatusReport>, CommandError> {
    let mut report = OobStatusReport {
        server: None,
        pin: None,
        client: None,
        addresses: Vec::new(),
        connected: None,
        checks: Vec::new(),
        listeners: Vec::new(),
        public_http: None,
        warnings: Vec::new(),
        server_time: None,
        labels: 0,
        interactions: 0,
        undecided: 0,
    };
    let binding = match crate::oob::binding(&ctx.project) {
        Ok(b) => b,
        Err(f) => return Ok(ended(report, &f)),
    };
    report.server = Some(binding.origin.clone());
    report.pin = Some(binding.pin_text());
    report.client = Some(binding.secret_ref());
    (report.labels, report.interactions) = counts(ctx, &binding.origin, &binding.pin_text());
    // bn-76hd: the blind checks' interactions no collection has judged
    // (pending ones among them).
    report.undecided = reader(ctx)
        .ok()
        .and_then(|conn| store::undecided(&conn, &binding.origin, &binding.pin_text()).ok())
        .unwrap_or(0);
    let api = match Api::prepare_with(ctx, binding) {
        Ok(api) => api,
        // The pass refuses: every command refuses, `status` too.
        Err(f) if f.check == "policy" => return Err(f.error),
        Err(f) => return Ok(ended(report, &f)),
    };
    report.addresses = api.resolved.addrs.iter().map(ToString::to_string).collect();
    report.checks.push(check(
        "config",
        "ok",
        format!(
            "oob.server {}, oob.pin set, the client secret is in {} and goes only to its origins",
            api.binding.origin,
            api.binding.secret_ref()
        ),
    ));
    report.checks.push(check(
        "resolve",
        "ok",
        format!(
            "{} resolved to {}; the pass allows {}",
            api.binding.server.host,
            report.addresses.join(", "),
            crate::oob::admitted(ctx, &api.resolved)
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ));
    let cx = cx()?;
    let (answer, addr) = match api.call(&cx, "GET", wire::HEALTH, b"", MAX_ANSWER).await {
        Ok(found) => found,
        // The pass refuses: every command refuses, `status` too.
        Err(f) if f.check == "policy" => return Err(f.error),
        Err(f) => return Ok(ended(report, &f)),
    };
    report.connected = Some(addr.to_string());
    report
        .checks
        .push(check("connect", "ok", format!("connected to {addr}")));
    report.checks.push(check(
        "pin",
        "ok",
        format!("the certificate is {}", api.binding.pin_text()),
    ));
    if answer.status != 200 {
        let f = Failure {
            check: "credential",
            error: api_error(&answer, "was asked for its health"),
        };
        return Ok(ended(report, &f));
    }
    report.checks.push(check(
        "credential",
        "ok",
        "the server accepted the client secret",
    ));
    Ok(listener(report, &answer.body))
}

/// The `listener` check, from the health answer `body`.
fn listener(mut report: OobStatusReport, body: &[u8]) -> Reply<OobStatusReport> {
    let Ok(health) = serde_json::from_slice::<wire::Health>(body) else {
        let f = Failure {
            check: "listener",
            error: CommandError::system(
                "oob-api-error",
                "the server's health answer does not read; is it teapot oob serve of this version?",
            ),
        };
        return ended(report, &f);
    };
    let safe = |s: &str| display_safe(s).into_owned();
    report.listeners = health
        .listeners
        .iter()
        .map(|l| OobListener {
            role: safe(&l.role),
            addr: safe(&l.addr),
            class: safe(&l.class),
            bound: l.bound,
        })
        .collect();
    report.public_http = Some(safe(&health.public_http));
    report.warnings = health.warnings.iter().map(|w| safe(w)).collect();
    report.server_time = Some(safe(&health.server_time));
    let http = report.listeners.iter().find(|l| l.role == "http").cloned();
    match http {
        Some(l) if l.bound => {
            report.checks.push(check(
                "listener",
                "ok",
                format!(
                    "the interaction listener is bound on {} ({}); callbacks go to {}/<label>/",
                    l.addr,
                    l.class,
                    report.public_http.as_deref().unwrap_or_default()
                ),
            ));
        }
        _ => {
            let f = Failure {
                check: "listener",
                error: CommandError::system(
                    "oob-listener-down",
                    "the server reports its interaction listener is not bound, so no callback can arrive; restart `teapot oob serve` on its host",
                ),
            };
            return ended(report, &f);
        }
    }
    let (delegation, advice) = delegation_check(health.dns.as_ref());
    report.checks.push(delegation);
    let mut reply = Reply::new(report);
    for w in reply.value.warnings.clone() {
        reply = reply.advise(Advice::new(AdviceLevel::Warn, "oob-server-warning", w));
    }
    if let Some(advice) = advice {
        reply = reply.advise(advice);
    }
    reply.next("teapot oob mint --purpose ssrf --json")
}

/// The NS names shown in the `delegation` check: at most this many.
const MAX_SHOWN_NAMES: usize = 16;

/// The `delegation` check, from the `dns` section of the server's health
/// (bn-bze7), and the advice it gives.
///
/// A server with no DNS listener has no delegation: `not-applicable`, not a
/// failure. A domain that is not delegated to the server, or whose NS
/// records the server could not resolve, is a `warn` with the server's
/// problem and fix: DNS callbacks will not arrive, HTTP ones still do.
fn delegation_check(dns: Option<&wire::DnsHealth>) -> (OobCheck, Option<Advice>) {
    // The server's text, as data: escaped and bounded.
    let safe = |s: &str| teapot_core::redact::cut_for_message(&display_safe(s), 512);
    let Some(dns) = dns else {
        return (
            check(
                "delegation",
                "not-applicable",
                "the server has no DNS listener (no --domain), so there is no delegation to check",
            ),
            None,
        );
    };
    let domain = safe(&dns.domain);
    if dns.addr.is_none() {
        return (
            check(
                "delegation",
                "not-applicable",
                format!(
                    "the server serves {domain} but has no DNS listener (--dns), so there is no delegation to check"
                ),
            ),
            None,
        );
    }
    let warn = |reason: &'static str, detail: String| {
        let advice = Advice::new(AdviceLevel::Warn, reason, detail.clone());
        (check("delegation", "warn", detail), Some(advice))
    };
    let Some(d) = &dns.delegation else {
        return warn(
            "oob-delegation-unknown",
            format!(
                "the server has a DNS listener for {domain} but reports no delegation result; DNS callbacks may not arrive"
            ),
        );
    };
    let mut found: Vec<String> = d
        .found
        .iter()
        .take(MAX_SHOWN_NAMES)
        .map(|n| safe(n))
        .collect();
    if d.found.len() > MAX_SHOWN_NAMES {
        found.push(format!("and {} more", d.found.len() - MAX_SHOWN_NAMES));
    }
    let found = if found.is_empty() {
        "no NS records".to_owned()
    } else {
        found.join(", ")
    };
    let problem = d.problem.as_deref().map_or_default(safe);
    let fix = d
        .fix
        .as_deref()
        .map_or_default(|f| format!("; the server's fix: {}", safe(f)));
    let at = safe(&d.checked_at);
    match d.status.as_str() {
        wire::DELEGATED => (
            check(
                "delegation",
                "ok",
                format!(
                    "{domain} is delegated to this server: its NS records are {found} (checked {at})"
                ),
            ),
            None,
        ),
        wire::NOT_DELEGATED => warn(
            "oob-not-delegated",
            format!(
                "{domain} is not delegated to this server, so DNS callbacks will not arrive (HTTP ones still do): the resolver found {found}; {problem}{fix} (checked {at})"
            ),
        ),
        wire::UNRESOLVABLE => warn(
            "oob-delegation-unresolvable",
            format!(
                "the server could not resolve the NS records of {domain}, so DNS callbacks may not arrive: {problem}{fix} (checked {at})"
            ),
        ),
        other => warn(
            "oob-delegation-unknown",
            format!(
                "the server reports a delegation status this teapot does not know ({}) for {domain}",
                safe(other)
            ),
        ),
    }
}

// ---- mint -----------------------------------------------------------------------

fn check_mint(args: &OobMintArgs) -> Result<(), CommandError> {
    let bad = |m: &str| CommandError::usage("invalid-arguments", m.to_owned());
    if let Some(p) = &args.purpose
        && (p.len() > wire::MAX_PURPOSE || p.chars().any(char::is_control))
    {
        return Err(bad(
            "--purpose is at most 128 bytes, with no control character",
        ));
    }
    if let Some(c) = &args.check
        && (c.is_empty() || c.len() > 128 || c.chars().any(char::is_control))
    {
        return Err(bad("--check is a check ID, 1 to 128 characters"));
    }
    if let Some(p) = &args.point
        && (p.is_empty() || p.len() > 256 || p.chars().any(char::is_control))
    {
        return Err(bad("--point is a point ID, 1 to 256 characters"));
    }
    if args.job == Some(0) {
        return Err(bad("--job is a positive number"));
    }
    Ok(())
}

/// The flow `--flow` names (an ID, `@last`, `@-n`), resolved as every
/// flow argument is.
async fn mint_flow(ctx: &EngineCtx, text: &str) -> Result<u64, CommandError> {
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let selector: Selector = text.parse().map_err(|e| selector_error(&e, "show"))?;
    let id = written
        .resolve(&reader, selector)
        .map_err(|e| selector_error(&e, "show"))?;
    Ok(id.0)
}

/// bn-283t: what a label is minted for, as [`mint_label`] records it.
pub(crate) struct LabelAsk {
    pub purpose: Option<String>,
    pub job: Option<u64>,
    pub check: Option<String>,
    pub flow: Option<u64>,
    pub point: Option<String>,
    /// A blind check's finding to record on a match (`LabelRow::blind`);
    /// such a label needs the server to say where the mint came from.
    pub blind: Option<String>,
}

/// bn-283t: the server's callback names of a label: each display-safe,
/// bounded, and carrying the label; any other is refused.
fn callback_names(
    urls: &wire::CallbackUrls,
    label: &str,
) -> Result<wire::CallbackUrls, CommandError> {
    let bad = |what: &str| {
        CommandError::system(
            "oob-api-error",
            format!("the server's {what} does not carry the label as a callback name does"),
        )
    };
    let http = &urls.http;
    if http.len() > 2048 || !http.starts_with("http://") || !http.contains(label) {
        return Err(bad("callback URL"));
    }
    let named =
        |v: &Option<String>, prefix: &str, what: &str| -> Result<Option<String>, CommandError> {
            match v {
                None => Ok(None),
                Some(v)
                    if v.len() <= 2048
                        && v.starts_with(prefix)
                        && v.contains(label)
                        && v.bytes().all(|b| b.is_ascii_graphic()) =>
                {
                    Ok(Some(v.clone()))
                }
                Some(_) => Err(bad(what)),
            }
        };
    Ok(wire::CallbackUrls {
        http: display_safe(http).into_owned(),
        host: named(&urls.host, "http://", "host URL")?,
        https: named(&urls.https, "https://", "HTTPS URL")?,
        dns: named(&urls.dns, label, "DNS name")?,
    })
}

/// Mints one label through `api` and records it in the project: `teapot oob
/// mint`'s path, which a blind check's `ctx:oob` takes too (bn-283t).
/// Returns the row and the callback names.
///
/// # Errors
///
/// The binding's refusals, the server's answer, `oob-no-egress` for a
/// blind label whose mint answer does not say where the call came from,
/// the store.
pub(crate) async fn mint_label(
    cx: &asupersync::Cx,
    api: &Api<'_>,
    ask: LabelAsk,
) -> Result<(LabelRow, wire::CallbackUrls), CommandError> {
    let ctx = api.ctx();
    let body = serde_json::to_vec(&wire::MintRequest {
        purpose: ask.purpose.clone(),
    })
    .map_err(|e| CommandError::system("internal", e.to_string()))?;
    let (answer, _) = api
        .call(cx, "POST", wire::LABELS, &body, MAX_ANSWER)
        .await?;
    if answer.status != 201 {
        return Err(api_error(&answer, "was asked for a label"));
    }
    let minted: wire::Minted = serde_json::from_slice(&answer.body).map_err(|_| {
        CommandError::system("oob-api-error", "the server's mint answer does not read")
    })?;
    let label = teapot_oob::label::Label::parse(minted.label.as_bytes())
        .map(|l| l.to_string())
        .filter(|l| *l == minted.label)
        .ok_or_else(|| {
            CommandError::system(
                "oob-api-error",
                "the server minted a label that is not 26 base32 characters",
            )
        })?;
    let urls = callback_names(&minted.urls, &label)?;
    // bn-283t: the caller's address, as an IP only; a blind label without
    // one is refused (an interaction from teapot's own egress could not be
    // told from the target's).
    let egress = minted
        .client_address
        .as_deref()
        .and_then(|a| a.parse::<std::net::IpAddr>().ok())
        .map(|ip| ip.to_canonical().to_string());
    let time = |text: Option<&str>| {
        text.and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
            .map(nanos)
    };
    let server_ns = time(Some(&minted.created_at));
    // bn-9ys7f: the server's times of the request's arrival and of its
    // answer, which narrow the clock bounds (`oob_blind`, "Clock").
    let arrived_ns = time(minted.received_at.as_deref());
    let replied_ns = time(minted.answered_at.as_deref());
    if ask.blind.is_some()
        && (egress.is_none() || server_ns.is_none() || arrived_ns.is_none() || replied_ns.is_none())
    {
        return Err(CommandError::system(
            crate::oob_blind::NO_EGRESS,
            "the out-of-band server's mint answer does not say which address the request came from, or when it arrived and was answered: a callback from teapot's own address could not be told from the target's, or placed after a send, so no blind check runs. Run a teapot oob serve of this version",
        )
        .with_fix("teapot oob status"));
    }
    if let (Some(arrived), Some(server), Some(replied)) = (arrived_ns, server_ns, replied_ns)
        && !crate::oob_blind::mint_times_fit(
            answer.written_ns,
            arrived,
            server,
            replied,
            answer.read_ns,
        )
    {
        return Err(CommandError::system(
            "oob-api-error",
            "the out-of-band server's mint times do not fit the mint: it says it arrived after it minted or answered, or took longer than the round trip, so its clock cannot be bounded",
        ));
    }
    let row = LabelRow {
        label: label.clone(),
        server: api.binding.origin.clone(),
        pin: api.binding.pin_text(),
        purpose: ask.purpose,
        job: ask.job,
        check: ask.check,
        flow: ask.flow,
        point: ask.point,
        callback_http: urls.http.clone(),
        callback_host: urls.host.clone(),
        callback_https: urls.https.clone(),
        callback_dns: urls.dns.clone(),
        minted_at: display_safe(&minted.created_at).chars().take(64).collect(),
        created_at: nanos(ctx.clock.now_utc()),
        egress,
        asked_ns: Some(answer.written_ns),
        server_ns,
        arrived_ns,
        replied_ns,
        answered_ns: Some(answer.read_ns),
        blind: ask.blind,
    };
    let stored = row.clone();
    write_in(cx, ctx, move |tx| {
        store::insert_label(tx, &stored).map_err(|e| store_error(&e))
    })
    .await?;
    Ok((row, urls))
}

async fn mint(ctx: &EngineCtx, args: OobMintArgs) -> Result<Reply<OobLabel>, CommandError> {
    check_mint(&args)?;
    let flow = match args.flow.as_deref() {
        Some(text) => Some(mint_flow(ctx, text).await?),
        None => None,
    };
    let api = Api::prepare(ctx)?;
    let cx = cx()?;
    let (row, _) = mint_label(
        &cx,
        &api,
        LabelAsk {
            purpose: args.purpose,
            job: args.job,
            check: args.check,
            flow,
            point: args.point,
            blind: None,
        },
    )
    .await?;
    let view = label_view(&row);
    Ok(Reply::new(view).next(CommandLine::with_classed(
        "teapot oob poll --label {} --json",
        &[(ArgClass::Kept, &row.label)],
    )))
}

// ---- poll -----------------------------------------------------------------------

fn time_arg(name: &str, text: Option<&str>) -> Result<Option<OffsetDateTime>, CommandError> {
    text.map(|t| {
        OffsetDateTime::parse(t, &Rfc3339).map_err(|_| {
            CommandError::usage(
                "invalid-arguments",
                format!("--{name} is an RFC 3339 time, such as 2026-12-15T10:00:00Z"),
            )
        })
    })
    .transpose()
}

fn query(
    label: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    after: Option<&str>,
) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in [
        ("label", label),
        ("since", since),
        ("until", until),
        ("after", after),
    ] {
        if let Some(v) = v {
            q.append_pair(k, v);
        }
    }
    q.append_pair("limit", &crate::oob::PAGE.to_string());
    format!("{}?{}", wire::INTERACTIONS, q.finish())
}

/// One listed interaction, its raw bytes fetched and checked.
async fn fetched(
    api: &Api<'_>,
    cx: &asupersync::Cx,
    listed: &wire::Interaction,
    id: &str,
    now: i64,
) -> Result<InteractionRow, CommandError> {
    let mismatch = || {
        CommandError::system(
            "oob-digest-mismatch",
            format!(
                "the raw bytes of interaction {id} do not match the server's digest or length; nothing was kept"
            ),
        )
        .with_fix("teapot oob status")
    };
    // `check_listed` bounded `raw_len` by the wire's MAX_RAW: a `200` is
    // read up to it and refused past it, before anything is kept. Any other
    // status is read under the client's error bound and mapped as every
    // call's is (a `401` is oob-credential-refused).
    let cap = usize::try_from(listed.raw_len).unwrap_or(usize::MAX);
    let (answer, _) = api
        .call(
            cx,
            "GET",
            &format!("{}/{id}/raw", wire::INTERACTIONS),
            b"",
            cap,
        )
        .await?;
    if answer.status != 200 {
        return Err(api_error(&answer, "was asked for raw bytes"));
    }
    let digest = teapot_oob::hex(&Sha256::digest(&answer.body));
    if answer.header(wire::RAW_SHA256_HEADER) != Some(digest.as_str())
        || listed.raw_sha256 != digest
        || listed.raw_len != answer.body.len() as u64
    {
        return Err(mismatch());
    }
    let decode = |text: &str, max: usize| {
        let bytes = STANDARD.decode(text).map_err(|_| {
            CommandError::system(
                "oob-api-error",
                "the server listed a head or body that is not base64",
            )
        })?;
        if bytes.len() > max {
            return Err(too_large(
                id,
                "its head or body is longer than the server keeps",
            ));
        }
        Ok(bytes)
    };
    let received = OffsetDateTime::parse(&listed.received_at, &Rfc3339).map_err(|_| {
        CommandError::system(
            "oob-api-error",
            "the server listed a time that is not RFC 3339",
        )
    })?;
    // bn-bpe4 (review th-zpzef8): `check_listed` refused a short field
    // past its column's bound, so each is kept whole, never cut.
    let whole = |s: &str| display_safe(s).into_owned();
    Ok(InteractionRow {
        id: id.to_owned(),
        label: listed.label.clone(),
        received_at: whole(&listed.received_at),
        received_ns: nanos(received),
        protocol: whole(&listed.protocol),
        source: whole(&listed.source),
        local: whole(&listed.local),
        method: listed_text(&listed.method),
        target: listed_text(&listed.target),
        host: listed.host.as_deref().map(listed_text),
        head: decode(&listed.head, wire::MAX_HEAD)?,
        head_truncated: listed.head_truncated,
        body: decode(&listed.body, wire::MAX_BODY)?,
        body_truncated: listed.body_truncated,
        raw_len: answer.body.len() as u64,
        raw: answer.body,
        raw_sha256: digest,
        polled_at: now,
        sni: listed.sni.clone(),
        dns: listed.dns.as_ref().map(|d| DnsRow {
            name: d.name.clone(),
            qtype: d.qtype,
            type_name: d.type_name.clone(),
            qclass: d.qclass,
            transport: d.transport.clone(),
        }),
        note: listed.note.as_deref().map(listed_text),
        no_request: listed.no_request,
        request_unmatched: listed.request_unmatched,
        source_verified: listed.source_verified,
        cut: listed.cut.clone(),
    })
}

/// bn-gg3q: a listed text field as the project keeps it. The server
/// writes a target's bytes through `wire::escaped`, printable ASCII only,
/// with its own `\\` for a backslash; that text is kept as it is, so it is
/// not escaped twice. Anything else (an older server's text, or a server
/// that does not escape) is made safe with [`display_safe`].
fn listed_text(text: &str) -> String {
    if text.bytes().all(|b| matches!(b, b' '..=b'~')) {
        text.to_owned()
    } else {
        display_safe(text).into_owned()
    }
}

/// What one poll copied and found.
#[derive(Default)]
struct Tally {
    listed: u64,
    copied: u64,
    held: u64,
    foreign: u64,
    changed: u64,
    changed_ids: Vec<String>,
    new_ids: HashSet<String>,
    pages_cut: bool,
}

impl Tally {
    fn changed(&mut self, id: String) {
        self.changed += 1;
        if self.changed_ids.len() < MAX_CHANGED_IDS {
            self.changed_ids.push(id);
        }
    }
}

/// Most changed ids a poll lists (all are counted).
const MAX_CHANGED_IDS: usize = 32;

/// Most bytes (raw, head and body) of fetched interactions one poll keeps
/// before it writes them.
///
/// A batch is written once it reaches this, so a poll never holds more
/// than this and one interaction (at most `2 * wire::MAX_RAW`) besides the
/// page it is reading.
pub const POLL_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Fetched rows waiting to be written, and their bytes.
#[derive(Default)]
struct Batch {
    rows: Vec<InteractionRow>,
    bytes: usize,
}

impl Batch {
    /// Adds `row`; true when the batch is due to be written.
    fn push(&mut self, row: InteractionRow) -> bool {
        self.bytes += row.raw.len() + row.head.len() + row.body.len();
        self.rows.push(row);
        self.bytes >= POLL_BATCH_BYTES
    }

    fn take(&mut self) -> Vec<InteractionRow> {
        self.bytes = 0;
        std::mem::take(&mut self.rows)
    }
}

/// `oob-interaction-too-large`: what the server listed for `id` is past a
/// bound of the wire; nothing of the page past it is fetched.
fn too_large(id: &str, why: &str) -> CommandError {
    CommandError::system(
        "oob-interaction-too-large",
        format!(
            "the server listed interaction {id} past what an interaction server keeps: {why}; nothing more was fetched"
        ),
    )
    .with_fix("teapot oob status")
}

/// Every size the server controls in one listed interaction, bounded by
/// the wire's limits before anything is fetched or kept.
fn check_listed(listed: &wire::Interaction, id: &str) -> Result<(), CommandError> {
    let raw_max = wire::MAX_RAW as u64;
    if listed.raw_len > raw_max {
        return Err(too_large(
            id,
            &format!("{} raw bytes, past {raw_max}", listed.raw_len),
        ));
    }
    if listed.head.len() > wire::base64_len(wire::MAX_HEAD)
        || listed.body.len() > wire::base64_len(wire::MAX_BODY)
    {
        return Err(too_large(
            id,
            "its head or body is longer than the server keeps",
        ));
    }
    let line =
        listed.method.len() + listed.target.len() + listed.host.as_ref().map_or(0, String::len);
    let short = [
        &listed.received_at,
        &listed.protocol,
        &listed.source,
        &listed.local,
        &listed.raw_sha256,
    ];
    // bn-gg3q: the wire's bounds, the ones the server writes within
    // (`wire::escaped`), so a row it wrote is never refused here.
    if line > wire::MAX_REQUEST_TEXT || short.iter().any(|f| f.len() > wire::MAX_SHORT_TEXT) {
        return Err(too_large(id, "a field is longer than the server writes"));
    }
    // bn-bpe4 (review th-zpzef8): the short fields as the project keeps
    // them (`oob_interactions`' checks: a time and a source or local
    // address at most 64 characters, a protocol at most 16). A longer one
    // is refused here, never cut: a finding's detail scrubs what it keeps
    // whole, so nothing may be cut before it is read.
    let kept = [
        (&listed.received_at, 64),
        (&listed.protocol, 16),
        (&listed.source, 64),
        (&listed.local, 64),
    ];
    if kept
        .iter()
        .any(|(f, n)| display_safe(f).chars().count() > *n)
    {
        return Err(too_large(
            id,
            "a time, protocol or address is longer than the project keeps",
        ));
    }
    // bn-gg3q: the fields past the HTTP request, as the server writes
    // them (and as `oob_interactions`' checks take them). A value outside
    // these is refused before anything is fetched: none is cut or guessed.
    let bad = |what: &str| {
        CommandError::system(
            "oob-api-error",
            format!("the server listed interaction {id} with {what}; nothing more was fetched"),
        )
        .with_fix("teapot oob status")
    };
    if let Some(sni) = &listed.sni
        && (sni.is_empty()
            || sni.len() > wire::MAX_SNI_TEXT
            || !sni.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(bad("a TLS server name that is no host name"));
    }
    if let Some(dns) = &listed.dns
        && (dns.name.is_empty()
            || dns.name.len() > wire::MAX_DNS_NAME_TEXT
            || !dns.name.bytes().all(|b| b.is_ascii_graphic())
            || dns.type_name.is_empty()
            || dns.type_name.len() > 16
            || !dns.type_name.bytes().all(|b| b.is_ascii_alphanumeric())
            || !matches!(dns.transport.as_str(), "udp" | "tcp"))
    {
        return Err(bad("a DNS question the server does not write"));
    }
    if listed
        .note
        .as_ref()
        .is_some_and(|n| n.is_empty() || n.len() > wire::MAX_NOTE_TEXT)
    {
        return Err(too_large(
            id,
            "its note is empty or longer than the server writes",
        ));
    }
    let mut seen = HashSet::new();
    if listed
        .cut
        .iter()
        .any(|c| !wire::CUT_FIELDS.contains(&c.as_str()) || !seen.insert(c.as_str()))
    {
        return Err(bad("a cut field the server does not write"));
    }
    Ok(())
}

/// Writes `batch` in one transaction, counting into `tally`. A row the
/// project holds by now under another label or digest (a race with
/// another poll) is counted as changed, never written over.
async fn write_batch(
    cx: &asupersync::Cx,
    ctx: &EngineCtx,
    batch: &mut Batch,
    tally: &mut Tally,
) -> Result<(), CommandError> {
    let rows = batch.take();
    if rows.is_empty() {
        return Ok(());
    }
    let (new, held, changed) = write_in(cx, ctx, move |tx| {
        let mut new = Vec::new();
        let mut held = 0_u64;
        let mut changed = Vec::new();
        for row in &rows {
            match store::insert_interaction(tx, row) {
                Ok(true) => new.push(row.id.clone()),
                Ok(false) => held += 1,
                Err(OobStoreError::Changed(id)) => changed.push(id),
                Err(e) => return Err(store_error(&e)),
            }
        }
        Ok((new, held, changed))
    })
    .await?;
    tally.copied += new.len() as u64;
    tally.held += held;
    tally.new_ids.extend(new);
    for id in changed {
        tally.changed(id);
    }
    Ok(())
}

/// The `--label` argument, in canonical form: one of `ours` or a refusal.
fn poll_label(ours: &BTreeSet<String>, text: Option<&str>) -> Result<Option<String>, CommandError> {
    let Some(text) = text else {
        return Ok(None);
    };
    match teapot_oob::label::Label::parse(text.as_bytes()).map(|l| l.to_string()) {
        Some(l) if ours.contains(&l) => Ok(Some(l)),
        _ => Err(CommandError::usage(
            "oob-unknown-label",
            "--label is not a label this project minted on this server",
        )
        .with_fix("teapot oob mint --purpose ssrf --json")),
    }
}

/// What one poll asks the server for.
struct Asked<'a> {
    ours: &'a BTreeSet<String>,
    label: Option<&'a str>,
    since: Option<&'a str>,
    until: Option<&'a str>,
}

/// Pages through the client's interactions and copies the ones this project
/// does not hold yet, counting into `tally`.
async fn collect(
    cx: &asupersync::Cx,
    api: &Api<'_>,
    asked: &Asked<'_>,
    tally: &mut Tally,
) -> Result<(), CommandError> {
    let ctx = api.ctx();
    let mut after: Option<String> = None;
    for page_no in 0.. {
        if page_no == MAX_PAGES {
            tally.pages_cut = true;
            break;
        }
        let target = query(asked.label, asked.since, asked.until, after.as_deref());
        let (answer, _) = api.call(cx, "GET", &target, b"", MAX_ANSWER).await?;
        if answer.status == 404 && asked.label.is_some() {
            return Err(CommandError::system(
                "oob-label-not-found",
                "the server does not know this label for this client: it was minted with another client secret",
            )
            .with_fix("teapot oob status"));
        }
        if answer.status != 200 {
            return Err(api_error(&answer, "was asked for interactions"));
        }
        let page: wire::Page = serde_json::from_slice(&answer.body).map_err(|_| {
            CommandError::system(
                "oob-api-error",
                "the server's interaction page does not read",
            )
        })?;
        drop(answer);
        // The page was asked for with `limit=PAGE`: a longer one refuses
        // at once, before anything of it is fetched or kept.
        if page.interactions.len() > PAGE {
            return Err(CommandError::system(
                "oob-page-too-long",
                format!(
                    "the server listed {} interactions in a page asked for {PAGE}; nothing of the page was fetched",
                    page.interactions.len()
                ),
            )
            .with_fix("teapot oob status"));
        }
        let now = nanos(ctx.clock.now_utc());
        // Which listed interactions to fetch, by index into the page.
        let mut wanted = Vec::new();
        {
            let conn = reader(ctx)?;
            for (at, listed) in page.interactions.iter().enumerate() {
                if !asked.ours.contains(&listed.label) {
                    tally.foreign += 1;
                    continue;
                }
                let Some(id) = teapot_oob::ulid::Ulid::parse(&listed.id).map(|u| u.to_string())
                else {
                    return Err(CommandError::system(
                        "oob-api-error",
                        "the server listed an id that is not a ULID",
                    ));
                };
                check_listed(listed, &id)?;
                tally.listed += 1;
                match store::held_interaction(&conn, &id).map_err(|e| store_error(&e))? {
                    Some(held)
                        if held.matches(&listed.label, &listed.raw_sha256, listed.raw_len) =>
                    {
                        tally.held += 1;
                    }
                    // Held under another label, digest or length: changed
                    // evidence, counted, never fetched or written over.
                    Some(_) => tally.changed(id),
                    None => wanted.push((at, id)),
                }
            }
        }
        let mut batch = Batch::default();
        for (at, id) in wanted {
            let row = fetched(api, cx, &page.interactions[at], &id, now).await?;
            if batch.push(row) {
                write_batch(cx, ctx, &mut batch, tally).await?;
            }
        }
        write_batch(cx, ctx, &mut batch, tally).await?;
        match page.next_after {
            Some(next) if !page.interactions.is_empty() => after = Some(next),
            _ => break,
        }
    }
    Ok(())
}

/// bn-283t: copies the new interactions of every label this project
/// minted on `api`'s server (a scan's end, before it judges its labels).
/// Returns how many it copied and whether it read every page.
///
/// # Errors
///
/// As `teapot oob poll`.
pub(crate) async fn collect_ours(
    cx: &asupersync::Cx,
    api: &Api<'_>,
) -> Result<(u64, bool), CommandError> {
    let ours: BTreeSet<String> = {
        let conn = reader(api.ctx())?;
        store::labels_on(&conn, &api.binding.origin, &api.binding.pin_text())
            .map_err(|e| store_error(&e))?
            .into_iter()
            .map(|l| l.label)
            .collect()
    };
    let mut tally = Tally::default();
    if !ours.is_empty() {
        let asked = Asked {
            ours: &ours,
            label: None,
            since: None,
            until: None,
        };
        collect(cx, api, &asked, &mut tally).await?;
    }
    Ok((tally.copied, !tally.pages_cut))
}

/// The poll's advice: nothing to collect, a shared client, a cut.
fn poll_advice(mut reply: Reply<OobPolled>, none: bool, tally: &Tally) -> Reply<OobPolled> {
    let matched = reply.value.matched;
    if none {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-labels",
            "this project has minted no label on this server, so there is nothing to collect",
        ));
    }
    if tally.foreign > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "oob-shared-client",
            format!(
                "{} interactions belong to labels this project did not mint: the client secret is shared with another project. They were not copied; give each project its own client",
                tally.foreign
            ),
        ));
    }
    if tally.pages_cut {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "oob-poll-cut",
            "this poll read 1000 pages and stopped; poll again to collect the rest",
        ));
    }
    if matched > MAX_LISTED as u64 {
        let new = reply.value.interactions.iter().filter(|i| i.new).count();
        let hidden = match tally.new_ids.len().saturating_sub(new) {
            0 => String::new(),
            n => format!(", without {n} that this poll copied"),
        };
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "oob-listed-cut",
            format!("{matched} interactions match; the oldest 1000 are listed{hidden}. Narrow with --label, --since or --until"),
        ));
    }
    reply
}

async fn poll(ctx: &EngineCtx, args: OobPollArgs) -> Result<Reply<OobPolled>, CommandError> {
    let since = time_arg("since", args.since.as_deref())?;
    let until = time_arg("until", args.until.as_deref())?;
    let binding = crate::oob::binding(&ctx.project)?;
    let ours: BTreeSet<String> = {
        let conn = reader(ctx)?;
        store::labels_on(&conn, &binding.origin, &binding.pin_text())
            .map_err(|e| store_error(&e))?
            .into_iter()
            .map(|l| l.label)
            .collect()
    };
    let label = poll_label(&ours, args.label.as_deref())?;
    // Times as the server reads them: UTC, RFC 3339.
    let as_text = |t: Option<OffsetDateTime>| {
        t.and_then(|t| t.to_offset(time::UtcOffset::UTC).format(&Rfc3339).ok())
    };
    let (since_text, until_text) = (as_text(since), as_text(until));
    // The pass is checked even with nothing to collect: under a pass that
    // does not allow the server, every command that reaches it refuses.
    let (origin, pin) = (binding.origin.clone(), binding.pin_text());
    let api = Api::prepare_with(ctx, binding)?;
    let mut tally = Tally::default();
    let cx = cx()?;
    // bn-76hd: a poll that lists every interaction decides the blind
    // points whose window has closed (`crate::oob_blind`, "Deciding"). The
    // listing time is taken before the listing starts; the server's storage
    // delay is read only when a blind point waits for its decision, so a
    // poll with no blind point to decide never needs it.
    let whole_listing = label.is_none() && since.is_none() && until.is_none();
    let listed_ns = nanos(ctx.clock.now_utc());
    if !ours.is_empty() {
        let asked = Asked {
            ours: &ours,
            label: label.as_deref(),
            since: since_text.as_deref(),
            until: until_text.as_deref(),
        };
        collect(&cx, &api, &asked, &mut tally).await?;
    }
    let waiting = whole_listing
        && !ours.is_empty()
        && !tally.pages_cut
        && store::undecided(&reader(ctx)?, &origin, &pin).map_err(|e| store_error(&e))? > 0;
    let decide = if waiting {
        Some(crate::oob_blind::Decide {
            listed_ns,
            delay_ns: crate::oob_blind::storage_delay(&cx, &api).await?,
        })
    } else {
        None
    };
    // bn-283t: the blind checks' labels of scans that ended, judged once
    // each; a match is that check's finding, marked late.
    let blind =
        crate::oob_blind::settle(&cx, &api, teapot_store::oob::Jobs::Ended, true, decide).await?;
    let conn = reader(ctx)?;
    // Only this server's labels: another server's are not this poll's, and must not
    // take a place in the limit (bn-2hja8).
    let filter = Filter {
        on: Some((origin, pin)),
        label,
        since_ns: since.map(nanos),
        until_ns: until.map(nanos),
        ids: None,
    };
    let (rows, matched) =
        store::interactions(&conn, &filter, MAX_LISTED).map_err(|e| store_error(&e))?;
    let interactions: Vec<OobInteraction> = rows
        .iter()
        .map(|r| interaction_view(r, tally.new_ids.contains(&r.id)))
        .collect();
    let mut reply = Reply::new(OobPolled {
        listed: tally.listed,
        copied: tally.copied,
        held: tally.held,
        changed: tally.changed,
        changed_ids: tally.changed_ids.clone(),
        foreign: tally.foreign,
        matched,
        interactions,
        // bn-25qzi: a poll that judged nothing new can still mark a finding
        // doubtful (a control judged by a process that stopped first).
        blind: (blind.judged > 0 || blind.pending > 0 || blind.doubted > 0).then(|| blind.clone()),
    });
    reply = poll_advice(reply, ours.is_empty(), &tally);
    // bn-76hd: a target sharing teapot's egress, a path that fetches all.
    for note in crate::oob_blind::advice(&blind) {
        reply = reply.advise(note);
    }
    if tally.changed > 0 {
        // Evidence the project holds is listed differently now: the poll
        // copied what it could and fails its gate, so it cannot pass as
        // a clean collection.
        reply = reply.fail_gate(
            "oob-interaction-changed",
            format!(
                "the server listed {} interactions this project holds under another label, digest or length (first: {}); the stored rows were kept as they are",
                tally.changed,
                tally.changed_ids.join(", ")
            ),
        );
    }
    let first = reply.value.interactions.first().map(|i| i.id.clone());
    Ok(match first {
        Some(id) => reply.next(CommandLine::with_classed(
            "teapot oob show {} --json",
            &[(ArgClass::Kept, &id)],
        )),
        None => reply,
    })
}

// ---- show and export --------------------------------------------------------------

fn interaction_id(text: &str) -> Result<String, CommandError> {
    teapot_oob::ulid::Ulid::parse(text)
        .map(|u| u.to_string())
        .ok_or_else(no_such_interaction)
}

fn no_such_interaction() -> CommandError {
    CommandError::usage(
        "no-such-interaction",
        "this project holds no such interaction; `teapot oob poll` copies them and lists their ids",
    )
    .with_fix("teapot oob poll")
}

fn show(ctx: &impl ProjectCtx, args: &OobShowArgs) -> Result<Reply<OobShown>, CommandError> {
    let id = interaction_id(&args.id)?;
    let conn = reader(ctx)?;
    let row = store::interaction(&conn, &id)
        .map_err(|e| store_error(&e))?
        .ok_or_else(no_such_interaction)?;
    let label = store::label(&conn, &row.label)
        .map_err(|e| store_error(&e))?
        .ok_or_else(no_such_interaction)?;
    Ok(Reply::new(OobShown {
        interaction: interaction_view(&row, false),
        label: label_view(&label),
    })
    .next(CommandLine::with_classed(
        "teapot oob export {} --output request.bin",
        &[(ArgClass::Kept, &id)],
    )))
}

fn export(ctx: &impl ProjectCtx, args: &OobExportArgs) -> Result<Reply<OobExported>, CommandError> {
    let id = interaction_id(&args.id)?;
    let conn = reader(ctx)?;
    let row = store::interaction(&conn, &id)
        .map_err(|e| store_error(&e))?
        .ok_or_else(no_such_interaction)?;
    drop(conn);
    let digest = teapot_oob::hex(&Sha256::digest(&row.raw));
    if digest != row.raw_sha256 {
        return Err(CommandError::system(
            "oob-digest-mismatch",
            format!("the stored bytes of interaction {id} no longer match their digest; nothing was written"),
        )
        .with_fix("teapot projects verify"));
    }
    let mut exported = OobExported {
        id,
        path: None,
        bytes: row.raw.len() as u64,
        sha256: digest,
        raw: None,
    };
    match args.output.as_deref() {
        Some(output) => {
            let path = output_path(ctx, output)?;
            teapot_store::export::write_private_file(&path, &row.raw).map_err(|e| {
                CommandError::system(
                    "export-write-failed",
                    format!("cannot write {}: {e}", path.display()),
                )
            })?;
            exported.path = Some(path.display().to_string());
        }
        None => exported.raw = Some(STANDARD.encode(&row.raw)),
    }
    Ok(Reply::new(exported))
}

fn output_path(ctx: &impl ProjectCtx, arg: &str) -> Result<std::path::PathBuf, CommandError> {
    let path = Path::new(arg);
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    if !ctx.relative_paths_ok() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            "--output is relative, and the engine runs in another directory",
        )
        .with_fix("teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --output /tmp/request.bin"));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", e.to_string()))?;
    Ok(cwd.join(path))
}

// ---- handlers ---------------------------------------------------------------------

impl Handler<EngineCtx> for OobStatus {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<OobStatusReport>, CommandError>> + Send {
        status(ctx)
    }
}

impl Handler<EngineCtx> for OobMint {
    fn run(
        ctx: &EngineCtx,
        args: OobMintArgs,
    ) -> impl Future<Output = Result<Reply<OobLabel>, CommandError>> + Send {
        mint(ctx, args)
    }
}

impl Handler<EngineCtx> for OobPoll {
    fn run(
        ctx: &EngineCtx,
        args: OobPollArgs,
    ) -> impl Future<Output = Result<Reply<OobPolled>, CommandError>> + Send {
        poll(ctx, args)
    }
}

macro_rules! read_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for OobShow {
            fn run(
                ctx: &$ctx,
                args: OobShowArgs,
            ) -> impl Future<Output = Result<Reply<OobShown>, CommandError>> + Send {
                ready(show(ctx, &args))
            }
        }

        impl Handler<$ctx> for OobExport {
            fn run(
                ctx: &$ctx,
                args: OobExportArgs,
            ) -> impl Future<Output = Result<Reply<OobExported>, CommandError>> + Send {
                ready(export(ctx, &args))
            }
        }
    };
}

read_handlers!(EngineCtx);
read_handlers!(Offline);

#[cfg(test)]
mod tests {
    use super::*;

    fn row(raw: usize) -> InteractionRow {
        InteractionRow {
            id: "01JFZ0000000000000000000A1".to_owned(),
            label: "a".repeat(26),
            received_at: String::new(),
            received_ns: 0,
            protocol: "http".to_owned(),
            source: String::new(),
            local: String::new(),
            method: "GET".to_owned(),
            target: "/".to_owned(),
            host: None,
            head: vec![0; 16],
            head_truncated: false,
            body: Vec::new(),
            body_truncated: false,
            raw: vec![0; raw],
            raw_len: raw as u64,
            raw_sha256: String::new(),
            polled_at: 0,
            sni: None,
            dns: None,
            note: None,
            no_request: false,
            request_unmatched: false,
            source_verified: Some(true),
            cut: Vec::new(),
        }
    }

    /// bn-a4rr review th-1brlmp: a batch is due once it holds the budget,
    /// so what a poll keeps before a write is at most the budget and one
    /// interaction.
    #[test]
    fn a_batch_is_written_once_it_holds_the_budget() {
        let mut batch = Batch::default();
        let one = wire::MAX_RAW;
        let per_row = one + 16;
        let mut writes = 0;
        for _ in 0..200 {
            let due = batch.push(row(one));
            // Never more than the budget and the one row that reached it.
            assert!(batch.bytes < POLL_BATCH_BYTES + per_row, "{}", batch.bytes);
            assert_eq!(due, batch.bytes >= POLL_BATCH_BYTES);
            if due {
                assert_eq!(batch.rows.len(), POLL_BATCH_BYTES.div_ceil(per_row));
                assert_eq!(batch.take().len(), POLL_BATCH_BYTES.div_ceil(per_row));
                assert_eq!((batch.bytes, batch.rows.len()), (0, 0));
                writes += 1;
            }
        }
        assert_eq!(writes, 200 / POLL_BATCH_BYTES.div_ceil(per_row));
    }

    fn listed() -> wire::Interaction {
        wire::Interaction {
            id: "01JFZ0000000000000000000A1".to_owned(),
            label: "a".repeat(26),
            received_at: "2026-12-15T10:00:00Z".to_owned(),
            protocol: "http".to_owned(),
            source: "127.0.0.2:1".to_owned(),
            local: "127.0.0.1:2".to_owned(),
            method: "GET".to_owned(),
            target: "/".to_owned(),
            host: None,
            head: String::new(),
            head_truncated: false,
            body: String::new(),
            body_truncated: false,
            raw_len: 10,
            raw_sha256: "0".repeat(64),
            sni: None,
            dns: None,
            note: None,
            no_request: false,
            request_unmatched: false,
            source_verified: Some(true),
            cut: Vec::new(),
        }
    }

    /// Every size the server controls is bounded by the wire's limits.
    #[test]
    fn a_listed_interaction_past_the_wire_limits_is_refused() {
        let id = "01JFZ0000000000000000000A1";
        assert!(check_listed(&listed(), id).is_ok());
        let mut at_most = listed();
        at_most.raw_len = wire::MAX_RAW as u64;
        at_most.head = "A".repeat(wire::base64_len(wire::MAX_HEAD));
        at_most.body = "A".repeat(wire::base64_len(wire::MAX_BODY));
        assert!(check_listed(&at_most, id).is_ok());
        // bn-bpe4 (review th-zpzef8): a short field at its column's bound
        // is kept whole; the longest real source, an IPv6 one, fits.
        let mut at_bound = listed();
        at_bound.source = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535".to_owned();
        at_bound.local = "a".repeat(64);
        at_bound.protocol = "a".repeat(16);
        assert!(check_listed(&at_bound, id).is_ok());
        let past: [fn(&mut wire::Interaction); 9] = [
            |l| l.raw_len = wire::MAX_RAW as u64 + 1,
            |l| l.head = "A".repeat(wire::base64_len(wire::MAX_HEAD) + 4),
            |l| l.body = "A".repeat(wire::base64_len(wire::MAX_BODY) + 4),
            |l| l.target = "a".repeat(wire::MAX_HEAD + 1),
            |l| l.source = "a".repeat(257),
            // bn-bpe4: past the column, refused, never cut.
            |l| l.source = "a".repeat(65),
            |l| l.local = "a".repeat(65),
            |l| l.protocol = "a".repeat(17),
            |l| l.received_at = "a".repeat(65),
        ];
        for change in past {
            let mut l = listed();
            change(&mut l);
            let err = check_listed(&l, id).expect_err("past a bound");
            assert_eq!(err.reason(), "oob-interaction-too-large");
        }
        // bn-gg3q: the fields past the request, at their bounds and past.
        let dns = || wire::DnsQuestion {
            name: format!("{}.oob.test", "a".repeat(26)),
            qtype: 1,
            type_name: "A".to_owned(),
            qclass: 1,
            transport: "udp".to_owned(),
        };
        let mut fields = listed();
        fields.sni = Some("a".repeat(253));
        fields.dns = Some(dns());
        fields.note = Some("n".repeat(1024));
        assert!(check_listed(&fields, id).is_ok());
        let refused: [fn(&mut wire::Interaction); 7] = [
            |l| l.sni = Some("a".repeat(254)),
            |l| l.sni = Some("a b".to_owned()),
            |l| l.sni = Some(String::new()),
            |l| {
                if let Some(d) = l.dns.as_mut() {
                    d.transport = "quic".to_owned();
                }
            },
            |l| {
                if let Some(d) = l.dns.as_mut() {
                    d.name = "a".repeat(1025);
                }
            },
            |l| {
                if let Some(d) = l.dns.as_mut() {
                    d.type_name = "A\x1b".to_owned();
                }
            },
            |l| l.note = Some("n".repeat(1025)),
        ];
        for (n, change) in refused.into_iter().enumerate() {
            let mut l = listed();
            l.dns = Some(dns());
            change(&mut l);
            assert!(check_listed(&l, id).is_err(), "case {n}");
        }
    }

    /// bn-gg3q, review th-3hyrce: a page of rows at every bound fits the
    /// longest answer the client reads.
    #[test]
    fn a_page_of_rows_at_every_bound_fits_the_answer_bound() {
        const {
            assert!(
                crate::oob::PAGE * wire::MAX_INTERACTION_JSON + 64 * 1024 <= crate::oob::MAX_ANSWER
            );
        };
    }

    /// One row in a real server store, listed by its `page`: what the
    /// client is given.
    fn served_row(
        method: &[u8],
        target: &[u8],
        host: Option<&[u8]>,
        note: Option<String>,
        unmatched: bool,
    ) -> wire::Interaction {
        served_row_sni(method, target, host, note, unmatched, None)
    }

    /// `served_row` with the SNI to keep (`None`: a name under the label).
    fn served_row_sni(
        method: &[u8],
        target: &[u8],
        host: Option<&[u8]>,
        note: Option<String>,
        unmatched: bool,
        sni: Option<String>,
    ) -> wire::Interaction {
        use teapot_oob::store::{Bounds, Minted, Protocol, Query, Record, Store};
        let dir = tempfile::tempdir().expect("tempdir");
        let now = time::OffsetDateTime::from_unix_timestamp(1_765_800_000).expect("an instant");
        let mut store = Store::open(&dir.path().join("oob"), true).expect("store");
        store.add_client("p", now).expect("client");
        let Minted::Label(label) = store.mint(1, None, now, u64::MAX).expect("mint") else {
            panic!("store full");
        };
        let head = [method, target, host.unwrap_or_default()].concat();
        let body = vec![0xff; wire::MAX_BODY];
        let record = Record {
            label,
            received_at: now,
            source: "127.0.0.2:1".parse().expect("addr"),
            local: "127.0.0.1:2".parse().expect("addr"),
            method: method.to_vec(),
            target: target.to_vec(),
            host: host.map(<[u8]>::to_vec),
            raw: [head.as_slice(), body.as_slice()].concat(),
            head,
            head_truncated: true,
            body,
            body_truncated: true,
            protocol: Protocol::Https,
            sni: Some(sni.unwrap_or_else(|| format!("{label}.oob.test"))),
            dns: None,
            note,
            request_unmatched: unmatched,
            no_request: false,
        };
        let bounds = Bounds {
            per_label: u64::MAX,
            cap: u64::MAX,
        };
        store.record(&record, bounds).expect("record");
        let page = store
            .page(
                1,
                &Query {
                    limit: 10,
                    ..Query::default()
                },
            )
            .expect("page");
        page.interactions.into_iter().next().expect("one row")
    }

    /// The row the server writes passes the client's own check, and its
    /// JSON is within `wire::MAX_INTERACTION_JSON`.
    fn within_the_client_bounds(listed: &wire::Interaction) {
        check_listed(listed, &listed.id).expect("the client takes what the server wrote");
        let json = serde_json::to_vec(listed).expect("json");
        assert!(json.len() <= wire::MAX_INTERACTION_JSON, "{}", json.len());
    }

    /// bn-2rpqp: an empty note is kept by the server as no note, so the
    /// row passes the client's check (it refuses an empty one).
    #[test]
    fn an_empty_note_is_listed_as_no_note() {
        let listed = served_row(b"GET", b"/", None, Some(String::new()), false);
        assert_eq!(listed.note, None);
        within_the_client_bounds(&listed);
        let mut bad = listed;
        bad.note = Some(String::new());
        let err = check_listed(&bad, &bad.id).expect_err("an empty note is refused");
        assert!(format!("{err:?}").contains("empty"), "{err:?}");
    }

    /// bn-2rpqp: the same for an empty SNI.
    #[test]
    fn an_empty_sni_is_listed_as_no_sni() {
        let listed = served_row_sni(b"GET", b"/", None, None, false, Some(String::new()));
        assert_eq!(listed.sni, None);
        within_the_client_bounds(&listed);
    }

    /// The reviewer's case: 11,000 bytes of 0xFF in the `Host` of an
    /// unmatched request after a labelled SNI. Before, the row listed the
    /// `Host` with each byte as U+FFFD (three bytes), past the client's
    /// bound, and every poll stopped at it.
    #[test]
    fn an_unmatched_host_of_0xff_is_listed_cut_within_the_client_bounds() {
        let listed = served_row(b"", b"", Some(&[0xff; 11_000]), None, true);
        assert_eq!(listed.cut, ["host"]);
        assert_eq!(
            listed.host.as_ref().map(String::len),
            Some(wire::MAX_HOST_TEXT)
        );
        within_the_client_bounds(&listed);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 48,
            ..proptest::prelude::ProptestConfig::default()
        })]

        /// Any request head within the raw limit, of any bytes, split into
        /// a method, a target and a `Host` anywhere: the listed row passes
        /// the client's check and is within the JSON bound.
        #[test]
        fn any_head_within_the_raw_limit_lists_within_the_client_bounds(
            head in proptest::prop_oneof![
                proptest::collection::vec(proptest::prelude::any::<u8>(), 0..=wire::MAX_HEAD),
                proptest::collection::vec(
                    proptest::prop_oneof![
                        proptest::prelude::Just(0xff_u8),
                        proptest::prelude::Just(b'"'),
                        proptest::prelude::Just(b'\\'),
                        proptest::prelude::Just(0_u8),
                    ],
                    0..=wire::MAX_HEAD,
                ),
                proptest::collection::vec(proptest::prelude::Just(0xff_u8), wire::MAX_HEAD),
            ],
            first in proptest::prelude::any::<proptest::sample::Index>(),
            second in proptest::prelude::any::<proptest::sample::Index>(),
            with_host in proptest::prelude::any::<bool>(),
            with_note in proptest::prelude::any::<bool>(),
            unmatched in proptest::prelude::any::<bool>(),
        ) {
            let (a, b) = {
                let x = first.index(head.len() + 1);
                let y = second.index(head.len() + 1);
                (x.min(y), x.max(y))
            };
            let note = with_note.then(|| String::from_utf8_lossy(&head[..a]).into_owned());
            let listed = served_row(
                &head[..a],
                &head[a..b],
                with_host.then_some(&head[b..]),
                note,
                unmatched,
            );
            within_the_client_bounds(&listed);
            proptest::prop_assert!(listed.cut.iter().all(|c| wire::CUT_FIELDS.contains(&c.as_str())));
        }
    }
}
