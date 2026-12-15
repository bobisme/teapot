//! The blind checks: active checks that prove a flaw by a callback to the
//! project's out-of-band server (bn-283t, plan 9.12, notes/oob-layout.md
//! section 10, docs/oob.md "Blind checks").
//!
//! # Labels
//!
//! A check that declares `oob = true` calls `ctx:oob()`. [`label_for`] mints
//! one label per point, check and scan job through the engine binding
//! (`crate::commands::oob::mint_label`, the path of `teapot oob mint`) and
//! records it with the job, the check, the endpoint's flow and the point,
//! the address the server saw the mint come from (teapot's own egress), the
//! engine's time just before the request was written and the server's time
//! of the mint, and the finding a match records ([`Blind`]). The first
//! refusal in a scan is kept: every later call of that scan refuses with it
//! at once, so an unreachable server is asked once.
//!
//! # Sends
//!
//! `ctx:send` of a payload that holds the label (in any case) is recorded
//! with its flow and the engine's time right after the send was admitted,
//! before anything was written to the target ([`record_send`]).
//!
//! # Verdicts
//!
//! Each interaction of a check's label is judged once ([`verdict`]):
//!
//! 1. `no-send`: no send that carried the label was recorded.
//! 2. `unknown-source`: its source address does not read, so it cannot be
//!    told from teapot's own.
//! 3. `own-egress`: it came from the address the server saw the mint come
//!    from: teapot itself, not the target.
//! 4. `before-send`: it arrived before the first send that carried the
//!    label. The server's clock is read against the engine's with the
//!    mint's two times: `server_ns - asked_ns` bounds how far the server's
//!    clock runs ahead, so an interaction counts only when it arrived after
//!    `first send + that bound`.
//! 5. Else `finding`: the check's finding at the endpoint and point, its
//!    evidence the label's sends, its detail the interaction (protocol,
//!    source, time, raw digest and length). A finding a poll after the
//!    scan's end records is marked `late`.
//!
//! The scan judges its own labels at its end ([`end_stage`]), after a
//! bounded wait (`--oob-wait`); `teapot oob poll` judges the labels of every
//! scan that ended. Nothing here holds or writes the client secret.
//!
//! Owner: bn-283t.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use serde::{Deserialize, Serialize};
use serde_json::json;
use teapot_api::commands::oob::{BLIND_LISTED, OobBlind};
use teapot_api::commands::scan::ScanOob;
use teapot_api::registry::CommandError;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, PointRef, Severity,
};
use teapot_core::points::Point;
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::check_ctx::OobResult;
use teapot_store::oob::{self as store, InteractionRow, Jobs, LabelRow, SendRow, VerdictRow};

use crate::commands::findings::reader;
use crate::commands::oob::{LabelAsk, collect_ours, mint_label, nanos, store_error, write_in};
use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport, point_ref};
use crate::jobs::JobRef;
use crate::oob::Api;

/// `ctx:oob` of a check that does not declare `oob = true`.
pub const NOT_DECLARED: &str = "oob-not-declared";
/// The mint answer does not say where the request came from.
pub const NO_EGRESS: &str = "oob-no-egress";
/// The scan's incomplete reason when it minted labels and could not
/// collect their callbacks at its end.
pub const UNPOLLED: &str = "oob-unpolled";

/// Most bytes of a check's description or remediation a label keeps.
const MAX_TEXT: usize = 4096;
/// Most interactions judged in one read of the store.
const BATCH: usize = 200;
/// Most reads of the store one settle makes (`BATCH` each).
const MAX_ROUNDS: usize = 500;
/// Most sends a finding's evidence names.
const MAX_EVIDENCE: usize = 8;
/// The server writes its times to the microsecond: its mint time may be
/// up to this much early.
const SERVER_ROUNDING_NS: i64 = 1_000;
/// The step of the end's wait: a stop ends it within this.
const WAIT_STEP: Duration = Duration::from_millis(200);

/// The verdict on one interaction (`oob_verdicts.verdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The check's finding.
    Finding,
    /// From teapot's own egress.
    OwnEgress,
    /// Before the first send that carried the label.
    BeforeSend,
    /// The label was never sent.
    NoSend,
    /// The source does not read.
    UnknownSource,
}

impl Verdict {
    /// The word the store keeps.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::OwnEgress => "own-egress",
            Self::BeforeSend => "before-send",
            Self::NoSend => "no-send",
            Self::UnknownSource => "unknown-source",
        }
    }
}

/// The IP of an interaction's `source` (`ip:port`, or an IP alone).
fn source_ip(source: &str) -> Option<IpAddr> {
    source
        .parse::<SocketAddr>()
        .map(|a| a.ip())
        .or_else(|_| source.parse::<IpAddr>())
        .ok()
        .map(|ip| ip.to_canonical())
}

/// How far the server's clock can run ahead of the engine's, from the
/// mint's two times; `None` when the label does not have them.
fn skew(label: &LabelRow) -> Option<i64> {
    let (asked, server) = (label.asked_ns?, label.server_ns?);
    Some(
        server
            .saturating_sub(asked)
            .saturating_add(SERVER_ROUNDING_NS),
    )
}

/// The verdict on interaction `i` of `label`, whose recorded sends are
/// `sends` (module docs, "Verdicts").
#[must_use]
pub fn verdict(label: &LabelRow, sends: &[SendRow], i: &InteractionRow) -> Verdict {
    let Some(first) = sends.iter().map(|s| s.sent_ns).min() else {
        return Verdict::NoSend;
    };
    let Some(source) = source_ip(&i.source) else {
        return Verdict::UnknownSource;
    };
    let Some(egress) = label
        .egress
        .as_deref()
        .and_then(|e| e.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
    else {
        return Verdict::UnknownSource;
    };
    if source == egress {
        return Verdict::OwnEgress;
    }
    let Some(skew) = skew(label) else {
        return Verdict::BeforeSend;
    };
    if i.received_ns <= first.saturating_add(skew) {
        return Verdict::BeforeSend;
    }
    Verdict::Finding
}

// ---- What a label carries ---------------------------------------------------------

/// The finding a blind label records on a match (`LabelRow::blind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blind {
    /// The check's id.
    pub check: String,
    /// Its title.
    pub title: String,
    /// What is wrong.
    pub description: String,
    /// How to fix it.
    pub remediation: String,
    /// Its declared severity.
    pub severity: String,
    /// Its declared confidence.
    pub confidence: String,
    /// The endpoint.
    pub endpoint: Endpoint,
    /// The point.
    pub point: PointRef,
    /// The session the scan ran as, by name.
    pub session: Option<String>,
}

fn cut(text: &str) -> String {
    teapot_core::redact::cut_for_message(text, MAX_TEXT)
}

impl Blind {
    fn of(check: &CheckReg, endpoint: &Endpoint, point: &Point, session: Option<&str>) -> Self {
        Self {
            check: check.id.clone(),
            title: cut(&check.title),
            description: cut(check.description.as_deref().unwrap_or_default()),
            remediation: cut(check.remediation.as_deref().unwrap_or_default()),
            severity: check.severity.as_str().to_owned(),
            confidence: check.confidence.as_str().to_owned(),
            endpoint: endpoint.clone(),
            point: point_ref(point),
            session: session.map(str::to_owned),
        }
    }

    fn info(&self) -> Result<CheckInfo, CommandError> {
        let bad = || CommandError::system("store-error", "a blind label's finding does not read");
        Ok(CheckInfo {
            id: self.check.clone(),
            title: self.title.clone(),
            description: self.description.clone(),
            remediation: self.remediation.clone(),
            severity: self.severity.parse::<Severity>().map_err(|_| bad())?,
            confidence: self.confidence.parse::<Confidence>().map_err(|_| bad())?,
            source: FindingSource::Active,
        })
    }
}

// ---- One scan's labels --------------------------------------------------------------

/// What one scan job minted and sent.
#[derive(Default)]
struct JobState {
    /// The first refusal: every later `ctx:oob` of the job gives it.
    refused: Option<(String, String)>,
    /// The labels by check, flow and point.
    labels: HashMap<(String, u64, String), Arc<OobResult>>,
    minted: u64,
    sends: u64,
}

static JOBS: LazyLock<Mutex<HashMap<u64, JobState>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn with_job<R>(job: u64, f: impl FnOnce(&mut JobState) -> R) -> R {
    let mut jobs = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
    f(jobs.entry(job).or_default())
}

/// What one scan job minted, sent and was refused (its end takes it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobTally {
    /// Labels minted.
    pub minted: u64,
    /// Sends that carried a label.
    pub sends: u64,
    /// The first refusal's word.
    pub refused: Option<String>,
}

/// Takes job `job`'s tally and forgets the job.
pub fn forget(job: u64) -> JobTally {
    let state = JOBS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&job)
        .unwrap_or_default();
    JobTally {
        minted: state.minted,
        sends: state.sends,
        refused: state.refused.map(|(reason, _)| reason),
    }
}

/// What a `ctx:oob` mints for.
pub struct Ask<'a> {
    /// The scan job.
    pub job: &'a JobRef,
    /// The check.
    pub check: &'a CheckReg,
    /// The endpoint's flow.
    pub flow: u64,
    /// The endpoint.
    pub endpoint: &'a Endpoint,
    /// The point.
    pub point: &'a Point,
}

/// The label of one check at one point in one scan job, minted the first
/// time (module docs, "Labels"); a refusal as data.
pub async fn label_for(cx: &Cx, engine: &EngineCtx, ask: &Ask<'_>) -> OobResult {
    let job = ask.job.id().0;
    let key = (
        ask.check.id.clone(),
        ask.flow,
        ask.point.id.as_str().to_owned(),
    );
    let known = with_job(job, |s| {
        if let Some((reason, message)) = &s.refused {
            return Some(OobResult::refused(reason.clone(), message.clone()));
        }
        s.labels.get(&key).map(|l| (**l).clone())
    });
    if let Some(known) = known {
        return known;
    }
    match mint(cx, engine, ask).await {
        Ok(result) => with_job(job, |s| {
            s.minted += 1;
            s.labels.insert(key, Arc::new(result.clone()));
            result
        }),
        Err(error) => {
            let (reason, message) = (error.reason().to_owned(), error.message().to_owned());
            tracing::debug!(job, %reason, "a blind check's label was refused");
            with_job(job, |s| {
                s.refused
                    .get_or_insert_with(|| (reason.clone(), message.clone()));
            });
            OobResult::refused(reason, message)
        }
    }
}

async fn mint(cx: &Cx, engine: &EngineCtx, ask: &Ask<'_>) -> Result<OobResult, CommandError> {
    let api = Api::prepare(engine)?;
    let blind = Blind::of(ask.check, ask.endpoint, ask.point, ask.job.session());
    let blind = serde_json::to_string(&blind)
        .map_err(|e| CommandError::system("internal", e.to_string()))?;
    let purpose: String = format!("{} {}", ask.check.id, ask.point.id.as_str())
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let purpose = teapot_core::redact::cut_for_message(&purpose, teapot_oob::wire::MAX_PURPOSE);
    let (row, urls) = mint_label(
        cx,
        &api,
        LabelAsk {
            purpose: Some(purpose),
            job: Some(ask.job.id().0),
            check: Some(ask.check.id.clone()),
            flow: Some(ask.flow),
            point: Some(cut(ask.point.id.as_str())),
            blind: Some(blind),
        },
    )
    .await?;
    Ok(OobResult {
        label: row.label,
        http: Some(urls.http),
        host: urls.host,
        https: urls.https,
        dns: urls.dns,
        refused: None,
        message: None,
    })
}

/// True when `payload` holds `label`, in any case.
#[must_use]
pub fn carries(payload: &[u8], label: &str) -> bool {
    let label = label.as_bytes();
    !label.is_empty()
        && payload
            .windows(label.len())
            .any(|w| w.eq_ignore_ascii_case(label))
}

/// Records that `flow` of job `job` carried `label`, admitted at `sent_ns`
/// (engine clock).
///
/// # Errors
///
/// The store.
pub async fn record_send(
    cx: &Cx,
    engine: &EngineCtx,
    job: u64,
    label: &str,
    flow: u64,
    sent_ns: i64,
) -> Result<(), CommandError> {
    let label = label.to_owned();
    write_in(cx, engine, move |tx| {
        store::insert_send(tx, &label, SendRow { flow, sent_ns }).map_err(|e| store_error(&e))
    })
    .await?;
    with_job(job, |s| s.sends += 1);
    Ok(())
}

// ---- Judging ----------------------------------------------------------------------

/// Judges each interaction of the check labels `jobs` names, once.
///
/// Oldest first, only those with no verdict yet, recording a finding for
/// each match; `late` marks a poll after the scan's end. The interactions
/// must have been collected first.
///
/// # Errors
///
/// The store, the recorder.
pub async fn settle(
    cx: &Cx,
    api: &Api<'_>,
    jobs: Jobs,
    late: bool,
) -> Result<OobBlind, CommandError> {
    let ctx = api.ctx();
    let (origin, pin) = (api.binding.origin.clone(), api.binding.pin_text());
    let mut out = OobBlind::default();
    for _ in 0..MAX_ROUNDS {
        let batch = {
            let conn = reader(ctx)?;
            store::unjudged(&conn, &origin, &pin, jobs, BATCH).map_err(|e| store_error(&e))?
        };
        if batch.is_empty() {
            break;
        }
        for (label, interaction) in batch {
            let sends = {
                let conn = reader(ctx)?;
                store::sends(&conn, &label.label).map_err(|e| store_error(&e))?
            };
            let v = verdict(&label, &sends, &interaction);
            let finding = if v == Verdict::Finding {
                Some(record(cx, ctx, &label, &sends, &interaction, late).await?)
            } else {
                None
            };
            let row = VerdictRow {
                interaction: interaction.id.clone(),
                label: label.label.clone(),
                verdict: v.as_str().to_owned(),
                finding,
                late,
                at: nanos(ctx.clock.now_utc()),
            };
            let written = write_in(cx, ctx, move |tx| {
                store::insert_verdict(tx, &row).map_err(|e| store_error(&e))
            })
            .await?;
            if !written {
                // Judged by another poll in the meantime.
                continue;
            }
            out.judged += 1;
            match v {
                Verdict::Finding => {
                    if let Some(id) = finding
                        && !out.finding_ids.contains(&id)
                    {
                        out.findings += 1;
                        if late {
                            out.late += 1;
                        }
                        if out.finding_ids.len() < BLIND_LISTED {
                            out.finding_ids.push(id);
                        }
                    }
                }
                Verdict::OwnEgress => out.own_egress += 1,
                Verdict::BeforeSend => out.before_send += 1,
                Verdict::NoSend => out.no_send += 1,
                Verdict::UnknownSource => out.unknown_source += 1,
            }
        }
    }
    Ok(out)
}

/// Records the finding of a matched interaction; its id.
async fn record(
    cx: &Cx,
    ctx: &EngineCtx,
    label: &LabelRow,
    sends: &[SendRow],
    i: &InteractionRow,
    late: bool,
) -> Result<i64, CommandError> {
    let blind: Blind = label
        .blind
        .as_deref()
        .and_then(|b| serde_json::from_str(b).ok())
        .ok_or_else(|| {
            CommandError::system("store-error", "a blind label's finding does not read")
        })?;
    let info = blind.info()?;
    let skew = skew(label).unwrap_or(0);
    let mut before: Vec<&SendRow> = sends
        .iter()
        .filter(|s| s.sent_ns.saturating_add(skew) < i.received_ns)
        .collect();
    before.sort_by_key(|s| (s.sent_ns, s.flow));
    let first = before.first().copied();
    let at = |ns: i64| {
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
            .ok()
            .and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
    };
    let mut report = CheckReport::new(blind.endpoint.clone());
    report.point = Some(blind.point.clone());
    report.session.clone_from(&blind.session);
    report.job = label.job;
    report.evidence = before
        .iter()
        .take(MAX_EVIDENCE)
        .map(|s| Evidence {
            flow: Some(teapot_core::flow::FlowId(s.flow)),
            role: EvidenceRole::Evidence,
            note: json!({"carried": "label", "sent_at": at(s.sent_ns)}),
        })
        .collect();
    report.detail = json!({
        "label": label.label,
        "point": blind.point.id,
        "sent": first.map(|s| json!({"flow": s.flow, "at": at(s.sent_ns)})),
        "sends": sends.len(),
        "interaction": {
            "id": i.id,
            "protocol": i.protocol,
            "source": i.source,
            "received_at": i.received_at,
            "method": i.method,
            "target": i.target,
            "host": i.host,
            "raw_sha256": i.raw_sha256,
            "raw_len": i.raw_len,
        },
        "egress": label.egress,
        "late": late,
        "matched_by": "an interaction with the label, from an address other than teapot's own, after the first send that carried it",
    });
    let outcome = ctx
        .findings
        .record(cx, &info, report)
        .await
        .map_err(|e| CommandError::system(e.reason(), format!("a blind finding: {e}")))?;
    Ok(outcome.recorded.id)
}

// ---- The scan's end -----------------------------------------------------------------

/// The scan's last stage: waits up to `wait` (a stop ends it), collects the
/// callbacks and judges the job's labels. Fills `oob` (labels, sends,
/// `polled`, `matched`, `reason`).
pub async fn end_stage(
    cx: &Cx,
    engine: &EngineCtx,
    job: &JobRef,
    wait: Duration,
    oob: &mut ScanOob,
) {
    let tally = forget(job.id().0);
    oob.labels = tally.minted;
    oob.sends = tally.sends;
    if let Some(reason) = tally.refused {
        "unavailable".clone_into(&mut oob.state);
        oob.reason = Some(reason);
    }
    if tally.minted == 0 {
        return;
    }
    let mut waited = Duration::ZERO;
    while waited < wait && job.ending().is_none() {
        let step = WAIT_STEP.min(wait.saturating_sub(waited));
        asupersync::time::sleep(cx.now(), step).await;
        waited += step;
    }
    oob.wait_secs = waited.as_secs();
    let settled = async {
        let api = Api::prepare(engine)?;
        let (_, whole) = collect_ours(cx, &api).await?;
        let matched = settle(cx, &api, Jobs::Only(job.id().0), false).await?;
        Ok::<_, CommandError>((matched, whole))
    };
    match settled.await {
        Ok((matched, whole)) => {
            oob.polled = whole;
            if !whole {
                oob.reason = Some("oob-poll-cut".to_owned());
            }
            oob.matched = Some(matched);
        }
        Err(error) => {
            tracing::debug!(job = job.id().0, reason = %error.reason(), "the scan could not collect its callbacks");
            oob.polled = false;
            oob.reason = Some(error.reason().to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(egress: &str, asked: i64, server: i64) -> LabelRow {
        LabelRow {
            label: "a".repeat(26),
            server: "https://oob.test:8443".to_owned(),
            pin: "sha256:00".to_owned(),
            purpose: None,
            job: Some(1),
            check: Some("ssrf.oob".to_owned()),
            flow: Some(1),
            point: Some("q:url".to_owned()),
            callback_http: "http://oob.test/a/".to_owned(),
            minted_at: String::new(),
            created_at: 0,
            egress: Some(egress.to_owned()),
            asked_ns: Some(asked),
            server_ns: Some(server),
            blind: None,
        }
    }

    fn hit(source: &str, received_ns: i64) -> InteractionRow {
        InteractionRow {
            id: "01".to_owned(),
            label: "a".repeat(26),
            received_at: String::new(),
            received_ns,
            protocol: "http".to_owned(),
            source: source.to_owned(),
            local: String::new(),
            method: "GET".to_owned(),
            target: "/".to_owned(),
            host: None,
            head: Vec::new(),
            head_truncated: false,
            body: Vec::new(),
            body_truncated: false,
            raw: Vec::new(),
            raw_len: 0,
            raw_sha256: String::new(),
            polled_at: 0,
        }
    }

    const SECOND: i64 = 1_000_000_000;

    /// The order of the rules, and each one alone deciding.
    #[test]
    fn an_interaction_is_a_finding_only_from_another_address_after_the_first_send() {
        // The server's clock runs 5 s ahead: minted at engine 100 s, server 105 s.
        let l = label("10.0.0.1", 100 * SECOND, 105 * SECOND);
        let sends = [
            SendRow {
                flow: 7,
                sent_ns: 200 * SECOND,
            },
            SendRow {
                flow: 8,
                sent_ns: 300 * SECOND,
            },
        ];
        // After the first send (200 s engine = 205 s server).
        assert_eq!(
            verdict(&l, &sends, &hit("10.0.0.9:4000", 206 * SECOND)),
            Verdict::Finding
        );
        // The same moment from teapot's own address, with any port.
        assert_eq!(
            verdict(&l, &sends, &hit("10.0.0.1:4000", 206 * SECOND)),
            Verdict::OwnEgress
        );
        assert_eq!(
            verdict(&l, &sends, &hit("[::ffff:10.0.0.1]:53", 206 * SECOND)),
            Verdict::OwnEgress
        );
        // After the send on the server's clock as read, before it once the
        // skew is counted.
        assert_eq!(
            verdict(&l, &sends, &hit("10.0.0.9:4000", 204 * SECOND)),
            Verdict::BeforeSend
        );
        assert_eq!(
            verdict(&l, &sends, &hit("10.0.0.9:4000", 205 * SECOND)),
            Verdict::BeforeSend
        );
        // A source that does not read.
        assert_eq!(
            verdict(&l, &sends, &hit("somewhere", 206 * SECOND)),
            Verdict::UnknownSource
        );
        // No send recorded: nothing the scan did can have caused it.
        assert_eq!(
            verdict(&l, &[], &hit("10.0.0.9:4000", 206 * SECOND)),
            Verdict::NoSend
        );
        // A label without its mint times cannot place anything after a send.
        let mut no_clock = l.clone();
        no_clock.asked_ns = None;
        assert_eq!(
            verdict(&no_clock, &sends, &hit("10.0.0.9:4000", 900 * SECOND)),
            Verdict::BeforeSend
        );
        // Nor one without an egress tell a source from teapot's own.
        let mut no_egress = l;
        no_egress.egress = None;
        assert_eq!(
            verdict(&no_egress, &sends, &hit("10.0.0.9:4000", 206 * SECOND)),
            Verdict::UnknownSource
        );
    }

    #[test]
    fn a_payload_carries_the_label_in_any_case() {
        let label = "abcdefghijklmnopqrstuvwxyz";
        assert!(carries(
            b"x=http://ABCDEFGHIJKLMNOPQRSTUVWXYZ.oob.test/",
            label
        ));
        assert!(carries(label.as_bytes(), label));
        assert!(!carries(b"abcdefghijklmnopqrstuvwxy", label));
        assert!(!carries(b"anything", ""));
    }
}
