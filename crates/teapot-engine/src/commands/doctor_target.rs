//! Bounded target diagnostics for `teapot doctor --target` (bn-yzb1).
//!
//! The ordinary command is defensive: one exact native GET through the
//! existing scope, pass, allocator, capture and M4 challenge classifier. The
//! optional backend comparison is deliberately a separate, explicit trial. A
//! hostname is resolved once, every answer must be loopback, and one exact
//! socket address is pinned into both sends while the hostname remains the
//! Host and TLS/SNI identity. Neither path follows a redirect, retries, solves
//! a challenge, or changes method.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use asupersync::Cx;
use teapot_api::commands::browser::{Browser, BrowserArgs};
use teapot_api::commands::doctor::{
    CheckStatus, DoctorCheck, DoctorTargetAdvice, DoctorTargetBackend, DoctorTargetReport,
};
use teapot_api::registry::{CommandError, Reply, reason};
use teapot_core::flow::Origin;
use teapot_core::flow::connection::UpstreamBackend;

use super::doctor::{CHECKS, DoctorHost, reply, run_checks_off_runtime};
use super::requests::{Url, base_request, parse_url};
use crate::challenge::Blocked;
use crate::engine::EngineCtx;
use crate::replay::{Hop, Message, Send};
use crate::stop::WorkKind;
use crate::upstream::resolve::Resolved;

const LABEL: &str = "doctor target";
const TAG: &str = "doctor-target";
const MAX_TARGET_URL: usize = 4096;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_BODY_LIMIT: u64 = 64 * 1024;
const MAX_REQUESTS: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BackendPlan {
    backend: UpstreamBackend,
    available: bool,
    request_planned: bool,
}

fn checked_url(text: &str) -> Result<Url, CommandError> {
    if text.len() > MAX_TARGET_URL {
        return Err(CommandError::usage(
            "target-too-long",
            format!("the target URL is over {MAX_TARGET_URL} bytes"),
        )
        .with_fix("teapot doctor --target https://app.example.test/path"));
    }
    parse_url(text)
}

fn backend_plan(fingerprint_trial: bool, literal: bool) -> Vec<BackendPlan> {
    let mut plan = vec![BackendPlan {
        backend: UpstreamBackend::Native,
        available: true,
        request_planned: true,
    }];
    if fingerprint_trial {
        let available = cfg!(feature = "impersonate");
        plan.push(BackendPlan {
            backend: UpstreamBackend::Impersonate,
            available,
            request_planned: available && !literal,
        });
    }
    plan
}

fn send_for(
    ctx: &EngineCtx,
    target: &Url,
    backend: UpstreamBackend,
    pinned_addr: Option<SocketAddr>,
) -> Send {
    let request = base_request("GET", target, ctx.clock.now_utc());
    let message = Message::Request {
        request: Box::new(request),
        body: None,
    };
    let mut send = Send::replay(message, target.destination.clone(), None);
    send.origin = Origin::Replay;
    send.kind = WorkKind::Send;
    LABEL.clone_into(&mut send.label);
    send.follow = 0;
    send.http2 = false;
    send.backend = Some(backend);
    send.pinned_addr = pinned_addr;
    send.tags.push(TAG.to_owned());
    send
}

fn containment_refusal(message: impl Into<String>) -> CommandError {
    CommandError::refused("fingerprint-trial-not-loopback", message).with_fix(
        "pin a hostname such as localhost only to loopback addresses, then use that hostname in --target",
    )
}

async fn resolve_loopback(
    ctx: &EngineCtx,
    cx: &Cx,
    target: &Url,
    wait: Duration,
) -> Result<SocketAddr, CommandError> {
    let name = target.destination.host.as_str();
    let lookup = ctx.replay.resolve_name(cx, name);
    let resolved = match asupersync::time::timeout(cx.now(), wait, lookup).await {
        Ok(Ok(resolved)) => resolved,
        Ok(Err(error)) => {
            return Err(containment_refusal(format!(
                "--fingerprint-trial could not prove every address for {name} is loopback ({error}); nothing was sent"
            )));
        }
        Err(_) => {
            return Err(containment_refusal(format!(
                "--fingerprint-trial timed out proving every address for {name} is loopback; nothing was sent"
            )));
        }
    };
    proved_loopback(resolved, target.destination.port)
}

fn proved_loopback(resolved: Resolved, port: u16) -> Result<SocketAddr, CommandError> {
    let name = resolved.name.clone();
    if !resolved.complete {
        return Err(containment_refusal(format!(
            "--fingerprint-trial could not prove the complete address set for {name}; nothing was sent"
        )));
    }
    let addrs: Vec<IpAddr> = resolved
        .addrs
        .into_iter()
        .map(|addr| addr.to_canonical())
        .collect();
    if addrs.is_empty() || addrs.iter().any(|addr| !addr.is_loopback()) {
        return Err(containment_refusal(format!(
            "--fingerprint-trial requires every address for {name} to be loopback; nothing was sent"
        )));
    }
    Ok(SocketAddr::new(addrs[0], port))
}

fn advice(
    kind: &str,
    message: &str,
    command: Option<teapot_api::registry::CommandLine>,
) -> DoctorTargetAdvice {
    DoctorTargetAdvice {
        kind: kind.to_owned(),
        message: message.to_owned(),
        command,
    }
}

/// The clearance advice for `url`. The `teapot browser` line is
/// built from the arguments as the audit log records them
/// ([`teapot_api::registry::call_command`]); when recording changed
/// it, it is not runnable: the line goes in the message with the note and
/// the advice has no `command`.
fn clearance_advice(message: &str, url: &str) -> DoctorTargetAdvice {
    let line = teapot_api::registry::call_command::<Browser>(&BrowserArgs {
        url: Some(url.to_owned()),
        ..BrowserArgs::default()
    });
    match line {
        Some(line) if line.is_redacted() => advice(
            "clearance-needed",
            &format!(
                "{message}: `{line}`{}",
                teapot_api::registry::REDACTED_COMMAND_NOTE
            ),
            None,
        ),
        Some(line) => advice("clearance-needed", message, Some(line)),
        None => advice("clearance-needed", message, None),
    }
}

fn challenged_advice(
    backend: UpstreamBackend,
    url: &str,
    proxied: bool,
) -> Vec<DoctorTargetAdvice> {
    let first = match backend {
        // bn-f05w8: the browser-profile backend cannot send through a proxy.
        UpstreamBackend::Native if proxied => clearance_advice(
            "native transport reached bot protection, and the browser-profile backend cannot send through the upstream proxy teapot uses; obtain clearance manually in the browser",
            url,
        ),
        UpstreamBackend::Native => advice(
            "impersonate-needed",
            "native transport reached bot protection; an owner-approved browser-profile backend may help",
            None,
        ),
        UpstreamBackend::Impersonate => clearance_advice(
            "the browser-profile backend was still challenged; obtain clearance manually in the browser",
            url,
        ),
        _ => clearance_advice(
            "the selected backend was challenged; obtain clearance manually in the browser",
            url,
        ),
    };
    vec![
        first,
        advice(
            "owner-allowlist",
            "active scan payloads may still be blocked after this preflight; ask the target owner to allowlist the authorized test source",
            None,
        ),
    ]
}

const fn planned_backend(
    backend: UpstreamBackend,
    available: bool,
    request_planned: bool,
) -> DoctorTargetBackend {
    DoctorTargetBackend {
        backend,
        available,
        request_planned,
        request_sent: if request_planned { None } else { Some(false) },
        challenged: None,
        vendor: None,
        error: None,
        advice: Vec::new(),
    }
}

fn skipped_backend(plan: BackendPlan, literal: bool) -> DoctorTargetBackend {
    let mut row = planned_backend(plan.backend, plan.available, plan.request_planned);
    row.advice = if !plan.available {
        vec![advice(
            "backend-unavailable",
            "the impersonate backend is not present in this build; only the native preflight runs",
            None,
        )]
    } else if literal {
        vec![advice(
            "loopback-hostname-needed",
            "the impersonate backend requires a hostname for TLS and request scope; use a hostname pinned only to loopback addresses",
            None,
        )]
    } else {
        Vec::new()
    };
    row
}

fn backend_report(
    backend: UpstreamBackend,
    request_sent: Option<bool>,
    blocked: Option<&Blocked>,
    url: &str,
    proxied: bool,
) -> DoctorTargetBackend {
    match blocked {
        Some(Blocked::Challenge { vendor, .. }) => DoctorTargetBackend {
            backend,
            available: true,
            request_planned: true,
            request_sent,
            challenged: Some(true),
            vendor: Some(vendor.clone()),
            error: None,
            advice: challenged_advice(backend, url, proxied),
        },
        Some(Blocked::EgressBlocked) => DoctorTargetBackend {
            backend,
            available: true,
            request_planned: true,
            request_sent,
            challenged: None,
            vendor: None,
            error: None,
            advice: vec![advice(
                "owner-allowlist",
                "the sandbox refused the connection after the pass allowed it; widen the sandbox only to the authorized target",
                None,
            )],
        },
        None => DoctorTargetBackend {
            backend,
            available: true,
            request_planned: true,
            request_sent,
            challenged: Some(false),
            vendor: None,
            error: None,
            advice: Vec::new(),
        },
    }
}

fn failed_backend(
    backend: UpstreamBackend,
    request_sent: Option<bool>,
    message: impl Into<String>,
) -> DoctorTargetBackend {
    DoctorTargetBackend {
        backend,
        available: true,
        request_planned: true,
        request_sent,
        challenged: None,
        vendor: None,
        error: Some(message.into()),
        advice: vec![advice(
            "inspect-flow-before-retry",
            "inspect the recorded doctor-target flow before deciding whether another request is safe",
            None,
        )],
    }
}

fn not_attempted_backend(
    backend: UpstreamBackend,
    earlier: UpstreamBackend,
) -> DoctorTargetBackend {
    DoctorTargetBackend {
        backend,
        available: true,
        request_planned: true,
        request_sent: Some(false),
        challenged: None,
        vendor: None,
        error: Some(format!(
            "not attempted because the earlier {earlier} backend did not complete"
        )),
        advice: Vec::new(),
    }
}

/// What the recorded wire facts prove, from the physical count alone: `true`
/// only when request bytes are known written, `false` only when a known count
/// is zero, `None` when emission is possible but the count is unknown. A
/// complete answer also proves emission.
const fn sent_evidence(sent_bytes: u64, sent_bytes_known: bool, answered: bool) -> Option<bool> {
    if answered {
        Some(true)
    } else if !sent_bytes_known {
        None
    } else {
        Some(sent_bytes > 0)
    }
}

const fn request_sent(hop: &Hop) -> Option<bool> {
    sent_evidence(
        hop.sent_bytes,
        hop.sent_bytes_known,
        hop.status.is_some() && hop.outcome.is_complete(),
    )
}

fn target_check(report: DoctorTargetReport) -> DoctorCheck {
    let failed = report.backends.iter().any(|row| row.error.is_some());
    let unavailable = report.backends.iter().any(|row| !row.available);
    let skipped = report
        .backends
        .iter()
        .any(|row| row.available && !row.request_planned);
    let challenged = report
        .backends
        .iter()
        .filter_map(|row| row.challenged)
        .filter(|value| *value)
        .count();
    let status = if failed {
        CheckStatus::Fail
    } else if unavailable || skipped || challenged > 0 {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    let detail = if failed {
        format!(
            "started {} bounded GET request(s); a backend did not complete and earlier rows remain authoritative",
            report.requests
        )
    } else if report.dry_run {
        format!(
            "dry run: {} bounded GET request(s) would be sent; nothing was sent or spent",
            report.requests
        )
    } else if unavailable || skipped {
        format!(
            "sent {} bounded GET request(s); the optional comparison did not run (see backend advice)",
            report.requests
        )
    } else {
        format!(
            "sent {} bounded GET request(s); {challenged} backend(s) met bot protection",
            report.requests
        )
    };
    DoctorCheck {
        id: "target".to_owned(),
        status,
        ok: !failed,
        detail,
        fix: None,
        key_type: None,
        target: Some(report),
    }
}

/// Runs installation checks and the bounded target diagnostic.
///
/// # Errors
///
/// Refuses invalid or out-of-scope targets before dialing, and returns the
/// replay client's fail-closed send errors unchanged.
#[allow(
    clippy::too_many_lines,
    reason = "the dry-run and fail-closed active paths share one exact backend plan and report"
)]
pub async fn run(
    ctx: &EngineCtx,
    url: &str,
    fingerprint_trial: bool,
    dry_run: bool,
) -> Result<Reply<Vec<DoctorCheck>>, CommandError> {
    let target = checked_url(url)?;
    let literal = target.destination.host.parse::<IpAddr>().is_ok();
    let plan = backend_plan(fingerprint_trial, literal);
    let planned_requests = plan.iter().fold(0_u8, |count, row| {
        count.saturating_add(u8::from(row.request_planned))
    });
    debug_assert!(planned_requests <= MAX_REQUESTS);
    if fingerprint_trial && ctx.replay.has_upstream_proxy() {
        return Err(containment_refusal(
            "--fingerprint-trial cannot run through an upstream proxy because teapot could not prove the dial stays loopback; nothing was sent",
        ));
    }

    let mut backends = Vec::with_capacity(plan.len());
    let mut requests = planned_requests;
    if dry_run {
        for row in plan {
            if row.request_planned {
                ctx.replay
                    .checked(send_for(ctx, &target, row.backend, None))?;
            }
            backends.push(skipped_backend(row, literal));
        }
    } else {
        let cx = Cx::current().ok_or_else(|| {
            CommandError::system(
                reason::INTERNAL,
                "the doctor handler has no runtime context",
            )
        })?;
        let wall = ctx.replay.settings().time.head.min(RESPONSE_TIMEOUT);
        let deadline = cx.now() + wall;
        // Apply request-level scope and pass checks before resolving a trial
        // hostname. A refused target must not cause even a DNS lookup.
        for row in plan.iter().filter(|row| row.request_planned) {
            ctx.replay
                .checked(send_for(ctx, &target, row.backend, None))?;
        }
        // Resolve exactly once before either target request. Every answer
        // must be loopback; the chosen SocketAddr is then carried through
        // both sends, so neither connector invocation can re-resolve it.
        let pinned_addr = if plan
            .iter()
            .any(|row| row.backend == UpstreamBackend::Impersonate && row.request_planned)
        {
            let remaining = Duration::from_nanos(deadline.duration_since(cx.now()));
            Some(resolve_loopback(ctx, &cx, &target, remaining).await?)
        } else {
            None
        };
        let replay = ctx
            .replay
            .with_response_timeout(wall)
            .with_hard_response_cap(RESPONSE_BODY_LIMIT);
        let mut sent_count = 0_u8;
        let mut prior_failure = None;
        for row in plan {
            if !row.request_planned {
                backends.push(skipped_backend(row, literal));
                continue;
            }
            if let Some(earlier) = prior_failure {
                backends.push(not_attempted_backend(row.backend, earlier));
                continue;
            }
            let remaining = Duration::from_nanos(deadline.duration_since(cx.now()));
            if remaining.is_zero() {
                backends.push(failed_backend(
                    row.backend,
                    None,
                    format!(
                        "the absolute doctor target deadline of {} s expired; this backend's wire outcome is unknown and teapot did not retry it",
                        wall.as_secs()
                    ),
                ));
                prior_failure = Some(row.backend);
                continue;
            }
            let outbound = send_for(ctx, &target, row.backend, pinned_addr);
            // The absolute bound: the response timeout above restarts with
            // every byte, so only this cuts a peer that drips. It is cut in
            // band, so a started flow still ends `interrupted` (bn-1968).
            let message = format!(
                "the absolute doctor target deadline of {} s passed; teapot did not retry it",
                wall.as_secs()
            );
            let replayed = match replay.send_by(&cx, deadline, &message, &outbound).await {
                Err(error) => {
                    backends.push(failed_backend(row.backend, Some(false), error.to_string()));
                    prior_failure = Some(row.backend);
                    continue;
                }
                Ok(replayed) => replayed,
            };
            let Some(hop) = replayed.last() else {
                backends.push(failed_backend(
                    row.backend,
                    None,
                    "the doctor send returned no recorded hop",
                ));
                prior_failure = Some(row.backend);
                continue;
            };
            let evidence = request_sent(hop);
            if evidence == Some(true) {
                sent_count = sent_count.saturating_add(1);
            }
            if !hop.outcome.is_complete() {
                backends.push(failed_backend(
                    row.backend,
                    evidence,
                    format!("the diagnostic GET did not complete: {}", hop.outcome),
                ));
                prior_failure = Some(row.backend);
                continue;
            }
            backends.push(backend_report(
                row.backend,
                evidence,
                hop.blocked.as_ref(),
                url,
                ctx.replay.has_upstream_proxy(),
            ));
        }
        requests = sent_count;
    }

    let report = DoctorTargetReport {
        url: url.to_owned(),
        dry_run,
        requests,
        backends,
    };
    let doctor_cx = ctx.doctor_cx()?;
    let mut checks = run_checks_off_runtime(doctor_cx, CHECKS).await?;
    checks.push(target_check(report));
    Ok(reply(checks))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        checked_url(text).expect("valid URL")
    }

    #[test]
    fn request_sent_is_true_only_for_known_written_bytes() {
        assert_eq!(sent_evidence(83, true, false), Some(true));
        assert_eq!(sent_evidence(0, true, false), Some(false));
        assert_eq!(sent_evidence(0, false, false), None);
        assert_eq!(sent_evidence(40, false, false), None);
        assert_eq!(sent_evidence(0, false, true), Some(true));
    }

    #[test]
    fn literal_target_keeps_the_trial_native_only() {
        let literal = url("https://127.0.0.1:8443/")
            .destination
            .host
            .parse::<IpAddr>()
            .is_ok();
        let plan = backend_plan(true, literal);
        assert_eq!(plan.len(), 2);
        assert!(plan[0].request_planned);
        assert_eq!(plan[1].available, cfg!(feature = "impersonate"));
        assert!(!plan[1].request_planned);
        if plan[1].available {
            assert_eq!(
                skipped_backend(plan[1], literal).advice[0].kind,
                "loopback-hostname-needed"
            );
        }
    }

    #[test]
    fn challenged_impersonate_advises_manual_clearance_and_allowlist() {
        let rows = challenged_advice(UpstreamBackend::Impersonate, "https://127.0.0.1/a'b", false);
        assert_eq!(rows[0].kind, "clearance-needed");
        assert_eq!(
            rows[0].command.as_deref(),
            Some("teapot browser 'https://127.0.0.1/a'\\''b'")
        );
        assert_eq!(rows[1].kind, "owner-allowlist");
    }

    /// bn-f05w8: the browser-profile backend cannot send through a proxy, so
    /// it is not what a challenged native preflight is told to try there.
    #[test]
    fn a_native_challenge_behind_an_upstream_proxy_does_not_advise_impersonate() {
        let url = "https://app.example.test/";
        let kinds = |proxied| {
            challenged_advice(UpstreamBackend::Native, url, proxied)
                .into_iter()
                .map(|row| row.kind)
                .collect::<Vec<_>>()
        };
        assert_eq!(kinds(false), ["impersonate-needed", "owner-allowlist"]);
        assert_eq!(kinds(true), ["clearance-needed", "owner-allowlist"]);
    }

    /// The `teapot browser <url>` line is built from the URL as the
    /// audit log records it; a line recording changed is not a command.
    #[test]
    fn clearance_advice_never_carries_the_urls_credentials() {
        let url = "https://bob:D1user-5b9e3a7c1d@h.test/a?token=D2token-2c8f6a4e0b&ref=AKIAD3MARKQ7Z3X9W2V4";
        for backend in [UpstreamBackend::Impersonate, UpstreamBackend::Native] {
            let rows = challenged_advice(backend, url, false);
            let json = serde_json::to_string(&rows).expect("json");
            for marker in [
                "D1user-5b9e3a7c1d",
                "D2token-2c8f6a4e0b",
                "AKIAD3MARKQ7Z3X9W2V4",
            ] {
                assert!(!json.contains(marker), "{marker} in {json}");
            }
            let clearance = rows.iter().find(|r| r.kind == "clearance-needed");
            if backend == UpstreamBackend::Impersonate {
                let row = clearance.expect("clearance advice");
                assert_eq!(
                    row.command, None,
                    "a changed line is not a command: {row:?}"
                );
                assert!(
                    row.message
                        .contains("teapot browser 'https://h.test/a?token=")
                        && row.message.contains("redacted in that command"),
                    "{row:?}"
                );
            }
        }
    }

    #[test]
    fn dry_run_detail_names_exact_count_and_no_traffic() {
        let check = target_check(DoctorTargetReport {
            url: "https://127.0.0.1/".to_owned(),
            dry_run: true,
            requests: 2,
            backends: vec![planned_backend(UpstreamBackend::Native, true, true)],
        });
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(check.detail.contains("2 bounded GET request(s)"));
        assert!(check.detail.contains("nothing was sent or spent"));
    }

    #[test]
    fn an_incomplete_sixty_four_address_answer_is_refused() {
        let addrs = (0..64_u8)
            .map(|last| IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, last)))
            .collect();
        let answer = Resolved::new("localhost", crate::upstream::resolve::Source::System, addrs)
            .expect("answer")
            .incomplete();
        let error = proved_loopback(answer, 443).expect_err("incomplete must fail closed");
        assert_eq!(error.reason(), "fingerprint-trial-not-loopback");
        assert!(error.to_string().contains("complete address set"));
    }
}
