//! Tests of the classify stage and the prefix phase (bn-175c), sans-I/O: a
//! small loop stands in for the proxy loop and feeds the driver the events
//! of `MessageReader`s cut at a chosen read size, on a clock the test moves.

use std::sync::Arc;
#[cfg(feature = "impersonate")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "impersonate")]
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use proptest::prelude::*;
#[cfg(feature = "impersonate")]
use teapot_api::registry::{AuditError, AuditRecord};
use teapot_api::registry::{AuditSink, MemorySink};
use teapot_core::codec::event::Event;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::codec::serialize::NextHop;
use teapot_core::flow::{ConnectionFacts, Headers, Response};
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_store::config::challenge::ChallengeConfig;
use time::OffsetDateTime;
use time::macros::datetime;

use super::*;
use crate::clock::{Clock, SharedClock};
use crate::pipeline::capture::CaptureEvent;
use crate::pipeline::driver::{Action, Exchange, ExchangeParts, Input, Upstream, Want};
use crate::pipeline::gate::UnboundGate;
use crate::pipeline::headers_phase::BodyLimits;
use crate::pipeline::provenance::{FlowProvenance, ListenerRole};
use crate::pipeline::stage::{Stage, StageSlot, Stages};

// ----- data -----------------------------------------------------------------------

const DATADOME: &[u8] =
    include_bytes!("../../../teapot-core/tests/challenge/positive/datadome_block.html");
const CLOUDFLARE: &[u8] =
    include_bytes!("../../../teapot-core/tests/challenge/positive/cloudflare_interstitial.html");
const ORDINARY_403: &[u8] =
    include_bytes!("../../../teapot-core/tests/challenge/clean/ordinary_403.html");

/// CRC-32 (IEEE), for the gzip trailer.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// `data` as gzip with stored (uncompressed) deflate blocks of `block`
/// bytes: content-coded, and larger than the plain body, the worst case for
/// the prefix's room.
fn gzip_stored(data: &[u8], block: usize) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let blocks: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(block.clamp(1, 0xffff)).collect()
    };
    for (i, piece) in blocks.iter().enumerate() {
        out.push(u8::from(i + 1 == blocks.len()));
        let len = u16::try_from(piece.len()).expect("block");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(piece);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_le_bytes());
    out
}

fn response(status: u16, headers: &[(&str, &str)]) -> Response {
    let mut text = format!("HTTP/1.1 {status} X\r\n");
    for (n, v) in headers {
        text.push_str(n);
        text.push_str(": ");
        text.push_str(v);
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
    let mut reader = MessageReader::responses(b"GET", Limits::default());
    match reader.feed(text.as_bytes()) {
        Step::Event {
            event: Event::Head(head),
            ..
        } => head.into_response(teapot_core::flow::Timing::starting(NOW)),
        other => panic!("{other:?}"),
    }
}

const NOW: OffsetDateTime = datetime!(2026-11-21 12:00 UTC);

/// The whole response: `status`, `extra` headers, the body framed by
/// content length or chunks of `chunk` bytes.
fn wire(status: u16, extra: &[(&str, &str)], body: &[u8], chunked: Option<usize>) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} X\r\n").into_bytes();
    for (n, v) in extra {
        out.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    match chunked {
        None => {
            out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            out.extend_from_slice(body);
        }
        Some(size) => {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            for piece in body.chunks(size.max(1)) {
                out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                out.extend_from_slice(piece);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
        }
    }
    out
}

// ----- the loop ---------------------------------------------------------------------

/// A clock the test moves.
#[derive(Debug, Default)]
struct StepClock(AtomicU64);

impl StepClock {
    fn advance(&self, by: Duration) {
        let nanos = u64::try_from(by.as_nanos()).unwrap_or(u64::MAX);
        self.0.fetch_add(nanos, Ordering::Relaxed);
    }
}

impl Clock for StepClock {
    fn now_utc(&self) -> OffsetDateTime {
        NOW
    }

    fn monotonic(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::Relaxed))
    }
}

/// How the server's bytes arrive.
#[derive(Debug, Clone, Copy)]
struct Pace {
    /// Bytes per read.
    step: usize,
    /// Clock time per read.
    tick: Duration,
}

const FAST: Pace = Pace {
    step: usize::MAX,
    tick: Duration::ZERO,
};

#[derive(Debug, Default)]
struct Run {
    actions: Vec<Action>,
    /// For each input delivered, the client bytes written so far and the
    /// server bytes read so far.
    trace: Vec<(usize, usize)>,
}

impl Run {
    fn client(&self) -> Vec<u8> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::WriteClient(b) => Some(b.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    fn tags(&self) -> Vec<String> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::Capture(CaptureEvent::Tag(t)) => Some(t.clone()),
                _ => None,
            })
            .collect()
    }

    fn challenged(&self) -> bool {
        self.tags().iter().any(|t| t == CHALLENGE_TAG)
    }
}

fn stages(challenges: &Challenges, wants_body: bool) -> Stages {
    let mut list: Vec<(StageSlot, Arc<dyn Stage>)> = vec![(
        StageSlot::Classify,
        Arc::new(ChallengeStage::new(challenges.clone())),
    )];
    if wants_body {
        list.push((StageSlot::Rules, Arc::new(WantsBody)));
    }
    Stages::new(list)
}

/// A stage that wants the whole response body (so it is buffered).
struct WantsBody;

impl Stage for WantsBody {
    fn name(&self) -> &'static str {
        "wants-body"
    }

    fn wants_response_body(&self) -> bool {
        true
    }
}

/// Runs one `GET` through an exchange of `stages`; the server answers
/// `response` at `pace`, then closes.
fn run(stages: Stages, response: &[u8], pace: Pace, clock: &Arc<StepClock>) -> Run {
    let shared: SharedClock = clock.clone();
    let mut ex = Exchange::new(ExchangeParts {
        clock: shared,
        facts: ConnectionFacts::default(),
        provenance: FlowProvenance::from_listener(ListenerRole::Main),
        stages,
        gate: Arc::new(UnboundGate),
        limits: BodyLimits::default(),
        next_hop: NextHop::Origin,
        started_at: NOW,
        client_cookies: None,
    });
    let request = b"GET /x HTTP/1.1\r\nHost: app.example.test\r\n\r\n";
    let mut client = MessageReader::requests(Limits::default());
    let mut client_pos = 0;
    let mut server: Option<MessageReader> = None;
    let mut server_pos = 0_usize;
    let mut out = Run::default();
    let mut written = 0;
    for _ in 0..200_000 {
        let input = match ex.wants() {
            Want::Nothing => break,
            Want::Request => match client.feed(&request[client_pos..]) {
                Step::Event {
                    event, consumed, ..
                } => {
                    client_pos += consumed;
                    Input::Request(event)
                }
                _ => client.close().map_or(Input::ClientGone, Input::Request),
            },
            Want::Connection => Input::Connected(Upstream {
                server_addr: "192.0.2.10:80".parse().expect("addr"),
                server_tls: None,
                off_pass: false,
            }),
            Want::Response | Want::RequestOrResponse => {
                let reader = server.as_mut().expect("dialled");
                let mut got = None;
                while got.is_none() {
                    let end = server_pos.saturating_add(pace.step).min(response.len());
                    if server_pos == response.len() {
                        got = Some(
                            reader
                                .close()
                                .map_or(Input::UpstreamClosed, Input::Response),
                        );
                        break;
                    }
                    match reader.feed(&response[server_pos..end]) {
                        Step::Event {
                            event, consumed, ..
                        } => {
                            server_pos += consumed;
                            got = Some(Input::Response(event));
                        }
                        Step::NeedMore => server_pos = end,
                        Step::Paused { .. } | Step::Stopped { .. } => {
                            got = Some(Input::UpstreamClosed);
                        }
                    }
                }
                // Each server event costs `tick` on the clock.
                clock.advance(pace.tick);
                got.unwrap_or(Input::UpstreamClosed)
            }
            other => panic!("unexpected want {other:?}"),
        };
        let actions = ex.handle(input);
        for action in &actions {
            if let Action::Dial(dial) = action {
                server = Some(MessageReader::responses(&dial.method, Limits::default()));
            }
            if let Action::WriteClient(b) = action {
                written += b.len();
            }
        }
        out.trace.push((written, server_pos));
        out.actions.extend(actions);
    }
    out
}

fn bundled() -> Challenges {
    Challenges::bundled(ChallengeConfig::default())
}

/// The client bytes with no stage at all: the reference for byte-exactness.
fn plain(response: &[u8], pace: Pace, wants_body: bool) -> Vec<u8> {
    let stages = if wants_body {
        Stages::new(vec![(
            StageSlot::Rules,
            Arc::new(WantsBody) as Arc<dyn Stage>,
        )])
    } else {
        Stages::default()
    };
    run(stages, response, pace, &Arc::default()).client()
}

// ----- the stage ----------------------------------------------------------------------

#[test]
fn only_a_status_a_signature_can_match_is_held_and_headers_decide_when_they_can() {
    let c = bundled();
    for ordinary in [200, 204, 302, 404, 500] {
        assert_eq!(c.prefix_want(&response(ordinary, &[])), None, "{ordinary}");
    }
    assert_eq!(c.held(), 0);
    let want = c.prefix_want(&response(403, &[])).expect("held");
    assert_eq!(want.bytes, 4096);
    assert_eq!(want.wait, Duration::from_millis(200));
    let coded = c
        .prefix_want(&response(403, &[("Content-Encoding", "gzip")]))
        .expect("held");
    assert_eq!(coded.bytes, 4096 + CODED_SLACK);
    // `cf-mitigated: challenge` decides on the head: nothing is held.
    let mitigated = response(403, &[("cf-mitigated", "challenge")]);
    assert_eq!(c.prefix_want(&mitigated), None);
    assert_eq!(c.held(), 2);
    let found = c.classify(&mitigated, b"").expect("challenge");
    assert_eq!(found.vendor, "cloudflare");
    assert_eq!(Challenges::off().prefix_want(&response(403, &[])), None);
}

#[test]
fn decode_prefix_is_bounded_and_borrows_a_plain_body() {
    let plain = vec![b'a'; 64 * 1024];
    let got = decode_prefix(&Headers::default(), &plain);
    assert!(matches!(got, Cow::Borrowed(_)));
    assert_eq!(got.len(), MAX_BODY_PREFIX);

    // A gzip bomb (64 MiB of zeros in about 64 KiB) gives 16 KiB, no more.
    let bomb = teapot_testbed::endpoints::bomb::bomb_bytes(64, true).expect("bomb");
    let gz: Headers = std::iter::once(("Content-Encoding", "gzip")).collect();
    let got = decode_prefix(&gz, &bomb);
    assert_eq!(got.len(), MAX_BODY_PREFIX);
    assert!(got.iter().all(|b| *b == 0));

    // A cut gzip stream gives what decoded before the cut.
    let coded = gzip_stored(DATADOME, 64);
    let got = decode_prefix(&gz, &coded[..coded.len() / 2]);
    assert!(!got.is_empty() && DATADOME.starts_with(&got), "{got:?}");

    // Garbage and an unknown coding never panic.
    let br: Headers = std::iter::once(("Content-Encoding", "br")).collect();
    let _ = decode_prefix(&br, b"\xff\xfe garbage");
    let odd: Headers = std::iter::once(("Content-Encoding", "x-unknown")).collect();
    assert_eq!(&*decode_prefix(&odd, b"abc"), b"abc");
}

#[test]
fn replace_reaches_every_clone() {
    let c = bundled();
    let other = c.clone();
    assert!(!other.matcher().is_empty());
    c.replace(teapot_core::challenge::Matcher::default());
    assert!(other.matcher().is_empty());
}

#[test]
fn the_first_challenge_from_a_host_is_advised_once() {
    let c = bundled();
    assert!(c.first_from("App.Example.Test"));
    assert!(!c.first_from("app.example.test"));
    assert!(c.first_from("other.example.test"));
    let line = first_challenge_advice("app.example.test", "cloudflare");
    assert!(line.contains("behind cloudflare") && line.contains("stays on the native backend"));
}

fn switcher(
    config: ChallengeConfig,
    in_scope: bool,
    audit: Arc<dyn SwitchAudit>,
) -> (
    ChallengeSwitcher,
    Arc<crate::upstream::backend::BackendChoice>,
) {
    let host = canonicalize_server_name(b"app.example.test").expect("canonical host");
    let mut scope = Scope::default();
    if in_scope {
        assert_eq!(scope.add(ScopeEntry::exact(&host)), Ok(true));
    }
    let backends = Arc::new(crate::upstream::backend::BackendChoice::default());
    let clock: SharedClock = Arc::new(StepClock::default());
    (
        ChallengeSwitcher::new(
            config,
            Arc::clone(&backends),
            crate::gate::scope::ScopeSnapshot::new(scope),
            audit,
            Arc::new(|| None),
            clock,
        ),
        backends,
    )
}

struct ImmediateAudit(Arc<dyn AuditSink>);

impl SwitchAudit for ImmediateAudit {
    fn write_committed<'a>(
        &'a self,
        record: &'a teapot_api::registry::AuditRecord,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(), teapot_api::registry::AuditError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(std::future::ready(self.0.write(record)))
    }
}

fn immediate(audit: Arc<dyn AuditSink>) -> Arc<dyn SwitchAudit> {
    Arc::new(ImmediateAudit(audit))
}

fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("immediate audit waited"),
    }
}

#[test]
fn automatic_switch_is_scoped_once_and_audited_before_mutation() {
    let audit = Arc::new(MemorySink::new());
    let (switch, backends) = switcher(
        ChallengeConfig {
            auto_impersonate: true,
            ..ChallengeConfig::default()
        },
        true,
        immediate(audit.clone()),
    );
    let notice = ready(switch.consider(
        "app.example.test",
        "cloudflare",
        Some(teapot_core::flow::connection::UpstreamBackend::Native),
        Some(teapot_core::flow::FlowId(42)),
        BrowserFit::Usable,
    ))
    .expect("first native challenge notice");
    #[cfg(feature = "impersonate")]
    {
        assert_eq!(notice.outcome, SwitchOutcome::Switched);
        let host = canonicalize_server_name(b"app.example.test").expect("host");
        assert_eq!(
            backends.for_host(&host),
            teapot_core::flow::connection::UpstreamBackend::Impersonate
        );
        let rows = audit.records();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].command, "challenge.auto-impersonate");
        assert_eq!(rows[0].args["flow"], 42);
        let clear = "teapot upstream override clear app.example.test";
        assert_eq!(rows[0].args["undo"], clear);
        assert_eq!(notice.undo.as_ref().map(CommandLine::as_str), Some(clear));
        assert_eq!(notice.flow, Some(42));
        let message = notice.message();
        assert!(message.contains(clear), "{message}");
        assert!(message.contains(AUTO_IMPERSONATE_OFF), "{message}");
        assert_eq!(switch_advice(&notice).command.as_deref(), Some(clear));
    }
    #[cfg(not(feature = "impersonate"))]
    {
        assert_eq!(notice.outcome, SwitchOutcome::Unavailable);
        assert_eq!(audit.records().len(), 0);
        let host = canonicalize_server_name(b"app.example.test").expect("host");
        assert_eq!(
            backends.for_host(&host),
            teapot_core::flow::connection::UpstreamBackend::Native
        );
    }
    assert!(
        ready(switch.consider(
            "app.example.test",
            "cloudflare",
            Some(teapot_core::flow::connection::UpstreamBackend::Native),
            None,
            BrowserFit::Usable
        ))
        .is_none(),
        "one action per host per engine"
    );
}

/// bn-z11rw: a browser without a profile never switches its host and is not
/// offered the switch; it is told why, once. The host stays open to the first
/// challenge of a client that has a profile.
#[test]
fn a_browser_without_a_profile_does_not_switch_its_host() {
    let missing = || {
        BrowserFit::NoProfile(MissingProfile {
            browser: "Chrome 999".to_owned(),
            newest: "Chrome 149".to_owned(),
        })
    };
    let native = Some(teapot_core::flow::connection::UpstreamBackend::Native);
    let host = canonicalize_server_name(b"app.example.test").expect("host");
    for auto_impersonate in [true, false] {
        let audit = Arc::new(MemorySink::new());
        let (switch, backends) = switcher(
            ChallengeConfig {
                auto_impersonate,
                ..ChallengeConfig::default()
            },
            true,
            immediate(audit.clone()),
        );
        let consider = |missing| {
            ready(switch.consider("app.example.test", "cloudflare", native, None, missing))
        };
        let notice = consider(missing()).expect("the first challenge is told");
        assert_eq!(notice.outcome, SwitchOutcome::NoProfile);
        assert!(!notice.switched() && !notice.offers_switch());
        assert_eq!(audit.records().len(), 0);
        assert_eq!(
            backends.for_host(&host),
            teapot_core::flow::connection::UpstreamBackend::Native
        );
        let advice = switch_advice(&notice);
        assert_eq!(advice.command, None);
        assert!(
            advice.message.contains("Chrome 999, which has no")
                && advice.message.contains("the newest is Chrome 149"),
            "{}",
            advice.message
        );
        assert!(
            !advice.message.contains("backend set"),
            "{}",
            advice.message
        );
        assert!(consider(missing()).is_none(), "told once");

        // th-35wfhd: headers no backend request can carry, the same way.
        let notice = consider(BrowserFit::Unusable).expect("told too");
        assert_eq!(notice.outcome, SwitchOutcome::UnusableHeaders);
        assert!(!notice.switched() && !notice.offers_switch());
        assert_eq!(switch_advice(&notice).command, None);
        assert!(!notice.message().contains("backend set"));
        assert!(consider(BrowserFit::Unusable).is_none(), "told once");
        assert_eq!(audit.records().len(), 0);

        let other = consider(BrowserFit::Usable)
            .expect("a client with a profile has its own first challenge");
        let expected = if !auto_impersonate {
            SwitchOutcome::Disabled
        } else if cfg!(feature = "impersonate") {
            SwitchOutcome::Switched
        } else {
            SwitchOutcome::Unavailable
        };
        assert_eq!(other.outcome, expected);
    }
}

#[test]
fn the_default_config_stays_native_and_advises_the_exact_switch_command() {
    assert!(!ChallengeConfig::default().auto_impersonate);
    let audit = Arc::new(MemorySink::new());
    let (switch, backends) = switcher(ChallengeConfig::default(), true, immediate(audit.clone()));
    let notice = ready(switch.consider(
        "app.example.test",
        "cloudflare",
        Some(teapot_core::flow::connection::UpstreamBackend::Native),
        None,
        BrowserFit::Usable,
    ))
    .expect("first challenge notice");
    assert_eq!(notice.outcome, SwitchOutcome::Disabled);
    assert!(!notice.switched());
    assert_eq!(audit.records().len(), 0);
    let host = canonicalize_server_name(b"app.example.test").expect("host");
    assert_eq!(
        backends.for_host(&host),
        teapot_core::flow::connection::UpstreamBackend::Native
    );
    let command = "teapot upstream backend set app.example.test impersonate";
    let advice = switch_advice(&notice);
    assert_eq!(advice.command.as_deref(), Some(command));
    assert!(advice.message.contains(command), "{}", advice.message);
    assert!(advice.message.contains(IMPERSONATE_LIMITS));
    assert!(
        ready(switch.consider(
            "app.example.test",
            "cloudflare",
            Some(teapot_core::flow::connection::UpstreamBackend::Native),
            None,
            BrowserFit::Usable
        ))
        .is_none(),
        "the advice is given once per host"
    );
}

/// bn-f05w8: the impersonate backend cannot send through an upstream proxy, so
/// neither setting switches a host there, and neither offers the switch; an
/// address is not told to use a name for it either.
#[test]
fn behind_an_upstream_proxy_nothing_switches_and_nothing_is_offered() {
    for auto_impersonate in [true, false] {
        for host in ["app.example.test", "192.0.2.7"] {
            let audit = Arc::new(MemorySink::new());
            let (switch, backends) = switcher(
                ChallengeConfig {
                    auto_impersonate,
                    ..ChallengeConfig::default()
                },
                true,
                immediate(audit.clone()),
            );
            let canonical = canonicalize_server_name(host.as_bytes()).expect("host");
            let mut scope = Scope::default();
            assert_eq!(scope.add(ScopeEntry::exact(&canonical)), Ok(true));
            switch.scope.replace(scope);
            let switch = switch.behind_upstream_proxy(true);
            let notice = ready(switch.consider(
                host,
                "cloudflare",
                Some(teapot_core::flow::connection::UpstreamBackend::Native),
                None,
                BrowserFit::Usable,
            ))
            .expect("first challenge notice");
            assert_eq!(notice.outcome, SwitchOutcome::UpstreamProxy, "{host}");
            assert_eq!(audit.records().len(), 0);
            assert_eq!(
                backends.for_host(&canonical),
                teapot_core::flow::connection::UpstreamBackend::Native
            );
            let advice = switch_advice(&notice);
            assert_eq!(advice.command, None);
            assert!(advice.message.contains("upstream proxy"), "{advice:?}");
            assert!(!advice.message.contains("backend set"), "{advice:?}");
        }
    }
}

#[test]
fn config_off_and_out_of_scope_stay_native_without_an_audit_row() {
    for (config, in_scope, outcome) in [
        (
            ChallengeConfig {
                auto_impersonate: false,
                ..ChallengeConfig::default()
            },
            true,
            SwitchOutcome::Disabled,
        ),
        (ChallengeConfig::default(), false, SwitchOutcome::OutOfScope),
    ] {
        let audit = Arc::new(MemorySink::new());
        let (switch, backends) = switcher(config, in_scope, immediate(audit.clone()));
        let notice = ready(switch.consider(
            "app.example.test",
            "cloudflare",
            Some(teapot_core::flow::connection::UpstreamBackend::Native),
            None,
            BrowserFit::Usable,
        ))
        .expect("notice");
        assert_eq!(notice.outcome, outcome);
        assert_eq!(audit.records().len(), 0);
        let host = canonicalize_server_name(b"app.example.test").expect("host");
        assert_eq!(
            backends.for_host(&host),
            teapot_core::flow::connection::UpstreamBackend::Native
        );
    }
}

#[test]
fn a_challenge_observed_on_impersonate_never_oscillates_the_backend() {
    let audit = Arc::new(MemorySink::new());
    let (switch, backends) = switcher(ChallengeConfig::default(), true, immediate(audit.clone()));
    let host = canonicalize_server_name(b"app.example.test").expect("host");
    backends.set_override(
        host.clone(),
        Some(teapot_core::flow::connection::UpstreamBackend::Impersonate),
    );

    assert!(
        ready(switch.consider(
            "app.example.test",
            "cloudflare",
            Some(teapot_core::flow::connection::UpstreamBackend::Impersonate),
            None,
            BrowserFit::Usable
        ))
        .is_none(),
        "an impersonate challenge is observation only"
    );
    assert_eq!(audit.records().len(), 0);
    assert_eq!(
        backends.for_host(&host),
        teapot_core::flow::connection::UpstreamBackend::Impersonate
    );
}

/// bn-2zg9: a clear returns exactly one host to native on every port and
/// turns automatic switching off for it; the next challenge is reported
/// once and switches nothing; other hosts keep their overrides.
#[cfg(feature = "impersonate")]
#[test]
fn a_cleared_host_stays_native_and_is_told_once_while_others_keep_their_override() {
    use teapot_core::flow::connection::UpstreamBackend::{Impersonate, Native};

    let audit = Arc::new(MemorySink::new());
    let (switch, backends) = switcher(
        ChallengeConfig {
            auto_impersonate: true,
            ..ChallengeConfig::default()
        },
        true,
        immediate(audit.clone()),
    );
    let host = canonicalize_server_name(b"app.example.test").expect("host");
    let other = canonicalize_server_name(b"other.example.test").expect("host");
    backends.set_override(other.clone(), Some(Impersonate));
    let switched = ready(switch.consider(
        "app.example.test",
        "cloudflare",
        Some(Native),
        Some(teapot_core::flow::FlowId(7)),
        BrowserFit::Usable,
    ))
    .expect("switch");
    assert_eq!(switched.outcome, SwitchOutcome::Switched);
    let listed = backends.runtime_overrides();
    let (_, live) = listed
        .iter()
        .find(|(h, _)| *h == host)
        .expect("listed override");
    let cause = live.cause.as_ref().expect("its cause");
    assert_eq!(
        (cause.vendor.as_str(), cause.flow),
        ("cloudflare", Some(teapot_core::flow::FlowId(7)))
    );

    let at = datetime!(2030-01-01 00:00 UTC);
    let removed = backends.clear_override(&host, at).expect("cleared");
    assert_eq!(removed.backend, Impersonate);
    assert_eq!(backends.for_host(&host), Native);
    assert_eq!(
        backends.for_host(&other),
        Impersonate,
        "another host is kept"
    );
    assert!(backends.auto_switch_off(&host));
    assert!(!backends.auto_switch_off(&other));
    let cleared = backends.cleared_overrides();
    assert_eq!(cleared.len(), 1);
    assert_eq!(cleared[0].1.at, at);
    assert_eq!(cleared[0].1.previous, removed, "the evidence is kept");
    assert_eq!(
        backends.clear_override(&host, at),
        Err(crate::upstream::backend::ClearRefused::NoOverride { already: true })
    );

    let rows = audit.records().len();
    let told = ready(switch.consider(
        "app.example.test",
        "cloudflare",
        Some(Native),
        Some(teapot_core::flow::FlowId(9)),
        BrowserFit::Usable,
    ))
    .expect("the first challenge after the clear is reported");
    assert_eq!(told.outcome, SwitchOutcome::Cleared);
    assert!(!told.switched());
    assert_eq!(told.flow, Some(9));
    let advice = switch_advice(&told);
    assert_eq!(
        advice.command.as_deref(),
        Some("teapot upstream backend set app.example.test impersonate")
    );
    assert!(advice.message.contains("flow 9"), "{}", advice.message);
    for _ in 0..3 {
        assert!(
            ready(switch.consider(
                "app.example.test",
                "cloudflare",
                Some(Native),
                None,
                BrowserFit::Usable
            ))
            .is_none(),
            "told once, then only recorded"
        );
    }
    assert_eq!(backends.for_host(&host), Native, "no oscillation");
    assert_eq!(audit.records().len(), rows, "no switch was audited again");
    // The switch's own install path refuses too, under the clear's lock.
    let cause = crate::upstream::backend::OverrideCause {
        vendor: "cloudflare".to_owned(),
        flow: None,
        at,
    };
    assert_eq!(
        backends.impersonate_if_native(host.clone(), cause, || Ok::<(), ()>(())),
        Ok(crate::upstream::backend::Install::AutoOff)
    );
    assert_eq!(backends.for_host(&host), Native);
}

/// bn-2zg9: a host config.toml sets has no runtime override to clear; the
/// refusal names the config key `upstream backend unset` takes.
#[test]
fn a_configured_backend_is_not_a_runtime_override() {
    use teapot_core::flow::connection::UpstreamBackend::{Impersonate, Native};
    use teapot_core::scope::HostPattern;

    let pattern = |text: &str| ScopeEntry::parse(text).expect("entry").host().clone();
    let backends = crate::upstream::backend::BackendChoice::new(
        [
            (pattern("*.cdn.example.test"), Impersonate),
            (pattern("app.example.test"), Impersonate),
        ]
        .into_iter()
        .collect::<std::collections::BTreeMap<HostPattern, _>>(),
    );
    let at = datetime!(2030-01-01 00:00 UTC);
    for (host, key) in [
        ("app.example.test", "app.example.test"),
        ("img.cdn.example.test", "*.cdn.example.test"),
    ] {
        let wire = canonicalize_server_name(host.as_bytes()).expect("host");
        assert_eq!(
            backends.clear_override(&wire, at),
            Err(crate::upstream::backend::ClearRefused::Configured {
                key: key.to_owned(),
                backend: Impersonate,
            })
        );
        assert_eq!(backends.for_host(&wire), Impersonate);
        let route = backends.route(&wire);
        assert_eq!(
            route.recovery().as_deref(),
            Some(
                format!(
                    "teapot upstream backend unset {}",
                    teapot_api::shell::word(key)
                )
                .as_str()
            )
        );
        assert!(
            route.hint().contains("restart the engine"),
            "{}",
            route.hint()
        );
    }
    let native = canonicalize_server_name(b"native.example.test").expect("host");
    assert_eq!(
        backends.clear_override(&native, at),
        Err(crate::upstream::backend::ClearRefused::NoOverride { already: false })
    );
    assert_eq!(backends.route(&native).recovery(), None);
    assert_eq!(backends.route(&native).hint(), "");
    assert_eq!(backends.for_host(&native), Native);
}

/// bn-2zg9: the refusal of an overridden host names the exact clear.
#[test]
fn an_override_route_names_the_clear_command() {
    use teapot_core::flow::connection::UpstreamBackend::Impersonate;

    let backends = crate::upstream::backend::BackendChoice::default();
    let host = canonicalize_server_name(b"app.example.test").expect("host");
    backends.set_override(host.clone(), Some(Impersonate));
    let route = backends.route(&host);
    let clear = "teapot upstream override clear app.example.test";
    assert_eq!(route.recovery().as_deref(), Some(clear));
    assert_eq!(
        route.recovery_line().as_ref().map(CommandLine::as_str),
        Some(clear)
    );
    let hint = route.hint();
    assert!(hint.contains(clear), "{hint}");
    assert!(hint.contains("nothing falls back to native"), "{hint}");
    let address = canonicalize_server_name(b"::ffff:127.0.0.1").expect("mapped");
    backends.set_override(address, Some(Impersonate));
    let plain = canonicalize_server_name(b"127.0.0.1").expect("address");
    assert_eq!(
        backends.for_host(&plain),
        Impersonate,
        "one key per address"
    );
    assert_eq!(
        backends
            .clear_override(&plain, datetime!(2030-01-01 00:00 UTC))
            .map(|o| o.backend),
        Ok(Impersonate)
    );
}

#[cfg(feature = "impersonate")]
#[derive(Debug)]
struct FailingAudit;

#[cfg(feature = "impersonate")]
impl AuditSink for FailingAudit {
    fn write(&self, _record: &AuditRecord) -> Result<(), AuditError> {
        Err(AuditError("writer unavailable".to_owned()))
    }
}

#[cfg(feature = "impersonate")]
#[test]
fn an_audit_failure_refuses_the_switch() {
    let (switch, backends) = switcher(
        ChallengeConfig {
            auto_impersonate: true,
            ..ChallengeConfig::default()
        },
        true,
        immediate(Arc::new(FailingAudit)),
    );
    let notice = ready(switch.consider(
        "app.example.test",
        "cloudflare",
        Some(teapot_core::flow::connection::UpstreamBackend::Native),
        None,
        BrowserFit::Usable,
    ))
    .expect("notice");
    assert_eq!(notice.outcome, SwitchOutcome::AuditUnavailable);
    let host = canonicalize_server_name(b"app.example.test").expect("host");
    assert_eq!(
        backends.for_host(&host),
        teapot_core::flow::connection::UpstreamBackend::Native
    );
}

#[cfg(feature = "impersonate")]
#[derive(Debug, Default)]
struct DelayedAudit {
    released: AtomicBool,
    writes: AtomicU64,
    waiter: Mutex<Option<Waker>>,
}

#[cfg(feature = "impersonate")]
impl DelayedAudit {
    fn release(&self) {
        self.released.store(true, Ordering::Release);
        let waiter = self
            .waiter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

#[cfg(feature = "impersonate")]
impl SwitchAudit for DelayedAudit {
    fn write_committed<'a>(
        &'a self,
        _record: &'a AuditRecord,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AuditError>> + Send + 'a>>
    {
        self.writes.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::poll_fn(|cx| {
            if self.released.load(Ordering::Acquire) {
                Poll::Ready(Ok(()))
            } else {
                *self.waiter.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(cx.waker().clone());
                Poll::Pending
            }
        }))
    }
}

#[cfg(feature = "impersonate")]
#[test]
fn scope_removed_while_audit_waits_refuses_the_override_and_retry_authority() {
    let host = canonicalize_server_name(b"app.example.test").expect("canonical host");
    let mut initial = Scope::default();
    assert_eq!(initial.add(ScopeEntry::exact(&host)), Ok(true));
    let scope = crate::gate::scope::ScopeSnapshot::new(initial);
    let backends = Arc::new(crate::upstream::backend::BackendChoice::default());
    let audit = Arc::new(DelayedAudit::default());
    let switch = ChallengeSwitcher::new(
        ChallengeConfig {
            auto_impersonate: true,
            ..ChallengeConfig::default()
        },
        Arc::clone(&backends),
        scope.clone(),
        audit.clone(),
        Arc::new(|| None),
        Arc::new(StepClock::default()),
    );

    let mut future = std::pin::pin!(switch.consider(
        "app.example.test",
        "cloudflare",
        Some(teapot_core::flow::connection::UpstreamBackend::Native),
        Some(teapot_core::flow::FlowId(43)),
        BrowserFit::Usable
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(future.as_mut().poll(&mut cx), Poll::Pending));
    assert_eq!(audit.writes.load(Ordering::Relaxed), 1);

    scope.replace(Scope::default());
    audit.release();
    let notice = match future.as_mut().poll(&mut cx) {
        Poll::Ready(Some(notice)) => notice,
        other => panic!("committed audit should complete the decision: {other:?}"),
    };
    assert_eq!(notice.outcome, SwitchOutcome::OutOfScope);
    assert!(
        !notice.switched(),
        "the sender must not authorize its retry"
    );
    assert_eq!(notice.undo, None);
    assert!(notice.message().contains("no longer in scope"));
    assert_eq!(
        backends.for_host(&host),
        teapot_core::flow::connection::UpstreamBackend::Native
    );
}

// ----- the prefix phase ------------------------------------------------------------

#[test]
fn an_ordinary_200_is_never_held_or_classified() {
    let c = bundled();
    let body = vec![b'x'; 100_000];
    let response = wire(200, &[], &body, Some(1000));
    let ran = run(
        stages(&c, false),
        &response,
        Pace {
            step: 1500,
            tick: Duration::ZERO,
        },
        &Arc::default(),
    );
    assert_eq!(c.held(), 0, "a 200 was held");
    assert_eq!(c.challenged(), 0);
    // Streamed as it came: every server read that completed a piece is
    // written to the client before the next server read.
    let first_body_write = ran
        .trace
        .iter()
        .position(|(written, _)| *written > 200)
        .expect("written");
    let (_, read) = ran.trace[first_body_write];
    assert!(read < 3000, "the first body bytes waited for {read} bytes");
    assert_eq!(
        ran.client(),
        plain(
            &response,
            Pace {
                step: 1500,
                tick: Duration::ZERO
            },
            false
        )
    );
    assert!(!ran.challenged());
}

#[test]
fn a_challenge_is_tagged_whatever_the_framing_coding_or_read_size() {
    for status_body in [(403, DATADOME), (503, CLOUDFLARE)] {
        let (status, body) = status_body;
        for coded in [false, true] {
            let (payload, headers): (Vec<u8>, Vec<(&str, &str)>) = if coded {
                (
                    gzip_stored(body, 17),
                    vec![("Content-Encoding", "gzip"), ("Content-Type", "text/html")],
                )
            } else {
                (body.to_vec(), vec![("Content-Type", "text/html")])
            };
            for chunked in [None, Some(1), Some(33)] {
                for step in [1, 5, 4096, usize::MAX] {
                    for wants_body in [false, true] {
                        let c = bundled();
                        let response = wire(status, &headers, &payload, chunked);
                        let pace = Pace {
                            step,
                            tick: Duration::ZERO,
                        };
                        let ran = run(stages(&c, wants_body), &response, pace, &Arc::default());
                        let case = format!(
                            "{status} coded={coded} chunked={chunked:?} step={step} buffered={wants_body}"
                        );
                        assert!(ran.challenged(), "{case}: {:?}", ran.tags());
                        assert_eq!(c.held(), 1, "{case}");
                        // Byte for byte what the client gets with no stage.
                        assert_eq!(ran.client(), plain(&response, pace, wants_body), "{case}");
                    }
                }
            }
        }
    }
}

#[test]
fn the_vendor_tag_goes_with_the_challenge_tag() {
    let c = bundled();
    let ran = run(
        stages(&c, false),
        &wire(403, &[], DATADOME, None),
        FAST,
        &Arc::default(),
    );
    let tags = ran.tags();
    assert!(tags.contains(&"challenge".to_owned()), "{tags:?}");
    assert!(tags.contains(&"challenge:datadome".to_owned()), "{tags:?}");
}

#[test]
fn an_ordinary_403_is_held_and_not_tagged() {
    let c = bundled();
    let response = wire(403, &[], ORDINARY_403, Some(7));
    let pace = Pace {
        step: 3,
        tick: Duration::ZERO,
    };
    let ran = run(stages(&c, false), &response, pace, &Arc::default());
    assert!(!ran.challenged());
    assert_eq!(c.held(), 1);
    assert_eq!(ran.client(), plain(&response, pace, false));
}

#[test]
fn a_marker_past_the_prefix_is_not_matched_however_the_body_streams() {
    // DataDome's signature reads the first 4 KiB: its marker starting at
    // byte 4090 crosses the boundary and must not match, also when the body
    // comes one byte per read (the hold sees exactly the prefix).
    let mut body = vec![b' '; 4090];
    body.extend_from_slice(b"captcha-delivery.com and var dd={");
    body.extend(std::iter::repeat_n(b' ', 20_000));
    for step in [1, 2, 4096, usize::MAX] {
        for chunked in [None, Some(1), Some(4091)] {
            let c = bundled();
            let response = wire(403, &[], &body, chunked);
            let pace = Pace {
                step,
                tick: Duration::ZERO,
            };
            let ran = run(stages(&c, false), &response, pace, &Arc::default());
            assert!(!ran.challenged(), "step={step} chunked={chunked:?}");
            assert_eq!(ran.client(), plain(&response, pace, false));
        }
    }
    // The same marker inside the prefix matches, also after a 1-byte first
    // piece.
    let mut body = b"<".to_vec();
    body.extend_from_slice(&vec![b' '; 3000]);
    body.extend_from_slice(b"captcha-delivery.com");
    for chunked in [Some(1), None] {
        let c = bundled();
        let ran = run(
            stages(&c, false),
            &wire(403, &[], &body, chunked),
            Pace {
                step: 1,
                tick: Duration::ZERO,
            },
            &Arc::default(),
        );
        assert!(ran.challenged(), "chunked={chunked:?}");
    }
}

#[test]
fn the_hold_ends_at_the_prefix_and_the_rest_streams_untouched() {
    let c = bundled();
    let mut body = DATADOME.to_vec();
    body.extend(std::iter::repeat_n(b'z', 200_000));
    let response = wire(403, &[], &body, Some(512));
    let pace = Pace {
        step: 512,
        tick: Duration::ZERO,
    };
    let ran = run(stages(&c, false), &response, pace, &Arc::default());
    assert!(ran.challenged());
    // Bytes reach the client once about 4 KiB of body was read, long before
    // the 200 KB body ended: the response was not buffered whole.
    let first = ran
        .trace
        .iter()
        .find(|(written, _)| *written > 0)
        .expect("written");
    assert!(
        first.1 < 8 * 1024,
        "first client write after {} bytes",
        first.1
    );
    assert_eq!(ran.client(), plain(&response, pace, false));
}

#[test]
fn a_slow_body_is_held_at_most_the_wait() {
    // One byte every 60 ms: the 200 ms wait ends the hold after a few bytes,
    // with no marker seen, and the rest streams on.
    let c = bundled();
    let clock = Arc::new(StepClock::default());
    let response = wire(403, &[], DATADOME, None);
    let pace = Pace {
        step: 1,
        tick: Duration::from_millis(60),
    };
    let ran = run(stages(&c, false), &response, pace, &clock);
    assert!(!ran.challenged(), "the marker came after the wait");
    let first = ran
        .trace
        .iter()
        .find(|(written, _)| *written > 0)
        .expect("written");
    let head_len = response.len() - DATADOME.len();
    assert!(
        first.1 <= head_len + 5,
        "held for {} body bytes",
        first.1 - head_len
    );
    assert_eq!(ran.client(), plain(&response, pace, false));
}

#[test]
fn the_deadline_input_releases_a_stalled_hold() {
    let c = bundled();
    let clock = Arc::new(StepClock::default());
    let shared: SharedClock = clock.clone();
    let mut ex = Exchange::new(ExchangeParts {
        clock: shared,
        facts: ConnectionFacts::default(),
        provenance: FlowProvenance::from_listener(ListenerRole::Main),
        stages: stages(&c, false),
        gate: Arc::new(UnboundGate),
        limits: BodyLimits::default(),
        next_hop: NextHop::Origin,
        started_at: NOW,
        client_cookies: None,
    });
    let mut client = MessageReader::requests(Limits::default());
    let mut request: &[u8] = b"GET / HTTP/1.1\r\nHost: a.example.test\r\n\r\n";
    while ex.wants() == Want::Request {
        match client.feed(request) {
            Step::Event {
                event, leftover, ..
            } => {
                ex.handle(Input::Request(event));
                request = leftover;
            }
            other => panic!("{other:?}"),
        }
    }
    let _ = ex.handle(Input::Connected(Upstream {
        server_addr: "192.0.2.10:80".parse().expect("addr"),
        server_tls: None,
        off_pass: false,
    }));
    let mut server = MessageReader::responses(b"GET", Limits::default());
    let mut bytes: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\nfirst";
    let mut client_bytes = Vec::new();
    while !bytes.is_empty() {
        match server.feed(bytes) {
            Step::Event {
                event, leftover, ..
            } => {
                for a in ex.handle(Input::Response(event)) {
                    if let Action::WriteClient(b) = a {
                        client_bytes.extend(b);
                    }
                }
                bytes = leftover;
            }
            _ => break,
        }
    }
    assert!(client_bytes.is_empty(), "nothing goes out while held");
    assert_eq!(ex.prefix_wait_left(), Some(Duration::from_millis(200)));
    clock.advance(Duration::from_millis(150));
    assert_eq!(ex.prefix_wait_left(), Some(Duration::from_millis(50)));
    // The loop's timer fired: the hold ends and the first piece goes out.
    for a in ex.handle(Input::PrefixDeadline) {
        if let Action::WriteClient(b) = a {
            client_bytes.extend(b);
        }
    }
    let text = String::from_utf8_lossy(&client_bytes).into_owned();
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.ends_with("first"), "{text}");
    assert_eq!(ex.prefix_wait_left(), None);
    assert_eq!(ex.wants(), Want::Response);
    // A late deadline is ignored.
    let late = ex.handle(Input::PrefixDeadline);
    assert!(late.is_empty(), "{late:?}");
}

#[test]
fn a_server_that_closes_inside_the_hold_ends_the_flow_as_without_it() {
    let response = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\npartial".to_vec();
    let c = bundled();
    let ran = run(stages(&c, false), &response, FAST, &Arc::default());
    assert_eq!(ran.client(), plain(&response, FAST, false));
    let ends: Vec<_> = ran
        .actions
        .iter()
        .filter_map(|a| match a {
            Action::Capture(CaptureEvent::End(end)) => Some(end.state),
            _ => None,
        })
        .collect();
    assert_eq!(ends.len(), 1, "{ends:?}");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Whatever the body, framing, coding and read size, the client gets
    /// exactly the bytes it gets with no classify stage.
    #[test]
    fn the_client_gets_the_same_bytes_with_and_without_the_hold(
        body in proptest::collection::vec(any::<u8>(), 0..12_000),
        status in prop_oneof![Just(200_u16), Just(403), Just(429), Just(503)],
        chunk in prop_oneof![Just(None), (1_usize..5000).prop_map(Some)],
        coded in any::<bool>(),
        step in prop_oneof![Just(1_usize), 2_usize..64, 64_usize..9000],
        wants_body in any::<bool>(),
    ) {
        let (payload, headers) = if coded {
            (gzip_stored(&body, 1000), vec![("Content-Encoding", "gzip")])
        } else {
            (body, Vec::new())
        };
        let response = wire(status, &headers, &payload, chunk);
        let pace = Pace { step, tick: Duration::ZERO };
        let c = bundled();
        let ran = run(stages(&c, wants_body), &response, pace, &Arc::default());
        prop_assert_eq!(ran.client(), plain(&response, pace, wants_body));
        if status == 200 {
            prop_assert_eq!(c.held(), 0);
        }
    }
}

// ----- host blocks -----------------------------------------------------------------

fn challenge() -> Blocked {
    Blocked::Challenge {
        vendor: "cloudflare".into(),
        signature: "cloudflare-interstitial".into(),
    }
}

#[test]
fn three_blocked_in_a_row_stop_a_host_and_an_answer_resets_the_count() {
    let mut blocks = HostBlocks::new(3);
    let c = challenge();
    assert_eq!(
        blocks.record("a.example", Some(&c)),
        HostVerdict::Blocked { consecutive: 1 }
    );
    assert_eq!(
        blocks.record("a.example", Some(&c)),
        HostVerdict::Blocked { consecutive: 2 }
    );
    assert_eq!(blocks.record("a.example", None), HostVerdict::Answered);
    assert_eq!(
        blocks.record("A.example", Some(&Blocked::EgressBlocked)),
        HostVerdict::Blocked { consecutive: 1 }
    );
    assert_eq!(
        blocks.record("b.example", Some(&c)),
        HostVerdict::Blocked { consecutive: 1 }
    );
    blocks.record("a.example", Some(&c));
    let HostVerdict::Stopped(stop) = blocks.record("a.example", Some(&c)) else {
        panic!("not stopped");
    };
    assert_eq!(stop.host, "a.example");
    assert_eq!(stop.consecutive, 3);
    assert!(stop.describe().contains("3 blocked responses in a row"));
    assert!(blocks.is_stopped("A.EXAMPLE"));
    assert!(!blocks.is_stopped("b.example"));
    assert_eq!(
        blocks.record("a.example", None),
        HostVerdict::AlreadyStopped
    );
    assert_eq!(blocks.stopped().len(), 1);
}

/// bn-3rvui (review cr-1m8c0f): the reviewer's sweep. One blocked response
/// from `extra`, then a cap's worth of other challenged hosts, three times
/// over. No count is evicted, so extra's third blocked response stops it;
/// once the table is full, the other hosts are the ones not recorded, and
/// admission skips them.
#[test]
fn a_sweep_of_other_hosts_never_erases_a_count() {
    const CAP: usize = 64;
    let c = challenge();
    let mut blocks = HostBlocks::with_cap(3, CAP);
    let mut verdicts = Vec::new();
    for round in 0..3 {
        verdicts.push(blocks.record("extra.example", Some(&c)));
        for i in 0..CAP {
            blocks.record(&format!("h{round}-{i}.example"), Some(&c));
        }
    }
    assert_eq!(
        &verdicts[..2],
        &[
            HostVerdict::Blocked { consecutive: 1 },
            HostVerdict::Blocked { consecutive: 2 }
        ]
    );
    assert!(
        matches!(&verdicts[2], HostVerdict::Stopped(s) if s.consecutive == 3),
        "{verdicts:?}"
    );
    assert!(blocks.is_stopped("EXTRA.example"), "a fourth is skipped");
    assert_eq!(blocks.tracked(), CAP, "nothing grows past the cap");
    assert!(
        blocks.untrackable("h2-0.example"),
        "a host not held is skipped"
    );
    assert!(blocks.untracked() > 0, "the result says the table was full");
}

/// bn-3rvui: bounded and fail closed. A table full of counts records no new
/// host and drops none; an answer frees its count's room. Full of stops
/// (at the real cap) the same, the clearance stop included, and no stop is
/// dropped.
#[test]
fn host_blocks_are_bounded_and_fail_closed() {
    let c = challenge();
    let mut blocks = HostBlocks::with_cap(3, 4);
    for i in 0..4 {
        blocks.record(&format!("h{i}.example"), Some(&c));
    }
    assert_eq!(
        blocks.record("extra.example", Some(&c)),
        HostVerdict::Untracked
    );
    assert_eq!(
        blocks.stop_after_clearance_retry("extra.example", &c),
        HostVerdict::Untracked
    );
    assert!(blocks.untrackable("extra.example"));
    assert!(
        !blocks.untrackable("h0.example"),
        "a host held still counts"
    );
    assert!(matches!(
        blocks.stop_after_clearance_retry("h0.example", &c),
        HostVerdict::Stopped(s) if s.consecutive == 2
    ));
    assert_eq!(blocks.tracked(), 4);
    assert_eq!(blocks.untracked(), 2);
    assert_eq!(blocks.record("h1.example", None), HostVerdict::Answered);
    assert!(!blocks.untrackable("extra.example"), "the answer made room");

    let mut full = HostBlocks::new(1);
    for i in 0..MAX_TRACKED_HOSTS {
        assert!(matches!(
            full.record(&format!("h{i}.example"), Some(&c)),
            HostVerdict::Stopped(_)
        ));
    }
    assert_eq!(
        full.record("extra.example", Some(&c)),
        HostVerdict::Untracked
    );
    assert_eq!(
        full.stop_after_clearance_retry("other.example", &c),
        HostVerdict::Untracked
    );
    assert!(full.untrackable("extra.example"), "admission skips it");
    assert!(
        !full.untrackable("h0.example"),
        "a stop is skipped as a stop"
    );
    assert!(full.is_stopped("h0.example"), "no stop is dropped");
    assert_eq!(full.stopped().len(), MAX_TRACKED_HOSTS);
    assert_eq!(full.tracked(), MAX_TRACKED_HOSTS);
    assert_eq!(full.untracked(), 2);
    let mut one = HostBlocks::new(0);
    assert!(matches!(one.record("x", Some(&c)), HostVerdict::Stopped(_)));
}

#[test]
fn blocked_serializes_with_its_reason() {
    let json = serde_json::to_value(challenge()).expect("json");
    assert_eq!(json["reason"], "challenge");
    assert_eq!(json["vendor"], "cloudflare");
    let json = serde_json::to_value(Blocked::EgressBlocked).expect("json");
    assert_eq!(json["reason"], "egress-blocked");
    assert_eq!(Blocked::EgressBlocked.reason(), EGRESS_BLOCKED);
}
