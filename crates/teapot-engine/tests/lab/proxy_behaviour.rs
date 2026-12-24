//! Proxy-behaviour test suite, plan 14 (bn-1jg).
//!
//! # Coverage
//!
//! Every case of plan 14 ("Proxy behaviour"), of bn-1jg's M0 list and of
//! the lead's hand-overs, with the test that covers it. "here" is this
//! file; the others are lab files that already covered the case on the
//! production path before this suite. `[ignored]` marks a test kept
//! `#[ignore]`d for a reported defect.
//!
//! | Case | Test |
//! |---|---|
//! | Event stream delivered event by event while open | here `an_event_stream_is_delivered_event_by_event_while_open`; streaming.rs `an_endless_event_stream_is_relayed_for_an_hour_event_by_event`, `a_quiet_event_stream_ends_at_its_own_idle_timeout` |
//! | `HEAD` with a non-zero `Content-Length` | here `head_with_a_non_zero_content_length_has_no_body_and_both_connections_go_on` |
//! | `Expect: 100-continue` | streaming.rs `expect_100_continue_is_forwarded_and_the_100_relayed`, `a_100_continue_then_an_early_answer_stops_the_upload` |
//! | `Proxy-Authorization` absent upstream; hop-by-hop and `Connection`-named headers; no `Via` or forwarding headers added | here `proxy_authorization_and_hop_by_hop_headers_never_reach_the_other_side` |
//! | Bare-IP HTTPS target | here `https_to_a_bare_ip_with_an_early_hello_or_not_ends_cleanly_without_close_notify`; connect.rs `https_through_connect_for_a_bare_ip` |
//! | Conflicting length headers refused, nothing forwarded, no tunnel | here `ambiguous_framing_is_refused_before_any_dial_and_nothing_behind_it_is_read` (22 shapes, with `CONNECT`), `a_malformed_request_in_a_pipeline_ends_it_and_nothing_after_is_forwarded`; relay.rs `conflicting_length_headers_get_400_and_reach_nothing` |
//! | Smuggling shapes with one reading forwarded as they crossed | here `shapes_with_one_reading_are_forwarded_and_recorded_as_they_crossed` |
//! | Body cut short mid-stream | here `an_upstream_that_ends_inside_the_body_closes_the_client_and_interrupts_the_flow`, `a_client_ending_inside_the_head_or_the_body_closes_everything_it_opened` |
//! | Decompression bomb | here `a_decompression_bomb_is_relayed_as_sent_and_never_inflated_past_the_limit` |
//! | Request aimed at teapot's own listener (absolute form, `Host`, `CONNECT`) | here `a_request_aimed_at_the_own_listener_is_refused_in_every_form` |
//! | M0: upstream close or reset before and inside the response head (502) | here `an_upstream_that_ends_before_or_inside_the_head_gives_502_and_an_error_flow` |
//! | M0: upstream close or reset after the head (close, interrupted) | here `an_upstream_that_ends_inside_the_body_closes_the_client_and_interrupts_the_flow` |
//! | M0: upstream stall before the head | here `an_upstream_stalling_before_the_head_gets_504_at_the_response_timeout` |
//! | M0: upstream stall mid-body, the task ends by itself; with the client leaving | here `an_upstream_stalling_mid_body_ends_at_the_upstream_idle_timeout_by_itself`, `a_client_leaving_while_the_upstream_stalls_closes_the_upstream_at_once` |
//! | M0: header, idle and upstream timeouts at their virtual time | here `the_header_timeout_counts_from_the_first_byte_even_for_a_dripping_client`, `a_request_body_that_stops_coming_gets_408_at_the_idle_timeout`, `the_idle_timeout_closes_a_kept_alive_client_at_its_virtual_time`, `a_client_that_stops_reading_ends_at_the_idle_timeout`, `the_upstream_connect_timeout_gives_504_at_its_virtual_time`, `an_upstream_stalling_before_the_head_gets_504_at_the_response_timeout`, `an_upstream_stalling_mid_body_ends_at_the_upstream_idle_timeout_by_itself`, `a_server_that_stops_reading_the_upload_gets_504_at_the_upstream_idle_timeout`, `a_stalled_client_handshake_ends_at_the_handshake_timeout` |
//! | M0: short reads and partial writes at 1, 2, 3, 7, 64 and 1,000 bytes | here `short_reads_and_partial_writes_change_nothing_at_the_http_level` (all four ends of every connection, plus seeded limits) |
//! | M0: `CONNECT` head split at every byte | here `a_connect_head_split_at_every_byte_is_read_the_same` |
//! | M0: `ClientHello` in the same segment as `CONNECT` | here `https_to_a_bare_ip_with_an_early_hello_or_not_ends_cleanly_without_close_notify`; connect.rs `every_early_hello_variant_completes_the_handshake` |
//! | M0: close without `close_notify` between requests is a clean end | here `https_to_a_bare_ip_with_an_early_hello_or_not_ends_cleanly_without_close_notify`; connect.rs `the_production_loop_serves_inside_and_a_close_without_close_notify_is_clean` |
//! | Pipelining | here `a_malformed_request_in_a_pipeline_ends_it_and_nothing_after_is_forwarded`, `short_reads_and_partial_writes_change_nothing_at_the_http_level` |
//! | Pool: no reuse after an error, across destinations, across TLS identity | here `an_upstream_connection_that_failed_is_never_reused`, `a_pooled_connection_never_serves_another_destination`, `a_pooled_tls_connection_never_serves_a_plain_request_to_the_same_address` |
//! | Retry once, only when safe | here `a_request_is_retried_on_a_fresh_connection_only_when_that_is_safe` |
//! | `204`, `304`, `1xx` | here `no_content_and_not_modified_have_no_body_whatever_the_length_says`, `interim_responses_reach_an_http11_client_and_never_an_http10_one` |
//! | Until-close bodies; trailers; ambiguous response framing | here `an_until_close_body_reaches_the_client_whole_and_the_connections_close`, `a_chunked_response_with_trailers_is_relayed_with_them`, `a_response_with_ambiguous_framing_gets_502_and_is_never_relayed` |
//! | Upgrades other than WebSocket | here `an_upgrade_other_than_websocket_is_relayed_raw_once_the_server_switches` |
//! | HTTP/1.0 clients and origins | here `interim_responses_reach_an_http11_client_and_never_an_http10_one`, `an_until_close_body_reaches_the_client_whole_and_the_connections_close`, `an_http10_client_that_asks_for_keep_alive_keeps_its_connection`, `an_http10_client_that_asks_for_keep_alive_is_told_its_connection_persists` |
//! | Absolute form and origin form | here `absolute_and_origin_form_both_go_out_in_origin_form_with_the_checked_host` |
//! | Half-closes and resets at each phase, both sides | here `a_client_ending_inside_the_head_or_the_body_closes_everything_it_opened`, `a_client_half_close_after_the_request_counts_as_the_client_leaving`, `a_client_leaving_mid_response_closes_the_upstream_and_interrupts_the_flow`, `an_origin_half_close_after_a_whole_answer_is_a_clean_end_of_that_connection`, and the upstream cases above |
//! | TLS: the client rejects the leaf | here `a_client_that_rejects_the_leaf_is_counted_recorded_and_reaches_no_origin`, `a_client_that_trusts_a_stale_ca_is_told_to_install_the_current_one` |
//! | TLS: the origin certificate is invalid | here `an_origin_certificate_that_fails_verification_gives_502_and_sends_nothing` |
//! | TLS: ALPN | here `alpn_settles_on_http11_and_a_client_offering_only_h2_fails_cleanly` |
//! | Captured bytes equal wire bytes (read through `FlowReader::read_body`) | every test here (`Store::flows`), and `streamed_bodies_are_captured_byte_for_byte_both_ways` |
//! | bn-22q (a): early answer to a buffered request | here `an_early_answer_reaches_the_client_and_the_rest_of_the_upload_is_not_sent`, `a_buffered_request_cut_by_an_early_answer_records_only_what_was_sent` |
//! | bn-22q (b): early answer to a streamed request | here `a_streamed_upload_cut_by_an_early_answer_records_only_what_was_sent` (also chunked) |
//! | bn-ude1 (1): `request_sent` over upstream TLS after a cut upload | here `over_tls_a_cut_upload_records_at_most_what_the_origin_decrypted_and_says_when_it_is_a_bound` |
//! | bn-ude1 (2): a request head cut mid-write | here `a_head_cut_mid_write_is_recorded_as_the_bytes_that_went_and_tagged_cut` |
//! | bn-22q (c): server closes unanswered during a streamed upload | here `a_server_closing_unanswered_during_a_streamed_upload_gives_a_clean_502` |
//! | bn-25s: slow and wedged store on the production path | not here: streaming.rs `a_slow_store_truncates_the_body_capture_and_the_flow_goes_on`, `a_wedged_store_holds_the_capture_only_for_its_bound` stay on `BodyCapture` with a scripted sink. The loop's `Flight` holds a concrete `FlowCapture<Sender>`, so a sink seam is a generic parameter through `relay::http1`, not a small change |
//! | Every flow reaches a final state; no task is left | every test here (`go`, `run_lab`, `Store::flows`) |
//!
//! # The harness
//!
//! Every scenario runs the engine's real `listener::serve` with the
//! production `Dispatcher` (so the proxy loop `relay::http1`, the pipeline
//! driver, `connect::serve` and the connector) on a `VirtualNet` listener, in
//! virtual time, with the gate in front and scripted origins on the same net.
//! What each end received is the net's own count (`Counted` ends above the
//! fault layer), never teapot's report. Flows are read back from a real store
//! (a capture supervisor in a small temporary directory): the head of each
//! message from `messages.raw_head`, the body through
//! `FlowReader::read_body`, and both are compared byte for byte with what
//! crossed the wire.
//!
//! Every run ends with the listener quiescent (no connection task left, no
//! straggler; the lab's own oracles also fail a run that leaks a task), and
//! every flow it stored in a final state. A fault case is a function of the
//! seed whose whole trace (client bytes, origin bytes, dials, flows,
//! counters) is checked by `SeedLoop` over 20 seeds, two runs each.

#![allow(
    clippy::type_complexity,
    reason = "scenario outputs are ad-hoc tuples, each read by one test"
)]

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_core::flow::FlowId;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::browser::gate::{
    Census, CloseCause, DRAIN_GRACE, GateChecked, Permitted, gated,
};
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::connect::ESTABLISHED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig, StatsSnapshot};
use teapot_engine::obs::counters::CountersSnapshot;
use teapot_engine::pipeline::stage::{
    RequestEdit, ResponseEdit, Stage, StageOutcome, StageSlot, Stages,
};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::streaming::StreamSettings;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::{HttpPeer, Peer, Step};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::split::Split;
use teapot_lab::vnet::{ConnSel, End, Initiator, NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::{BodyRead, Decoding, FlowReader, MAX_BODY_READ};
use teapot_store::record::MessageKind;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const ORIGIN: &str = "192.0.2.10:80";
const ORIGIN_B: &str = "192.0.2.20:80";
const TLS_ORIGIN: &str = "192.0.2.10:443";
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(7);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(9);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(11);
const UPSTREAM_IDLE: Duration = Duration::from_secs(13);
/// A virtual-time tolerance for "fired at": the loop's own steps.
const SLACK: Duration = Duration::from_millis(100);
/// The seeds every fault case runs under (each twice).
const SEEDS: std::ops::Range<u64> = 0..20;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const GET: &[u8] = b"GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

/// Virtual time since `t0` (nanoseconds).
fn since(cx: &Cx, t0: u64) -> Duration {
    Duration::from_nanos(cx.now().as_nanos() - t0)
}

fn about(got: Duration, want: Duration) -> bool {
    got >= want && got < want + SLACK
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The status line of a reply.
fn status_line(bytes: &[u8]) -> String {
    text(bytes).lines().next().unwrap_or_default().to_owned()
}

/// The body of a reply (everything after the first blank line).
fn body_of(bytes: &[u8]) -> Vec<u8> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or_else(Vec::new, |at| bytes[at + 4..].to_vec())
}

/// The head of a message (through its blank line).
fn head_of(bytes: &[u8]) -> Vec<u8> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or_else(|| bytes.to_vec(), |at| bytes[..at + 4].to_vec())
}

// ---- the store -------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = crate::store_fixture::acquire_empty(&dir, "proxy-behaviour");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                // /tmp is small: the lowest free-space floor, a small ceiling.
                budget: BudgetConfig {
                    max_store: 64 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("supervisor");
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer (every record committed) and reads every flow, its
    /// messages' raw heads and their bodies (through `FlowReader`).
    fn flows(&mut self) -> Vec<Flow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let reader = FlowReader::open(&self.dir).expect("reader");
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare("SELECT id, state, error, method, path, status FROM flows ORDER BY id")
            .expect("prepare");
        let rows: Vec<(i64, Flow)> = stmt
            .query_map((), |r| {
                Ok((
                    r.get(0)?,
                    Flow {
                        state: r.get(1)?,
                        error: r.get(2)?,
                        method: r.get(3)?,
                        path: r.get(4)?,
                        status: r.get(5)?,
                        tags: Vec::new(),
                        msgs: Vec::new(),
                    },
                ))
            })
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let mut msgs = conn
            .prepare(
                "SELECT kind, raw_head, body_completeness, body_observed FROM messages \
                 WHERE flow_id = ?1 ORDER BY id",
            )
            .expect("prepare");
        let mut tags = conn
            .prepare("SELECT tag FROM flow_tags WHERE flow_id = ?1 ORDER BY tag")
            .expect("prepare");
        rows.into_iter()
            .map(|(id, mut flow)| {
                let fid = FlowId::from_rowid(id).expect("id");
                flow.tags = tags
                    .query_map([id], |r| r.get(0))
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows");
                let heads: Vec<(String, Vec<u8>, Option<String>, Option<i64>)> = msgs
                    .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows");
                flow.msgs = heads
                    .into_iter()
                    .map(|(kind, raw_head, completeness, observed)| {
                        let body = completeness.map(|completeness| {
                            let read = reader
                                .read_body(
                                    fid,
                                    kind_of(&kind),
                                    BodyRead {
                                        decode: false,
                                        max_bytes: MAX_BODY_READ,
                                    },
                                )
                                .expect("read body")
                                .expect("a body");
                            assert!(!read.cut, "small bodies are read whole");
                            Body {
                                bytes: read.bytes,
                                completeness,
                                observed,
                            }
                        });
                        Msg {
                            kind,
                            raw_head,
                            body,
                        }
                    })
                    .collect();
                assert!(
                    flow.state != "live" && flow.state != "intercepted",
                    "every flow reaches a final state: {flow:?}"
                );
                flow
            })
            .collect()
    }

    /// The decoded response body of the only flow.
    fn decoded_response(&self) -> (Vec<u8>, bool, Decoding) {
        let reader = FlowReader::open(&self.dir).expect("reader");
        let read = reader
            .read_body(
                FlowId::from_rowid(1).expect("id"),
                MessageKind::Response,
                BodyRead {
                    decode: true,
                    max_bytes: MAX_BODY_READ,
                },
            )
            .expect("read")
            .expect("a body");
        (read.bytes, read.cut, read.decoding)
    }
}

fn kind_of(kind: &str) -> MessageKind {
    MessageKind::ALL
        .into_iter()
        .find(|k| k.as_str() == kind)
        .expect("a message kind")
}

/// One flow as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Flow {
    state: String,
    error: Option<String>,
    method: Option<String>,
    path: Option<String>,
    status: Option<i64>,
    tags: Vec<String>,
    msgs: Vec<Msg>,
}

impl Flow {
    fn kinds(&self) -> Vec<&str> {
        self.msgs.iter().map(|m| m.kind.as_str()).collect()
    }

    fn msg(&self, kind: &str) -> &Msg {
        self.msgs
            .iter()
            .find(|m| m.kind == kind)
            .unwrap_or_else(|| panic!("no {kind} in {self:?}"))
    }

    fn body(&self, kind: &str) -> &Body {
        self.msg(kind)
            .body
            .as_ref()
            .unwrap_or_else(|| panic!("no {kind} body in {self:?}"))
    }

    fn error(&self) -> &str {
        self.error.as_deref().unwrap_or_default()
    }
}

/// One message of a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Msg {
    kind: String,
    raw_head: Vec<u8>,
    body: Option<Body>,
}

/// A message body read back through `FlowReader::read_body`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Body {
    bytes: Vec<u8>,
    completeness: String,
    observed: Option<i64>,
}

// ---- the proxy ---------------------------------------------------------------------

/// The virtual network as the engine's dialer gives streams: every one
/// [`GateChecked`], as `upstream::dial::TcpDialer` does (bn-4ouw). Outside a
/// browser listener's gated task the check lets every byte through.
struct GatedNet {
    net: VirtualNet,
    /// Each upstream read flushes the stream first ([`Upstream`]).
    flush_on_read: bool,
    /// bn-23vf: each dial first waits this long, no I/O (a slow connector).
    hold: Duration,
}

/// An upstream stream of the lab: gate-checked, as the engine dialer's.
/// With `flush_on_read` each read first flushes through the gate, as a TLS
/// stream's read does when it has TLS output to send (a `KeyUpdate`
/// answer): a read the gate can refuse.
struct Upstream {
    inner: GateChecked<NetStream>,
    flush_on_read: bool,
}

impl AsyncRead for Upstream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.flush_on_read {
            match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl Dial for GatedNet {
    type Stream = Upstream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Self::Stream, DialError> {
        if !self.hold.is_zero() {
            sleep(cx.now(), self.hold).await;
        }
        // The connect is a permitted effect too, as `TcpDialer`'s is.
        let net = &self.net;
        let connect =
            Permitted::new(
                async move { net.dial(cx, addr, timeout).await.map_err(io::Error::other) },
            );
        match connect.await {
            Ok(stream) => Ok(Upstream {
                inner: GateChecked(stream),
                flush_on_read: self.flush_on_read,
            }),
            Err(e) => Err(match e.downcast::<DialError>() {
                Ok(dial) => dial,
                Err(e) => DialError::from_io(addr, e),
            }),
        }
    }
}

#[derive(Clone, Default)]
struct Opts {
    gate: GateSettings,
    capture: Option<CaptureHandle>,
    tls: Option<Pki>,
    /// Pipeline stages; with [`wants_bodies`] request bodies are buffered.
    stages: Option<Stages>,
    scope_origin: bool,
    /// bn-4ouw: the browser sandbox gate the listener holds.
    sandbox: Option<SandboxGate>,
    /// bn-4ouw: each upstream read flushes through the gate first
    /// ([`Upstream`]).
    flush_on_read: bool,
    /// bn-23vf: each dial waits this long first ([`GatedNet`]), and the
    /// connect timeout is long enough for it.
    dial_hold: Option<Duration>,
    /// bn-23vf: interception offers HTTP/2 to the client.
    http2: bool,
}

/// A stage that wants both bodies whole, so they are buffered.
#[derive(Debug)]
struct WantsBodies;

impl Stage for WantsBodies {
    fn name(&self) -> &'static str {
        "wants-bodies"
    }

    fn wants_request_body(&self) -> bool {
        true
    }

    fn wants_response_body(&self) -> bool {
        true
    }
}

fn wants_bodies() -> Stages {
    Stages::new(vec![(
        StageSlot::Rules,
        Arc::new(WantsBodies) as Arc<dyn Stage>,
    )])
}

/// TLS for `CONNECT` scenarios: teapot's CA (the minter) and the origins'
/// CA (what the connector trusts).
#[derive(Clone)]
struct Pki {
    teapot: LabPki,
    origin: LabPki,
}

impl Pki {
    /// Both made at the lab clock's base date, so the bytes repeat per seed.
    fn new(seed: u64) -> Self {
        let clock = LabClock::default().shared();
        Self {
            teapot: LabPki::new(seed, clock.clone()).expect("teapot pki"),
            origin: LabPki::new(seed + 1, clock).expect("origin pki"),
        }
    }
}

/// One origin connection as the origin saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OriginConn {
    addr: SocketAddr,
    received: Vec<u8>,
    sent: Vec<u8>,
    /// Byte counts (what [`ciphertext`] keeps).
    received_len: u64,
    sent_len: u64,
    /// The engine dropped (closed) its end.
    closed_by_engine: bool,
}

/// Everything a run gave: the client's result, what each origin connection
/// carried, the dials, the stored flows, and the engine's counters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Trace<T> {
    out: T,
    origins: Vec<OriginConn>,
    dials: Vec<SocketAddr>,
    flows: Vec<Flow>,
    stats: StatsSnapshot,
    counters: CountersSnapshot,
}

impl<T> Trace<T> {
    fn origin(&self, i: usize) -> &OriginConn {
        self.origins
            .get(i)
            .unwrap_or_else(|| panic!("no origin connection {i}: {:?}", self.origins))
    }

    fn flow(&self) -> &Flow {
        assert_eq!(self.flows.len(), 1, "{:?}", self.flows);
        &self.flows[0]
    }
}

/// Runs the engine on `net` with `opts` (and a store when `store`), the
/// client scenario `client`, then shuts down; asserts the listener stopped
/// quiescent with no connection left.
fn go<T, F, Fut>(
    seed: u64,
    net: &VirtualNet,
    opts: Opts,
    store: bool,
    client: F,
) -> LabRun<Trace<T>>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let mut st = store.then(Store::start);
    let opts = Opts {
        capture: st.as_ref().map(Store::handle),
        ..opts
    };
    let run = run_lab(seed, net, opts, client);
    let flows = st.as_mut().map_or_default(Store::flows);
    let origins = net
        .connections()
        .into_iter()
        .filter(|c| c.initiator == Initiator::Engine)
        .map(|c| OriginConn {
            addr: c.addr,
            received: c.far.received,
            sent: c.far.sent,
            received_len: c.far.bytes_in,
            sent_len: c.far.bytes_out,
            closed_by_engine: c.near.dropped,
        })
        .collect();
    let dials = net.dials().into_iter().map(|d| d.addr).collect();
    let LabRun { output, report } = run;
    let (out, stats, counters) = output;
    assert_eq!(stats.active, 0, "no connection left: {stats:?}");
    LabRun {
        output: Trace {
            out,
            origins,
            dials,
            flows,
            stats,
            counters,
        },
        report,
    }
}

fn run_lab<T, F, Fut>(
    seed: u64,
    net: &VirtualNet,
    opts: Opts,
    client: F,
) -> LabRun<(T, StatsSnapshot, CountersSnapshot)>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let net = net.clone();
    Lab::new("proxy-behaviour")
        .workers(2)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let gate = Arc::new(Gate::unbound(opts.gate, clock.clone()));
            if opts.scope_origin {
                let mut scope = Scope::default();
                scope
                    .add(ScopeEntry::parse("192.0.2.10").expect("scope entry"))
                    .expect("add scope");
                gate.scope().replace(scope);
            }
            let tls = opts.tls.as_ref().map(|pki| {
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.origin.root().cert_der().to_vec()]),
                )
                .expect("upstream tls")
            });
            let minter = Arc::new(opts.tls.as_ref().map_or_else(MinterSlot::default, |pki| {
                MinterSlot::new(pki.teapot.minter())
            }));
            let ctx = ConnContext {
                capture: opts.capture,
                sandbox_gate: opts.sandbox,
                interception: Arc::new(
                    teapot_engine::tls::intercept::Interception::default()
                        .with_http2(opts.http2.then(teapot_engine::h2::driver::Limits::default)),
                ),
                minter,
                relay: RelayTimeouts {
                    upstream_response: RESPONSE_TIMEOUT,
                    upstream_idle: UPSTREAM_IDLE,
                    capture_give_up: Duration::from_secs(30),
                },
                streaming: StreamSettings {
                    stages: opts.stages.unwrap_or_default(),
                    ..StreamSettings::default()
                },
                ..ConnContext::new(
                    clock,
                    Arc::new(NoResolver),
                    Arc::new(GatedNet {
                        net: net.clone(),
                        flush_on_read: opts.flush_on_read,
                        hold: opts.dial_hold.unwrap_or_default(),
                    }),
                    ConnSettings {
                        upstream_timeout: opts.dial_hold.map_or(CONNECT_TIMEOUT, |hold| hold * 2),
                        ..ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT)
                    },
                )
            }
            .with_relay(RelayParts {
                tls,
                ..RelayParts::new(gate, vec![addr(PROXY)])
            });
            let counters = Arc::clone(&ctx.counters);
            let stats = Arc::new(ListenerStats::default());
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let serve_stats = Arc::clone(&stats);
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        Arc::new(ctx),
                        ServeConfig {
                            max_connections: 16,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        serve_stats,
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let out = client(cx.clone(), net.clone()).await;
            // Connections the client left end by themselves first (the
            // longest is a lingering close's silence bound).
            sleep(cx.now(), Duration::from_secs(40)).await;
            let stats_before = stats.snapshot();
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            assert_eq!(report.stragglers, 0);
            peers.stop(&cx).await;
            (out, stats_before, counters.snapshot())
        })
}

/// The 20-seed check of a fault case: each seed twice, same trace and
/// schedule, and at least two schedules across the seeds.
fn seeds<T: Eq + std::fmt::Debug>(case: impl FnMut(u64) -> LabRun<Trace<T>>) {
    let summary = SeedLoop::new(SEEDS).check(case);
    assert_eq!(summary.seeds, 20);
}

/// [`seeds`] for a case with nothing to interleave (one client and no
/// origin connection, so every task waits on the one before it): every seed
/// gives the one schedule, and the check is that it and the trace repeat.
/// The other cases show the seed does change schedules.
fn seeds_sequential<T: Eq + std::fmt::Debug>(case: impl FnMut(u64) -> LabRun<Trace<T>>) {
    let summary = SeedLoop::new(SEEDS).min_distinct_schedules(1).check(case);
    assert_eq!(summary.seeds, 20);
}

/// A TLS run's trace: the origins' ciphertext is not deterministic (ring
/// draws its own randomness), only its lengths are (plan 14), so only the
/// lengths are kept.
fn ciphertext<T>(mut run: LabRun<Trace<T>>) -> LabRun<Trace<T>> {
    for origin in &mut run.output.origins {
        origin.received.clear();
        origin.sent.clear();
    }
    run
}

fn client(net: &VirtualNet) -> NetStream {
    net.client(addr(PROXY)).expect("client")
}

/// Reads until end of stream (or an error).
async fn read_all(stream: &mut NetStream) -> Vec<u8> {
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got).await;
    got
}

/// Reads until `got` ends with `end` (or end of stream).
async fn read_until(stream: &mut NetStream, end: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    while !got.ends_with(end) {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

/// A client that sends `request` in one write and reads to the end.
fn send_and_read_all(
    request: Vec<u8>,
) -> impl FnOnce(Cx, VirtualNet) -> std::pin::Pin<Box<dyn Future<Output = Vec<u8>> + Send>> {
    move |_cx, net| {
        Box::pin(async move {
            let mut c = client(&net);
            c.write_all(&request).await.expect("write");
            read_all(&mut c).await
        })
    }
}

/// A client that sends `request` and reads until `end`, then leaves.
fn send_and_read_until(
    request: Vec<u8>,
    end: &'static [u8],
) -> impl FnOnce(Cx, VirtualNet) -> std::pin::Pin<Box<dyn Future<Output = Vec<u8>> + Send>> {
    move |_cx, net| {
        Box::pin(async move {
            let mut c = client(&net);
            c.write_all(&request).await.expect("write");
            read_until(&mut c, end).await
        })
    }
}

fn origin_ok(net: &VirtualNet) {
    net.peer(addr(ORIGIN), Peer::http(HttpPeer::new().respond(OK)));
}

/// An origin that answers each request with `response` and reads the next.
fn origin_answers(net: &VirtualNet, at: &str, response: &'static [u8]) {
    net.peer(addr(at), Peer::http(HttpPeer::new().respond(response)));
}

/// An origin script: read the request head, then the `steps`.
fn origin_script(net: &VirtualNet, steps: Vec<Step>) {
    let mut all = vec![Step::read_until("\r\n\r\n")];
    all.extend(steps);
    net.peer(addr(ORIGIN), Peer::script(all));
}

// ---- plan 14: the listed cases -------------------------------------------------------

/// `HEAD` with `Content-Length: 100`: no body is read or relayed, and the
/// next request on both kept-alive connections is answered at once.
#[test]
fn head_with_a_non_zero_content_length_has_no_body_and_both_connections_go_on() {
    const HEAD_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n";
    const HEAD: &[u8] = b"HEAD /h HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n";
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, HEAD_REPLY);
    let ran = go(1, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        let mut got = Vec::new();
        for _ in 0..2 {
            c.write_all(HEAD).await.expect("write");
            got.push(read_until(&mut c, b"\r\n\r\n").await);
        }
        // Nothing follows either head.
        let t0 = cx.now().as_nanos();
        let rest = read_all(&mut c).await;
        (got, rest, since(&cx, t0))
    })
    .output;
    assert_eq!(ran.out.0, vec![HEAD_REPLY.to_vec(); 2]);
    assert_eq!(ran.out.1, b"");
    assert!(about(ran.out.2, IDLE_TIMEOUT), "{:?}", ran.out.2);
    assert_eq!(ran.dials.len(), 1, "one upstream connection, reused");
    assert_eq!(ran.origin(0).received, [HEAD, HEAD].concat());
    assert_eq!(ran.flows.len(), 2);
    for flow in &ran.flows {
        assert_eq!(flow.state, "complete", "{flow:?}");
        assert!(flow.msg("response").body.is_none(), "{flow:?}");
        assert!(flow.msg("response_sent").body.is_none(), "{flow:?}");
        assert_eq!(flow.msg("response").raw_head, HEAD_REPLY);
    }
}

const HOP_REQUEST: &[u8] = b"GET http://192.0.2.10/h?q=1 HTTP/1.1\r\n\
Host: 192.0.2.10\r\n\
Proxy-Authorization: Basic c2VjcmV0OnNlY3JldA==\r\n\
Proxy-Connection: keep-alive\r\n\
Connection: X-Secret, keep-alive\r\n\
X-Secret: s3cr3t\r\n\
Keep-Alive: timeout=5\r\n\
TE: trailers\r\n\
X-Keep: 1\r\n\r\n";

const HOP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
Connection: X-Internal\r\n\
X-Internal: 10.0.0.7\r\n\
Keep-Alive: timeout=5\r\n\
Proxy-Authenticate: Basic realm=\"inner\"\r\n\
Content-Length: 2\r\n\r\nok";

/// Proxy credentials never reach the target (plan 6.2): `Proxy-Authorization`,
/// `Proxy-Connection`, the hop-by-hop headers and every header the
/// `Connection` header names are removed both ways; the absolute-form target
/// becomes origin form; nothing is added (no `Via`, no `Forwarded`, no
/// `X-Forwarded-*`: the plan adds none). The flow keeps both versions,
/// each exactly as it crossed its wire.
#[test]
fn proxy_authorization_and_hop_by_hop_headers_never_reach_the_other_side() {
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, HOP_RESPONSE);
    let ran = go(
        2,
        &net,
        Opts::default(),
        true,
        send_and_read_until(HOP_REQUEST.to_vec(), b"ok"),
    )
    .output;
    let upstream = &ran.origin(0).received;
    assert_eq!(
        text(upstream),
        "GET /h?q=1 HTTP/1.1\r\nHost: 192.0.2.10\r\nConnection: keep-alive\r\nX-Keep: 1\r\n\r\n"
    );
    let reply = text(&ran.out);
    // teapot's own persistence for the client hop, where the server's
    // `Connection` was (`codec::serialize`).
    assert_eq!(
        reply,
        "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok"
    );
    for added in ["via:", "forwarded:", "x-forwarded"] {
        assert!(
            !text(upstream).to_ascii_lowercase().contains(added),
            "{added}"
        );
        assert!(!reply.to_ascii_lowercase().contains(added), "{added}");
    }
    let flow = ran.flow();
    assert_eq!(flow.msg("request").raw_head, HOP_REQUEST);
    assert_eq!(&flow.msg("request_sent").raw_head, upstream);
    assert_eq!(flow.msg("response").raw_head, head_of(HOP_RESPONSE));
    assert_eq!(flow.msg("response_sent").raw_head, head_of(&ran.out));
    assert_eq!(flow.body("response").bytes, b"ok");
    assert_eq!(flow.body("response_sent").bytes, b"ok");
}

/// The relay serializes even an unedited head, but records both wire heads.
#[test]
fn whitespace_and_empty_values_are_normalized_and_both_wires_recorded() {
    let request = b"GET / HTTP/1.1\r\nHost: 192.0.2.10\r\n\
        x-Odd-CASE:  spaced \t\r\nX-Empty:\r\nX-Blank: \t \r\nX-Odd-Case:\t\xff\t z \t\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nX-Odd:  answer \t\r\nX-Empty:\r\nX-Blank: \t \r\n\
        x-odd: \x80 \t\r\nX-Fold: one \t\r\n\ttwo\r\nContent-Length: 2\r\n\r\nok";
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, response);
    let ran = go(
        92,
        &net,
        Opts::default(),
        true,
        send_and_read_until(request.to_vec(), b"ok"),
    )
    .output;
    let upstream = &ran.origin(0).received;
    assert_eq!(
        upstream,
        b"GET / HTTP/1.1\r\nHost: 192.0.2.10\r\n\
          x-Odd-CASE: spaced\r\nX-Empty: \r\nX-Blank: \r\nX-Odd-Case: \xff\t z\r\n\r\n"
    );
    assert_eq!(
        ran.out,
        b"HTTP/1.1 200 OK\r\nX-Odd: answer\r\nX-Empty: \r\nX-Blank: \r\n\
          x-odd: \x80\r\nX-Fold: one two\r\nContent-Length: 2\r\n\r\nok"
    );
    let flow = ran.flow();
    assert_eq!(flow.msg("request").raw_head, request);
    assert_eq!(&flow.msg("request_sent").raw_head, upstream);
    assert_eq!(flow.msg("response").raw_head, head_of(response));
    assert_eq!(flow.msg("response_sent").raw_head, head_of(&ran.out));
}

#[derive(Debug)]
struct EditHeaders;
impl Stage for EditHeaders {
    fn name(&self) -> &'static str {
        "edit-headers"
    }
    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        edit.headers_mut().set(b"X-Change", b" \tnew \t".to_vec());
        StageOutcome::Continue
    }
    fn response_headers(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        edit.headers_mut().set(b"X-Change", b" \tnew \t".to_vec());
        StageOutcome::Continue
    }
}

#[test]
fn edited_heads_keep_received_bytes_and_serialize_the_edits() {
    let request = b"GET / HTTP/1.1\r\nHost: 192.0.2.10\r\nX-Change:  old \t\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nX-Change:  old \t\r\nContent-Length: 2\r\n\r\nok";
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, response);
    let stages = Stages::new(vec![(StageSlot::Rules, Arc::new(EditHeaders))]);
    let ran = go(
        93,
        &net,
        Opts {
            stages: Some(stages),
            scope_origin: true,
            ..Opts::default()
        },
        true,
        send_and_read_until(request.to_vec(), b"ok"),
    )
    .output;
    let upstream = &ran.origin(0).received;
    assert_eq!(
        upstream,
        b"GET / HTTP/1.1\r\nHost: 192.0.2.10\r\nX-Change: new\r\n\r\n"
    );
    assert_eq!(
        ran.out,
        b"HTTP/1.1 200 OK\r\nX-Change: new\r\nContent-Length: 2\r\n\r\nok"
    );
    let flow = ran.flow();
    assert_eq!(flow.msg("request").raw_head, request);
    assert_eq!(&flow.msg("request_sent").raw_head, upstream);
    assert_eq!(flow.msg("response").raw_head, head_of(response));
    assert_eq!(flow.msg("response_sent").raw_head, head_of(&ran.out));
}

#[test]
fn folded_request_is_refused_and_its_received_head_is_recorded() {
    let request = b"GET / HTTP/1.1\r\nHost: 192.0.2.10\r\nX-Fold: one\r\n two\r\n\r\n";
    let ran = refused(94, request);
    assert!(text(&ran.out).starts_with("HTTP/1.1 400 "));
    assert_eq!(ran.flow().msg("request").raw_head, request);
    assert!(!ran.flow().kinds().contains(&"request_sent"));
}

/// Origin form with a `Host` and absolute form with a different `Host`: both
/// go out in origin form, and `Host` is the authority teapot checked (the
/// target's, RFC 9112 3.2.2).
#[test]
fn absolute_and_origin_form_both_go_out_in_origin_form_with_the_checked_host() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = go(3, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"GET /o HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n")
            .await
            .expect("write");
        let first = read_until(&mut c, b"ok").await;
        c.write_all(b"GET http://192.0.2.10:80/a HTTP/1.1\r\nhost: 192.0.2.10\r\nHOST: other.example\r\n\r\n")
            .await
            .expect("write");
        let second = read_until(&mut c, b"\r\n\r\n").await;
        (first, second)
    })
    .output;
    assert_eq!(ran.out.0, OK);
    let received = text(&ran.origin(0).received);
    assert!(
        received.starts_with("GET /o HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n"),
        "{received}"
    );
    // Two Host headers that disagree are refused before any dial (plan 14,
    // pass gate: "two Host headers that disagree").
    assert_eq!(ran.dials.len(), 1);
    assert!(
        status_line(&ran.out.1).starts_with("HTTP/1.1 4"),
        "{}",
        text(&ran.out.1)
    );
    assert_eq!(ran.flows.len(), 2);
}

/// An event stream reaches the client one event at a time while it stays
/// open; covered at length (an hour, event by event) in `streaming.rs`. Here
/// the 20-seed check of the short version, with each event's bytes read back
/// from the store.
fn event_stream(seed: u64) -> LabRun<Trace<Vec<(u64, Vec<u8>)>>> {
    let net = VirtualNet::new();
    let mut steps = vec![Step::write(
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
    )];
    for i in 0..3 {
        steps.push(Step::Sleep(Duration::from_secs(2)));
        steps.push(Step::write(format!("8\r\ndata: {i}\n\r\n")));
    }
    steps.push(Step::Sleep(Duration::from_secs(2)));
    steps.push(Step::write(b"0\r\n\r\n"));
    origin_script(&net, steps);
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"GET /events HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n")
            .await
            .expect("write");
        let t0 = cx.now().as_nanos();
        let mut events = Vec::new();
        let mut buf = [0_u8; 1024];
        loop {
            match c.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    events.push((since(&cx, t0).as_secs(), buf[..n].to_vec()));
                    if buf[..n].ends_with(b"0\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        events
    })
}

#[test]
fn an_event_stream_is_delivered_event_by_event_while_open() {
    let ran = event_stream(4).output;
    let events = &ran.out;
    // The head, then each event at its own virtual second, then the end.
    let times: Vec<u64> = events.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, [0, 2, 4, 6, 8], "{events:?}");
    assert_eq!(events[1].1, b"8\r\ndata: 0\n\r\n");
    assert_eq!(events[3].1, b"8\r\ndata: 2\n\r\n");
    let flow = ran.flow();
    assert_eq!(flow.state, "complete");
    assert_eq!(flow.body("response").bytes, b"data: 0\ndata: 1\ndata: 2\n");
    assert_eq!(
        flow.body("response_sent").bytes,
        b"data: 0\ndata: 1\ndata: 2\n"
    );
    seeds(event_stream);
}

/// A gzip-in-gzip body of 269 bytes that inflates to 64 MiB, relayed: the
/// relay never decodes (the client gets the 269 bytes exactly), the capture
/// holds those 269 bytes, and a decoded read stops at the ratio limit (1,000
/// times the input, past the 1 MiB floor) instead of producing 64 MiB.
#[test]
fn a_decompression_bomb_is_relayed_as_sent_and_never_inflated_past_the_limit() {
    let bomb = bomb();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\ncontent-encoding: gzip, gzip\r\ncontent-length: {}\r\n\r\n",
        bomb.len()
    )
    .into_bytes();
    response.extend_from_slice(&bomb);
    let response: &'static [u8] = Box::leak(response.into_boxed_slice());
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, response);
    let mut store = Store::start();
    let opts = Opts {
        capture: Some(store.handle()),
        ..Opts::default()
    };
    let ran = run_lab(5, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let mut got = Vec::new();
        let mut buf = [0_u8; 1024];
        while got.len() < response.len() {
            match c.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        got
    })
    .output;
    assert_eq!(ran.0, response, "relayed byte for byte, still coded");
    let flows = store.flows();
    assert_eq!(flows[0].state, "complete");
    assert_eq!(flows[0].body("response").bytes, bomb);
    assert_eq!(flows[0].body("response_sent").bytes, bomb);
    let (decoded, cut, decoding) = store.decoded_response();
    assert!(cut, "{decoding:?}");
    assert!(
        decoded.len() <= MAX_BODY_READ,
        "bounded by the read: {}",
        decoded.len()
    );
    match decoding {
        Decoding::Decoded { status, .. } => {
            assert!(format!("{status:?}").contains("Truncated"), "{status:?}");
        }
        other => panic!("{other:?}"),
    }
}

/// gzip(gzip(64 MiB of zeros)), made with zlib level 9.
fn bomb() -> Vec<u8> {
    const HEX: &str = "1f8b0800000000000203eddcaf4e427114c0f18b5c37261b622019e4118814061acc06cd8e0720926573260b2f41666373b3d27803b4d9fd139c33392fdcfb18bff3f9a4934f3c3bfb9e3d36b2d241fd635dabed87d9fc7ff9d538ca00000080c4cd5eefebe53120eb16dbcbab1b0000002075e3e3565e1d05fe6e4fcfad0300000092f730e8b7ab0f81efbb496e1d00000090bcceefdba8ba056c8aa7936bfb00000080e4bd080600000040288201000000108b6000000000c4221800000000c10806000000402c8201000000108b6000000000c4221800000000c10806000000402c820100000010cb62d0ef968f01ed9f623abc38cc00000088e4b9f9d97b5fed877c073c4cecfae2fe0000";
    (0..HEX.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&HEX[i..i + 2], 16).expect("hex"))
        .collect()
}

/// A request aimed at teapot's own listener, in each form it can take, is
/// refused with `403 loop-detected` and reaches no peer; a `CONNECT` to the
/// listener opens no tunnel.
#[test]
fn a_request_aimed_at_the_own_listener_is_refused_in_every_form() {
    for (seed, request) in [
        &b"GET http://127.0.0.1:8080/ HTTP/1.1\r\nhost: 127.0.0.1:8080\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nhost: 127.0.0.1:8080\r\n\r\n",
        b"GET http://127.0.0.1:8080/x HTTP/1.0\r\n\r\n",
        b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nhost: 127.0.0.1:8080\r\n\r\n",
    ]
    .into_iter()
    .enumerate()
    {
        let net = VirtualNet::new();
        origin_ok(&net);
        let ran = go(
            seed as u64,
            &net,
            Opts::default(),
            true,
            send_and_read_all(request.to_vec()),
        )
        .output;
        assert_eq!(
            status_line(&ran.out),
            "HTTP/1.1 403 Forbidden",
            "{}",
            text(request)
        );
        assert!(
            text(&ran.out).contains("code: loop-detected"),
            "{}",
            text(&ran.out)
        );
        net.assert_no_dials();
        assert!(
            ran.flows.iter().all(|f| f.state == "error"),
            "{:?}",
            ran.flows
        );
    }
}

// ---- request smuggling shapes ---------------------------------------------------------

/// What happens to a request shape: refused with this status, nothing
/// dialled, the flow `malformed` with the head kept as received.
fn refused(seed: u64, request: &[u8]) -> Trace<Vec<u8>> {
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = go(
        seed,
        &net,
        Opts::default(),
        true,
        send_and_read_all(request.to_vec()),
    )
    .output;
    net.assert_no_dials();
    net.assert_no_peer_reached();
    ran
}

/// Every ambiguous or invalid framing is refused before any dial (plan 6.2,
/// "forwarding requires one unambiguous framing"): one `400` (`431` for a
/// head over a limit), the connection closed so a smuggled second request
/// behind it is never read as a request, no tunnel, and the flow kept as
/// `malformed` with the head as the client sent it.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one table of request shapes, each with its expected refusal"
)]
fn ambiguous_framing_is_refused_before_any_dial_and_nothing_behind_it_is_read() {
    let smuggled = "GET /admin HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n";
    let cases: Vec<(&str, String, u16)> = vec![
        (
            "content-length with transfer-encoding",
            format!(
                "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 6\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n{smuggled}"
            ),
            400,
        ),
        (
            "transfer-encoding then content-length",
            format!(
                "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked\r\ncontent-length: 44\r\n\r\n0\r\n\r\n{smuggled}"
            ),
            400,
        ),
        (
            "two different content-lengths",
            format!(
                "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 0\r\ncontent-length: 44\r\n\r\n{smuggled}"
            ),
            400,
        ),
        (
            "a content-length list that disagrees",
            format!(
                "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 0, 44\r\n\r\n{smuggled}"
            ),
            400,
        ),
        (
            "a signed content-length",
            "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: +3\r\n\r\nabc".to_owned(),
            400,
        ),
        (
            "chunked not last",
            "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked, identity\r\n\r\n0\r\n\r\n".to_owned(),
            400,
        ),
        (
            "a coding before chunked",
            "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: gzip, chunked\r\n\r\n0\r\n\r\n".to_owned(),
            400,
        ),
        (
            "chunked twice",
            "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n".to_owned(),
            400,
        ),
        (
            "transfer-encoding in HTTP/1.0",
            "POST /a HTTP/1.0\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n".to_owned(),
            400,
        ),
        (
            "an obsolete fold",
            "GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nx-a: one\r\n two\r\n\r\n".to_owned(),
            400,
        ),
        (
            "a folded transfer-encoding",
            "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding:\r\n chunked\r\n\r\n0\r\n\r\n".to_owned(),
            400,
        ),
        (
            "a bare LF line end",
            "GET /a HTTP/1.1\nhost: 192.0.2.10\n\n".to_owned(),
            400,
        ),
        (
            "a bare LF inside the head",
            "GET /a HTTP/1.1\r\nhost: 192.0.2.10\nx-a: 1\r\n\r\n".to_owned(),
            400,
        ),
        (
            "whitespace before the colon",
            "POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length : 3\r\n\r\nabc".to_owned(),
            400,
        ),
        (
            "a lone CR in a value",
            "GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nx-a: 1\r2\r\n\r\n".to_owned(),
            400,
        ),
        (
            "a NUL in a value",
            "GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nx-a: 1\x002\r\n\r\n".to_owned(),
            400,
        ),
        (
            "a space in the target",
            "GET /a b HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n".to_owned(),
            400,
        ),
        (
            "a header line without a colon",
            "GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\nno colon here\r\n\r\n".to_owned(),
            400,
        ),
        (
            "CONNECT that declares content",
            "CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\ncontent-length: 5\r\n\r\nhello".to_owned(),
            400,
        ),
        (
            "CONNECT with both framings",
            "CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\ncontent-length: 0\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n".to_owned(),
            400,
        ),
        (
            "too many header lines",
            format!(
                "GET /a HTTP/1.1\r\nhost: 192.0.2.10\r\n{}\r\n",
                "x-a: 1\r\n".repeat(300)
            ),
            431,
        ),
        (
            "a start line over its limit",
            format!("GET /{} HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n", "a".repeat(17 * 1024)),
            431,
        ),
    ];
    for (seed, (name, request, status)) in cases.into_iter().enumerate() {
        let ran = refused(seed as u64, request.as_bytes());
        let reply = text(&ran.out);
        assert!(
            reply.starts_with(&format!("HTTP/1.1 {status} ")),
            "{name}: {reply}"
        );
        assert_eq!(
            reply.matches("HTTP/1.1 ").count(),
            1,
            "{name}: one answer only: {reply}"
        );
        assert!(
            reply.contains("connection: close") || reply.contains("Connection: close"),
            "{name}: {reply}"
        );
        let flow = ran.flow();
        assert_eq!(flow.state, "malformed", "{name}: {flow:?}");
        assert!(!flow.kinds().contains(&"request_sent"), "{name}: {flow:?}");
        let raw = &flow.msg("request").raw_head;
        assert!(
            !raw.is_empty() && request.as_bytes().starts_with(raw),
            "{name}: the head as received: {}",
            text(raw)
        );
        assert_eq!(ran.stats.active, 0);
    }
}

/// Shapes that have exactly one reading are forwarded, re-written only where
/// the next hop could otherwise read them differently: an identical repeated
/// length becomes one header, chunk extensions are dropped and the body
/// re-chunked, a chunked request's trailers go with it. In every case what
/// the store has as sent is what the origin received, and the body bytes as
/// received and as sent are the same.
#[test]
fn shapes_with_one_reading_are_forwarded_and_recorded_as_they_crossed() {
    let cases: Vec<(&str, &[u8], &[u8], &[u8])> = vec![
        (
            "an identical repeated content-length",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 3\r\ncontent-length: 3\r\n\r\nabc",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 3\r\n\r\nabc",
            b"abc",
        ),
        (
            "chunk extensions",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked\r\n\r\n3;name=value\r\nabc\r\n2 ; q=\"x\"\r\nde\r\n0\r\n\r\n",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n",
            b"abcde",
        ),
        (
            "a chunked body with trailers",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-checksum: 1\r\n\r\n",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-checksum: 1\r\n\r\n",
            b"abc",
        ),
        (
            "a mixed-case chunked",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\nTransfer-Encoding: ChUnKeD\r\n\r\n1\r\nz\r\n0\r\n\r\n",
            b"POST /a HTTP/1.1\r\nhost: 192.0.2.10\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n",
            b"z",
        ),
    ];
    for (seed, (name, request, sent, body)) in cases.into_iter().enumerate() {
        let net = VirtualNet::new();
        origin_ok(&net);
        let ran = go(
            seed as u64,
            &net,
            Opts::default(),
            true,
            send_and_read_until(request.to_vec(), b"ok"),
        )
        .output;
        assert_eq!(ran.out, OK, "{name}");
        assert_eq!(text(&ran.origin(0).received), text(sent), "{name}");
        let flow = ran.flow();
        assert_eq!(flow.state, "complete", "{name}: {flow:?}");
        assert_eq!(flow.msg("request").raw_head, head_of(request), "{name}");
        assert_eq!(flow.msg("request_sent").raw_head, head_of(sent), "{name}");
        assert_eq!(flow.body("request").bytes, body, "{name}");
        assert_eq!(flow.body("request_sent").bytes, body, "{name}");
        assert_eq!(flow.body("request").completeness, "complete", "{name}");
    }
}

/// Pipelined requests behind a malformed one: the ones before it are
/// answered in order, the malformed one gets its `400`, and nothing after it
/// is read as a request (it reaches no origin).
#[test]
fn a_malformed_request_in_a_pipeline_ends_it_and_nothing_after_is_forwarded() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let mut all = GET.to_vec();
    all.extend_from_slice(
        b"POST /bad HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 1\r\ncontent-length: 2\r\n\r\nab",
    );
    all.extend_from_slice(b"GET /after HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n");
    let ran = go(6, &net, Opts::default(), true, send_and_read_all(all)).output;
    let reply = text(&ran.out);
    assert!(
        reply.starts_with("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nokHTTP/1.1 400 "),
        "{reply}"
    );
    assert_eq!(reply.matches("HTTP/1.1 ").count(), 2, "{reply}");
    assert_eq!(ran.origin(0).received, GET);
    assert_eq!(
        ran.flows
            .iter()
            .map(|f| f.state.as_str())
            .collect::<Vec<_>>(),
        ["complete", "malformed"]
    );
}

// ---- the upstream failing at each phase (fault cases, 20 seeds each) ------------------

/// One GET; the origin does `steps` after reading the head, with `plan` on
/// its end.
fn upstream_fault(seed: u64, steps: Vec<Step>, plan: Option<FaultPlan>) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, steps);
    if let Some(plan) = plan {
        net.fault_peer(addr(ORIGIN), plan);
    }
    go(
        seed,
        &net,
        Opts::default(),
        true,
        send_and_read_all(GET.to_vec()),
    )
}

fn upstream_closes_before_the_head(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    upstream_fault(seed, vec![], None)
}

fn upstream_resets_before_the_head(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    upstream_fault(
        seed,
        vec![Step::write(OK), Step::ReadToEnd],
        Some(FaultPlan::new().write(DirPlan::new().reset_after(0))),
    )
}

fn upstream_closes_mid_head(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    upstream_fault(
        seed,
        vec![Step::write(b"HTTP/1.1 200 OK\r\ncontent-le")],
        None,
    )
}

fn upstream_resets_mid_head(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    upstream_fault(
        seed,
        vec![
            Step::write(b"HTTP/1.1 200 OK\r\ncontent-le"),
            Step::ReadToEnd,
        ],
        Some(FaultPlan::new().write(DirPlan::new().ordered_reset_after(27))),
    )
}

const PARTIAL: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial";

fn upstream_closes_mid_body(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    upstream_fault(seed, vec![Step::write(PARTIAL)], None)
}

fn upstream_resets_mid_body(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    upstream_fault(
        seed,
        vec![Step::write(PARTIAL), Step::ReadToEnd],
        Some(FaultPlan::new().write(DirPlan::new().ordered_reset_after(PARTIAL.len() as u64))),
    )
}

fn upstream_resets_mid_chunked_body(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7\r\npartial\r\n";
    upstream_fault(
        seed,
        vec![Step::write(CHUNKED), Step::ReadToEnd],
        Some(FaultPlan::new().write(DirPlan::new().ordered_reset_after(CHUNKED.len() as u64))),
    )
}

#[test]
fn an_upstream_that_ends_before_or_inside_the_head_gives_502_and_an_error_flow() {
    for (name, case) in [
        (
            "close before the head",
            upstream_closes_before_the_head as fn(u64) -> _,
        ),
        ("reset before the head", upstream_resets_before_the_head),
        ("close inside the head", upstream_closes_mid_head),
        ("reset inside the head", upstream_resets_mid_head),
    ] {
        let ran = case(20).output;
        assert_eq!(status_line(&ran.out), "HTTP/1.1 502 Bad Gateway", "{name}");
        assert!(
            text(&ran.out).contains("code: bad-gateway"),
            "{name}: {}",
            text(&ran.out)
        );
        assert_eq!(ran.origin(0).received, GET, "{name}");
        let flow = ran.flow();
        assert!(
            ["error", "interrupted", "malformed"].contains(&flow.state.as_str()),
            "{name}: {flow:?}"
        );
        assert!(
            flow.msg("response_sent")
                .raw_head
                .starts_with(b"HTTP/1.1 502 "),
            "{name}"
        );
        assert_eq!(ran.stats.active, 0, "{name}");
        seeds(case);
    }
}

#[test]
fn an_upstream_that_ends_inside_the_body_closes_the_client_and_interrupts_the_flow() {
    for (name, case, sent) in [
        ("close", upstream_closes_mid_body as fn(u64) -> _, PARTIAL),
        ("reset", upstream_resets_mid_body, PARTIAL),
        (
            "reset in a chunked body",
            upstream_resets_mid_chunked_body,
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7\r\npartial\r\n" as &[u8],
        ),
    ] {
        let ran = case(21).output;
        // What the origin sent, then the close: never a forged end.
        assert_eq!(text(&ran.out), text(sent), "{name}");
        let flow = ran.flow();
        assert_eq!(flow.state, "interrupted", "{name}: {flow:?}");
        assert_eq!(flow.body("response").bytes, b"partial", "{name}");
        assert_eq!(flow.body("response").completeness, "interrupted", "{name}");
        assert_eq!(flow.body("response_sent").bytes, b"partial", "{name}");
        assert!(ran.origin(0).closed_by_engine, "{name}: not reused");
        seeds(case);
    }
}

/// The upstream says nothing: `504` at the response timeout, measured from
/// the last request byte written.
fn upstream_stalls_before_the_head(seed: u64) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::ReadToEnd]);
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        let t0 = cx.now().as_nanos();
        c.write_all(GET).await.expect("write");
        let got = read_all(&mut c).await;
        (got, since(&cx, t0))
    })
}

#[test]
fn an_upstream_stalling_before_the_head_gets_504_at_the_response_timeout() {
    let ran = upstream_stalls_before_the_head(22).output;
    assert_eq!(status_line(&ran.out.0), "HTTP/1.1 504 Gateway Timeout");
    assert!(text(&ran.out.0).contains("code: upstream-timeout"));
    assert!(about(ran.out.1, RESPONSE_TIMEOUT), "{:?}", ran.out.1);
    assert!(ran.origin(0).closed_by_engine);
    assert_eq!(ran.flow().state, "error");
    assert_eq!(ran.stats.ended_timeout, 1);
    seeds(upstream_stalls_before_the_head);
}

/// The upstream stalls inside the body and nobody leaves: the connection
/// ends by itself at the upstream idle timeout, with no local reply after a
/// head.
fn upstream_stalls_mid_body(seed: u64) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::write(PARTIAL), Step::ReadToEnd]);
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let mut got = read_until(&mut c, b"partial").await;
        let t0 = cx.now().as_nanos();
        got.extend(read_all(&mut c).await);
        (got, since(&cx, t0))
    })
}

#[test]
fn an_upstream_stalling_mid_body_ends_at_the_upstream_idle_timeout_by_itself() {
    let ran = upstream_stalls_mid_body(23).output;
    assert_eq!(ran.out.0, PARTIAL);
    assert!(about(ran.out.1, UPSTREAM_IDLE), "{:?}", ran.out.1);
    assert!(ran.origin(0).closed_by_engine);
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert_eq!(flow.body("response").bytes, b"partial");
    assert_eq!(ran.stats.ended_timeout, 1, "{:?}", ran.stats);
    seeds(upstream_stalls_mid_body);
}

/// The upstream stalls before the head and the client leaves: the upstream
/// is closed within the loop's own steps, long before any timeout.
fn upstream_stalls_and_the_client_leaves(seed: u64, mid_body: bool) -> LabRun<Trace<(u64, u64)>> {
    let net = VirtualNet::new();
    let steps = if mid_body {
        vec![Step::write(PARTIAL), Step::ReadToEnd]
    } else {
        vec![Step::ReadToEnd]
    };
    origin_script(&net, steps);
    let watch = net.clone();
    go(
        seed,
        &net,
        Opts::default(),
        true,
        move |cx, net| async move {
            let mut c = client(&net);
            c.write_all(GET).await.expect("write");
            if mid_body {
                read_until(&mut c, b"partial").await;
            } else {
                sleep(cx.now(), Duration::from_secs(1)).await;
            }
            let left = cx.now().as_nanos();
            drop(c);
            sleep(cx.now(), Duration::from_millis(10)).await;
            let eof = watch.handle(addr(ORIGIN)).connections()[0]
                .far
                .eof_at
                .expect("the origin saw the close")
                .as_nanos();
            (left, eof)
        },
    )
}

#[test]
fn a_client_leaving_while_the_upstream_stalls_closes_the_upstream_at_once() {
    for mid_body in [false, true] {
        let case = move |seed| upstream_stalls_and_the_client_leaves(seed, mid_body);
        let ran = case(24).output;
        let (left, eof) = ran.out;
        assert!(
            eof >= left && eof - left < u64::try_from(SLACK.as_nanos()).expect("small"),
            "mid_body {mid_body}: {left} {eof}"
        );
        assert!(ran.origin(0).closed_by_engine);
        assert_eq!(ran.flow().state, "interrupted", "{:?}", ran.flow());
        assert_eq!(ran.stats.ended_client_gone, 1, "{:?}", ran.stats);
        seeds(case);
    }
}

// ---- the client failing at each phase --------------------------------------------------

const POST_HEAD: &[u8] = b"POST /p HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 20\r\n\r\n";

/// The client ends after `bytes` (of a POST with a 20-byte body): `reset`
/// resets, otherwise it closes its whole end.
fn client_ends(seed: u64, bytes: &'static [u8], reset: bool) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::ReadToEnd]);
    if reset {
        net.fault_dialer(
            addr(PROXY),
            FaultPlan::new().write(DirPlan::new().ordered_reset_after(bytes.len() as u64)),
        );
    }
    go(
        seed,
        &net,
        Opts::default(),
        true,
        move |cx, net| async move {
            let mut c = client(&net);
            let _ = c.write_all(bytes).await;
            if reset {
                // The next write meets the reset.
                sleep(cx.now(), Duration::from_millis(5)).await;
                let _ = c.write_all(b"x").await;
            }
            sleep(cx.now(), Duration::from_millis(20)).await;
            drop(c);
            sleep(cx.now(), Duration::from_millis(20)).await;
            Vec::new()
        },
    )
}

/// A client that ends inside the head leaves no flow, inside the body an
/// interrupted one whose sent body is exactly what reached the origin; the
/// upstream is closed and no task is left, for a close and for a reset.
#[test]
fn a_client_ending_inside_the_head_or_the_body_closes_everything_it_opened() {
    let mut in_body = POST_HEAD.to_vec();
    in_body.extend_from_slice(b"first ten.");
    let in_body: &'static [u8] = Box::leak(in_body.into_boxed_slice());
    for reset in [false, true] {
        let in_head = move |seed| client_ends(seed, &POST_HEAD[..20], reset);
        let ran = in_head(30).output;
        assert!(ran.dials.is_empty(), "reset {reset}: {:?}", ran.dials);
        assert!(
            ran.flows.iter().all(|f| f.state == "interrupted"),
            "reset {reset}: {:?}",
            ran.flows
        );
        seeds_sequential(in_head);

        let mid_body = move |seed| client_ends(seed, in_body, reset);
        let ran = mid_body(31).output;
        let origin = ran.origin(0);
        assert_eq!(origin.received, in_body, "reset {reset}");
        assert!(origin.closed_by_engine, "reset {reset}");
        let flow = ran.flow();
        assert_eq!(flow.state, "interrupted", "reset {reset}: {flow:?}");
        assert_eq!(flow.body("request").bytes, b"first ten.", "reset {reset}");
        assert_eq!(flow.body("request").completeness, "interrupted");
        assert_eq!(
            flow.body("request_sent").bytes,
            b"first ten.",
            "reset {reset}"
        );
        assert_eq!(ran.counters.flows.client_gone, 1, "{:?}", ran.counters);
        seeds(mid_body);
    }
}

/// A client that shuts down its sending side after a whole request and
/// waits for the answer. teapot treats end of stream from the client as the
/// client leaving (`relay::client_watch`): the exchange ends, the upstream
/// is closed, and the client gets no answer. This pins that decision.
fn client_half_closes(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::http(HttpPeer::new().respond(OK).think(Duration::from_secs(1))),
    );
    go(seed, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        c.shutdown().await.expect("half-close");
        read_all(&mut c).await
    })
}

#[test]
fn a_client_half_close_after_the_request_counts_as_the_client_leaving() {
    let ran = client_half_closes(32).output;
    assert_eq!(ran.out, b"", "no answer after the client's end of stream");
    assert_eq!(ran.origin(0).received, GET);
    assert!(ran.origin(0).closed_by_engine);
    assert_eq!(ran.flow().state, "interrupted", "{:?}", ran.flow());
    assert_eq!(ran.counters.flows.client_gone, 1);
    seeds(client_half_closes);
}

/// The client leaves after part of the response: the upstream closes at
/// once and the flow is interrupted with what reached the client.
fn client_leaves_mid_response(seed: u64, reset: bool) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::write(PARTIAL), Step::ReadToEnd]);
    if reset {
        net.fault_dialer(
            addr(PROXY),
            FaultPlan::new().read(DirPlan::new().reset_after(PARTIAL.len() as u64)),
        );
    }
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let got = read_until(&mut c, b"partial").await;
        let _ = c.read(&mut [0_u8; 1]).await;
        drop(c);
        sleep(cx.now(), Duration::from_millis(10)).await;
        got
    })
}

#[test]
fn a_client_leaving_mid_response_closes_the_upstream_and_interrupts_the_flow() {
    for reset in [false, true] {
        let case = move |seed| client_leaves_mid_response(seed, reset);
        let ran = case(33).output;
        assert_eq!(ran.out, PARTIAL);
        assert!(ran.origin(0).closed_by_engine, "reset {reset}");
        let flow = ran.flow();
        assert_eq!(flow.state, "interrupted", "reset {reset}: {flow:?}");
        assert_eq!(flow.body("response").bytes, b"partial");
        seeds(case);
    }
}

/// An origin that answers whole and then shuts its sending side (without
/// `Connection: close`): the client gets the answer and keeps its
/// connection, and the next request goes on a fresh upstream connection.
fn origin_half_closes_after_the_answer(seed: u64) -> LabRun<Trace<Vec<Vec<u8>>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::write(OK), Step::Shutdown, Step::ReadToEnd]);
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        let mut got = Vec::new();
        for _ in 0..2 {
            c.write_all(GET).await.expect("write");
            got.push(read_until(&mut c, b"ok").await);
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        got
    })
}

#[test]
fn an_origin_half_close_after_a_whole_answer_is_a_clean_end_of_that_connection() {
    let ran = origin_half_closes_after_the_answer(34).output;
    assert_eq!(ran.out, vec![OK.to_vec(); 2]);
    assert_eq!(ran.dials.len(), 2, "not reused after its end of stream");
    assert_eq!(
        ran.flows
            .iter()
            .map(|f| f.state.as_str())
            .collect::<Vec<_>>(),
        ["complete", "complete"]
    );
    seeds(origin_half_closes_after_the_answer);
}

// ---- timeouts at their exact virtual time ------------------------------------------------

/// The client sends `first`, then a byte every `drip` (if any), and reads
/// to the end; returns what it got and when the connection ended.
fn timed(
    seed: u64,
    first: &'static [u8],
    drip: Option<Duration>,
) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::ReadToEnd]);
    let watch = net.clone();
    go(
        seed,
        &net,
        Opts::default(),
        true,
        move |cx, net| async move {
            let mut c = client(&net);
            let t0 = cx.now().as_nanos();
            c.write_all(first).await.expect("write");
            if let Some(drip) = drip {
                // A byte at a time inside the head, never finishing it.
                for _ in 0..20 {
                    sleep(cx.now(), drip).await;
                    if c.write_all(b"x").await.is_err() {
                        break;
                    }
                }
            }
            let got = read_all(&mut c).await;
            // When the engine shut its end of the client connection.
            let proxy_end = watch
                .connections()
                .into_iter()
                .find(|conn| conn.addr == addr(PROXY))
                .expect("the client connection")
                .far;
            let closed = proxy_end
                .shutdown_at
                .or(proxy_end.dropped_at)
                .expect("the engine closed it");
            (got, Duration::from_nanos(closed.as_nanos() - t0))
        },
    )
}

#[test]
fn the_header_timeout_counts_from_the_first_byte_even_for_a_dripping_client() {
    for drip in [None, Some(Duration::from_secs(1))] {
        let case = move |seed| timed(seed, b"GET /a HTTP/1.1\r\nx-a: ", drip);
        let ran = case(40).output;
        assert_eq!(
            status_line(&ran.out.0),
            "HTTP/1.1 408 Request Timeout",
            "{drip:?}"
        );
        assert!(
            about(ran.out.1, HEADER_TIMEOUT),
            "{drip:?}: {:?}",
            ran.out.1
        );
        assert_eq!(ran.dials, [] as [SocketAddr; 0]);
        assert!(ran.flows.is_empty(), "no head, no flow: {:?}", ran.flows);
        assert_eq!(ran.stats.ended_timeout, 1);
        seeds_sequential(case);
    }
}

#[test]
fn a_request_body_that_stops_coming_gets_408_at_the_idle_timeout() {
    let mut first = POST_HEAD.to_vec();
    first.extend_from_slice(b"half");
    let first: &'static [u8] = Box::leak(first.into_boxed_slice());
    let case = move |seed| timed(seed, first, None);
    let ran = case(41).output;
    assert_eq!(status_line(&ran.out.0), "HTTP/1.1 408 Request Timeout");
    assert!(about(ran.out.1, IDLE_TIMEOUT), "{:?}", ran.out.1);
    // The body streams (no stage wants it whole): what came was forwarded.
    assert_eq!(ran.origin(0).received, first);
    assert!(ran.origin(0).closed_by_engine);
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert_eq!(flow.body("request_sent").bytes, b"half");
    assert_eq!(flow.body("request").bytes, b"half");
    assert_eq!(flow.body("request").completeness, "interrupted");
    seeds(case);
}

/// Idle keep-alive: after a whole exchange the client connection closes at
/// the idle timeout with nothing written.
fn idle_after_an_answer(seed: u64) -> LabRun<Trace<(Vec<u8>, Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    origin_ok(&net);
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let reply = read_until(&mut c, b"ok").await;
        let t0 = cx.now().as_nanos();
        let rest = read_all(&mut c).await;
        (reply, rest, since(&cx, t0))
    })
}

#[test]
fn the_idle_timeout_closes_a_kept_alive_client_at_its_virtual_time() {
    let ran = idle_after_an_answer(42).output;
    assert_eq!(ran.out.0, OK);
    assert_eq!(ran.out.1, b"");
    assert!(about(ran.out.2, IDLE_TIMEOUT), "{:?}", ran.out.2);
    assert_eq!(ran.flow().state, "complete");
    assert_eq!(ran.stats.ended_timeout, 1);
    seeds(idle_after_an_answer);
}

fn connect_times_out(seed: u64) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    net.blackhole(addr(ORIGIN));
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        let t0 = cx.now().as_nanos();
        c.write_all(GET).await.expect("write");
        let got = read_all(&mut c).await;
        (got, since(&cx, t0))
    })
}

#[test]
fn the_upstream_connect_timeout_gives_504_at_its_virtual_time() {
    let ran = connect_times_out(43).output;
    assert_eq!(status_line(&ran.out.0), "HTTP/1.1 504 Gateway Timeout");
    assert!(about(ran.out.1, CONNECT_TIMEOUT), "{:?}", ran.out.1);
    assert_eq!(ran.flow().state, "error");
    seeds_sequential(connect_times_out);
}

/// An unreachable origin (refused at once): `502`, an error flow naming it.
fn origin_unreachable(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    net.unreachable(addr(ORIGIN));
    go(
        seed,
        &net,
        Opts::default(),
        true,
        send_and_read_all(GET.to_vec()),
    )
}

#[test]
fn an_unreachable_origin_gives_502_and_an_error_flow() {
    let ran = origin_unreachable(44).output;
    assert_eq!(status_line(&ran.out), "HTTP/1.1 502 Bad Gateway");
    let flow = ran.flow();
    assert_eq!(flow.state, "error");
    assert!(
        flow.error().contains("could not connect upstream"),
        "{flow:?}"
    );
    seeds_sequential(origin_unreachable);
}

// ---- keep-alive, the pool and retry-once ----------------------------------------------------

/// Two origins on one client connection: each request goes to its own
/// address; a pooled connection is never handed to another destination.
#[test]
fn a_pooled_connection_never_serves_another_destination() {
    let net = VirtualNet::new();
    origin_ok(&net);
    origin_answers(
        &net,
        ORIGIN_B,
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nbb",
    );
    let ran = go(50, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        let mut got = Vec::new();
        for (request, end) in [
            (
                &b"GET http://192.0.2.10/1 HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n"[..],
                &b"ok"[..],
            ),
            (
                b"GET http://192.0.2.20/2 HTTP/1.1\r\nhost: 192.0.2.20\r\n\r\n",
                b"bb",
            ),
            (
                b"GET http://192.0.2.10/3 HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n",
                b"ok",
            ),
        ] {
            c.write_all(request).await.expect("write");
            got.push(read_until(&mut c, end).await);
        }
        got
    })
    .output;
    assert_eq!(
        ran.dials,
        [addr(ORIGIN), addr(ORIGIN_B)],
        "the first reused for the third"
    );
    assert_eq!(net.handle(addr(ORIGIN)).requests().len(), 2);
    assert_eq!(net.handle(addr(ORIGIN_B)).requests().len(), 1);
    assert_eq!(ran.flows.len(), 3);
}

/// After an exchange that failed (a malformed response: `502`), the
/// upstream connection is closed, never pooled; the next request dials anew.
#[test]
fn an_upstream_connection_that_failed_is_never_reused() {
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::http(
            HttpPeer::new()
                .respond(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-length: 3\r\n\r\nok"),
        ),
    );
    let ran = go(51, &net, Opts::default(), true, |cx, net| async move {
        let mut got = Vec::new();
        for _ in 0..2 {
            let mut c = client(&net);
            c.write_all(GET).await.expect("write");
            got.push(status_line(&read_all(&mut c).await));
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        got
    })
    .output;
    assert_eq!(ran.out, vec!["HTTP/1.1 502 Bad Gateway".to_owned(); 2]);
    assert_eq!(ran.dials.len(), 2);
    assert!(ran.origins.iter().all(|o| o.closed_by_engine));
    assert!(
        ran.flows.iter().all(|f| f.state == "malformed"),
        "{:?}",
        ran.flows
    );
}

/// A pooled connection that the server closes after reading the next
/// request whole, unanswered; later connections answer normally. The
/// second request is `second`.
fn pooled_close(seed: u64, second: &'static [u8]) -> LabRun<Trace<Vec<u8>>> {
    pooled_close_with(seed, second, |_| Opts::default())
}

/// [`pooled_close`] with the options `opts` makes for the network.
fn pooled_close_with(
    seed: u64,
    second: &'static [u8],
    opts: impl FnOnce(&VirtualNet) -> Opts,
) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    let opts = opts(&net);
    let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    net.peer(
        addr(ORIGIN),
        Peer::handler(move |_cx, conn| {
            let nth = opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                let mut stream = conn.stream;
                let mut buf = Vec::new();
                let mut chunk = [0_u8; 1024];
                let mut answered = 0;
                loop {
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = buf.drain(..end + 4).collect::<Vec<u8>>();
                        let len = content_length(&head);
                        while buf.len() < len {
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        buf.drain(..len);
                        if nth == 0 && answered == 1 {
                            // The second request, read whole: no answer.
                            return;
                        }
                        answered += 1;
                        if stream.write_all(OK).await.is_err() {
                            return;
                        }
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            }
        }),
    );
    go(seed, &net, opts, true, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("write");
        let first = read_until(&mut c, b"ok").await;
        c.write_all(second).await.expect("write");
        let mut got = read_until(&mut c, b"\r\n\r\n").await;
        if got.starts_with(b"HTTP/1.1 200") {
            got.extend(read_until(&mut c, b"ok").await);
        } else {
            got.extend(read_all(&mut c).await);
        }
        [first, got].concat()
    })
}

/// The `Content-Length` of a head, 0 without one.
fn content_length(head: &[u8]) -> usize {
    text(head)
        .to_ascii_lowercase()
        .split("content-length:")
        .nth(1)
        .and_then(|r| r.split("\r\n").next().map(|v| v.trim().to_owned()))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Retry once, only when safe (`upstream::pool::may_retry_on_fresh`): a
/// `GET` on a pooled connection the server closed unanswered is sent once
/// more on a fresh connection; a `POST` that was written is not (it may have
/// acted), so the client gets a `502` and the origin saw it exactly once.
#[test]
fn a_request_is_retried_on_a_fresh_connection_only_when_that_is_safe() {
    const POST: &[u8] = b"POST /p HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 3\r\n\r\nabc";
    let get = |seed| pooled_close(seed, GET);
    let ran = get(52).output;
    assert_eq!(ran.out, [OK, OK].concat());
    assert_eq!(ran.dials.len(), 2, "one retry on a fresh connection");
    assert_eq!(ran.origin(1).received, GET, "the retry is the same bytes");
    assert_eq!(
        ran.flows
            .iter()
            .map(|f| f.state.as_str())
            .collect::<Vec<_>>(),
        ["complete", "complete"]
    );
    seeds(get);

    let post = |seed| pooled_close(seed, POST);
    let ran = post(53).output;
    assert!(ran.out.starts_with(OK));
    assert_eq!(
        status_line(&ran.out[OK.len()..]),
        "HTTP/1.1 502 Bad Gateway"
    );
    assert_eq!(ran.dials.len(), 1, "never sent twice");
    assert_eq!(ran.origin(0).received, [GET, POST].concat());
    assert_eq!(ran.flows[1].state, "error", "{:?}", ran.flows);
    seeds(post);
}

// ---- responses without a body, interim responses, until-close, trailers -------------------

/// `204` and `304` with a `Content-Length` have no body whatever it says
/// (plan 6.2): nothing is waited for, and both connections serve the next
/// request.
#[test]
fn no_content_and_not_modified_have_no_body_whatever_the_length_says() {
    for (seed, reply) in [
        &b"HTTP/1.1 204 No Content\r\ncontent-length: 5\r\n\r\n"[..],
        b"HTTP/1.1 304 Not Modified\r\ncontent-length: 5\r\netag: \"x\"\r\n\r\n",
    ]
    .into_iter()
    .enumerate()
    {
        let net = VirtualNet::new();
        let reply: &'static [u8] = Box::leak(reply.to_vec().into_boxed_slice());
        origin_answers(&net, ORIGIN, reply);
        let ran = go(
            60 + seed as u64,
            &net,
            Opts::default(),
            true,
            move |_cx, net| async move {
                let mut c = client(&net);
                let mut got = Vec::new();
                for _ in 0..2 {
                    c.write_all(GET).await.expect("write");
                    got.push(read_until(&mut c, b"\r\n\r\n").await);
                }
                got
            },
        )
        .output;
        assert_eq!(ran.out, vec![reply.to_vec(); 2], "{}", text(reply));
        assert_eq!(ran.dials.len(), 1);
        for flow in &ran.flows {
            assert_eq!(flow.state, "complete");
            assert!(flow.msg("response").body.is_none(), "{flow:?}");
        }
    }
}

/// An interim `103` (any `1xx` but `101`) is relayed to an HTTP/1.1
/// client before the final answer, and never to an HTTP/1.0 client; the
/// flow's response is the final one.
#[test]
fn interim_responses_reach_an_http11_client_and_never_an_http10_one() {
    const HINTS: &[u8] = b"HTTP/1.1 103 Early Hints\r\nlink: </s.css>; rel=preload\r\n\r\n";
    let both: &'static [u8] = Box::leak([HINTS, OK].concat().into_boxed_slice());
    for (seed, version) in [(62, "1.1"), (63, "1.0")] {
        let net = VirtualNet::new();
        origin_answers(&net, ORIGIN, both);
        let request = format!("GET /a HTTP/{version}\r\nhost: 192.0.2.10\r\n\r\n");
        let ran = go(
            seed,
            &net,
            Opts::default(),
            true,
            send_and_read_until(request.into_bytes(), b"ok"),
        )
        .output;
        let reply = text(&ran.out);
        if version == "1.1" {
            assert!(reply.starts_with(&text(HINTS)), "{reply}");
        } else {
            assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
            assert!(!reply.contains("103"), "{reply}");
        }
        assert!(reply.ends_with("\r\n\r\nok"), "{reply}");
        let flow = ran.flow();
        assert_eq!(flow.status, Some(200), "{flow:?}");
        assert_eq!(flow.msg("response").raw_head, head_of(OK));
    }
}

/// An HTTP/1.0 origin that ends its body by closing: the client gets every
/// byte and its connection is closed after (nothing else could mark the
/// end); the upstream is not reused; the flow is complete.
fn until_close(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(
        &net,
        vec![Step::write(
            b"HTTP/1.0 200 OK\r\ncontent-type: text/plain\r\n\r\nuntil the end",
        )],
    );
    go(
        seed,
        &net,
        Opts::default(),
        true,
        send_and_read_all(GET.to_vec()),
    )
}

#[test]
fn an_until_close_body_reaches_the_client_whole_and_the_connections_close() {
    let ran = until_close(64).output;
    let reply = text(&ran.out);
    assert!(reply.starts_with("HTTP/1.0 200 OK\r\n"), "{reply}");
    assert!(reply.ends_with("\r\n\r\nuntil the end"), "{reply}");
    let flow = ran.flow();
    assert_eq!(flow.state, "complete", "{flow:?}");
    assert_eq!(flow.body("response").bytes, b"until the end");
    assert_eq!(flow.body("response_sent").bytes, b"until the end");
    assert_eq!(flow.msg("response_sent").raw_head, head_of(&ran.out));
    seeds(until_close);
}

/// A chunked response with trailers: the body and the trailers reach the
/// client, and the store has the body bytes as relayed.
#[test]
fn a_chunked_response_with_trailers_is_relayed_with_them() {
    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-sum\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nx-sum: 42\r\n\r\n";
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, CHUNKED);
    let ran = go(
        65,
        &net,
        Opts::default(),
        true,
        send_and_read_until(GET.to_vec(), b"\r\n0\r\nx-sum: 42\r\n\r\n"),
    )
    .output;
    let reply = text(&ran.out);
    assert!(
        reply.starts_with("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n"),
        "{reply}"
    );
    assert!(reply.ends_with("0\r\nx-sum: 42\r\n\r\n"), "{reply}");
    let flow = ran.flow();
    assert_eq!(flow.state, "complete");
    assert_eq!(flow.body("response").bytes, b"hello world");
    assert_eq!(flow.body("response_sent").bytes, b"hello world");
    assert_eq!(flow.msg("response_sent").raw_head, head_of(&ran.out));
}

/// A response with two framings, or a chunk size no one reads the same, is
/// the server's fault: `502`, a `malformed` flow, the upstream closed.
#[test]
fn a_response_with_ambiguous_framing_gets_502_and_is_never_relayed() {
    for (seed, reply) in [
        &b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0x2\r\nok\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-length: 2, 3\r\n\r\nok",
    ]
    .into_iter()
    .enumerate()
    {
        let net = VirtualNet::new();
        let reply: &'static [u8] = Box::leak(reply.to_vec().into_boxed_slice());
        origin_answers(&net, ORIGIN, reply);
        let ran = go(66 + seed as u64, &net, Opts::default(), true, send_and_read_all(GET.to_vec())).output;
        let got = text(&ran.out);
        if seed == 1 {
            // The head was fine and is relayed; the body breaks after it.
            assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got}");
            assert!(!got.contains("\r\nok"), "{got}");
        } else {
            assert_eq!(status_line(&ran.out), "HTTP/1.1 502 Bad Gateway", "{got}");
        }
        assert!(ran.origin(0).closed_by_engine);
        assert_eq!(ran.flow().state, "malformed", "{:?}", ran.flow());
    }
}

/// An upgrade to something other than WebSocket that the server accepts
/// (`101`): the connection is relayed raw both ways, byte for byte, and the
/// flow tagged; a server that declines keeps plain HTTP.
#[test]
fn an_upgrade_other_than_websocket_is_relayed_raw_once_the_server_switches() {
    const UPGRADE: &[u8] =
        b"GET /u HTTP/1.1\r\nhost: 192.0.2.10\r\nconnection: upgrade\r\nupgrade: example/1\r\n\r\n";
    const SWITCH: &[u8] =
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: example/1\r\n\r\n";
    let net = VirtualNet::new();
    origin_script(
        &net,
        vec![
            Step::write(SWITCH),
            Step::read_until("ping"),
            Step::write(b"pong"),
            Step::ReadToEnd,
        ],
    );
    let ran = go(70, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(UPGRADE).await.expect("write");
        let head = read_until(&mut c, b"\r\n\r\n").await;
        c.write_all(b"ping").await.expect("write");
        let pong = read_until(&mut c, b"pong").await;
        (head, pong)
    })
    .output;
    let (head, pong) = &ran.out;
    assert!(
        head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"),
        "{}",
        text(head)
    );
    assert!(
        text(head)
            .to_ascii_lowercase()
            .contains("upgrade: example/1"),
        "{}",
        text(head)
    );
    assert_eq!(pong, b"pong");
    let received = text(&ran.origin(0).received);
    assert!(
        received
            .to_ascii_lowercase()
            .contains("upgrade: example/1\r\n"),
        "{received}"
    );
    assert!(received.ends_with("\r\n\r\nping"), "{received}");
    let flow = ran.flow();
    assert_eq!(flow.status, Some(101));
    assert!(flow.tags.contains(&"upgrade-raw".to_owned()), "{flow:?}");

    // Declined: an ordinary answer, the connection stays HTTP.
    let net = VirtualNet::new();
    origin_ok(&net);
    let ran = go(71, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(UPGRADE).await.expect("write");
        let first = read_until(&mut c, b"ok").await;
        c.write_all(GET).await.expect("write");
        (first, read_until(&mut c, b"ok").await)
    })
    .output;
    assert!(ran.out.0.ends_with(b"\r\n\r\nok"), "{}", text(&ran.out.0));
    assert_eq!(ran.out.1, OK);
    assert_eq!(ran.flows.len(), 2);
}

/// Two `HTTP/1.0` requests asking for keep-alive on one client connection.
fn http10_keep_alive(seed: u64) -> LabRun<Trace<Vec<Vec<u8>>>> {
    let net = VirtualNet::new();
    origin_ok(&net);
    go(seed, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        let mut got = Vec::new();
        for _ in 0..2 {
            c.write_all(b"GET /k HTTP/1.0\r\nhost: 192.0.2.10\r\nconnection: keep-alive\r\n\r\n")
                .await
                .expect("write");
            got.push(read_until(&mut c, b"ok").await);
        }
        got
    })
}

/// An HTTP/1.0 client that asks for keep-alive keeps its connection (one
/// without is closed after its answer: `relay.rs`).
#[test]
fn an_http10_client_that_asks_for_keep_alive_keeps_its_connection() {
    let ran = http10_keep_alive(72).output;
    for reply in &ran.out {
        assert!(reply.starts_with(b"HTTP/1.1 200 OK\r\n"), "{}", text(reply));
        assert!(reply.ends_with(b"\r\n\r\nok"), "{}", text(reply));
    }
    assert_eq!(ran.flows.len(), 2);
    assert_eq!(ran.stats.ended_clean, 1, "{:?}", ran.stats);
}

/// Found by bn-1jg, fixed by bn-1mko: the connection persisted, but the
/// answer did not say so. RFC 9112 9.3 and 9.3.1: an HTTP/1.0 client keeps a
/// connection only when the response carries `Connection: keep-alive`;
/// without it the client takes the connection as closing. The driver now
/// writes a kept connection to an HTTP/1.0 client as
/// `Persistence::AnnouncedKeepAlive`, whatever the origin's response had.
#[test]
fn an_http10_client_that_asks_for_keep_alive_is_told_its_connection_persists() {
    let ran = http10_keep_alive(73).output;
    for reply in &ran.out {
        let reply = text(reply).to_ascii_lowercase();
        assert!(reply.contains("\r\nconnection: keep-alive\r\n"), "{reply}");
    }
    seeds_sequential(http10_keep_alive);

    // A response that is not self-delimiting for HTTP/1.0 (chunked from the
    // origin, so relayed until close): told to close, and closed.
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, CHUNKED_REPLY);
    let ran = go(
        74,
        &net,
        Opts::default(),
        true,
        send_and_read_all(
            b"GET /k HTTP/1.0\r\nhost: 192.0.2.10\r\nconnection: keep-alive\r\n\r\n".to_vec(),
        ),
    )
    .output;
    let reply = text(&ran.out).to_ascii_lowercase();
    assert!(reply.contains("\r\nconnection: close\r\n"), "{reply}");
    assert!(reply.ends_with("\r\n\r\nhello world"), "{reply}");
    assert_eq!(ran.flow().state, "complete");
}

// ---- short reads and partial writes change nothing at the HTTP level --------------------

/// The messages in a byte stream, as (head, body) pairs: the HTTP level.
fn http_level(bytes: &[u8], requests: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
    use teapot_core::codec::event::Event;
    use teapot_core::codec::limits::Limits;
    use teapot_core::codec::reader::{MessageReader, Step as ReadStep};
    let mut reader = if requests {
        MessageReader::requests(Limits::default())
    } else {
        MessageReader::responses(b"GET", Limits::default())
    };
    let mut input = bytes;
    let mut out = Vec::new();
    let (mut head, mut body) = (Vec::new(), Vec::new());
    while let ReadStep::Event {
        event, leftover, ..
    } = reader.feed(input)
    {
        input = leftover;
        match event {
            Event::Head(h) => head = h.raw,
            Event::BodyChunk(data) => body.extend_from_slice(&data),
            Event::End(_) => {
                out.push((std::mem::take(&mut head), std::mem::take(&mut body)));
                reader.resume();
            }
            _ => {}
        }
    }
    out
}

const CHUNKED_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nx-sum: 42\r\n\r\n";
const LENGTH_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\nhello world";

/// What the sweep compares: the client's messages, the origins' messages,
/// and the flows.
type HttpLevel = (
    Vec<(Vec<u8>, Vec<u8>)>,
    Vec<Vec<(Vec<u8>, Vec<u8>)>>,
    Vec<Flow>,
);

/// GET, POST with a body, GET with a chunked answer with trailers, and two
/// pipelined GETs, on one client connection, with every end of every
/// connection limited to `split` bytes per read and per write.
fn short_io(seed: u64, split: Split) -> LabRun<Trace<HttpLevel>> {
    let limit = match split {
        Split::Every(n) => Some(n as u64),
        _ => None,
    };
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, LENGTH_REPLY);
    origin_answers(&net, ORIGIN_B, CHUNKED_REPLY);
    let plan = FaultPlan::new()
        .read(DirPlan::new().split(split.clone()))
        .write(DirPlan::new().split(split));
    for at in [PROXY, ORIGIN, ORIGIN_B] {
        net.fault_dialer(addr(at), plan.clone());
        net.fault_peer(addr(at), plan.clone());
    }
    let run = go(seed, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        let mut got = Vec::new();
        for (request, end) in [
            (&b"GET http://192.0.2.10/1 HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n"[..], &b"hello world"[..]),
            (
                b"POST http://192.0.2.10/2 HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 13\r\n\r\nthirteen byte",
                b"hello world",
            ),
            (b"GET http://192.0.2.20/3 HTTP/1.1\r\nhost: 192.0.2.20\r\n\r\n", b"x-sum: 42\r\n\r\n"),
        ] {
            c.write_all(request).await.expect("write");
            got.extend(read_until(&mut c, end).await);
        }
        c.write_all(b"GET /4 HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\nGET /5 HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n")
            .await
            .expect("write");
        let mut last = read_until(&mut c, b"hello world").await;
        if last.windows(11).filter(|w| w == b"hello world").count() < 2 {
            last.extend(read_until(&mut c, b"hello world").await);
        }
        got.extend(last);
        got
    });
    let (mut ran, report) = (run.output, run.report);
    if let Some(n) = limit {
        // The plan really limited every call on every end.
        for conn in net.connections() {
            for end in [&conn.near, &conn.far] {
                assert!(end.reads * n >= end.bytes_in, "{n}: {end:?}");
                assert!(end.writes * n >= end.bytes_out, "{n}: {end:?}");
            }
        }
    }
    let client = http_level(&ran.out, false);
    let origins = ran
        .origins
        .iter()
        .map(|o| http_level(&o.received, true))
        .collect();
    let flows = std::mem::take(&mut ran.flows);
    LabRun {
        output: Trace {
            out: (client, origins, flows),
            origins: Vec::new(),
            dials: ran.dials,
            flows: Vec::new(),
            stats: ran.stats,
            counters: ran.counters,
        },
        report,
    }
}

#[test]
fn short_reads_and_partial_writes_change_nothing_at_the_http_level() {
    let whole = short_io(80, Split::Whole).output;
    let (client, origins, flows) = &whole.out;
    assert_eq!(client.len(), 5, "five answers: {client:?}");
    assert_eq!(client[0].1, b"hello world");
    assert_eq!(client[2].1, b"hello world", "the chunked answer, decoded");
    assert_eq!(origins.iter().map(Vec::len).sum::<usize>(), 5);
    assert_eq!(flows.len(), 5);
    assert!(flows.iter().all(|f| f.state == "complete"), "{flows:?}");
    assert_eq!(flows[1].body("request_sent").bytes, b"thirteen byte");
    for n in [1, 2, 3, 7, 64, 1000] {
        let ran = short_io(81, Split::Every(n)).output;
        assert_eq!(ran.out, whole.out, "{n} bytes per call");
        assert_eq!(ran.dials, whole.dials, "{n} bytes per call");
    }
    // Seeded limits, a different schedule per seed, the same HTTP.
    let summary = SeedLoop::new(SEEDS).check(|seed| {
        let run = short_io(seed, Split::seeded(seed, 64));
        assert_eq!(run.output.out, whole.out, "seed {seed}");
        run
    });
    assert_eq!(summary.seeds, 20);
}

// ---- CONNECT -----------------------------------------------------------------------------

const CONNECT_PLAIN: &[u8] = b"CONNECT 192.0.2.10:80 HTTP/1.1\r\nhost: 192.0.2.10:80\r\n\r\n";
const INNER_GET: &[u8] = b"GET /in HTTP/1.1\r\nhost: 192.0.2.10\r\n\r\n";

/// `CONNECT` and a plain GET inside it in one write, the engine's reads cut
/// at `cut`: the head is found wherever its bytes split, and the bytes read
/// past it reach the loop inside the tunnel unchanged.
fn connect_cut(seed: u64, cut: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_ok(&net);
    net.fault(
        addr(PROXY),
        End::Far,
        ConnSel::Nth(0),
        FaultPlan::new().read(DirPlan::new().cut_at(cut)),
    );
    go(seed, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(&[CONNECT_PLAIN, INNER_GET].concat())
            .await
            .expect("write");
        read_until(&mut c, b"ok").await
    })
}

#[test]
fn a_connect_head_split_at_every_byte_is_read_the_same() {
    let whole = connect_cut(90, 0).output;
    assert_eq!(
        whole.out,
        [ESTABLISHED, OK].concat(),
        "{}",
        text(&whole.out)
    );
    assert_eq!(whole.origin(0).received, INNER_GET);
    let get = whole.flows.last().expect("the inner flow");
    assert_eq!(
        (get.state.as_str(), get.path.as_deref(), get.status),
        ("complete", Some("/in"), Some(200)),
        "{:?}",
        whole.flows
    );
    for cut in 1..(CONNECT_PLAIN.len() + INNER_GET.len()) as u64 {
        let ran = connect_cut(91, cut).output;
        assert_eq!(ran.out, whole.out, "cut at {cut}");
        assert_eq!(ran.origins, whole.origins, "cut at {cut}");
        assert_eq!(ran.flows, whole.flows, "cut at {cut}");
    }
    seeds(|seed| connect_cut(seed, 17));
}

/// A TLS client over a virtual stream, driven by hand (rustls's sans-I/O
/// connection), so a test can put the `ClientHello` in the `CONNECT`'s
/// segment and drop the connection without `close_notify`.
struct Tls {
    conn: rustls::ClientConnection,
    stream: NetStream,
}

impl Tls {
    async fn flush(&mut self) -> std::io::Result<()> {
        while self.conn.wants_write() {
            let mut out = Vec::new();
            self.conn.write_tls(&mut out)?;
            self.stream.write_all(&out).await?;
        }
        Ok(())
    }

    /// Feeds `bytes` to rustls.
    fn take(&mut self, mut bytes: &[u8]) -> std::io::Result<()> {
        while !bytes.is_empty() {
            self.conn.read_tls(&mut bytes)?;
            self.conn
                .process_new_packets()
                .map_err(std::io::Error::other)?;
        }
        Ok(())
    }

    /// Reads and feeds; a TLS error sends rustls's alert first, as a real
    /// client does.
    async fn read_some(&mut self) -> std::io::Result<usize> {
        let mut buf = [0_u8; 4096];
        let n = self.stream.read(&mut buf).await?;
        if let Err(e) = self.take(&buf[..n]) {
            let _ = self.flush().await;
            return Err(e);
        }
        Ok(n)
    }

    async fn handshake(&mut self) -> std::io::Result<()> {
        while self.conn.is_handshaking() {
            self.flush().await?;
            if self.conn.is_handshaking() && self.read_some().await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
        self.flush().await
    }

    async fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        self.conn.writer().write_all(data)?;
        self.flush().await
    }

    /// Plaintext until it ends with `end`, or the connection ends.
    async fn read_until(&mut self, end: &[u8]) -> Vec<u8> {
        use std::io::Read as _;
        let mut got = Vec::new();
        loop {
            let mut buf = [0_u8; 4096];
            while let Ok(n) = self.conn.reader().read(&mut buf) {
                if n == 0 {
                    return got;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if got.ends_with(end) || !matches!(self.read_some().await, Ok(1..)) {
                return got;
            }
        }
    }
}

/// `CONNECT 192.0.2.10:443`, then TLS with `config`; with `early` the
/// `ClientHello` goes in the same write as the head. Gives the proxy's
/// answer to the `CONNECT` and the client after its handshake.
async fn connect_tls(
    net: &VirtualNet,
    config: rustls::ClientConfig,
    early: bool,
) -> (Vec<u8>, std::io::Result<Tls>) {
    connect_tls_as(net, config, early, "192.0.2.10").await
}

/// [`connect_tls`] with `server_name` (an SNI when it is a name).
async fn connect_tls_as(
    net: &VirtualNet,
    config: rustls::ClientConfig,
    early: bool,
    server_name: &str,
) -> (Vec<u8>, std::io::Result<Tls>) {
    const HEAD: &[u8] = b"CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\n\r\n";
    let name = rustls::pki_types::ServerName::try_from(server_name)
        .expect("name")
        .to_owned();
    let conn = rustls::ClientConnection::new(Arc::new(config), name).expect("client");
    let mut tls = Tls {
        conn,
        stream: client(net),
    };
    let mut first = HEAD.to_vec();
    if early {
        tls.conn.write_tls(&mut first).expect("hello");
    }
    tls.stream.write_all(&first).await.expect("write");
    // The answer to the CONNECT, then (with an early hello) TLS records.
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    let end = loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match tls.stream.read(&mut buf).await {
            Ok(0) | Err(_) => return (got, Err(std::io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    };
    let rest = got.split_off(end);
    if !got.starts_with(b"HTTP/1.1 200 ") {
        return (got, Err(std::io::ErrorKind::ConnectionRefused.into()));
    }
    let shook = match tls.take(&rest) {
        Ok(()) => tls.handshake().await,
        Err(e) => {
            let _ = tls.flush().await;
            Err(e)
        }
    };
    (got, shook.map(|()| tls))
}

fn tls_origin(net: &VirtualNet, pki: &Pki, variant: Variant) {
    net.peer(
        addr(TLS_ORIGIN),
        Peer::http(
            HttpPeer::new().respond(OK).tls(
                pki.origin
                    .acceptor("192.0.2.10", variant)
                    .expect("acceptor"),
            ),
        ),
    );
}

fn tls_opts(pki: &Pki) -> Opts {
    Opts {
        tls: Some(pki.clone()),
        ..Opts::default()
    }
}

/// Two GETs inside an intercepted `CONNECT` to a bare IP (the leaf carries
/// an IP name, the client sends no SNI), the `ClientHello` early or not,
/// then a close without `close_notify` between requests: a clean end.
fn intercepted(seed: u64, early: bool) -> LabRun<Trace<(Vec<u8>, Vec<Vec<u8>>)>> {
    let pki = Pki::new(100);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, Variant::Valid);
    let config = pki.teapot.client_config().expect("client config");
    go(
        seed,
        &net,
        tls_opts(&pki),
        true,
        move |_cx, net| async move {
            let (established, tls) = connect_tls(&net, config, early).await;
            let mut tls = tls.expect("handshake with teapot's leaf");
            let mut replies = Vec::new();
            for _ in 0..2 {
                tls.send(INNER_GET).await.expect("send");
                replies.push(tls.read_until(b"ok").await);
            }
            // No close_notify: the TCP connection just goes.
            drop(tls);
            (established, replies)
        },
    )
}

#[test]
fn https_to_a_bare_ip_with_an_early_hello_or_not_ends_cleanly_without_close_notify() {
    for early in [false, true] {
        let ran = intercepted(101, early).output;
        assert_eq!(ran.out.0, ESTABLISHED, "early {early}");
        assert_eq!(ran.out.1, vec![OK.to_vec(); 2], "early {early}");
        assert_eq!(
            ran.dials,
            [addr(TLS_ORIGIN)],
            "one upstream connection, reused"
        );
        assert_eq!(
            net_requests(&ran),
            [INNER_GET, INNER_GET].concat(),
            "early {early}"
        );
        let gets: Vec<&Flow> = ran
            .flows
            .iter()
            .filter(|f| f.method.as_deref() == Some("GET"))
            .collect();
        assert_eq!(gets.len(), 2, "{:?}", ran.flows);
        for flow in gets {
            assert_eq!(flow.state, "complete");
            assert_eq!(flow.msg("request").raw_head, INNER_GET);
            assert_eq!(flow.body("response_sent").bytes, b"ok");
        }
        assert_eq!(ran.counters.tls.client_handshakes, 1);
        assert_eq!(ran.stats.ended_clean, 1, "{:?}", ran.stats);
        seeds(move |seed| ciphertext(intercepted(seed, early)));
    }
}

/// The plaintext requests the TLS origin parsed, from its request records
/// (the origin's wire bytes are ciphertext).
fn net_requests<T>(ran: &Trace<T>) -> Vec<u8> {
    ran.flows
        .iter()
        .filter(|f| f.kinds().contains(&"request_sent"))
        .flat_map(|f| f.msg("request_sent").raw_head.clone())
        .collect()
}

/// A client that does not trust teapot's CA rejects the leaf: the handshake
/// fails, no origin is dialled, the failure is counted and recorded as an
/// `error` flow tagged `client-tls-failed` that says to install the CA.
/// `stale_ca`: the client trusts another CA with the same name as
/// teapot's (as after `teapot ca regenerate`), so it fails the signature,
/// not the issuer.
fn client_rejects_leaf(seed: u64, stale_ca: bool) -> LabRun<Trace<bool>> {
    let pki = Pki::new(102);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, Variant::Valid);
    let config = if stale_ca {
        pki.origin.client_config().expect("client config")
    } else {
        // No roots at all: teapot's leaf has an unknown issuer.
        teapot_lab::early_hello::default_client_config().expect("client config")
    };
    go(
        seed,
        &net,
        tls_opts(&pki),
        true,
        move |_cx, net| async move { connect_tls(&net, config, false).await.1.is_err() },
    )
}

#[test]
fn a_client_that_rejects_the_leaf_is_counted_recorded_and_reaches_no_origin() {
    let ran = client_rejects_leaf(103, false).output;
    assert!(ran.out, "the handshake failed");
    assert!(ran.dials.is_empty(), "{:?}", ran.dials);
    assert_eq!(
        ran.counters.tls.client_failures, 1,
        "{:?}",
        ran.counters.tls
    );
    let flow = ran.flow();
    assert_eq!(flow.state, "error");
    assert!(
        flow.tags.contains(&"client-tls-failed".to_owned()),
        "{flow:?}"
    );
    assert!(
        flow.error().contains("client-rejected-certificate"),
        "{flow:?}"
    );
    assert!(flow.error().contains("alert UnknownCA"), "{flow:?}");
    assert!(flow.error().contains("teapot ca install"), "{flow:?}");
    seeds_sequential(|seed| ciphertext(client_rejects_leaf(seed, false)));
}

/// Found by bn-1jg, fixed by bn-1mko: a client that trusts a different CA
/// with teapot's name (a browser that still has the CA from before `teapot
/// ca regenerate`) fails the leaf's signature and sends `decrypt_error`
/// (rustls: `BadSignature`; OpenSSL does the same for a signature failure).
/// The flow said "the client and teapot found no common TLS protocol"; it
/// now says the client rejected the certificate and to install the current
/// CA, and the failure counts as a rejection (`tls::intercept`,
/// `CERTIFICATE_ALERTS`).
#[test]
fn a_client_that_trusts_a_stale_ca_is_told_to_install_the_current_one() {
    let ran = client_rejects_leaf(109, true).output;
    assert!(ran.out, "the handshake failed");
    assert!(ran.dials.is_empty(), "{:?}", ran.dials);
    assert_eq!(
        ran.counters.tls.client_failures, 1,
        "{:?}",
        ran.counters.tls
    );
    let flow = ran.flow();
    assert_eq!(flow.state, "error");
    assert!(
        flow.tags.contains(&"client-tls-failed".to_owned()),
        "{flow:?}"
    );
    assert!(
        flow.error().contains("client-rejected-certificate"),
        "{flow:?}"
    );
    assert!(flow.error().contains("alert DecryptError"), "{flow:?}");
    assert!(flow.error().contains("teapot ca install"), "{flow:?}");
    seeds_sequential(|seed| ciphertext(client_rejects_leaf(seed, true)));
}

/// bn-376nf: a client whose clock is a month ahead of teapot's sends
/// `certificate_expired`; the flow names the end of the certificate it got and
/// blames neither clock.
#[test]
fn a_client_with_another_date_is_told_that_the_clocks_disagree() {
    let pki = Pki::new(110);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, Variant::Valid);
    let mut config = pki.teapot.client_config().expect("client config");
    let theirs = LabClock::default().shared().now_utc() + time::Duration::days(30);
    config.time_provider =
        teapot_engine::clock::ClockTimeProvider::new(LabClock::new(theirs).shared())
            .into_provider();
    let ran = go(
        111,
        &net,
        tls_opts(&pki),
        true,
        move |_cx, net| async move { connect_tls(&net, config, false).await.1.is_err() },
    )
    .output;
    assert!(ran.out, "the handshake failed");
    let flow = ran.flow();
    let error = flow.error();
    assert!(error.contains("alert CertificateExpired"), "{error}");
    assert!(error.contains("the certificate ends at 20"), "{error}");
    assert!(error.contains("check the date and time on both"), "{error}");
}

/// The origin's certificate fails verification: the client's request gets
/// a `502` inside its tunnel, nothing of the request reaches the origin in
/// clear, and the flow is an `error` naming the certificate problem.
fn origin_cert(seed: u64, variant: Variant) -> LabRun<Trace<Vec<u8>>> {
    let pki = Pki::new(104);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, variant);
    let config = pki.teapot.client_config().expect("client config");
    let watch = net.clone();
    go(
        seed,
        &net,
        tls_opts(&pki),
        true,
        move |_cx, net| async move {
            let (_, tls) = connect_tls(&net, config, false).await;
            let mut tls = tls.expect("handshake with teapot's leaf");
            tls.send(INNER_GET).await.expect("send");
            let reply = tls.read_until(b"\n").await;
            let mut reply = reply;
            reply.extend(tls.read_until(b"never").await);
            assert_eq!(watch.handle(addr(TLS_ORIGIN)).requests().len(), 0);
            reply
        },
    )
}

#[test]
fn an_origin_certificate_that_fails_verification_gives_502_and_sends_nothing() {
    for variant in [
        Variant::Expired,
        Variant::NotYetValid,
        Variant::WrongName,
        Variant::UntrustedRoot,
    ] {
        let ran = origin_cert(105, variant).output;
        assert_eq!(
            status_line(&ran.out),
            "HTTP/1.1 502 Bad Gateway",
            "{variant:?}: {}",
            text(&ran.out)
        );
        let flow = ran
            .flows
            .iter()
            .find(|f| f.method.as_deref() == Some("GET"))
            .expect("the GET");
        assert_eq!(flow.state, "error", "{variant:?}: {flow:?}");
        assert!(
            !flow.kinds().contains(&"request_sent"),
            "{variant:?}: {flow:?}"
        );
        assert!(
            flow.error().to_ascii_lowercase().contains("certificate"),
            "{variant:?}: {}",
            flow.error()
        );
    }
    seeds(|seed| ciphertext(origin_cert(seed, Variant::Expired)));
}

/// ALPN: teapot offers only `http/1.1` to the client. A client that offers
/// it among others gets it; one that offers only `h2` cannot agree, its
/// handshake fails, and that is counted and recorded like any client TLS
/// failure, with no origin dialled.
fn alpn(seed: u64, offer: Vec<Vec<u8>>) -> LabRun<Trace<(bool, Option<Vec<u8>>, Vec<u8>)>> {
    let pki = Pki::new(106);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, Variant::Valid);
    let mut config = pki.teapot.client_config().expect("client config");
    config.alpn_protocols = offer;
    go(
        seed,
        &net,
        tls_opts(&pki),
        true,
        move |_cx, net| async move {
            match connect_tls(&net, config, false).await.1 {
                Ok(mut tls) => {
                    let alpn = tls.conn.alpn_protocol().map(<[u8]>::to_vec);
                    tls.send(INNER_GET).await.expect("send");
                    (true, alpn, tls.read_until(b"ok").await)
                }
                Err(_) => (false, None, Vec::new()),
            }
        },
    )
}

#[test]
fn alpn_settles_on_http11_and_a_client_offering_only_h2_fails_cleanly() {
    let ran = alpn(107, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).output;
    assert_eq!(ran.out, (true, Some(b"http/1.1".to_vec()), OK.to_vec()));

    let h2_only = |seed| alpn(seed, vec![b"h2".to_vec()]);
    let ran = h2_only(108).output;
    assert!(!ran.out.0, "no protocol in common: {:?}", ran.out);
    assert!(ran.dials.is_empty(), "{:?}", ran.dials);
    assert_eq!(
        ran.counters.tls.client_failures, 1,
        "{:?}",
        ran.counters.tls
    );
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.tags.contains(&"client-tls-failed".to_owned()),
        "{flow:?}"
    );
    seeds_sequential(|seed| ciphertext(h2_only(seed)));
}

// ---- an early answer while the request is still being sent (bn-22q hand-over) ---------

const UPLOAD: usize = 200_000;
const TOO_LARGE: &[u8] =
    b"HTTP/1.1 413 Payload Too Large\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

/// A `POST` of [`UPLOAD`] bytes to an origin that answers `413` after the
/// head and reads nothing more for a second, so the engine's write of the
/// body is blocked on a full pipe when the answer comes. `buffered`: a
/// stage wants the body, so it is sent in one write after it was read
/// whole; otherwise it streams piece by piece.
fn early_answer(seed: u64, buffered: bool) -> LabRun<Trace<Vec<u8>>> {
    early_answer_framed(seed, buffered, false)
}

/// The pieces of the chunked upload of [`early_answer_framed`].
const UPLOAD_CHUNK: usize = 10_000;

/// [`early_answer`], the upload `chunked` (in [`UPLOAD_CHUNK`] chunks) or
/// with a `Content-Length`.
fn early_answer_framed(seed: u64, buffered: bool, chunked: bool) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(
        &net,
        vec![
            Step::write(TOO_LARGE),
            Step::Sleep(Duration::from_secs(1)),
            Step::ReadToEnd,
        ],
    );
    let opts = Opts {
        stages: buffered.then(wants_bodies),
        ..Opts::default()
    };
    go(seed, &net, opts, true, move |_cx, net| async move {
        let mut c = client(&net);
        let (framing, body) = if chunked {
            let chunk = [
                format!("{UPLOAD_CHUNK:x}\r\n").into_bytes(),
                vec![b'u'; UPLOAD_CHUNK],
                b"\r\n".to_vec(),
            ]
            .concat();
            let mut body = chunk.repeat(UPLOAD / UPLOAD_CHUNK);
            body.extend_from_slice(b"0\r\n\r\n");
            ("transfer-encoding: chunked".to_owned(), body)
        } else {
            (format!("content-length: {UPLOAD}"), vec![b'u'; UPLOAD])
        };
        let head = format!("POST /up HTTP/1.1\r\nhost: 192.0.2.10\r\n{framing}\r\n\r\n");
        c.write_all(head.as_bytes()).await.expect("head");
        // The engine stops reading the upload at some point; the lingering
        // close then reads and drops the rest.
        let _ = c.write_all(&body).await;
        read_all(&mut c).await
    })
}

/// The body bytes the origin received: what crossed its wire after the
/// head, without chunk framing (a chunk cut short counts with the data
/// bytes of it that came).
fn origin_body(ran: &Trace<Vec<u8>>) -> Vec<u8> {
    use teapot_core::codec::event::Event;
    use teapot_core::codec::limits::Limits;
    use teapot_core::codec::reader::{MessageReader, Step as ReadStep};
    let mut reader = MessageReader::requests(Limits::default());
    let mut input = ran.origin(0).received.as_slice();
    let mut body = Vec::new();
    while let ReadStep::Event {
        event, leftover, ..
    } = reader.feed(input)
    {
        input = leftover;
        match event {
            Event::BodyChunk(data) => body.extend_from_slice(&data),
            Event::End(_) => break,
            _ => {}
        }
    }
    body
}

#[test]
fn an_early_answer_reaches_the_client_and_the_rest_of_the_upload_is_not_sent() {
    for buffered in [false, true] {
        let ran = early_answer(110, buffered).output;
        if buffered {
            // The whole request was read from the client before it was
            // sent: the client connection may stay open.
            assert_eq!(
                text(&ran.out),
                text(TOO_LARGE).replace("connection: close", "connection: keep-alive")
            );
        } else {
            assert_eq!(
                ran.out, TOO_LARGE,
                "the upload was cut: the client connection closes"
            );
        }
        let sent = origin_body(&ran);
        assert!(
            sent.len() < UPLOAD,
            "buffered {buffered}: the whole upload went"
        );
        assert!(ran.origin(0).closed_by_engine);
        let flow = ran.flow();
        assert_eq!(flow.status, Some(413), "{flow:?}");
        assert_eq!(flow.body("response_sent").completeness, "complete");
        assert_eq!(flow.body("request_sent").bytes, sent, "buffered {buffered}");
        seeds_sequential(move |seed| early_answer(seed, buffered));
    }
}

/// bn-22q (a) and (b), bn-1mko: what the flow records as sent is what
/// crossed the wire. The request as sent must hold exactly the body bytes
/// the origin received, marked not complete, under every seed.
fn assert_sent_is_what_crossed(buffered: bool, chunked: bool) {
    for seed in SEEDS {
        let ran = early_answer_framed(seed, buffered, chunked).output;
        let sent = origin_body(&ran);
        let case = format!("seed {seed}, buffered {buffered}, chunked {chunked}");
        assert!(sent.len() < UPLOAD, "{case}: the whole upload went");
        let flow = ran.flow();
        let recorded = flow.body("request_sent");
        assert_eq!(recorded.completeness, "interrupted", "{case}: {recorded:?}");
        assert_eq!(
            recorded.observed,
            Some(i64::try_from(sent.len()).expect("small")),
            "{case}: the observed length is the bytes that crossed"
        );
        assert_eq!(recorded.bytes, sent, "{case}");
    }
}

/// Found by bn-1jg (bn-22q hand-over (b)), fixed by bn-1mko: with a
/// streamed upload, the piece whose write the early answer cut was recorded
/// as sent whole. The loop now cuts the `request_sent` piece to the bytes it
/// wrote (`relay::http1::sent`); chunk framing does not count.
#[test]
fn a_streamed_upload_cut_by_an_early_answer_records_only_what_was_sent() {
    assert_sent_is_what_crossed(false, false);
    assert_sent_is_what_crossed(false, true);
    seeds_sequential(|seed| early_answer_framed(seed, false, true));
}

/// Found by bn-1jg (bn-22q hand-over (a)), fixed by bn-1mko: a buffered
/// request whose write an early answer cut was recorded as sent complete.
/// The loop now holds the `request_sent` body record until the write
/// settles and records what went (`relay::http1::sent`).
#[test]
fn a_buffered_request_cut_by_an_early_answer_records_only_what_was_sent() {
    assert_sent_is_what_crossed(true, false);
    assert_sent_is_what_crossed(true, true);
}

/// bn-22q (c): the server reads part of a streamed upload and closes without
/// a byte of answer. The client gets a clean `502` (not a reset or an
/// internal error) and the flow says the server closed without a response.
fn closed_during_upload(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::Read(1000)]);
    go(seed, &net, Opts::default(), true, |_cx, net| async move {
        let mut c = client(&net);
        let head =
            format!("POST /up HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: {UPLOAD}\r\n\r\n");
        c.write_all(head.as_bytes()).await.expect("head");
        let _ = c.write_all(&vec![b'u'; UPLOAD]).await;
        read_all(&mut c).await
    })
}

#[test]
fn a_server_closing_unanswered_during_a_streamed_upload_gives_a_clean_502() {
    let ran = closed_during_upload(112).output;
    assert_eq!(
        status_line(&ran.out),
        "HTTP/1.1 502 Bad Gateway",
        "{}",
        text(&ran.out)
    );
    assert!(
        text(&ran.out).contains("code: bad-gateway"),
        "{}",
        text(&ran.out)
    );
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.error()
            .contains("closed the connection without a response"),
        "{flow:?}"
    );
    seeds(closed_during_upload);
}

/// Bodies large enough to stream in many pieces, both ways, read back from
/// the store byte for byte (not only their lengths): the request as received
/// and as sent, the captured upstream response and response as sent.
fn large_bodies(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    const LEN: usize = 300_000;
    let pattern = |salt: u8| -> Vec<u8> {
        (0..LEN)
            .map(|i| u8::try_from((i * 7 + usize::from(salt)) % 251).expect("byte"))
            .collect()
    };
    let response = [
        format!("HTTP/1.1 200 OK\r\ncontent-length: {LEN}\r\n\r\n").into_bytes(),
        pattern(3),
    ]
    .concat();
    let response: &'static [u8] = Box::leak(response.into_boxed_slice());
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, response);
    let upload = pattern(1);
    go(
        seed,
        &net,
        Opts::default(),
        true,
        move |_cx, net| async move {
            let mut c = client(&net);
            let head =
                format!("POST /big HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: {LEN}\r\n\r\n");
            c.write_all(head.as_bytes()).await.expect("head");
            c.write_all(&upload).await.expect("body");
            let mut got = Vec::new();
            let mut buf = vec![0_u8; 16 * 1024];
            while got.len() < response.len() {
                match c.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            got
        },
    )
}

#[test]
fn streamed_bodies_are_captured_byte_for_byte_both_ways() {
    let ran = large_bodies(113).output;
    let sent_body = body_of(&ran.origin(0).received);
    let got_body = body_of(&ran.out);
    assert_eq!(sent_body.len(), 300_000);
    assert_eq!(got_body.len(), 300_000);
    let flow = ran.flow();
    assert_eq!(flow.state, "complete");
    assert_eq!(flow.body("request").bytes, sent_body);
    assert_eq!(flow.body("request_sent").bytes, sent_body);
    assert_eq!(flow.body("response").bytes, got_body);
    assert_eq!(flow.body("response_sent").bytes, got_body);
    assert_eq!(
        flow.msg("request_sent").raw_head,
        head_of(&ran.origin(0).received)
    );
    assert_eq!(flow.msg("response_sent").raw_head, head_of(&ran.out));
    seeds(large_bodies);
}

// ---- more timeouts: a client that stops reading, a server that stops reading, TLS -------

/// The client sends a GET and never reads a 300 KB answer: the write to it
/// blocks once the pipe is full, and the exchange ends at the idle timeout
/// with the upstream closed and the flow interrupted.
fn client_stops_reading(seed: u64) -> LabRun<Trace<Duration>> {
    const LEN: usize = 300_000;
    let response = [
        format!("HTTP/1.1 200 OK\r\ncontent-length: {LEN}\r\n\r\n").into_bytes(),
        vec![b'r'; LEN],
    ]
    .concat();
    let response: &'static [u8] = Box::leak(response.into_boxed_slice());
    let net = VirtualNet::new();
    origin_answers(&net, ORIGIN, response);
    let watch = net.clone();
    go(
        seed,
        &net,
        Opts::default(),
        true,
        move |cx, net| async move {
            let mut c = client(&net);
            c.write_all(GET).await.expect("write");
            // Hold the connection, read nothing, until the engine closes its
            // end of the upstream.
            let t0 = cx.now().as_nanos();
            loop {
                sleep(cx.now(), Duration::from_millis(100)).await;
                let upstream = watch.handle(addr(ORIGIN)).connections();
                if upstream.first().is_some_and(|conn| conn.near.dropped) {
                    break;
                }
                assert!(since(&cx, t0) < Duration::from_secs(60), "never ended");
            }
            let waited = since(&cx, t0);
            drop(c);
            waited
        },
    )
}

#[test]
fn a_client_that_stops_reading_ends_at_the_idle_timeout() {
    let ran = client_stops_reading(120).output;
    // The pipe fills at once; then the write waits the idle timeout (and
    // the test polls every 100 ms).
    assert!(
        ran.out >= IDLE_TIMEOUT && ran.out < IDLE_TIMEOUT + 2 * SLACK,
        "{:?}",
        ran.out
    );
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(flow.error().contains("the client read nothing"), "{flow:?}");
    seeds(client_stops_reading);
}

/// The origin reads the head of a 300 KB upload and then nothing: once the
/// pipe is full the engine's write makes no progress, and the exchange ends
/// at the upstream idle timeout with a `504`.
fn server_stops_reading(seed: u64) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::Sleep(Duration::from_secs(3600))]);
    go(seed, &net, Opts::default(), true, |cx, net| async move {
        let mut c = client(&net);
        let head =
            format!("POST /up HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: {UPLOAD}\r\n\r\n");
        c.write_all(head.as_bytes()).await.expect("head");
        let t0 = cx.now().as_nanos();
        let _ = c.write_all(&vec![b'u'; UPLOAD]).await;
        let got = read_all(&mut c).await;
        (got, since(&cx, t0))
    })
}

#[test]
fn a_server_that_stops_reading_the_upload_gets_504_at_the_upstream_idle_timeout() {
    let ran = server_stops_reading(121).output;
    assert_eq!(
        status_line(&ran.out.0),
        "HTTP/1.1 504 Gateway Timeout",
        "{}",
        text(&ran.out.0)
    );
    assert!(
        text(&ran.out.0).contains("took no request byte"),
        "{}",
        text(&ran.out.0)
    );
    // From the client's first body byte: the pipes fill within the loop's
    // steps, then the upstream idle timeout runs.
    assert!(about(ran.out.1, UPSTREAM_IDLE), "{:?}", ran.out.1);
    assert!(ran.origin(0).closed_by_engine);
    assert_eq!(ran.flow().state, "interrupted", "{:?}", ran.flow());
    seeds_sequential(server_stops_reading);
}

/// A client that starts a TLS handshake inside its tunnel and stops: the
/// interception's handshake timeout (10 s by default) ends it, counted as a
/// client TLS failure, with no origin dialled.
fn stalled_handshake(seed: u64) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let pki = Pki::new(122);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, Variant::Valid);
    go(seed, &net, tls_opts(&pki), true, |cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\n\r\n")
            .await
            .expect("write");
        let established = read_until(&mut c, b"\r\n\r\n").await;
        let t0 = cx.now().as_nanos();
        // The start of a TLS record, then nothing.
        c.write_all(&[0x16, 0x03, 0x01, 0x00]).await.expect("write");
        let rest = read_all(&mut c).await;
        assert!(
            rest.is_empty() || rest[0] == 0x15,
            "nothing but an alert: {rest:?}"
        );
        (established, since(&cx, t0))
    })
}

#[test]
fn a_stalled_client_handshake_ends_at_the_handshake_timeout() {
    let ran = stalled_handshake(123).output;
    assert_eq!(ran.out.0, ESTABLISHED);
    let handshake = teapot_engine::tls::intercept::DEFAULT_HANDSHAKE_TIMEOUT;
    assert!(about(ran.out.1, handshake), "{:?}", ran.out.1);
    assert_eq!(ran.dials, [] as [SocketAddr; 0]);
    assert_eq!(ran.counters.tls.client_failures, 1);
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.tags.contains(&"client-tls-failed".to_owned()),
        "{flow:?}"
    );
    seeds_sequential(|seed| ciphertext(stalled_handshake(seed)));
}

/// The pool never hands a TLS connection to a plain request for the same
/// address and port (the TLS parameters are part of the key): the plain
/// request dials its own connection.
#[test]
fn a_pooled_tls_connection_never_serves_a_plain_request_to_the_same_address() {
    let pki = Pki::new(124);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, Variant::Valid);
    let config = pki.teapot.client_config().expect("client config");
    let ran = go(125, &net, tls_opts(&pki), true, move |cx, net| async move {
        let (_, tls) = connect_tls(&net, config, false).await;
        let mut tls = tls.expect("handshake");
        tls.send(INNER_GET).await.expect("send");
        let first = tls.read_until(b"ok").await;
        drop(tls);
        sleep(cx.now(), Duration::from_millis(10)).await;
        // Plain HTTP to the TLS origin's address and port.
        let mut c = client(&net);
        c.write_all(b"GET http://192.0.2.10:443/plain HTTP/1.1\r\nhost: 192.0.2.10:443\r\n\r\n")
            .await
            .expect("write");
        (first, status_line(&read_all(&mut c).await))
    })
    .output;
    assert_eq!(ran.out.0, OK);
    // The TLS server cannot answer plain HTTP: a 502 from a fresh dial.
    assert_eq!(ran.out.1, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(
        ran.dials,
        [addr(TLS_ORIGIN), addr(TLS_ORIGIN)],
        "two connections"
    );
}

// ---- bn-ude1: the request as sent over TLS and with a cut head ----------------------

/// A TLS origin that reads the request head, answers [`TOO_LARGE`] and
/// reads nothing for a second, then reads to the end. Everything it
/// decrypted (head and body) lands in `plaintext`.
fn tls_early_origin(net: &VirtualNet, pki: &Pki, plaintext: Arc<std::sync::Mutex<Vec<u8>>>) {
    let acceptor = pki
        .origin
        .acceptor("192.0.2.10", Variant::Valid)
        .expect("acceptor");
    net.peer(
        addr(TLS_ORIGIN),
        Peer::handler(move |cx, conn| {
            let acceptor = acceptor.clone();
            let plaintext = Arc::clone(&plaintext);
            async move {
                let Ok(mut tls) = acceptor.accept(conn.stream).await else {
                    return;
                };
                let keep = |bytes: &[u8]| {
                    plaintext
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .extend_from_slice(bytes);
                };
                let mut head = Vec::new();
                let mut buf = vec![0_u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return keep(&head),
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                keep(&head);
                if tls.write_all(TOO_LARGE).await.is_err() || tls.flush().await.is_err() {
                    return;
                }
                sleep(cx.now(), Duration::from_secs(1)).await;
                // Up to the engine's close (no close_notify: an error).
                while let Ok(n @ 1..) = tls.read(&mut buf).await {
                    keep(&buf[..n]);
                }
            }
        }),
    );
}

/// [`early_answer`] inside an intercepted `CONNECT`, to an origin behind
/// TLS ([`tls_early_origin`]): the engine's upload is cut while rustls
/// still holds ciphertext it took as written. Gives the client's answer and
/// the plaintext the origin decrypted.
fn tls_early_answer(seed: u64, buffered: bool) -> LabRun<Trace<(Vec<u8>, Vec<u8>)>> {
    let pki = Pki::new(130);
    let net = VirtualNet::new();
    let plaintext = Arc::new(std::sync::Mutex::new(Vec::new()));
    tls_early_origin(&net, &pki, Arc::clone(&plaintext));
    let config = pki.teapot.client_config().expect("client config");
    let opts = Opts {
        stages: buffered.then(wants_bodies),
        ..tls_opts(&pki)
    };
    go(seed, &net, opts, true, move |cx, net| async move {
        let (_, tls) = connect_tls(&net, config, false).await;
        let mut tls = tls.expect("handshake");
        let head =
            format!("POST /up HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: {UPLOAD}\r\n\r\n");
        let mut request = head.into_bytes();
        request.extend_from_slice(&vec![b'u'; UPLOAD]);
        // rustls takes at most its buffer per call: send in pieces. The
        // engine stops reading at some point; the lingering close then
        // reads and drops the rest.
        for piece in request.chunks(8 * 1024) {
            if tls.send(piece).await.is_err() {
                break;
            }
        }
        let answer = tls.read_until(b"\r\n\r\n").await;
        drop(tls);
        // The origin reads what is left once its second is over.
        sleep(cx.now(), Duration::from_secs(3)).await;
        let decrypted = plaintext
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (answer, decrypted)
    })
}

/// bn-ude1 (1): over upstream TLS, `request_sent` never holds more than the
/// origin decrypted. rustls reports plaintext written once it is in its
/// send buffer, so the loop counts a byte as sent only once a flush of the
/// TLS stream completed after it. When the upload was cut with ciphertext
/// still in rustls, the record is that lower bound and the flow carries
/// `request-sent-lower-bound`; without the tag, the record is exact.
#[test]
fn over_tls_a_cut_upload_records_at_most_what_the_origin_decrypted_and_says_when_it_is_a_bound() {
    for buffered in [false, true] {
        let mut bounded = 0;
        for seed in 0..6 {
            let ran = tls_early_answer(seed, buffered).output;
            let case = format!("seed {seed}, buffered {buffered}");
            assert_eq!(
                status_line(&ran.out.0),
                "HTTP/1.1 413 Payload Too Large",
                "{case}"
            );
            let decrypted = &ran.out.1;
            let at = decrypted
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map_or_else(|| panic!("{case}: no head decrypted"), |at| at + 4);
            let crossed = &decrypted[at..];
            assert!(crossed.len() < UPLOAD, "{case}: the whole upload went");
            let flow = ran.flow();
            assert_eq!(flow.status, Some(413), "{case}: {flow:?}");
            assert_eq!(flow.msg("request_sent").raw_head, decrypted[..at], "{case}");
            assert!(
                !flow.tags.contains(&"request-head-cut".to_owned()),
                "{case}"
            );
            let recorded = flow.body("request_sent");
            assert_eq!(recorded.completeness, "interrupted", "{case}: {recorded:?}");
            assert_eq!(
                recorded.observed,
                Some(i64::try_from(recorded.bytes.len()).expect("small")),
                "{case}"
            );
            assert!(
                crossed.starts_with(&recorded.bytes),
                "{case}: more recorded than crossed"
            );
            if flow.tags.contains(&"request-sent-lower-bound".to_owned()) {
                bounded += 1;
                // At most one TLS record is in doubt (`upload::BUFFERED_STEP`).
                let gap = crossed.len() - recorded.bytes.len();
                assert!(gap <= 16 * 1024, "{case}: {gap} bytes in doubt");
            } else {
                assert_eq!(
                    recorded.bytes.len(),
                    crossed.len(),
                    "{case}: untagged must be exact"
                );
            }
        }
        // The origin stops reading with the pipe full, so the last step
        // handed to rustls is never known flushed: the bounded path is the
        // one this scenario takes.
        assert!(bounded > 0, "buffered {buffered}: the bound never arose");
    }
    seeds(|seed| ciphertext(tls_early_answer(seed, false)));
}

/// The engine's write to the origin fails after `cut` bytes of `request`
/// (a reset on its end), so the head (with `cut` inside it) is cut.
fn head_cut(seed: u64, request: &'static [u8], cut: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::ReadToEnd]);
    net.fault_dialer(
        addr(ORIGIN),
        FaultPlan::new().write(DirPlan::new().ordered_reset_after(cut)),
    );
    go(
        seed,
        &net,
        Opts::default(),
        true,
        send_and_read_all(request.to_vec()),
    )
}

/// bn-ude1 (2): a request head cut mid-write is recorded as cut: the head
/// as sent is the bytes the origin received, the flow is tagged
/// `request-head-cut`, and no body is recorded as sent.
#[test]
fn a_head_cut_mid_write_is_recorded_as_the_bytes_that_went_and_tagged_cut() {
    const POST: &[u8] = b"POST /p HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 5\r\n\r\nhello";
    for (name, request, cut) in [("GET", GET, 20_u64), ("POST", POST, 40)] {
        let case = move |seed| head_cut(seed, request, cut);
        let ran = case(131).output;
        assert_eq!(status_line(&ran.out), "HTTP/1.1 502 Bad Gateway", "{name}");
        let went = &ran.origin(0).received;
        assert_eq!(went.len() as u64, cut, "{name}: {}", text(went));
        let flow = ran.flow();
        assert_eq!(&flow.msg("request_sent").raw_head, went, "{name}: {flow:?}");
        assert!(
            flow.tags.contains(&"request-head-cut".to_owned()),
            "{name}: {flow:?}"
        );
        assert!(
            !flow.tags.contains(&"request-sent-lower-bound".to_owned()),
            "{name}"
        );
        if let Some(body) = &flow.msg("request_sent").body {
            assert!(body.bytes.is_empty(), "{name}: {body:?}");
            assert_eq!(body.completeness, "interrupted", "{name}");
        }
        // The head as received is whole.
        assert!(!flow.msg("request").raw_head.is_empty(), "{name}");
        seeds_sequential(case);
    }
}

// ---- bn-4ouw: the browser sandbox gate closing mid-request ----------------------------

/// A census that holds until the origin has request bytes: the gate closes
/// as the relay writes the next piece, as it does when a browser session
/// ends while the tab still fetches (its `/favicon.ico`).
struct UntilOriginHasBytes(VirtualNet);

impl Census for UntilOriginHasBytes {
    fn holds(&self, _full: bool) -> bool {
        self.0
            .connections()
            .iter()
            .all(|c| c.initiator != Initiator::Engine || c.far.received.is_empty())
    }
}

/// A streamed `POST`: its head goes upstream, then the gate closes before
/// the body is written.
fn gate_closes_mid_request(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::Sleep(Duration::from_secs(5))]);
    let gate = SandboxGate::new();
    gate.set_census(Some(Arc::new(UntilOriginHasBytes(net.clone()))));
    gate.open();
    let opts = Opts {
        sandbox: Some(gate),
        ..Opts::default()
    };
    go(seed, &net, opts, true, |cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"POST /up HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 10\r\n\r\n")
            .await
            .expect("head");
        sleep(cx.now(), Duration::from_millis(200)).await;
        let _ = c.write_all(b"0123456789").await;
        read_all(&mut c).await
    })
}

/// bn-4ouw: the gate's refusal of an upstream write is teapot's own cut, not
/// the server closing: the flow ends `interrupted` (its head reached the
/// server), tagged `browser-sandbox-unverified`, with a reason that says
/// so; nothing is retried and nothing reaches the browser.
#[test]
fn a_sandbox_gate_close_mid_request_is_recorded_as_the_gate_s_cut() {
    let ran = gate_closes_mid_request(41).output;
    assert_eq!(
        ran.out,
        b"",
        "bytes reached the browser: {}",
        text(&ran.out)
    );
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("sandbox gate closed"), "{flow:?}");
    assert!(
        flow.error().contains("may have reached the server"),
        "{flow:?}"
    );
    assert!(!flow.error().contains("server closed"), "{flow:?}");
    let dials = ran.dials.len();
    assert_eq!(dials, 1, "retried: {:?}", ran.dials);
    assert!(
        ran.origins[0].received.starts_with(b"POST /up HTTP/1.1"),
        "{:?}",
        ran.origins
    );
}

/// A census that holds until the engine has opened a second upstream
/// connection: the gate closes as the retry on a fresh connection writes.
struct UntilASecondConnection(VirtualNet);

impl Census for UntilASecondConnection {
    fn holds(&self, _full: bool) -> bool {
        self.0
            .connections()
            .iter()
            .filter(|c| c.initiator == Initiator::Engine)
            .count()
            < 2
    }
}

/// bn-4ouw (review cr-1ydzxk): a `GET` written whole on a pooled connection
/// the server closes unanswered is retried on a fresh one; the gate closes
/// before the retry writes a byte. The first attempt may have reached the
/// server, so the flow ends `interrupted` and its reason says so.
#[test]
fn a_gate_cut_before_a_retry_writes_counts_the_earlier_attempt() {
    let ran = pooled_close_with(54, GET, |net| {
        let gate = SandboxGate::new();
        gate.set_census(Some(Arc::new(UntilASecondConnection(net.clone()))));
        gate.open();
        Opts {
            sandbox: Some(gate),
            ..Opts::default()
        }
    })
    .output;
    assert_eq!(ran.dials.len(), 2, "the retry connected: {:?}", ran.dials);
    assert_eq!(ran.origin(0).received, [GET, GET].concat());
    assert_eq!(ran.origin(1).received, b"", "the retry wrote bytes");
    assert_eq!(ran.flows.len(), 2, "{:?}", ran.flows);
    let cut = &ran.flows[1];
    assert_eq!(cut.state, "interrupted", "{cut:?}");
    assert!(
        cut.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{cut:?}"
    );
    assert!(
        cut.error().contains("before the retry wrote a byte"),
        "{cut:?}"
    );
    assert!(cut.error().contains("earlier attempt"), "{cut:?}");
    assert!(!cut.error().contains("server closed"), "{cut:?}");
}

/// A census that holds until the engine has read the end of a pooled
/// connection the server closed: the gate closes at the retry's connect.
struct UntilAnUpstreamEnds(VirtualNet);

impl Census for UntilAnUpstreamEnds {
    fn holds(&self, _full: bool) -> bool {
        self.0
            .connections()
            .iter()
            .all(|c| c.initiator != Initiator::Engine || c.near.eof_at.is_none())
    }
}

/// bn-4ouw (review cr-1ydzxk): the gate refuses the retry's connect after
/// the server closed the pooled connection unanswered. The refusal is the
/// gate's cut, told by the refusing connect itself: the flow ends
/// `interrupted` (the first attempt may have reached the server) and no
/// second connection is made.
#[test]
fn a_gate_refusing_the_retry_s_connect_is_the_gate_s_cut() {
    let ran = pooled_close_with(55, GET, |net| {
        let gate = SandboxGate::new();
        gate.set_census(Some(Arc::new(UntilAnUpstreamEnds(net.clone()))));
        gate.open();
        Opts {
            sandbox: Some(gate),
            ..Opts::default()
        }
    })
    .output;
    assert_eq!(ran.dials.len(), 1, "the retry connected: {:?}", ran.dials);
    assert_eq!(ran.flows.len(), 2, "{:?}", ran.flows);
    let cut = &ran.flows[1];
    assert_eq!(cut.state, "interrupted", "{cut:?}");
    assert!(
        cut.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{cut:?}"
    );
    assert!(cut.error().contains("sandbox gate closed"), "{cut:?}");
    assert!(!cut.error().contains("server closed"), "{cut:?}");
}

/// bn-4ouw (review cr-1ydzxk): the server closes a pooled connection
/// unanswered while the gate stays open: an ordinary close, retried, never
/// tagged as the gate's cut.
#[test]
fn an_ordinary_close_is_never_tagged_as_the_gate_s_cut() {
    let ran = pooled_close_with(56, GET, |_| {
        let gate = SandboxGate::new();
        gate.open();
        Opts {
            sandbox: Some(gate),
            ..Opts::default()
        }
    })
    .output;
    assert_eq!(ran.out, [OK, OK].concat());
    assert!(
        ran.flows
            .iter()
            .all(|f| f.state == "complete"
                && !f.tags.iter().any(|t| t == "browser-sandbox-unverified")),
        "{:?}",
        ran.flows
    );
}

/// A `GET` whose answer the origin holds back; every upstream read flushes
/// through the gate first. With `cut` the gate closes once the request
/// reached the origin, so the read's flush is refused; without it the
/// engine's upstream reads fail with an ordinary reset instead.
fn gate_and_a_flushing_read(seed: u64, cut: bool) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::Sleep(Duration::from_secs(5))]);
    let gate = SandboxGate::new();
    if cut {
        gate.set_census(Some(Arc::new(UntilOriginHasBytes(net.clone()))));
    } else {
        net.fault_dialer(
            addr(ORIGIN),
            FaultPlan::new().read(DirPlan::new().reset_after(0)),
        );
    }
    gate.open();
    let opts = Opts {
        sandbox: Some(gate),
        flush_on_read: true,
        ..Opts::default()
    };
    go(seed, &net, opts, true, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("request");
        read_all(&mut c).await
    })
}

/// bn-4ouw (review cr-1ydzxk): a response read that must flush (TLS output
/// such as a `KeyUpdate` answer) and is refused by the gate is the gate's
/// cut, not the server's failure: tagged, `interrupted` (the request
/// reached the origin), never retried.
#[test]
fn a_read_whose_flush_the_gate_refuses_is_the_gate_s_cut() {
    let ran = gate_and_a_flushing_read(57, true).output;
    assert_eq!(ran.dials.len(), 1, "{:?}", ran.dials);
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("sandbox gate closed"), "{flow:?}");
}

/// bn-4ouw (review cr-1ydzxk): an ordinary upstream read error under an
/// open gate is never tagged as the gate's cut.
#[test]
fn an_ordinary_read_error_is_never_tagged_as_the_gate_s_cut() {
    let ran = gate_and_a_flushing_read(58, false).output;
    assert!(!ran.flows.is_empty(), "no flow");
    for flow in &ran.flows {
        assert!(
            !flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
            "{flow:?}"
        );
        assert!(!flow.error().contains("sandbox gate"), "{flow:?}");
    }
}

// ---- bn-23vf: the gate drops a connection with a flow in flight -----------------------

/// A `GET` the origin holds the answer to; the gate closes (the browser
/// session ends) once the request reached the origin.
fn gate_closes_awaiting_the_answer(seed: u64) -> LabRun<Trace<Vec<u8>>> {
    let net = VirtualNet::new();
    origin_script(&net, vec![Step::Sleep(Duration::from_secs(5))]);
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    go(seed, &net, opts, true, move |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("request");
        sleep(cx.now(), Duration::from_millis(200)).await;
        gate.close_for(&CloseCause::Ended);
        read_all(&mut c).await
    })
}

/// bn-23vf: the gate closing while the relay waits for the answer drops the
/// connection, and the flow ends then: `interrupted` (the request reached
/// the origin), tagged `browser-sandbox-unverified`, with the gate's reason;
/// never left `live` for the next engine start.
#[test]
fn a_gate_close_awaiting_the_answer_ends_the_flow_as_the_gate_s_cut() {
    let ran = gate_closes_awaiting_the_answer(61).output;
    assert_eq!(
        ran.out,
        b"",
        "bytes reached the browser: {}",
        text(&ran.out)
    );
    assert_eq!(ran.origin(0).received, GET);
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("sandbox gate closed"), "{flow:?}");
    assert!(
        flow.error().contains("may have reached the server"),
        "{flow:?}"
    );
    // The session's end is named, not called a sandbox failure (bn-gwd3).
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
    assert!(!flow.error().contains("renderer"), "{flow:?}");
}

/// bn-23vf: the gate closing while the relay buffers the request body (a
/// stage wants it whole, so nothing has gone upstream): the read of the
/// browser's connection is refused, and the flow ends then as the gate's
/// cut, `error` (no request byte was written), not `live` and not as the
/// browser going away.
#[test]
fn a_gate_close_while_the_body_is_buffered_ends_the_flow_as_the_gate_s_cut() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        stages: Some(wants_bodies()),
        ..Opts::default()
    };
    let ran = go(63, &net, opts, true, move |cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"POST /up HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: 10\r\n\r\n01234")
            .await
            .expect("head");
        sleep(cx.now(), Duration::from_millis(200)).await;
        gate.close();
        read_all(&mut c).await
    })
    .output;
    assert_eq!(
        ran.out,
        b"",
        "bytes reached the browser: {}",
        text(&ran.out)
    );
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(
        flow.error()
            .contains("before any byte of the request was written"),
        "{flow:?}"
    );
}

/// bn-23vf: a gated task the close catches mid-wait (a flow's end waiting
/// on the store) runs on and finishes it; one still waiting after
/// [`DRAIN_GRACE`] is dropped then. Both end as the gate's (`None`).
#[test]
fn a_gated_task_runs_on_after_a_close_to_finish_what_it_was_doing() {
    let run = Lab::new("gate-drain").workers(2).run(64, |cx| async move {
        let gate = SandboxGate::new();
        gate.open();
        let waiter = |wait: Duration| {
            let done = Arc::new(AtomicBool::new(false));
            let (flag, ticket) = (Arc::clone(&done), gate.ticket());
            let task = cx
                .spawn(move |tcx| async move {
                    let now = tcx.now();
                    let ended = gated(ticket, async move {
                        sleep(now, wait).await;
                        flag.store(true, Ordering::SeqCst);
                    })
                    .await;
                    (ended, tcx.now().as_nanos())
                })
                .expect("spawn");
            (task, done)
        };
        let (mut short, short_done) = waiter(Duration::from_secs(1));
        let (mut long, long_done) = waiter(DRAIN_GRACE * 2);
        let t0 = cx.now().as_nanos();
        sleep(cx.now(), Duration::from_millis(100)).await;
        gate.close();
        let (short_ended, short_at) = short.join(&cx).await.expect("short");
        let (long_ended, long_at) = long.join(&cx).await.expect("long");
        (
            short_ended.is_none(),
            short_done.load(Ordering::SeqCst),
            Duration::from_nanos(short_at - t0),
            long_ended.is_none(),
            long_done.load(Ordering::SeqCst),
            Duration::from_nanos(long_at - t0),
        )
    });
    let (short_revoked, short_done, short_at, long_revoked, long_done, long_at) = run.output;
    assert!(
        short_revoked && long_revoked,
        "a revoked task returned its output"
    );
    assert!(
        short_done,
        "the close dropped a task that would have finished"
    );
    assert!(about(short_at, Duration::from_secs(1)), "{short_at:?}");
    assert!(!long_done, "a task ran past the drain's grace");
    let grace = Duration::from_millis(100) + DRAIN_GRACE;
    assert!(about(long_at, grace), "{long_at:?}");
}

// ---- bn-23vf (review cr-1btk0z): waits nothing reads, records the store holds -------

/// How the browser's connection stands while the relay connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhileConnecting {
    /// The browser sent its request and waits; the relay's watch reads
    /// its connection, and nothing comes.
    Idle,
    /// More pipelined requests than the relay holds (`max_pipelined`,
    /// 64 KiB): the relay's watch on the browser stops reading.
    FullPending,
}

/// Far longer than the drain's grace (30 s).
const LONG_DIAL: Duration = Duration::from_secs(60);

/// A `GET` whose connect waits [`LONG_DIAL`] with no I/O (a slow
/// connector), the browser's connection as `client_side` says; the gate
/// closes a second in. The client's view and how long after the close the
/// relay ended it.
fn gate_closes_during_a_long_connect(
    seed: u64,
    client_side: WhileConnecting,
) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    origin_ok(&net);
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        dial_hold: Some(LONG_DIAL),
        ..Opts::default()
    };
    go(seed, &net, opts, true, move |cx, net| async move {
        let mut c = client(&net);
        let mut request = GET.to_vec();
        if client_side == WhileConnecting::FullPending {
            let body = 80 * 1024;
            request.extend(
                format!("POST /p HTTP/1.1\r\nhost: 192.0.2.10\r\ncontent-length: {body}\r\n\r\n")
                    .into_bytes(),
            );
            request.resize(request.len() + body, b'x');
        }
        let mut browser = cx
            .spawn(move |bcx| async move {
                let _ = c.write_all(&request).await;
                let got = read_all(&mut c).await;
                (got, bcx.now().as_nanos())
            })
            .expect("spawn browser");
        sleep(cx.now(), Duration::from_secs(1)).await;
        let t0 = cx.now().as_nanos();
        gate.close();
        let (got, at) = browser.join(&cx).await.expect("browser");
        (got, Duration::from_nanos(at.saturating_sub(t0)))
    })
}

/// The flow ended as the gate's cut, at once, with nothing dialled and
/// nothing sent to the browser.
fn assert_cut_while_connecting(ran: &Trace<(Vec<u8>, Duration)>) {
    let (got, took) = &ran.out;
    assert_eq!(got, b"", "bytes reached the browser: {}", text(got));
    assert!(*took < Duration::from_secs(1), "the cut waited {took:?}");
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    let flow = &ran.flows[0];
    assert_eq!(flow.state, "error", "{:?}", ran.flows);
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("sandbox gate closed"), "{flow:?}");
    assert!(
        flow.error()
            .contains("before any byte of the request was written"),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): the gate closes while the connect waits on
/// the connector longer than the drain's grace, and the browser sends
/// nothing more. The wait ends at once
/// as the gate's cut: `error`, tagged, not dropped at the drain's end and
/// left `live`.
#[test]
fn a_close_during_a_long_connect_ends_it_while_the_browser_waits() {
    let ran = gate_closes_during_a_long_connect(71, WhileConnecting::Idle).output;
    assert_cut_while_connecting(&ran);
}

/// bn-23vf (review cr-1btk0z): as above, with the relay's buffer of the
/// browser's pipelined requests full, so its watch reads nothing.
#[test]
fn a_close_during_a_long_connect_ends_it_when_the_pipelined_buffer_is_full() {
    let ran = gate_closes_during_a_long_connect(72, WhileConnecting::FullPending).output;
    assert_cut_while_connecting(&ran);
}

/// bn-23vf (review cr-1btk0z): the store takes no record (its queue is
/// full) from before the gate closes until well after: the response head
/// waits for room 15 s before the close. The cut skips that evidence, and
/// the tag and the flow's end, which go together with a budget of their
/// own, are recorded once the store frees, 20 s after the close: past the
/// head's own wait, which would have turned capture off for the flow.
#[test]
fn a_saturated_capture_still_records_the_gate_s_cut_and_the_flow_s_end() {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    origin_script(
        &net,
        vec![
            Step::Sleep(Duration::from_secs(1)),
            Step::write(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n01234"),
            Step::Sleep(Duration::from_secs(100)),
        ],
    );
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    let ran = go(73, &net, opts, true, move |cx, net| async move {
        let mut c = client(&net);
        c.write_all(GET).await.expect("request");
        // The flow's start and request are in the store's queue.
        sleep(cx.now(), Duration::from_millis(500)).await;
        stall::hold();
        // The response head waits for room from 1 s.
        sleep(cx.now(), Duration::from_millis(15_500)).await;
        gate.close();
        sleep(cx.now(), Duration::from_secs(20)).await;
        stall::release();
        read_all(&mut c).await
    })
    .output;
    let flow = ran.flow();
    assert_ne!(flow.state, "live", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("sandbox gate closed"), "{flow:?}");
}

// ---- bn-23vf (review cr-1btk0z): a CONNECT's raw tunnel and the gate --------------------

/// The first bytes of a raw tunnel: neither TLS nor HTTP.
const RAW: &[u8] = b"hello";

/// A `CONNECT` whose raw tunnel opens after `dial_hold` (none: at once);
/// the gate closes for `cause` a second after the client's first tunnel
/// bytes. The client's view after the `200`, and how long after the close
/// its connection ended.
fn gate_closes_a_raw_tunnel(
    seed: u64,
    dial_hold: Option<Duration>,
    cause: CloseCause,
) -> LabRun<Trace<(Vec<u8>, Duration)>> {
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::script(vec![Step::ReadToEnd]));
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        dial_hold,
        ..Opts::default()
    };
    go(seed, &net, opts, true, move |cx, net| async move {
        let mut c = client(&net);
        c.write_all(CONNECT_PLAIN).await.expect("connect");
        let established = read_until(&mut c, b"\r\n\r\n").await;
        assert_eq!(established, ESTABLISHED, "{}", text(&established));
        c.write_all(RAW).await.expect("tunnel bytes");
        sleep(cx.now(), Duration::from_secs(1)).await;
        let t0 = cx.now().as_nanos();
        gate.close_for(&cause);
        let got = read_all(&mut c).await;
        (got, since(&cx, t0))
    })
}

/// The `CONNECT`'s flow (the only one).
fn tunnel_flow(ran: &Trace<(Vec<u8>, Duration)>) -> &Flow {
    let (got, took) = &ran.out;
    assert_eq!(got, b"", "bytes reached the browser: {}", text(got));
    assert!(*took < Duration::from_secs(1), "the cut waited {took:?}");
    let flow = ran.flow();
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    flow
}

/// bn-23vf (review cr-1btk0z): the gate closes while the raw tunnel's
/// open waits on the connector far longer than the drain's grace. The
/// wait ends at once as the gate's cut: the flow `error`, tagged, saying
/// no byte of the client's went, with the gate's cause; nothing dialled.
#[test]
fn a_close_during_a_long_tunnel_open_ends_the_connect_as_the_gate_s_cut() {
    let ran = gate_closes_a_raw_tunnel(81, Some(LONG_DIAL), CloseCause::Ended).output;
    let flow = tunnel_flow(&ran);
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.error()
            .contains("before the tunnel to 192.0.2.10:80 was opened"),
        "{flow:?}"
    );
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
}

/// bn-23vf (review cr-1btk0z): the gate closes on an open raw tunnel as
/// the browser ends. The flow is the gate's cut, `interrupted` (the client's
/// bytes went through), and its reason names the session's end, not a
/// sandbox failure.
#[test]
fn a_raw_tunnel_cut_as_the_browser_ends_names_the_end() {
    let ran = gate_closes_a_raw_tunnel(82, None, CloseCause::Ended).output;
    assert_eq!(ran.origin(0).received, RAW);
    let flow = tunnel_flow(&ran);
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
    assert!(!flow.error().contains("renderer"), "{flow:?}");
    assert!(flow.error().contains("took 5 bytes"), "{flow:?}");
}

/// bn-23vf (review cr-1btk0z): as above, the gate closed by a census
/// reading that did not hold: the reason is a sandbox failure, and says
/// what the census read.
#[test]
fn a_raw_tunnel_cut_by_a_census_names_what_it_read() {
    let cause = CloseCause::Census("pid 7 not verified".to_owned());
    let ran = gate_closes_a_raw_tunnel(83, None, cause).output;
    let flow = tunnel_flow(&ran);
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(
        flow.error().contains(
            "browser-sandbox-unverified: a census reading did not hold: pid 7 not verified"
        ),
        "{flow:?}"
    );
}

// ---- bn-23vf (review cr-1btk0z): a close after a CONNECT's admission ------------------

/// A census that never holds: the gated task's next write closes the gate.
struct NeverHolds;

impl Census for NeverHolds {
    fn holds(&self, _full: bool) -> bool {
        false
    }
}

/// The `CONNECT`'s only flow, the gate's cut before any tunnel opened.
fn assert_connect_cut(ran: &Trace<Vec<u8>>) -> &Flow {
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(
        flow.error()
            .contains("before the tunnel to 192.0.2.10:80 was opened"),
        "{flow:?}"
    );
    flow
}

/// bn-23vf (review cr-1btk0z): the gate closes as the admitted `CONNECT`'s
/// `200` is written (a census that does not hold at the write): the write
/// is refused, and the `CONNECT` is recorded as the gate's cut, with the
/// census's cause, not dropped as a client that went away.
#[test]
fn a_close_at_the_connect_s_200_records_the_gate_s_cut() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let gate = SandboxGate::new();
    gate.open();
    gate.set_census(Some(Arc::new(NeverHolds)));
    let opts = Opts {
        sandbox: Some(gate),
        ..Opts::default()
    };
    let ran = go(84, &net, opts, true, |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(CONNECT_PLAIN).await.expect("connect");
        read_all(&mut c).await
    })
    .output;
    assert_eq!(
        ran.out,
        b"",
        "bytes reached the browser: {}",
        text(&ran.out)
    );
    let flow = assert_connect_cut(&ran);
    assert!(
        flow.error()
            .contains("browser-sandbox-unverified: a census reading did not hold"),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): the gate closes after the `200` while the
/// relay waits for the tunnel's first bytes: the refused read is the
/// gate's cut, recorded so, not an empty tunnel.
#[test]
fn a_close_while_a_tunnel_s_first_bytes_are_awaited_records_the_gate_s_cut() {
    let net = VirtualNet::new();
    origin_ok(&net);
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    let ran = go(85, &net, opts, true, move |cx, net| async move {
        let mut c = client(&net);
        c.write_all(CONNECT_PLAIN).await.expect("connect");
        let established = read_until(&mut c, b"\r\n\r\n").await;
        assert_eq!(established, ESTABLISHED, "{}", text(&established));
        sleep(cx.now(), Duration::from_millis(200)).await;
        gate.close_for(&CloseCause::Ended);
        read_all(&mut c).await
    })
    .output;
    assert_eq!(
        ran.out,
        b"",
        "bytes reached the browser: {}",
        text(&ran.out)
    );
    let flow = assert_connect_cut(&ran);
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
}

/// A census that holds until `broken` is set.
struct HoldsUntil(Arc<AtomicBool>);

impl Census for HoldsUntil {
    fn holds(&self, _full: bool) -> bool {
        !self.0.load(Ordering::SeqCst)
    }
}

/// bn-23vf (review cr-1btk0z): the gate closes at a raw tunnel's write (a
/// census that stops holding once the tunnel carried its first bytes): the
/// refused write is the gate's cut, recorded so with the census's cause,
/// not a failed side of the tunnel; nothing more reaches the server.
#[test]
fn a_close_at_a_raw_tunnel_s_write_records_the_gate_s_cut() {
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::script(vec![Step::ReadToEnd]));
    let broken = Arc::new(AtomicBool::new(false));
    let gate = SandboxGate::new();
    gate.open();
    gate.set_census(Some(Arc::new(HoldsUntil(Arc::clone(&broken)))));
    let opts = Opts {
        sandbox: Some(gate),
        ..Opts::default()
    };
    let ran = go(86, &net, opts, true, move |cx, net| async move {
        let mut c = client(&net);
        c.write_all(CONNECT_PLAIN).await.expect("connect");
        let established = read_until(&mut c, b"\r\n\r\n").await;
        assert_eq!(established, ESTABLISHED, "{}", text(&established));
        c.write_all(RAW).await.expect("tunnel bytes");
        // The tunnel is open and its first bytes reached the server.
        for _ in 0..200 {
            let reached = net
                .handle(addr(ORIGIN))
                .connections()
                .first()
                .is_some_and(|conn| conn.far.received == RAW);
            if reached {
                break;
            }
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        broken.store(true, Ordering::SeqCst);
        c.write_all(b" more").await.expect("more tunnel bytes");
        read_all(&mut c).await
    })
    .output;
    assert_eq!(
        ran.out,
        b"",
        "bytes reached the browser: {}",
        text(&ran.out)
    );
    assert_eq!(ran.origin(0).received, RAW, "more bytes reached the server");
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(
        flow.error()
            .contains("browser-sandbox-unverified: a census reading did not hold"),
        "{flow:?}"
    );
}

// ---- bn-23vf (review cr-1btk0z): a cut's flow, all or nothing ---------------------------

/// A `CONNECT` the gate cuts at its `200` (a census that does not hold),
/// the store's queue with room for only `room` records from before the
/// `CONNECT` until `release` after it.
fn a_cut_connect_with_room(seed: u64, room: usize, release: Duration) -> Trace<Vec<u8>> {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    origin_ok(&net);
    let gate = SandboxGate::new();
    gate.open();
    gate.set_census(Some(Arc::new(NeverHolds)));
    let opts = Opts {
        sandbox: Some(gate),
        ..Opts::default()
    };
    go(seed, &net, opts, true, move |cx, net| async move {
        stall::hold_with_room(room);
        let mut c = client(&net);
        c.write_all(CONNECT_PLAIN).await.expect("connect");
        sleep(cx.now(), release).await;
        stall::release();
        read_all(&mut c).await
    })
    .output
}

/// bn-23vf (review cr-1btk0z): the store has no room from before the cut
/// `CONNECT`'s flow starts until 10 s after: within the cut's budget, so
/// the flow is recorded whole (its request, the tag and its end).
#[test]
fn a_cut_connect_whose_store_frees_within_the_cut_s_budget_is_recorded_whole() {
    let ran = a_cut_connect_with_room(91, 0, Duration::from_secs(10));
    assert_eq!(ran.out, b"", "bytes reached the browser");
    let flow = assert_connect_cut(&ran);
    assert_eq!(flow.method.as_deref(), Some("CONNECT"), "{flow:?}");
}

/// bn-23vf (review cr-1btk0z): the store has room for one record only
/// (the flow's start, were it sent alone) from before the cut `CONNECT`'s
/// flow starts until past the cut's budget. Nothing is recorded: never a
/// flow started alone and left `live`.
#[test]
fn a_cut_connect_with_room_for_only_its_start_records_nothing_rather_than_a_live_flow() {
    let ran = a_cut_connect_with_room(92, 1, Duration::from_secs(60));
    assert_eq!(ran.out, b"", "bytes reached the browser");
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    assert!(ran.flows.is_empty(), "{:?}", ran.flows);
}

// ---- bn-23vf (review cr-1btk0z): a cut at the names' recheck ----------------------------

/// An intercepted `CONNECT 192.0.2.10:443` whose SNI names another host, so
/// the names' recheck refuses it; a census stops holding right after the
/// server's session tickets after the client's handshake (with HTTP/1,
/// before its request goes). The client's view of the tunnel.
fn gate_closes_at_the_recheck(seed: u64, http2: bool) -> Trace<Vec<u8>> {
    let pki = Pki::new(100);
    let net = VirtualNet::new();
    tls_origin(&net, &pki, Variant::Valid);
    let mut config = pki.teapot.client_config().expect("client config");
    if http2 {
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    let gate = SandboxGate::new();
    gate.open();
    let census = Arc::new(HoldsFor::default());
    gate.set_census(Some(Arc::clone(&census) as Arc<dyn Census>));
    let opts = Opts {
        sandbox: Some(gate),
        http2,
        ..tls_opts(&pki)
    };
    go(seed, &net, opts, true, move |_cx, net| async move {
        let (established, tls) = connect_tls_as(&net, config, false, "other.example.test").await;
        assert_eq!(established, ESTABLISHED, "{}", text(&established));
        let mut tls = tls.expect("handshake with teapot's leaf");
        // The server's session tickets, written once it reads the
        // client's last handshake message, take these readings; the next
        // is the recheck's (a change in them shows as the accept's cut).
        census.arm(TICKET_READINGS);
        if !http2 {
            let _ = tls.send(INNER_GET).await;
        }
        tls.read_until(b"\r\n\r\n").await
    })
    .output
}

/// The census readings the intercepting server's TLS 1.3 session tickets
/// take after the client's handshake ends.
const TICKET_READINGS: usize = 3;

/// A census that, once armed, holds for `n` more readings only.
#[derive(Default)]
struct HoldsFor {
    armed: AtomicBool,
    left: std::sync::atomic::AtomicUsize,
}

impl HoldsFor {
    fn arm(&self, n: usize) {
        self.left.store(n, Ordering::SeqCst);
        self.armed.store(true, Ordering::SeqCst);
    }
}

impl Census for HoldsFor {
    fn holds(&self, _full: bool) -> bool {
        if !self.armed.load(Ordering::SeqCst) {
            return true;
        }
        self.left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }
}

/// The intercepted `CONNECT`'s only flow: the gate's cut after the client's
/// handshake, not the names' refusal; nothing reached the origin.
fn assert_recheck_cut(ran: &Trace<Vec<u8>>) {
    assert_eq!(
        ran.out,
        b"",
        "bytes reached the browser: {}",
        text(&ran.out)
    );
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(
        flow.error()
            .contains("after the client's TLS handshake for 192.0.2.10:443"),
        "{flow:?}"
    );
    assert!(
        flow.error()
            .contains("browser-sandbox-unverified: a census reading did not hold"),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): over HTTP/1, the names' recheck refuses the
/// intercepted `CONNECT` and its `403` is refused by the gate: the
/// `CONNECT` is the gate's cut, not the names' refusal.
#[test]
fn a_close_at_the_recheck_s_403_records_the_gate_s_cut() {
    assert_recheck_cut(&gate_closes_at_the_recheck(93, false));
}

/// bn-23vf (review cr-1btk0z): over HTTP/2 (no `403` is written), the
/// names' recheck refuses the intercepted `CONNECT` once the gate has
/// stopped allowing the task: the gate's cut, not the names' refusal.
#[test]
fn a_close_before_an_http2_recheck_refusal_records_the_gate_s_cut() {
    assert_recheck_cut(&gate_closes_at_the_recheck(94, true));
}

// ---- bn-23vf (review cr-1btk0z): a refusal waiting on capture when the gate closes --------

/// A `CONNECT` to teapot's own listener, refused (a loop) and answered; the
/// store's queue has room for `room` records from before the `CONNECT`; the
/// gate closes as the browser ends while the refusal's records wait, and
/// the queue frees 5 s later. What reached the client.
fn a_refusal_waiting_on_capture_as_the_gate_closes(seed: u64, room: usize) -> Trace<Vec<u8>> {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    go(seed, &net, opts, true, move |cx, net| async move {
        stall::hold_with_room(room);
        let mut c = client(&net);
        c.write_all(b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nhost: 127.0.0.1:8080\r\n\r\n")
            .await
            .expect("connect");
        sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        sleep(cx.now(), Duration::from_secs(5)).await;
        stall::release();
        read_all(&mut c).await
    })
    .output
}

/// bn-23vf (review cr-1btk0z): a refused `CONNECT`'s start waits for room;
/// the gate closes and the queue frees together, with no poll between.
/// The next poll sees both: the cut wins, never a record committed after
/// the close.
#[test]
fn a_close_and_room_seen_in_the_same_poll_record_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    let ran = go(97, &net, opts, true, move |cx, net| async move {
        stall::hold();
        let mut c = client(&net);
        c.write_all(b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nhost: 127.0.0.1:8080\r\n\r\n")
            .await
            .expect("connect");
        sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        stall::release();
        read_all(&mut c).await
    })
    .output;
    assert_refusal_cut(&ran);
}

/// The refusal's flow: the gate's cut with its cause, naming the refusal
/// it interrupted; not the refusal alone.
fn assert_refusal_cut(ran: &Trace<Vec<u8>>) {
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert_eq!(flow.tags, ["browser-sandbox-unverified"], "{flow:?}");
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
    assert!(
        flow.error()
            .contains("as the CONNECT was ending (refused ("),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): the store has no room from before the
/// refused `CONNECT`'s flow starts; the gate closes while its start waits.
/// The flow is recorded as the gate's cut.
#[test]
fn a_refusal_whose_start_waits_as_the_gate_closes_is_recorded_as_the_cut() {
    assert_refusal_cut(&a_refusal_waiting_on_capture_as_the_gate_closes(95, 0));
}

/// bn-23vf (review cr-1btk0z): the store has room for the refused
/// `CONNECT`'s start only; the gate closes while its request, tag and end
/// wait. The flow ends as the gate's cut.
#[test]
fn a_refusal_whose_end_waits_as_the_gate_closes_is_recorded_as_the_cut() {
    assert_refusal_cut(&a_refusal_waiting_on_capture_as_the_gate_closes(96, 1));
}

// ---- bn-23vf (review cr-1btk0z): a flow's end alone waiting on capture as the gate closes --

/// bn-23vf (review cr-1btk0z): a plain `GET` is answered whole; the store
/// has room for every record of its flow but its end, which waits; the
/// gate closes as the browser ends, and the store frees 5 s later. The
/// flow ends as the gate's cut, naming the ending it interrupted, never
/// `live` and never the ordinary end committed after the close.
#[test]
fn an_exchange_whose_end_alone_waits_as_the_gate_closes_ends_as_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    origin_ok(&net);
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    let ran = go(98, &net, opts, true, move |cx, net| async move {
        stall::hold_ends();
        let mut c = client(&net);
        c.write_all(GET).await.expect("request");
        sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        sleep(cx.now(), Duration::from_secs(5)).await;
        stall::release();
        read_all(&mut c).await
    })
    .output;
    assert_eq!(ran.origin(0).received, GET);
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert_eq!(flow.status, Some(200), "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
    assert!(
        flow.error().contains("may have reached the server"),
        "{flow:?}"
    );
    assert!(
        flow.error()
            .contains("as the exchange was ending (complete)"),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): a `CONNECT` refused (a loop to teapot's own
/// listener); the store has room for its start, request and tags but not
/// its end, which waits; the gate closes as the browser ends. The
/// `CONNECT` ends as the gate's cut, naming the refusal it interrupted.
#[test]
fn a_connect_whose_end_alone_waits_as_the_gate_closes_ends_as_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    let ran = go(99, &net, opts, true, move |cx, net| async move {
        stall::hold_ends();
        let mut c = client(&net);
        c.write_all(b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nhost: 127.0.0.1:8080\r\n\r\n")
            .await
            .expect("connect");
        sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        sleep(cx.now(), Duration::from_secs(5)).await;
        stall::release();
        read_all(&mut c).await
    })
    .output;
    assert!(ran.dials.is_empty(), "dialled: {:?}", ran.dials);
    let flow = ran.flow();
    assert_eq!(flow.state, "error", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
    assert!(
        flow.error()
            .contains("as the CONNECT was ending (refused ("),
        "{flow:?}"
    );
}

/// bn-23vf (review cr-1btk0z): a raw tunnel ends by itself (the origin
/// answers and closes); the store has room for every record of the
/// `CONNECT`'s flow but its end, which waits; the gate closes as the
/// browser ends, and the store frees 5 s later. The tunnel's flow ends as
/// the gate's cut, `interrupted` (the client's bytes went), never `live`
/// and never the ordinary end committed after the close.
#[test]
fn a_raw_tunnel_whose_end_alone_waits_as_the_gate_closes_ends_as_the_cut() {
    use teapot_engine::pipeline::capture::stall;
    let net = VirtualNet::new();
    net.peer(
        addr(ORIGIN),
        Peer::script(vec![
            Step::read_until("hello"),
            Step::write(b"bye"),
            Step::Shutdown,
        ]),
    );
    let gate = SandboxGate::new();
    gate.open();
    let opts = Opts {
        sandbox: Some(gate.clone()),
        ..Opts::default()
    };
    let ran = go(100, &net, opts, true, move |cx, net| async move {
        stall::hold_ends();
        let mut c = client(&net);
        c.write_all(CONNECT_PLAIN).await.expect("connect");
        let established = read_until(&mut c, b"\r\n\r\n").await;
        assert_eq!(established, ESTABLISHED, "{}", text(&established));
        c.write_all(RAW).await.expect("tunnel bytes");
        let answer = read_all(&mut c).await;
        assert_eq!(answer, b"bye", "{}", text(&answer));
        // The client's side ends too: the tunnel is over.
        drop(c);
        sleep(cx.now(), Duration::from_secs(1)).await;
        gate.close_for(&CloseCause::Ended);
        sleep(cx.now(), Duration::from_secs(5)).await;
        stall::release();
    })
    .output;
    assert_eq!(ran.origin(0).received, RAW);
    let flow = ran.flow();
    assert_eq!(flow.state, "interrupted", "{flow:?}");
    assert!(
        flow.tags.iter().any(|t| t == "browser-sandbox-unverified"),
        "{flow:?}"
    );
    assert!(flow.error().contains("the browser is ending"), "{flow:?}");
    assert!(
        flow.error()
            .contains("after the tunnel took 5 bytes from the client"),
        "{flow:?}"
    );
}
