//! bn-1n10: HTTP/2 and WebSocket scope and lease boundaries.

use asupersync::http::h2::Header;
use asupersync::tls::TlsStream;
use teapot_engine::gate::watch::Recheck;
use teapot_engine::h2::driver::{
    AllowAll, DeadlineKind, Driver, Event, Limits, NoopRecorder, StreamEnd,
};
use teapot_engine::stop::StopReason;
use teapot_engine::tls::intercept::HTTP_2;

use super::{
    APP, APP_IP, Ctl, ESTABLISHED, HEADER_TIMEOUT, JobLimits, LabClock, NetStream, REDIR, THIRD,
    TlsConnector, connect, default_scope, exchange, json, pass_text, refused_code, run, scope,
    sock,
};
use asupersync::io::{AsyncReadExt, AsyncWriteExt};

type BrowserH2 = Driver<TlsStream<NetStream>>;

async fn browser_h2(ctl: &Ctl) -> BrowserH2 {
    let mut socket = ctl.job_client();
    socket
        .write_all(connect(&format!("{APP}:443")).as_bytes())
        .await
        .expect("CONNECT");
    let mut established = [0; ESTABLISHED.len()];
    socket
        .read_exact(&mut established)
        .await
        .expect("CONNECT reply");
    assert_eq!(&established, ESTABLISHED);
    let mut tls = ctl.client_tls.clone();
    tls.alpn_protocols = vec![HTTP_2.to_vec()];
    let client = TlsConnector::new(tls)
        .connect(APP, socket)
        .await
        .expect("TLS");
    assert_eq!(client.alpn_protocol(), Some(HTTP_2));
    let mut h2 = Driver::client(
        client,
        Limits::default(),
        LabClock::default().shared(),
        NoopRecorder,
        AllowAll,
    );
    h2.handshake().await.expect("HTTP/2 SETTINGS");
    h2
}

fn request_fields(authority: &str, path: &str) -> Vec<Header> {
    vec![
        Header::new(":method", "GET"),
        Header::new(":scheme", "https"),
        Header::new(":authority", authority),
        Header::new(":path", path),
    ]
}

async fn request(h2: &mut BrowserH2, headers: Vec<Header>) -> (Option<u16>, bool) {
    let Ok(id) = h2.open_stream(headers, true).await else {
        return (None, false);
    };
    let mut status = None;
    loop {
        match h2
            .next_event_before(Some((HEADER_TIMEOUT, DeadlineKind::Body)))
            .await
            .expect("HTTP/2 event")
        {
            Some(Event::Head {
                stream_id, headers, ..
            }) if stream_id == id => {
                status = headers.iter().find_map(|header| {
                    if header.name == ":status" {
                        header.value.parse().ok()
                    } else {
                        None
                    }
                });
            }
            Some(Event::End { stream_id, outcome }) if stream_id == id => {
                return (status, outcome == StreamEnd::Complete);
            }
            Some(Event::ConnectionEnd(_)) | None => return (status, false),
            _ => {}
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum PolicyChange {
    Scope,
    Pass,
    Revoked,
    Stop,
}

fn verify_policy_change(change: PolicyChange) {
    let ran = run(
        60,
        default_scope(),
        JobLimits::default(),
        move |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let mut browser = browser_h2(&ctl).await;
            assert_eq!(
                request(&mut browser, request_fields(APP, "/before")).await,
                (Some(200), true)
            );

            let peer = ctl.net.handle(sock(APP_IP, 443));
            let received = peer.bytes_received();
            assert!(received > 0);
            match change {
                PolicyChange::Scope => {
                    ctl.ctx.gate.scope().replace(scope(&[REDIR]));
                }
                PolicyChange::Pass => {
                    let before = format!("names = [\"{APP}\"]");
                    let narrowing =
                        pass_text().replace(&before, "names = [\"withdrawn.example.test\"]");
                    assert_ne!(narrowing, pass_text());
                    std::fs::write(&ctl.pass, narrowing).expect("narrow pass");
                    assert!(matches!(ctl.ctx.gate.recheck(), Recheck::Applied { .. }));
                    assert!(
                        ctl.stop.latched().is_none(),
                        "narrowing must not stop the engine"
                    );
                }
                PolicyChange::Revoked => {
                    let revoked = pass_text().replace("revoked = false", "revoked = true");
                    std::fs::write(&ctl.pass, revoked).expect("revoke pass");
                    assert!(matches!(ctl.ctx.gate.recheck(), Recheck::Stopped(_)));
                    assert!(ctl.stop.sync().is_some(), "engine observed revocation");
                }
                PolicyChange::Stop => {
                    ctl.stop.stop(StopReason::Operator, "containment test");
                }
            }
            let blocked = request(&mut browser, request_fields(APP, "/after")).await;
            match change {
                PolicyChange::Scope | PolicyChange::Pass => {
                    assert_eq!(blocked, (Some(403), true), "{change:?}");
                }
                PolicyChange::Revoked | PolicyChange::Stop => {
                    assert!(
                        blocked.0 == Some(403) || !blocked.1,
                        "{change:?}: {blocked:?}"
                    );
                }
            }
            drop(browser);
            let _ = job.finish(json!({}));
            listener.closed(&cx).await;
            received
        },
    );
    let peer = ran.net.handle(sock(APP_IP, 443));
    assert_eq!(peer.requests().len(), 1, "{change:?}");
    assert_eq!(peer.bytes_received(), ran.out, "{change:?}");
}

#[test]
fn a_job_h2_stream_is_refused_after_scope_removal() {
    verify_policy_change(PolicyChange::Scope);
}

#[test]
fn a_job_h2_stream_is_refused_after_live_pass_narrowing() {
    verify_policy_change(PolicyChange::Pass);
}

#[test]
fn a_job_h2_listener_sends_no_more_bytes_after_revocation() {
    verify_policy_change(PolicyChange::Revoked);
}

#[test]
fn a_job_h2_listener_sends_no_more_bytes_after_operator_stop() {
    verify_policy_change(PolicyChange::Stop);
}

#[test]
fn a_job_h2_stream_with_inconsistent_wire_names_reaches_no_peer() {
    let ran = run(
        62,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let mut browser = browser_h2(&ctl).await;
            let wrong_authority = request_fields(THIRD, "/other-authority");
            assert_eq!(request(&mut browser, wrong_authority).await, (None, false));

            let mut wrong_host = request_fields(APP, "/other-host");
            wrong_host.push(Header::new("host", THIRD));
            assert_eq!(request(&mut browser, wrong_host).await, (None, false));
            ctl.net.assert_no_peer_reached();

            let allowed = request_fields(APP, "/allowed");
            assert_eq!(request(&mut browser, allowed).await, (Some(200), true));
            drop(browser);
            let _ = job.finish(json!({}));
            listener.closed(&cx).await;
        },
    );
    assert_eq!(ran.net.handle(sock(APP_IP, 443)).requests().len(), 1);
}

#[test]
fn a_job_websocket_upgrade_off_scope_reaches_no_peer() {
    let ran = run(
        61,
        default_scope(),
        JobLimits::default(),
        |cx, ctl| async move {
            let (job, listener) = ctl.start(&cx, 50, None).await;
            let request = format!(
                "GET http://{THIRD}/socket HTTP/1.1\r\nHost: {THIRD}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            let reply = exchange(ctl.job_client(), request).await;
            let _ = job.finish(json!({}));
            listener.closed(&cx).await;
            reply
        },
    );
    assert_eq!(refused_code(&ran.out).as_deref(), Some("out-of-scope"));
    ran.net.assert_no_peer_reached();
}

#[test]
fn every_http2_and_websocket_sending_command_has_a_peer_case() {
    // Generic originated senders are also pinned by the M5 registry test.
    // Here we track explicit HTTP/2 commands and all WebSocket commands,
    // including the live relay controls that don't declare generic .sends().
    const PEER_CASES: &[(&str, &str, &str)] = &[
        (
            "flows.replay",
            "teapot-engine/tests/lab/h2_replay.rs",
            "recorded_h2_defaults_to_h2_and_http1_override_reaches_the_peer_and_store",
        ),
        (
            "requests.send",
            "teapot-engine/tests/lab/h2_replay.rs",
            "recorded_h2_defaults_to_h2_and_http1_override_reaches_the_peer_and_store",
        ),
        (
            "flows.race",
            "teapot-engine/tests/lab/m6_race_containment.rs",
            "h2_race_refuses_removed_scope_and_one_missing_pass_unit_before_connecting",
        ),
        (
            "flows.ws.send",
            "teapot/tests/cli/m6_websocket.rs",
            "an_off_pass_websocket_peer_receives_only_the_original_on_proxy_stop",
        ),
        (
            "intercept.ws.edit",
            "teapot/tests/cli/m6_websocket.rs",
            "an_off_pass_websocket_peer_receives_only_the_original_on_proxy_stop",
        ),
        (
            "intercept.ws.forward",
            "teapot-engine/tests/lab/m6_ws_intercept.rs",
            "scope_refusal_keeps_the_original_held_until_explicit_forward",
        ),
    ];
    const NO_SEND: &[&str] = &[
        "flows.ws.list",
        "flows.ws.show",
        "intercept.ws.drop",
        "intercept.ws.queue.list",
        "intercept.ws.queue.show",
        "intercept.ws.rules.add",
        "intercept.ws.rules.list",
        "intercept.ws.rules.remove",
    ];

    let commands = teapot_api::commands::all().expect("registry");
    let registered: std::collections::BTreeSet<_> = commands
        .iter()
        .filter(|command| {
            command.name().contains(".ws.")
                || command.spec().sends && command.spec().args.iter().any(|arg| arg.name == "http2")
        })
        .map(teapot_api::registry::CommandInfo::name)
        .collect();
    let covered: std::collections::BTreeSet<_> = PEER_CASES
        .iter()
        .map(|(name, _, _)| *name)
        .chain(NO_SEND.iter().copied())
        .collect();
    assert_eq!(
        registered, covered,
        "update M6 command containment coverage"
    );

    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for (command, file, test) in PEER_CASES {
        let text = std::fs::read_to_string(crates.join(file))
            .unwrap_or_else(|error| panic!("{command}: {file}: {error}"));
        assert!(
            text.contains(&format!("fn {test}(")),
            "{command}: missing peer case {test}"
        );
    }
}
