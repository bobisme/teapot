//! Health counters in a lab scenario (bn-1du): accepted connections, a
//! refusal over the cap, a header timeout, a failed upstream dial, each
//! counted exactly once, at the virtual times they happen.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::{VirtualTcpListener, VirtualTcpStream};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::engine::NoResolver;
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig, StatsSnapshot};
use teapot_engine::obs::counters::{CountersSnapshot, UpstreamCounts};
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;

const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST: &[u8] = b"GET /x HTTP/1.1\r\nhost: example.test\r\n\r\n";

fn proxy_addr() -> SocketAddr {
    "127.0.0.1:8080".parse().expect("addr")
}

/// Every upstream refuses.
struct Refusing;

impl Dial for Refusing {
    type Stream = VirtualTcpStream;

    fn dial<'a>(
        &'a self,
        _cx: &'a Cx,
        addr: SocketAddr,
        _timeout: Duration,
    ) -> impl std::future::Future<Output = Result<VirtualTcpStream, DialError>> + Send + 'a {
        std::future::ready(Err(DialError::Refused { addr }))
    }
}

async fn read_all(stream: &mut VirtualTcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return String::from_utf8_lossy(&got).into_owned(),
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

async fn read_reply(stream: &mut VirtualTcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    while !got.ends_with(b"does not relay requests yet\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

#[test]
fn accepts_refusals_timeouts_and_dials_are_counted_exactly() {
    Lab::new("obs counters").workers(2).run(3, |cx| async move {
        let listener = VirtualTcpListener::new(proxy_addr());
        let injector = listener.injector();
        let ctx = Arc::new(ConnContext::new(
            LabClock::default().shared(),
            Arc::new(NoResolver),
            Arc::new(Refusing),
            ConnSettings::new(HEADER_TIMEOUT, Duration::from_secs(7)),
        ));
        let counters = Arc::clone(&ctx.counters);
        let stats = Arc::new(ListenerStats::default());
        let shutdown = Arc::new(ShutdownController::new());
        let mut rx = shutdown.subscribe();
        let serve_stats = Arc::clone(&stats);
        let mut serve = cx
            .spawn(move |scx| async move {
                listener::serve(
                    &scx,
                    listener,
                    Arc::new(Dispatcher),
                    ctx,
                    ServeConfig {
                        max_connections: 2,
                        shutdown_grace: Duration::from_secs(3),
                        regions: RegionMode::Shared,
                    },
                    serve_stats,
                    async move { rx.wait().await },
                )
                .await
            })
            .expect("spawn serve");
        let mut port = 50_000;
        let mut connect = || {
            port += 1;
            let client = SocketAddr::new("127.0.0.1".parse().expect("ip"), port);
            let (near, far) = VirtualTcpStream::pair(client, proxy_addr());
            injector.inject(far, client);
            near
        };

        // Two served, a third over the cap.
        let mut held = [connect(), connect()];
        for stream in &mut held {
            stream.write_all(REQUEST).await.expect("write");
            assert!(read_reply(stream).await.starts_with("HTTP/1.1 501"));
        }
        let mut over = connect();
        assert!(read_all(&mut over).await.starts_with("HTTP/1.1 503"));
        assert_eq!(stats.snapshot().over_cap, 1);
        drop(held);
        sleep(cx.now(), Duration::from_millis(10)).await;

        // A silent client: closed at the header timeout.
        let mut silent = connect();
        let t0 = cx.now();
        assert_eq!(read_all(&mut silent).await, "");
        let waited = Duration::from_nanos(cx.now().as_nanos() - t0.as_nanos());
        assert!(waited >= HEADER_TIMEOUT && waited < HEADER_TIMEOUT + Duration::from_millis(100));

        // A forward whose dial is refused: 502, one dial, one failure.
        let mut forward = connect();
        forward
            .write_all(b"GET http://192.0.2.9/ HTTP/1.1\r\nhost: 192.0.2.9\r\n\r\n")
            .await
            .expect("write");
        assert!(read_all(&mut forward).await.starts_with("HTTP/1.1 502"));
        sleep(cx.now(), Duration::from_millis(10)).await;

        shutdown.shutdown();
        let report = serve.join(&cx).await.expect("serve task").expect("serve");
        assert!(report.quiescent);
        assert_eq!(
            stats.snapshot(),
            StatsSnapshot {
                accepted: 5,
                active: 0,
                over_cap: 1,
                accept_errors: 0,
                region_failures: 0,
                ended_clean: 2,
                ended_client_gone: 0,
                ended_timeout: 1,
                ended_cancelled: 0,
                ended_error: 1,
            }
        );
        assert_eq!(
            counters.snapshot(),
            CountersSnapshot {
                upstream: UpstreamCounts {
                    dials: 1,
                    dial_failures: 1,
                    open: 0,
                },
                ..CountersSnapshot::default()
            }
        );
    });
}
