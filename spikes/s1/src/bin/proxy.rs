//! Spike-1 intercepting proxy on asupersync.
//!
//! proxy --listen 127.0.0.1:8080 --admin 127.0.0.1:8081 --workers 4 --ca-out ca.pem
//!       [--extra-root origin-ca.pem] [--pin localhost=127.0.0.1] [--no-cert-cache]
//!       [--no-platform-reactor] [--control /path/to/sock]
//!
//! `--control PATH` (spike 5): bind a Unix socket at PATH on a plain thread; each client
//! sends one line and gets back `pong pid=<pid> <line>`.
//!
//! Admin listener (plain HTTP): GET /stats, GET /cancel-conns (cancel the region that owns
//! every client connection task, wait for it to close, open a fresh one).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::cx::{ChildRegion, ChildRegionSpec};
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::observability::TaskInspectorConfig;
use asupersync::runtime::{RuntimeBuilder, RuntimeHandle};
use asupersync::tls::{Certificate, TlsConnector};
use asupersync::types::CancelReason;
use rustls::ServerConfig;
use rustls::crypto::ring;

use teapot_spike_s1::TcpDialer;
use teapot_spike_s1::ca::{Minter, SpikeCa};
use teapot_spike_s1::handler::{Ended, ProxyCtx, ProxyStats, handle_client};

struct Args {
    listen: String,
    admin: String,
    workers: usize,
    ca_out: Option<String>,
    extra_root: Option<String>,
    pins: HashMap<String, IpAddr>,
    cert_cache: bool,
    platform_reactor: bool,
    control: Option<String>,
}

fn parse_args() -> Args {
    let mut a = Args {
        listen: "127.0.0.1:8080".into(),
        admin: "127.0.0.1:8081".into(),
        workers: 4,
        ca_out: None,
        extra_root: None,
        pins: HashMap::new(),
        cert_cache: true,
        platform_reactor: true,
        control: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().expect("missing value");
        match k.as_str() {
            "--listen" => a.listen = v(),
            "--admin" => a.admin = v(),
            "--workers" => a.workers = v().parse().unwrap(),
            "--ca-out" => a.ca_out = Some(v()),
            "--extra-root" => a.extra_root = Some(v()),
            "--pin" => {
                let s = v();
                let (n, ip) = s.split_once('=').expect("--pin name=ip");
                a.pins.insert(n.to_ascii_lowercase(), ip.parse().unwrap());
            }
            "--no-cert-cache" => a.cert_cache = false,
            "--no-platform-reactor" => a.platform_reactor = false,
            "--control" => a.control = Some(v()),
            other => panic!("unknown argument {other}"),
        }
    }
    a
}

type ConnRegion = Arc<Mutex<Option<ChildRegion>>>;

fn main() {
    let args = parse_args();
    if let Some(path) = &args.control {
        start_control(path);
    }
    let provider = Arc::new(ring::default_provider());

    let ca = SpikeCa::generate("teapot spike-1 CA").expect("CA");
    if let Some(path) = &args.ca_out {
        std::fs::write(path, ca.cert_pem()).expect("write CA");
    }
    let minter = Arc::new(Minter::new(ca, Arc::clone(&provider), args.cert_cache));

    // Downstream: ALPN http/1.1 only (plan 1.3). The resolver is replaced per connection.
    let mut base = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(teapot_spike_s1::ca::ConnResolver {
            minter: Arc::clone(&minter),
            fallback_name: "localhost".into(),
        }));
    base.alpn_protocols = vec![b"http/1.1".to_vec()];

    // Upstream: system roots (+ the origin's CA in test mode), ALPN http/1.1.
    let mut cb = TlsConnector::builder()
        .with_native_roots()
        .expect("native roots")
        .alpn_protocols(vec![b"http/1.1".to_vec()]);
    if let Some(path) = &args.extra_root {
        for c in Certificate::from_pem_file(path).expect("extra root") {
            cb = cb.add_root_certificate(&c);
        }
    }
    let connector = cb.build().expect("connector");

    let rt = RuntimeBuilder::new()
        .worker_threads(args.workers)
        .enable_platform_reactor(args.platform_reactor)
        .build()
        .expect("runtime");

    // ---- Reactor check (pass mark 1): this is the line `teapot doctor` should reuse. ----
    let snap = rt.io_reactor_capability_snapshot();
    eprintln!(
        "reactor backend={} selection_fallback={:?}",
        snap.backend().as_str(),
        snap.selection_fallback()
    );

    let stats = Arc::new(ProxyStats::default());
    let handle = rt.handle();
    let stats_json = {
        let stats = Arc::clone(&stats);
        let minter = Arc::clone(&minter);
        let handle = handle.clone();
        let backend = snap.backend().as_str();
        move || stats_json(&stats, &minter, &handle, backend)
    };
    let stats_json: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(stats_json);
    let admin_fn = Arc::clone(&stats_json);
    let ctx = Arc::new(ProxyCtx {
        minter: Arc::clone(&minter),
        base_server_config: base,
        connector,
        dialer: TcpDialer { pins: args.pins },
        stats: Arc::clone(&stats),
        admin: Some(Box::new(move || admin_fn())),
    });

    let listen = args.listen.clone();
    let admin_addr = args.admin.clone();
    let result: std::io::Result<()> = rt.block_on(async move {
        let cx = Cx::current().expect("root Cx");
        let region: ConnRegion = Arc::new(Mutex::new(Some(
            cx.open_child_region(ChildRegionSpec::inherit())
                .await
                .map_err(std::io::Error::other)?,
        )));

        // Admin listener, in the root region.
        let admin = TcpListener::bind(admin_addr).await?;
        {
            let region = Arc::clone(&region);
            let stats_json = Arc::clone(&stats_json);
            let _ = cx.spawn(move |acx| async move {
                loop {
                    let Ok((s, _)) = admin.accept().await else { break };
                    let region = Arc::clone(&region);
                    let stats_json = Arc::clone(&stats_json);
                    let _ = acx.spawn(move |ccx| async move {
                        let _ = admin_conn(&ccx, s, region, stats_json).await;
                    });
                }
            });
        }

        let listener = TcpListener::bind(listen).await?;
        eprintln!("listening on {}", listener.local_addr()?);
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("accept: {e}");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let ctx = Arc::clone(&ctx);
            let conn_cx = region
                .lock()
                .unwrap()
                .as_ref()
                .map(|r| r.cx().clone())
                .expect("connection region");
            let spawned = conn_cx.spawn(move |ccx| async move {
                let stats = Arc::clone(&ctx.stats);
                match handle_client(&ccx, stream, ctx).await {
                    Ok(Ended::Clean | Ended::Admin | Ended::ClientGoneMidUpstream) => {}
                    Err(e) => {
                        stats.errors.fetch_add(1, Ordering::Relaxed);
                        if std::env::var_os("SPIKE_LOG_ERRORS").is_some() {
                            eprintln!("conn error: {e}");
                        }
                    }
                }
            });
            if let Err(e) = spawned {
                eprintln!("spawn: {e:?}");
            }
        }
    });
    if let Err(e) = result {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

async fn admin_conn(
    cx: &Cx,
    mut s: TcpStream,
    region: ConnRegion,
    stats_json: Arc<dyn Fn() -> String + Send + Sync>,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 4096];
    let n = s.read(&mut buf).await?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let body = if req.starts_with("GET /cancel-conns") {
        let old = region.lock().unwrap().take();
        let mut report = String::from("{}");
        if let Some(old) = old {
            let _ = old.cancel(CancelReason::user("admin cancel-conns"));
            let started = std::time::Instant::now();
            let r = old.close_within(Duration::from_secs(10)).await;
            report = format!(
                "{{\"close\":\"{:?}\",\"wall_ms\":{}}}",
                r.map(|r| (r.outcome, r.stragglers.len())),
                started.elapsed().as_millis()
            );
        }
        let fresh = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .map_err(std::io::Error::other)?;
        *region.lock().unwrap() = Some(fresh);
        report
    } else {
        stats_json()
    };
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(resp.as_bytes()).await?;
    s.flush().await
}

fn stats_json(
    stats: &ProxyStats,
    minter: &Minter,
    handle: &RuntimeHandle,
    backend: &str,
) -> String {
    let l = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    let tasks = handle
        .task_inspector(TaskInspectorConfig::default())
        .map(|ti| {
            let s = ti.summary();
            format!(
                "{{\"total\":{},\"created\":{},\"running\":{},\"cancelling\":{},\"completed\":{},\"regions_with_tasks\":{}}}",
                s.total_tasks, s.created, s.running, s.cancelling, s.completed, s.by_region.len()
            )
        })
        .unwrap_or_else(|| "null".into());
    let (rss, hwm) = teapot_spike_s1::rss_kib();
    format!(
        "{{\"reactor\":\"{backend}\",\"clients_open\":{},\"clients_total\":{},\"upstreams_open\":{},\"upstreams_total\":{},\"tls_accepted\":{},\"requests\":{},\"client_gone_mid_upstream\":{},\"handler_cancelled\":{},\"errors\":{},\"minted\":{},\"cert_cache_hits\":{},\"mint_avg_us\":{:.1},\"open_fds\":{},\"rss_kib\":{rss},\"peak_rss_kib\":{hwm},\"tasks\":{tasks}}}",
        l(&stats.clients_open),
        l(&stats.clients_total),
        l(&stats.upstreams_open),
        l(&stats.upstreams_total),
        l(&stats.tls_accepted),
        l(&stats.requests),
        l(&stats.client_gone_mid_upstream),
        l(&stats.handler_cancelled),
        l(&stats.errors),
        l(&minter.stats.minted),
        l(&minter.stats.cache_hits),
        {
            let m = l(&minter.stats.minted);
            if m == 0 { 0.0 } else { l(&minter.stats.mint_nanos) as f64 / m as f64 / 1000.0 }
        },
        teapot_spike_s1::open_fds(),
    )
}

/// Spike 5: a line-echo control socket on a plain thread.
fn start_control(path: &str) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).expect("bind control socket");
    eprintln!("control socket at {path}");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut line = String::new();
            let _ = BufReader::new(&conn).read_line(&mut line);
            eprintln!("control: got {:?}", line.trim_end());
            let _ = writeln!(conn, "pong pid={} {}", std::process::id(), line.trim_end());
        }
    });
}
