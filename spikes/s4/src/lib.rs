//! Spike 4: spike 1's `handle_client` under asupersync 0.6.2's lab runtime, over virtual TCP,
//! with a virtual origin, fault injection and an HTTP-level trace. Throwaway code.
//!
//! Topology per scenario run (all inside one `LabRuntime`, one OS thread):
//!
//! ```text
//! client task c ──VirtualTcpStream::pair──> handler task (s1::handle_client)
//!                                              │ VirtualDialer::dial
//!                                              └──VirtualTcpStream::pair──> origin conn task
//! ```
//!
//! Every connection end is wrapped in [`wire::Wire`] (byte counters, reset, short I/O).

pub mod wire;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::lab::{LabConfig, LabRunReport, run_async_under_lab_with_config};
use asupersync::net::tcp::traits::TcpListenerApi;
use asupersync::net::tcp::{VirtualConnectionInjector, VirtualTcpListener, VirtualTcpStream};
use asupersync::runtime::{JoinError, TaskHandle, yield_now};
use asupersync::time::{sleep, timeout};
use asupersync::tls::{TlsAcceptor, TlsConnector};
use rustls::crypto::{CryptoProvider, ring};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use teapot_spike_s1::ca::{ConnResolver, Minter, SpikeCa};
use teapot_spike_s1::handler::{BoxError, Dialer, Ended, ProxyCtx, ProxyStats, handle_client};

use wire::{Chop, Wire, WireCtl};

pub const ORIGIN_HOST: &str = "origin.test";
pub const ORIGIN_ADDR: &str = "192.0.2.10:443";
const PROXY_ADDR: &str = "10.0.0.1:8080";

// ---------------------------------------------------------------------------------------
// Scenario description
// ---------------------------------------------------------------------------------------

/// What one run does. Everything here is data, so the same `Scenario` and seed must give
/// the same trace.
#[derive(Clone, Debug)]
pub struct Scenario {
    pub clients: usize,
    pub requests: usize,
    /// Virtual workers modelled by the lab scheduler (no threads are spawned).
    pub workers: usize,
    /// Short reads / partial writes on every connection end: at most this many bytes per
    /// poll. `None` = whole buffers.
    pub chop: Option<usize>,
    /// Path overrides: (client, request index, path).
    pub special: Vec<(usize, usize, String)>,
    /// Client gives up on a response after this much virtual time.
    pub client_timeout: Option<Duration>,
    /// After its own run, a client waits this long (virtual) for its handler task to end,
    /// then cancels it with `TaskHandle::abort`.
    pub handler_grace: Duration,
    /// Cancel a handler still running after the grace period. `false` leaves it parked,
    /// to see what the lab runtime does with a task that never ends.
    pub cancel_parked: bool,
    /// Write the CONNECT head in two writes split at this byte, with a yield between.
    pub connect_split: Option<usize>,
    /// Origin think time per request (virtual). Constant on purpose: the order in which
    /// equal-time responses complete is then decided by the lab scheduler, i.e. the seed.
    pub think: Duration,
    /// Body length for normal request `(c, i)`.
    pub body_len: fn(usize, usize) -> usize,
    /// Key algorithm for every certificate (both CAs, minted leaves, origin leaf).
    pub keys: KeyAlg,
}

/// ECDSA signatures are DER and vary in length with the random nonce, so TLS message
/// sizes (and therefore how many reads a handshake takes under short reads) vary from
/// run to run. Ed25519 signatures are a fixed 64 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    EcdsaP256,
    Ed25519,
}

impl KeyAlg {
    fn rcgen(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            KeyAlg::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            KeyAlg::Ed25519 => &rcgen::PKCS_ED25519,
        }
    }
}

fn default_len(c: usize, i: usize) -> usize {
    200 + 977 * c + 131 * i
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            clients: 4,
            requests: 5,
            workers: 1,
            chop: None,
            special: Vec::new(),
            client_timeout: None,
            handler_grace: Duration::from_secs(5),
            cancel_parked: true,
            connect_split: None,
            think: Duration::from_millis(1),
            body_len: default_len,
            keys: KeyAlg::Ed25519,
        }
    }
}

impl Scenario {
    fn path(&self, c: usize, i: usize) -> String {
        if let Some((_, _, p)) = self.special.iter().find(|(sc, si, _)| *sc == c && *si == i) {
            return p.clone();
        }
        format!("/r?c={c}&i={i}&len={}", (self.body_len)(c, i))
    }
}

// ---------------------------------------------------------------------------------------
// Trace
// ---------------------------------------------------------------------------------------

/// One request as the client saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReqRecord {
    pub client: usize,
    pub idx: usize,
    pub outcome: String,
    pub status: u16,
    pub body_len: usize,
    pub body_hash: u64,
    /// Position in global completion order (0-based).
    pub done_order: usize,
    /// Virtual time at completion, nanoseconds.
    pub vtime_ns: u64,
}

/// One upstream connection as the origin saw it (plaintext HTTP level).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamRecord {
    pub id: usize,
    pub host: String,
    pub port: u16,
    /// Requests the origin parsed on this connection.
    pub requests: u64,
    /// Plaintext request bytes the origin received.
    pub request_bytes: u64,
}

/// The HTTP-level trace compared for determinism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    pub requests: Vec<ReqRecord>,
    /// (client, handler task result, whether the harness had to cancel it).
    pub handlers: Vec<(usize, String, bool)>,
    pub upstreams: Vec<UpstreamRecord>,
    /// Virtual time when the root task finished.
    pub end_vtime_ns: u64,
}

impl Trace {
    /// Completion order as (client, idx) pairs: the interleaving.
    pub fn order(&self) -> Vec<(usize, usize)> {
        let mut r: Vec<_> = self.requests.iter().collect();
        r.sort_by_key(|x| x.done_order);
        r.iter().map(|x| (x.client, x.idx)).collect()
    }

    /// The trace with scheduling-dependent fields removed, sorted by (client, idx): what
    /// must not change under faults that only move split points.
    pub fn outcomes(&self) -> Vec<(usize, usize, String, u16, usize, u64)> {
        let mut v: Vec<_> = self
            .requests
            .iter()
            .map(|r| {
                (
                    r.client,
                    r.idx,
                    r.outcome.clone(),
                    r.status,
                    r.body_len,
                    r.body_hash,
                )
            })
            .collect();
        v.sort();
        v
    }
}

/// Ciphertext byte counts per upstream connection: (proxy end in, proxy end out, origin end
/// in, origin end out). Not part of `Trace`: TLS message sizes depend on OS randomness.
pub type WireBytes = Vec<(u64, u64, u64, u64)>;

pub struct RunOutput {
    pub trace: Trace,
    pub wire: WireBytes,
    /// Ciphertext bytes the clients' ends received / sent, per client.
    pub client_wire: Vec<(u64, u64)>,
    pub report: LabRunReport,
}

#[derive(Default)]
struct Recorder {
    requests: Mutex<Vec<ReqRecord>>,
    handlers: Mutex<Vec<(usize, String, bool)>>,
    client_wire: Mutex<Vec<(usize, Arc<WireCtl>)>>,
}

impl Recorder {
    #[allow(clippy::too_many_arguments)]
    fn req(&self, cx: &Cx, client: usize, idx: usize, outcome: &str, status: u16, body: &[u8]) {
        let mut v = self.requests.lock().unwrap();
        let done_order = v.len();
        v.push(ReqRecord {
            client,
            idx,
            outcome: outcome.to_string(),
            status,
            body_len: body.len(),
            body_hash: fnv1a(body),
            done_order,
            vtime_ns: cx.now().as_nanos(),
        });
    }
}

pub fn fnv1a(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &x in b {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

// ---------------------------------------------------------------------------------------
// Virtual network: dialer + origin
// ---------------------------------------------------------------------------------------

/// One upstream connection, as recorded by the virtual network (connection identity).
pub struct ConnInfo {
    pub id: usize,
    pub host: String,
    pub port: u16,
    /// The proxy's end of the wire. The origin sets `reset` on it to inject an RST.
    pub proxy_ctl: Arc<WireCtl>,
    pub origin_ctl: Arc<WireCtl>,
    pub app_requests: AtomicU64,
    pub app_bytes_in: AtomicU64,
}

pub struct Net {
    conns: Mutex<Vec<Arc<ConnInfo>>>,
    injector: VirtualConnectionInjector,
    chop: Option<usize>,
    seed: u64,
}

impl Net {
    fn by_port(&self, port: u16) -> Option<Arc<ConnInfo>> {
        self.conns
            .lock()
            .unwrap()
            .iter()
            .find(|c| 40_000 + c.id as u16 == port)
            .cloned()
    }
}

fn chop_for(seed: u64, max: Option<usize>, salt: u64) -> Option<Chop> {
    max.map(|m| Chop::new(seed ^ salt.wrapping_mul(0xA24B_AED4_963E_E407), m))
}

/// The `Dialer` spike 1 asked for: each dial makes a virtual pair, records the connection,
/// and hands the far end to the origin's virtual listener.
pub struct VirtualDialer {
    pub net: Arc<Net>,
}

impl Dialer for VirtualDialer {
    type Stream = Wire<VirtualTcpStream>;

    async fn dial(&self, host: &str, port: u16) -> io::Result<Self::Stream> {
        let net = &self.net;
        let info = {
            let mut conns = net.conns.lock().unwrap();
            let info = Arc::new(ConnInfo {
                id: conns.len(),
                host: host.to_string(),
                port,
                proxy_ctl: Arc::default(),
                origin_ctl: Arc::default(),
                app_requests: AtomicU64::new(0),
                app_bytes_in: AtomicU64::new(0),
            });
            conns.push(Arc::clone(&info));
            info
        };
        let local: SocketAddr = format!("10.0.0.1:{}", 40_000 + info.id).parse().unwrap();
        let (proxy_end, origin_end) = VirtualTcpStream::pair(local, ORIGIN_ADDR.parse().unwrap());
        net.injector.inject(origin_end, local);
        Ok(Wire::new(
            proxy_end,
            Arc::clone(&info.proxy_ctl),
            chop_for(net.seed, net.chop, 0x1000 + info.id as u64),
        ))
    }
}

fn query(path: &str, key: &str) -> Option<usize> {
    let q = path.split_once('?')?.1;
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| v.parse().ok())
}

fn body_bytes(path: &str, len: usize) -> Vec<u8> {
    let salt = fnv1a(path.as_bytes());
    (0..len)
        .map(|j| (salt as usize).wrapping_add(j * 31) as u8)
        .collect()
}

async fn origin_accept_loop(
    cx: Cx,
    listener: Arc<VirtualTcpListener>,
    net: Arc<Net>,
    acceptor: TlsAcceptor,
    think: Duration,
) {
    let mut conns: Vec<TaskHandle<()>> = Vec::new();
    loop {
        let Ok((stream, remote)) = listener.accept().await else {
            break; // listener closed by the root task
        };
        let info = net.by_port(remote.port()).expect("dialed connection");
        let stream = Wire::new(
            stream,
            Arc::clone(&info.origin_ctl),
            chop_for(net.seed, net.chop, 0x2000 + info.id as u64),
        );
        let acceptor = acceptor.clone();
        let h = cx
            .spawn(move |cx| async move { origin_conn(cx, stream, acceptor, info, think).await })
            .expect("spawn origin conn");
        conns.push(h);
    }
    for mut h in conns {
        let _ = h.join(&cx).await;
    }
}

/// Reads until EOF or error, sending nothing: a peer that has stopped sending.
async fn drain_silently<S: AsyncRead + Unpin>(s: &mut S) {
    let mut b = [0u8; 4096];
    while let Ok(n) = s.read(&mut b).await {
        if n == 0 {
            break;
        }
    }
}

async fn origin_conn(
    cx: Cx,
    stream: Wire<VirtualTcpStream>,
    acceptor: TlsAcceptor,
    info: Arc<ConnInfo>,
    think: Duration,
) {
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    let mut buf = Vec::new();
    loop {
        let Ok(Some(n)) = read_head(&mut tls, &mut buf, false).await else {
            return;
        };
        info.app_requests.fetch_add(1, Ordering::Relaxed);
        info.app_bytes_in.fetch_add(n as u64, Ordering::Relaxed);
        let path = {
            let mut h = [httparse::EMPTY_HEADER; 32];
            let mut r = httparse::Request::new(&mut h);
            r.parse(&buf[..n]).ok();
            r.path.unwrap_or("/").to_string()
        };
        buf.drain(..n);
        sleep(cx.now(), think).await;

        let len = query(&path, "len").unwrap_or(0);
        let body = body_bytes(&path, len);
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n");
        let after = query(&path, "after").unwrap_or(0).min(len);
        if path.starts_with("/r?") {
            let mut out = head.into_bytes();
            out.extend_from_slice(&body);
            if tls.write_all(&out).await.is_err() || tls.flush().await.is_err() {
                return;
            }
        } else if path.starts_with("/reset") {
            // Head and part of the body, give the proxy a moment to read it, then RST.
            let _ = tls.write_all(head.as_bytes()).await;
            let _ = tls.write_all(&body[..after]).await;
            let _ = tls.flush().await;
            sleep(cx.now(), Duration::from_millis(1)).await;
            info.proxy_ctl.reset.store(true, Ordering::Relaxed);
            return; // dropping our end wakes the proxy's pending read
        } else if path.starts_with("/close") {
            // Same, but an abrupt close (EOF without close_notify) instead of an RST.
            let _ = tls.write_all(head.as_bytes()).await;
            let _ = tls.write_all(&body[..after]).await;
            let _ = tls.flush().await;
            return;
        } else if path.starts_with("/stall-head") {
            drain_silently(&mut tls).await;
            return;
        } else if path.starts_with("/stall-body") {
            let _ = tls.write_all(head.as_bytes()).await;
            let _ = tls.write_all(&body[..after]).await;
            let _ = tls.flush().await;
            drain_silently(&mut tls).await;
            return;
        } else {
            let _ = tls
                .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")
                .await;
            let _ = tls.flush().await;
        }
    }
}

// ---------------------------------------------------------------------------------------
// HTTP helpers (client and origin)
// ---------------------------------------------------------------------------------------

/// Reads until a full request (`response == false`) or response head is buffered.
/// `Ok(None)` = clean EOF with nothing buffered.
async fn read_head<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    response: bool,
) -> io::Result<Option<usize>> {
    loop {
        if !buf.is_empty() {
            let mut h = [httparse::EMPTY_HEADER; 32];
            let st = if response {
                httparse::Response::new(&mut h).parse(buf)
            } else {
                httparse::Request::new(&mut h).parse(buf)
            };
            match st {
                Ok(httparse::Status::Complete(n)) => return Ok(Some(n)),
                Ok(httparse::Status::Partial) => {}
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        }
        let mut chunk = [0u8; 4096];
        let n = match s.read(&mut chunk).await {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && buf.is_empty() => 0,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Status and body of one response.
async fn read_response<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<(u16, Vec<u8>)> {
    let mut buf = Vec::new();
    let Some(n) = read_head(s, &mut buf, true).await? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "eof before response",
        ));
    };
    let (status, len) = {
        let mut h = [httparse::EMPTY_HEADER; 32];
        let mut r = httparse::Response::new(&mut h);
        r.parse(&buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let len = r
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-length"))
            .and_then(|h| std::str::from_utf8(h.value).ok()?.trim().parse().ok())
            .unwrap_or(0usize);
        (r.code.unwrap_or(0), len)
    };
    let mut body = buf.split_off(n);
    let mut chunk = [0u8; 4096];
    while body.len() < len {
        let k = s.read(&mut chunk).await?;
        if k == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in body"));
        }
        body.extend_from_slice(&chunk[..k]);
    }
    Ok((status, body))
}

fn classify(e: &io::Error) -> String {
    format!("err:{:?}", e.kind())
}

fn classify_handler(r: &Result<Result<Ended, BoxError>, JoinError>) -> String {
    match r {
        Ok(Ok(e)) => format!("{e:?}"),
        Ok(Err(e)) => format!("Err({e})"),
        Err(JoinError::Cancelled(_)) => "JoinError::Cancelled".into(),
        Err(e) => format!("JoinError({e})"),
    }
}

// ---------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------

async fn run_client<S: AsyncRead + AsyncWrite + Unpin>(
    cx: &Cx,
    c: usize,
    sc: &Scenario,
    mut stream: S,
    connector: TlsConnector,
    rec: &Recorder,
) {
    let connect = format!("CONNECT {ORIGIN_HOST}:443 HTTP/1.1\r\nHost: {ORIGIN_HOST}:443\r\n\r\n");
    let res = async {
        match sc.connect_split {
            Some(p) if p < connect.len() => {
                stream.write_all(&connect.as_bytes()[..p]).await?;
                stream.flush().await?;
                yield_now().await;
                stream.write_all(&connect.as_bytes()[p..]).await?;
            }
            _ => stream.write_all(connect.as_bytes()).await?,
        }
        stream.flush().await?;
        let mut buf = Vec::new();
        let n = read_head(&mut stream, &mut buf, true)
            .await?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        if !buf[..n].starts_with(b"HTTP/1.1 200") || buf.len() != n {
            return Err(io::Error::other("bad CONNECT reply"));
        }
        Ok(())
    }
    .await;
    if let Err(e) = res {
        rec.req(cx, c, 0, &format!("connect-{}", classify(&e)), 0, &[]);
        return;
    }
    let mut tls = match connector.connect(ORIGIN_HOST, stream).await {
        Ok(t) => t,
        Err(e) => {
            rec.req(cx, c, 0, &format!("tls-err:{e}"), 0, &[]);
            return;
        }
    };
    for i in 0..sc.requests {
        let path = sc.path(c, i);
        // A path starting with "RAW " is sent verbatim (for malformed or refused requests).
        let req = match path.strip_prefix("RAW ") {
            Some(raw) => raw.to_string(),
            None => format!("GET {path} HTTP/1.1\r\nHost: {ORIGIN_HOST}\r\n\r\n"),
        };
        if let Err(e) = async {
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await
        }
        .await
        {
            rec.req(cx, c, i, &format!("send-{}", classify(&e)), 0, &[]);
            return;
        }
        let got = match sc.client_timeout {
            Some(t) => match timeout(cx.now(), t, read_response(&mut tls)).await {
                Ok(r) => r,
                Err(_) => {
                    rec.req(cx, c, i, "timeout", 0, &[]);
                    return; // drop the connection
                }
            },
            None => read_response(&mut tls).await,
        };
        match got {
            Ok((status, body)) => rec.req(cx, c, i, "ok", status, &body),
            Err(e) => {
                rec.req(cx, c, i, &classify(&e), 0, &[]);
                return;
            }
        }
    }
    let _ = tls.shutdown().await; // close_notify
}

// ---------------------------------------------------------------------------------------
// One scenario run
// ---------------------------------------------------------------------------------------

struct Pki {
    proxy_server: ServerConfig,
    minter: Arc<Minter>,
    upstream: TlsConnector,
    client: TlsConnector,
    origin: TlsAcceptor,
}

fn pki(keys: KeyAlg) -> Pki {
    let provider: Arc<CryptoProvider> = Arc::new(ring::default_provider());
    let alpn = vec![b"http/1.1".to_vec()];

    // Proxy's interception CA (spike 1 code, unchanged).
    let minter = Arc::new(Minter::new(
        SpikeCa::generate_with_alg("spike-4 proxy CA", keys.rcgen()).unwrap(),
        Arc::clone(&provider),
        true,
    ));
    let mut proxy_server = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ConnResolver {
            minter: Arc::clone(&minter),
            fallback_name: "localhost".into(),
        }));
    proxy_server.alpn_protocols = alpn.clone();

    // Origin: its own CA and leaf.
    let origin_ca = SpikeCa::generate_with_alg("spike-4 origin CA", keys.rcgen()).unwrap();
    let (chain, key) = origin_ca.mint(ORIGIN_HOST).unwrap();
    let mut origin_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    origin_cfg.alpn_protocols = alpn.clone();

    let client_cfg = |root: &rustls::pki_types::CertificateDer<'static>| {
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let mut c = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = alpn.clone();
        c
    };
    Pki {
        upstream: TlsConnector::new(client_cfg(origin_ca.cert_der())),
        client: TlsConnector::new(client_cfg(minter.ca().cert_der())),
        origin: TlsAcceptor::new(origin_cfg),
        proxy_server,
        minter,
    }
}

pub fn lab_config(seed: u64, workers: usize) -> LabConfig {
    let mut cfg = LabConfig::new(seed)
        .worker_count(workers)
        .max_steps(200_000);
    // Jump virtual time to the next timer whenever nothing can run before it.
    cfg.auto_advance_time = true;
    cfg
}

/// Run `sc` under a fresh `LabRuntime` seeded with `seed`.
pub fn run_scenario(seed: u64, sc: &Scenario) -> RunOutput {
    let sc = Arc::new(sc.clone());
    let rec = Arc::new(Recorder::default());
    let net_slot: Arc<Mutex<Option<Arc<Net>>>> = Arc::default();

    let (end_vtime_ns, report) = {
        let sc = Arc::clone(&sc);
        let rec = Arc::clone(&rec);
        let net_slot = Arc::clone(&net_slot);
        run_async_under_lab_with_config(lab_config(seed, sc.workers), move |cx| async move {
            let pki = pki(sc.keys);
            let listener = Arc::new(VirtualTcpListener::new(ORIGIN_ADDR.parse().unwrap()));
            let net = Arc::new(Net {
                conns: Mutex::default(),
                injector: listener.injector(),
                chop: sc.chop,
                seed,
            });
            *net_slot.lock().unwrap() = Some(Arc::clone(&net));
            let ctx = Arc::new(ProxyCtx {
                minter: pki.minter,
                base_server_config: pki.proxy_server,
                connector: pki.upstream,
                dialer: VirtualDialer {
                    net: Arc::clone(&net),
                },
                stats: Arc::new(ProxyStats::default()),
                admin: None,
            });
            let mut origin = {
                let (l, net, acc, think) = (
                    Arc::clone(&listener),
                    Arc::clone(&net),
                    pki.origin,
                    sc.think,
                );
                cx.spawn(move |cx| origin_accept_loop(cx, l, net, acc, think))
                    .expect("spawn origin")
            };

            let mut clients = Vec::new();
            for c in 0..sc.clients {
                let (sc, rec, ctx, connector) = (
                    Arc::clone(&sc),
                    Arc::clone(&rec),
                    Arc::clone(&ctx),
                    pki.client.clone(),
                );
                let h = cx
                    .spawn(move |cx| async move {
                        client_and_handler(cx, c, sc, rec, ctx, connector).await
                    })
                    .expect("spawn client");
                clients.push(h);
            }
            for mut h in clients {
                h.join(&cx).await.expect("client task");
            }
            listener.close();
            origin.join(&cx).await.expect("origin task");
            cx.now().as_nanos()
        })
    };

    // `run_async_under_lab_with_config` applies ASUPERSYNC_LAB_TEST_SEED / ASUPERSYNC_WORKERS
    // from the environment to every run; a 100-seed loop would then test one seed.
    assert_eq!(
        report.seed, seed,
        "lab seed overridden from the environment"
    );
    let net = net_slot.lock().unwrap().take().expect("net");
    let conns = net.conns.lock().unwrap();
    let upstreams = conns
        .iter()
        .map(|c| UpstreamRecord {
            id: c.id,
            host: c.host.clone(),
            port: c.port,
            requests: c.app_requests.load(Ordering::Relaxed),
            request_bytes: c.app_bytes_in.load(Ordering::Relaxed),
        })
        .collect();
    let wire = conns
        .iter()
        .map(|c| {
            (
                c.proxy_ctl.bytes_in(),
                c.proxy_ctl.bytes_out(),
                c.origin_ctl.bytes_in(),
                c.origin_ctl.bytes_out(),
            )
        })
        .collect();
    let mut client_wire: Vec<_> = rec
        .client_wire
        .lock()
        .unwrap()
        .iter()
        .map(|(c, w)| (*c, w.bytes_in(), w.bytes_out()))
        .collect();
    client_wire.sort();
    let mut handlers = rec.handlers.lock().unwrap().clone();
    handlers.sort();
    RunOutput {
        trace: Trace {
            requests: rec.requests.lock().unwrap().clone(),
            handlers,
            upstreams,
            end_vtime_ns,
        },
        wire,
        client_wire: client_wire.into_iter().map(|(_, i, o)| (i, o)).collect(),
        report,
    }
}

/// One client connection: make the virtual pair, spawn spike 1's handler on the proxy end,
/// drive the client end, then make sure the handler task ends (cancel it if it does not).
async fn client_and_handler(
    cx: Cx,
    c: usize,
    sc: Arc<Scenario>,
    rec: Arc<Recorder>,
    ctx: Arc<ProxyCtx<VirtualDialer>>,
    connector: TlsConnector,
) {
    let client_addr: SocketAddr = format!("10.9.0.{}:5{c:04}", c + 1).parse().unwrap();
    let (client_end, proxy_end) = VirtualTcpStream::pair(client_addr, PROXY_ADDR.parse().unwrap());
    let seed = 0x5EED ^ c as u64;
    let proxy_end = Wire::new(
        proxy_end,
        Arc::default(),
        chop_for(seed, sc.chop, 0x3000 + c as u64),
    );
    let client_ctl: Arc<WireCtl> = Arc::default();
    rec.client_wire
        .lock()
        .unwrap()
        .push((c, Arc::clone(&client_ctl)));
    let client_end = Wire::new(
        client_end,
        client_ctl,
        chop_for(seed, sc.chop, 0x4000 + c as u64),
    );

    let mut handler = cx
        .spawn(move |cx| async move { handle_client(&cx, proxy_end, ctx).await })
        .expect("spawn handler");

    run_client(&cx, c, &sc, client_end, connector, &rec).await;

    // Grace period in virtual time, polled every 100 ms.
    let step = Duration::from_millis(100);
    let mut waited = Duration::ZERO;
    while !handler.is_finished() && waited < sc.handler_grace {
        sleep(cx.now(), step).await;
        waited += step;
    }
    let cancelled = !handler.is_finished();
    if cancelled {
        if !sc.cancel_parked {
            rec.handlers
                .lock()
                .unwrap()
                .push((c, "parked".into(), false));
            std::mem::forget(handler); // leave it running and do not join
            return;
        }
        handler.abort();
    }
    let r = handler.join(&cx).await;
    rec.handlers
        .lock()
        .unwrap()
        .push((c, classify_handler(&r), cancelled));
}
