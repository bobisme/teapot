//! Loopback TLS origin for the load test. Plain std threads + rustls (thread per
//! connection), deliberately not asupersync, so the runtime under test is only in the proxy.
//!
//! origin --listen 127.0.0.1:9443 --listen [::1]:9443 --ca-out origin-ca.pem --body 1024
//!   (`--listen` repeats; both loopback families so `localhost` works whichever is tried
//!   first. Loopback only: never bind a wildcard address.)
//!
//! `--name NAME` (spike 5, repeatable) adds a DNS name to the leaf besides `localhost`.
//!
//! GET /anything      -> 200, `--body` bytes (or ?size=N)
//! GET /hang          -> never answers; the thread waits for the peer to close
//! GET /__origin_stats -> {"open":N,"total":N,"hang_open":N}

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

static OPEN: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);
static HANG_OPEN: AtomicU64 = AtomicU64::new(0);

fn main() {
    let mut listen: Vec<String> = Vec::new();
    let mut ca_out = "origin-ca.pem".to_string();
    let mut body_len = 1024usize;
    let mut names = vec!["localhost".to_string()];
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().expect("value");
        match k.as_str() {
            "--listen" => listen.push(v),
            "--ca-out" => ca_out = v,
            "--body" => body_len = v.parse().unwrap(),
            "--name" => names.push(v),
            o => panic!("unknown {o}"),
        }
    }
    if listen.is_empty() {
        listen.push("127.0.0.1:9443".into());
    }

    // Origin CA (must be CA:TRUE: asupersync's connector builder refuses non-CA roots).
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "spike-1 origin CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    std::fs::write(&ca_out, ca_cert.pem()).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate().unwrap();
    let mut lp = CertificateParams::new(names).unwrap();
    lp.subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    lp.subject_alt_names
        .push(SanType::IpAddress("::1".parse().unwrap()));
    lp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    lp.is_ca = IsCa::ExplicitNoCa;
    let leaf = lp.signed_by(&leaf_key, &issuer).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);

    let body: Arc<Vec<u8>> = Arc::new(vec![b'x'; body_len]);
    let mut acceptors = Vec::new();
    for addr in listen {
        let listener = TcpListener::bind(&addr).unwrap();
        eprintln!("origin listening on {}", listener.local_addr().unwrap());
        let cfg = Arc::clone(&cfg);
        let body = Arc::clone(&body);
        acceptors.push(std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(s) = s else { continue };
                let cfg = Arc::clone(&cfg);
                let body = Arc::clone(&body);
                std::thread::spawn(move || {
                    OPEN.fetch_add(1, Ordering::Relaxed);
                    TOTAL.fetch_add(1, Ordering::Relaxed);
                    let _ = serve(s, cfg, &body);
                    OPEN.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }));
    }
    for a in acceptors {
        let _ = a.join();
    }
}

fn serve(s: TcpStream, cfg: Arc<ServerConfig>, body: &[u8]) -> std::io::Result<()> {
    s.set_nodelay(true)?;
    let conn = ServerConnection::new(cfg).map_err(std::io::Error::other)?;
    let mut tls = StreamOwned::new(conn, s);
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        // Read one request head (+ Content-Length body).
        let (head_len, path, cl, close) = loop {
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut headers);
            if let httparse::Status::Complete(n) = req.parse(&buf).map_err(std::io::Error::other)? {
                let mut cl = 0usize;
                let mut close = req.version == Some(0);
                for h in req.headers.iter() {
                    if h.name.eq_ignore_ascii_case("content-length") {
                        cl = std::str::from_utf8(h.value).unwrap().trim().parse().unwrap();
                    }
                    if h.name.eq_ignore_ascii_case("connection")
                        && h.value.eq_ignore_ascii_case(b"close")
                    {
                        close = true;
                    }
                }
                break (n, req.path.unwrap_or("/").to_string(), cl, close);
            }
            let n = tls.read(&mut chunk)?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        while buf.len() < head_len + cl {
            let n = tls.read(&mut chunk)?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf.drain(..head_len + cl);

        if path.starts_with("/hang") {
            HANG_OPEN.fetch_add(1, Ordering::Relaxed);
            // Wait for the proxy to close the upstream connection.
            let r = loop {
                match tls.sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break Ok(()),
                    Ok(_) => {}
                }
            };
            HANG_OPEN.fetch_sub(1, Ordering::Relaxed);
            return r;
        }
        let owned;
        let payload: &[u8] = if path.starts_with("/__origin_stats") {
            owned = format!(
                "{{\"open\":{},\"total\":{},\"hang_open\":{}}}",
                OPEN.load(Ordering::Relaxed),
                TOTAL.load(Ordering::Relaxed),
                HANG_OPEN.load(Ordering::Relaxed)
            )
            .into_bytes();
            &owned
        } else if let Some(sz) = path.split("size=").nth(1) {
            owned = vec![b'x'; sz.parse().unwrap_or(0)];
            &owned
        } else {
            body
        };
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n{}\r\n",
            payload.len(),
            if close { "connection: close\r\n" } else { "" }
        );
        let mut out = Vec::with_capacity(head.len() + payload.len());
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(payload);
        tls.write_all(&out)?;
        tls.flush()?;
        if close {
            tls.conn.send_close_notify();
            let _ = tls.flush();
            return Ok(());
        }
    }
}
