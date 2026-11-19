//! Cancellation probe: opens N intercepted connections that each send `GET /hang`, so the
//! proxy is parked waiting on the upstream response.
//!
//! probe --proxy 127.0.0.1:8080 --ca ca.pem --target localhost:9443 --n 50 --mode drop
//!   drop:  after 1 s close every client connection (client goes away mid-upstream).
//!   hold:  keep them open and report how many the proxy closes within --secs (used while
//!          the connection region is cancelled from the admin port).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

fn main() {
    let mut proxy = "127.0.0.1:8080".to_string();
    let mut ca = "ca.pem".to_string();
    let mut target = "localhost:9443".to_string();
    let mut n = 50usize;
    let mut mode = "drop".to_string();
    let mut secs = 15u64;
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().expect("value");
        match k.as_str() {
            "--proxy" => proxy = v,
            "--ca" => ca = v,
            "--target" => target = v,
            "--n" => n = v.parse().unwrap(),
            "--mode" => mode = v,
            "--secs" => secs = v.parse().unwrap(),
            o => panic!("unknown {o}"),
        }
    }
    let mut roots = RootCertStore::empty();
    let pem = std::fs::read(&ca).unwrap();
    for c in rustls::pki_types::pem::PemObject::pem_slice_iter(&pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);
    let host = target.rsplit_once(':').unwrap().0.to_string();

    let mut conns = Vec::new();
    for _ in 0..n {
        let mut s = TcpStream::connect(&proxy).unwrap();
        write!(s, "CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n\r\n").unwrap();
        let mut resp = [0u8; 256];
        let got = s.read(&mut resp).unwrap();
        assert!(resp[..got].starts_with(b"HTTP/1.1 200"), "CONNECT refused");
        let conn =
            ClientConnection::new(Arc::clone(&cfg), ServerName::try_from(host.clone()).unwrap())
                .unwrap();
        let mut tls = StreamOwned::new(conn, s);
        write!(tls, "GET /hang HTTP/1.1\r\nhost: {target}\r\n\r\n").unwrap();
        tls.flush().unwrap();
        conns.push(tls);
    }
    println!("opened {n} connections, each waiting on GET /hang");
    match mode.as_str() {
        "drop" => {
            std::thread::sleep(Duration::from_secs(1));
            for c in &mut conns {
                let _ = c.sock.shutdown(std::net::Shutdown::Both);
            }
            drop(conns);
            println!("closed all client connections");
        }
        "hold" => {
            let started = Instant::now();
            let handles: Vec<_> = conns
                .into_iter()
                .map(|mut c| {
                    std::thread::spawn(move || {
                        c.sock
                            .set_read_timeout(Some(Duration::from_secs(secs)))
                            .unwrap();
                        let mut b = [0u8; 1024];
                        loop {
                            match c.read(&mut b) {
                                Ok(0) => return Some(started.elapsed()),
                                Ok(_) => continue,
                                Err(e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    return None;
                                }
                                Err(_) => return Some(started.elapsed()),
                            }
                        }
                    })
                })
                .collect();
            let res: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let closed = res.iter().filter(|r| r.is_some()).count();
            println!("proxy closed {closed}/{n} client connections within {secs}s");
        }
        m => panic!("mode {m}"),
    }
}
