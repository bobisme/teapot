//! bn-gg3q: every field the server gives about an interaction goes from the
//! server's row through `oob poll` into the project store, and out of
//! `oob show` and `oob poll`, as JSON and as text: the SNI, `no_request`,
//! `request_unmatched`, `source_verified`, the DNS question and the note.
//! `oob mint` gives every callback name the server has.
//!
//! The server runs in this process with `--domain oob.test`, `--https` (a
//! test certificate) and `--dns` on loopback, and a resolver that answers
//! nothing, so nothing leaves this machine. Targets send from 127.0.0.2.

use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_oob::cert::{Pin, pinned_client_config};
use time::OffsetDateTime;

use crate::exit_codes::{code, stderr, stdout};
use crate::oob_binding::{Project, Setup};
use teapot_test_support::sock::{Bounded, bounded_within};

const DOMAIN: &str = "oob.test";

/// A resolver that knows no name: the delegation check fails, and asks
/// nothing outside this process.
struct NoName;

impl teapot_oob::delegation::Resolve for NoName {
    fn ns(
        &self,
        _: &teapot_oob::dns::Name,
        _: Instant,
    ) -> teapot_oob::delegation::Lookup<Vec<teapot_oob::dns::Name>> {
        teapot_oob::delegation::Lookup::NoName
    }

    fn addrs(
        &self,
        _: &teapot_oob::dns::Name,
        _: Instant,
    ) -> teapot_oob::delegation::Lookup<Vec<std::net::IpAddr>> {
        teapot_oob::delegation::Lookup::NoName
    }
}

/// The server, its client secret and the pin of its HTTPS certificate.
struct Full {
    _dir: tempfile::TempDir,
    server: teapot_oob::server::Server,
    secret: String,
    tls: Pin,
}

impl Full {
    fn start() -> Self {
        use teapot_oob::server::{self, Config, DomainConfig, HttpsConfig, Limits};
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("oob");
        let secret = teapot_oob::store::Store::open(&data, true)
            .expect("store")
            .add_client("fields", OffsetDateTime::now_utc())
            .expect("client");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let cert = rcgen::CertificateParams::new(vec![format!("*.{DOMAIN}"), DOMAIN.to_owned()])
            .expect("params")
            .self_signed(&key)
            .expect("cert");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).expect("cert");
        std::fs::write(&key_path, key.serialize_pem()).expect("key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let domain = DomainConfig {
            dns: Some("127.0.0.1:0".parse().expect("addr")),
            ns: vec![format!("ns1.{DOMAIN}")],
            public_ip: vec!["127.0.0.1".parse().expect("ip")],
            https: Some(HttpsConfig {
                addr: "127.0.0.1:0".parse().expect("addr"),
                cert: cert_path,
                key: key_path,
            }),
            ..DomainConfig::new(DOMAIN)
        };
        let config = Config {
            data,
            http: "127.0.0.1:0".parse().expect("addr"),
            api: "127.0.0.1:0".parse().expect("addr"),
            public_http: None,
            limits: Limits::default(),
        };
        let server = server::start_with(&config, Some(&domain), Arc::new(NoName)).expect("start");
        Self {
            _dir: dir,
            server,
            secret: secret.expose_secret().to_owned(),
            tls: Pin::of(cert.der()),
        }
    }

    fn project(&self) -> Project {
        let pin = self.server.pin().to_string();
        Project::start_at(
            &format!("https://{}", self.server.api()),
            &Setup::plain(&pin, &self.secret, &[self.server.api().port()]),
        )
    }

    fn https(&self) -> SocketAddr {
        self.server.https().expect("https")
    }
}

/// A TCP connection from 127.0.0.2.
fn target_tcp(to: SocketAddr) -> Bounded<TcpStream> {
    let socket =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("socket");
    socket
        .bind(&"127.0.0.2:0".parse::<SocketAddr>().expect("addr").into())
        .expect("bind 127.0.0.2");
    socket.connect(&to.into()).expect("connect");
    let stream: TcpStream = socket.into();
    bounded_within(stream, Duration::from_secs(10))
}

/// Sends `request` on `stream` and reads until the server closes it.
fn exchange<S: std::io::Read + std::io::Write>(stream: &mut S, request: &[u8]) -> Vec<u8> {
    stream.write_all(request).expect("send");
    stream.flush().expect("flush");
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

/// One request over TLS with `sni`, the certificate pinned.
fn https_request(full: &Full, sni: &str, request: &[u8]) -> Vec<u8> {
    let config = Arc::new(pinned_client_config(full.tls).expect("config"));
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name");
    let conn = rustls::ClientConnection::new(config, name).expect("client");
    let mut tls = rustls::StreamOwned::new(conn, target_tcp(full.https()));
    exchange(&mut tls, request)
}

/// A handshake with `sni` that the client ends by refusing the
/// certificate, as a target does with one it does not trust: no request.
fn refused_handshake(full: &Full, sni: &str) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name");
    let mut conn = rustls::ClientConnection::new(config, name).expect("client");
    let mut sock = target_tcp(full.https());
    let err = loop {
        match conn.complete_io(&mut sock) {
            Ok(_) if !conn.is_handshaking() => panic!("the certificate was accepted"),
            Ok(_) => {}
            Err(e) => break e,
        }
    };
    assert!(err.to_string().contains("certificate"), "{err}");
}

/// One DNS question for `name`, type A, over UDP from 127.0.0.2.
fn udp_query(to: SocketAddr, name: &str) {
    let name = teapot_oob::dns::Name::host(name).expect("name");
    let socket = UdpSocket::bind("127.0.0.2:0").expect("bind 127.0.0.2");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    socket
        .send_to(&teapot_oob::dns::build_query(0xbeef, &name, 1), to)
        .expect("send");
    let mut buf = [0_u8; 1500];
    let (n, _) = socket.recv_from(&mut buf).expect("an answer");
    assert!(n > 12, "a DNS reply");
}

/// `oob mint`: the label, every callback name checked.
fn mint(project: &Project, full: &Full, purpose: &str) -> String {
    let (exit, minted, _) = project.json(&["oob", "mint", "--purpose", purpose]);
    assert_eq!(exit, 0, "{minted:#}");
    let label = minted["label"].as_str().expect("label").to_owned();
    let http = full.server.http();
    assert_eq!(
        minted["callback_http"],
        format!("http://{http}/{label}/"),
        "{minted:#}"
    );
    let host = minted["callback_host"].as_str().expect("callback_host");
    assert!(
        host.starts_with(&format!("http://{label}.{DOMAIN}")) && host.ends_with('/'),
        "{host}"
    );
    assert_eq!(
        minted["callback_https"],
        format!("https://{label}.{DOMAIN}:{}/", full.https().port()),
        "{minted:#}"
    );
    assert_eq!(minted["callback_dns"], format!("{label}.{DOMAIN}"));
    label
}

/// `oob poll` until it lists `n` interactions; their rows by label.
fn poll_until(project: &Project, n: usize) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (exit, polled, _) = project.json(&["oob", "poll"]);
        assert_eq!(exit, 0, "{polled:#}");
        let rows = polled["interactions"].as_array().expect("rows").clone();
        if rows.len() >= n {
            assert_eq!(rows.len(), n, "{polled:#}");
            return rows;
        }
        assert!(Instant::now() < deadline, "{n} rows never came: {polled:#}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn row<'a>(rows: &'a [Value], label: &str) -> &'a Value {
    let mine: Vec<&Value> = rows.iter().filter(|r| r["label"] == label).collect();
    assert_eq!(mine.len(), 1, "{label}: {rows:#?}");
    mine[0]
}

/// The new columns of one interaction in the project store, as JSON in the
/// replies' shape.
fn stored(project: &Project, id: &str) -> Value {
    let dir = teapot_store::project::ProjectDir::new(project.project());
    let conn = teapot_store::open::open_read(&dir).expect("open");
    conn.query_row(
        "SELECT sni, dns_name, dns_type, dns_type_name, dns_class, dns_transport, note, \
         no_request, request_unmatched, source_verified FROM oob_interactions WHERE id = ?1",
        [id],
        |r| {
            let dns = match r.get::<_, Option<String>>(1)? {
                Some(name) => serde_json::json!({
                    "name": name,
                    "qtype": r.get::<_, i64>(2)?,
                    "type_name": r.get::<_, String>(3)?,
                    "qclass": r.get::<_, i64>(4)?,
                    "transport": r.get::<_, String>(5)?,
                }),
                None => Value::Null,
            };
            Ok(serde_json::json!({
                "sni": r.get::<_, Option<String>>(0)?,
                "dns": dns,
                "note": r.get::<_, Option<String>>(6)?,
                "no_request": r.get::<_, bool>(7)?,
                "request_unmatched": r.get::<_, bool>(8)?,
                "source_verified": r.get::<_, bool>(9)?,
            }))
        },
    )
    .expect("the row")
}

/// The fields bn-gg3q keeps, from a reply's interaction.
fn kept(i: &Value) -> Value {
    serde_json::json!({
        "sni": i["sni"],
        "dns": i["dns"],
        "note": i["note"],
        "no_request": i["no_request"],
        "request_unmatched": i["request_unmatched"],
        "source_verified": i["source_verified"],
    })
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one interaction of each kind, then each checked in poll, store and show"
)]
fn every_field_of_an_interaction_reaches_the_store_and_the_replies() {
    let full = Full::start();
    let project = full.project();
    let [
        plain_label,
        https_label,
        refused_label,
        unmatched_label,
        dns_label,
    ] = ["http", "https", "refused", "unmatched", "dns"].map(|p| mint(&project, &full, p));

    // HTTP: the Host label wins over the path's, and the row says so. The
    // path's label is well formed and minted by no one.
    let foreign = teapot_oob::label::Label::random()
        .expect("random")
        .to_string();
    let sent = format!(
        "GET /{foreign}/ HTTP/1.1\r\nHost: {plain_label}.{DOMAIN}\r\nConnection: close\r\n\r\n"
    );
    let reply = exchange(&mut target_tcp(full.server.http()), sent.as_bytes());
    assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
    // HTTPS: a request under the SNI's label.
    let sni = format!("{https_label}.{DOMAIN}");
    let sent = format!("GET /hook HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    assert!(https_request(&full, &sni, sent.as_bytes()).starts_with(b"HTTP/1.1 200 OK"));
    // HTTPS: a target that refuses the certificate sends no request.
    let refused_sni = format!("{refused_label}.{DOMAIN}");
    refused_handshake(&full, &refused_sni);
    // HTTPS: a request whose Host carries no label after a labelled SNI.
    let unmatched_sni = format!("{unmatched_label}.{DOMAIN}");
    let sent = "GET /x HTTP/1.1\r\nHost: elsewhere.test\r\nConnection: close\r\n\r\n";
    assert!(https_request(&full, &unmatched_sni, sent.as_bytes()).starts_with(b"HTTP/1.1 200 OK"));
    // DNS over UDP: the source is a claim.
    let dns_name = format!("{dns_label}.{DOMAIN}");
    udp_query(full.server.dns().expect("dns"), &dns_name);

    let rows = poll_until(&project, 5);
    let expected = [
        (
            &plain_label,
            serde_json::json!({
                "sni": null, "dns": null,
                "note": format!("the path carries the label {foreign}; recorded under the Host label {plain_label}"),
                "no_request": false, "request_unmatched": false, "source_verified": true,
            }),
        ),
        (
            &https_label,
            serde_json::json!({
                "sni": sni, "dns": null, "note": null,
                "no_request": false, "request_unmatched": false, "source_verified": true,
            }),
        ),
        (
            &refused_label,
            serde_json::json!({
                "sni": refused_sni, "dns": null, "note": null,
                "no_request": true, "request_unmatched": false, "source_verified": true,
            }),
        ),
        (
            &dns_label,
            serde_json::json!({
                "sni": null,
                "dns": {"name": dns_name, "qtype": 1, "type_name": "A", "qclass": 1, "transport": "udp"},
                "note": null,
                "no_request": false, "request_unmatched": false, "source_verified": false,
            }),
        ),
    ];
    for (label, want) in &expected {
        let polled = row(&rows, label);
        assert_eq!(kept(polled), *want, "poll: {polled:#}");
        let id = polled["id"].as_str().expect("id");
        assert_eq!(stored(&project, id), *want, "store: {label}");
        let (exit, shown, _) = project.json(&["oob", "show", id]);
        assert_eq!(exit, 0, "{shown:#}");
        assert_eq!(kept(&shown["interaction"]), *want, "show: {shown:#}");
    }
    // The unmatched row keeps the SNI's label, and names the Host and what
    // happened.
    let unmatched = row(&rows, &unmatched_label);
    let id = unmatched["id"].as_str().expect("id");
    let (_, shown, _) = project.json(&["oob", "show", id]);
    for (what, i) in [
        ("poll", unmatched.clone()),
        ("store", stored(&project, id)),
        ("show", shown["interaction"].clone()),
    ] {
        assert_eq!(i["sni"], unmatched_sni, "{what}: {i:#}");
        assert_eq!(i["request_unmatched"], true, "{what}: {i:#}");
        assert_eq!(i["no_request"], false, "{what}: {i:#}");
        assert_eq!(i["source_verified"], true, "{what}: {i:#}");
        assert!(
            i["note"]
                .as_str()
                .is_some_and(|n| n.contains("counted unmatched")),
            "{what}: {i:#}"
        );
    }
    assert_eq!(shown["interaction"]["host"], "elsewhere.test");
    // The label's record in show carries every callback name.
    assert_eq!(shown["label"]["callback_dns"], unmatched_sni, "{shown:#}");

    // Text: show prints each kept field; poll's table has the source_verified
    // column.
    let dns_id = row(&rows, &dns_label)["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let out = project.run(&["oob", "show", &dns_id]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for want in [dns_name.as_str(), "udp", "source_verified", "false"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    let refused_id = row(&rows, &refused_label)["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let text = stdout(&project.run(&["oob", "show", &refused_id]));
    for want in [refused_sni.as_str(), "no_request"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    let out = project.run(&["oob", "poll"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("source_verified"), "{}", stdout(&out));
}

/// bn-gg3q, review th-3hyrce: a target that has a label sends an unmatched
/// `Host` of 11,000 bytes of 0xFF after the label's SNI. The server lists
/// that row with the `Host` escaped and cut to its bound, named in `cut`;
/// `oob poll` takes it, and a later callback is still collected.
#[test]
fn a_hostile_host_is_collected_cut_and_later_callbacks_still_arrive() {
    let full = Full::start();
    let project = full.project();
    let hostile = mint(&project, &full, "hostile");
    let later = mint(&project, &full, "later");
    let sni = format!("{hostile}.{DOMAIN}");
    let mut sent = b"GET /x HTTP/1.1\r\nHost: ".to_vec();
    sent.extend(std::iter::repeat_n(0xff_u8, 11_000));
    sent.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    assert!(sent.len() <= teapot_oob::wire::MAX_HEAD);
    assert!(https_request(&full, &sni, &sent).starts_with(b"HTTP/1.1 200 OK"));
    let rows = poll_until(&project, 1);
    let polled = row(&rows, &hostile);
    let id = polled["id"].as_str().expect("id");
    let (exit, shown, _) = project.json(&["oob", "show", id]);
    assert_eq!(exit, 0, "{shown:#}");
    for i in [polled, &shown["interaction"]] {
        assert_eq!(i["request_unmatched"], true, "{i:#}");
        assert_eq!(i["sni"], sni.as_str());
        assert_eq!(i["cut"], serde_json::json!(["host"]));
        let host = i["host"].as_str().expect("host");
        assert_eq!(host.len(), teapot_oob::wire::MAX_HOST_TEXT);
        assert!(host.starts_with(r"\xff\xff"), "{}", &host[..16]);
    }
    let text = stdout(&project.run(&["oob", "show", id]));
    assert!(text.contains("cut") && text.contains("host"), "{text}");

    let sent = format!("GET /{later}/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let reply = exchange(&mut target_tcp(full.server.http()), sent.as_bytes());
    assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
    let rows = poll_until(&project, 2);
    assert_eq!(row(&rows, &later)["protocol"], "http");
}
