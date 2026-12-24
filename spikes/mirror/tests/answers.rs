//! Everything the hellos offer and a server may choose: it works, or the error
//! names it. One test an answer.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use btls::ssl::SslVersion;
use btls_sys as ffi;
use common::{
    CHROME, FIREFOX, WAIT, answering, boringssl, browser, browsers, connect, get, hello, openssl,
    openssl_pki, pki,
};
use foreign_types::{ForeignType, ForeignTypeRef};
use mirror::{Hello, Template};
use rustls::compress::{BROTLI_COMPRESSOR, CompressionLevel, ZLIB_COMPRESSOR};
use rustls::{HandshakeKind, NamedGroup, ProtocolVersion, SignatureScheme};

// OpenSSL's numbers for the message an extension is answered in.
const IN_TLS12_HELLO: u32 = 0x0100;
const IN_ENCRYPTED: u32 = 0x0400;
const WITH_CERTIFICATE: u32 = 0x1000;

fn refused(template: &Template, port: u16, root: &[u8]) -> String {
    match get(connect(Some(template), port, root)) {
        Ok(_) => "accepted".to_owned(),
        Err(error) => error,
    }
}

/// The rule, in each message: 4832 is an extension nobody here knows.
#[test]
fn an_answer_nobody_handles_is_an_error_that_names_it() {
    let pki = pki(common::NAME);
    for (version, context) in [
        ("3", IN_ENCRYPTED),
        ("2", IN_TLS12_HELLO),
        ("3", WITH_CERTIFICATE),
    ] {
        let server = answering(&pki, version, context, 4832, b"\0\0");
        let error = refused(&browser(CHROME), server.port, &pki.root);
        let wanted = "UnusableOffer(Extension(4832))";
        assert!(error.contains(wanted), "{version} {context:x}: {error}");
    }
}

/// ALPS with BoringSSL on the other side: it waits for the client's message and
/// ends the handshake if it is missing or wrong.
#[test]
fn application_settings_are_exchanged() {
    let pki = pki(common::NAME);
    let (port, seen) = boringssl(
        &pki,
        2,
        |_| {},
        |ssl| unsafe {
            ffi::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), 1);
            let (protocol, settings) = (b"h2", b"server settings");
            let done = ffi::SSL_add_application_settings(
                ssl.as_ptr(),
                protocol.as_ptr(),
                protocol.len(),
                settings.as_ptr(),
                settings.len(),
            );
            assert_eq!(done, 1);
        },
        |ssl| unsafe {
            let (mut data, mut size) = (std::ptr::null(), usize::MAX);
            ffi::SSL_get0_peer_application_settings(ssl.as_ptr(), &raw mut data, &raw mut size);
            (ffi::SSL_has_application_settings(ssl.as_ptr()), size)
        },
    );
    let (stream, reply) =
        get(connect(Some(&browser(CHROME)), port, &pki.root)).expect("a connection");
    assert_eq!(reply, b"ok");
    assert_eq!(
        stream.conn.peer_application_settings(),
        Some(&b"server settings"[..])
    );
    // A browser that does not offer it gets none.
    let (stream, _) = get(connect(Some(&browser(FIREFOX)), port, &pki.root)).expect("Firefox");
    assert_eq!(stream.conn.peer_application_settings(), None);
    assert_eq!(seen.join().expect("server"), [Ok((1, 0)), Ok((0, 0))]);
}

/// The server's limit, by GnuTLS, for what is sent.
#[test]
fn the_servers_record_size_limit_is_kept() {
    let pki = pki(common::NAME);
    // For TLS 1.3 GnuTLS advertises one more than it is told, for the content
    // type. A tag has 16 bytes; TLS 1.2 also sends 8 of the nonce.
    for (version, largest_record) in [("VERS-TLS1.3", 601 + 16), ("VERS-TLS1.2", 600 + 24)] {
        let server = common::gnutls(&pki, version, 600);
        let (mut stream, _) =
            connect(Some(&browser(FIREFOX)), server.port, &pki.root).expect("a connection");
        let before = stream.sock.records().len();
        let sent = [b'x'; 5000];
        stream.write_all(&sent).expect("write");
        stream.write_all(b"\n").expect("write");
        let mut echo = [0; 5000];
        stream.read_exact(&mut echo).expect("the echo");
        assert_eq!(echo, sent);
        let records = stream.sock.records();
        let largest = records[before..].iter().map(|(_, size)| *size).max();
        assert_eq!(largest, Some(largest_record), "{version}: {records:?}");
    }
}

/// Ours, for what is received. This server answers the extension and then takes
/// no notice of it, so it sends full records.
#[test]
fn our_record_size_limit_is_enforced() {
    let pki = pki(common::NAME);
    for (version, context, full) in [("3", IN_ENCRYPTED, 0x4001), ("2", IN_TLS12_HELLO, 0x4000)] {
        let server = answering(&pki, version, context, 28, &[0x40, 0]);
        let limited = |limit: u16| with_body(28, &limit.to_be_bytes());
        for limit in [0x4001, full] {
            let (_, reply) = get(connect(Some(&limited(limit)), server.port, &pki.root))
                .unwrap_or_else(|e| panic!("{version} {limit:x}: {e}"));
            assert_eq!(reply.len(), 20000);
        }
        let error = refused(&limited(full - 1), server.port, &pki.root);
        assert!(
            error.contains("PeerSentOversizedRecord"),
            "{version}: {error}"
        );

        let server = answering(&pki, version, context, 28, &[0, 63]);
        let error = refused(&browser(FIREFOX), server.port, &pki.root);
        assert!(
            error.contains("IllegalRecordSizeLimit"),
            "{version}: {error}"
        );
    }
}

/// Firefox with another body for one extension.
fn with_body(kind: u16, body: &[u8]) -> Template {
    let mut changed = hello(FIREFOX);
    for (found, old) in &mut changed.extensions {
        if *found == kind {
            *old = body.to_vec();
        }
    }
    Template::learn(&[changed]).expect("template")
}

/// Timestamps come with the certificate in TLS 1.3 and in the hello in TLS 1.2.
#[test]
fn certificate_timestamps_are_accepted() {
    let pki = pki(common::NAME);
    let browsers = browsers();
    for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
        let (port, seen) = boringssl(
            &pki,
            browsers.len(),
            |context| unsafe {
                context
                    .set_max_proto_version(Some(version))
                    .expect("version");
                // A list of one timestamp of four bytes.
                let list = [0_u8, 6, 0, 4, 1, 2, 3, 4];
                let done = ffi::SSL_CTX_set_signed_cert_timestamp_list(
                    context.as_ptr(),
                    list.as_ptr(),
                    list.len(),
                );
                assert_eq!(done, 1);
            },
            |_| {},
            |_| {},
        );
        for (label, template) in &browsers {
            let (_, reply) = get(connect(Some(template), port, &pki.root))
                .unwrap_or_else(|e| panic!("{label} {version:?}: {e}"));
            assert_eq!(reply, b"ok", "{label}");
        }
        assert!(seen.join().expect("server").iter().all(Result::is_ok));
    }
}

/// A delegated credential would need its own signature check, so it is refused.
/// Trust anchors only say which certificate was chosen, so they are ignored.
#[test]
fn delegated_credentials_are_refused_and_trust_anchors_ignored() {
    let pki = pki(common::NAME);
    let server = answering(&pki, "3", WITH_CERTIFICATE, 34, b"credential");
    let error = refused(&browser(FIREFOX), server.port, &pki.root);
    assert!(error.contains("UnusableOffer(Extension(34))"), "{error}");

    for (context, body) in [
        (WITH_CERTIFICATE, &b""[..]),
        (IN_ENCRYPTED, b"\0\x05\x04\xd6\x79\x09\x01"),
    ] {
        let server = answering(&pki, "3", context, 51764, body);
        get(connect(Some(&browser(CHROME)), server.port, &pki.root)).expect("a connection");
    }
}

struct Compressor<const ALGORITHM: u16>;

impl<const ALGORITHM: u16> btls::ssl::CertificateCompressor for Compressor<ALGORITHM> {
    const ALGORITHM: btls::ssl::CertificateCompressionAlgorithm = match ALGORITHM {
        1 => btls::ssl::CertificateCompressionAlgorithm::ZLIB,
        2 => btls::ssl::CertificateCompressionAlgorithm::BROTLI,
        _ => btls::ssl::CertificateCompressionAlgorithm::ZSTD,
    };
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = false;

    fn compress<W: Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        let rustls = |with: &dyn rustls::compress::CertCompressor| {
            with.compress(input.to_vec(), CompressionLevel::Interactive)
                .expect("compressed")
        };
        output.write_all(&match ALGORITHM {
            1 => rustls(ZLIB_COMPRESSOR),
            2 => rustls(BROTLI_COMPRESSOR),
            _ => zstd::bulk::compress(input, 3)?,
        })
    }
}

/// Brotli for both browsers, zlib and zstd for Firefox.
#[test]
fn compressed_certificates_are_read() {
    let pki = pki(common::NAME);
    for (algorithm, label) in [(2, CHROME), (2, FIREFOX), (1, FIREFOX), (3, FIREFOX)] {
        let (port, seen) = boringssl(
            &pki,
            1,
            |context| {
                match algorithm {
                    1 => context.add_certificate_compression_algorithm(Compressor::<1>),
                    2 => context.add_certificate_compression_algorithm(Compressor::<2>),
                    _ => context.add_certificate_compression_algorithm(Compressor::<3>),
                }
                .expect("compression");
            },
            |_| {},
            |_| {},
        );
        let (_, reply) = get(connect(Some(&browser(label)), port, &pki.root))
            .unwrap_or_else(|e| panic!("{algorithm} {label}: {e}"));
        assert_eq!(reply, b"ok");
        assert!(seen.join().expect("server")[0].is_ok());
    }
    // One the browser offers and this build cannot do is named.
    let (port, _seen) = boringssl(
        &pki,
        1,
        |context| {
            context
                .add_certificate_compression_algorithm(Compressor::<3>)
                .expect("compression");
        },
        |_| {},
        |_| {},
    );
    let (tls, slot) = common::configured(&browser(FIREFOX), &pki.root, |config| {
        config.cert_decompressors.clear();
    });
    let error = common::handshake(tls, slot, port).err().expect("an error");
    assert!(
        error.contains("UnusableOffer(CertificateCompression(3))"),
        "{error}"
    );
}

/// Every group the browsers offer, with a key share or after a retry request.
#[test]
fn every_offered_group_works() {
    let pki = pki(common::NAME);
    let mut tried = 0;
    for label in [CHROME, FIREFOX] {
        let offer = hello(label);
        let shares: Vec<u16> = offer
            .shares()
            .expect("shares")
            .iter()
            .map(|s| s.0)
            .collect();
        for group in mirror::numbers(&offer.body(10).expect("groups")[2..]) {
            if mirror::is_grease(group) {
                continue;
            }
            let name = match group {
                0x11ec => "X25519MLKEM768",
                0x001d => "X25519",
                0x0017 => "P-256",
                0x0018 => "P-384",
                0x0019 => "P-521",
                other => panic!("{label} offers group {other:04x}"),
            };
            let server = openssl(&pki, &["-www", "-tls1_3", "-groups", name]);
            let (stream, _) = get(connect(Some(&browser(label)), server.port, &pki.root))
                .unwrap_or_else(|e| panic!("{label} {name}: {e}"));
            let found = stream.conn.negotiated_key_exchange_group().expect("group");
            assert_eq!(found.name(), NamedGroup::from(group), "{label}");
            let kind = match shares.contains(&group) {
                true => HandshakeKind::Full,
                false => HandshakeKind::FullWithHelloRetryRequest,
            };
            assert_eq!(stream.conn.handshake_kind(), Some(kind), "{label} {name}");
            tried += 1;
        }
    }
    assert_eq!(tried, 9);
}

/// A retry request for ffdhe2048, by hand: no server would send one for a group
/// that is not offered. Offered and not supported, it is named.
#[test]
fn a_retry_for_a_finite_field_group_is_refused() {
    let offering = with_body(10, &[0, 10, 0x11, 0xec, 0, 0x1d, 0, 0x17, 0, 0x18, 1, 0]);
    for (template, wanted) in [
        (offering, "UnusableOffer(Group(256))"),
        (
            browser(FIREFOX),
            "IllegalHelloRetryRequestWithUnofferedNamedGroup",
        ),
        (
            browser(CHROME),
            "IllegalHelloRetryRequestWithUnofferedNamedGroup",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            socket.set_read_timeout(Some(WAIT)).expect("timeout");
            let hello = read_record(&mut socket);
            let mut answer = vec![3, 3];
            answer.extend(RETRY);
            answer.push(32);
            answer.extend(&hello[5 + 4 + 2 + 32 + 1..][..32]);
            answer.extend([0x13, 1, 0]);
            answer.extend([0, 12, 0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 1, 0]);
            let size = u8::try_from(answer.len()).expect("size");
            let mut record = vec![22, 3, 3, 0, size + 4, 2, 0, 0, size];
            record.extend(answer);
            socket.write_all(&record).expect("write");
            let _ = socket.read(&mut [0; 64]);
        });
        let error = refused(&template, port, &pki(common::NAME).root);
        assert!(error.contains(wanted), "{error}");
        server.join().expect("server");
    }
}

/// RFC 8446 section 4.1.3: the random of a `HelloRetryRequest`.
const RETRY: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn read_record(socket: &mut TcpStream) -> Vec<u8> {
    let mut record = vec![0; 5];
    socket.read_exact(&mut record).expect("header");
    let size = usize::from(u16::from_be_bytes([record[3], record[4]]));
    record.resize(5 + size, 0);
    socket.read_exact(&mut record[5..]).expect("record");
    record
}

/// Every signature algorithm the browsers offer, with a certificate that needs
/// it. The two with SHA-1 are the only ones the provider cannot check.
#[test]
fn every_offered_signature_algorithm_works_or_is_named() {
    let rsa = openssl_pki(&["-newkey", "rsa:2048"]);
    let ec = |curve: &str| {
        openssl_pki(&[
            "-newkey",
            "ec",
            "-pkeyopt",
            &format!("ec_paramgen_curve:{curve}"),
        ])
    };
    let (p256, p384, p521) = (ec("P-256"), ec("P-384"), ec("P-521"));
    let ml_dsa: Vec<_> = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]
        .map(|name| openssl_pki(&["-newkey", name]))
        .into();
    let mut tried = 0;
    for label in [CHROME, FIREFOX] {
        let offer = hello(label);
        for scheme in mirror::numbers(&offer.body(13).expect("algorithms")[2..]) {
            let (pki, name, version) = match scheme {
                grease if mirror::is_grease(grease) => continue,
                0x0403 => (&p256, "ecdsa_secp256r1_sha256", "-tls1_3"),
                0x0503 => (&p384, "ecdsa_secp384r1_sha384", "-tls1_3"),
                0x0603 => (&p521, "ecdsa_secp521r1_sha512", "-tls1_3"),
                0x0804 => (&rsa, "rsa_pss_rsae_sha256", "-tls1_3"),
                0x0805 => (&rsa, "rsa_pss_rsae_sha384", "-tls1_3"),
                0x0806 => (&rsa, "rsa_pss_rsae_sha512", "-tls1_3"),
                0x0904 => (&ml_dsa[0], "mldsa44", "-tls1_3"),
                0x0905 => (&ml_dsa[1], "mldsa65", "-tls1_3"),
                0x0906 => (&ml_dsa[2], "mldsa87", "-tls1_3"),
                // TLS 1.2 only.
                0x0401 => (&rsa, "RSA+SHA256", "-tls1_2"),
                0x0501 => (&rsa, "RSA+SHA384", "-tls1_2"),
                0x0601 => (&rsa, "RSA+SHA512", "-tls1_2"),
                0x0201 => (&rsa, "RSA+SHA1", "-tls1_2"),
                0x0203 => (&p256, "ECDSA+SHA1", "-tls1_2"),
                other => panic!("{label} offers {other:04x}"),
            };
            let args = [
                "-www",
                version,
                "-sigalgs",
                name,
                "-cipher",
                "DEFAULT:@SECLEVEL=0",
            ];
            let server = openssl(pki, &args);
            let done = get(connect(Some(&browser(label)), server.port, &pki.root));
            if matches!(scheme, 0x0201 | 0x0203) {
                let error = done.err().expect("SHA-1");
                let wanted = format!("UnusableOffer(SignatureScheme({scheme}))");
                assert!(error.contains(&wanted), "{label} {name}: {error}");
            } else {
                done.unwrap_or_else(|e| panic!("{label} {name}: {e}"));
            }
            tried += 1;
        }
    }
    assert_eq!(tried, 11 + 11);
    // One that is not offered is refused, although the provider could check it.
    let ed25519 = openssl_pki(&["-newkey", "ed25519"]);
    assert!(
        teapot_tls::provider()
            .signature_verification_algorithms
            .supported_schemes()
            .contains(&SignatureScheme::ED25519)
    );
    let server = openssl(&ed25519, &["-www"]);
    let error = refused(&browser(CHROME), server.port, &ed25519.root);
    assert_ne!(error, "accepted");
}

/// TLS 1.2 with each suite this build has, tickets included; and by name the six
/// it does not have.
#[test]
fn every_offered_tls12_suite_works_or_is_named() {
    let rsa = openssl_pki(&["-newkey", "rsa:2048"]);
    let ec = pki(common::NAME);
    for label in [CHROME, FIREFOX] {
        let offered = hello(label).suites;
        let mut tried = 0;
        for (suite, name, usable) in [
            (0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256", true),
            (0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384", true),
            (0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305", true),
            (0xc02f, "ECDHE-RSA-AES128-GCM-SHA256", true),
            (0xc030, "ECDHE-RSA-AES256-GCM-SHA384", true),
            (0xcca8, "ECDHE-RSA-CHACHA20-POLY1305", true),
            (0xc013, "ECDHE-RSA-AES128-SHA", false),
            (0xc014, "ECDHE-RSA-AES256-SHA", false),
            (0x009c, "AES128-GCM-SHA256", false),
            (0x009d, "AES256-GCM-SHA384", false),
            (0x002f, "AES128-SHA", false),
            (0x0035, "AES256-SHA", false),
        ] {
            assert!(offered.contains(&suite), "{label} does not offer {name}");
            let pki = if name.contains("ECDSA") { &ec } else { &rsa };
            let cipher = format!("{name}:@SECLEVEL=0");
            let server = openssl(pki, &["-www", "-tls1_2", "-cipher", &cipher]);
            let done = get(connect(Some(&browser(label)), server.port, &pki.root));
            if usable {
                let (stream, reply) = done.unwrap_or_else(|e| panic!("{label} {name}: {e}"));
                assert_eq!(
                    stream.conn.protocol_version(),
                    Some(ProtocolVersion::TLSv1_2)
                );
                assert!(reply.starts_with(b"HTTP/1.0 200"), "{label} {name}");
            } else {
                let error = done.err().expect(name);
                let wanted = format!("UnusableOffer(CipherSuite({suite}))");
                assert!(error.contains(&wanted), "{label} {name}: {error}");
            }
            tried += 1;
        }
        let known = offered
            .iter()
            .filter(|s| !mirror::is_grease(**s) && **s >> 8 != 0x13);
        assert_eq!(known.count(), tried, "{label}");
    }
}

/// What to tell the user about such a server: it works without impersonation if
/// it has a better suite too.
#[test]
fn a_server_that_prefers_an_old_suite_works_without_impersonation() {
    let rsa = openssl_pki(&["-newkey", "rsa:2048"]);
    let ciphers = "AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0";
    let args = ["-www", "-tls1_2", "-serverpref", "-cipher", ciphers];
    let server = openssl(&rsa, &args);
    get(connect(None, server.port, &rsa.root)).expect("teapot's own hello");
    let error = refused(&browser(CHROME), server.port, &rsa.root);
    assert_eq!(
        mirror::explain(&rustls::PeerIncompatible::UnusableOffer(
            rustls::client::Offer::CipherSuite(0x002f)
        )),
        "the server chose the cipher suite TLS_RSA_WITH_AES_128_CBC_SHA (002f), which the browser \
         offers and teapot cannot use; if the server also has a newer one, it works with \
         impersonation turned off for this host"
    );
    assert!(error.contains("UnusableOffer(CipherSuite(47))"), "{error}");
}

/// The server has ECH keys, cannot read the GREASE and sends configurations to
/// retry with: they are for a client that really used ECH.
#[test]
fn ech_retry_configurations_are_ignored() {
    let pki = pki(common::NAME);
    let browsers = browsers();
    let (port, seen) = boringssl(
        &pki,
        browsers.len(),
        |context| {
            let key = btls::hpke::HpkeKey::dhkem_p256_sha256(&[7; 32]).expect("key");
            let (mut config, mut size) = (std::ptr::null_mut(), 0);
            let name = c"public.test".as_ptr();
            unsafe {
                let made = ffi::SSL_marshal_ech_config(
                    &raw mut config,
                    &raw mut size,
                    1,
                    key.as_ptr(),
                    name,
                    32,
                );
                let keys = ffi::SSL_ECH_KEYS_new();
                let added = ffi::SSL_ECH_KEYS_add(keys, 1, config, size, key.as_ptr());
                let set = ffi::SSL_CTX_set1_ech_keys(context.as_ptr(), keys);
                assert_eq!((made, added, set), (1, 1, 1));
            }
        },
        |_| {},
        |ssl| unsafe { ffi::SSL_ech_accepted(ssl.as_ptr()) },
    );
    for (label, template) in &browsers {
        let (stream, _) = get(connect(Some(template), port, &pki.root))
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(stream.conn.ech_status(), rustls::client::EchStatus::Grease);
    }
    assert!(seen.join().expect("server").iter().all(|one| *one == Ok(0)));
}

/// `Hello` is what the product would read, so it must not panic on anything.
#[test]
fn a_cut_hello_is_an_error() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../notes/browser-hellos/hellos.txt"
    );
    let text = std::fs::read_to_string(file).expect("hellos");
    let hex = text
        .lines()
        .last()
        .and_then(|line| line.rsplit(" | ").next())
        .expect("hex");
    let record: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
        .collect();
    for size in 0..record.len() {
        assert!(Hello::from_record(&record[..size]).is_err(), "{size}");
    }
    // Every byte wrong once: an error or a template, never a panic.
    for at in 0..record.len() {
        let mut changed = record.clone();
        changed[at] ^= 0xff;
        if let Ok(hello) = Hello::from_record(&changed) {
            let _ = Template::learn(&[hello]);
        }
    }
}
