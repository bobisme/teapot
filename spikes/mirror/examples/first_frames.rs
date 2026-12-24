//! A BoringSSL server that prints what a client sends first over HTTP/2: its ALPS
//! message, then every frame, and how each header field is encoded.
//!
//!   first_frames serve PORT PEM     for a browser (h2_capture.py runs it)
//!   first_frames teapot LABEL       the same for teapot's own HTTP/2 over a
//!                                   mirrored connection, LABEL as in hellos.txt
//!   first_frames teapot-as-chrome LABEL

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use asupersync::http::h2::Header;
use btls::ssl::{AlpnError, Ssl, SslContext, SslMethod, SslStream};
use btls_sys as ffi;
use foreign_types::ForeignTypeRef;
use teapot_engine::h2::driver::{Event, Limits};

const PAGE: &[u8] = b"<link rel=stylesheet href=/style.css><script src=/script.js></script>\
    <img src=/image.png><script>fetch('/fetch',{method:'POST',body:'x'})</script>";

fn context(pem: &[u8]) -> SslContext {
    let mut builder = SslContext::builder(SslMethod::tls()).expect("context");
    let chain = btls::x509::X509::stack_from_pem(pem).expect("chain");
    let key = btls::pkey::PKey::private_key_from_pem(pem).expect("key");
    builder.set_certificate(&chain[0]).expect("certificate");
    builder.set_private_key(&key).expect("private key");
    builder.set_alpn_select_callback(|_, client| {
        btls::ssl::select_next_proto(b"\x02h2", client).ok_or(AlpnError::NOACK)
    });
    builder.build()
}

fn serve_one(context: &SslContext, socket: TcpStream) -> Result<(), String> {
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut ssl = Ssl::new(context).map_err(|e| e.to_string())?;
    unsafe {
        ffi::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), 1);
        let done =
            ffi::SSL_add_application_settings(ssl.as_ptr(), b"h2".as_ptr(), 2, b"".as_ptr(), 0);
        assert_eq!(done, 1);
    }
    let _ = &mut ssl;
    let mut stream = ssl.accept(socket).map_err(|e| e.to_string())?;
    unsafe {
        let ssl = stream.ssl().as_ptr();
        let (mut data, mut size) = (std::ptr::null(), 0);
        ffi::SSL_get0_peer_application_settings(ssl, &raw mut data, &raw mut size);
        let settings = match size {
            0 => Vec::new(),
            _ => std::slice::from_raw_parts(data, size).to_vec(),
        };
        let used = ffi::SSL_has_application_settings(ssl) == 1;
        println!("ALPS {used}, settings of the client: {}", hex(&settings));
    }
    // An empty SETTINGS and the acknowledgement of the client's.
    let hello = [0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0];
    stream.write_all(&hello).map_err(|e| e.to_string())?;
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).map_err(|e| e.to_string())?;
    println!("preface {:?}", String::from_utf8_lossy(&preface));
    let mut decoder = veilway_hpack::Decoder::new();
    decoder.set_max_allowed_table_size(65536);
    loop {
        let mut head = [0; 9];
        if stream.read_exact(&mut head).is_err() {
            return Ok(());
        }
        let size = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
        let (kind, flags) = (head[3], head[4]);
        let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        let mut body = vec![0; size];
        stream.read_exact(&mut body).map_err(|e| e.to_string())?;
        print(kind, flags, id, &body, &mut decoder);
        // A request without a body, or the end of one.
        if matches!(kind, 0 | 1) && flags & 1 == 1 {
            answer(&mut stream, id).map_err(|e| e.to_string())?;
        }
    }
}

fn answer(stream: &mut SslStream<TcpStream>, id: u32) -> std::io::Result<()> {
    // :status 200, content-type: text/html and two cookies, not indexed.
    let mut head = vec![0x88, 0x0f, 0x10, 9];
    head.extend(b"text/html\x0f\x28\x03a=1\x0f\x28\x03b=2");
    let body = if id == 1 { PAGE } else { b"" };
    for (kind, flags, payload) in [(1, 4, &head[..]), (0, 1, body)] {
        let size = u32::try_from(payload.len()).expect("size").to_be_bytes();
        let mut frame = size[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(id.to_be_bytes());
        frame.extend(payload);
        stream.write_all(&frame)?;
    }
    Ok(())
}

fn print(kind: u8, flags: u8, id: u32, body: &[u8], decoder: &mut veilway_hpack::Decoder<'_>) {
    let number = |at: usize| u32::from_be_bytes(body[at..at + 4].try_into().expect("four"));
    match kind {
        4 if flags & 1 == 1 => println!("SETTINGS acknowledgement"),
        4 => {
            let settings: Vec<String> = body
                .chunks_exact(6)
                .map(|s| {
                    let value = u32::from_be_bytes(s[2..6].try_into().expect("four"));
                    format!("{}={value}", u16::from_be_bytes([s[0], s[1]]))
                })
                .collect();
            println!("SETTINGS {}", settings.join(" "));
        }
        8 => println!("WINDOW_UPDATE stream {id} +{}", number(0)),
        2 => println!(
            "PRIORITY stream {id} on {:08x} weight {}",
            number(0),
            body[4]
        ),
        1 => {
            let mut at = 0;
            let mut priority = "no priority".to_owned();
            if flags & 0x20 != 0 {
                let on = number(0);
                priority = format!(
                    "exclusive {} on {} weight {}",
                    on >> 31,
                    on & 0x7fff_ffff,
                    body[4]
                );
                at = 5;
            }
            println!("HEADERS stream {id} flags {flags:02x} {priority}");
            let block = &body[at..];
            let how = encodings(block);
            let fields = decoder.decode(block).expect("header block");
            let updates = how.iter().filter(|h| h.starts_with("table")).count();
            for update in &how[..updates] {
                println!("    {update}");
            }
            for ((name, value), how) in fields.iter().zip(&how[updates..]) {
                let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
                println!("    {how:<14} {}: {}", text(name), text(value));
            }
        }
        _ => println!(
            "frame type {kind} flags {flags:02x} stream {id}: {}",
            hex(body)
        ),
    }
}

/// How each field of a header block is written (RFC 7541 section 6).
fn encodings(mut block: &[u8]) -> Vec<String> {
    fn number(block: &mut &[u8], bits: u32) -> usize {
        let mask = (1_u8 << bits).wrapping_sub(1);
        let first = block[0] & mask;
        *block = &block[1..];
        let mut value = usize::from(first);
        if first == mask {
            let mut shift = 0;
            loop {
                let byte = block[0];
                *block = &block[1..];
                value += usize::from(byte & 0x7f) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        value
    }
    fn string(block: &mut &[u8]) -> &'static str {
        let huffman = block[0] & 0x80 != 0;
        let size = number(block, 7);
        *block = &block[size..];
        if huffman { "huffman" } else { "plain" }
    }
    let mut out = Vec::new();
    while let Some(&first) = block.first() {
        let (kind, bits) = match first {
            0x80.. => {
                number(&mut block, 7);
                out.push("indexed".to_owned());
                continue;
            }
            0x40.. => ("added", 6),
            0x20.. => {
                out.push(format!("table size {}", number(&mut block, 5)));
                continue;
            }
            0x10.. => ("never", 4),
            _ => ("not added", 4),
        };
        if number(&mut block, bits) == 0 {
            string(&mut block);
        }
        out.push(format!("{kind} {}", string(&mut block)));
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn teapot(label: &str, limits: Limits) {
    let pki = common::pki(common::NAME);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let context = context(pki.pem.as_bytes());
    let server = std::thread::spawn(move || {
        serve_one(&context, listener.accept().expect("accept").0).expect("served");
    });
    let (stream, _) =
        common::connect(Some(&common::browser(label)), port, &pki.root).expect("connected");
    let mut driver = common::driver(stream, limits);
    let headers = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", common::NAME),
        (":path", "/"),
        ("user-agent", "a browser"),
        ("cookie", "a=b"),
    ];
    let body = common::block_on(async move {
        let headers = headers.map(|(name, value)| Header::new(name, value));
        let id = driver
            .open_stream(headers.into(), true)
            .await
            .expect("a stream");
        let mut body = Vec::new();
        loop {
            match driver.next_event().await.expect("an event") {
                Some(Event::BodyChunk { bytes, .. }) => body.extend_from_slice(&bytes),
                Some(Event::End { stream_id, .. }) if stream_id == id => return body,
                Some(_) => {}
                None => panic!("the connection ended early"),
            }
        }
    });
    assert_eq!(body, PAGE);
    server.join().expect("server");
    println!("teapot read the whole answer");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", port, pem] => {
            let context = context(&std::fs::read(pem).expect("pem"));
            let port = port.parse().expect("port");
            let listener = TcpListener::bind(("127.0.0.1", port)).expect("listener");
            println!("ready");
            for socket in listener.incoming() {
                println!("connection");
                if let Err(error) = serve_one(&context, socket.expect("socket")) {
                    println!("{error}");
                }
            }
        }
        ["teapot", label] => teapot(label, Limits::default()),
        // What its settings alone can do to look like Chrome.
        ["teapot-as-chrome", label] => teapot(
            label,
            Limits {
                max_concurrent_streams: u32::MAX,
                max_header_list_bytes: 262_144,
                initial_window_bytes: 6_291_456,
                ..Limits::default()
            },
        ),
        _ => panic!("serve PORT PEM, or teapot LABEL"),
    }
}
