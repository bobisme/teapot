//! The quoting, proved by running `sh`: a quoted word and a `printf` body
//! give back the exact bytes; a whole command line, with `curl` replaced by a
//! function that records its arguments, hands over exactly the headers and
//! body that were captured, whatever they hold; and the real `curl`, aimed at
//! a loopback listener, sends the captured request byte for byte where curl
//! can. No test here reaches beyond 127.0.0.1.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};

use proptest::prelude::*;
use teapot_core::flow::{Flow, Scheme};

use super::super::shell::{printf_command, quote};
use super::super::{Bodies, ExportItem, ExportOptions, Format, render};
use super::fixtures::{cases, make_flow as mk, request, response};

/// Runs `script` under `sh -c` in `dir`; returns standard output.
fn sh(script: &[u8], dir: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    let out = Command::new("sh")
        .arg("-c")
        .arg(std::ffi::OsStr::from_bytes(script))
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("sh");
    assert!(
        out.status.success(),
        "sh failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

/// Bytes weighted toward the ones that break quoting.
fn nasty() -> impl Strategy<Value = Vec<u8>> {
    let special = prop_oneof![
        Just(b'\''),
        Just(b'"'),
        Just(b'\\'),
        Just(b'$'),
        Just(b'`'),
        Just(b'%'),
        Just(b'\n'),
        Just(b'\r'),
        Just(b'('),
        Just(b')'),
        Just(b'*'),
        Just(b'~'),
        Just(b'!'),
        Just(b';'),
        Just(b'&'),
        Just(b'|'),
        Just(b' '),
        Just(b'0'),
        Just(0xff_u8),
        Just(0x80_u8),
        Just(b'@'),
        Just(b'-'),
        Just(1u8),
        Just(0u8),
        any::<u8>(),
    ];
    proptest::collection::vec(special, 0..48)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Quoting any byte string without a NUL gives one word that `sh`
    /// expands to exactly those bytes.
    #[test]
    fn quoting_round_trips_through_sh(bytes in nasty()) {
        prop_assume!(!bytes.contains(&0));
        let dir = tmp();
        let mut script = b"printf %s ".to_vec();
        script.extend_from_slice(&quote(&bytes).expect("no NUL"));
        prop_assert_eq!(sh(&script, dir.path()), bytes);
    }

    /// `printf` carries any byte string, NUL included.
    #[test]
    fn printf_round_trips_through_sh(bytes in nasty()) {
        let dir = tmp();
        prop_assert_eq!(sh(&printf_command(&bytes), dir.path()), bytes);
    }

    /// A quoted word is one argument: a program given it plus a marker sees
    /// exactly two arguments.
    #[test]
    fn a_quoted_word_is_one_argument(bytes in nasty()) {
        prop_assume!(!bytes.contains(&0));
        let dir = tmp();
        let mut script = b"count() { echo $#; }; count ".to_vec();
        script.extend_from_slice(&quote(&bytes).expect("no NUL"));
        script.extend_from_slice(b" x");
        prop_assert_eq!(sh(&script, dir.path()), b"2\n".to_vec());
    }
}

#[test]
fn a_nul_has_no_quoted_form() {
    assert!(quote(b"a\0b").is_none());
}

/// The arguments and standard input a stub `curl`/`http` saw.
struct Seen {
    args: Vec<Vec<u8>>,
    stdin: Vec<u8>,
}

fn run_stub(program: &str, command: &[u8], dir: &Path) -> Seen {
    let mut script = format!(
        "{program}() {{ : > args; for a in \"$@\"; do printf '%s\\0' \"$a\" >> args; done; cat > stdin; }}\n"
    )
    .into_bytes();
    script.extend_from_slice(command);
    sh(&script, dir);
    let args = std::fs::read(dir.join("args")).expect("args");
    let args = args
        .split(|&b| b == 0)
        .map(<[u8]>::to_vec)
        .collect::<Vec<_>>();
    // A trailing NUL leaves one empty piece.
    let args = args[..args.len() - 1].to_vec();
    Seen {
        args,
        stdin: std::fs::read(dir.join("stdin")).expect("stdin"),
    }
}

fn export(format: Format, flow: &Flow) -> Vec<u8> {
    let bodies = Bodies::default();
    render(
        format,
        &[ExportItem {
            flow,
            bodies: &bodies,
        }],
        &ExportOptions::for_format(format),
    )
    .expect("export")
    .bytes
}

fn pair_after<'a>(args: &'a [Vec<u8>], flag: &[u8]) -> Vec<&'a [u8]> {
    args.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| &w[1][..])
        .collect()
}

#[test]
fn the_curl_command_hands_curl_the_captured_headers_and_body() {
    let dir = tmp();
    let all = cases();
    // The hostile one: quotes, `$()`, backticks, backslash, non-UTF-8.
    let (_, bad) = all.iter().find(|(n, _)| *n == "malformed").expect("case");
    let seen = run_stub("curl", &export(Format::Curl, bad), dir.path());
    let headers = pair_after(&seen.args, b"-H");
    assert!(headers.contains(&&b"X-Evil: it's \"q\" $(id) `id` \\ %s ;"[..]));
    assert!(headers.contains(&&b"X-Bin: \xff\xfe\x01"[..]));
    assert_eq!(
        pair_after(&seen.args, b"--request-target"),
        vec![&b"/a b#c"[..]]
    );
    assert_eq!(
        pair_after(&seen.args, b"--url"),
        vec![&b"http://bad.test:8081"[..]]
    );

    // Binary body: arrives on standard input.
    let (_, bin) = all.iter().find(|(n, _)| *n == "binary").expect("case");
    let seen = run_stub("curl", &export(Format::Curl, bin), dir.path());
    assert_eq!(
        seen.stdin,
        vec![0, 1, 2, 0xff, 0xfe, b'\'', b'%', b'\\', 0, b'@']
    );
    assert!(seen.args.iter().any(|a| a == b"@-"));

    // Text body: one argument after --data-binary.
    let (_, form) = all.iter().find(|(n, _)| *n == "post_form").expect("case");
    let seen = run_stub("curl", &export(Format::Curl, form), dir.path());
    assert_eq!(
        pair_after(&seen.args, b"--data-binary"),
        vec![&b"user=bob%40x.test&password=hunter2&remember=1"[..]]
    );

    // Duplicates keep their order.
    let (_, dup) = all.iter().find(|(n, _)| *n == "dup_headers").expect("case");
    let seen = run_stub("curl", &export(Format::Curl, dup), dir.path());
    let headers: Vec<&[u8]> = pair_after(&seen.args, b"-H");
    let order: Vec<&[u8]> = headers
        .iter()
        .copied()
        .filter(|h| h.starts_with(b"X-Dup"))
        .collect();
    assert_eq!(order, vec![&b"X-Dup: 1"[..], b"X-Dup: 2"]);
}

#[test]
fn hostile_values_run_nothing_and_arrive_whole() {
    // A flow whose every field is shell syntax: running the command must not
    // run any of it. The proof is a file the injected command would create.
    let dir = tmp();
    let evil: &[&[u8]] = &[
        b"$(touch pwned1)",
        b"`touch pwned2`",
        b"'; touch pwned3; echo '",
        b"\"; touch pwned4; \"",
        b"\n touch pwned5\n",
        b"a\\'b\\\\",
        b"\xff\xfe $(touch pwned6)",
    ];
    for (i, value) in evil.iter().enumerate() {
        let name = format!("X-H{i}");
        let mut body = b"{\"a\":\"".to_vec();
        body.extend_from_slice(value);
        body.extend_from_slice(b"\"}");
        let value_fields: Vec<(&[u8], &[u8])> = vec![(name.as_bytes(), value)];
        let mut req = request("POST", b"/x", "HTTP/1.1", &value_fields, Some(&body));
        // A value with a line break cannot be sent as a header; it must be
        // reported, never run.
        req.headers = {
            let mut h = teapot_core::flow::Headers::new();
            h.push(name.as_bytes(), *value);
            h
        };
        let f = mk(1, Scheme::Http, "h.test", 80, req, None);
        for (format, program) in [(Format::Curl, "curl"), (Format::Httpie, "http")] {
            let seen = run_stub(program, &export(format, &f), dir.path());
            assert!(!seen.args.is_empty(), "{program} was not called");
            let carried = seen
                .args
                .iter()
                .any(|a| a.windows(value.len()).any(|w| w == *value))
                || seen.stdin.windows(value.len()).any(|w| w == *value);
            let has_break = value.iter().any(|b| matches!(b, b'\n' | b'\r'));
            // Every value but one with a line break is carried exactly.
            assert!(carried || has_break, "{program}: value {i} lost");
        }
    }
    for n in 1..=6 {
        assert!(
            !dir.path().join(format!("pwned{n}")).exists(),
            "pwned{n} was created"
        );
    }
}

#[test]
fn a_header_with_a_line_break_is_left_out_with_a_note() {
    let all = cases();
    let (_, mut f) = all[4].clone();
    f.request.headers.push("X-Smuggle", "a\r\nInjected: 1");
    let bodies = Bodies::default();
    let out = render(
        Format::Curl,
        &[ExportItem {
            flow: &f,
            bodies: &bodies,
        }],
        &ExportOptions::for_format(Format::Curl),
    )
    .expect("curl");
    let text = String::from_utf8_lossy(&out.bytes);
    assert!(!text.contains("Injected"));
    assert!(text.contains("# note: a header was left out"));
}

// ---- real curl, loopback only -------------------------------------------

fn curl_available() -> bool {
    Command::new("curl")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Accepts one connection on loopback, reads one request, answers, and
/// returns the bytes read. The 30 s read timeout is a hang guard only.
fn serve_once(listener: TcpListener) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .expect("timeout");
        let mut seen = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&chunk[..n]);
            if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = &seen[..end];
                let length = String::from_utf8_lossy(head)
                    .lines()
                    .find_map(|l| {
                        let l = l.to_ascii_lowercase();
                        l.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if seen.len() >= end + 4 + length {
                    break;
                }
            }
        }
        let _ =
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        seen
    })
}

/// Runs `command` (with the real curl) against a fresh loopback listener for a
/// flow built with the listener's port; returns what the server received.
fn replay(build: impl FnOnce(u16) -> Flow) -> (Vec<u8>, Flow) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let flow = build(port);
    let server = serve_once(listener);
    let command = export(Format::Curl, &flow);
    let dir = tmp();
    let mut script = command;
    script.extend_from_slice(b"\n");
    sh(&[b"export http_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9\n".to_vec(), script].concat(), dir.path());
    (server.join().expect("server"), flow)
}

fn raw_of(f: &Flow) -> Vec<u8> {
    let mut out = f.request.raw_head.as_bytes().to_vec();
    if let Some(teapot_core::flow::BodyRef::Bytes(b)) = f.request.body.as_ref().map(|b| &b.content)
    {
        out.extend_from_slice(b.as_bytes());
    }
    out
}

fn with_host(port: u16) -> Vec<u8> {
    format!("127.0.0.1:{port}").into_bytes()
}

#[test]
fn curl_reproduces_a_post_byte_for_byte() {
    if !curl_available() {
        eprintln!("curl is not installed: skipped");
        return;
    }
    let body = br#"{"k":"v'\"$(x)"}"#;
    let (seen, flow) = replay(|port| {
        let host = with_host(port);
        let req = request(
            "POST",
            b"/submit?a=1&b=%20",
            "HTTP/1.1",
            &[
                (b"Host", &host),
                (b"User-Agent", b"custom"),
                (b"Accept", b"*/*"),
                (b"X-Dup", b"1"),
                (b"X-Dup", b"2"),
                (b"X-Empty", b""),
                (b"Cookie", b"a=b"),
                (b"Content-Type", b"application/json"),
                (b"Content-Length", b"auto"),
            ],
            Some(body),
        );
        mk(
            1,
            Scheme::Http,
            "127.0.0.1",
            port,
            req,
            Some(response(200, "OK", &[], None)),
        )
    });
    assert_eq!(
        String::from_utf8_lossy(&seen),
        String::from_utf8_lossy(&raw_of(&flow))
    );
}

#[test]
fn curl_reproduces_binary_bodies_odd_targets_and_old_versions() {
    if !curl_available() {
        eprintln!("curl is not installed: skipped");
        return;
    }
    // A body with NUL and non-UTF-8 bytes, through printf and a pipe.
    let (seen, flow) = replay(|port| {
        let host = with_host(port);
        let req = request(
            "PUT",
            b"/blob",
            "HTTP/1.1",
            &[
                (b"Host", &host),
                (b"User-Agent", b"u"),
                (b"Accept", b"*/*"),
                (b"Content-Type", b"application/octet-stream"),
                (b"Content-Length", b"auto"),
            ],
            Some(&[0, 1, 0xff, 0xfe, b'\'', b'%', b'\\', 0, b'@', b'\r', b'\n']),
        );
        mk(1, Scheme::Http, "127.0.0.1", port, req, None)
    });
    assert_eq!(seen, raw_of(&flow));

    // A body that starts with `@` (a file name to curl) and has newlines.
    let (seen, flow) = replay(|port| {
        let host = with_host(port);
        let req = request(
            "POST",
            b"/at",
            "HTTP/1.1",
            &[
                (b"Host", &host),
                (b"User-Agent", b"u"),
                (b"Accept", b"*/*"),
                (b"Content-Type", b"text/plain"),
                (b"Content-Length", b"auto"),
            ],
            Some(b"@/etc/passwd\nline two\n"),
        );
        mk(1, Scheme::Http, "127.0.0.1", port, req, None)
    });
    assert_eq!(seen, raw_of(&flow));

    // A target a URL cannot hold: sent with --request-target.
    let (seen, flow) = replay(|port| {
        let host = with_host(port);
        let req = request(
            "GET",
            b"/a b#c?x=[1]",
            "HTTP/1.1",
            &[(b"Host", &host)],
            None,
        );
        mk(1, Scheme::Http, "127.0.0.1", port, req, None)
    });
    assert_eq!(
        String::from_utf8_lossy(&seen),
        String::from_utf8_lossy(&raw_of(&flow))
    );

    // OPTIONS * and HTTP/1.0 without a Host header.
    let (seen, flow) = replay(|port| {
        let host = with_host(port);
        let req = request("OPTIONS", b"*", "HTTP/1.1", &[(b"Host", &host)], None);
        mk(1, Scheme::Http, "127.0.0.1", port, req, None)
    });
    assert_eq!(
        String::from_utf8_lossy(&seen),
        String::from_utf8_lossy(&raw_of(&flow))
    );
    let (seen, flow) = replay(|port| {
        let req = request("GET", b"/old", "HTTP/1.0", &[], None);
        mk(1, Scheme::Http, "127.0.0.1", port, req, None)
    });
    assert_eq!(
        String::from_utf8_lossy(&seen),
        String::from_utf8_lossy(&raw_of(&flow))
    );

    // Non-UTF-8 and shell syntax in header values.
    let (seen, flow) = replay(|port| {
        let host = with_host(port);
        let req = request(
            "GET",
            b"/h",
            "HTTP/1.1",
            &[
                (b"Host", &host),
                (b"User-Agent", b"u"),
                (b"Accept", b"*/*"),
                (b"X-Evil", b"it's \"q\" $(id) `id` \\ %s ;"),
                (b"X-Bin", b"\xff\xfe\x01"),
            ],
            None,
        );
        mk(1, Scheme::Http, "127.0.0.1", port, req, None)
    });
    assert_eq!(seen, raw_of(&flow));
}

#[test]
fn where_curl_cannot_match_the_order_the_command_says_so() {
    let host = b"h.test".as_slice();
    let req = request(
        "POST",
        b"/o",
        "HTTP/1.1",
        &[
            (b"X-First", b"1"),
            (b"Host", host),
            (b"Content-Length", b"auto"),
            (b"X-Last", b"2"),
        ],
        Some(b"abc"),
    );
    let f = mk(1, Scheme::Http, "h.test", 80, req, None);
    let text = String::from_utf8(export(Format::Curl, &f)).expect("utf8");
    assert!(text.contains("# note: curl sends Host first"), "{text}");
    assert!(
        text.contains("# note: curl writes Content-Length after the other headers"),
        "{text}"
    );
}
