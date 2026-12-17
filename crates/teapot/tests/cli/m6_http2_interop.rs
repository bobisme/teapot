//! Real HTTP/2 clients through the process proxy (bn-3t5d).
//!
//! A qualification suite: each client is a facility of the host (bn-1ct1r,
//! `teapot_test_support::facility::needs_for_qualification`). A missing one
//! skips its case in an ordinary local run, and fails the test under
//! `TEAPOT_REQUIRE_ALL_TESTS=1` (CI installs curl with HTTP/2, Python with
//! `httpx` and `h2`, and Node) or `TEAPOT_HTTP2_INTEROP_REQUIRE_ALL=1` (the
//! switch of the qualification run, which keeps its meaning); CI's allow list
//! never applies. Every client present must negotiate HTTP/2 on both sides and
//! leave a complete flow in the store, and a qualification run must count 3/3. Real Chromium runs in the
//! ignored, sandboxed interop lab so the existing `chromium.sh` recipe covers
//! it without downloading a browser.

use std::fs;
use std::net::SocketAddr;
use std::process::{Command, Stdio};

use teapot_testbed::server::{Options, Testbed};
use teapot_testbed::tls::KeyAlg;

use teapot_test_support::facility::{Facility, needs_for_qualification, probe, qualifying};

/// The qualification switch of this suite (bn-3t5d): set, every client is
/// required (an alias of `TEAPOT_REQUIRE_ALL_TESTS` for this suite).
const REQUIRE_ALL_ENV: &str = "TEAPOT_HTTP2_INTEROP_REQUIRE_ALL";

/// [`needs_for_qualification`] for this suite.
#[track_caller]
fn needs<T>(facility: Facility, probe: Result<T, String>) -> Option<T> {
    needs_for_qualification(REQUIRE_ALL_ENV, facility, probe)
}

use crate::exit_codes::{code, stderr, stdout};
use crate::interop::{World, json_lines};

const CURL_ARGS: &[&str] = &[
    "--http2",
    "-sS",
    "--fail",
    "--max-time",
    "30",
    "-w",
    "\nHTTP_VERSION=%{http_version}\n",
];

const PYTHON_HTTPX: &str = r"
import os
import ssl
import sys
import httpx

trust = ssl.create_default_context(cafile=os.environ['SSL_CERT_FILE'])
with httpx.Client(http2=True, proxy=os.environ['HTTPS_PROXY'], verify=trust,
                  trust_env=False, timeout=30) as client:
    response = client.get(sys.argv[1])
    response.raise_for_status()
    print('HTTP_VERSION=' + response.http_version)
    sys.stdout.write(response.text)
";

const NODE_HTTP2: &str = r"
const net = require('node:net');
const tls = require('node:tls');
const http2 = require('node:http2');

const target = new URL(process.argv[1]);
const proxy = new URL(process.env.HTTPS_PROXY);
const socket = net.connect(Number(proxy.port || 80), proxy.hostname);
const timeout = setTimeout(() => {
  console.error('HTTP/2 request timed out');
  process.exit(4);
}, 30000);
timeout.unref();

function reportError(error) {
  console.error(error);
  process.exitCode = 1;
}

let buffered = Buffer.alloc(0);
socket.on('error', reportError);
socket.once('connect', () => {
  socket.write(`CONNECT ${target.host} HTTP/1.1\r\nHost: ${target.host}\r\n\r\n`);
});
socket.on('data', function connectReply(chunk) {
  buffered = Buffer.concat([buffered, chunk]);
  const end = buffered.indexOf('\r\n\r\n');
  if (end < 0) return;
  socket.removeListener('data', connectReply);
  const head = buffered.subarray(0, end).toString('latin1');
  if (!/^HTTP\/1\.1 200\b/.test(head)) {
    console.error(head);
    process.exit(2);
  }
  const rest = buffered.subarray(end + 4);
  if (rest.length) socket.unshift(rest);
  const secure = tls.connect({ socket, host: target.hostname, ALPNProtocols: ['h2'] }, () => {
    if (secure.alpnProtocol !== 'h2') {
      console.error('unexpected ALPN ' + secure.alpnProtocol);
      process.exit(3);
    }
    const session = http2.connect(target.origin, { createConnection: () => secure });
    session.on('error', reportError);
    const request = session.request({ ':path': target.pathname + target.search });
    let body = '';
    request.setEncoding('utf8');
    request.on('error', reportError);
    request.on('response', headers => {
      if (headers[':status'] !== 200) reportError('status ' + headers[':status']);
    });
    request.on('data', part => { body += part; });
    request.on('end', () => {
      process.stdout.write('HTTP_VERSION=' + secure.alpnProtocol + '\n' + body);
      session.close();
    });
    request.end();
  });
  secure.on('error', reportError);
});
";

/// The first line `program args` prints, once its facility said it is here:
/// a failure now is a failure of the test.
fn version(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("its facility found it, so it runs");
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn assert_h2_flow(world: &World, port: u16, query: &str) {
    let conn = teapot_store::open::open_read(&world.dir()).expect("open project store");
    let id: i64 = conn
        .query_row(
            "SELECT id FROM flows WHERE port = ?1 AND path = '/hello' AND query = ?2 ORDER BY id DESC LIMIT 1",
            (i64::from(port), query),
            |row| row.get(0),
        )
        .expect("captured /hello flow");
    let id = id.to_string();
    let shown = world.run(&["flows", "show", &id, "--json"]);
    assert_eq!(code(&shown), 0, "{}", stderr(&shown));
    let value = json_lines(&stdout(&shown)).pop().expect("flow JSON");
    assert_eq!(value["flow"]["http_version"], "HTTP/2", "{value:#}");
    let request = value["flow"]["request_head"]
        .as_str()
        .expect("request head");
    let response = value["flow"]["response_head"]
        .as_str()
        .expect("response head");
    assert_eq!(
        request.lines().next().expect("request line"),
        format!("GET /hello?{query} HTTP/2")
    );
    assert!(response.starts_with("HTTP/2 200"), "{response:?}");
}

fn assert_client(world: &World, program: &str, args: &[&str], addr: SocketAddr, query: &str) {
    let url = format!("https://{addr}/hello?{query}");
    let command: Vec<_> = ["run", "--", program]
        .into_iter()
        .chain(args.iter().copied())
        .chain([url.as_str()])
        .collect();
    let output = world.run(&command);
    assert_eq!(
        code(&output),
        0,
        "{program}: {}\n{}",
        stdout(&output),
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(
        text.lines().any(|line| matches!(
            line,
            "HTTP_VERSION=2" | "HTTP_VERSION=h2" | "HTTP_VERSION=HTTP/2"
        )),
        "{text:?}"
    );
    assert!(text.contains("hello from the testbed\n"), "{text:?}");
}

fn assert_h2c_refused(world: &World, testbed: &Testbed, proxy: &str) {
    let seen_before = testbed.recorder().request_count();
    let origin = testbed.http_addr();
    let url = format!("http://{origin}/hello?h2c=refused");
    // curl uses HTTP/1.1 for a cleartext URL through --proxy. Connect to
    // teapot's listener directly to send the actual HTTP/2 preface there.
    let refused = world.run(&[
        "run",
        "--",
        "curl",
        "--http2-prior-knowledge",
        "--noproxy",
        "*",
        "--connect-to",
        &format!("{origin}:{proxy}"),
        "--trace-ascii",
        "-",
        "--max-time",
        "5",
        &url,
    ]);
    let trace = stdout(&refused);
    assert!(trace.contains("GET /hello?h2c=refused HTTP/2"), "{trace}");
    let curl_exit = code(&refused);
    // Curl 8.22 can report a generic send failure after the peer rejects HTTP/2.
    // Require the SETTINGS diagnostic before treating that exit as a refusal.
    assert!(
        matches!(curl_exit, 16 | 52 | 56)
            || (curl_exit == 55 && trace.contains("while we expected SETTINGS frame")),
        "expected an HTTP/2 framing error or connection close, got {curl_exit}\n{trace}\n{}",
        stderr(&refused)
    );
    assert_eq!(
        testbed.recorder().request_count(),
        seen_before,
        "h2c reached the testbed"
    );
    eprintln!("interop h2c: refused (curl exit {curl_exit})");
}

#[test]
fn installed_h2_clients_are_captured_and_h2c_is_refused() {
    let world = World::new();
    let testbed = Testbed::start_with(Options {
        key_alg: KeyAlg::EcdsaP256,
        offer_h2: true,
        ..Options::default()
    })
    .expect("HTTP/2 testbed");
    let ca = world.root().join("testbed-ca.pem");
    fs::write(&ca, testbed.ca_pem()).expect("write testbed CA");
    let engine = world.start_engine(&[("SSL_CERT_FILE", &ca)], &[]);
    let addr = testbed.https_addr();

    let mut queries = Vec::new();
    let curl = needs(Facility::CurlHttp2, probe(Facility::CurlHttp2)).is_some_and(|_| {
        let version = version("curl", &["--version"]);
        eprintln!("interop h2: curl ({version})");
        let query = "client=curl";
        assert_client(&world, "curl", CURL_ARGS, addr, query);
        queries.push(query);
        true
    });

    let httpx = probe(Facility::PythonHttpx).map(|_| {
        version(
            "python3",
            &[
                "-I",
                "-c",
                "import httpx,h2; print('Python '+__import__('platform').python_version()+' httpx '+httpx.__version__)",
            ],
        )
    });
    if let Some(version) = needs(Facility::PythonHttpx, httpx) {
        eprintln!("interop h2: httpx ({version})");
        let query = "client=httpx";
        assert_client(&world, "python3", &["-I", "-c", PYTHON_HTTPX], addr, query);
        queries.push(query);
    }

    let node = probe(Facility::Node).map(|_| version("node", &["--version"]));
    if let Some(version) = needs(Facility::Node, node) {
        eprintln!("interop h2: node:http2 ({version})");
        let query = "client=node";
        assert_client(&world, "node", &["-e", NODE_HTTP2], addr, query);
        queries.push(query);
    }

    // The h2c refusal needs curl with HTTP/2, which was asked for above.
    if curl {
        let proxy = engine["listener"].as_str().expect("listener");
        assert_h2c_refused(&world, &testbed, proxy);
    }

    world.stop_engine();
    let connections = testbed.recorder().connections();
    let qualified = queries.len();
    for query in queries {
        assert_h2_flow(&world, addr.port(), query);
        let target = format!("GET /hello?{query}");
        assert!(
            connections.iter().any(|connection| {
                connection.alpn.as_deref() == Some("h2") && connection.targets.contains(&target)
            }),
            "testbed did not record {target} on an h2 connection: {connections:?}"
        );
    }
    testbed.shutdown();
    world.assert_no_leftovers();
    eprintln!("HTTP/2 interop qualification: {qualified}/3 client cases passed");
    if qualifying(REQUIRE_ALL_ENV) {
        assert_eq!(
            qualified, 3,
            "all HTTP/2 clients are required; see the SKIPPED-ENV lines"
        );
        assert!(curl, "the h2c refusal needs curl with HTTP/2");
    }
}
