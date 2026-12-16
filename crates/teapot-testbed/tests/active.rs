//! The planted active issues on the wire (bn-1pp7): real loopback sockets for
//! the bytes (an injected header, a `Location`, a fix switch, one short real
//! delay) and the lab runtime over virtual TCP for the delays (virtual time:
//! a 6 s sleep costs no real time).
//!
//! The app state is per process, so the loopback tests take turns. The lab test
//! does not read the counters.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::{VirtualTcpListener, VirtualTcpStream};
use teapot_lab::driver::{Lab, name_task};
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::active::sim::MAX_SLEEP;
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::{self, Recorder, Testbed};

/// Hang guard for reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

static SERIAL: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    state::reset();
    g
}

fn raw(addr: SocketAddr, method: &str, target: &str, extra: &str) -> String {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    s.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

fn head_lines(reply: &str) -> Vec<&str> {
    reply
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .split("\r\n")
        .collect()
}

#[test]
fn an_injected_header_is_a_header_of_the_response_head() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let hit = raw(
        tb.http_addr(),
        "GET",
        "/app/vuln/crlf/lang?lang=en%0d%0aX-Injected%3A%201",
        "",
    );
    assert!(head_lines(&hit).contains(&"X-Injected: 1"), "{hit}");
    let safe = raw(
        tb.http_addr(),
        "GET",
        "/app/vuln/crlf/safe?lang=en%0d%0aX-Injected%3A%201",
        "",
    );
    assert!(!head_lines(&safe).contains(&"X-Injected: 1"), "{safe}");
    assert!(head_lines(&safe).contains(&"X-Preferred-Language: enX-Injected: 1"));
    tb.shutdown();
}

#[test]
fn redirects_cors_and_the_fix_switch_over_http() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let a = tb.http_addr();
    let r = raw(
        a,
        "GET",
        "/app/vuln/redirect/go?url=https%3A%2F%2Fexample.invalid%2F",
        "",
    );
    assert!(r.starts_with("HTTP/1.1 302"), "{r}");
    assert!(head_lines(&r).contains(&"Location: https://example.invalid/"));
    let c = raw(
        a,
        "GET",
        "/app/vuln/cors/data",
        "Origin: https://example.invalid\r\n",
    );
    assert!(head_lines(&c).contains(&"Access-Control-Allow-Origin: https://example.invalid"));

    let fixed = raw(a, "POST", "/app/_fix/redirect", "");
    assert!(fixed.contains("\"fixed\":true"), "{fixed}");
    let r = raw(
        a,
        "GET",
        "/app/vuln/redirect/go?url=https%3A%2F%2Fexample.invalid%2F",
        "",
    );
    assert!(head_lines(&r).contains(&"Location: /app/vuln/index"), "{r}");
    // Every answer of the section is hardened.
    assert!(head_lines(&r).contains(&"X-Content-Type-Options: nosniff"));

    let reset = raw(a, "POST", "/app/_reset", "");
    assert!(reset.contains("\"reset\":true"));
    let r = raw(
        a,
        "GET",
        "/app/vuln/redirect/go?url=https%3A%2F%2Fexample.invalid%2F",
        "",
    );
    assert!(head_lines(&r).contains(&"Location: https://example.invalid/"));
    tb.shutdown();
}

#[test]
fn a_real_delay_is_short_and_follows_the_requested_seconds() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let a = tb.http_addr();
    // 0.2 s on real time: the smallest wait that shows the delay is applied.
    let t = Instant::now();
    let r = raw(a, "GET", "/app/vuln/sqli/time?id=1%20AND%20SLEEP(0.2)", "");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(
        t.elapsed() >= Duration::from_millis(200),
        "waited {:?}",
        t.elapsed()
    );
    tb.shutdown();
}

/// What the client saw: the status line and the virtual time the answer took.
async fn lab_get(cx: &Cx, target: &str) -> (String, Duration) {
    let listener = VirtualTcpListener::new("127.0.0.1:80".parse().expect("addr"));
    let inject = listener.injector();
    let server = cx
        .spawn(move |cx| async move {
            name_task(&cx, "testbed accept loop");
            server::serve(cx, listener, None, Recorder::new()).await;
        })
        .expect("spawn");
    let client: SocketAddr = "127.0.0.1:40000".parse().expect("addr");
    let (mut near, far) = VirtualTcpStream::pair(client, "127.0.0.1:80".parse().expect("addr"));
    inject.inject(far, client);
    let start = cx.now();
    let req = format!("GET {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\n\r\n");
    near.write_all(req.as_bytes()).await.expect("write");
    near.flush().await.expect("flush");
    let mut got = Vec::new();
    near.read_to_end(&mut got).await.expect("read");
    let took = Duration::from_nanos(cx.now().as_nanos() - start.as_nanos());
    server.abort();
    let text = String::from_utf8_lossy(&got).into_owned();
    (text.lines().next().unwrap_or("").to_owned(), took)
}

#[test]
fn delays_run_on_the_lab_clock() {
    let _g = turn();
    let lab = Lab::new("active delays").max_steps(2_000_000);
    let run = lab.run(1, |cx| async move {
        let sql = lab_get(&cx, "/app/vuln/sqli/time?id=1%20AND%20SLEEP(6)").await;
        let cmd = lab_get(&cx, "/app/vuln/cmd/ping?host=127.0.0.1%3Bsleep%203").await;
        let constant = lab_get(&cx, "/app/vuln/time/constant?id=1").await;
        let plain = lab_get(&cx, "/app/vuln/sqli/time?id=1").await;
        let capped = lab_get(&cx, "/app/vuln/sqli/time?id=1%20AND%20SLEEP(9999)").await;
        (sql, cmd, constant, plain, capped)
    });
    let (sql, cmd, constant, plain, capped) = run.output;
    for (status, _) in [&sql, &cmd, &constant, &plain, &capped] {
        assert_eq!(status, "HTTP/1.1 200 OK");
    }
    assert!(
        sql.1 >= Duration::from_secs(6) && sql.1 < Duration::from_secs(7),
        "{:?}",
        sql.1
    );
    assert!(
        cmd.1 >= Duration::from_secs(3) && cmd.1 < Duration::from_secs(4),
        "{:?}",
        cmd.1
    );
    assert!(constant.1 >= Duration::from_millis(400) && constant.1 < Duration::from_secs(1));
    assert!(plain.1 < Duration::from_millis(100), "{:?}", plain.1);
    assert!(capped.1 >= MAX_SLEEP && capped.1 < MAX_SLEEP + Duration::from_secs(1));
    assert!(run.report.quiescent);
}
