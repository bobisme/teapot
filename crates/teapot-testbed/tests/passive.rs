//! The planted passive issues and clean pages over real loopback sockets
//! (bn-1pxa): every catalogue row answers on the wire as the catalogue says.
//!
//! The section keeps no state and no counter, so the tests need no turn; they
//! also read the M4 counter `app_requests` only through the section's own
//! requests, which they count.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::passive;
use teapot_testbed::server::Testbed;

/// Hang guard for reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

struct Reply {
    status: u16,
    head: String,
    body: String,
}

fn call(addr: SocketAddr, method: &str, target: &str, headers: &[(&str, &str)]) -> Reply {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\nContent-Length: 0\r\n"
    );
    for (n, v) in headers {
        req.push_str(n);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    s.read_to_end(&mut got).expect("read");
    let text = String::from_utf8_lossy(&got).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("head");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn has_header(r: &Reply, name: &str) -> bool {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    r.head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with(&prefix))
}

#[test]
fn every_planted_row_answers_as_catalogued() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    // This group's rows only: the chain holds the other groups' too (bn-1pp7).
    let rows = passive::EXPECTED;
    // 41, bn-nrr8's two SameSite-across-pages rows, and bn-g3fx's three
    // cookies.no-secure rows (the SameSite controls and the planted
    // later-form's cookie, none Secure so they reach an http jar).
    assert_eq!(rows.len(), 47);
    for p in rows {
        let r = call(addr, p.method, p.path, p.request);
        assert_eq!(r.status, p.status, "{}", p.key);
        let text = format!("{}\n{}", r.head, r.body);
        assert!(text.contains(p.present), "{}: {}", p.key, p.present);
        if !p.absent.is_empty() {
            assert!(!has_header(&r, p.absent), "{}: {}", p.key, p.absent);
        }
    }
}

#[test]
fn every_clean_row_answers_with_its_trap() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for c in passive::CLEAN {
        let r = call(addr, c.method, c.path, c.request);
        assert_eq!(r.status, c.status, "{}", c.key);
        let text = format!("{}\n{}", r.head, r.body);
        assert!(text.contains(c.trap), "{}: {}", c.key, c.trap);
    }
}

#[test]
fn the_index_is_the_seed_and_head_and_post_work() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let index = call(addr, "GET", "/app/passive/", &[]);
    assert_eq!(index.status, 200);
    assert!(index.body.contains("href=\"/app/passive/headers/bare\""));
    let head = call(addr, "HEAD", "/app/passive/clean/headers", &[]);
    assert_eq!(head.status, 200);
    assert_eq!(head.body, "");
    assert!(has_header(&head, "Content-Security-Policy"));
    let post = call(addr, "POST", "/app/passive/csrf/transfer", &[]);
    assert_eq!(post.status, 200);
    // A method the page does not take is a 405 with Allow, as everywhere in /app/.
    let put = call(addr, "PUT", "/app/passive/clean/headers", &[]);
    assert_eq!(put.status, 405);
    assert!(has_header(&put, "Allow"));
}

#[test]
fn the_two_cookies_of_the_prefix_page_arrive_as_two_headers() {
    let tb = Testbed::start().expect("start");
    let r = call(tb.http_addr(), "GET", "/app/passive/cookies/prefix", &[]);
    let cookies = r
        .head
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .count();
    assert_eq!(cookies, 2);
}
