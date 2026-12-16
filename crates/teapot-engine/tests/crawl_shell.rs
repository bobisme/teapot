//! bn-3572: the crawl mode guess on the testbed's real bytes.
//!
//! `teapot_core::crawl::shell::is_js_shell` is pure and has its literal
//! table tests in core. `teapot-core` does not depend on `teapot-testbed`,
//! so the check on the testbed's own pages lives here, where both are
//! available: a loopback testbed serves `/app/spa` (the single-page shell,
//! behind the login) and `/app/login` (a server-rendered form); the bytes of
//! each go through the function. The static article is a literal in core.
//!
//! The testbed's app state is per process and this binary has one test.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use teapot_core::crawl::shell::{self, ReasonCode};
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard only (WORKER rule 11); nothing asserts a duration.
const GUARD: Duration = Duration::from_secs(30);

/// One request, `Connection: close`: the whole response as bytes.
fn exchange(at: SocketAddr, request: &str) -> Vec<u8> {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    got
}

/// The body of a response (after the blank line). The testbed's pages are
/// sent with a `Content-Length`, not chunked.
fn body(response: &[u8]) -> &[u8] {
    let at = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a header end");
    &response[at + 4..]
}

fn get(at: SocketAddr, path: &str, cookie: Option<&str>) -> Vec<u8> {
    let cookie = cookie.map_or_else(String::new, |c| format!("Cookie: sid={c}\r\n"));
    exchange(
        at,
        &format!("GET {path} HTTP/1.1\r\nHost: {at}\r\n{cookie}Connection: close\r\n\r\n"),
    )
}

/// Logs the testbed's alice in; her `sid` cookie value.
fn login(at: SocketAddr) -> String {
    let form = String::from_utf8_lossy(&get(at, "/app/login", None)).into_owned();
    let marker = "name=\"csrf_token\" value=\"";
    let start = form.find(marker).expect("a token") + marker.len();
    let token = &form[start..start + form[start..].find('"').expect("quote")];
    let fields =
        format!("username=alice&password=alice-pass-1&csrf_token={token}&next=%2Fapp%2Fspa");
    let posted = String::from_utf8_lossy(&exchange(
        at,
        &format!(
            "POST /app/login HTTP/1.1\r\nHost: {at}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{fields}",
            fields.len()
        ),
    ))
    .into_owned();
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .unwrap_or_else(|| panic!("no session cookie: {posted}"));
    line["set-cookie: sid=".len()..]
        .split(';')
        .next()
        .expect("value")
        .trim()
        .to_owned()
}

#[test]
fn the_testbed_spa_shell_is_a_shell_and_its_login_page_is_not() {
    let testbed = Testbed::start().expect("testbed");
    let at = testbed.http_addr();

    let sid = login(at);
    let spa = get(at, "/app/spa", Some(&sid));
    let spa = body(&spa);
    assert!(
        String::from_utf8_lossy(spa).contains("id=\"root\""),
        "the shell, not a redirect: {}",
        String::from_utf8_lossy(spa)
    );
    let reason = shell::is_js_shell(spa).expect("the testbed SPA shell is a shell");
    assert_eq!(reason.code, ReasonCode::MountElement);
    assert_eq!(reason.mount, Some("#root"));
    assert_eq!(reason.scripts, 1);

    let login_page = get(at, "/app/login", None);
    let login_page = body(&login_page);
    assert!(String::from_utf8_lossy(login_page).contains("<form"));
    assert_eq!(shell::is_js_shell(login_page), None, "the login page");
}
