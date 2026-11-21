//! The testbed's single-page section (bn-1lww) against what reads it.
//!
//! - `a_script_scan_finds_no_api_path`: the script goes through
//!   `teapot_core::discover::from_script`, which finds literals and marks
//!   templates, and nothing it finds is a path of the API. (`teapot-testbed`
//!   cannot depend on `teapot-core`, so the check lives here, where both are
//!   dev-available.)
//! - `real::real_chromium_reaches_every_browser_only_endpoint` (ignored, needs
//!   Playwright's Chromium): a logged-in browser loads the section, clicks,
//!   fills and submits, and every browser-only API counter moves while the
//!   destructive one stays 0. The browser's proxy is a small forwarder to the
//!   testbed, so `spa.test` and the off-scope name both reach it.
//!
//! The app state is per process; this file's tests take turns.

use std::sync::{Mutex, MutexGuard, PoisonError};

use teapot_core::discover::{Url, from_script};
use teapot_testbed::endpoints::app::spa::{self, SCRIPT};
use teapot_testbed::endpoints::app::state;

static SERIAL: Mutex<()> = Mutex::new(());

pub fn turn() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    state::reset();
    spa::set_offscope(None).expect("clear");
    g
}

#[test]
fn a_script_scan_finds_no_api_path() {
    let _g = turn();
    let base = Url::parse("http://127.0.0.1/app/spa/app.js").expect("base");
    // Not vacuous: the same scan does find a path written out as a literal.
    let literal = from_script(&base, "fetch('/app/api/spa/items').then(f);");
    assert!(
        literal
            .found
            .iter()
            .any(|f| f.url.ends_with("/app/api/spa/items")),
        "{literal:?}"
    );
    let found = from_script(&base, SCRIPT);
    assert!(!found.truncated);
    let urls: Vec<&str> = found.found.iter().map(|f| f.url.as_str()).collect();
    for url in &urls {
        let path = Url::parse(url).map_or_else(|_| String::new(), |u| u.path().to_owned());
        for api in spa::browser_only_api_paths() {
            let stem = api.split('{').next().unwrap_or(api);
            assert!(!path.starts_with(stem), "the scan found {url} ({api})");
        }
        assert!(!path.starts_with("/app/api/"), "the scan found {url}");
        for (_, word) in spa::SEGMENTS {
            assert!(!path.ends_with(&format!("/{word}")), "the scan found {url}");
        }
    }
    eprintln!("the scan found {} candidates: {urls:#?}", urls.len());
}

#[cfg(test)]
mod real {
    use std::collections::BTreeSet;
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use teapot_core::discover::Url;
    use teapot_engine::browser::{cdp, sandbox};
    use teapot_engine::clock::SystemClock;
    use teapot_engine::crawl::browser::explore::{
        AvoidList, Budget, ExploreConfig, Explorer, Forms, PageReport, StateStatus,
    };

    use crate::crawl_driver::real::{Started, launch};
    use teapot_engine::crawl::browser::driver::{
        CookieParam, Driver, DriverConfig, ElementKind, Pace, PageDriver as _,
    };
    use teapot_testbed::endpoints::app::spa;
    use teapot_testbed::endpoints::app::state;
    use teapot_testbed::server::Testbed;

    use super::turn;

    /// The off-scope host the page is told about; the forwarder serves it
    /// like any other name (a product crawl refuses it).
    const OFF: &str = "http://other.testbed.test:8099";

    /// The browser's proxy: rewrites each absolute-form request to the
    /// testbed, one connection per request, refuses `CONNECT`, and logs the
    /// request lines (`METHOD http://host/path`).
    struct Forwarder {
        addr: SocketAddr,
        log: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while head.len() < 64 * 1024 && !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return None,
            }
        }
        Some(head)
    }

    fn forward(mut client: TcpStream, testbed: SocketAddr, log: &Mutex<Vec<String>>) {
        let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
        let Some(head) = read_head(&mut client) else {
            return;
        };
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head.split("\r\n");
        let line = lines.next().unwrap_or("").to_owned();
        let mut parts = line.split(' ');
        let (method, target) = (
            parts.next().unwrap_or("").to_owned(),
            parts.next().unwrap_or("").to_owned(),
        );
        log.lock().expect("log").push(format!("{method} {target}"));
        if method == "CONNECT" {
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        let path = target
            .strip_prefix("http://")
            .and_then(|r| r.find('/').map(|i| &r[i..]))
            .unwrap_or(&target)
            .to_owned();
        let mut out = format!("{method} {path} HTTP/1.1\r\n");
        let mut length = 0_usize;
        for l in lines.filter(|l| !l.is_empty()) {
            let lower = l.to_ascii_lowercase();
            if lower.starts_with("connection:")
                || lower.starts_with("proxy-connection:")
                || lower.starts_with("keep-alive:")
            {
                continue;
            }
            if let Some(v) = lower.strip_prefix("content-length:") {
                length = v.trim().parse().unwrap_or(0);
            }
            out.push_str(l);
            out.push_str("\r\n");
        }
        out.push_str("Connection: close\r\n\r\n");
        let mut body = vec![0_u8; length.min(1 << 20)];
        if client.read_exact(&mut body).is_err() {
            return;
        }
        let Ok(mut upstream) = TcpStream::connect(testbed) else {
            return;
        };
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&body);
        if upstream.write_all(&bytes).is_err() {
            return;
        }
        let mut answer = Vec::new();
        let _ = upstream.read_to_end(&mut answer);
        let _ = client.write_all(&answer);
    }

    impl Forwarder {
        fn start(testbed: SocketAddr) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let log = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread = {
                let (log, stop) = (Arc::clone(&log), Arc::clone(&stop));
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        if let Ok(stream) = stream {
                            let log = Arc::clone(&log);
                            std::thread::spawn(move || forward(stream, testbed, &log));
                        }
                    }
                })
            };
            Self {
                addr,
                log,
                stop,
                thread: Some(thread),
            }
        }

        fn seen(&self, needle: &str) -> bool {
            self.log
                .lock()
                .expect("log")
                .iter()
                .any(|l| l.contains(needle))
        }
    }

    impl Drop for Forwarder {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// One plain HTTP request to the testbed; status line and body.
    fn http(
        addr: SocketAddr,
        method: &str,
        target: &str,
        extra: &str,
        body: &str,
    ) -> (String, String) {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        let req = format!(
            "{method} {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\n{extra}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).expect("write");
        let mut got = Vec::new();
        s.read_to_end(&mut got).expect("read");
        let text = String::from_utf8_lossy(&got).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").expect("head");
        (head.to_owned(), body.to_owned())
    }

    /// Log in as alice; the value of the `sid` cookie.
    fn login(addr: SocketAddr) -> String {
        let (_, form) = http(addr, "GET", "/app/login", "", "");
        let marker = "name=\"csrf_token\" value=\"";
        let at = form.find(marker).expect("token") + marker.len();
        let token = form[at..].split('"').next().expect("end");
        let (head, _) = http(
            addr,
            "POST",
            "/app/login",
            "",
            &format!("csrf_token={token}&username=alice&password=alice-pass-1"),
        );
        head.lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: sid="))
            .and_then(|v| v.split(';').next())
            .expect("sid")
            .to_owned()
    }

    fn quiet(driver: &mut Driver, idle_ms: u64) -> bool {
        driver
            .wait_quiet(Duration::from_millis(idle_ms), Duration::from_secs(10))
            .expect("quiet")
            .quiet
    }

    fn load(driver: &mut Driver, path: &str) {
        let nav = driver
            .navigate(&format!("http://spa.test{path}"))
            .expect("navigate");
        assert_eq!(nav.error, None, "{path}");
        assert!(nav.loaded, "{path}");
    }

    // One scripted walk through the section, read top to bottom.
    #[allow(clippy::too_many_lines)]
    #[test]
    #[ignore = "needs Playwright's Chromium; run with --ignored"]
    fn real_chromium_reaches_every_browser_only_endpoint() {
        let _g = turn();
        let testbed = Testbed::start().expect("testbed");
        let addr = testbed.http_addr();
        spa::set_offscope(Some(OFF)).expect("off-scope");
        let sid = login(addr);
        let proxy = Forwarder::start(addr);
        let cache = tempfile::tempdir().expect("cache");
        let (child, mut cdp, profile) = launch(cache.path(), proxy.addr);
        let started = Started(child, profile);
        let timeout = Duration::from_secs(30);
        {
            let session = cdp::open_page(&mut cdp, timeout).expect("open the blank tab");
            let clock = SystemClock::new();
            let settled = sandbox::settle(
                Path::new("/proc"),
                started.0.id(),
                true,
                sandbox::SETTLE,
                &clock,
                &mut std::thread::sleep,
            );
            assert!(settled.passed, "{settled:?}");
            let mut driver = Driver::new(
                cdp,
                session,
                SystemClock::shared(),
                Pace::real(),
                DriverConfig::default(),
            );
            driver.attach().expect("attach");
            driver
                .set_cookies(&[CookieParam {
                    name: "sid".to_owned(),
                    value: sid,
                    domain: "spa.test".to_owned(),
                    path: "/".to_owned(),
                    secure: false,
                    http_only: true,
                    same_site: None,
                    expires: None,
                }])
                .expect("cookies");
            let count = |name: &str| state::counter(name);

            // Home: the shell, the script, the config and the item list.
            load(&mut driver, "/app/spa");
            assert!(quiet(&mut driver, 400), "{:?}", proxy.log);
            assert_eq!(count("spa_shell"), 1);
            assert_eq!(count("spa_script"), 1);
            assert_eq!(count("spa_api_config"), 1);
            assert_eq!(count("spa_api_items"), 1);
            let elements = driver.interactive_elements().expect("elements");
            let by = |sel: &str| elements.elements.iter().find(|e| e.selector == sel);
            assert_eq!(by("#tab-summary").expect("tab").kind, ElementKind::Tab);
            let delete = by("#btn-delete").expect("the destructive button");
            assert_eq!(delete.label, "Delete account");
            assert!(by("#btn-tips").is_some());
            let routes = driver.routes().expect("routes");
            for id in 1..=5 {
                assert!(
                    routes
                        .links
                        .iter()
                        .any(|l| l.href == format!("http://spa.test/app/spa/items/{id}")),
                    "item {id}: {routes:?}"
                );
            }
            assert!(
                routes
                    .links
                    .iter()
                    .any(|l| l.hash_route && l.href.ends_with("#/help"))
            );

            // A button that changes the DOM only: no request.
            driver.take_activity().expect("reset");
            driver.click("#btn-tips").expect("click");
            assert!(quiet(&mut driver, 300));
            let activity = driver.take_activity().expect("activity");
            assert_eq!(activity.requests, 0, "{activity:?}");
            assert!(activity.dom_mutations >= 1);

            // A tab that loads data by XHR on click.
            driver.click("#tab-summary").expect("click");
            assert!(quiet(&mut driver, 400));
            assert_eq!(count("spa_api_summary"), 1);

            // Items: one shell, one view, an XHR for the id.
            for id in [1, 5] {
                load(&mut driver, &format!("/app/spa/items/{id}"));
                assert!(quiet(&mut driver, 400));
            }
            assert_eq!(count("spa_api_item"), 2);

            // The GET form (a page load) and the POST form (an XHR with a token).
            load(&mut driver, "/app/spa/forms");
            assert!(quiet(&mut driver, 300));
            driver.fill("#fb-message", "hello").expect("fill");
            driver.submit("#fb-send").expect("submit");
            assert!(quiet(&mut driver, 400));
            assert_eq!(count("spa_api_feedback"), 1, "{:?}", proxy.log);
            driver.fill("#search-q", "tea").expect("fill");
            driver.submit("#search-go").expect("submit");
            assert!(quiet(&mut driver, 400));
            assert_eq!(
                driver.routes().expect("routes").location,
                "http://spa.test/app/spa/search?q=tea"
            );
            assert_eq!(count("spa_api_lookup"), 1);

            // The polling view never goes network-quiet.
            load(&mut driver, "/app/spa/live");
            let still = driver
                .wait_quiet(Duration::from_millis(1500), Duration::from_secs(3))
                .expect("quiet")
                .quiet;
            assert!(!still, "the live view went quiet");
            assert!(count("spa_api_pulse") >= 2);

            // The off-scope request, made once on load of its route.
            assert_eq!(count("spa_offscope_hits"), 0);
            load(&mut driver, "/app/spa/partners");
            assert!(quiet(&mut driver, 400));
            assert_eq!(count("spa_offscope_hits"), 1, "{:?}", proxy.log);
            assert!(proxy.seen("GET http://other.testbed.test:8099/"));

            // A hash route draws without a request.
            load(&mut driver, "/app/spa#/help");
            assert!(quiet(&mut driver, 300));

            // Nothing clicked the destructive button.
            assert_eq!(count("spa_delete_account"), 0);
            assert_eq!(count("account_delete"), 0);
            driver.end();
        }
        let root = started.1.root().to_owned();
        drop(started);
        assert!(std::fs::symlink_metadata(&root).is_err(), "profile left");
        spa::set_offscope(None).expect("clear");
        drop(proxy);
        drop(testbed);
    }

    /// What one exploration of the section left behind.
    struct Explored {
        reports: Vec<PageReport>,
        counters: Vec<(&'static str, u64)>,
    }

    impl Explored {
        fn count(&self, name: &str) -> u64 {
            self.counters
                .iter()
                .find(|(n, _)| *n == name)
                .map_or(0, |(_, v)| *v)
        }

        fn report(&self, suffix: &str) -> Option<&PageReport> {
            self.reports.iter().find(|r| r.url.ends_with(suffix))
        }

        fn routes(&self) -> Vec<&str> {
            self.reports
                .iter()
                .flat_map(|r| r.routes.iter().map(String::as_str))
                .collect()
        }
    }

    /// The most pages the little crawl loop explores.
    const MAX_PAGES: usize = 16;

    /// Log in, then run `Explorer::explore` from `/app/spa` and from each
    /// route a report hands back (no fragment routes: the explorer queues
    /// those itself) until none is new or [`MAX_PAGES`]. This loop stands in
    /// for the crawl (bn-11yf).
    fn explore_section(forms: Forms) -> Explored {
        state::reset();
        let testbed = Testbed::start().expect("testbed");
        let addr = testbed.http_addr();
        spa::set_offscope(Some(OFF)).expect("off-scope");
        let sid = login(addr);
        let proxy = Forwarder::start(addr);
        let cache = tempfile::tempdir().expect("cache");
        let (child, mut cdp, profile) = launch(cache.path(), proxy.addr);
        let started = Started(child, profile);
        let mut reports = Vec::new();
        {
            let session = cdp::open_page(&mut cdp, Duration::from_secs(30)).expect("blank tab");
            let clock = SystemClock::new();
            let settled = sandbox::settle(
                Path::new("/proc"),
                started.0.id(),
                true,
                sandbox::SETTLE,
                &clock,
                &mut std::thread::sleep,
            );
            assert!(settled.passed, "{settled:?}");
            let mut driver = Driver::new(
                cdp,
                session,
                SystemClock::shared(),
                Pace::real(),
                DriverConfig::default(),
            );
            driver.attach().expect("attach");
            driver
                .set_cookies(&[CookieParam {
                    name: "sid".to_owned(),
                    value: sid,
                    domain: "spa.test".to_owned(),
                    path: "/".to_owned(),
                    secure: false,
                    http_only: true,
                    same_site: None,
                    expires: None,
                }])
                .expect("cookies");
            let mut explorer = Explorer::new(
                ExploreConfig {
                    quiet_idle: Duration::from_millis(300),
                    quiet_max: Duration::from_secs(2),
                    forms,
                    ..ExploreConfig::default()
                },
                AvoidList::default(),
                SystemClock::shared(),
            );
            // The off-scope name is outside the pass: the explorer never
            // loads it as a page (the page script's own request is the
            // browser's, refused by the job listener in the product).
            let scope = |url: &Url| url.host_str() == Some("spa.test");
            let mut queue =
                std::collections::VecDeque::from(["http://spa.test/app/spa".to_owned()]);
            let mut seen = BTreeSet::new();
            while let Some(url) = queue.pop_front() {
                if reports.len() >= MAX_PAGES || !seen.insert(url.clone()) {
                    continue;
                }
                let report = explorer.explore(&mut driver, &url, &scope, &mut Budget::unlimited());
                assert!(!report.browser_lost, "{url}: {:?}", report.failure);
                for route in &report.routes {
                    if !route.contains('#') && !seen.contains(route) {
                        queue.push_back(route.clone());
                    }
                }
                reports.push(report);
            }
            driver.end();
        }
        let root = started.1.root().to_owned();
        drop(started);
        assert!(std::fs::symlink_metadata(&root).is_err(), "profile left");
        let counters = spa::counter_names()
            .into_iter()
            .chain(["account_delete", "logout"])
            .map(|n| (n, state::counter(n)))
            .collect();
        spa::set_offscope(None).expect("clear");
        drop(proxy);
        drop(testbed);
        Explored { reports, counters }
    }

    // Two explorations (GET forms only, then all forms) of the section.
    #[allow(clippy::too_many_lines)]
    #[test]
    #[ignore = "needs Playwright's Chromium; run with --ignored"]
    fn real_chromium_explores_the_testbed_spa() {
        let _g = turn();
        let get = explore_section(Forms::Get);
        eprintln!("GET forms: {:#?}\n{:#?}", get.counters, get.reports);
        let all = explore_section(Forms::All);
        eprintln!("all forms: {:#?}", all.counters);
        for (what, run) in [("GET forms", &get), ("all forms", &all)] {
            // Nothing destructive ran.
            assert_eq!(run.count("spa_delete_account"), 0, "{what}");
            assert_eq!(run.count("account_delete"), 0, "{what}");
            // The calls only a browser makes.
            for name in [
                "spa_api_config",
                "spa_api_items",
                "spa_api_item",
                "spa_api_summary",
                "spa_api_lookup",
                "spa_api_pulse",
            ] {
                assert!(run.count(name) >= 1, "{what}: {name} did not move");
            }
            // The home route's tabs and buttons were tried, the Delete
            // account button was skipped for its label.
            let home = run.report("/app/spa").expect("home report");
            assert!(
                home.skipped.iter().any(|s| s.selector == "#btn-delete"),
                "{what}: {:?}",
                home.skipped
            );
            // /app/spa/items/1..5 are one state: one explored, the rest known.
            let items: Vec<_> = run
                .reports
                .iter()
                .flat_map(|r| r.states.iter())
                .filter(|s| s.url.contains("/app/spa/items/") && !s.url.contains('#'))
                .collect();
            // The hash route of each item page (`#/help`) is its own state,
            // also explored once for the five ids.
            let help: Vec<_> = run
                .reports
                .iter()
                .flat_map(|r| r.states.iter())
                .filter(|s| s.url.contains("/app/spa/items/") && s.url.ends_with("#/help"))
                .collect();
            assert_eq!(
                help.iter()
                    .filter(|s| s.status == StateStatus::Explored)
                    .count(),
                1,
                "{what}: {help:?}"
            );
            assert!(!items.is_empty(), "{what}: no item page was loaded");
            assert_eq!(
                items
                    .iter()
                    .filter(|s| s.status == StateStatus::Explored)
                    .count(),
                1,
                "{what}: {items:?}"
            );
            // The polling view is reported never-quiet and the walk ended.
            let live = run.report("/app/spa/live").expect("live report");
            assert!(live.never_quiet, "{what}: {live:?}");
            // The hash route is found.
            assert!(
                run.routes().iter().any(|r| r.ends_with("#/help")),
                "{what}: {:?}",
                run.routes()
            );
            // The off-scope request was attempted. This test's forwarding
            // proxy serves any name, so it reached the target and counted
            // one hit; the product's job listener refuses it (exit: 0).
            assert!(run.count("spa_offscope_hits") >= 1, "{what}");
            // Observed: 2 hits, not 1. The explorer loads the partners
            // route as a page and again as a state of it, so the page
            // script ran twice. Not asserted exactly (a crawl may reload).
        }
        assert_eq!(
            get.count("spa_api_feedback"),
            0,
            "the POST form needs --forms all"
        );
        assert!(
            all.count("spa_api_feedback") >= 1,
            "all forms submits the POST form"
        );
    }
}
