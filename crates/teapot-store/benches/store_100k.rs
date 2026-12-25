//! Storage benchmark at 100,000 flows (bn-2js).
//!
//! Builds one realistic project through the real writer with the indexer
//! running, then measures it against the plan's storage targets and prints a
//! report (the numbers in `notes/m1-storage-benchmark.md` are copied from it).
//!
//! ```text
//! cargo bench -p teapot-store --bench store_100k
//! ```
//!
//! Knobs (environment): `STORE_BENCH_FLOWS` (default 100000),
//! `STORE_BENCH_THREADS` (capture threads, default 8), `STORE_BENCH_PACE`
//! (total flows a second; default 0 = as fast as the writer takes them),
//! `STORE_BENCH_BODY_PERCENT` (scales every generated body size except the 300 to 500 KB ones, default
//! 100), `STORE_BENCH_SEGMENT` (pause every N flows until the WAL can restart, see
//! the note; default 0 = never), `STORE_BENCH_KEEP=1` (keep the project
//! afterwards),
//! `STORE_BENCH_MAX_MB` (disk guard, default 1500: the run stops and cleans
//! up when the data directory passes it), `STORE_BENCH_MIGRATE=1` (then time
//! the schema 24 upgrade of the same project and query it again, bn-3mos),
//! and the experiment
//! `STORE_BENCH_CHECKPOINT=restart|truncate|full` with
//! `STORE_BENCH_CHECKPOINT_MS` (default 1000): a second checkpointer, see
//! `notes/m1-storage-benchmark.md`.
//!
//! The data lives under `target/store-100k-bench/` (a real disk, not the RAM
//! `/tmp`) and is removed at the end, also when the run panics. A run killed
//! without unwinding can leave its own scratch directory behind. With
//! `cargo test --benches` the program does nothing.
//!
//! # The corpus (deterministic: flow `i` is the same every run)
//!
//! * 40 % browsing: 12 hosts (a few busy, many quiet), GET with a few POSTs.
//!   Of the browsing flows 45 % HTML pages, 25 % JSON API answers, 10 %
//!   script and style files, 12.5 % images (random bytes: binary), 5 %
//!   gzip-compressed HTML (`Content-Encoding: gzip`, stored blocks), the
//!   rest redirects, 304s, 404 pages and a few 5xx. Every body is unique.
//!   One flow in 1000 has a body of 300 to 500 KB, so it is a blob file
//!   (half text, half binary).
//! * 60 % fuzz output against two hosts, four endpoints (search, login,
//!   item lookup, JSON query) with unique request payloads. 80 % of the
//!   answers are one of 30 fixed pages (so duplicates by hash), 20 % are
//!   such a page with the payload reflected (unique).
//! * 0.5 % replays, 5 % of fuzz and 2 % of browsing requests carry an
//!   `Authorization` header, and durations run from a few ms to 5 s.
//!
//! No wall-clock assertion is made anywhere; the program only checks that
//! the answers equal what the generator knows they must be.

#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::suboptimal_flops,
    clippy::map_unwrap_or,
    clippy::struct_excessive_bools,
    clippy::missing_const_for_fn,
    clippy::duration_suboptimal_units,
    clippy::unchecked_time_subtraction,
    clippy::single_match_else,
    clippy::format_push_string,
    clippy::type_complexity
)] // reason: a measurement program: float rates and short counters, one long `main`

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use teapot_core::filter::Filter;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_store::backup::{GcGate, backup};
use teapot_store::blob::BlobConfig;
use teapot_store::index::{IndexStatus, Indexer, IndexerConfig, IndexerState};
use teapot_store::lock::EngineLock;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::{BodyRead, FlowReader, ListOptions, MAX_LIMIT, ScanLimits};
use teapot_store::queue::{CommitMark, CommitWatch, MarkState, Sender};
use teapot_store::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::verify::{VerifyOptions, verify};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

const T0: OffsetDateTime = time::macros::datetime!(2026-11-19 10:00:00 UTC);

// ---------------------------------------------------------------------------
// Small tools.

/// Splitmix64: a deterministic mixer, so flow `i` is the same every run.
const fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 = mix(self.0);
        self.0
    }
    /// Uniform in `0..n`.
    const fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// Log-uniform in `lo..hi` (small sizes are likelier, as on the web).
    fn log_between(&mut self, lo: u64, hi: u64) -> u64 {
        let u = (self.next() >> 11) as f64 / (1u64 << 53) as f64;
        let l = (lo as f64).ln();
        let h = (hi as f64).ln();
        (l + u * (h - l)).exp() as u64
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn mb(bytes: u64) -> f64 {
    bytes as f64 / 1e6
}

/// `p` in 0..=100 of a sorted slice.
fn pct(sorted: &[Duration], p: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    sorted[((sorted.len() - 1) * p).div_ceil(100).min(sorted.len() - 1)]
}

fn dist(mut v: Vec<Duration>) -> String {
    v.sort();
    format!(
        "n={} p50 {:.2} ms, p95 {:.2} ms, p99 {:.2} ms, max {:.2} ms",
        v.len(),
        ms(pct(&v, 50)),
        ms(pct(&v, 95)),
        ms(pct(&v, 99)),
        ms(pct(&v, 100)),
    )
}

/// Allocated bytes under `path` (blocks, so a sparse or preallocated file is
/// counted as the disk counts it).
fn disk_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_dir() {
        std::fs::read_dir(path)
            .map(|rd| rd.flatten().map(|e| disk_bytes(&e.path())).sum())
            .unwrap_or(0)
    } else {
        meta.blocks() * 512
    }
}

fn file_bytes(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

fn file_count(path: &Path) -> u64 {
    std::fs::read_dir(path).map_or(0, |rd| {
        rd.flatten()
            .map(|e| {
                let p = e.path();
                if p.is_dir() { file_count(&p) } else { 1 }
            })
            .sum()
    })
}

/// Asks the kernel to drop the cached pages of every file under `path`
/// (clean pages only, so each file is synced first). Needs no privilege.
fn drop_cache(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.is_dir() {
        if let Ok(rd) = std::fs::read_dir(path) {
            for e in rd.flatten() {
                drop_cache(&e.path());
            }
        }
    } else if meta.is_file()
        && let Ok(f) = File::open(path)
    {
        let _ = f.sync_all();
        let _ = rustix::fs::fadvise(&f, 0, None, rustix::fs::Advice::DontNeed);
    }
}

fn read_proc(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn status_kb(field: &str) -> u64 {
    read_proc("/proc/self/status")
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|l| {
            l.trim_start_matches(':')
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

fn machine_state(label: &str) {
    let load = read_proc("/proc/loadavg");
    let psi = read_proc("/proc/pressure/cpu");
    println!(
        "machine {label}: loadavg {} | cpu pressure {}",
        load.trim(),
        psi.lines().next().unwrap_or("n/a")
    );
}

// ---------------------------------------------------------------------------
// The corpus.

const WORDS: usize = 3000;

/// A vocabulary of pseudo-words (so text is not one repeated sentence).
fn vocab() -> &'static Vec<String> {
    static V: OnceLock<Vec<String>> = OnceLock::new();
    V.get_or_init(|| {
        const SYL: [&str; 24] = [
            "ba", "re", "to", "mi", "ka", "lo", "su", "ne", "di", "pa", "ro", "li", "ve", "mo",
            "ta", "shi", "gu", "fa", "ze", "ko", "an", "el", "or", "in",
        ];
        let mut rng = Rng(7);
        (0..WORDS)
            .map(|_| {
                let n = 1 + rng.below(3);
                (0..=n).map(|_| SYL[rng.below(24) as usize]).collect()
            })
            .collect()
    })
}

fn words(rng: &mut Rng, out: &mut Vec<u8>, target: usize) {
    let v = vocab();
    while out.len() < target {
        let w = &v[rng.below(WORDS as u64) as usize];
        out.extend_from_slice(w.as_bytes());
        out.push(if rng.below(14) == 0 { b'\n' } else { b' ' });
    }
    out.truncate(target);
}

/// What a flow is. Decides body, type and the answers the checks expect.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Html,
    Json,
    Asset,
    Image,
    GzipHtml,
    Redirect,
    NotModified,
    NotFoundPage,
    ServerError,
    LargeText,
    LargeBinary,
    /// Fuzz answer: template `t`, byte for byte shared with its kin.
    FuzzDup(u8),
    /// Fuzz answer: template `t` with the payload reflected (unique).
    FuzzUnique(u8),
}

const HOSTS: [&str; 12] = [
    "www.shop.test",
    "static.shop.test",
    "api.shop.test",
    "cdn.shop.test",
    "accounts.shop.test",
    "img.shop.test",
    "analytics.thirdparty.test",
    "fonts.thirdparty.test",
    "ads.thirdparty.test",
    "news.example.test",
    "blog.example.test",
    "docs.example.test",
];

const PAYLOADS: [&str; 16] = [
    "%27%20OR%201%3D1--",
    "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "..%2F..%2Fetc%2Fpasswd",
    "admin%27--",
    "%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
    "%24%7Bjndi%3Aldap%3A%2F%2Fx%7D",
    "%0d%0aSet-Cookie%3Ax%3Dy",
    "1%3BSELECT%20pg_sleep(5)",
    "%7B%7B7*7%7D%7D",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "%00",
    "null",
    "-1",
    "99999999999",
    "test",
    "%25s%25s%25s",
];

/// Everything the checks need to know about flow `i` without its body.
#[derive(Clone, Debug)]
struct Spec {
    i: u64,
    kind: Kind,
    fuzz: bool,
    host: &'static str,
    method: &'static str,
    path: String,
    query: String,
    status: u16,
    dur_us: u64,
    origin: Origin,
    auth: bool,
    canary: bool,
    basket: bool,
    /// Fuzz endpoint 0 to 3 (browsing: 9).
    endpoint: u8,
    payload: usize,
}

impl Spec {
    const fn is_5xx(&self) -> bool {
        self.status / 100 == 5
    }
    /// `time:` is the response body's end minus the request's start, so a
    /// response with no body has no duration to filter on.
    const fn timed(&self) -> bool {
        !matches!(self.kind, Kind::Redirect | Kind::NotModified)
    }
    fn invalid_credentials(&self) -> bool {
        matches!(self.kind, Kind::FuzzDup(0) | Kind::FuzzUnique(0))
    }
}

/// Status of fuzz template `t`.
const fn template_status(t: u8) -> u16 {
    match t % 10 {
        0..=3 | 9 => 200,
        4 | 5 => 404,
        6 => 403,
        7 => 500,
        _ => 400,
    }
}

const fn status_name(s: u16) -> &'static str {
    match s {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    }
}

fn spec(i: u64) -> Spec {
    let h = mix(i ^ 0xabcd_ef01);
    let mut rng = Rng(h);
    let fuzz = h % 100 < 60;
    let dur_ms = match rng.below(100) {
        0..=69 => 5 + rng.below(195),
        70..=94 => 200 + rng.below(800),
        95..=98 => 1000 + rng.below(1000),
        _ => 2000 + rng.below(3000),
    };
    // Odd microseconds: never exactly on a 1 s or 2 s boundary.
    let dur_us = dur_ms * 1000 + 137;
    let replay = rng.below(200) == 0 && i > 200;
    let origin = if replay {
        Origin::Replay
    } else if fuzz {
        Origin::Fuzz
    } else {
        Origin::Proxy
    };
    if fuzz {
        let endpoint = rng.below(4) as u8;
        let t = rng.below(30) as u8;
        let dup = rng.below(100) < 80;
        let payload = rng.below(PAYLOADS.len() as u64) as usize;
        let (host, method, path, query) = match endpoint {
            0 => (
                "app.target.test",
                "GET",
                "/search".to_owned(),
                format!("q={}-{i}", PAYLOADS[payload]),
            ),
            1 => (
                "app.target.test",
                "POST",
                "/login".to_owned(),
                String::new(),
            ),
            2 => (
                "api.target.test",
                "GET",
                format!("/api/v1/items/{}", rng.below(500)),
                format!("expand={}", PAYLOADS[payload]),
            ),
            _ => (
                "api.target.test",
                "POST",
                "/api/v1/query".to_owned(),
                String::new(),
            ),
        };
        // Template 0 is the login failure and only the login endpoint hits
        // it, so `body:"Invalid credentials"` is one body for many flows.
        let t = if endpoint == 1 && rng.below(100) < 85 {
            0
        } else {
            t
        };
        return Spec {
            i,
            kind: if dup {
                Kind::FuzzDup(t)
            } else {
                Kind::FuzzUnique(t)
            },
            fuzz,
            host,
            method,
            path,
            query,
            status: template_status(t),
            dur_us,
            origin,
            auth: rng.below(20) == 0,
            canary: false,
            basket: false,
            endpoint,
            payload,
        };
    }
    // Browsing. Busy hosts first (min of two draws).
    let hi = rng.below(12).min(rng.below(12)) as usize;
    let r = rng.below(1000);
    let mut kind = match r {
        0..=449 => Kind::Html,
        450..=699 => Kind::Json,
        700..=799 => Kind::Asset,
        800..=924 => Kind::Image,
        925..=974 => Kind::GzipHtml,
        975..=989 => Kind::Redirect,
        990..=996 => Kind::NotFoundPage,
        997..=998 => Kind::NotModified,
        _ => Kind::ServerError,
    };
    if i % 1000 == 17 {
        kind = Kind::LargeText;
    } else if i % 1000 == 517 {
        kind = Kind::LargeBinary;
    }
    let status = match kind {
        Kind::Redirect => 302,
        Kind::NotModified => 304,
        Kind::NotFoundPage => 404,
        Kind::ServerError => 500,
        _ => 200,
    };
    let canary = matches!(kind, Kind::Html) && i % 1500 == 3;
    let basket = matches!(kind, Kind::Html) && rng.below(10) < 3;
    let (method, path) = match kind {
        Kind::Html | Kind::GzipHtml => ("GET", format!("/products/{}", rng.below(20000))),
        Kind::Json => {
            if rng.below(100) < 6 {
                ("POST", format!("/api/v2/cart/{}", rng.below(5000)))
            } else {
                ("GET", format!("/api/v2/items/{}", rng.below(20000)))
            }
        }
        Kind::Asset => ("GET", format!("/static/app-{}.js", rng.below(900))),
        Kind::Image | Kind::LargeBinary => ("GET", format!("/img/p{}.png", rng.below(9000))),
        Kind::LargeText => ("GET", "/static/vendor.bundle.js".to_owned()),
        Kind::Redirect => ("GET", format!("/go/{}", rng.below(300))),
        _ => ("GET", format!("/page/{}", rng.below(900))),
    };
    let query = if rng.below(4) == 0 {
        format!("ref=home&v={}", rng.below(100))
    } else {
        String::new()
    };
    Spec {
        i,
        kind,
        fuzz,
        host: HOSTS[hi],
        method,
        path,
        query,
        status,
        dur_us,
        origin,
        auth: rng.below(50) == 0,
        canary,
        basket,
        endpoint: 9,
        payload: 0,
    }
}

/// The 30 fuzz answer pages, built once.
fn templates() -> &'static Vec<Vec<u8>> {
    static T: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    T.get_or_init(|| {
        (0..30u64)
            .map(|t| {
                let mut rng = Rng(1000 + t);
                let mut out = if t == 0 {
                    b"<html><body><h1>Login</h1><p class=err>Invalid credentials</p>\n".to_vec()
                } else if t % 2 == 1 {
                    format!("{{\"error\":\"template {t}\",\"detail\":\"").into_bytes()
                } else {
                    format!("<html><body><h1>Result page {t}</h1>\n").into_bytes()
                };
                let size = rng.log_between(500, 3000) as usize;
                words(&mut rng, &mut out, size);
                out.extend_from_slice(if t % 2 == 1 && t != 0 {
                    b"\"}"
                } else {
                    b"</body></html>"
                });
                out
            })
            .collect()
    })
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut crc = 0xffff_ffff_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    let crc = !crc;
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let mut chunks = data.chunks(65_535).peekable();
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let len = u16::try_from(chunk.len()).expect("chunk");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_le_bytes());
    out
}

struct Built {
    flow: Flow,
}

fn headers(list: &[(&str, String)]) -> Headers {
    list.iter().map(|(k, v)| (*k, v.as_bytes())).collect()
}

fn dest(host: &'static str) -> Destination {
    Destination {
        scheme: Scheme::Https,
        host: host.to_owned(),
        port: 443,
    }
}

/// Builds the flow for `sp`; `scale` is the body size percentage.
fn build(sp: &Spec, scale: u64) -> Built {
    let mut rng = Rng(mix(sp.i) ^ 0x5151);
    let size =
        |rng: &mut Rng, lo: u64, hi: u64| (rng.log_between(lo, hi) * scale / 100).max(16) as usize;
    let i = sp.i;
    let start = T0 + time::Duration::milliseconds(i64::try_from(i * 20).expect("i"));
    let dur = time::Duration::microseconds(i64::try_from(sp.dur_us).expect("dur"));
    let ttfb = dur / 3;

    // Response body and type.
    let (ctype, encoding, body): (&str, Option<&str>, Option<Vec<u8>>) = match sp.kind {
        Kind::Html => {
            let mut b = b"<!doctype html><html><head><title>".to_vec();
            words(&mut rng, &mut b, 40);
            b.extend_from_slice(b"</title></head><body>");
            if sp.canary {
                b.extend_from_slice(format!("<p>ref zxqv-canary-{i}</p>").as_bytes());
            }
            if sp.basket {
                b.extend_from_slice(b"<button>Add to basket</button>");
            }
            let n = size(&mut rng, 600, 12_000);
            let target = b.len() + n;
            words(&mut rng, &mut b, target);
            b.extend_from_slice(format!("<!-- {i} --></body></html>").as_bytes());
            ("text/html; charset=utf-8", None, Some(b))
        }
        Kind::GzipHtml => {
            let mut b = format!("<html><body><p>item {i}</p>").into_bytes();
            let n = size(&mut rng, 600, 8_000);
            let target = b.len() + n;
            words(&mut rng, &mut b, target);
            b.extend_from_slice(b"</body></html>");
            ("text/html", Some("gzip"), Some(gzip(&b)))
        }
        Kind::Json | Kind::ServerError => {
            let mut b = format!("{{\"id\":{i},\"items\":[\"").into_bytes();
            let n = size(&mut rng, 150, 4_000);
            let target = b.len() + n;
            words(&mut rng, &mut b, target);
            b.extend_from_slice(b"\"]}");
            ("application/json", None, Some(b))
        }
        Kind::NotFoundPage => (
            "text/html",
            None,
            Some(b"<html><body><h1>404</h1><p>Page not found</p></body></html>".to_vec()),
        ),
        Kind::Asset => {
            let mut b = format!("/* build {i} */\n(function(){{var a=\"").into_bytes();
            let n = size(&mut rng, 2_000, 24_000);
            let target = b.len() + n;
            words(&mut rng, &mut b, target);
            b.extend_from_slice(b"\";})();");
            ("text/javascript", None, Some(b))
        }
        Kind::Image => {
            let n = size(&mut rng, 1_500, 20_000);
            let mut b = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
            while b.len() < n {
                b.extend_from_slice(&rng.next().to_le_bytes());
            }
            b.truncate(n);
            ("image/png", None, Some(b))
        }
        Kind::LargeText => {
            let mut b = format!("/* vendor {i} */ var v=\"").into_bytes();
            let target = (rng.log_between(300_000, 500_000)) as usize;
            words(&mut rng, &mut b, target);
            ("text/javascript", None, Some(b))
        }
        Kind::LargeBinary => {
            let n = (rng.log_between(300_000, 500_000)) as usize;
            let mut b = vec![b'P', b'K', 3, 4];
            while b.len() < n {
                b.extend_from_slice(&rng.next().to_le_bytes());
            }
            b.truncate(n);
            ("application/zip", None, Some(b))
        }
        Kind::Redirect | Kind::NotModified => ("text/html", None, None),
        Kind::FuzzDup(t) => {
            let ct = if t != 0 && t % 2 == 1 {
                "application/json"
            } else {
                "text/html"
            };
            (ct, None, Some(templates()[usize::from(t)].clone()))
        }
        Kind::FuzzUnique(t) => {
            let mut b = templates()[usize::from(t)].clone();
            let ct = if t != 0 && t % 2 == 1 {
                "application/json"
            } else {
                "text/html"
            };
            let tail = format!(
                "<!-- reflected {} #{i} -->",
                PAYLOADS[sp.payload].replace('%', "")
            );
            b.extend_from_slice(tail.as_bytes());
            (ct, None, Some(b))
        }
    };

    // Request.
    let target = if sp.query.is_empty() {
        sp.path.clone()
    } else {
        format!("{}?{}", sp.path, sp.query)
    };
    let mut req_headers: Vec<(&str, String)> = vec![("Host", sp.host.to_owned())];
    let req_body: Option<Vec<u8>>;
    if sp.fuzz {
        req_headers.push(("User-Agent", "teapot-fuzz/0.1".to_owned()));
        req_headers.push(("Accept", "*/*".to_owned()));
        if sp.method == "POST" {
            let (ct, b) = if sp.endpoint == 1 {
                (
                    "application/x-www-form-urlencoded",
                    format!("user=admin&pass={}{i}", PAYLOADS[sp.payload]),
                )
            } else {
                (
                    "application/json",
                    format!("{{\"q\":\"{}{i}\",\"limit\":20}}", PAYLOADS[sp.payload]),
                )
            };
            req_headers.push(("Content-Type", ct.to_owned()));
            req_headers.push(("Content-Length", b.len().to_string()));
            req_body = Some(b.into_bytes());
        } else {
            req_body = None;
        }
    } else {
        req_headers.extend([
            (
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0".to_owned(),
            ),
            (
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_owned(),
            ),
            ("Accept-Language", "en-GB,en;q=0.5".to_owned()),
            ("Accept-Encoding", "gzip, deflate, br, zstd".to_owned()),
            (
                "Cookie",
                format!(
                    "session={:016x}{:016x}; theme=dark; cart={}",
                    mix(i % 400),
                    mix(i % 400 + 1),
                    i % 7
                ),
            ),
            ("Referer", format!("https://{}/", sp.host)),
            ("Connection", "keep-alive".to_owned()),
        ]);
        if sp.method == "POST" {
            let b = format!("{{\"qty\":{},\"sku\":\"s{}\"}}", i % 5 + 1, i % 977);
            req_headers.push(("Content-Type", "application/json".to_owned()));
            req_headers.push(("Content-Length", b.len().to_string()));
            req_body = Some(b.into_bytes());
        } else {
            req_body = None;
        }
    }
    if sp.auth {
        req_headers.push((
            "Authorization",
            format!(
                "Bearer eyJhbGciOiJIUzI1NiJ9.{:016x}.{:016x}",
                mix(i),
                mix(i + 1)
            ),
        ));
    }

    let mut res_headers: Vec<(&str, String)> = vec![
        ("Content-Type", ctype.to_owned()),
        ("Server", "nginx/1.27".to_owned()),
        ("Date", "Thu, 19 Nov 2026 10:00:00 GMT".to_owned()),
        ("Cache-Control", "private, max-age=0".to_owned()),
    ];
    if let Some(b) = &body {
        res_headers.push(("Content-Length", b.len().to_string()));
    }
    if let Some(e) = encoding {
        res_headers.push(("Content-Encoding", e.to_owned()));
    }
    if !sp.fuzz {
        res_headers.push(("ETag", format!("\"{:x}\"", mix(i))));
        res_headers.push(("Vary", "Accept-Encoding".to_owned()));
        if i.is_multiple_of(9) {
            res_headers.push((
                "Set-Cookie",
                format!("session={:016x}; Path=/; HttpOnly; Secure", mix(i)),
            ));
        }
    }
    if sp.kind == Kind::Redirect {
        res_headers.push(("Location", format!("https://{}/", sp.host)));
    }

    let flow = Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: sp.origin,
        parent: (sp.origin == Origin::Replay).then_some(FlowId(1)),
        provenance: Provenance::Relayed,
        destination: Some(dest(sp.host)),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: sp.method.into(),
                target: WireBytes::from(target.as_str()),
                version: HttpVersion::Http11,
            }),
            headers: headers(&req_headers),
            body: req_body.map(Body::complete_bytes),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing::starting(start),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: sp.status,
                reason: status_name(sp.status).into(),
            }),
            headers: headers(&res_headers),
            body: body.map(Body::complete_bytes),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing {
                start: start + ttfb,
                headers_done: Some(start + ttfb),
                body_done: Some(start + dur),
            },
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    };
    Built { flow }
}

fn body_len(flow: &Flow) -> u64 {
    let req = flow.request.body.as_ref().map_or(0, |b| b.captured_len);
    let res = flow
        .response
        .as_ref()
        .and_then(|r| r.body.as_ref())
        .map_or(0, |b| b.captured_len);
    req + res
}

/// Sends `flow` as the capture path would: start, heads, bodies, end.
fn send_flow(tx: &Sender, flow: &Flow, end: OffsetDateTime) -> FlowId {
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    let send = |r: Record| tx.send_blocking(r).expect("send");
    send(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        &flow.request,
    ))));
    if let Some(body) = &flow.request.body {
        let b = BodyEnd::from_body(
            id,
            MessageKind::Request,
            body,
            flow.request.timing.body_done,
            None,
        )
        .expect("body");
        send(Record::Body(Box::new(b)));
    }
    if let Some(res) = &flow.response {
        send(Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            res,
        ))));
        if let Some(body) = &res.body {
            let b = BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
                .expect("body");
            send(Record::Body(Box::new(b)));
        }
    }
    send(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Complete,
        ended_at: end,
        error: None,
        tunnel: None,
    }));
    id
}

// ---------------------------------------------------------------------------
// The run.

/// A scratch directory that is removed when it goes out of scope.
struct Scratch {
    root: PathBuf,
    keep: bool,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

struct Shared {
    stop: AtomicBool,
    phase: AtomicU8,
    peak_disk: AtomicU64,
    peak_wal: AtomicU64,
    /// bn-1rq: the `-wal` file's size sampled after every commit, and the
    /// largest index backlog (flows started minus the watermark) seen
    /// during capture.
    peak_wal_commit: AtomicU64,
    peak_backlog: AtomicU64,
    peak_project: AtomicU64,
    pending: Mutex<Vec<(CommitMark, Instant)>>,
    commit_latency: Mutex<Vec<Duration>>,
    batch_commit: Mutex<Vec<Duration>>,
}

/// Samples the `-wal` file after every commit (on the writer thread).
struct WalWatch {
    wal: PathBuf,
    shared: Arc<Shared>,
}

impl CommitWatch for WalWatch {
    fn commits_changed(&self) {
        self.shared
            .peak_wal_commit
            .fetch_max(file_bytes(&self.wal), Ordering::Relaxed);
    }
}

fn parse(src: &str) -> Filter {
    teapot_core::filter::parse(src).unwrap_or_else(|e| panic!("{src}: {e:?}"))
}

type Check = (&'static str, Option<fn(&Spec) -> bool>);

/// The representative filters and, where the generator knows it, the answer.
fn filters() -> Vec<Check> {
    vec![
        ("", Some(|_| true)),
        ("status:5xx", Some(Spec::is_5xx)),
        ("status:404", Some(|s| s.status == 404)),
        ("not status:200", Some(|s| s.status != 200)),
        (
            "host:api.target.test",
            Some(|s| s.host == "api.target.test"),
        ),
        (
            "host:*.target.test",
            Some(|s| s.host.ends_with(".target.test")),
        ),
        ("method:post", Some(|s| s.method == "POST")),
        ("time:>1s", Some(|s| s.timed() && s.dur_us > 1_000_000)),
        (
            "time:>1s time:<2s",
            Some(|s| s.timed() && s.dur_us > 1_000_000 && s.dur_us < 2_000_000),
        ),
        ("is:replay", Some(|s| s.origin == Origin::Replay)),
        ("header:authorization", Some(|s| s.auth)),
        ("res.header:content-type", Some(|_| true)),
        ("content-type", Some(|_| true)),
        (
            "path:/api/v1/items/42",
            Some(|s| s.path == "/api/v1/items/42"),
        ),
        ("type:html", None),
        ("login", None),
        ("url:items/42", None),
        ("body:\"zxqv-canary\"", Some(|s| s.canary)),
        (
            "body:\"invalid credentials\"",
            Some(Spec::invalid_credentials),
        ),
        ("body:\"add to basket\"", Some(|s| s.basket)),
        ("body:\"no-such-needle-anywhere\"", Some(|_| false)),
    ]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if !args.iter().any(|a| a == "--bench") && std::env::var_os("STORE_BENCH_RUN").is_none() {
        println!("store_100k: a measurement; run `cargo bench -p teapot-store --bench store_100k`");
        return;
    }
    let flows = env_u64("STORE_BENCH_FLOWS", 100_000);
    let threads = env_u64("STORE_BENCH_THREADS", 8);
    let pace = env_u64("STORE_BENCH_PACE", 0);
    let scale = env_u64("STORE_BENCH_BODY_PERCENT", 100);

    let bench_root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/store-100k-bench");
    std::fs::create_dir_all(bench_root).expect("bench dir");
    let root = tempfile::tempdir_in(bench_root).expect("tempdir").keep();
    let scratch = Scratch {
        root,
        keep: std::env::var_os("STORE_BENCH_KEEP").is_some(),
    };
    println!(
        "== store_100k: schema {}, {flows} flows, {threads} capture threads, pace {}, body scale {scale} % ==",
        teapot_store::schema::LATEST,
        if pace == 0 {
            "unlimited".to_owned()
        } else {
            format!("{pace}/s")
        }
    );
    println!("data directory: {}", scratch.root.display());
    machine_state("at start");
    let mismatches = run(&scratch.root, flows, threads, pace, scale);
    machine_state("at end");
    println!("process peak RSS {:.0} MB", status_kb("VmHWM") as f64 / 1e3);
    drop(scratch);
    if mismatches > 0 {
        println!("!! {mismatches} answers differ from what the generator knows");
        std::process::exit(1);
    }
}

/// Waits until the writer and the indexer are idle and a passive checkpoint
/// has copied the whole WAL, so that the next write transaction restarts it
/// (it never does while the writer is busy; see the note). Only used with
/// `STORE_BENCH_SEGMENT`.
fn settle(tx: &Sender, indexer: Option<&Indexer>, conn: &rusqlite::Connection) {
    let deadline = Instant::now() + Duration::from_secs(1800);
    loop {
        let s = tx.stats();
        let writer_idle = s.queued_records == 0 && s.oldest_uncommitted.is_none();
        let index_idle = indexer.is_none_or(|ix| {
            let st = ix.status();
            st.watermark >= s.last_flow_id && st.state == IndexerState::CaughtUp
        });
        if writer_idle && index_idle {
            let (_, log, done): (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .expect("checkpoint");
            if log == done {
                return;
            }
        }
        assert!(Instant::now() < deadline, "the store never went idle");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn run(root: &Path, flows: u64, threads: u64, pace: u64, scale: u64) -> u32 {
    let proj_root = root.join("project");
    std::fs::create_dir_all(&proj_root).expect("project dir");
    let dir = ProjectDir::new(&proj_root);
    let acquired: Acquired = dir.acquire("bench").expect("acquire");
    let lock: &EngineLock = &acquired.lock;

    // The generator on its own, so its cost can be told from the store's.
    {
        let t = Instant::now();
        let mut bytes = 0;
        let n = 3000.min(flows);
        for i in 0..n {
            let b = build(&spec(i * (flows / n).max(1)), scale);
            bytes += body_len(&b.flow);
        }
        let per = t.elapsed().as_secs_f64() / n as f64;
        println!(
            "generator alone: {:.0} us/flow on one thread ({:.0} flows/s, {:.0} MB/s of body); mean body {} B",
            per * 1e6,
            1.0 / per,
            bytes as f64 / n as f64 / per / 1e6,
            bytes / n
        );
    }

    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        phase: AtomicU8::new(0),
        peak_disk: AtomicU64::new(0),
        peak_wal: AtomicU64::new(0),
        peak_wal_commit: AtomicU64::new(0),
        peak_backlog: AtomicU64::new(0),
        peak_project: AtomicU64::new(0),
        pending: Mutex::new(Vec::new()),
        commit_latency: Mutex::new(Vec::new()),
        batch_commit: Mutex::new(Vec::new()),
    });

    let writer =
        Writer::start(&dir, lock, WriterConfig::default(), BlobConfig::default()).expect("writer");
    let wal_watch: Arc<dyn CommitWatch> = Arc::new(WalWatch {
        wal: dir.db_path().with_extension("db-wal"),
        shared: Arc::clone(&shared),
    });
    writer.sender().watch_commits(&wal_watch);
    // `STORE_BENCH_INDEXER=0` leaves the indexer out (to tell its cost from
    // the writer's); every measurement of the index is then meaningless.
    let indexer = (env_u64("STORE_BENCH_INDEXER", 1) == 1).then(|| {
        Arc::new(
            Indexer::start(&dir, lock, writer.sender(), IndexerConfig::default()).expect("indexer"),
        )
    });
    let index_status = || {
        indexer
            .as_ref()
            .map_or_else(IndexStatus::default, |i| i.status())
    };

    // Samplers: disk use, commit latency, batch commit time.
    let sampler = {
        let shared = Arc::clone(&shared);
        let root = root.to_owned();
        let project = proj_root.clone();
        let wal = dir.db_path().with_extension("db-wal");
        let limit = env_u64("STORE_BENCH_MAX_MB", 1500) * 1_000_000;
        let dir_for_progress = ProjectDir::new(&proj_root);
        let indexer_on = indexer.is_some();
        let progress_tx = writer.sender();
        std::thread::spawn(move || {
            let mut last_disk = Instant::now() - Duration::from_secs(1);
            let mut last_print = Instant::now();
            let began = Instant::now();
            while !shared.stop.load(Ordering::Relaxed) {
                if last_disk.elapsed() > Duration::from_millis(250) {
                    last_disk = Instant::now();
                    let total = disk_bytes(&root);
                    shared.peak_disk.fetch_max(total, Ordering::Relaxed);
                    // A guard so a run can never fill the disk: give up,
                    // clean up and say so.
                    if total > limit {
                        println!(
                            "\n!! disk guard: {:.0} MB in use (limit {:.0} MB, STORE_BENCH_MAX_MB); stopping, data removed. WAL now {:.0} MB",
                            mb(total),
                            mb(limit),
                            mb(file_bytes(&wal))
                        );
                        let _ = std::fs::remove_dir_all(&root);
                        std::process::exit(3);
                    }
                    shared
                        .peak_project
                        .fetch_max(disk_bytes(&project), Ordering::Relaxed);
                    shared
                        .peak_wal
                        .fetch_max(file_bytes(&wal), Ordering::Relaxed);
                    if indexer_on && shared.phase.load(Ordering::Relaxed) == 0 {
                        let watermark = open_read(&dir_for_progress)
                            .ok()
                            .and_then(|c| teapot_store::index::watermark(&c).ok())
                            .unwrap_or(0);
                        let started = progress_tx.stats().last_flow_id;
                        shared
                            .peak_backlog
                            .fetch_max(started.saturating_sub(watermark), Ordering::Relaxed);
                    }
                }
                if last_print.elapsed() >= Duration::from_secs(2) {
                    last_print = Instant::now();
                    let watermark = if indexer_on {
                        open_read(&dir_for_progress)
                            .ok()
                            .and_then(|c| teapot_store::index::watermark(&c).ok())
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    let phase = ["capture", "index drain", "after"]
                        [usize::from(shared.phase.load(Ordering::Relaxed)).min(2)];
                    let st = progress_tx.stats();
                    println!(
                        "  progress +{:>5.1}s [{phase}] flows started {}, indexed up to {watermark}, {} passive checkpoints, db {:.0} MB, WAL {:.0} MB, blobs {:.0} MB",
                        began.elapsed().as_secs_f64(),
                        st.last_flow_id,
                        st.checkpoints,
                        mb(file_bytes(&dir_for_progress.db_path())),
                        mb(file_bytes(&wal)),
                        mb(disk_bytes(&dir_for_progress.blobs_dir())),
                    );
                }
                let mut done = Vec::new();
                {
                    let mut p = shared.pending.lock().expect("pending");
                    p.retain(|(mark, at)| match mark.state() {
                        MarkState::Pending => true,
                        MarkState::Committed => {
                            done.push(at.elapsed());
                            false
                        }
                        MarkState::Lost => false,
                    });
                }
                if !done.is_empty() {
                    shared.commit_latency.lock().expect("lat").extend(done);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        })
    };
    let batch_sampler = {
        let shared = Arc::clone(&shared);
        let tx = writer.sender();
        std::thread::spawn(move || {
            let mut seen = 0;
            while !shared.stop.load(Ordering::Relaxed) {
                let s = tx.stats();
                if s.committed_batches != seen {
                    seen = s.committed_batches;
                    shared.batch_commit.lock().expect("b").push(s.last_commit);
                }
                std::thread::sleep(Duration::from_micros(500));
            }
        })
    };

    // Experiment (off by default): a second checkpointer that waits for the
    // end of the WAL, standing in for the follow-up fix of the WAL finding
    // (see notes/m1-storage-benchmark.md). It uses the store's own connection
    // opener and changes nothing in the store.
    let experiment = std::env::var("STORE_BENCH_CHECKPOINT").ok().map(|mode| {
        let every = Duration::from_millis(env_u64("STORE_BENCH_CHECKPOINT_MS", 1000));
        let conn = teapot_store::open::open_write(&dir, lock).expect("checkpoint connection");
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let sql = format!("PRAGMA wal_checkpoint({})", mode.to_uppercase());
            let mut took = Vec::new();
            while !shared.stop.load(Ordering::Relaxed) {
                std::thread::sleep(every);
                let t = Instant::now();
                let r: Result<(i64, i64, i64), _> =
                    conn.query_row(&sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)));
                took.push(t.elapsed());
                match r {
                    Ok((busy, log, done)) => println!(
                        "  experiment checkpoint: busy {busy}, WAL {log} frames, checkpointed {done}, took {:.1} ms",
                        ms(t.elapsed())
                    ),
                    Err(e) => {
                        println!("  experiment checkpoint failed: {e}");
                        break;
                    }
                }
            }
            (mode, took)
        })
    });

    // A reader that works while capture runs: what a TUI or `flows list`
    // would see. One call every 5 ms, round robin over five calls.
    let readers_on = env_u64("STORE_BENCH_READERS", 1) == 1;
    let reader_load = {
        let shared = Arc::clone(&shared);
        let dir = ProjectDir::new(&proj_root);
        std::thread::spawn(move || {
            if !readers_on {
                return BTreeMap::new();
            }
            let reader = FlowReader::open(&dir).expect("reader");
            let f_all = parse("");
            let f_5xx = parse("status:5xx");
            let f_host = parse("host:api.target.test");
            let f_body = parse("body:\"invalid credentials\"");
            let mut log: BTreeMap<(u8, &'static str), Vec<Duration>> = BTreeMap::new();
            let mut n = 0_u64;
            while !shared.stop.load(Ordering::Relaxed) {
                if !readers_on {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let phase = shared.phase.load(Ordering::Relaxed);
                let t = Instant::now();
                let op = match n % 5 {
                    0 => {
                        reader.list(&f_all, &ListOptions::default()).expect("list");
                        "list newest 100 (no filter)"
                    }
                    1 => {
                        reader.list(&f_5xx, &ListOptions::default()).expect("list");
                        "list 100 status:5xx"
                    }
                    2 => {
                        reader.count(&f_host, ScanLimits::default()).expect("count");
                        "count host:api.target.test"
                    }
                    3 => {
                        let id = 1 + mix(n) % 500;
                        let _ = reader.get(FlowId(id)).expect("get");
                        "get one of the first 500 flows"
                    }
                    _ => {
                        reader.list(&f_body, &ListOptions::default()).expect("list");
                        "list 100 body:\"invalid credentials\""
                    }
                };
                log.entry((phase, op)).or_default().push(t.elapsed());
                n += 1;
                std::thread::sleep(Duration::from_millis(5));
            }
            log
        })
    };

    // ---- Capture.
    machine_state("before capture");
    let sent_bytes = Arc::new(AtomicU64::new(0));
    let samples: Arc<Mutex<Vec<(FlowId, Kind)>>> = Arc::new(Mutex::new(Vec::new()));
    let t_start = Instant::now();
    // Pauses (see `settle`): `STORE_BENCH_SEGMENT` flows, then wait until the
    // WAL can restart. Needed before bn-1rq, when it never restarted under
    // load; kept to compare with the earlier figures (default: no pauses).
    let segment = env_u64("STORE_BENCH_SEGMENT", 0);
    let paused_ns = Arc::new(AtomicU64::new(0));
    let capture_ns = Arc::new(AtomicU64::new(0));
    let seg_start_ns = Arc::new(AtomicU64::new(0));
    let pauses = Arc::new(AtomicU64::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(
        usize::try_from(threads).expect("threads"),
    ));
    let settle_conn = Arc::new(Mutex::new(
        teapot_store::open::open_write(&dir, lock).expect("settle connection"),
    ));
    let seg_len = if segment == 0 { flows } else { segment };
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let tx = writer.sender();
            let shared = Arc::clone(&shared);
            let sent_bytes = Arc::clone(&sent_bytes);
            let samples = Arc::clone(&samples);
            let paused_ns = Arc::clone(&paused_ns);
            let capture_ns = Arc::clone(&capture_ns);
            let seg_start_ns = Arc::clone(&seg_start_ns);
            let pauses = Arc::clone(&pauses);
            let barrier = Arc::clone(&barrier);
            let indexer = indexer.clone();
            let settle_conn = Arc::clone(&settle_conn);
            std::thread::spawn(move || {
                let mut n = 0_u64;
                let mut seg_start = 0;
                let mut seg_began = Instant::now();
                while seg_start < flows {
                    let seg_end = (seg_start + seg_len).min(flows);
                    // Threads take every `threads`-th flow of the segment.
                    let mut i = seg_start + t;
                    while i < seg_end {
                        if pace > 0 {
                            let due = Duration::from_secs_f64((n * threads) as f64 / pace as f64)
                                + Duration::from_nanos(paused_ns.load(Ordering::Relaxed));
                            if let Some(wait) = due.checked_sub(t_start.elapsed()) {
                                std::thread::sleep(wait);
                            }
                        }
                        let sp = spec(i);
                        let b = build(&sp, scale);
                        sent_bytes.fetch_add(body_len(&b.flow), Ordering::Relaxed);
                        let end = b.flow.request.timing.start
                            + time::Duration::microseconds(i64::try_from(sp.dur_us).expect("dur"));
                        let id = send_flow(&tx, &b.flow, end);
                        if i % 10 == 0 {
                            shared
                                .pending
                                .lock()
                                .expect("pending")
                                .push((tx.mark(), Instant::now()));
                        }
                        if i % 331 == 0
                            || matches!(sp.kind, Kind::LargeText | Kind::LargeBinary)
                            || sp.kind == Kind::GzipHtml && i % 5 == 0
                        {
                            samples.lock().expect("samples").push((id, sp.kind));
                        }
                        n += 1;
                        i += threads;
                    }
                    seg_start = seg_end;
                    if segment > 0 && seg_start < flows {
                        barrier.wait();
                        if t == 0 {
                            // Capture time: the segment's sending plus the
                            // wait for the writer to commit all of it. The
                            // pause is what comes after: index and checkpoint.
                            let produce = seg_began.elapsed();
                            while {
                                let s = tx.stats();
                                s.queued_records != 0 || s.oldest_uncommitted.is_some()
                            } {
                                std::thread::sleep(Duration::from_micros(100));
                            }
                            capture_ns.fetch_add(
                                u64::try_from(seg_began.elapsed().max(produce).as_nanos())
                                    .unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                            let began = Instant::now();
                            let conn = settle_conn.lock().expect("settle");
                            settle(&tx, indexer.as_deref(), &conn);
                            paused_ns.fetch_add(
                                u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                            pauses.fetch_add(1, Ordering::Relaxed);
                            seg_start_ns.store(
                                u64::try_from(t_start.elapsed().as_nanos()).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                        }
                        barrier.wait();
                        seg_began = Instant::now();
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("capture thread");
    }
    let t_sent = t_start.elapsed();
    while {
        let s = writer.stats();
        s.queued_records != 0 || s.oldest_uncommitted.is_some()
    } {
        std::thread::sleep(Duration::from_millis(1));
    }
    let t_committed = t_start.elapsed();
    let paused = Duration::from_nanos(paused_ns.load(Ordering::Relaxed));
    // The last (or only) segment: from its start to the final commit.
    let active = Duration::from_nanos(capture_ns.load(Ordering::Relaxed))
        + t_committed.saturating_sub(Duration::from_nanos(seg_start_ns.load(Ordering::Relaxed)));
    let ws = writer.stats();
    let idx_at_commit = index_status();
    shared.phase.store(1, Ordering::Relaxed);
    let sent_mb = mb(sent_bytes.load(Ordering::Relaxed));

    // ---- Indexer drain.
    let drain_start = Instant::now();
    let last = writer.stats().last_flow_id;
    loop {
        let s = index_status();
        if indexer.is_none() || s.watermark >= last && s.state == IndexerState::CaughtUp {
            break;
        }
        assert!(
            drain_start.elapsed() < Duration::from_secs(3600),
            "index never drained: {s:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Experiments only: let the writer sit idle (and a checkpointer try).
    std::thread::sleep(Duration::from_secs(env_u64("STORE_BENCH_IDLE_SECS", 0)));
    let drain = drain_start.elapsed();
    let idx: IndexStatus = index_status();
    if indexer.is_some() {
        assert_eq!(idx.indexed_flows, flows, "the corpus fully indexed");
    }
    shared.phase.store(2, Ordering::Relaxed);
    let wal_before_shutdown = file_bytes(&dir.db_path().with_extension("db-wal"));
    let sizes_live = (
        file_bytes(&dir.db_path()),
        wal_before_shutdown,
        disk_bytes(&dir.blobs_dir()),
    );

    // Stop load readers and samplers; collect their numbers.
    shared.stop.store(true, Ordering::Relaxed);
    let load_log = reader_load.join().expect("reader load");
    if let Some(h) = experiment {
        let (mode, took) = h.join().expect("checkpointer");
        println!(
            "\nEXPERIMENT: extra wal_checkpoint({}) every {} ms: {} calls, time inside the call: {}",
            mode.to_uppercase(),
            env_u64("STORE_BENCH_CHECKPOINT_MS", 1000),
            took.len(),
            dist(took)
        );
    }
    sampler.join().expect("sampler");
    batch_sampler.join().expect("batch sampler");

    println!("\n## Capture");
    println!(
        "{flows} flows ({:.0} MB of bodies) sent in {:.2} s, all committed after {:.2} s; pauses (index drain and WAL checkpoint, writer idle) {:.2} s in {} pauses; capture time (sending plus commit) {:.2} s = {:.0} flows/s, {:.1} MB/s of body",
        sent_mb,
        t_sent.as_secs_f64(),
        t_committed.as_secs_f64(),
        paused.as_secs_f64(),
        pauses.load(Ordering::Relaxed),
        active.as_secs_f64(),
        flows as f64 / active.as_secs_f64(),
        sent_mb / active.as_secs_f64(),
    );
    println!(
        "writer: {} commits ({:.1} records each), max commit {:.1} ms, {} full-queue events, {} busy retries, {} checkpoints, {} WAL restarts ({} busy, retried)",
        ws.committed_batches,
        ws.committed_records as f64 / ws.committed_batches.max(1) as f64,
        ms(ws.max_commit),
        ws.full_events,
        ws.busy_retries,
        ws.checkpoints,
        ws.wal_restarts,
        ws.wal_restart_busy
    );
    println!(
        "send-to-commit latency (every 10th flow): {}",
        dist(std::mem::take(
            &mut *shared.commit_latency.lock().expect("lat")
        ))
    );
    println!(
        "commit duration (sampled at 0.5 ms; some batches missed): {}",
        dist(std::mem::take(&mut *shared.batch_commit.lock().expect("b")))
    );
    println!(
        "indexer when capture finished: {} of {flows} flows indexed ({:.0} %), backlog {}",
        idx_at_commit.indexed_flows,
        idx_at_commit.indexed_flows as f64 * 100.0 / flows as f64,
        idx_at_commit.backlog_flows
    );
    println!(
        "indexer backlog during capture (sampled every 250 ms): max {} flows",
        shared.peak_backlog.load(Ordering::Relaxed)
    );
    println!(
        "indexer drain after the last commit: {:.2} s ({:.0} flows/s); overall capture-to-searchable {:.2} s",
        drain.as_secs_f64(),
        idx.indexed_flows
            .saturating_sub(idx_at_commit.indexed_flows) as f64
            / drain.as_secs_f64(),
        (t_committed + drain).as_secs_f64()
    );
    println!(
        "indexer: {} flows, {} bodies indexed, {} shared with an indexed body, {} binary, {} cut, {} unavailable, {} unreadable, {} decode faults, {} batches (max {:.1} ms), writer time {:.2} s, build time {:.2} s, {} deferred, {} errors",
        idx.indexed_flows,
        idx.indexed_bodies,
        idx.shared_bodies,
        idx.binary_bodies,
        idx.cut_bodies,
        idx.unavailable_bodies,
        idx.unreadable_bodies,
        idx.decode_faults,
        idx.batches,
        ms(idx.max_batch),
        idx.writer_time.as_secs_f64(),
        idx.build_time.as_secs_f64(),
        idx.deferred,
        idx.errors
    );
    println!(
        "on disk before shutdown: project.db {:.1} MB, WAL {:.1} MB (peak {:.1} MB; sampled after every commit {:.1} MB), blobs/ {:.1} MB; peak project {:.1} MB",
        mb(sizes_live.0),
        mb(sizes_live.1),
        mb(shared.peak_wal.load(Ordering::Relaxed)),
        mb(shared.peak_wal_commit.load(Ordering::Relaxed)),
        mb(sizes_live.2),
        mb(shared.peak_project.load(Ordering::Relaxed)),
    );

    println!("\n## Reader latency while the writer is busy");
    for ((phase, op), v) in load_log {
        let name = match phase {
            0 => "capture",
            1 => "index drain",
            _ => "idle",
        };
        println!("[{name:<11}] {op:<40} {}", dist(v));
    }

    // ---- Clean shutdown, then sizes.
    let t = Instant::now();
    drop(indexer);
    let report = writer.shutdown().expect("shutdown");
    println!(
        "\nshutdown (checkpoint and truncate): {:.2} s, WAL truncated: {}",
        t.elapsed().as_secs_f64(),
        report.wal_truncated
    );
    let db = dir.db_path();
    let (db_b, wal_b, blob_b) = (
        file_bytes(&db),
        file_bytes(&db.with_extension("db-wal")),
        disk_bytes(&dir.blobs_dir()),
    );
    println!("\n## Size on disk after shutdown");
    println!(
        "project.db {:.1} MB, WAL {:.1} MB, blobs/ {:.1} MB in {} files, whole project {:.1} MB",
        mb(db_b),
        mb(wal_b),
        mb(blob_b),
        file_count(&dir.blobs_dir()),
        mb(disk_bytes(&proj_root)),
    );
    tables(&dir, db_b);

    // ---- Queries.
    let expected = {
        let specs: Vec<Spec> = (0..flows).map(spec).collect();
        filters()
            .into_iter()
            .map(|(_, f)| f.map(|f| specs.iter().filter(|s| f(s)).count() as u64))
            .collect::<Vec<_>>()
    };
    let mismatches = queries(&dir, &filters(), &expected, &samples.lock().expect("s"));

    // ---- Backup and verify.
    println!("\n## Backup and verify");
    let dest = root.join("backup");
    drop_cache(&proj_root);
    let t = Instant::now();
    let rep = backup(&dir, &dest, &GcGate::new(), &mut |_| {}).expect("backup");
    let t_backup = t.elapsed();
    println!(
        "backup (cold cache): {:.2} s; database {:.1} MB, {} blob files {:.1} MB, {} inline blobs",
        t_backup.as_secs_f64(),
        mb(rep.db_bytes),
        rep.blob_files,
        mb(rep.blob_bytes),
        rep.inline_blobs
    );
    for (label, cold) in [("cold cache", true), ("warm cache", false)] {
        if cold {
            drop_cache(&proj_root);
        }
        let t = Instant::now();
        let v = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
        println!(
            "verify project ({label}): {:.2} s, clean: {}, problems {}, {:?}",
            t.elapsed().as_secs_f64(),
            v.is_clean(),
            v.total(),
            v.stats
        );
        assert!(v.is_clean(), "{v:?}");
    }
    let t = Instant::now();
    let v = verify(
        &ProjectDir::new(&dest),
        &VerifyOptions::default(),
        &mut |_| {},
    )
    .expect("verify");
    println!(
        "verify of the backup: {:.2} s, clean: {}",
        t.elapsed().as_secs_f64(),
        v.is_clean()
    );
    assert!(v.is_clean(), "{v:?}");
    println!(
        "\npeak disk use of project + backup together: {:.1} MB",
        mb(shared
            .peak_disk
            .load(Ordering::Relaxed)
            .max(disk_bytes(root)))
    );
    drop(acquired);
    let mut mismatches = mismatches;
    if env_u64("STORE_BENCH_MIGRATE", 0) == 1 {
        mismatches += migrate_from_v23(&dir, &proj_root, &expected, &samples.lock().expect("s"));
    }
    mismatches
}

/// bn-3mos, `STORE_BENCH_MIGRATE=1`: the schema version 24 upgrade at this
/// size. Puts the body text index back to version 23's `detail = column`
/// table, empty (its old text cannot be read back from a contentless table),
/// then times the engine start that migrates: the rebuild reads and
/// extracts every indexed body from its blob and writes the new index in
/// one transaction. The old index's pages are not there to free, so a real
/// version 23 project's upgrade also drops and reuses about the old index's
/// size. Then the queries run again against the generator.
fn migrate_from_v23(
    dir: &ProjectDir,
    proj_root: &Path,
    expected: &[Option<u64>],
    samples: &[(FlowId, Kind)],
) -> u32 {
    println!("\n## Upgrade from schema 23 (bn-3mos)");
    {
        let mut conn = rusqlite::Connection::open(dir.db_path()).expect("raw connection");
        let tx = conn.transaction().expect("tx");
        tx.execute_batch(
            "DROP TRIGGER body_text_forget;
             DROP TABLE body_text;
             CREATE VIRTUAL TABLE body_text USING fts5 (
    text,
    content = '', contentless_delete = 1, detail = column,
    tokenize = 'trigram case_sensitive 1'
);
             INSERT INTO body_text (body_text, rank) VALUES ('automerge', 8);
             CREATE TRIGGER body_text_forget AFTER DELETE ON body_index BEGIN
    DELETE FROM body_text WHERE rowid >= old.id * 1048576 AND rowid < (old.id + 1) * 1048576;
END;",
        )
        .expect("version 23 body table");
        // What the versions after 24 made.
        tx.execute_batch(
            "ALTER TABLE sitemap_nodes DROP COLUMN graphql_fields;
             ALTER TABLE ws_messages DROP COLUMN compression;
             ALTER TABLE ws_messages DROP COLUMN wire_len;
             DROP TABLE passive_waiting;",
        )
        .expect("version 24");
        tx.pragma_update(None, "user_version", 23).expect("version");
        tx.commit().expect("commit");
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, i64>(0)
        })
        .expect("checkpoint");
        conn.execute_batch("VACUUM").expect("vacuum");
        let (bodies, text): (i64, i64) = conn
            .query_row(
                "SELECT count(*), coalesce(sum(text_len), 0) FROM body_index WHERE chunks > 0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("bodies");
        println!(
            "version 23 project: {bodies} indexed bodies, {:.1} MB of text; project.db {:.1} MB",
            text as f64 / 1e6,
            mb(std::fs::metadata(dir.db_path()).map_or(0, |m| m.len()))
        );
    }
    let wal = dir.db_path().with_extension("db-wal");
    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(0));
    let watcher = {
        let (stop, peak, wal) = (Arc::clone(&stop), Arc::clone(&peak), wal.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let n = std::fs::metadata(&wal).map_or(0, |m| m.len());
                peak.fetch_max(n, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    drop_cache(proj_root);
    let rss = status_kb("VmHWM");
    let t = Instant::now();
    let acquired = dir.acquire("bench-migrate").expect("migrate");
    let took = t.elapsed();
    stop.store(true, Ordering::Relaxed);
    watcher.join().expect("watcher");
    println!(
        "migrated {:?} in {:.2} s (cold cache); peak WAL {:.1} MB; after: project.db {:.1} MB, WAL {:.1} MB; peak RSS before {:.0} MB, after {:.0} MB",
        acquired.migrated,
        took.as_secs_f64(),
        mb(peak.load(Ordering::Relaxed)),
        mb(std::fs::metadata(dir.db_path()).map_or(0, |m| m.len())),
        mb(std::fs::metadata(&wal).map_or(0, |m| m.len())),
        rss as f64 / 1e3,
        status_kb("VmHWM") as f64 / 1e3,
    );
    drop(acquired);
    println!("\n## Queries after the upgrade");
    queries(dir, &filters(), expected, samples)
}

/// Splits the database by table and index, when SQLite was built with dbstat.
fn tables(dir: &ProjectDir, db_bytes: u64) {
    let conn = open_read(dir).expect("read");
    let rows: Result<Vec<(String, i64, i64)>, _> = conn
        .prepare(
            "SELECT name, sum(pgsize), count(*) FROM dbstat GROUP BY name ORDER BY 2 DESC LIMIT 14",
        )
        .and_then(|mut s| {
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .and_then(Iterator::collect)
        });
    match rows {
        Ok(rows) => {
            println!("largest tables and indexes (dbstat):");
            for (name, bytes, pages) in rows {
                println!("  {name:<28} {:>9.1} MB {pages:>8} pages", mb(bytes as u64));
            }
            let sizes: (i64, i64, i64) = conn
                .query_row(
                    "SELECT coalesce(sum(pgsize) FILTER (WHERE name GLOB 'flow_text*'), 0),
                            coalesce(sum(pgsize) FILTER (WHERE name GLOB 'header_*'
                                OR tblname = 'header_lines'), 0),
                            coalesce(sum(pgsize) FILTER (WHERE name GLOB 'body_text*'), 0)
                     FROM (SELECT d.name, d.pgsize, s.tbl_name AS tblname FROM dbstat AS d
                           LEFT JOIN sqlite_schema AS s ON s.name = d.name)",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .expect("index sizes");
            println!(
                "index pages: flow_text {:.1} MB, shared header dictionary and links {:.1} MB, body_text {:.1} MB",
                mb(sizes.0 as u64),
                mb(sizes.1 as u64),
                mb(sizes.2 as u64),
            );
        }
        Err(_) => {
            // No dbstat: split by the FTS shadow tables' payload instead.
            let q = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
            let flow_text = q("SELECT coalesce(sum(length(block)),0) FROM flow_text_data");
            let body_text = q("SELECT coalesce(sum(length(block)),0) FROM body_text_data");
            let inline = q("SELECT coalesce(sum(length(inline)),0) FROM blobs");
            let headers = q("SELECT coalesce(sum(length(headers)),0) FROM messages");
            println!(
                "dbstat is not built in; payload bytes: flow_text index {:.1} MB, body_text index {:.1} MB, inline blobs {:.1} MB, header blobs {:.1} MB, of {:.1} MB",
                mb(flow_text as u64),
                mb(body_text as u64),
                mb(inline as u64),
                mb(headers as u64),
                mb(db_bytes)
            );
        }
    }
    let q = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(-1) };
    println!(
        "rows: flows {}, messages {}, blobs {} (inline {}), body_index {}, body_links {}",
        q("SELECT count(*) FROM flows"),
        q("SELECT count(*) FROM messages"),
        q("SELECT count(*) FROM blobs"),
        q("SELECT count(*) FROM blobs WHERE inline IS NOT NULL"),
        q("SELECT count(*) FROM body_index"),
        q("SELECT count(*) FROM body_links"),
    );
}

/// `EXPLAIN QUERY PLAN` of the statement a list runs for `filter` (without the
/// paging terms and the summary columns).
fn explain(dir: &ProjectDir, src: &str, filter: &Filter) {
    let conn = open_read(dir).expect("read");
    let c = teapot_store::filter_sql::compile(filter);
    let sql = format!(
        "EXPLAIN QUERY PLAN {}SELECT flows.id FROM flows WHERE ({}) ORDER BY flows.id DESC LIMIT 100",
        c.with_clause(),
        c.maybe()
    );
    let plan: Vec<String> = conn
        .prepare(&sql)
        .and_then(|mut st| {
            st.query_map(rusqlite::params_from_iter(c.params().iter()), |r| {
                r.get::<_, String>(3)
            })
            .and_then(Iterator::collect)
        })
        .unwrap_or_else(|e| vec![format!("(explain failed: {e})")]);
    println!("PLAN {src:?}: {}", plan.join(" | "));
}

/// Median of a few timed runs (and the slowest).
fn runs(mut f: impl FnMut(), cold: Duration) -> (Duration, Duration) {
    let reps = if cold > Duration::from_secs(2) { 2 } else { 5 };
    let mut v: Vec<Duration> = (0..reps)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    v.sort();
    (v[v.len() / 2], v[v.len() - 1])
}

/// Cold and warm latency of the representative filters, `get` and body
/// reads. Returns the number of answers that differ from the generator's.
fn queries(
    dir: &ProjectDir,
    filters: &[Check],
    expected: &[Option<u64>],
    samples: &[(FlowId, Kind)],
) -> u32 {
    let project = dir.root();
    let mut mismatches = 0;
    // Is the cache drop real? Read 128 MB of the database cold, then warm.
    {
        let read = |path: &Path| {
            let t = Instant::now();
            let mut f = File::open(path).expect("open");
            let mut buf = vec![0; 1 << 20];
            let mut total = 0;
            while total < 128 << 20 {
                let n = f.read(&mut buf).expect("read");
                if n == 0 {
                    break;
                }
                total += n;
            }
            t.elapsed()
        };
        drop_cache(project);
        let cold = read(&dir.db_path());
        let warm = read(&dir.db_path());
        println!(
            "\ncache drop check: sequential read of project.db, first 128 MB: cold {:.0} ms, warm {:.0} ms",
            ms(cold),
            ms(warm)
        );
    }
    println!("\n## List, count and search (newest first)");
    println!(
        "'cold' = page cache of every project file dropped (posix_fadvise DONTNEED) and a new connection; 'warm' = median of 5 more calls on that connection (2 when the call is slow)."
    );
    println!(
        "{:<32} {:>8} | {:>9} {:>9} | {:>9} {:>9} | {:>9} {:>9} | {:>10} {:>9}  note",
        "filter",
        "matches",
        "p100 cold",
        "p100 warm",
        "count cold",
        "cnt warm",
        "all cold",
        "all warm",
        "residual",
        "answer"
    );
    let big = ListOptions {
        limit: MAX_LIMIT,
        scan: ScanLimits {
            flows: 200_000,
            ..ScanLimits::default()
        },
        ..ListOptions::default()
    };
    let count_scan = ScanLimits {
        flows: 200_000,
        ..ScanLimits::default()
    };
    for (n, (src, _)) in filters.iter().enumerate() {
        let filter = parse(src);
        explain(dir, src, &filter);
        let fresh = || {
            drop_cache(project);
            FlowReader::open(dir).expect("reader")
        };
        // A page of 100.
        let reader = fresh();
        let t = Instant::now();
        let page = reader.list(&filter, &ListOptions::default()).expect("list");
        let c100 = t.elapsed();
        let (w100, _) = runs(
            || {
                reader.list(&filter, &ListOptions::default()).expect("list");
            },
            c100,
        );
        let page_stop = page.scan.stopped;
        // A count.
        let reader = fresh();
        let t = Instant::now();
        let count = reader.count(&filter, count_scan).expect("count");
        let ccount = t.elapsed();
        let (wcount, _) = runs(
            || {
                reader.count(&filter, count_scan).expect("count");
            },
            ccount,
        );
        // Everything (what the TUI table loads).
        let reader = fresh();
        let t = Instant::now();
        let all = reader.list(&filter, &big).expect("list");
        let call = t.elapsed();
        let (wall, _) = runs(
            || {
                reader.list(&filter, &big).expect("list");
            },
            call,
        );
        let answer = match expected[n] {
            None => "n/a".to_owned(),
            Some(e) if count.complete && count.matched == e && all.flows.len() as u64 == e => {
                "ok".to_owned()
            }
            Some(e) => {
                mismatches += 1;
                format!("WANT {e}")
            }
        };
        let mut note = String::new();
        if !count.complete {
            note += &format!("count stopped ({:?}) ", count.scan.stopped);
        }
        if all.scan.stopped.is_some() || page_stop.is_some() {
            note += &format!("list stopped ({:?}) ", all.scan.stopped.or(page_stop));
        }
        println!(
            "{:<32} {:>8} | {:>7.2}ms {:>7.2}ms | {:>7.2}ms {:>7.2}ms | {:>7.1}ms {:>7.1}ms | {:>10} {:>9}  {note}",
            format!("{src:?}"),
            all.flows.len(),
            ms(c100),
            ms(w100),
            ms(ccount),
            ms(wcount),
            ms(call),
            ms(wall),
            count.scan.checked_in_memory,
            answer,
        );
    }

    // get and body reads.
    println!("\n## get and body read");
    let mut ids: Vec<FlowId> = samples.iter().map(|(id, _)| *id).collect();
    ids.sort_by_key(|id| mix(id.0));
    ids.truncate(300);
    let reader = FlowReader::open(dir).expect("reader");
    let mut warm = Vec::new();
    for id in &ids {
        let t = Instant::now();
        let _ = reader.get(*id).expect("get");
        warm.push(t.elapsed());
    }
    let mut warm2 = Vec::new();
    for id in &ids {
        let t = Instant::now();
        let _ = reader.get(*id).expect("get");
        warm2.push(t.elapsed());
    }
    let mut cold = Vec::new();
    for id in ids.iter().take(30) {
        drop_cache(project);
        let reader = FlowReader::open(dir).expect("reader");
        let t = Instant::now();
        let _ = reader.get(*id).expect("get");
        cold.push(t.elapsed());
    }
    println!(
        "get, cold (cache dropped, new connection, 30 flows): {}",
        dist(cold)
    );
    println!("get, second pass over {} flows: {}", ids.len(), dist(warm2));
    drop(warm);
    let kinds: [(&str, fn(Kind) -> bool); 3] = [
        ("response body, small and inline", |k: Kind| {
            !matches!(
                k,
                Kind::LargeText
                    | Kind::LargeBinary
                    | Kind::GzipHtml
                    | Kind::Redirect
                    | Kind::NotModified
            )
        }),
        ("response body, 300 to 500 KB blob file", |k: Kind| {
            matches!(k, Kind::LargeText | Kind::LargeBinary)
        }),
        ("response body, gzip, decoded", |k: Kind| {
            k == Kind::GzipHtml
        }),
    ];
    for (label, want) in kinds {
        let pick: Vec<FlowId> = samples
            .iter()
            .filter(|(_, k)| want(*k))
            .map(|(id, _)| *id)
            .take(100)
            .collect();
        let decode = label.contains("decoded");
        let read = BodyRead {
            decode,
            max_bytes: 64 * 1024,
        };
        let mut c = Vec::new();
        for id in pick.iter().take(20) {
            drop_cache(project);
            let r = FlowReader::open(dir).expect("reader");
            let t = Instant::now();
            let b = r.read_body(*id, MessageKind::Response, read).expect("body");
            c.push(t.elapsed());
            assert!(b.is_some(), "{label}: no body for {id:?}");
        }
        let r = FlowReader::open(dir).expect("reader");
        let mut w = Vec::new();
        for id in &pick {
            let t = Instant::now();
            let _ = r.read_body(*id, MessageKind::Response, read).expect("body");
            w.push(t.elapsed());
        }
        println!("read_body {label}: cold {}", dist(c));
        println!("read_body {label}: warm {}", dist(w));
    }
    mismatches
}
