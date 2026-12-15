//! CLI tests of `proxy qr` (bn-2id7, M6.5, notes/m6-5-layout.md, plan 4),
//! and the bone's `SURFACE`.
//!
//! Through the real binary, with a detached engine (`m6_5_proxy_setup`'s
//! [`World`]):
//!
//! - with no setup listener it fails `setup-not-running` with `proxy setup`
//!   as the fix, before and after one runs;
//! - every output form (text without colour, `--invert`, colour on a
//!   terminal, `--json`) is decoded by an independent decoder (`rqrr`), and
//!   the URL it holds is exactly the URL `proxy setup` printed for the bound
//!   listener; `curl` then fetches that URL and gets the page, which names
//!   the proxy address and the fingerprint, and the certificate, whose
//!   SHA-256 is that fingerprint;
//! - the secret is on `proxy qr`'s standard output and in no file under the
//!   test's root afterwards (store, WAL, trace log, audit rows);
//! - on a non-loopback address in a private network namespace (as
//!   `m6_5_proxy_setup` does): the same decode and fetch, and the page tells
//!   the device to use the proxy address.
//!
//! There is no isolated LAN here: the addresses are loopback and the
//! namespace's own. A check from a real phone on the release platform is
//! bn-23n5's. The enforced refusal is in `lab/m6_5_setup.rs`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use ring::digest::{SHA256, digest};
use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};
use crate::m5_surface::Surface;
use crate::m6_5_proxy_setup::{World, files_holding, namespace_unavailable, split_url};

/// The surface of `proxy qr` (`m6_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-2id7",
    commands: &["proxy.qr"],
    structural_only: &[(
        "proxy.qr",
        "it needs a running engine with an open setup listener; m6_5_proxy_qr.rs decodes its output",
    )],
    example_exits: &[
        // A scratch project runs no engine: each example says so (exit 2).
        ("teapot proxy qr", 2),
        ("teapot proxy qr --no-color --invert", 2),
        ("teapot proxy qr --json", 2),
    ],
    no_captured: &[(
        "proxy.qr",
        "teapot's own setup URL, addresses, times and the CA fingerprint; never a byte a peer sent",
    )],
    ..Surface::EMPTY
};

const COLOR_ON: &str = "\u{1b}[38;5;16;48;5;231m";
const COLOR_OFF: &str = "\u{1b}[0m";

/// The modules a text drawing shows, quiet zone included: `true` is dark.
/// `ink_is_dark` says whether a glyph's ink is a dark module.
fn undraw(text: &str, ink_is_dark: bool) -> Vec<Vec<bool>> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let line = line
            .strip_prefix(COLOR_ON)
            .and_then(|l| l.strip_suffix(COLOR_OFF))
            .unwrap_or(line);
        let (mut top, mut bottom) = (Vec::new(), Vec::new());
        for c in line.chars() {
            let (t, b) = match c {
                '█' => (true, true),
                '▀' => (true, false),
                '▄' => (false, true),
                ' ' => (false, false),
                other => panic!("not a drawing: {other:?} in {line:?}"),
            };
            top.push(t == ink_is_dark);
            bottom.push(b == ink_is_dark);
        }
        rows.push(top);
        rows.push(bottom);
    }
    rows
}

/// The modules of `--json`'s `code`, with its quiet zone around them.
fn json_modules(code: &Value) -> Vec<Vec<bool>> {
    let quiet = usize::try_from(code["quiet_zone"].as_u64().expect("quiet_zone")).expect("small");
    assert_eq!(quiet, 4, "the standard quiet zone");
    let rows: Vec<&str> = code["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r.as_str().expect("row"))
        .collect();
    let size = usize::try_from(code["size"].as_u64().expect("size")).expect("small");
    assert_eq!(rows.len(), size);
    let outer = size + 2 * quiet;
    let mut out = vec![vec![false; outer]; outer];
    for (y, row) in rows.iter().enumerate() {
        assert_eq!(row.len(), size);
        for (x, m) in row.bytes().enumerate() {
            assert!(m == b'0' || m == b'1', "{row}");
            out[y + quiet][x + quiet] = m == b'1';
        }
    }
    out
}

/// Pixels a module in the picture [`decode`] reads.
const SCALE: usize = 6;

/// The text a QR code holds, read by `rqrr` from a greyscale picture of
/// `modules` (6 pixels a module). The picture must hold exactly one code,
/// with a light margin of at least 4 modules on every side.
fn decode(modules: &[Vec<bool>]) -> String {
    let side = modules.len();
    assert!(side > 21, "too small for a QR code: {side}");
    // A drawing has one half row of margin more when its height is odd.
    let width = modules[0].len();
    let dark_at = |x: usize, y: usize| modules.get(y).and_then(|r| r.get(x)).copied() == Some(true);
    let lit_rows: Vec<usize> = (0..side)
        .filter(|y| (0..width).any(|x| dark_at(x, *y)))
        .collect();
    let lit_cols: Vec<usize> = (0..width)
        .filter(|x| (0..side).any(|y| dark_at(*x, y)))
        .collect();
    let (top, bottom) = (lit_rows[0], side - 1 - lit_rows[lit_rows.len() - 1]);
    let (left, right) = (lit_cols[0], width - 1 - lit_cols[lit_cols.len() - 1]);
    for margin in [top, bottom, left, right] {
        assert!(
            margin >= 4,
            "a quiet zone of {top} {bottom} {left} {right} modules"
        );
    }
    let mut picture =
        rqrr::PreparedImage::prepare_from_greyscale(width * SCALE, side * SCALE, |x, y| {
            if dark_at(x / SCALE, y / SCALE) {
                0
            } else {
                255
            }
        });
    let grids = picture.detect_grids();
    assert_eq!(grids.len(), 1, "one code in the picture");
    let (_, text) = grids[0].decode().expect("the code decodes");
    text
}

/// `curl` straight to `url`, no proxy: the status and the body. curl is
/// the separate client the bone asks for, so it is required.
fn curl(url: &str, dir: &Path) -> (u16, Vec<u8>) {
    let body = dir.join("curl-body");
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "30", "--noproxy", "*", "-o"])
        .arg(&body)
        .args(["-w", "%{http_code}"])
        .arg(url)
        .env_remove("http_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .stdin(Stdio::null())
        .output()
        .expect("curl must be installed: it is the test's independent HTTP client");
    assert!(
        out.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("status");
    let bytes = fs::read(&body).unwrap_or_default();
    let _ = fs::remove_file(&body);
    (status, bytes)
}

/// `AA:BB:...`, as `teapot ca show` prints a fingerprint.
fn colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// `teapot proxy qr` at a terminal (`script(1)`), with colour on.
fn on_a_terminal(w: &World, args: &[&str]) -> Output {
    let template = w.command(args);
    let mut words = vec![format!(
        "exec timeout --kill-after=1s 20s {}",
        teapot_api::shell::word(env!("CARGO_BIN_EXE_teapot"))
    )];
    words.extend(
        template
            .get_args()
            .map(|a| teapot_api::shell::word(&a.to_string_lossy())),
    );
    let mut run = Command::new("script");
    run.args(["-qec", &words.join(" "), "/dev/null"])
        .current_dir(w.root());
    for (name, value) in template.get_envs() {
        match value {
            Some(value) => run.env(name, value),
            None => run.env_remove(name),
        };
    }
    run.env_remove("NO_COLOR")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdin(Stdio::null());
    run.output().expect("script runs")
}

/// The JSON envelope `proxy setup --address ADDR --yes` printed.
fn open_setup(w: &World, address: &str) -> Value {
    let (exit, value) = w.json(&["proxy", "setup", "--address", address, "--yes"]);
    assert_eq!(exit, 0, "{value:#}");
    value["setup"].clone()
}

fn assert_not_running(w: &World) {
    let (exit, value) = w.json(&["proxy", "qr"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "setup-not-running", "{value:#}");
    let fix = value["error"]["fix"].as_str().unwrap_or_default();
    assert!(
        fix.starts_with("teapot proxy setup --address "),
        "{value:#}"
    );
}

/// Everything `proxy qr` shows for the open setup listener, checked
/// against what `proxy setup` printed: the decoded URL of every form.
fn every_form_decodes_to(w: &World, setup: &Value) -> Value {
    let url = setup["url"].as_str().expect("url");
    // Text off a terminal: no colour, the light modules drawn.
    let out = w.run(&["proxy", "qr"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(!text.contains('\u{1b}'), "no colour codes off a terminal");
    assert_eq!(decode(&undraw(&text, false)), url, "text");
    assert!(
        text.contains(&format!("url: {url}")) || text.contains(url),
        "{text}"
    );
    // `--invert`: the dark modules drawn.
    let out = w.run(&["proxy", "qr", "--invert"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(decode(&undraw(&stdout(&out), true)), url, "--invert");
    // Colour at a terminal: black on white set on every line.
    let out = on_a_terminal(w, &["proxy", "qr"]);
    let shown = stdout(&out);
    assert_eq!(code(&out), 0, "{shown}");
    let first = shown.lines().next().unwrap_or_default();
    assert!(first.starts_with(COLOR_ON), "{first:?}");
    assert_eq!(decode(&undraw(&shown, true)), url, "colour");
    // `--json`: the modules, and the same facts.
    let (exit, value) = w.json(&["proxy", "qr"]);
    assert_eq!(exit, 0, "{value:#}");
    let qr = value["qr"].clone();
    assert_eq!(qr["url"], url, "{value:#}");
    assert_eq!(decode(&json_modules(&qr["code"])), url, "--json");
    assert_eq!(qr["address"], setup["address"], "{value:#}");
    assert_eq!(qr["expires_at"], setup["expires_at"], "{value:#}");
    assert_eq!(qr["ca_sha256"], setup["ca_sha256"], "{value:#}");
    assert_eq!(qr["proxy_listener"], setup["proxy_listener"], "{value:#}");
    // The text drawing and the JSON modules are the same code.
    assert_eq!(
        undraw(&text, false)[..json_modules(&qr["code"]).len()],
        json_modules(&qr["code"])[..]
    );
    qr
}

/// The page and the certificate by the exact decoded URL, from curl.
fn fetch_and_check(w: &World, qr: &Value) {
    let url = qr["url"].as_str().expect("url");
    let fingerprint = qr["ca_sha256"].as_str().expect("fingerprint");
    let proxy = qr["proxy"].as_str().expect("proxy");
    let (status, page) = curl(url, w.root());
    assert_eq!(status, 200);
    let page = String::from_utf8_lossy(&page);
    assert!(
        page.contains(fingerprint),
        "the page names the fingerprint: {page}"
    );
    assert!(
        page.contains(&format!("<code>{proxy}</code>")),
        "the page names the proxy address {proxy}: {page}"
    );
    let (status, pem) = curl(&format!("{url}ca.pem"), w.root());
    assert_eq!(status, 200);
    assert!(pem.starts_with(b"-----BEGIN CERTIFICATE-----"));
    let (status, der) = curl(&format!("{url}ca.der"), w.root());
    assert_eq!(status, 200);
    assert_eq!(colon_hex(digest(&SHA256, &der).as_ref()), fingerprint);
    let (exit, ca) = w.json(&["ca", "show"]);
    assert_eq!(exit, 0, "{ca:#}");
    assert!(ca.to_string().contains(fingerprint), "ca show: {ca:#}");
}

#[test]
fn every_form_decodes_to_the_bound_url_which_serves_the_page_and_the_certificate() {
    let w = World::new();
    assert_not_running(&w);
    let setup = open_setup(&w, "127.0.0.1");
    let qr = every_form_decodes_to(&w, &setup);
    // The proxy is on loopback: the page names it and says the device
    // cannot use it yet.
    assert_eq!(qr["proxy"], w.status()["engine"]["listener"], "{qr:#}");
    fetch_and_check(&w, &qr);
    let (_, page) = curl(qr["url"].as_str().expect("url"), w.root());
    assert!(String::from_utf8_lossy(&page).contains("cannot use it yet"));

    let (exit, _) = w.json(&["proxy", "setup", "--stop"]);
    assert_eq!(exit, 0);
    assert_not_running(&w);
    w.stop();
}

#[test]
fn the_secret_url_is_on_standard_output_only() {
    let w = World::configured(
        tempfile::tempdir().expect("tempdir"),
        Some("\n[log]\nlevel = \"trace\"\n"),
    );
    let setup = open_setup(&w, "127.0.0.1");
    let url = setup["url"].as_str().expect("url").to_owned();
    let (_, path) = split_url(&url);
    let secret = path.trim_matches('/').to_owned();
    for args in [
        &["proxy", "qr"][..],
        &["proxy", "qr", "--invert"],
        &["proxy", "qr", "--json"],
        &["proxy", "qr", "--fields", "url"],
    ] {
        let out = w.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        assert!(stdout(&out).contains(&secret), "{args:?}: it is printed");
        assert!(
            !stderr(&out).contains(&secret),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    // `--fields url` is the record only.
    let fields = stdout(&w.run(&["proxy", "qr", "--fields", "url"]));
    assert!(!fields.contains('█'), "{fields}");
    w.stop();
    assert!(
        files_holding(&w.project(), b"proxy.qr")
            .iter()
            .any(|p| p.to_string_lossy().contains("project.db")),
        "the audit rows of proxy.qr are in the store"
    );
    assert!(
        files_holding(&w.root().join("state"), b"TRACE")
            .iter()
            .any(|p| p.to_string_lossy().ends_with(".log")),
        "a trace log was written, so the search below covers one"
    );
    let holding = files_holding(w.root(), secret.as_bytes());
    assert!(holding.is_empty(), "the secret is in {holding:?}");
}

// ---- A non-loopback address, in a private network namespace -------------------------

/// The role's lab directory, when this process is the role.
const ROLE_DIR_ENV: &str = "TEAPOT_QR_LAB_DIR";

#[test]
fn a_non_loopback_setup_url_decodes_and_serves_in_a_private_network() {
    if let Some(why) = namespace_unavailable() {
        eprintln!("SKIP a_non_loopback_setup_url_decodes_and_serves_in_a_private_network: {why}");
        return;
    }
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join("qr-lab");
    fs::create_dir_all(&base).expect("mkdir");
    let dir = tempfile::Builder::new()
        .prefix("netns-")
        .tempdir_in(&base)
        .expect("tempdir");
    let exe = std::env::current_exe().expect("test binary");
    let id = |flag: &str| {
        String::from_utf8_lossy(&Command::new("id").arg(flag).output().expect("id").stdout)
            .trim()
            .to_owned()
    };
    let (uid, gid) = (id("-u"), id("-g"));
    let script = format!(
        "set -eu\n\
         ip link set lo up\n\
         ip link add d0 type dummy\n\
         ip addr add 10.77.0.1/24 dev d0\n\
         ip link set d0 up\n\
         exec unshare -U --map-user={uid} --map-group={gid} '{}' --exact \
         m6_5_proxy_qr::netns_role --ignored --nocapture --test-threads=1\n",
        exe.display()
    );
    let out = Command::new("unshare")
        .args(["-Urn", "sh", "-c", &script])
        .env(ROLE_DIR_ENV, dir.path())
        .stdin(Stdio::null())
        .output()
        .expect("unshare");
    let done = dir.path().join("done");
    assert!(
        done.exists(),
        "the role did not finish ({}):\n{}\n{}",
        out.status,
        stdout(&out),
        stderr(&out)
    );
}

/// The role of [`a_non_loopback_setup_url_decodes_and_serves_in_a_private_network`],
/// inside the namespace.
#[test]
#[ignore = "a role of m6_5_proxy_qr::a_non_loopback_setup_url_decodes_and_serves_in_a_private_network, run by it"]
fn netns_role() {
    let Some(dir) = std::env::var_os(ROLE_DIR_ENV).map(PathBuf::from) else {
        return;
    };
    let w = World::listening(tempfile::tempdir().expect("tempdir"), None, "10.77.0.1:0");
    let setup = open_setup(&w, "10.77.0.1");
    let qr = every_form_decodes_to(&w, &setup);
    let url = qr["url"].as_str().expect("url");
    assert!(url.starts_with("http://10.77.0.1:"), "{qr:#}");
    assert_eq!(qr["proxy"], w.status()["engine"]["listener"], "{qr:#}");
    assert!(
        qr["proxy"]
            .as_str()
            .is_some_and(|p| p.starts_with("10.77.0.1:"))
    );
    fetch_and_check(&w, &qr);
    let (_, page) = curl(url, w.root());
    let page = String::from_utf8_lossy(&page);
    assert!(
        page.contains("set this device&rsquo;s HTTP proxy"),
        "{page}"
    );
    assert!(!page.contains("cannot use it yet"), "{page}");
    w.stop();
    fs::write(dir.join("done"), b"ok").expect("done");
}
