//! `http://teapot.invalid/`: the setup page, answered by teapot itself.
//!
//! A request proxied to the reserved name offers the CA certificate (never
//! the key) and short per-platform instructions, like mitmproxy's `mitm.it`.
//! The proxy loop (`relay::http1`) calls [`answer`] once per request head,
//! before anything else; the rest of this module is pure (no I/O, no clock).
//!
//! # What is answered
//!
//! The reserved name is [`RESERVED_NAME`]; `.invalid` never resolves
//! (RFC 6761), so nothing real is shadowed. A request is about the reserved
//! name when its target authority (absolute form) or any `Host` header
//! canonicalizes (case, trailing dot, IDNA dots, port dropped) to it or to a
//! subdomain of it. Such a request is **always** answered here and **never**
//! resolved, dialled or sent to the pass gate, whichever listener or tunnel
//! it came through, so the name cannot become a way to make teapot look
//! something up. The answers:
//!
//! | Request | Answer |
//! |---|---|
//! | names that disagree (`Host` against target) | `400` `host-disagrees` |
//! | `CONNECT`, or an `https://` target | `403` `setup-page-http-only` |
//! | not the main proxy listener's plain HTTP | `403` `setup-page-unavailable` |
//! | a subdomain of the name | `404` |
//! | method other than `GET` and `HEAD` | `405` with `Allow` |
//! | `/` | the page (HTML) |
//! | `/ca.pem` | the root certificate, PEM |
//! | `/ca.der`, `/ca.crt` | the root certificate, DER |
//! | any other path | `404` |
//! | no CA is loaded | `503` `no-ca` |
//!
//! The page is served the same with or without a pass: it reveals only the
//! public root certificate. "Off in reverse mode" (plan 6.3) is the seam
//! `served_here`: M1 has no reverse mode, and a reverse listener must pass
//! `false`.
//!
//! # Capture
//!
//! Plan 6.3 does not say, so: **not captured, counted**. These exchanges
//! are teapot's own pages, not traffic of the target, and recording them
//! would put teapot's pages in the flow list. The proxy loop counts each as
//! `FlowOutcome::LocalReply` in the health counters.
//!
//! # Hardening
//!
//! Every reply has `X-Content-Type-Options: nosniff`, `Cache-Control:
//! no-store`, `Referrer-Policy: no-referrer` and a `Content-Security-Policy`
//! that allows nothing (the page's one `<style>` is allowed by its hash).
//! The page has no script and no external resource. Nothing from the
//! request (path, query, method, headers) is ever put in a reply, so there
//! is nothing to escape from the client; the values the page does
//! interpolate (the fingerprint, the file names) pass through
//! [`html_escape`] regardless. The connection is closed after each reply.
//!
//! # The direct path (bn-1wcr)
//!
//! `teapot proxy setup` serves the same page and certificate on a listener
//! of its own (`crate::setup_listener`), for a device that cannot use the
//! proxy yet. [`direct`] answers there. Everything is under one random
//! segment, `/<secret>/`, compared in constant time ([`secret_matches`]):
//!
//! | Request | Answer |
//! |---|---|
//! | `GET` or `HEAD` `/<secret>/` | the page, with relative links |
//! | `GET` or `HEAD` `/<secret>/ca.pem`, `ca.der`, `ca.crt` | the root certificate |
//! | anything else (another path, another method, a bad request line, an expired session) | the same bare `404` ([`not_found_bare`]) |
//!
//! The bare `404` has no body and says nothing about why, so a guessed or an
//! expired path learns nothing. The query and fragment are cut before the
//! match, as on the reserved name.
//!
//! Owner: bn-ra2. The direct path: bn-1wcr.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use teapot_core::codec::head::Head;
use teapot_core::flow::{Headers, RequestLine};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};

use crate::ca::authority::CertificateAuthority;
use crate::pipeline::stage::LocalReply;
use crate::relay::local_reply::{self, Problem};

/// The reserved host name of the setup page.
pub const RESERVED_NAME: &str = "teapot.invalid";

/// The root certificate in PEM.
pub const PEM_PATH: &str = "/ca.pem";
/// The root certificate in DER.
pub const DER_PATH: &str = "/ca.der";
/// The root certificate in DER, with the extension Android and Windows open.
pub const CRT_PATH: &str = "/ca.crt";

const CSP_TEXT: &str = "default-src 'none'; frame-ancestors 'none'";
const CSP_DOWNLOAD: &str = "default-src 'none'; frame-ancestors 'none'; sandbox";

/// The page's one stylesheet; its hash is in the page's CSP.
const STYLE: &str = "\
:root{color-scheme:light dark}\
body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}\
code,pre{font-family:ui-monospace,monospace;background:rgba(128,128,128,.18);border-radius:3px}\
code{padding:.05rem .3rem}\
pre{padding:.6rem .8rem;overflow-x:auto}\
.fp{word-break:break-all}\
h2{margin-top:2rem}";

/// What the proxy loop knows when it asks.
#[derive(Debug, Clone, Copy)]
pub struct PageEnv<'a> {
    /// The request came in as plain HTTP on the main proxy listener (not a
    /// job's listener, not inside a tunnel, and not a reverse listener).
    pub served_here: bool,
    /// The current root; `None` when the engine runs without a CA.
    pub ca: Option<&'a CertificateAuthority>,
}

/// teapot's own reply to a request about the reserved name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    reply: LocalReply,
    head_only: bool,
}

impl Answer {
    /// The status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.reply.status
    }

    /// The reply on the wire: always `Content-Length` and `Connection:
    /// close`; no body for a reply to `HEAD`, and the length of the body a
    /// `GET` would have had.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let reply = &self.reply;
        let mut out = format!("HTTP/1.1 {} {}\r\n", reply.status, reply.reason).into_bytes();
        for header in &reply.headers {
            out.extend_from_slice(header.name());
            out.extend_from_slice(b": ");
            out.extend_from_slice(header.value());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                reply.body.len()
            )
            .as_bytes(),
        );
        if !self.head_only {
            out.extend_from_slice(&reply.body);
        }
        out
    }
}

/// What a request is about, as far as the reserved name goes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum About {
    /// Not the reserved name: the proxy loop goes on as usual.
    Elsewhere,
    /// The name itself, over plain HTTP, with this path.
    Page { path: String },
    /// The name itself, but as `CONNECT` or `https://`.
    Secure,
    /// A subdomain of the name.
    Subdomain,
    /// Two sources name different hosts, one of them reserved.
    Disagree,
}

/// The answer for `head`, or `None` when the request is not about the
/// reserved name (module docs). The one entry point of this module.
#[must_use]
pub fn answer(head: &Head, env: &PageEnv<'_>) -> Option<Answer> {
    let line = head.start.request_line()?;
    let about = classify(line, &head.headers);
    let method = line.method.as_bytes();
    let reply = match about {
        About::Elsewhere => return None,
        About::Disagree => text(
            400,
            "Bad Request",
            "host-disagrees",
            "the request names the reserved setup host in one place and another host in another",
            Some("send the request to one host only; the setup page is http://teapot.invalid/"),
        ),
        About::Secure => text(
            403,
            "Forbidden",
            "setup-page-http-only",
            "teapot.invalid is answered by teapot itself over plain HTTP only; no tunnel is opened and nothing is looked up",
            Some("open http://teapot.invalid/ (not https://)"),
        ),
        _ if !env.served_here => text(
            403,
            "Forbidden",
            "setup-page-unavailable",
            "teapot.invalid is reserved for the setup page, which only the main proxy listener serves over plain HTTP",
            Some("open http://teapot.invalid/ in a client that uses the main proxy listener"),
        ),
        About::Subdomain => not_found(),
        About::Page { path } => {
            let head_request = method == b"HEAD";
            if method != b"GET" && !head_request {
                let mut reply = text(
                    405,
                    "Method Not Allowed",
                    "method-not-allowed",
                    "the setup page answers GET and HEAD only",
                    None,
                );
                reply.headers.push("Allow", "GET, HEAD");
                return Some(Answer {
                    reply,
                    head_only: false,
                });
            }
            return Some(Answer {
                reply: route(&path, env.ca, &Intro::Proxied),
                head_only: head_request,
            });
        }
    };
    Some(Answer {
        reply,
        head_only: false,
    })
}

/// Reads what `line` and `headers` say about the reserved name.
fn classify(line: &RequestLine, headers: &Headers) -> About {
    let target = line.target.as_bytes();
    let mut hosts = Vec::new();
    let mut secure = false;
    let mut path = "/".to_owned();
    if line.method.as_bytes().eq_ignore_ascii_case(b"CONNECT") {
        hosts.push(canonicalize_authority(target));
        secure = true;
    } else {
        if let Some(absolute) = split_absolute(target) {
            hosts.push(canonicalize_authority(absolute.authority));
            secure = absolute.https;
            path = clean_path(absolute.rest);
        } else {
            path = clean_path(target);
        }
        for value in headers.get_all(b"host") {
            hosts.push(canonicalize_authority(value.trim_ascii()));
        }
    }
    if !hosts.iter().any(is_reserved) {
        return About::Elsewhere;
    }
    // Fail closed: every source must be one readable name, the same one.
    let first = match hosts.first() {
        Some(Ok(WireHost::Name(name))) => name.as_str(),
        _ => return About::Disagree,
    };
    let same = hosts
        .iter()
        .all(|h| matches!(h, Ok(WireHost::Name(n)) if n.as_str() == first));
    if !same {
        About::Disagree
    } else if secure {
        About::Secure
    } else if first == RESERVED_NAME {
        About::Page { path }
    } else {
        About::Subdomain
    }
}

/// True for the reserved name and any name below it.
fn is_reserved(host: &Result<WireHost, teapot_core::names::canonical::NameError>) -> bool {
    match host {
        Ok(WireHost::Name(name)) => {
            let name = name.as_str();
            name == RESERVED_NAME
                || name
                    .strip_suffix(RESERVED_NAME)
                    .is_some_and(|rest| rest.ends_with('.'))
        }
        _ => false,
    }
}

/// An absolute-form target taken apart.
struct Absolute<'a> {
    https: bool,
    authority: &'a [u8],
    /// Path and query, as sent; may be empty.
    rest: &'a [u8],
}

/// `http://authority/rest` or `https://...` (scheme case-insensitive); `None`
/// for any other target, which the pipeline judges.
fn split_absolute(target: &[u8]) -> Option<Absolute<'_>> {
    let (https, after) = if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") {
        (false, &target[7..])
    } else if target.len() >= 8 && target[..8].eq_ignore_ascii_case(b"https://") {
        (true, &target[8..])
    } else {
        return None;
    };
    let end = after
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(after.len());
    Some(Absolute {
        https,
        authority: &after[..end],
        rest: &after[end..],
    })
}

/// The path of an origin-form target or the rest of an absolute one: the part
/// before `?` or `#`, as text; an empty path is `/`; anything that is not a
/// path (`*`, bytes outside printable ASCII) matches no route.
fn clean_path(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .position(|b| matches!(b, b'?' | b'#'))
        .unwrap_or(raw.len());
    let path = &raw[..end];
    if path.is_empty() {
        return "/".to_owned();
    }
    if path.iter().all(|b| (0x21..=0x7e).contains(b)) {
        String::from_utf8_lossy(path).into_owned()
    } else {
        String::new()
    }
}

// ----- the direct path (bn-1wcr) -------------------------------------------

/// How the page introduces itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intro {
    /// Reached through the proxy, at the reserved name.
    Proxied,
    /// Served by the setup listener (`teapot proxy setup`).
    Direct {
        /// When the setup listener closes, RFC 3339.
        closes_at: String,
        /// The proxy listener's `address:port`. The page always names it
        /// (bn-2id7).
        proxy: String,
        /// The proxy listens on loopback only: no other device can use it.
        proxy_loopback: bool,
    },
}

fn intro_html(intro: &Intro) -> String {
    match intro {
        Intro::Proxied => "<p>You reached this page through teapot.</p>\n".to_owned(),
        Intro::Direct {
            closes_at,
            proxy,
            proxy_loopback,
        } => {
            let closes = html_escape(closes_at);
            let at = html_escape(proxy);
            let proxy = if *proxy_loopback {
                format!(
                    "<p>teapot&rsquo;s proxy listens on <code>{at}</code>, this machine&rsquo;s \
loopback address only, so this device cannot use it yet. Ask the person running teapot to \
start it on an address this device can reach.</p>\n"
                )
            } else {
                format!(
                    "<p>Once the root is trusted, set this device&rsquo;s HTTP proxy to \
<code>{at}</code>.</p>\n"
                )
            };
            format!(
                "<p>This page comes straight from teapot&rsquo;s setup listener, which \
serves only this page and the public root certificate (never its key), and closes at \
{closes}.</p>\n{proxy}"
            )
        }
    }
}

/// What the setup listener knows when it asks [`direct`].
#[derive(Debug, Clone, Copy)]
pub struct DirectEnv<'a> {
    /// The session's secret path segment (no slashes).
    pub secret: &'a str,
    /// False once the session has expired: every request gets the bare `404`.
    pub live: bool,
    /// The current root; `None` when the engine runs without a CA.
    pub ca: Option<&'a CertificateAuthority>,
    /// How the page introduces itself.
    pub intro: &'a Intro,
}

/// The setup listener's answer to a request line (module docs, "The direct
/// path"). `method` and `target` are as read; nothing from them is put in
/// the answer.
#[must_use]
pub fn direct(method: &[u8], target: &[u8], env: &DirectEnv<'_>) -> Answer {
    let head_request = method == b"HEAD";
    if !env.live || (method != b"GET" && !head_request) {
        return not_found_bare();
    }
    let path = clean_path(target);
    let Some(rest) = path.strip_prefix('/') else {
        return not_found_bare();
    };
    let (segment, file) = rest.split_once('/').unwrap_or((rest, ""));
    // The slash after the secret is required: the page's links are relative.
    if !rest.contains('/') || !secret_matches(segment.as_bytes(), env.secret.as_bytes()) {
        return not_found_bare();
    }
    let route_path = match file {
        "" => "/",
        "ca.pem" => PEM_PATH,
        "ca.der" => DER_PATH,
        "ca.crt" => CRT_PATH,
        _ => return not_found_bare(),
    };
    Answer {
        reply: route(route_path, env.ca, env.intro),
        head_only: head_request,
    }
}

/// True when `given` is `secret`, compared in constant time.
///
/// The length is public (every secret has the same length); for an equal
/// length every byte is compared, whatever differs, so the time does not say
/// how much of a guess was right.
#[must_use]
pub fn secret_matches(given: &[u8], secret: &[u8]) -> bool {
    if given.len() != secret.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in given.iter().zip(secret) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

/// The setup listener's one refusal: `404` with no body and no detail.
#[must_use]
pub fn not_found_bare() -> Answer {
    let mut headers = Headers::default();
    headers.push("Cache-Control", "no-store");
    harden(&mut headers, CSP_TEXT);
    Answer {
        reply: LocalReply {
            status: 404,
            reason: "Not Found".to_owned(),
            headers,
            body: Vec::new(),
        },
        head_only: false,
    }
}

// ----- routes ----------------------------------------------------------------

fn route(path: &str, ca: Option<&CertificateAuthority>, intro: &Intro) -> LocalReply {
    let found = matches!(path, "/" | PEM_PATH | DER_PATH | CRT_PATH);
    if !found {
        return not_found();
    }
    let Some(ca) = ca else {
        return text(
            503,
            "Service Unavailable",
            "no-ca",
            "teapot has no CA loaded, so there is no certificate to offer",
            Some("run `teapot ca show`; `teapot ca regenerate` makes a new one"),
        );
    };
    match path {
        PEM_PATH => download(
            "application/x-pem-file",
            "teapot-ca.pem",
            ca.cert_pem().as_bytes().to_vec(),
        ),
        DER_PATH => download(
            "application/x-x509-ca-cert",
            "teapot-ca.der",
            ca.cert_der().as_ref().to_vec(),
        ),
        CRT_PATH => download(
            "application/x-x509-ca-cert",
            "teapot-ca.crt",
            ca.cert_der().as_ref().to_vec(),
        ),
        _ => page(ca, intro),
    }
}

/// A plain-text reply with the hardening headers.
fn text(status: u16, reason: &str, code: &str, message: &str, fix: Option<&str>) -> LocalReply {
    let mut reply = local_reply::reply(status, reason, &Problem { code, message, fix });
    harden(&mut reply.headers, CSP_TEXT);
    reply
}

fn not_found() -> LocalReply {
    text(
        404,
        "Not Found",
        "not-found",
        "the setup page has no such address",
        Some("start at http://teapot.invalid/"),
    )
}

fn harden(headers: &mut Headers, csp: &str) {
    headers.push("X-Content-Type-Options", "nosniff");
    headers.push("Referrer-Policy", "no-referrer");
    headers.push("Content-Security-Policy", csp);
}

fn download(content_type: &str, file: &str, body: Vec<u8>) -> LocalReply {
    let mut headers = Headers::default();
    headers.push("Content-Type", content_type);
    headers.push(
        "Content-Disposition",
        format!("attachment; filename=\"{file}\""),
    );
    headers.push("Cache-Control", "no-store");
    harden(&mut headers, CSP_DOWNLOAD);
    LocalReply {
        status: 200,
        reason: "OK".to_owned(),
        headers,
        body,
    }
}

// ----- the page --------------------------------------------------------------

fn page(ca: &CertificateAuthority, intro: &Intro) -> LocalReply {
    let fingerprint = ca_sha256(ca);
    let mut sha1 = String::new();
    for byte in sha1::Sha1::digest(ca.cert_der().as_ref()) {
        let _ = write!(sha1, "{byte:02X}");
    }
    let body = html(&fingerprint, &sha1, intro);
    let csp = format!(
        "default-src 'none'; style-src 'sha256-{}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        STANDARD.encode(Sha256::digest(STYLE.as_bytes()))
    );
    let mut headers = Headers::default();
    headers.push("Content-Type", "text/html; charset=utf-8");
    headers.push("Cache-Control", "no-store");
    harden(&mut headers, &csp);
    LocalReply {
        status: 200,
        reason: "OK".to_owned(),
        headers,
        body: body.into_bytes(),
    }
}

fn html(fingerprint: &str, sha1: &str, intro: &Intro) -> String {
    let fp = html_escape(fingerprint);
    // The root's name in a trust store carries the start of its fingerprint, so
    // a later root is never mistaken for this one.
    let sha1 = html_escape(sha1);
    // The direct page lives under `/<secret>/`: its links are relative.
    let (pem, der, crt) = match intro {
        Intro::Proxied => (
            html_escape(PEM_PATH),
            html_escape(DER_PATH),
            html_escape(CRT_PATH),
        ),
        Intro::Direct { .. } => (
            html_escape(&PEM_PATH[1..]),
            html_escape(&DER_PATH[1..]),
            html_escape(&CRT_PATH[1..]),
        ),
    };
    let intro = intro_html(intro);
    let mut out = String::new();
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>teapot setup</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
<h1>teapot setup</h1>\n\
{intro}\
<p>To read HTTPS traffic, teapot signs \
certificates with its own root certificate, and your browser or system must \
trust that root first. Trust it only for testing you are allowed to do, and \
remove it afterwards.</p>\n\
<h2>1. Download the root certificate</h2>\n\
<ul>\n\
<li><a href=\"{pem}\">teapot-ca.pem</a> (PEM: Linux, macOS, Firefox, most tools)</li>\n\
<li><a href=\"{crt}\">teapot-ca.crt</a> (DER: Windows, Android)</li>\n\
<li><a href=\"{der}\">teapot-ca.der</a> (DER, same file)</li>\n\
</ul>\n\
<h2>2. Check it is yours</h2>\n\
<p>SHA-256 fingerprint of the certificate:</p>\n\
<pre class=\"fp\">{fp}</pre>\n\
<p>It must equal the fingerprint that <code>teapot ca show</code> prints on the \
machine running teapot. If it does not, do not install it.</p>\n\
<h2>3. Trust it</h2>\n\
<p><strong>Warning.</strong> Anyone who holds teapot&rsquo;s private key can \
forge certificates for every site, on every device that trusts this root. Trust \
it only on the machines and profiles you need, keep teapot&rsquo;s data \
directory private, and remove the root when the test is over (section 4). The \
built-in browser, <code>teapot browser</code>, needs none of this.</p>\n\
<p>On the machine running teapot, run <code>teapot ca install</code>. It \
prints the steps and runs none of them. Each step first copies the \
certificate file to a private temporary file and refuses, changing nothing, if \
that copy is not the certificate with the fingerprint above. Then it adds the \
root only when its name is free, skips it when this same root is already there, and refuses, \
changing nothing, when the name holds another certificate. Then check the \
result line. For other devices:</p>\n\
<h3>Firefox</h3>\n\
<p>Settings, Privacy &amp; Security, Certificates, View Certificates, Authorities, \
Import. Pick the PEM file and tick &ldquo;Trust this CA to identify websites&rdquo;.</p>\n\
<h3>Chrome, Chromium, Edge on Linux</h3>\n\
<p>Settings, Privacy and security, Security, Manage certificates, Authorities, \
Import. Or run <code>teapot ca install</code> and use its chromium step.</p>\n\
<h3>Linux, system store, and macOS</h3>\n\
<p>Run <code>teapot ca install</code> and use the system step for your \
distribution, or for macOS.</p>\n\
<h3>Windows (Edge, Chrome)</h3>\n\
<p>Open <code>teapot-ca.crt</code>, choose Install Certificate, Local Machine, \
and place it in Trusted Root Certification Authorities. Then run \
<code>certmgr.msc</code> or <code>certlm.msc</code> and check, on Details, \
that Thumbprint (SHA-1) and SHA-256 equal the values in section 4.</p>\n\
<h3>Android</h3>\n\
<p>Settings, Security, Encryption &amp; credentials, Install a certificate, CA \
certificate. Pick <code>teapot-ca.crt</code>. Since Android 7 most apps ignore \
user certificates; browsers that use them still work.</p>\n\
<h3>iOS</h3>\n\
<p>Open the downloaded file and install the profile in Settings. Then Settings, \
General, About, Certificate Trust Settings, and switch the root on.</p>\n\
"
    );
    remove_section(&mut out, &fp, &sha1);
    out.push_str("</body>\n</html>\n");
    out
}

/// Section 4 of the page: remove the root, by fingerprint.
fn remove_section(out: &mut String, fp: &str, sha1: &str) {
    let _ = write!(
        out,
        "<h2>4. Remove it afterwards</h2>\n\
<p>Remove the root from every place you trusted it when the test is over. \
Anyone with a copy of the key can forge certificates wherever it stays \
trusted.</p>\n\
<p>On the machine that runs teapot, run <code>teapot ca removal</code>. It \
prints guarded removal commands for every platform; each acts only on the \
exact certificate (Linux and NSS stores by full SHA-256, macOS by exact SHA-1 \
hash; Windows is manual; fingerprints below), and reports <em>removed</em>, \
<em>not present</em>, <em>skipped</em>, <em>STILL TRUSTED</em>, \
<em>FAILED</em> or <em>UNKNOWN</em>. A command prints \
<em>removed</em> only after it reads the store again and finds the root gone; \
a tool&rsquo;s exit status alone never does. Anything but <em>removed</em> or \
<em>not present</em> means the root may still be trusted. After \
<code>teapot ca regenerate</code>, which does not revoke the old root, run \
<code>teapot ca removal --certificate FILE</code> on the saved old \
certificate (the <code>retired</code> folder in the CA directory).</p>\n\
<p>On a device without teapot (a phone, or Windows), compare the fingerprint \
of the root in the settings with these values, and remove only a match. \
SHA-256: <code>{fp}</code>. SHA-1: <code>{sha1}</code>.</p>\n\
<h3>Firefox</h3>\n\
<p>A root you imported through Firefox Settings can only be removed there, in \
every profile you used: Settings, Privacy &amp; Security, Certificates, View \
Certificates, Authorities.</p>\n\
<h3>Windows</h3>\n\
<p>Manual; teapot prints no command. Run <code>certmgr.msc</code> (Current \
User) and <code>certlm.msc</code> (Local Computer), open Trusted Root \
Certification Authorities, Certificates, find <em>teapot interception \
root</em>, open it, and on Details compare Thumbprint (SHA-1) with the SHA-1 \
above and SHA-256 with the SHA-256 above. Delete only an exact match.</p>\n\
<h3>Android</h3>\n\
<p>Settings, Security, Encryption &amp; credentials, User credentials. Open the \
teapot root and remove it.</p>\n\
<h3>iOS</h3>\n\
<p>Settings, General, VPN &amp; Device Management. Open the teapot profile and \
remove it. Also check Certificate Trust Settings.</p>\n\
<h3>Linux and macOS</h3>\n\
<p>Use <code>teapot ca removal</code> on the machine with teapot. To remove by \
hand, open the system or browser certificate manager and compare the \
fingerprint first.</p>\n\
"
    );
}

/// `text` safe inside HTML text and quoted attribute values.
#[must_use]
pub fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The SHA-256 fingerprint of `ca`'s certificate as `teapot ca show` prints
/// it (and the page shows it).
#[must_use]
pub fn ca_sha256(ca: &CertificateAuthority) -> String {
    colon_hex(&Sha256::digest(ca.cert_der().as_ref()))
}

/// Upper-case hex pairs joined by colons: what `teapot ca show` prints.
fn colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::HttpVersion;

    use super::*;

    fn line(method: &str, target: &str) -> RequestLine {
        RequestLine {
            method: method.as_bytes().to_vec().into(),
            target: target.as_bytes().to_vec().into(),
            version: HttpVersion::Http11,
        }
    }

    fn about(method: &str, target: &str, hosts: &[&str]) -> About {
        let mut headers = Headers::default();
        for host in hosts {
            headers.push("Host", *host);
        }
        classify(&line(method, target), &headers)
    }

    fn page_at(path: &str) -> About {
        About::Page {
            path: path.to_owned(),
        }
    }

    #[test]
    fn the_name_is_found_in_every_spelling() {
        for host in [
            "teapot.invalid",
            "TEAPOT.Invalid",
            "teapot.invalid.",
            "teapot.invalid:8080",
            " teapot.invalid ",
            "teapot\u{3002}invalid",
        ] {
            assert_eq!(about("GET", "/", &[host]), page_at("/"), "{host:?}");
            if !host.contains(' ') {
                assert_eq!(
                    about("GET", &format!("http://{host}/ca.pem"), &[]),
                    page_at("/ca.pem"),
                    "{host:?}"
                );
            }
        }
        assert_eq!(about("GET", "/", &["x.teapot.invalid"]), About::Subdomain);
        assert_eq!(about("GET", "/", &["xteapot.invalid"]), About::Elsewhere);
        assert_eq!(
            about("GET", "/", &["teapot.invalid.example"]),
            About::Elsewhere
        );
        assert_eq!(about("GET", "/", &["example.test"]), About::Elsewhere);
        assert_eq!(about("GET", "/", &[]), About::Elsewhere);
    }

    #[test]
    fn disagreeing_sources_fail_closed() {
        assert_eq!(
            about("GET", "http://teapot.invalid/", &["example.test"]),
            About::Disagree
        );
        assert_eq!(
            about("GET", "http://example.test/", &["teapot.invalid"]),
            About::Disagree
        );
        assert_eq!(
            about("GET", "/", &["teapot.invalid", "x.teapot.invalid"]),
            About::Disagree
        );
        assert_eq!(
            about("GET", "/", &["teapot.invalid", "bad host"]),
            About::Disagree
        );
    }

    #[test]
    fn connect_and_https_are_secure() {
        assert_eq!(about("CONNECT", "teapot.invalid:443", &[]), About::Secure);
        assert_eq!(about("connect", "TEAPOT.invalid.:80", &[]), About::Secure);
        assert_eq!(about("GET", "https://teapot.invalid/", &[]), About::Secure);
        assert_eq!(about("CONNECT", "example.test:443", &[]), About::Elsewhere);
    }

    #[test]
    fn the_path_is_cut_at_the_query_and_never_decoded() {
        assert_eq!(about("GET", "/?a=b", &["teapot.invalid"]), page_at("/"));
        assert_eq!(about("GET", "http://teapot.invalid", &[]), page_at("/"));
        assert_eq!(about("GET", "http://teapot.invalid?x", &[]), page_at("/"));
        assert_eq!(
            about("GET", "/ca.pem#x", &["teapot.invalid"]),
            page_at("/ca.pem")
        );
        assert_eq!(
            about("GET", "/%63a.pem", &["teapot.invalid"]),
            page_at("/%63a.pem")
        );
        assert_eq!(about("GET", "*", &["teapot.invalid"]), page_at("*"));
    }

    #[test]
    fn html_is_escaped() {
        assert_eq!(
            html_escape("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
    }

    fn direct_env<'a>(secret: &'a str, live: bool, intro: &'a Intro) -> DirectEnv<'a> {
        DirectEnv {
            secret,
            live,
            ca: None,
            intro,
        }
    }

    #[test]
    fn the_direct_path_answers_only_under_the_secret() {
        let intro = Intro::Direct {
            closes_at: "2030-01-01T00:00:00Z".to_owned(),
            proxy: "127.0.0.1:8080".to_owned(),
            proxy_loopback: true,
        };
        let secret = "s3cretS3cretS3cret";
        let env = direct_env(secret, true, &intro);
        // No CA in this test: a served route is the `503 no-ca`, a refused one
        // the bare `404`.
        for target in [
            "/s3cretS3cretS3cret/",
            "/s3cretS3cretS3cret/?x=1",
            "/s3cretS3cretS3cret/ca.pem",
            "/s3cretS3cretS3cret/ca.der",
            "/s3cretS3cretS3cret/ca.crt",
        ] {
            assert_eq!(
                direct(b"GET", target.as_bytes(), &env).status(),
                503,
                "{target}"
            );
            assert_eq!(
                direct(b"HEAD", target.as_bytes(), &env).status(),
                503,
                "{target}"
            );
        }
        let bare = not_found_bare().to_bytes();
        for (method, target) in [
            ("GET", "/"),
            ("GET", "/ca.pem"),
            ("GET", "/s3cretS3cretS3cret"),
            ("GET", "/s3cretS3cretS3creT/"),
            ("GET", "/s3cretS3cretS3cre/"),
            ("GET", "/s3cretS3cretS3cret/ca.key"),
            ("GET", "/s3cretS3cretS3cret/x/ca.pem"),
            ("GET", "http://host/s3cretS3cretS3cret/"),
            ("GET", "*"),
            ("POST", "/s3cretS3cretS3cret/"),
            ("PUT", "/s3cretS3cretS3cret/ca.pem"),
        ] {
            let answer = direct(method.as_bytes(), target.as_bytes(), &env);
            assert_eq!(answer.to_bytes(), bare, "{method} {target}");
        }
        let expired = direct_env(secret, false, &intro);
        assert_eq!(
            direct(b"GET", b"/s3cretS3cretS3cret/", &expired).to_bytes(),
            bare
        );
        let text = String::from_utf8(bare).expect("ascii");
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        assert!(
            text.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"),
            "{text}"
        );
    }

    #[test]
    fn secrets_compare_whole() {
        assert!(secret_matches(b"abc", b"abc"));
        assert!(!secret_matches(b"abd", b"abc"));
        assert!(!secret_matches(b"ab", b"abc"));
        assert!(!secret_matches(b"", b"abc"));
    }

    #[test]
    fn the_direct_page_links_relatively_and_says_when_it_closes() {
        let intro = Intro::Direct {
            closes_at: "2030-01-01T00:00:00Z".to_owned(),
            proxy: "192.0.2.7:8080".to_owned(),
            proxy_loopback: false,
        };
        let page = html("AA:BB", "AABB", &intro);
        assert!(page.contains("<a href=\"ca.pem\">"), "{page}");
        assert!(page.contains("<a href=\"ca.crt\">"), "{page}");
        assert!(!page.contains("href=\"/"), "{page}");
        assert!(page.contains("closes at 2030-01-01T00:00:00Z"), "{page}");
        assert!(page.contains("<code>192.0.2.7:8080</code>"), "{page}");
        assert!(
            page.contains("set this device&rsquo;s HTTP proxy"),
            "{page}"
        );
        // bn-2id7: on loopback too, the page names the proxy address.
        let loopback = Intro::Direct {
            closes_at: "2030-01-01T00:00:00Z".to_owned(),
            proxy: "127.0.0.1:8080".to_owned(),
            proxy_loopback: true,
        };
        let page = html("AA:BB", "AABB", &loopback);
        assert!(page.contains("<code>127.0.0.1:8080</code>"), "{page}");
        assert!(page.contains("cannot use it yet"), "{page}");
        assert!(page.contains("<pre class=\"fp\">AA:BB</pre>"), "{page}");
        let proxied = html("AA:BB", "AABB", &Intro::Proxied);
        assert!(proxied.contains("<a href=\"/ca.pem\">"), "{proxied}");
        assert!(proxied.contains("You reached this page through teapot."));
    }
}
