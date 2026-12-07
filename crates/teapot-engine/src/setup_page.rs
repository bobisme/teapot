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
//! Owner: bn-ra2.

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
                reply: route(&path, env.ca),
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

// ----- routes ----------------------------------------------------------------

fn route(path: &str, ca: Option<&CertificateAuthority>) -> LocalReply {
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
        _ => page(ca),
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

fn page(ca: &CertificateAuthority) -> LocalReply {
    let fingerprint = colon_hex(&Sha256::digest(ca.cert_der().as_ref()));
    let mut sha1 = String::new();
    for byte in sha1::Sha1::digest(ca.cert_der().as_ref()) {
        let _ = write!(sha1, "{byte:02X}");
    }
    let body = html(&fingerprint, &sha1);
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

fn html(fingerprint: &str, sha1: &str) -> String {
    let fp = html_escape(fingerprint);
    // The root's name in a trust store carries the start of its fingerprint, so
    // a later root is never mistaken for this one.
    let sha1 = html_escape(sha1);
    let pem = html_escape(PEM_PATH);
    let der = html_escape(DER_PATH);
    let crt = html_escape(CRT_PATH);
    let mut out = String::new();
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>teapot setup</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
<h1>teapot setup</h1>\n\
<p>You reached this page through teapot. To read HTTPS traffic, teapot signs \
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
}
