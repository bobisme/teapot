//! Local answers: 400 for ambiguous client framing, 502 for the server's fault,
//! 403 naming a refused address.
//!
//! Every reply teapot writes itself goes through here, so they all read the
//! same way: a status line, `Content-Type: text/plain`, `Cache-Control:
//! no-store`, and a short body of three or four lines that names the status,
//! a stable code, what happened and how to fix it:
//!
//! ```text
//! teapot: 403 Forbidden
//! code: address-not-listed
//! message: 192.0.2.9:80 refused (address-not-listed): ...
//! fix: if the owner approved it, they add it to the pass in writing; ...
//! ```
//!
//! The pipeline (`pipeline::driver`) builds its 400, 403, 431, 500, 502 and
//! 505 here; the proxy loop its 408 and 504 (timeouts) and the `CONNECT`
//! stand-in. The pipeline writes `Content-Length` and, where the exchange
//! ends the client connection, `Connection: close`.
//!
//! # Escaping
//!
//! A message may quote something derived from the request (a refusal names
//! the address; a parse error its kind). Every text is escaped before it
//! goes into a body: printable ASCII stays, a backslash is doubled, anything
//! else (control characters, CR and LF, bytes over 0x7e, bidirectional
//! controls) becomes `\u{XXXX}`, and a text is cut at [`MAX_TEXT`]
//! characters. Attacker bytes are therefore never echoed raw, and a reply can
//! never carry a header line it was not built with.
//!
//! Owner: bn-2g9. Used by bn-3e1 (relay block) and bn-ra2.

use std::fmt::Write as _;

use teapot_core::flow::Headers;

use crate::gate::Refusal;
use crate::pipeline::stage::LocalReply;

/// The most characters of one text in a reply body.
pub const MAX_TEXT: usize = 400;

/// What a reply says besides its status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Problem<'a> {
    /// A stable code (`bad-request`, `address-not-listed`, ...).
    pub code: &'a str,
    /// What happened.
    pub message: &'a str,
    /// How to fix it, when there is a step.
    pub fix: Option<&'a str>,
}

/// A reply with `status` and `reason` saying `problem` (module docs).
#[must_use]
pub fn reply(status: u16, reason: &str, problem: &Problem<'_>) -> LocalReply {
    let mut body = String::new();
    let _ = writeln!(body, "teapot: {status} {}", escape(reason));
    let _ = writeln!(body, "code: {}", escape(problem.code));
    let _ = writeln!(body, "message: {}", escape(problem.message));
    if let Some(fix) = problem.fix {
        let _ = writeln!(body, "fix: {}", escape(fix));
    }
    let mut headers = Headers::default();
    headers.push("Content-Type", "text/plain; charset=utf-8");
    headers.push("Cache-Control", "no-store");
    LocalReply {
        status,
        reason: escape(reason),
        headers,
        body: body.into_bytes(),
    }
}

/// A reply for `status` whose code and fix follow from the status
/// ([`code_for`]), saying `message`.
#[must_use]
pub fn for_status(status: u16, reason: &str, message: &str) -> LocalReply {
    let (code, fix) = code_for(status);
    reply(status, reason, &Problem { code, message, fix })
}

/// The `408` for a request body that stopped coming. A job's client may be a
/// hostile page, so it is not told the setting (bn-ykgl9).
#[must_use]
pub fn body_timeout(message: &str, job: bool) -> LocalReply {
    reply(
        408,
        "Request Timeout",
        &Problem {
            code: "request-timeout",
            message,
            fix: (!job).then_some(
                "send the request body without a longer pause, or raise [proxy] idle-timeout-secs",
            ),
        },
    )
}

/// The `403` for a refusal known only by code and text (the pipeline's
/// `Refusal`, the connector's admission refusal).
///
/// The text is the gate's one line, which names the address and ends in
/// `; fix: ...`. The fix goes on its own line, so a long message cut at [`MAX_TEXT`]
/// never takes the fix with it (bn-1fe).
#[must_use]
pub fn refused(code: &str, message: &str) -> LocalReply {
    let (message, fix) = match message.rsplit_once("; fix: ") {
        Some((message, fix)) => (message, Some(fix)),
        None => (message, None),
    };
    reply(403, "Forbidden", &Problem { code, message, fix })
}

/// The `403` for a typed gate refusal: its code, its message (with the
/// address and name it was about) and its fix, each on its own line.
#[must_use]
pub fn refusal(refusal: &Refusal) -> LocalReply {
    let mut message = String::new();
    if let Some(addr) = refusal.address {
        let _ = write!(message, "{addr} ");
        if let Some(name) = &refusal.name {
            let _ = write!(message, "for {name} ");
        }
        message.push_str("refused: ");
    }
    message.push_str(&refusal.message);
    reply(
        403,
        "Forbidden",
        &Problem {
            code: refusal.code(),
            message: &message,
            fix: refusal
                .fix
                .as_ref()
                .map(teapot_api::registry::CommandLine::as_str),
        },
    )
}

/// The `502` for an upstream that could not be connected to (lookup, dial
/// or TLS failed): its own code, since nothing was received.
#[must_use]
pub fn upstream_failed(message: &str) -> LocalReply {
    reply(
        502,
        "Bad Gateway",
        &Problem {
            code: "upstream-unreachable",
            message,
            fix: Some(
                "check that the server is up and its name resolves; `teapot hosts add NAME=ADDR` pins an address",
            ),
        },
    )
}

/// The stable code and the fix for a reply of `status`.
#[must_use]
pub const fn code_for(status: u16) -> (&'static str, Option<&'static str>) {
    match status {
        400 => (
            "bad-request",
            Some(
                "send one well-formed HTTP/1 request; teapot does not forward a message whose end is ambiguous",
            ),
        ),
        403 => ("refused", None),
        408 => (
            "request-timeout",
            Some(
                "send the whole request head within the header timeout ([proxy] header-timeout-secs)",
            ),
        ),
        431 => (
            "head-too-large",
            Some("send a request head of at most 64 KiB and 256 header lines"),
        ),
        502 => (
            "bad-gateway",
            Some(
                "the server's answer could not be relayed; the flow records what it sent (`teapot flows show`)",
            ),
        ),
        504 => (
            "upstream-timeout",
            Some(
                "the server did not answer in time; raise [proxy] upstream-response-timeout-secs or upstream-idle-timeout-secs if it is slow on purpose",
            ),
        ),
        505 => ("version-not-supported", Some("send HTTP/1.1 or HTTP/1.0")),
        _ => ("internal-error", None),
    }
}

/// The whole reply as bytes, for the few replies the proxy loop writes
/// outside an exchange (a head that timed out, the `CONNECT` stand-in).
/// Always `Connection: close`.
#[must_use]
pub fn to_bytes(reply: &LocalReply) -> Vec<u8> {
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
    out.extend_from_slice(&reply.body);
    out
}

/// `text` made safe for a reply body (module docs).
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_TEXT));
    for (n, c) in text.chars().enumerate() {
        if n == MAX_TEXT {
            out.push_str("...");
            break;
        }
        match c {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            other => {
                let _ = write!(out, "\\u{{{:04x}}}", u32::from(other));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::RefusalCode;

    fn body(reply: &LocalReply) -> String {
        String::from_utf8(reply.body.clone()).expect("utf8")
    }

    #[test]
    fn a_reply_names_status_code_message_and_fix() {
        let reply = for_status(400, "Bad Request", "the request's framing is ambiguous");
        assert_eq!(reply.status, 400);
        assert_eq!(
            body(&reply),
            "teapot: 400 Bad Request\ncode: bad-request\nmessage: the request's framing is ambiguous\nfix: send one well-formed HTTP/1 request; teapot does not forward a message whose end is ambiguous\n"
        );
        assert_eq!(
            reply.headers.get(b"content-type"),
            Some(&b"text/plain; charset=utf-8"[..])
        );
    }

    #[test]
    fn a_long_refusal_keeps_its_fix_on_its_own_line() {
        let message = format!(
            "{} refused: {}; fix: run `teapot pass show`",
            "a".repeat(20),
            "b".repeat(500)
        );
        let text = body(&refused("name-not-listed", &message));
        assert!(text.ends_with("\nfix: run `teapot pass show`\n"), "{text}");
        assert!(!text.contains("; fix:"), "{text}");
        let text = body(&refused("x", "no fix here"));
        assert!(!text.contains("fix:"), "{text}");
    }

    #[test]
    fn hostile_text_is_escaped_and_bounded() {
        let reply = refused("x\r\nSet-Cookie: a=b", "evil\u{202e}\u{1b}[31m\\ok");
        let text = body(&reply);
        assert!(!text.contains('\r'), "{text}");
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(
            text.contains("code: x\\u{000d}\\u{000a}Set-Cookie: a=b\n"),
            "{text}"
        );
        assert!(text.contains("evil\\u{202e}\\u{001b}[31m\\\\ok"), "{text}");
        let long = "a".repeat(MAX_TEXT * 3);
        assert_eq!(escape(&long).len(), MAX_TEXT + 3);
    }

    #[test]
    fn a_typed_refusal_gives_code_address_and_fix() {
        let refusal = Refusal::new(RefusalCode::PassRequired, "no pass is attached")
            .at("192.0.2.9:80".parse().expect("addr"));
        let text = body(&super::refusal(&refusal));
        assert!(
            text.starts_with("teapot: 403 Forbidden\ncode: pass-required\n"),
            "{text}"
        );
        assert!(
            text.contains("message: 192.0.2.9:80 refused: no pass is attached\n"),
            "{text}"
        );
        assert!(text.contains("fix: attach a pass"), "{text}");
    }

    #[test]
    fn bytes_have_the_right_length_and_close() {
        let bytes = to_bytes(&for_status(408, "Request Timeout", "slow"));
        let text = String::from_utf8(bytes).expect("utf8");
        let (head, body) = text.split_once("\r\n\r\n").expect("head");
        assert!(
            head.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "{head}"
        );
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{head}"
        );
        assert!(head.ends_with("Connection: close"), "{head}");
    }
}
