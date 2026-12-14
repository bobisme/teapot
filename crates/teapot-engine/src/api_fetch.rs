//! The URL form of `api import` (bn-1r35, plan 9.11): fetch an API
//! description from a URL the operator gave, or ask a GraphQL endpoint for
//! its schema, under bounds, through the one originated-send path.
//!
//! Owner: bn-1r35 (M6.5, notes/m6-5-layout.md). The handler is
//! `crate::commands::api_import`; it parses what this module returns with
//! the same reader, limits and store as a file.
//!
//! # The URL
//!
//! [`target`] reads it before anything else and never echoes it in an
//! error: an absolute `http` or `https` URL of printable ASCII, at most
//! [`teapot_store::api_docs::MAX_SOURCE`] bytes, with a host, and with no
//! user information, query or fragment (the `--server` rules of bn-3hnr).
//! Nothing in the URL can carry a credential, and none is added: the fetch
//! carries no session, cookie or `Authorization` header.
//!
//! # The send
//!
//! One [`crate::replay::Send`] through the engine's replay client, so the
//! first request and every redirect hop each pass the stop path, the
//! window, the scope and the pass, the allocator and the connector's
//! address check before a byte is written; a refused hop is not sent.
//! Each hop is a flow with origin `replay`, tagged [`TAG`].
//!
//! - **Redirects** (a description only): at most [`MAX_REDIRECTS`], each
//!   to a `Location` judged again in full. A redirect from `https` to
//!   `http` is refused (`ReplayClient::with_no_downgrade`). A final answer
//!   that is still a redirect is refused (`too-many-redirects`).
//! - **GraphQL**: one `POST` of the standard introspection query to the URL
//!   given, and nowhere else: no redirect is followed. The body has no
//!   `operationName`, so the flow names no operation and no imported field
//!   counts as seen in the site map because of it.
//! - **Size**: the response body is read through a hard cap of the
//!   reader's `max_bytes` (16 MiB): the read stops one byte past it and
//!   the exchange is closed, nothing more is read. Its content coding is
//!   then undone by the streaming decoder ([`decode`]) with the same cap on
//!   its output, so a gzip or deflate bomb stops at the cap.
//! - **Time**: every hop is cut at one absolute deadline, [`TOTAL_TIME`]
//!   after the start, in band, however slowly the peer sends.
//!
//! Anything but a complete `2xx` answer within those bounds is an error and
//! nothing is written: the stored document, if any, stays as it was.

use std::time::Duration;

use asupersync::Cx;
use teapot_api::registry::CommandError;
use teapot_core::api_doc::Origin as DocOrigin;
use teapot_core::decode::{self, Limits as DecodeLimits, Status};
use teapot_core::flow::{Headers, Origin, Scheme};

use crate::clock::Clock as _;
use crate::commands::requests::{Url, base_request, parse_url};
use crate::replay::{Hop, Message, ReplayClient, Replayed, Send};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The tag on every flow a fetch records.
pub const TAG: &str = "api-import";

/// Most redirects a description fetch follows.
pub const MAX_REDIRECTS: u8 = 5;

/// The absolute bound on one fetch, every hop included.
pub const TOTAL_TIME: Duration = Duration::from_secs(60);

/// The work label on the stop path; never the URL.
const LABEL: &str = "api import";

/// The fix of a URL error.
const URL_FIX: &str = "teapot api import https://api.example.test/openapi.json";

/// The standard introspection query (the one GraphQL tools send), without
/// an operation name in the request body.
pub const INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name } \
mutationType { name } subscriptionType { name } types { ...FullType } directives { name \
description locations args { ...InputValue } } } } fragment FullType on __Type { kind name \
description fields(includeDeprecated: true) { name description args { ...InputValue } type { \
...TypeRef } isDeprecated deprecationReason } inputFields { ...InputValue } interfaces { \
...TypeRef } enumValues(includeDeprecated: true) { name description isDeprecated \
deprecationReason } possibleTypes { ...TypeRef } } fragment InputValue on __InputValue { name \
description type { ...TypeRef } defaultValue } fragment TypeRef on __Type { kind name ofType { \
kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { \
kind name ofType { kind name } } } } } } } }";

/// What is fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A description: `GET`, redirects followed.
    Document,
    /// A GraphQL endpoint: `POST` of [`INTROSPECTION_QUERY`], no redirect.
    GraphQl,
}

/// A URL checked for a fetch ([`target`]).
#[derive(Debug)]
pub struct Target {
    url: Url,
    /// `scheme://host[:port]/path`, the port only when it is not the
    /// scheme's: the document's identity in the store.
    pub source: String,
}

/// What a fetch read, before its content coding is undone.
#[derive(Debug)]
pub struct Fetched {
    /// The final response's headers.
    headers: Headers,
    /// Its body as read (chunk framing removed, content coding kept).
    body: Vec<u8>,
    /// Requests sent (the first and each redirect hop).
    pub requests: u64,
    /// The flows they were recorded as, in order.
    pub flows: Vec<u64>,
}

fn url_error(why: &str) -> CommandError {
    CommandError::usage("invalid-url", format!("the URL {why}; nothing was sent")).with_fix(URL_FIX)
}

/// True when `text` is meant as a URL: it starts with a scheme and `://`.
/// `api import` reads anything else as a file.
#[must_use]
pub fn is_url(text: &str) -> bool {
    teapot_api::registry::paths::looks_like_a_url(text)
}

/// Checks `text` for a fetch (module docs, "The URL"). The error never
/// holds the text.
///
/// # Errors
///
/// `invalid-url` (exit 1), saying why.
pub fn target(text: &str) -> Result<Target, CommandError> {
    if text.len() > teapot_store::api_docs::MAX_SOURCE {
        return Err(url_error(&format!(
            "is longer than {} bytes",
            teapot_store::api_docs::MAX_SOURCE
        )));
    }
    if !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(url_error(
            "has a space, a control character or a byte that is not ASCII",
        ));
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err(url_error("is not an absolute URL"));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(url_error("is not an http or https URL"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(url_error("holds user information; give the URL without it"));
    }
    if text.contains(['?', '#']) {
        return Err(url_error(
            "has a query or a fragment; give the URL without them",
        ));
    }
    let url = parse_url(text).map_err(|_| url_error("does not name a host teapot can send to"))?;
    let origin = DocOrigin {
        scheme: url.destination.scheme.as_str().to_owned(),
        host: url.destination.host.clone(),
        port: url.destination.port,
    };
    let source = format!("{}{}", origin.label(), url.target);
    Ok(Target { url, source })
}

impl Target {
    /// The send for `kind` (module docs, "The send").
    fn send(&self, kind: Kind, now: time::OffsetDateTime) -> Send {
        let (method, body) = match kind {
            Kind::Document => ("GET", None),
            Kind::GraphQl => (
                "POST",
                Some(
                    serde_json::json!({ "query": INTROSPECTION_QUERY })
                        .to_string()
                        .into_bytes(),
                ),
            ),
        };
        let mut request = base_request(method, &self.url, now);
        match kind {
            Kind::Document => request.headers.push(
                "Accept",
                "application/json, application/yaml, text/yaml, */*;q=0.5",
            ),
            Kind::GraphQl => {
                request.headers.push("Accept", "application/json");
                request.headers.push("Content-Type", "application/json");
            }
        }
        request.headers.push("Accept-Encoding", "gzip, deflate");
        let message = Message::Request {
            request: Box::new(request),
            body,
        };
        let mut send = Send::replay(message, self.url.destination.clone(), None);
        send.origin = Origin::Replay;
        send.kind = WorkKind::Send;
        LABEL.clone_into(&mut send.label);
        send.follow = match kind {
            Kind::Document => MAX_REDIRECTS,
            Kind::GraphQl => 0,
        };
        send.http2 = false;
        send.keep_answer = true;
        send.tags.push(TAG.to_owned());
        send
    }

    /// The URL's scheme.
    #[must_use]
    pub const fn scheme(&self) -> Scheme {
        self.url.destination.scheme
    }
}

/// Fetches `target` with `client` (module docs): every hop through the
/// gate, the body through a hard cap of `max_bytes`, all of it by
/// [`TOTAL_TIME`].
///
/// # Errors
///
/// The send's refusal as the replay client reports it (scope, pass, stop,
/// units: exit 4) when the first request is refused; a refused redirect hop
/// with the same reason; `too-many-redirects`, `api-fetch-status`,
/// `api-fetch-blocked`, `api-doc-too-large` or `api-fetch-failed` for an
/// answer that is not a complete `2xx` body within the bounds.
pub async fn fetch<R: Resolve + 'static, D: Dial>(
    client: &ReplayClient<R, D>,
    cx: &Cx,
    target: &Target,
    kind: Kind,
    max_bytes: usize,
) -> Result<Fetched, CommandError> {
    let client = client
        .with_hard_response_cap(max_bytes as u64)
        .with_no_downgrade();
    let deadline = cx.now() + TOTAL_TIME;
    let message = format!(
        "the API description fetch passed its bound of {} s; nothing was written",
        TOTAL_TIME.as_secs()
    );
    let send = target.send(kind, client.clock().now_utc());
    let replayed = client
        .send_by(cx, deadline, &message, &send)
        .await
        .map_err(|e| CommandError::from(&e))?;
    answer(&replayed, kind, max_bytes)
}

/// The fetch's result from what the send did.
fn answer(replayed: &Replayed, kind: Kind, max_bytes: usize) -> Result<Fetched, CommandError> {
    let requests = replayed.hops.len() as u64;
    let flows: Vec<u64> = replayed
        .hops
        .iter()
        .filter_map(|h| h.flow)
        .map(|f| f.0)
        .collect();
    if let Some(refused) = &replayed.follow_refused {
        let error = CommandError::from(refused);
        let mut redirect = CommandError::with_reason(
            error.class(),
            error.reason().to_owned(),
            "redirect-refused",
            format!(
                "the redirect was not followed: {}; nothing was written",
                error.message()
            ),
        );
        if let Some(fix) = error.fix_line() {
            redirect = redirect.with_fix(fix);
        }
        for advice in error.advice() {
            redirect = redirect.with_advice(advice.clone());
        }
        return Err(redirect);
    }
    let Some(last) = replayed.hops.last() else {
        return Err(CommandError::system(
            "api-fetch-failed",
            "the fetch recorded no request; nothing was written",
        ));
    };
    if !last.outcome.is_complete() {
        if last.length.is_some_and(|n| n > max_bytes as u64) {
            return Err(too_large(max_bytes));
        }
        return Err(CommandError::system(
            "api-fetch-failed",
            format!(
                "the fetch did not complete: {}; nothing was written",
                last.outcome
            ),
        ));
    }
    if last.blocked.is_some() {
        return Err(CommandError::system(
            "api-fetch-blocked",
            "the server answered with a bot challenge, not the description; nothing was written",
        )
        .with_fix("teapot flows list --tag challenge"));
    }
    let status = last.status.unwrap_or(0);
    if is_redirect(last) {
        return Err(match kind {
            Kind::Document => CommandError::usage(
                "too-many-redirects",
                format!(
                    "the URL still redirected after {MAX_REDIRECTS} redirects; nothing was written"
                ),
            ),
            Kind::GraphQl => CommandError::usage(
                "api-fetch-status",
                format!(
                    "the endpoint answered {status}, a redirect, which `--graphql` does not \
                     follow; give the endpoint's own URL. Nothing was written"
                ),
            ),
        });
    }
    if !(200..300).contains(&status) {
        return Err(CommandError::usage(
            "api-fetch-status",
            format!("the server answered {status}, not a description; nothing was written"),
        ));
    }
    let Some(answered) = last.answer.as_deref() else {
        return Err(CommandError::system(
            "api-fetch-failed",
            "the answer was not kept; nothing was written",
        ));
    };
    let headers = answered
        .response
        .as_ref()
        .map_or_else(Headers::default, |r| r.headers.clone());
    let body = answered.response_body.clone().unwrap_or_default();
    if body.len() > max_bytes {
        return Err(too_large(max_bytes));
    }
    Ok(Fetched {
        headers,
        body,
        requests,
        flows,
    })
}

/// A redirect the replay client would have followed: one of its statuses
/// with a `Location`.
const fn is_redirect(hop: &Hop) -> bool {
    matches!(hop.status, Some(301 | 302 | 303 | 307 | 308)) && hop.location.is_some()
}

fn too_large(max_bytes: usize) -> CommandError {
    CommandError::usage(
        "api-doc-too-large",
        format!("the response is over the limit of {max_bytes} bytes; nothing was written"),
    )
}

/// The body of `fetched` with its content coding undone, at most
/// `max_bytes` of output: blocking work, for the import's own thread.
///
/// # Errors
///
/// `api-doc-too-large` when the decoded body would pass `max_bytes` (the
/// decoder stops there), `api-fetch-encoding` for an unknown or broken
/// coding.
pub fn decode(fetched: Fetched, max_bytes: usize) -> Result<Vec<u8>, CommandError> {
    if fetched.headers.get(b"content-encoding").is_none() {
        return Ok(fetched.body);
    }
    let limits = DecodeLimits {
        max_output: max_bytes,
        max_input: max_bytes,
        // Only the output cap: a description of 16 MiB may compress well.
        max_ratio: usize::MAX,
        ..DecodeLimits::default()
    };
    let decoded = decode::decode_body(&fetched.headers, &fetched.body, &limits).map_err(|e| {
        CommandError::usage(
            "api-fetch-encoding",
            format!("the response's content coding cannot be undone: {e}; nothing was written"),
        )
    })?;
    match decoded.status {
        Status::Complete => Ok(decoded.data),
        Status::Truncated { .. } => Err(too_large(max_bytes)),
        Status::Malformed { .. } | Status::WindowTooLarge { .. } => Err(CommandError::usage(
            "api-fetch-encoding",
            "the response's content coding is broken; nothing was written",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn refused(text: &str) -> CommandError {
        target(text).expect_err(text)
    }

    #[test]
    fn a_url_is_checked_without_echoing_it() {
        for (text, why) in [
            ("https://user:hunter2@api.test/doc", "user information"),
            ("https://api.test/doc?key=hunter2", "query or a fragment"),
            ("https://api.test/doc#hunter2", "query or a fragment"),
            ("ftp://api.test/hunter2", "not an http or https URL"),
            ("https://api.test/hunter2 x", "space"),
            ("https://api.test/h\u{e9}hunter2", "not ASCII"),
            ("https:///hunter2", "host"),
        ] {
            let error = refused(text);
            assert_eq!(error.reason(), "invalid-url", "{text}");
            assert!(error.message().contains(why), "{text}: {}", error.message());
            assert!(!error.message().contains("hunter2"), "{}", error.message());
        }
        let long = format!("https://api.test/{}", "a".repeat(5000));
        assert_eq!(refused(&long).reason(), "invalid-url");
    }

    #[test]
    fn the_source_is_the_canonical_url() {
        let t = target("HTTPS://API.Test:443/v1/openapi.json").expect("valid");
        assert_eq!(t.source, "https://api.test/v1/openapi.json");
        let t = target("http://127.0.0.1:8080").expect("valid");
        assert_eq!(t.source, "http://127.0.0.1:8080/");
        assert!(is_url("https://x.test/"));
        assert!(is_url("HTTP://x.test/"));
        assert!(!is_url("./openapi.yaml"));
        assert!(!is_url("/tmp/openapi.yaml"));
    }

    fn fetched(coding: Option<&str>, body: Vec<u8>) -> Fetched {
        let mut headers = Headers::default();
        if let Some(coding) = coding {
            headers.push("Content-Encoding", coding);
        }
        Fetched {
            headers,
            body,
            requests: 1,
            flows: Vec::new(),
        }
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).expect("gzip");
        encoder.finish().expect("gzip")
    }

    #[test]
    fn a_coded_body_is_decoded_under_the_cap() {
        let doc = br#"{"openapi":"3.0.0","paths":{}}"#.to_vec();
        assert_eq!(decode(fetched(None, doc.clone()), 64).expect("plain"), doc);
        assert_eq!(
            decode(fetched(Some("gzip"), gzip(&doc)), 64).expect("gzip"),
            doc
        );
        // A bomb: a small body that decodes past the cap stops there.
        let bomb = gzip(&vec![b' '; 1 << 20]);
        assert!(bomb.len() < 4096, "{}", bomb.len());
        let error = decode(fetched(Some("gzip"), bomb), 64 * 1024).expect_err("bomb");
        assert_eq!(error.reason(), "api-doc-too-large");
        let error = decode(fetched(Some("gzip"), b"not gzip".to_vec()), 64).expect_err("broken");
        assert_eq!(error.reason(), "api-fetch-encoding");
        let error = decode(fetched(Some("compress"), doc), 64).expect_err("unknown");
        assert_eq!(error.reason(), "api-fetch-encoding");
    }
}
