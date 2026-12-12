//! CSRF refresh for `flows replay` without a named session (bn-1vrq).
//!
//! Plan 4: a replay that carries a stale CSRF token gets a fresh one. With
//! a named session the session sender does it (`crate::sessions::csrf`).
//! Without one there is no session to hold the latest token, so the
//! project's history is the memory:
//!
//! 1. [`find`]: the fields of the request that could be tokens
//!    (`teapot_core::session::csrf::history::request_fields`: token names,
//!    and any field whose value is shaped like a token) are looked for in
//!    the recorded `GET` responses to the same origin, newest first. A
//!    response that held one of them, under the same name and with the
//!    same value, is the source page.
//! 2. [`apply`]: the page is fetched again. This is an originated send like
//!    any other: the replay client checks the stop, the window, scope and
//!    the pass, spends one unit, and records a flow tagged `csrf-source`
//!    whose parent is the replayed flow. The request's own `Cookie` and
//!    `Authorization` go with it (the page is the request's own origin), so
//!    a token bound to a login is rotated for that login.
//! 3. A field whose value differs in the fresh page takes the new value
//!    (`history::rotated`). A field that comes back unchanged is a control
//!    and is not touched. The replay's flow is tagged
//!    `csrf:<location>:<name>` for each field replaced, and the result's
//!    `csrf` and text say which, and from which page. Never a value.
//!
//! A page that cannot be fetched (out of scope, refused, an error, not a
//! 2xx) leaves the request as it is and the result says `not-refreshed`.
//! Edits that write the whole body (`--body`, `--request`) are never
//! refreshed, and a name an edit (`--set`, `--header`) writes is left alone.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use asupersync::Cx;
use teapot_api::commands::flows_replay::FlowsReplayArgs;
use teapot_api::commands::sessions::{CsrfEditUsed, CsrfUsed};
use teapot_core::edit::json_path::Segment;
use teapot_core::edit::{Edit, EditList};
use teapot_core::filter::Filter;
use teapot_core::flow::{Destination, FlowId, Origin, Request};
use teapot_core::html::Url;
use teapot_core::session::csrf::history::{self, PageField, RequestField};
use teapot_core::session::csrf::{BodyMedia, MAX_SCAN_BYTES, Replaced, body_media};
use teapot_store::query::{BodyRead, FlowReader, ListOptions, Order, SortKey};
use teapot_store::record::MessageKind;

use crate::allocator::UnitSource;
use crate::engine::EngineCtx;
use crate::replay::{Message, Outcome, Send as ReplaySend};
use crate::sessions::SessionRequest;
use crate::sessions::csrf::{NOT_REFRESHED, SOURCE_TAG, decoded, page_url, source_request};

/// `csrf: ambiguous-duplicate`: a name appears several times in the source
/// page or the request and its values could not be paired; it was left as
/// it was.
pub const AMBIGUOUS_DUPLICATE: &str = "ambiguous-duplicate";
/// `csrf: would-refresh`: a dry run found the page; nothing was fetched.
pub const WOULD_REFRESH: &str = "would-refresh";
/// `csrf: origin-mismatch`: the recorded page is another logical origin.
pub const ORIGIN_MISMATCH: &str = "origin-mismatch";
/// Most recorded pages looked at.
const MAX_PAGES: usize = 200;
/// Most response body bytes read from history in one replay.
const MAX_HISTORY_BYTES: usize = 16 * 1024 * 1024;

/// The recorded page a request's tokens came from.
pub struct Found {
    /// The recorded flow whose response held them.
    pub flow: FlowId,
    /// The page.
    url: Url,
    /// What it held.
    recorded: Vec<PageField>,
    /// The fields of the request it held.
    wanted: Vec<RequestField>,
    /// The page held them but is another logical origin than the request
    /// (a different `Host`, an absolute-form target, a mapped destination):
    /// nothing is fetched and no credential is copied.
    mismatch: bool,
}

impl Found {
    /// The page as the result names it: its origin, `scheme://host[:port]`,
    /// and nothing else. A path or query can hold a credential of any shape,
    /// so none is reported; the flow's number opens it in private history.
    /// The full URL stays here, for the fetch only.
    fn origin(&self) -> String {
        let host = self.url.host_str().unwrap_or_default();
        let mut out = format!("{}://{host}", self.url.scheme());
        if let Some(port) = self.url.port() {
            let _ = write!(out, ":{port}");
        }
        out
    }

    /// True when the refresh would send the source request.
    #[must_use]
    pub const fn will_fetch(&self) -> bool {
        !self.mismatch
    }

    fn used(&self, note: Option<&str>, fetched: Option<u64>) -> CsrfUsed {
        CsrfUsed {
            refreshed: Vec::new(),
            fetched,
            note: note.map(str::to_owned),
            reason: None,
            relogin: None,
            learned: 0,
            source_origin: (!self.mismatch).then(|| self.origin()),
            source_flow: Some(self.flow.0),
        }
    }

    /// What `--dry-run` says: the refresh would happen (or is refused for
    /// origin), nothing is sent.
    #[must_use]
    pub fn would(&self) -> CsrfUsed {
        self.used(
            Some(if self.mismatch {
                ORIGIN_MISMATCH
            } else {
                WOULD_REFRESH
            }),
            None,
        )
    }
}

/// `destination` as the canonical origin the send path compares: its
/// authority read by `Destination::of_authority`. `None` when it is not a
/// plain host and port.
fn canonical(destination: &Destination) -> Option<Destination> {
    let host = &destination.host;
    let authority = if host.contains(':') {
        format!("[{host}]:{}", destination.port)
    } else {
        format!("{host}:{}", destination.port)
    };
    Destination::of_authority(authority.as_bytes(), destination.scheme)
}

/// The logical origin `request` names when it goes to `physical`.
///
/// The origin of its absolute-form target, and of its `Host` header, read with
/// the send path's own readers (`Destination::of_absolute_target`,
/// `Destination::of_authority`); with neither, `physical` itself. The
/// request has one only when everything it names agrees: two `Host`
/// headers, a malformed authority, or a `Host` that differs from the
/// absolute-form target is `None` (fail closed).
#[must_use]
pub fn logical_origin(request: &Request, physical: &Destination) -> Option<Destination> {
    let physical = canonical(physical)?;
    let mut named: Vec<Destination> = Vec::new();
    if let Some(target) = request.line.as_ref().map(|l| l.target.as_bytes())
        && target.windows(3).any(|w| w == b"://")
    {
        named.push(Destination::of_absolute_target(target)?);
    }
    let mut hosts = request.headers.get_all(b"host");
    if let Some(host) = hosts.next() {
        if hosts.next().is_some() {
            return None;
        }
        named.push(Destination::of_authority(host, physical.scheme)?);
    }
    let first = named.first().cloned().unwrap_or(physical);
    named.iter().all(|n| *n == first).then_some(first)
}

/// True when `request` and the recorded `candidate` are one origin.
///
/// `request` is sent to `physical`, `candidate` to `candidate_at`; both are exactly the origin `physical` names:
/// the same scheme, canonical host and effective port. Credentials go only
/// then.
#[must_use]
pub fn same_origin(
    request: &Request,
    physical: &Destination,
    candidate: &Request,
    candidate_at: Option<&Destination>,
) -> bool {
    let Some(want) = canonical(physical) else {
        return false;
    };
    let Some(at) = candidate_at.and_then(canonical) else {
        return false;
    };
    at == want
        && logical_origin(request, physical).as_ref() == Some(&want)
        && logical_origin(candidate, candidate_at.unwrap_or(physical)).as_ref() == Some(&want)
}

/// What the refresh did: the result's part and the replay's tags.
pub struct Refreshed {
    pub used: CsrfUsed,
    pub tags: Vec<String>,
}

/// Names (lower case) the operator's own edits write: left alone. Read from
/// the parsed edits the replay applies, never from the raw text, so a
/// quoted JSON key (`["a.b/c=d"]`) is the key itself.
#[must_use]
pub fn written_names(edits: &EditList) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for edit in edits {
        let name = match edit {
            Edit::Json { path, .. } | Edit::JsonAdd { path, .. } | Edit::JsonRemove { path } => {
                path.segments()
                    .iter()
                    .rev()
                    .find_map(|segment| match segment {
                        Segment::Key(key) => Some(key.as_str()),
                        Segment::Index(_) => None,
                    })
            }
            Edit::Form { name, .. }
            | Edit::FormRemove { name }
            | Edit::FormNth { name, .. }
            | Edit::Query { name, .. }
            | Edit::QueryRemove { name }
            | Edit::QueryNth { name, .. }
            | Edit::Cookie { name, .. }
            | Edit::CookieRemove { name }
            | Edit::Header { name, .. } => Some(name.as_str()),
            _ => None,
        };
        if let Some(name) = name {
            out.insert(name.to_ascii_lowercase());
        }
    }
    out
}

/// Whether a replay may be refreshed from history at all.
#[must_use]
pub const fn wanted(args: &FlowsReplayArgs, message: &Message, named: bool) -> bool {
    !args.no_refresh
        && !named
        && args.body.is_none()
        && args.request.is_none()
        && matches!(message, Message::Request { .. })
}

/// Looks through the recorded `GET` answers to `destination` for the page
/// `message`'s tokens came from. A store error is no page.
pub fn find(
    reader: &FlowReader,
    destination: &Destination,
    message: &Message,
    skip: &BTreeSet<String>,
) -> Option<Found> {
    let Message::Request { request, body } = message else {
        return None;
    };
    let wanted: Vec<RequestField> = history::request_fields(request, body.as_deref())
        .into_iter()
        .filter(|f| !skip.contains(&f.carried.name.to_ascii_lowercase()))
        .collect();
    if wanted.is_empty() {
        return None;
    }
    let filter = Filter::parse(&format!(
        "method:get and status:2xx and port:{}",
        destination.port
    ))
    .ok()?;
    let options = ListOptions {
        sort: SortKey::Id,
        order: Order::NewestFirst,
        limit: MAX_PAGES,
        // bn-1tfk: a page teapot's own scan or fuzz fetched is not where the
        // application's tokens came from; left out before the limit.
        skip_origins: Origin::ACTIVE,
        ..ListOptions::default()
    };
    let page = reader.list(&filter, &options).ok()?;
    let mut read = 0_usize;
    let mut mismatch: Option<Found> = None;
    for summary in &page.flows {
        let same = summary
            .host
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(destination.host.trim_end_matches('.')))
            && summary.scheme.as_deref() == Some(destination.scheme.as_str());
        let kind = summary
            .content_type
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !same || !(kind.contains("html") || kind.contains("json")) {
            continue;
        }
        let Ok(Some(flow)) = reader.get(summary.id) else {
            continue;
        };
        let Some(response) = &flow.response else {
            continue;
        };
        // bn-26rd (review th-1m2n94): the exact type of the one field
        // decides; the summary's text above only narrows the list.
        if !matches!(
            body_media(&response.headers, &[]),
            BodyMedia::Html | BodyMedia::Json
        ) {
            continue;
        }
        let Ok(Some(bytes)) = reader.read_body(
            summary.id,
            MessageKind::Response,
            BodyRead {
                decode: true,
                max_bytes: MAX_SCAN_BYTES,
            },
        ) else {
            continue;
        };
        read += bytes.bytes.len();
        let Some(url) = page_url(&flow.request, destination) else {
            continue;
        };
        let recorded = history::page_fields_for(&url, &response.headers, &bytes.bytes, &wanted);
        let held: Vec<RequestField> = history::holds(&recorded, &wanted)
            .into_iter()
            .cloned()
            .collect();
        if !held.is_empty() {
            let found = Found {
                flow: summary.id,
                url,
                recorded,
                wanted: held,
                mismatch: !same_origin(
                    request,
                    destination,
                    &flow.request,
                    flow.destination.as_ref(),
                ),
            };
            if !found.mismatch {
                return Some(found);
            }
            mismatch.get_or_insert(found);
        }
        if read > MAX_HISTORY_BYTES {
            break;
        }
    }
    mismatch
}

/// Fetches the page again and puts the values that changed in `message`.
/// `None` is only a request with nothing to refresh; a fetch that failed
/// is `not-refreshed`.
pub async fn apply(
    ctx: &EngineCtx,
    cx: &Cx,
    parent: FlowId,
    found: Found,
    message: &mut Message,
    destination: &Destination,
    (skip, units): (&BTreeSet<String>, &UnitSource),
) -> Option<Refreshed> {
    let Message::Request { request, body } = message else {
        return None;
    };
    if found.mismatch {
        // Another logical origin: nothing is sent, and the result says so
        // with the flow's number only.
        return Some(Refreshed {
            used: found.used(Some(ORIGIN_MISMATCH), None),
            tags: Vec::new(),
        });
    }
    let failed = |fetched: Option<u64>| Refreshed {
        used: found.used(Some(NOT_REFRESHED), fetched),
        tags: Vec::new(),
    };
    let mut fetch = source_request(&found.url, request, ctx.sessions.sessions().now());
    // The page is the request's own origin: what makes the token this
    // client's goes with the fetch.
    for name in ["cookie", "authorization"] {
        if let Some(value) = request.headers.get(name.as_bytes()) {
            fetch.headers.push(name, value.to_vec());
        }
    }
    let mut probe = ReplaySend::replay(
        Message::Request {
            request: Box::new(fetch),
            body: None,
        },
        destination.clone(),
        Some(parent),
    );
    probe.label = format!("CSRF source page for replay of flow {parent}");
    probe.tags.push(SOURCE_TAG.to_owned());
    probe.keep_answer = true;
    probe.units.clone_from(units);
    let got = match Box::pin(ctx.sessions.send(cx, SessionRequest::new(probe, None))).await {
        Ok(got) => got,
        Err(error) => {
            tracing::info!(error = %error, "csrf: the source page was not fetched; the replay goes as it is");
            return Some(failed(None));
        }
    };
    let Some(hop) = got.replayed.hops.first() else {
        return Some(failed(None));
    };
    let fetched = hop.flow.map(|f| f.0);
    let (Outcome::Complete, Some(answer)) = (&hop.outcome, hop.answer.as_deref()) else {
        return Some(failed(fetched));
    };
    let Some(response) = answer
        .response
        .as_ref()
        .filter(|r| r.status().is_some_and(|s| (200..300).contains(&s)))
    else {
        return Some(failed(fetched));
    };
    let page = decoded(
        &response.headers,
        answer.response_body.as_deref().unwrap_or_default(),
    );
    let fresh = history::page_fields_for(&found.url, &response.headers, &page, &found.wanted);
    let plan = history::plan(&found.wanted, &found.recorded, &fresh);
    let rotations = plan.rotations;
    let replaced = history::substitute_fields(request, body, &rotations, skip);
    let refreshed = replaced
        .iter()
        .map(|r| CsrfEditUsed {
            name: r.name.clone(),
            location: r.location.as_str().to_owned(),
            recognised: rotations
                .iter()
                .find(|t| t.name == r.name && t.location == r.location)
                .map(|t| if t.by_name { "name" } else { "changed" }.to_owned()),
        })
        .collect();
    Some(Refreshed {
        tags: replaced.iter().map(Replaced::tag).collect(),
        used: CsrfUsed {
            refreshed,
            ..found.used(
                (!plan.ambiguous.is_empty()).then_some(AMBIGUOUS_DUPLICATE),
                fetched,
            )
        },
    })
}

/// The line the result's text carries: what was refreshed and from where.
pub fn line(used: &CsrfUsed) -> Option<String> {
    let flow = used.source_flow?;
    if used.note.as_deref() == Some(ORIGIN_MISMATCH) {
        return Some(format!(
            "csrf  {ORIGIN_MISMATCH}: the page of flow {flow} is not this request's origin; nothing fetched, sent as it is"
        ));
    }
    let from = format!(
        "from {} (flow {flow})",
        used.source_origin.as_deref().unwrap_or("the recorded page")
    );
    if used.note.as_deref() == Some(WOULD_REFRESH) {
        return Some(format!(
            "csrf  would refresh tokens {from}: one more GET, as this send's own request; --no-refresh sends them as recorded"
        ));
    }
    if used.note.as_deref() == Some(AMBIGUOUS_DUPLICATE) {
        let done = if used.refreshed.is_empty() {
            String::new()
        } else {
            format!("; refreshed {} other field(s)", used.refreshed.len())
        };
        return Some(format!(
            "csrf  {AMBIGUOUS_DUPLICATE}: {from} holds a field several times and its values cannot be paired with the request's; those fields were not refreshed{done}"
        ));
    }
    if let Some(note) = &used.note {
        return Some(format!(
            "csrf  {note}: the page {from} could not be fetched; sent as it is"
        ));
    }
    if used.refreshed.is_empty() {
        return Some(format!("csrf  checked {from}: no token had changed"));
    }
    let names: Vec<String> = used
        .refreshed
        .iter()
        .map(|e| format!("{} ({})", e.name, e.location))
        .collect();
    let fetched = used
        .fetched
        .map_or_else(String::new, |f| format!(", fetched as flow {f}"));
    Some(format!(
        "csrf  refreshed {} {from}{fetched}",
        names.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::flow::{Headers, HttpVersion, RequestLine, Scheme, Timing, WireBytes};

    fn at(host: &str, port: u16) -> Destination {
        Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port,
        }
    }

    fn request(target: &str, hosts: &[&str]) -> Request {
        let mut headers = Headers::default();
        for h in hosts {
            headers.push("Host", *h);
        }
        Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from(target),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(Vec::new()),
            anomalies: Vec::new(),
            timing: Timing::starting(time::macros::datetime!(2026-12-01 12:00 UTC)),
        }
    }

    #[test]
    fn the_logical_origin_follows_the_send_path_readers() {
        let phys = at("app.test", 80);
        let origin = |r: &Request| logical_origin(r, &phys);
        // Origin-form, no Host: the destination.
        assert_eq!(origin(&request("/p", &[])), Some(phys.clone()));
        // Default versus explicit port, case and trailing dot.
        assert_eq!(origin(&request("/p", &["APP.test:80"])), Some(phys.clone()));
        assert_eq!(origin(&request("/p", &["app.test"])), Some(phys.clone()));
        assert_eq!(
            origin(&request("http://app.test:80/p", &["app.test"])),
            Some(phys.clone())
        );
        // Another Host: another origin.
        assert_eq!(
            origin(&request("/p", &["other.test"])),
            Some(at("other.test", 80))
        );
        // Absolute-form naming another origin than Host: ambiguous.
        assert_eq!(origin(&request("http://other.test/p", &["app.test"])), None);
        // Two Host values, malformed ones.
        assert_eq!(origin(&request("/p", &["app.test", "app.test"])), None);
        assert_eq!(origin(&request("/p", &["app.test:99999"])), None);
        assert_eq!(origin(&request("/p", &["a b"])), None);
        // IPv6.
        let v6 = at("::1", 8080);
        assert_eq!(
            logical_origin(&request("/p", &["[::1]:8080"]), &v6),
            Some(v6.clone())
        );
    }

    #[test]
    fn credentials_go_only_to_the_same_logical_origin() {
        let phys = at("backend.test", 80);
        let plain = request("/page", &[]);
        let same = request("/page", &["backend.test"]);
        assert!(same_origin(&plain, &phys, &same, Some(&phys)));
        // A differing Host on the request or on the candidate.
        let other = request("/page", &["b.example"]);
        assert!(!same_origin(&other, &phys, &same, Some(&phys)));
        assert!(!same_origin(&plain, &phys, &other, Some(&phys)));
        // Two absolute-form origins that share one destination (map-remote).
        let a = request("http://a.example/page", &[]);
        let b = request("http://b.example/page", &[]);
        assert!(!same_origin(&a, &phys, &b, Some(&phys)));
        assert!(
            !same_origin(&a, &phys, &a, Some(&phys)),
            "not the destination"
        );
        // Another physical destination, or none recorded.
        assert!(!same_origin(
            &plain,
            &phys,
            &same,
            Some(&at("backend.test", 81))
        ));
        assert!(!same_origin(&plain, &phys, &same, None));
        // An ambiguous candidate fails closed.
        let two = request("/page", &["backend.test", "b.example"]);
        assert!(!same_origin(&plain, &phys, &two, Some(&phys)));
    }

    #[test]
    fn written_names_come_from_the_parsed_edits() {
        use teapot_core::edit::parse::{EditArgs, parse_edits};
        let sets: Vec<String> = [
            r#"json:["csrf_token"]=chk-0001"#,
            r#"json:["a.b/c=d"]=x"#,
            r#"json+:items[0]["x.y"]=1"#,
            "json-:nonce",
            "form:Token=1",
            "query-:Q",
            "cookie:c=1",
        ]
        .map(str::to_owned)
        .into();
        let headers = vec!["X-Check: 1".to_owned()];
        let edits = parse_edits(
            &EditArgs {
                sets: &sets,
                headers: &headers,
                body: None,
            },
            &mut |_: &teapot_core::edit::Source| Err("no files".to_owned()),
        )
        .expect("parses");
        let names: Vec<String> = written_names(&edits).into_iter().collect();
        assert_eq!(
            names,
            [
                "a.b/c=d",
                "c",
                "csrf_token",
                "nonce",
                "q",
                "token",
                "x-check",
                "x.y"
            ]
        );
    }

    #[test]
    fn the_reported_source_is_its_origin_and_flow_only() {
        use teapot_core::session::Secret;
        use teapot_core::session::csrf::history::RequestField;
        use teapot_core::session::csrf::{Carried, TokenLocation};
        let found = |url: &str| Found {
            flow: FlowId(7),
            url: Url::parse(url).expect("url"),
            recorded: Vec::new(),
            wanted: vec![RequestField {
                carried: Carried {
                    name: "checkout_token".to_owned(),
                    key: "checkouttoken".to_owned(),
                    location: TokenLocation::Form,
                },
                value: Secret::new("chk-0001"),
                index: 0,
            }],
            mismatch: false,
        };
        let long = "a".repeat(5000);
        for url in [
            "http://user:pw@app.test:8080/magic/sk_live_credential/form?state=chk-0001&x=1#frag"
                .to_owned(),
            "http://app.test:8080/reset/reset-12345678/form".to_owned(),
            format!("http://app.test:8080/{}/{long}", "%41".repeat(2000)),
        ] {
            let used = found(&url).would();
            assert_eq!(used.source_origin.as_deref(), Some("http://app.test:8080"));
            assert_eq!(used.source_flow, Some(7));
            let shown = format!("{used:?}{:?}", line(&used));
            for secret in ["sk_live", "reset-1234", "chk-0001", "pw", "frag", &long] {
                assert!(!shown.contains(secret), "{secret}: {shown}");
            }
        }
        let mut other = found("http://app.test/p");
        other.mismatch = true;
        let used = other.would();
        assert_eq!(used.source_origin, None);
        assert_eq!(used.source_flow, Some(7));
    }
}
