//! CSRF refresh from project history, for every send without a named
//! session (bn-1vrq, bn-3nsj): `flows replay` (with `--times N` too),
//! `requests send` and `flows replay --macro` all use [`Refresh`].
//!
//! Plan 4: a request that carries a stale CSRF token gets a fresh one. With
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
//! 2. [`Refresh::before_copy`]: the page is fetched again. This is an
//!    originated send like any other: the replay client checks the stop,
//!    the window, scope and the pass, spends one unit from the copy's own
//!    source, and records a flow tagged `csrf-source` whose parent is the
//!    replayed flow; in a job it is admitted there first. It goes to the
//!    page's own URL only, and follows no redirect. The request's own
//!    `Cookie` and `Authorization` go with it (the page is the request's own
//!    origin), so a token bound to a login is rotated for that login.
//! 3. A field whose value differs in the fresh page takes the new value
//!    (`history::rotated`). A field that comes back unchanged is a control
//!    and is not touched, however much it looks like a token. The copy's
//!    flow is tagged `csrf:<location>:<name>` for each field replaced, and
//!    the result's `csrf` and text say which, and from which page. Never a
//!    value.
//! 4. The cookies the fresh page set or deleted (`Set-Cookie`) go into one
//!    jar of the copy's cookies, kept across the copies ([`CopyCookies`]),
//!    only when the page and the copy are one origin (scheme, host and
//!    port). A recorded pair has no provenance, so it is taken as host-only
//!    with `Path=/` and never evicted; the page's cookies keep their real
//!    identity, so one on another path or domain is sent beside it (the
//!    longer path first) and a set or deletion changes only the cookie of
//!    the same identity. The operator's names are never touched, and a
//!    header that cannot be exact (a changed name the copy carries twice,
//!    in the copy's scope; a header over the cap) fails closed. A page
//!    cookie on a path the copy is not on changes nothing it sends.
//! 5. `--times N`: before each copy after the first, the page is fetched
//!    again only when the fetch before the last copy replaced a token (the
//!    copy used it up). At most N fetches; their units come from the same
//!    reservation as the copies.
//!
//! A due page that gives no usable token fails closed: one that cannot be
//! fetched (out of scope, refused, an error), is not a complete `2xx` HTML
//! or JSON page whose body decodes, or holds no usable value (absent,
//! empty, or unpairable) for a field the recorded page held. The copy that
//! needed it is not sent, with the reason (`csrf-not-refreshed`, or the
//! refusal's own), and no copy after it. A field the page holds unchanged
//! is a control, and the copy goes. `--dry-run` lists the `GET` it would send and the fields it would
//! look at, and sends nothing. Edits that write the whole body (`--body`,
//! `--request` of `flows replay`) are never refreshed, and a name an edit
//! (`--set`, `--header`) or a macro substitution writes is left alone.

use std::fmt::Write as _;

use asupersync::Cx;
use teapot_api::commands::flows_replay::FlowsReplayArgs;
use teapot_api::commands::sessions::{CsrfEditUsed, CsrfUsed};
use teapot_api::registry::{CommandError, ErrorClass, Failure as _};
use teapot_core::codec::head::TargetForm;
use teapot_core::cookie::request_jar::{Refusal, RequestJar};
use teapot_core::cookie::{CookieRequest, MAX_COOKIE_HEADER_LEN};
use teapot_core::decode::{Limits as DecodeLimits, Status, decode_body};
use teapot_core::edit::EditList;
use teapot_core::filter::Filter;
use teapot_core::flow::{
    BodyPresence, Completeness, Destination, FlowId, Headers, Origin, Request,
};
use teapot_core::html::Url;
use teapot_core::session::csrf::history::{self, PageField, RequestField};
use teapot_core::session::csrf::{BodyMedia, CallerSet, MAX_SCAN_BYTES, Replaced, body_media};
use teapot_store::query::{BodyRead, FlowReader, ListOptions, Order, SortKey};
use teapot_store::record::MessageKind;

use crate::allocator::{Draw, ReservedUnits, UnitSource};
use crate::engine::EngineCtx;
use crate::jobs::{Admission, AdmitError, HostKey, JobRef, RequestTarget};
use crate::replay::{Answered, Message, Outcome, Send as ReplaySend};
use crate::sessions::csrf::{NOT_REFRESHED, SOURCE_TAG, page_url, source_request};
use crate::sessions::{SessionRequest, SessionSend};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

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
            source_method: None,
            checks: Vec::new(),
            fetches: 0,
            copies: 0,
            cookies: Vec::new(),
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
    // bn-wgw2: only an absolute-form target names an origin; URL text in an
    // origin-form path or query does not.
    if let Some(target) = request.line.as_ref().map(|l| l.target.as_bytes())
        && TargetForm::of(target) == TargetForm::Absolute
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

/// The fields the operator's own edits write: left alone.
///
/// Read from the parsed edits the replay applies, never from the raw text, so a quoted
/// JSON key (`["a.b/c=d"]`) is the key itself. bn-2maao: a numbered edit
/// (`form#2:csrf=C`) writes that one field, so the other fields of the
/// name are still refreshed.
#[must_use]
pub fn written_names(edits: &EditList) -> CallerSet {
    CallerSet::of_edits(edits)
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

/// What [`find`] saw.
#[derive(Default)]
pub struct Looked {
    /// The page the tokens came from.
    pub found: Option<Found>,
    /// bn-31z5n: pages that had not ended, and held none of the tokens in
    /// what had arrived of them.
    pub open: u64,
}

impl Looked {
    /// What to say when no page is fetched again and an open one may be it.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        let fetches = self.found.as_ref().is_some_and(|f| !f.mismatch);
        (self.open > 0 && !fetches).then(|| {
            format!(
                "{} page(s) of this origin had not ended, and one of them may hold this request's CSRF token; the request goes with the token as recorded. Run it again when they have ended (teapot flows list state:live)",
                self.open
            )
        })
    }
}

/// Looks through the recorded `GET` answers to `destination` for the page
/// `message`'s tokens came from. A store error is no page. Of a page still
/// arriving, what has arrived is read: a token in it is found.
pub fn find(
    reader: &FlowReader,
    destination: &Destination,
    message: &Message,
    skip: &CallerSet,
) -> Looked {
    let mut looked = Looked::default();
    let Message::Request { request, body } = message else {
        return looked;
    };
    let wanted: Vec<RequestField> = history::request_fields(request, body.as_deref())
        .into_iter()
        .filter(|f| !skip.skips(&f.carried, f.index))
        .collect();
    if wanted.is_empty() {
        return looked;
    }
    let options = ListOptions {
        sort: SortKey::Id,
        order: Order::NewestFirst,
        limit: MAX_PAGES,
        // bn-1tfk: a page teapot's own scan or fuzz fetched is not where the
        // application's tokens came from; left out before the limit.
        skip_origins: Origin::ACTIVE,
        ..ListOptions::default()
    };
    let filter = Filter::parse(&format!(
        "method:get and status:2xx and port:{}",
        destination.port
    ));
    let Some(page) = filter.ok().and_then(|f| reader.list(&f, &options).ok()) else {
        return looked;
    };
    let mut read = 0_usize;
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
        let open = flow.response_body_presence() == BodyPresence::Open;
        let Ok(Some(bytes)) = reader.read_body(
            summary.id,
            MessageKind::Response,
            BodyRead {
                decode: true,
                max_bytes: MAX_SCAN_BYTES,
            },
        ) else {
            looked.open += u64::from(open);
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
        if held.is_empty() {
            looked.open += u64::from(open);
        } else {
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
                looked.found = Some(found);
                return looked;
            }
            looked.found.get_or_insert(found);
        }
        if read > MAX_HISTORY_BYTES {
            break;
        }
    }
    looked
}

/// `csrf-not-refreshed`: the source page could not be fetched again, so the
/// copy that needed it was not sent (with a stale token).
pub const SKIPPED: &str = "csrf-not-refreshed";

/// How a refresh's `GET` is charged and admitted: as the copy it is for.
pub struct Charge<'a> {
    /// Where its unit comes from: the copy's own source (a reservation, a
    /// referenced send's dedicated debits, or the shared allocator).
    pub units: &'a UnitSource,
    /// The job the copy is admitted in (`flows replay --macro`): the `GET`
    /// is admitted there first, on the copy's own host
    /// (`JobRef::nested_for_host`), and settled as sent or refused.
    pub job: Option<&'a JobRef>,
    /// Tags every request of the send carries (a referenced send's
    /// `send-ref:REF`, so its lookup counts the unit).
    pub tags: &'a [String],
    /// The copy's label on the stop path.
    pub label: &'a str,
}

/// The CSRF refresh of one send and its copies (module docs): one source
/// page, fetched again before each copy that needs it.
pub struct Refresh {
    found: Found,
    /// The fields the caller wrote itself: left alone.
    skip: CallerSet,
    /// The flow the `GET`s are linked to (the replayed flow), if any.
    parent: Option<FlowId>,
    /// Copies prepared so far.
    copies: u32,
    /// The last fetch replaced a token: the copy after it needs a new one.
    rotated: bool,
    /// What the result says, over every copy.
    used: CsrfUsed,
    /// The copies' cookies, kept across them ([`CopyCookies`]).
    cookies: CopyCookies,
}

impl Refresh {
    /// The refresh of `found`, leaving `skip` alone; the `GET`s are linked to
    /// `parent`.
    #[must_use]
    pub fn new(found: Found, skip: CallerSet, parent: Option<FlowId>) -> Self {
        let used = found.used(found.mismatch.then_some(ORIGIN_MISMATCH), None);
        Self {
            found,
            skip,
            parent,
            copies: 0,
            rotated: false,
            used,
            cookies: CopyCookies::default(),
        }
    }

    /// True when a copy may send a `GET` first: the page is the request's
    /// own origin.
    #[must_use]
    pub const fn fetches(&self) -> bool {
        self.found.will_fetch()
    }

    /// The units a send of `times` copies may need beyond the copies: one
    /// `GET` before each, at most (none for another origin).
    #[must_use]
    pub fn most_gets(&self, times: u32) -> u64 {
        if self.fetches() { u64::from(times) } else { 0 }
    }

    /// What the result says: the fields replaced (each once), the first
    /// `GET`'s flow, how many were sent and the cookies taken.
    #[must_use]
    pub fn used(&self) -> CsrfUsed {
        self.used.clone()
    }

    /// What `--dry-run` says for `times` copies: the `GET` it would send
    /// first (method, origin, flow), the fields it would look at, and that
    /// nothing was sent. Names only.
    #[must_use]
    pub fn would(&self, times: u32) -> CsrfUsed {
        let mut used = self.found.would();
        if self.found.will_fetch() {
            used.source_method = Some("GET".to_owned());
            used.checks = self
                .found
                .wanted
                .iter()
                .map(|f| CsrfEditUsed {
                    name: f.carried.name.clone(),
                    location: f.carried.location.as_str().to_owned(),
                    recognised: None,
                })
                .collect();
            used.copies = u64::from(times);
        }
        used
    }

    /// Before a copy: when the page is due (the first copy, or the one after
    /// a copy that took a new token), it is fetched again and the copy takes
    /// what changed (module docs, step 3) and the cookies it set (step 4).
    /// Returns the copy's tags (`csrf:<location>:<name>`).
    ///
    /// # Errors
    ///
    /// The page was due and gave the copy no usable token: the copy must not
    /// be sent with a stale one. The `GET` was refused or failed, the answer
    /// is not a page a token can be read from ([`page_of`]: not a complete
    /// `2xx`, cut short, not HTML or JSON, not decodable), it holds no
    /// usable value for a field the recorded page held, or values that
    /// cannot be paired, or its cookies cannot be put in the copy
    /// ([`CopyCookies`]). The error keeps the refusal's class and reason
    /// when the `GET` was refused (`out-of-scope`, a spent ceiling, a stop),
    /// and is `csrf-not-refreshed` otherwise.
    pub async fn before_copy<R: Resolve + 'static, D: Dial>(
        &mut self,
        sender: &SessionSend<R, D>,
        cx: &Cx,
        copy: &mut Message,
        destination: &Destination,
        charge: &Charge<'_>,
    ) -> Result<Vec<String>, CommandError> {
        let due = self.copies == 0 || self.rotated;
        self.copies += 1;
        self.used.copies = u64::from(self.copies);
        if self.found.mismatch {
            // Another logical origin: nothing is fetched, nothing copied.
            return Ok(Vec::new());
        }
        let Message::Request { request, body } = copy else {
            return Ok(Vec::new());
        };
        if !due {
            // The last page held the same values: they were not used up.
            // The copy still carries the cookies the pages set (step 4).
            let now = sender.sessions().now();
            self.take_cookies(request, destination, None, now)?;
            return Ok(Vec::new());
        }
        let page = match self.fetch(sender, cx, request, destination, charge).await {
            Ok(page) => page,
            Err(error) => {
                self.used.note = Some(NOT_REFRESHED.to_owned());
                return Err(error);
            }
        };
        self.used.fetched = self.used.fetched.or(page.flow);
        self.used.fetches += 1;
        let fresh = history::page_fields_for(
            &self.found.url,
            &page.headers,
            &page.body,
            &self.found.wanted,
        );
        let plan = history::plan(&self.found.wanted, &self.found.recorded, &fresh);
        // bn-3nsj review th-rs2cdl: a page that should hold the next token
        // and holds none usable (a login or challenge page, the field empty
        // or gone, values that cannot be paired) is a refresh that failed.
        let now = sender.sessions().now();
        let taken = self.unusable(&plan, &page).map_or_else(
            || self.take_cookies(request, destination, Some(&page), now),
            Err,
        );
        let taken = match taken {
            Ok(taken) => taken,
            Err(error) => {
                self.used.note = Some(NOT_REFRESHED.to_owned());
                return Err(error);
            }
        };
        for name in taken {
            if !self.used.cookies.contains(&name) {
                self.used.cookies.push(name);
            }
        }
        let replaced = history::substitute_fields(request, body, &plan.rotations, &self.skip);
        for r in &replaced {
            let location = r.location.as_str().to_owned();
            if self
                .used
                .refreshed
                .iter()
                .any(|e| e.name == r.name && e.location == location)
            {
                continue;
            }
            self.used.refreshed.push(CsrfEditUsed {
                name: r.name.clone(),
                location,
                recognised: plan
                    .rotations
                    .iter()
                    .find(|t| t.name == r.name && t.location == r.location)
                    .map(|t| if t.by_name { "name" } else { "changed" }.to_owned()),
            });
        }
        // The next copy compares with this page: the values it holds now are
        // the ones the request carries.
        self.rotated = !replaced.is_empty();
        let carried = history::request_fields(request, body.as_deref());
        let wanted: Vec<RequestField> = history::holds(&fresh, &carried)
            .into_iter()
            .filter(|f| !self.skip.skips(&f.carried, f.index))
            .cloned()
            .collect();
        if self.rotated && !wanted.is_empty() {
            self.found.recorded = fresh;
            self.found.wanted = wanted;
        }
        Ok(replaced.iter().map(Replaced::tag).collect())
    }

    /// One `GET` of the page, as an originated send of its own (module docs,
    /// step 2), admitted in the copy's job when it has one.
    async fn fetch<R: Resolve + 'static, D: Dial>(
        &self,
        sender: &SessionSend<R, D>,
        cx: &Cx,
        request: &Request,
        destination: &Destination,
        charge: &Charge<'_>,
    ) -> Result<Page, CommandError> {
        let mut fetch = source_request(&self.found.url, request, sender.sessions().now());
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
            self.parent,
        );
        // The copy's label is teapot's own words (`replay of flow N`,
        // `requests send`, `macro NAME step N`), never request bytes.
        probe.label = format!("CSRF source page for {}", charge.label);
        // The page's own URL and nothing a response names.
        probe.follow = 0;
        probe.tags = charge.tags.to_vec();
        probe.tags.push(SOURCE_TAG.to_owned());
        probe.keep_answer = true;
        probe.units.clone_from(charge.units);
        let what = self.what();
        let admission = match charge.job {
            Some(job) => {
                probe.kind = WorkKind::Job;
                probe.job = Some(job.id());
                Some(admit(cx, job, &probe, &what).await?)
            }
            None => None,
        };
        let got = match Box::pin(sender.send(cx, SessionRequest::new(probe, None))).await {
            Ok(got) => got,
            Err(error) => {
                let e = CommandError::from(&error);
                if let Some(admission) = admission {
                    admission.refused(e.reason(), &self.found.origin());
                }
                let mut out = CommandError::with_reason(
                    e.class(),
                    e.reason().to_owned(),
                    SKIPPED,
                    format!("{what} was not sent: {}", e.message()),
                );
                if let Some(fix) = e.fix_line() {
                    out = out.with_fix(fix);
                }
                return Err(out);
            }
        };
        if let Some(admission) = admission {
            admission.sent();
        }
        let hop = got.replayed.hops.first();
        let flow = hop.and_then(|h| h.flow).map(|f| f.0);
        let answer = hop.and_then(|h| match (&h.outcome, h.answer.as_deref()) {
            (Outcome::Complete, Some(answer)) => Some(answer),
            _ => None,
        });
        page_of(answer, flow, &what)
    }

    /// Why the fetched `page` gives the copy no usable token ([`history::Plan`]'s
    /// `missing` and `ambiguous`), as the error that stops the copy.
    fn unusable(&self, plan: &history::Plan, page: &Page) -> Option<CommandError> {
        let listed = |names: &[String]| {
            names
                .iter()
                .map(|n| {
                    let at = self
                        .found
                        .wanted
                        .iter()
                        .find(|w| w.carried.name == *n)
                        .map_or("field", |w| w.carried.location.as_str());
                    format!("{n} ({at})")
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let answered = format!(
            "{} answered {}{}",
            self.what(),
            page.status,
            page.flow_text()
        );
        if !plan.missing.is_empty() {
            return Some(CommandError::refused(
                SKIPPED,
                format!(
                    "{answered} with no usable value for {}, which the recorded page held",
                    listed(&plan.missing)
                ),
            ));
        }
        if !plan.ambiguous.is_empty() {
            return Some(CommandError::refused(
                SKIPPED,
                format!(
                    "{answered} holding {} a different number of times than the recorded page, so its values cannot be paired with the request's",
                    listed(&plan.ambiguous)
                ),
            ));
        }
        None
    }

    /// The page's `Set-Cookie`s into the copy's cookies, and those into the
    /// copy ([`CopyCookies`]); `None` for a copy no page was fetched for.
    fn take_cookies(
        &mut self,
        request: &mut Request,
        destination: &Destination,
        page: Option<&Page>,
        now: time::OffsetDateTime,
    ) -> Result<Vec<String>, CommandError> {
        let none = Headers::default();
        let headers = page.map_or(&none, |p| &p.headers);
        self.cookies
            .take(
                (&self.found.url, destination),
                request,
                headers,
                &self.skip,
                now,
            )
            .map_err(|why| {
                let answered = page.map_or_else(String::new, |p| {
                    format!(" answered {}{} with cookies that", p.status, p.flow_text())
                });
                CommandError::refused(
                    SKIPPED,
                    format!(
                        "{}{answered} cannot be put exactly in the copy's Cookie header: {why}",
                        self.what(),
                    ),
                )
            })
    }

    /// The page as an error names it: its origin and the history flow.
    fn what(&self) -> String {
        format!(
            "the CSRF source page ({}, the page of flow {})",
            self.found.origin(),
            self.found.flow
        )
    }
}

/// Reserves the units a refreshed send may need (`units`).
///
/// They are the copies and a `GET` before each, held in one all-or-none
/// step before anything is sent; what is not used goes back when the last
/// send ends. A redirect hop past
/// them draws from the shared allocator, as it does without a refresh.
///
/// # Errors
///
/// The allocator's refusal (too few units, the ceiling): nothing was sent.
pub async fn hold(ctx: &EngineCtx, cx: &Cx, units: u64) -> Result<UnitSource, CommandError> {
    let held = ctx
        .allocator
        .reserve(cx, Draw::units(units))
        .await
        .map_err(|e| {
            let error = CommandError::new(e.class(), e.reason(), e.to_string());
            error.with_failure_fix(&e)
        })?;
    Ok(UnitSource::Reserved(ReservedUnits::new(held).then_shared()))
}

/// The refresh `GET`'s admission in the copy's job, on the copy's own host
/// (`JobRef::nested_for_host`: it borrows the copy's slot).
async fn admit(
    cx: &Cx,
    job: &JobRef,
    probe: &ReplaySend,
    what: &str,
) -> Result<Admission, CommandError> {
    let destination = &probe.destination;
    let key = HostKey::new(
        destination.scheme.as_str(),
        &destination.host,
        destination.port,
    );
    let target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    match job
        .nested_for_host(&key)
        .admit(cx, probe.label.clone(), &target)
        .await
    {
        Ok(admission) => Ok(admission),
        Err(AdmitError::Ended(ended)) => Err(CommandError::with_reason(
            ErrorClass::Refused,
            ended.reason.clone(),
            SKIPPED,
            format!("{what} was not admitted: {ended}"),
        )),
        Err(AdmitError::Skipped(skipped)) => Err(CommandError::with_reason(
            ErrorClass::Refused,
            skipped.reason.to_owned(),
            SKIPPED,
            format!("{what} was not admitted: {}", skipped.message),
        )),
    }
}

/// A page fetched again.
struct Page {
    flow: Option<u64>,
    status: u16,
    headers: Headers,
    body: Vec<u8>,
}

impl Page {
    /// ` (flow N)`, or nothing when it was not recorded.
    fn flow_text(&self) -> String {
        self.flow
            .map_or_else(String::new, |f| format!(" (flow {f})"))
    }
}

/// The fetched page `answer` (recorded as `flow`), when it is one a token
/// can be read from (module docs, fail closed): a complete answer with a
/// `2xx` status, its body whole, an HTML or JSON page by its type (as the
/// recorded page had to be, [`find`]), and a body that decodes (at most
/// [`MAX_SCAN_BYTES`] of it; the token scan reads no more either).
///
/// # Errors
///
/// `csrf-not-refreshed` naming which of those it was not; `what` names the
/// page.
fn page_of(answer: Option<&Answered>, flow: Option<u64>, what: &str) -> Result<Page, CommandError> {
    let fetched = flow.map_or_else(String::new, |f| format!(" (flow {f})"));
    let refused = |why: String| CommandError::refused(SKIPPED, format!("{what} {why}"));
    let Some(answer) = answer else {
        return Err(refused(format!("gave no complete answer{fetched}")));
    };
    let Some(response) = answer.response.as_ref() else {
        return Err(refused(format!("gave no response{fetched}")));
    };
    let status = response.status().unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(refused(format!("answered {status}{fetched}, not a page")));
    }
    if answer.response_complete != Completeness::Complete {
        return Err(refused(format!(
            "answered {status}{fetched} with its body cut short ({}), so its token cannot be read",
            answer.response_complete.as_str()
        )));
    }
    if !matches!(
        body_media(&response.headers, &[]),
        BodyMedia::Html | BodyMedia::Json
    ) {
        return Err(refused(format!(
            "answered {status}{fetched} with a body that is not an HTML or JSON page"
        )));
    }
    let wire = answer.response_body.as_deref().unwrap_or_default();
    let body = if response.headers.contains(b"content-encoding") {
        let limits = DecodeLimits {
            max_output: MAX_SCAN_BYTES,
            max_input: wire.len().min(4 * MAX_SCAN_BYTES),
            ..DecodeLimits::default()
        };
        // A prefix cut at the scan bound is read as far as it goes, like a
        // body without a coding; a body that does not decode is not read.
        match decode_body(&response.headers, wire, &limits) {
            Ok(decoded)
                if matches!(decoded.status, Status::Complete | Status::Truncated { .. }) =>
            {
                decoded.data
            }
            _ => {
                return Err(refused(format!(
                    "answered {status}{fetched} with a body that does not decode from its Content-Encoding"
                )));
            }
        }
    } else {
        wire.to_vec()
    };
    Ok(Page {
        flow,
        status,
        headers: response.headers.clone(),
        body,
    })
}

/// The cookies of one send and its copies (bn-3nsj reviews th-2ya5kk,
/// th-l3n4qj, th-2t4wv0, th-318iew, th-6mtn8j): one [`RequestJar`], made
/// from the first copy's `Cookie` header and kept across every copy.
///
/// The recorded pairs have no provenance, so each name carried once is
/// taken as host-only to the request's host with `Path=/`, and pinned (never
/// evicted, never left out); a name carried more than once stays as written
/// where it was. The page's `Set-Cookie`s go through the jar's own rules
/// with their real identity, so a set or deletion changes only the cookie of
/// the same name, domain (or host-only) and path: `sid; Path=/app` beside
/// the recorded `sid` is sent too, first. Names in `skip` (the operator's)
/// are left alone on every path, and when `skip` names the `Cookie` header
/// itself nothing is taken. Only when the page and the copy are one origin
/// (scheme, canonical host, effective port).
#[derive(Default)]
pub struct CopyCookies {
    jar: Option<RequestJar>,
    /// A page changed a cookie the copy is sent: from then on every copy
    /// carries the jar's header.
    changed: bool,
}

impl CopyCookies {
    /// Takes what the page `(url, at)` set and deleted (`response`; an
    /// empty one for a copy no page was fetched for) into the jar, and puts
    /// the jar's header in `copy` once a page has changed any. Returns the
    /// names set or removed, never a value.
    ///
    /// # Errors
    ///
    /// Where the copy's header cannot be exact, why in words (names and
    /// sizes only): the page sets or deletes, in the copy's scope (domain
    /// and path), a name the copy carries more than once (which pair is
    /// the page's cookie is not known), or the
    /// header would be over the outgoing cap (`MAX_COOKIE_HEADER_LEN`).
    /// No pair is ever left out to fit.
    pub fn take(
        &mut self,
        (url, at): (&Url, &Destination),
        copy: &mut Request,
        response: &Headers,
        skip: &CallerSet,
        now: time::OffsetDateTime,
    ) -> Result<Vec<String>, String> {
        if skip.writes_name("cookie") {
            return Ok(Vec::new());
        }
        let Some((from, to)) = same_origin_requests((url, at), copy) else {
            return Ok(Vec::new());
        };
        let jar = self
            .jar
            .get_or_insert_with(|| RequestJar::from_headers(&copy.headers, &to, now));
        let mine = |name: &str| skip.writes_name(name);
        let taken = jar
            .learn(response, &from, &to, &mine, now)
            .map_err(|r| refusal_text(&r))?;
        self.changed |= !taken.is_empty();
        if self.changed {
            let header = jar.header(&to, now).map_err(|r| refusal_text(&r))?;
            copy.headers.remove_all(b"cookie");
            if let Some(header) = header {
                copy.headers.push("Cookie", header);
            }
        }
        Ok(taken)
    }
}

/// A [`Refusal`] in words: names and sizes only.
fn refusal_text(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Opaque {
            name,
            count,
            deletes,
        } => {
            let what = if *deletes { "deletes" } else { "sets" };
            if *count > 1 {
                format!(
                    "the page {what} the cookie {name}, which the request carries {count} times, so which one is the page's is not known"
                )
            } else {
                format!(
                    "the page {what} the cookie {name}, which the request carries in a pair that is not a name and a UTF-8 value, so it cannot be replaced exactly"
                )
            }
        }
        Refusal::OverCap { bytes } => format!(
            "with the page's cookies the request's Cookie header would be {bytes} bytes, over the {MAX_COOKIE_HEADER_LEN}-byte cap"
        ),
        _ => "the page's cookies cannot be put in the request exactly".to_owned(),
    }
}

/// The page `(url, at)` and the copy as the jar sees them; `None` when they
/// are not one origin (scheme, canonical host, effective port).
fn same_origin_requests(
    (url, at): (&Url, &Destination),
    copy: &Request,
) -> Option<(CookieRequest, CookieRequest)> {
    let page_origin = Destination::of_absolute_target(url.as_str().as_bytes())?;
    let copy_origin = logical_origin(copy, at)?;
    if canonical(&page_origin).as_ref() != Some(&copy_origin) {
        return None;
    }
    let from = CookieRequest::from_url(url).ok()?;
    let to = CookieRequest::from_url(&page_url(copy, at)?).ok()?;
    Some((from, to))
}

/// The names of `edits` as the text lists them: `name (location)`.
fn names(edits: &[CsrfEditUsed]) -> String {
    edits
        .iter()
        .map(|e| format!("{} ({})", e.name, e.location))
        .collect::<Vec<_>>()
        .join(", ")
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
        let again = if used.copies > 1 {
            format!(
                ", and again before each copy after one that used a token up (at most {} GETs)",
                used.copies
            )
        } else {
            String::new()
        };
        return Some(format!(
            "csrf  would refresh tokens {from}: {} first, looking at {}{again}; nothing was sent; --no-refresh sends them as recorded",
            used.source_method.as_deref().unwrap_or("GET"),
            names(&used.checks),
        ));
    }
    let cookies = if used.cookies.is_empty() {
        String::new()
    } else {
        format!(
            "; took cookie {} from its Set-Cookie",
            used.cookies.join(", ")
        )
    };
    if let Some(note) = &used.note {
        return Some(format!(
            "csrf  {note}: the page {from} could not be fetched again; the copy that needed it was not sent"
        ));
    }
    if used.refreshed.is_empty() {
        return Some(format!(
            "csrf  checked {from}: no token had changed{cookies}"
        ));
    }
    let fetched = used
        .fetched
        .map_or_else(String::new, |f| format!(", fetched as flow {f}"));
    let gets = if used.copies > 1 {
        format!("; {} GETs for {} copies", used.fetches, used.copies)
    } else {
        String::new()
    };
    Some(format!(
        "csrf  refreshed {} {from}{fetched}{gets}{cookies}",
        names(&used.refreshed)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::flow::{HttpVersion, RequestLine, Scheme, Timing, WireBytes};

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
        // bn-wgw2: URL text in an origin-form path or query names no origin.
        for target in ["/fetch?url=https://other.test/x", "/a://b"] {
            assert_eq!(origin(&request(target, &["app.test"])), Some(phys.clone()));
        }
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

    fn set_cookies(lines: &[&str]) -> Headers {
        let mut headers = Headers::default();
        for line in lines {
            headers.push("Set-Cookie", *line);
        }
        headers
    }

    fn cookie_header(request: &Request) -> String {
        String::from_utf8_lossy(request.headers.get(b"cookie").unwrap_or_default()).into_owned()
    }

    const NOW: time::OffsetDateTime = time::macros::datetime!(2026-12-01 12:00 UTC);

    /// A post to `/app/submit` with `cookie` (when not empty).
    fn post(cookie: &str) -> Request {
        let mut r = request("/app/submit", &[]);
        if !cookie.is_empty() {
            r.headers.push("Cookie", cookie);
        }
        r
    }

    /// What one page answer did to `copy` to `at`: the names taken, or why
    /// not.
    fn take_once(
        copy: &mut Request,
        at: &Destination,
        page: &str,
        lines: &[&str],
        skip: &[&str],
    ) -> Result<Vec<String>, String> {
        let page = Url::parse(page).expect("url");
        let skip: CallerSet = skip.iter().collect();
        CopyCookies::default().take((&page, at), copy, &set_cookies(lines), &skip, NOW)
    }

    fn names(list: &[&str]) -> Result<Vec<String>, String> {
        Ok(list.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn page_cookies_go_only_to_the_same_origin() {
        let page = "http://app.test:8080/app/csrf/form";
        let set = ["bind=fresh-2; Path=/"];
        let at = |scheme: Scheme, host: &str, port: u16| Destination {
            scheme,
            host: host.to_owned(),
            port,
        };
        // Another port, host or scheme: nothing is taken.
        for other in [
            at(Scheme::Http, "app.test", 8081),
            at(Scheme::Http, "other.test", 8080),
            at(Scheme::Https, "app.test", 8080),
        ] {
            let mut copy = post("bind=old-1; sid=s-1");
            assert_eq!(
                take_once(&mut copy, &other, page, &set, &[]),
                names(&[]),
                "{other:?}"
            );
            assert_eq!(cookie_header(&copy), "bind=old-1; sid=s-1");
        }
        // A Host header naming another origin than the destination.
        let same = at(Scheme::Http, "app.test", 8080);
        let mut copy = post("bind=old-1; sid=s-1");
        copy.headers.push("Host", "other.test:8080");
        assert_eq!(take_once(&mut copy, &same, page, &set, &[]), names(&[]));
        assert_eq!(cookie_header(&copy), "bind=old-1; sid=s-1");
        // The same origin: the value is replaced in its place, the rest kept.
        let mut copy = post("bind=old-1; sid=s-1");
        assert_eq!(
            take_once(&mut copy, &same, page, &set, &[]),
            names(&["bind"])
        );
        assert_eq!(cookie_header(&copy), "bind=fresh-2; sid=s-1");
    }

    #[test]
    fn page_cookies_follow_the_jar_and_leave_the_operators_alone() {
        let same = at("app.test", 80);
        let set = [
            // Refused by the jar: another domain, Secure prefix without
            // Secure, a host prefix with a Domain.
            "stray=1; Domain=other.test",
            "__Secure-x=1",
            "__Host-y=1; Domain=app.test; Path=/",
            // Kept, but not sent to the post's path.
            "elsewhere=1; Path=/admin",
            // Expired: deletes, never sent.
            "gone=1; Max-Age=0",
            // Kept and sent: one new, one the operator wrote.
            "fresh=2; Path=/",
            "mine=2; Path=/",
            // The operator's name deleted: left alone too.
            "mine=; Max-Age=0; Path=/app",
        ];
        let form = "http://app.test/app/csrf/form";
        let mut copy = post("mine=operator");
        let taken = take_once(&mut copy, &same, form, &set, &["mine"]);
        assert_eq!(taken, names(&["fresh"]));
        assert_eq!(cookie_header(&copy), "mine=operator; fresh=2");
        // The operator wrote the whole Cookie header: nothing is merged.
        let mut copy = post("mine=operator");
        let taken = take_once(&mut copy, &same, form, &set, &["cookie"]);
        assert_eq!(taken, names(&[]));
        assert_eq!(cookie_header(&copy), "mine=operator");
    }

    /// Reviews th-l3n4qj, th-6mtn8j: a page's deletion with the recorded
    /// identity (`Path=/`, host-only) removes the cookie the copy carried,
    /// by `Max-Age=0` or an `Expires` in the past; one for another path
    /// (`/admin`, `/app`, or the page's default path `/app`) is another
    /// cookie and leaves it.
    #[test]
    fn a_page_deletes_a_cookie_the_copy_carried() {
        let same = at("app.test", 80);
        let form = "http://app.test/app/form";
        for gone in [
            "sid=; Max-Age=0; Path=/",
            "sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
        ] {
            let mut copy = post("sid=old-1; keep=k-1");
            let taken = take_once(&mut copy, &same, form, &[gone], &[]);
            assert_eq!(taken, names(&["sid"]), "{gone}");
            assert_eq!(cookie_header(&copy), "keep=k-1", "{gone}");
        }
        for other in [
            "sid=; Max-Age=0; Path=/admin",
            "sid=; Max-Age=0; Path=/app",
            "sid=; Max-Age=0",
        ] {
            let mut copy = post("sid=old-1");
            let taken = take_once(&mut copy, &same, form, &[other], &[]);
            assert_eq!(taken, names(&[]), "{other}");
            assert_eq!(cookie_header(&copy), "sid=old-1", "{other}");
        }
        // Every cookie gone: no Cookie header at all.
        let mut copy = post("sid=old-1");
        let taken = take_once(&mut copy, &same, form, &["sid=; Max-Age=0; Path=/"], &[]);
        assert_eq!(taken, names(&["sid"]));
        assert!(copy.headers.get(b"cookie").is_none());
    }

    /// Reviews th-l3n4qj, th-6mtn8j: one name on two paths is two cookies,
    /// both sent, the longer path first. A page `sid; Path=/app` beside the
    /// recorded `sid` adds one; `Path=/` replaces the recorded one in its
    /// place.
    #[test]
    fn one_name_on_two_paths_goes_twice_longer_path_first() {
        let same = at("app.test", 80);
        let form = "http://app.test/app/form";
        let mut copy = post("a=1; sid=wide; z=9");
        let taken = take_once(&mut copy, &same, form, &["sid=narrow; Path=/app"], &[]);
        assert_eq!(taken, names(&["sid"]));
        assert_eq!(cookie_header(&copy), "sid=narrow; a=1; sid=wide; z=9");
        let mut copy = post("a=1; sid=old-1; z=9");
        let taken = take_once(
            &mut copy,
            &same,
            form,
            &["sid=wide; Path=/", "sid=narrow; Path=/app"],
            &[],
        );
        assert_eq!(taken, names(&["sid"]));
        assert_eq!(cookie_header(&copy), "sid=narrow; a=1; sid=wide; z=9");
    }

    /// Review th-6mtn8j C: across copies one jar is kept. Each page sets
    /// `sid` on `/` and `/app`; each copy carries both of that page's, and a
    /// copy no page was fetched for carries the last ones.
    #[test]
    fn the_copies_keep_one_jar() {
        let same = at("app.test", 80);
        let page = Url::parse("http://app.test/app/form").expect("url");
        let none = CallerSet::default();
        let mut cookies = CopyCookies::default();
        for n in 1..=2 {
            let mut copy = post("a=1; sid=wide");
            let lines = [
                format!("sid=wide-{n}; Path=/"),
                format!("sid=narrow-{n}; Path=/app"),
            ];
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            let taken = cookies.take((&page, &same), &mut copy, &set_cookies(&lines), &none, NOW);
            assert_eq!(taken, names(&["sid"]));
            assert_eq!(
                cookie_header(&copy),
                format!("sid=narrow-{n}; a=1; sid=wide-{n}")
            );
        }
        let mut copy = post("a=1; sid=wide");
        let taken = cookies.take((&page, &same), &mut copy, &Headers::default(), &none, NOW);
        assert_eq!(taken, names(&[]));
        assert_eq!(cookie_header(&copy), "sid=narrow-2; a=1; sid=wide-2");
    }

    /// Reviews th-318iew and th-2t4wv0: the copy's own pairs are never
    /// dropped or rewritten. A name it carries twice and a `__Host-` cookie
    /// on http stay as written beside an unrelated page cookie; the page
    /// changing the name carried twice is refused; 180 page cookies keep the
    /// operator's `sid`.
    #[test]
    fn the_copy_header_is_the_base_and_its_pairs_stay() {
        let same = at("app.test", 80);
        let form = "http://app.test/app/form";
        for carried in ["sid=wide; sid=narrow", "__Host-h=1", "sid=a;  sid=a ;x"] {
            let mut copy = post(carried);
            let taken = take_once(&mut copy, &same, form, &["auxiliary=x; Path=/"], &[]);
            assert_eq!(taken, names(&["auxiliary"]), "{carried}");
            let kept: Vec<&str> = carried.split(';').map(str::trim).collect();
            assert_eq!(
                cookie_header(&copy),
                format!("{}; auxiliary=x", kept.join("; ")),
                "{carried}"
            );
        }
        for line in ["sid=page; Path=/", "sid=; Max-Age=0; Path=/"] {
            let mut copy = post("sid=wide; sid=narrow");
            let why = take_once(&mut copy, &same, form, &[line], &[]).expect_err(line);
            assert!(why.contains("carries 2 times"), "{why}");
            assert_eq!(cookie_header(&copy), "sid=wide; sid=narrow");
        }
        let many: Vec<String> = (0..180).map(|n| format!("c{n}=v; Path=/")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let mut copy = post("sid=operator");
        let taken = take_once(&mut copy, &same, form, &many, &["sid"]).expect("merged");
        assert_eq!(taken.len(), 180);
        let header = cookie_header(&copy);
        assert!(header.starts_with("sid=operator; c0=v; "), "{header}");
    }

    /// Review th-2ya5kk and th-2t4wv0: five refreshes into one jar that
    /// each set twenty 3000-byte cookies for `/app` grow the copy's header
    /// until it would pass the cap; that one is refused, and every header
    /// before it kept the operator's `sid` (last: `/` is the shorter path).
    /// Nothing is left out to fit.
    #[test]
    fn a_merge_over_the_cap_is_refused_never_cut() {
        use teapot_core::cookie::MAX_COOKIE_HEADER_LEN;
        let same = at("app.test", 80);
        let page = Url::parse("http://app.test/app/form").expect("url");
        let skip: CallerSet = std::iter::once("sid").collect();
        let mut copy = post("sid=operator");
        let mut cookies = CopyCookies::default();
        let value = "v".repeat(3000);
        let mut refused = None;
        for round in 0..5 {
            let lines: Vec<String> = (0..20)
                .map(|n| format!("c{round}x{n}={value}; Path=/app"))
                .collect();
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            let lines = set_cookies(&lines);
            match cookies.take((&page, &same), &mut copy, &lines, &skip, NOW) {
                Ok(taken) => assert_eq!(taken.len(), 20),
                Err(why) => {
                    refused = Some((round, why));
                    break;
                }
            }
            let header = cookie_header(&copy);
            assert!(header.len() <= MAX_COOKIE_HEADER_LEN);
            assert!(header.ends_with("; sid=operator"), "round {round}");
        }
        let (round, why) = refused.expect("refused at the cap");
        assert_eq!(round, 4, "{why}");
        assert!(why.contains("over the 262144-byte cap"), "{why}");
    }

    /// A kept answer: `status`, `headers`, `body`, how much of it was read.
    fn answered(
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
        complete: Completeness,
    ) -> Answered {
        use teapot_core::codec::event::Event;
        use teapot_core::codec::limits::Limits;
        use teapot_core::codec::reader::{MessageReader, Step};
        let mut text = format!("HTTP/1.1 {status} X\r\n");
        for (n, v) in headers {
            let _ = write!(text, "{n}: {v}\r\n");
        }
        text.push_str("\r\n");
        let mut reader = MessageReader::responses(b"GET", Limits::default());
        let response = match reader.feed(text.as_bytes()) {
            Step::Event {
                event: Event::Head(head),
                ..
            } => head.into_response(Timing::starting(NOW)),
            other => panic!("{other:?}"),
        };
        let given = request("/app/form", &[]);
        Answered {
            request: given.clone(),
            request_body: None,
            request_sent: given,
            response: Some(response),
            response_body: Some(body.to_vec()),
            response_complete: complete,
        }
    }

    /// Review th-rs2cdl: every answer a token cannot be read from is
    /// refused, each with its reason; a page whose body decodes is read.
    #[test]
    fn only_a_whole_decodable_page_is_read() {
        use std::io::Write as _;
        let html = [("Content-Type", "text/html")];
        let page = b"<input type=hidden name=csrf_token value=rtok-0001>";
        let why = |answer: Option<&Answered>| match page_of(answer, Some(7), "the page") {
            Ok(_) => String::new(),
            Err(e) => {
                assert_eq!(e.reason(), SKIPPED);
                e.message().to_owned()
            }
        };
        assert_eq!(why(None), "the page gave no complete answer (flow 7)");
        let mut headless = answered(200, &html, page, Completeness::Complete);
        headless.response = None;
        assert_eq!(why(Some(&headless)), "the page gave no response (flow 7)");
        let cases: [(Answered, &str); 6] = [
            (
                answered(302, &html, page, Completeness::Complete),
                "answered 302 (flow 7), not a page",
            ),
            (
                answered(200, &html, page, Completeness::Truncated),
                "with its body cut short (truncated)",
            ),
            (
                answered(200, &html, page, Completeness::Interrupted),
                "with its body cut short (interrupted)",
            ),
            (
                answered(
                    200,
                    &[("Content-Type", "text/plain")],
                    page,
                    Completeness::Complete,
                ),
                "with a body that is not an HTML or JSON page",
            ),
            (
                answered(200, &[], page, Completeness::Complete),
                "with a body that is not an HTML or JSON page",
            ),
            (
                answered(
                    200,
                    &[("Content-Type", "text/html"), ("Content-Encoding", "gzip")],
                    b"this is not gzip",
                    Completeness::Complete,
                ),
                "with a body that does not decode from its Content-Encoding",
            ),
        ];
        for (answer, want) in &cases {
            let got = why(Some(answer));
            assert!(got.contains(want), "{got} / {want}");
        }
        // A whole page, plain or gzip, is read.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(page).expect("gzip");
        let gz = gz.finish().expect("gzip");
        for answer in [
            answered(200, &html, page, Completeness::Complete),
            answered(
                200,
                &[("Content-Type", "text/html"), ("Content-Encoding", "gzip")],
                &gz,
                Completeness::Complete,
            ),
            answered(
                200,
                &[("Content-Type", "application/json")],
                br#"{"csrf_token":"rtok-0001"}"#,
                Completeness::Complete,
            ),
        ] {
            let read = page_of(Some(&answer), Some(7), "the page").expect("a page");
            assert_eq!(read.status, 200);
            assert!(
                read.body.windows(9).any(|w| w == b"rtok-0001"),
                "the token is read"
            );
        }
        assert_eq!(
            page_of(
                Some(&answered(200, &html, page, Completeness::Complete)),
                None,
                "p"
            )
            .expect("a page")
            .body,
            page
        );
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
        let written = written_names(&edits);
        let names: Vec<&str> = written.names().collect();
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

    /// bn-31z5n: a page still arriving is counted while it holds none of the
    /// request's tokens; once they are there it is the page.
    #[test]
    fn a_page_that_has_not_ended_is_counted_and_not_taken_for_one_without_the_token() {
        use crate::commands::flows::open_reader;
        use crate::commands::flows::tests::{Project, open_answer, plain};

        let p = Project::new();
        let id = p.store(&open_answer("/form", "text/html"));
        // A page of another kind is no candidate.
        p.store(&open_answer("/live", "text/event-stream"));
        let mut post = plain("/save", 200).request;
        post.line.as_mut().expect("line").method = WireBytes::from("POST");
        post.headers
            .push("Content-Type", "application/x-www-form-urlencoded");
        let to = plain("/save", 200).destination.expect("destination");
        let message = Message::Request {
            request: Box::new(post),
            body: Some(b"csrf_token=Zk3v9QpX7rT2mW8sLb4N&a=1".to_vec()),
        };
        let look = || {
            let reader = open_reader(&p.offline()).expect("reader");
            find(&reader, &to, &message, &CallerSet::default())
        };
        let looked = look();
        assert!(looked.found.is_none());
        assert_eq!(looked.open, 1);
        assert!(looked.note().expect("a note").contains("had not ended"));

        let page = b"<form><input type=hidden name=csrf_token value=Zk3v9QpX7rT2mW8sLb4N></form>";
        p.end_answer(id, Some(page), teapot_core::flow::FlowState::Complete);
        let looked = look();
        assert_eq!(looked.found.as_ref().map(|f| f.flow), Some(id));
        assert_eq!((looked.open, looked.note()), (0, None));
    }
}
