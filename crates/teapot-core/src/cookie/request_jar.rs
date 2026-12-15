//! A request's own cookies as a jar of identities (bn-3nsj).
//!
//! For a send that takes the `Set-Cookie`s of another answer of its origin
//! (the CSRF refresh of a replay without a named session) and keeps them
//! across its copies.
//!
//! A `Cookie` header gives a name and a value, never the `Domain` or
//! `Path` the cookie was set with. So each name the recorded header carries
//! once is taken as host-only to the request's host with `Path=/`, and
//! pinned: it is never evicted and never left out to fit. A name it carries
//! more than once (or a pair with no name, or one that is not UTF-8) is
//! opaque: kept as written, where it was. Every cookie a page sets has its
//! real identity, through the jar's own admit and store rules, so a page
//! `Set-Cookie` or deletion replaces or removes only the cookie with the
//! same name, domain (or host-only) and path: `sid; Path=/app` beside a
//! recorded `sid` is a second cookie, sent first (the longer path). A named
//! session holds exact identities instead.
//!
//! The header is the jar's order for the request's URL (longer paths first,
//! then the order made; the recorded pairs are made first), the opaque
//! pairs after the recorded pair they followed (first, when none did). Nothing is ever cut: a
//! header over [`MAX_COOKIE_HEADER_LEN`] is a [`Refusal`], and so is a page
//! cookie for an opaque name, since which pair is the page's is not known.

use std::collections::BTreeMap;

use time::OffsetDateTime;

use super::{
    Cookie, CookieRequest, Jar, MAX_COOKIE_HEADER_LEN, MAX_SET_COOKIE_PER_RESPONSE, SameSite,
    Secret, parse_set_cookie,
};
use crate::flow::Headers;

/// Why a page's cookies cannot be put in the request exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The page sets (or, `deletes`, deletes) `name`, which the request
    /// carries `count` times or with no name it can be told by.
    Opaque {
        /// The name, as the page wrote it.
        name: String,
        /// How many pairs of that name the request carries.
        count: usize,
        /// True for a deletion.
        deletes: bool,
    },
    /// The header would be `bytes` long, over [`MAX_COOKIE_HEADER_LEN`].
    OverCap {
        /// Its length.
        bytes: usize,
    },
}

/// A pair of the recorded header kept as written.
#[derive(Debug, Clone)]
struct Opaque {
    /// The recorded pair before it that is pinned (its index among them),
    /// `None` when none is.
    after: Option<usize>,
    /// Its name bytes (empty when it has none).
    name: Vec<u8>,
    /// The pair as written.
    pair: Vec<u8>,
}

/// A request's cookies (module docs).
#[derive(Debug, Clone)]
pub struct RequestJar {
    jar: Jar,
    /// The recorded request's host: the pinned cookies' domain.
    host: String,
    /// The names of the pinned cookies, in recorded order.
    pinned: Vec<String>,
    opaque: Vec<Opaque>,
}

/// A recorded pair's name and value: what comes before and after its
/// first `=`; `None` without one.
fn split_pair(pair: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut parts = pair.splitn(2, |&b| b == b'=');
    match (parts.next(), parts.next()) {
        (Some(name), Some(value)) => Some((name.trim_ascii(), value)),
        _ => None,
    }
}

impl RequestJar {
    /// The cookies of the `Cookie` headers in `headers`, of a request to
    /// `to`, at `now`.
    #[must_use]
    pub fn from_headers(headers: &Headers, to: &CookieRequest, now: OffsetDateTime) -> Self {
        let mut pairs: Vec<Vec<u8>> = Vec::new();
        for header in headers.get_all(b"cookie") {
            for pair in header.split(|&b| b == b';') {
                let pair = pair.trim_ascii();
                if !pair.is_empty() {
                    pairs.push(pair.to_vec());
                }
            }
        }
        let mut counts: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        for pair in &pairs {
            let name = split_pair(pair).map_or(&[][..], |(n, _)| n);
            *counts.entry(name.to_vec()).or_default() += 1;
        }
        let mut out = Self {
            jar: Jar::new(),
            host: to.host.clone(),
            pinned: Vec::new(),
            opaque: Vec::new(),
        };
        for pair in pairs {
            let parts = split_pair(&pair)
                .filter(|(name, _)| !name.is_empty() && counts.get(*name) == Some(&1))
                .and_then(|(name, value)| {
                    Some((
                        std::str::from_utf8(name).ok()?,
                        std::str::from_utf8(value).ok()?,
                    ))
                });
            if let Some((name, value)) = parts {
                out.jar.cookies.push(Cookie {
                    name: name.to_owned(),
                    value: Secret::new(value),
                    domain: out.host.clone(),
                    host_only: true,
                    setting_host: None,
                    path: "/".to_owned(),
                    expires: None,
                    secure: false,
                    http_only: false,
                    same_site: SameSite::default(),
                    created_at: now,
                    last_access_at: now,
                });
                out.pinned.push(name.to_owned());
                continue;
            }
            let name = split_pair(&pair).map_or(&[][..], |(n, _)| n).to_vec();
            out.opaque.push(Opaque {
                after: out.pinned.len().checked_sub(1),
                name,
                pair,
            });
        }
        out
    }

    /// The pinned cookie's place among them, when `cookie` is one.
    fn pinned_at(&self, cookie: &Cookie) -> Option<usize> {
        (cookie.host_only && cookie.path == "/" && cookie.domain == self.host)
            .then(|| self.pinned.iter().position(|n| *n == cookie.name))
            .flatten()
    }

    /// What a request to `to` is sent, as names, values and identities.
    fn view(
        &self,
        to: &CookieRequest,
        now: OffsetDateTime,
    ) -> Vec<(String, String, String, bool, String)> {
        self.jar
            .matching(to, now)
            .into_iter()
            .map(|c| {
                (
                    c.name.clone(),
                    c.value.expose_secret().to_owned(),
                    c.domain.clone(),
                    c.host_only,
                    c.path.clone(),
                )
            })
            .collect()
    }

    /// Learns the `Set-Cookie`s of `response` to `from` at `now`, for a
    /// copy to `to`, apart from names `skip` says are the operator's (left
    /// alone on every path). Returns the names of the cookies the copy is
    /// sent that changed (set, replaced or removed), each once.
    ///
    /// A page cookie for a name the request carries as an opaque pair is
    /// stored with its identity like any other while it cannot reach `to`
    /// (another path, or a domain `to` is not in): it is never in that
    /// copy's header, so it changes nothing there.
    ///
    /// # Errors
    ///
    /// [`Refusal::Opaque`]: a cookie the jar would store (or a deletion) for
    /// a name the request carries as an opaque pair, in the scope of `to`
    /// ([`Cookie::reaches`], the rule [`Self::header`] sends by).
    pub fn learn(
        &mut self,
        response: &Headers,
        from: &CookieRequest,
        to: &CookieRequest,
        skip: &dyn Fn(&str) -> bool,
        now: OffsetDateTime,
    ) -> Result<Vec<String>, Refusal> {
        let before = self.view(to, now);
        for (index, line) in response.get_all(b"set-cookie").enumerate() {
            if index >= MAX_SET_COOKIE_PER_RESPONSE {
                break;
            }
            let Ok(parsed) = parse_set_cookie(line) else {
                continue;
            };
            if skip(&parsed.name) {
                continue;
            }
            self.jar.remove_expired(now);
            let Ok(cookie) = self.jar.admit(parsed, from, now) else {
                continue;
            };
            if cookie.reaches(to) {
                self.refuse_opaque(&cookie, now)?;
            }
            let pinned = self.pinned.clone();
            let host = self.host.clone();
            let kept = move |c: &Cookie| {
                c.host_only && c.path == "/" && c.domain == host && pinned.contains(&c.name)
            };
            self.jar.place_keeping(cookie, now, &kept);
        }
        let after = self.view(to, now);
        let mut changed: Vec<String> = Vec::new();
        for (name, ..) in after
            .iter()
            .filter(|c| !before.contains(c))
            .chain(before.iter().filter(|c| !after.contains(c)))
        {
            if !changed.contains(name) {
                changed.push(name.clone());
            }
        }
        Ok(changed)
    }

    /// [`Refusal::Opaque`] when `cookie` has a name the request carries as
    /// an opaque pair.
    fn refuse_opaque(&self, cookie: &Cookie, now: OffsetDateTime) -> Result<(), Refusal> {
        let count = self
            .opaque
            .iter()
            .filter(|o| o.name == cookie.name.as_bytes())
            .count();
        if count == 0 {
            return Ok(());
        }
        Err(Refusal::Opaque {
            deletes: cookie.is_expired(now),
            name: cookie.name.clone(),
            count,
        })
    }

    /// The `Cookie` header value of a copy to `to` at `now`; `None` when it
    /// has no cookie left.
    ///
    /// # Errors
    ///
    /// [`Refusal::OverCap`]: it would be over [`MAX_COOKIE_HEADER_LEN`].
    /// [`Refusal::Opaque`]: a page cookie stored while it could not reach
    /// an earlier copy reaches this one, for a name the request carries as
    /// an opaque pair.
    pub fn header(
        &self,
        to: &CookieRequest,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<u8>>, Refusal> {
        let opaque = &self.opaque;
        // The opaque pairs before every recorded pair lead, as recorded.
        let mut next = opaque.iter().take_while(|o| o.after.is_none()).count();
        let mut pairs: Vec<Vec<u8>> = opaque.iter().take(next).map(|o| o.pair.clone()).collect();
        let sent = self.jar.matching(to, now);
        for cookie in &sent {
            self.refuse_opaque(cookie, now)?;
        }
        for cookie in sent {
            let at = self.pinned_at(cookie);
            if let Some(at) = at {
                // The opaque pairs after a recorded pair before this one
                // that is no longer sent.
                while next < opaque.len() && opaque[next].after.is_some_and(|a| a < at) {
                    pairs.push(opaque[next].pair.clone());
                    next += 1;
                }
            }
            let mut pair = Vec::new();
            if !cookie.name.is_empty() {
                pair.extend_from_slice(cookie.name.as_bytes());
                pair.push(b'=');
            }
            pair.extend_from_slice(cookie.value.expose_secret().as_bytes());
            pairs.push(pair);
            if let Some(at) = at {
                while next < opaque.len() && opaque[next].after == Some(at) {
                    pairs.push(opaque[next].pair.clone());
                    next += 1;
                }
            }
        }
        pairs.extend(opaque.iter().skip(next).map(|o| o.pair.clone()));
        let header = pairs.join(&b"; "[..]);
        if header.len() > MAX_COOKIE_HEADER_LEN {
            return Err(Refusal::OverCap {
                bytes: header.len(),
            });
        }
        Ok((!header.is_empty()).then_some(header))
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

    fn req(url: &str) -> CookieRequest {
        CookieRequest::from_url(&url::Url::parse(url).expect("url")).expect("request")
    }

    fn headers(name: &str, values: &[&str]) -> Headers {
        let mut out = Headers::default();
        for v in values {
            out.push(name, *v);
        }
        out
    }

    /// A jar of `cookie` (the recorded header) for `to`, after the page at
    /// `from` answered `lines`; what changed and the header after.
    fn after(
        cookie: &str,
        to: &str,
        from: &str,
        lines: &[&str],
        skip: &[&str],
    ) -> (Result<Vec<String>, Refusal>, String) {
        let mut jar = RequestJar::from_headers(&headers("Cookie", &[cookie]), &req(to), NOW);
        let skip = |n: &str| skip.contains(&n);
        let changed = jar.learn(
            &headers("Set-Cookie", lines),
            &req(from),
            &req(to),
            &skip,
            NOW,
        );
        let header = jar
            .header(&req(to), NOW)
            .expect("under the cap")
            .unwrap_or_default();
        (changed, String::from_utf8(header).expect("utf-8"))
    }

    const TO: &str = "http://app.test/app/submit";
    const FROM: &str = "http://app.test/app/form";

    fn names(list: &[&str]) -> Result<Vec<String>, Refusal> {
        Ok(list.iter().map(|s| (*s).to_owned()).collect())
    }

    /// Review th-6mtn8j A, B: a page cookie on another path is another
    /// cookie; a deletion for another path leaves the recorded one.
    #[test]
    fn another_path_is_another_cookie() {
        let got = after("sid=wide", TO, FROM, &["sid=narrow; Path=/app"], &[]);
        assert_eq!(got, (names(&["sid"]), "sid=narrow; sid=wide".to_owned()));
        let got = after("sid=wide", TO, FROM, &["sid=; Max-Age=0; Path=/app"], &[]);
        assert_eq!(got, (names(&[]), "sid=wide".to_owned()));
    }

    /// `Path=/` and no `Domain` is the recorded cookie's identity: a set
    /// replaces it in its place, a deletion removes it.
    #[test]
    fn the_recorded_identity_is_replaced_or_removed() {
        let got = after("a=1; sid=old; z=9", TO, FROM, &["sid=new; Path=/"], &[]);
        assert_eq!(got, (names(&["sid"]), "a=1; sid=new; z=9".to_owned()));
        for gone in [
            "sid=; Max-Age=0; Path=/",
            "sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
        ] {
            let got = after("a=1; sid=old", TO, FROM, &[gone], &[]);
            assert_eq!(got, (names(&["sid"]), "a=1".to_owned()), "{gone}");
        }
        let got = after("sid=old", TO, FROM, &["sid=; Max-Age=0; Path=/"], &[]);
        assert_eq!(got, (names(&["sid"]), String::new()));
    }

    /// Host-only and `Domain=` cookies of one name are two cookies, both
    /// sent (on a registrable name; on an IP the jar makes both host-only).
    #[test]
    fn host_only_and_domain_cookies_of_one_name_are_two() {
        let to = "https://app.example.com/app/submit";
        let from = "https://app.example.com/app/form";
        let got = after(
            "sid=host",
            to,
            from,
            &["sid=dom; Domain=example.com; Path=/; Secure"],
            &[],
        );
        assert_eq!(got, (names(&["sid"]), "sid=host; sid=dom".to_owned()));
        // A deletion of the Domain one leaves the host-only one.
        let mut jar = RequestJar::from_headers(&headers("Cookie", &["sid=host"]), &req(to), NOW);
        let none = |_: &str| false;
        let page = |lines: &[&str]| headers("Set-Cookie", lines);
        jar.learn(
            &page(&["sid=dom; Domain=example.com; Path=/"]),
            &req(from),
            &req(to),
            &none,
            NOW,
        )
        .expect("learned");
        jar.learn(
            &page(&["sid=; Domain=example.com; Path=/; Max-Age=0"]),
            &req(from),
            &req(to),
            &none,
            NOW,
        )
        .expect("learned");
        assert_eq!(jar.header(&req(to), NOW), Ok(Some(b"sid=host".to_vec())));
    }

    /// Review th-6mtn8j C: across copies, a page that sets `sid` on two
    /// paths each time replaces both by identity, never refused.
    #[test]
    fn copies_keep_identities_across_pages() {
        let mut jar = RequestJar::from_headers(&headers("Cookie", &["sid=wide"]), &req(TO), NOW);
        let none = |_: &str| false;
        for n in 1..=3 {
            let wide = format!("sid=wide-{n}; Path=/");
            let narrow = format!("sid=narrow-{n}; Path=/app");
            let changed = jar
                .learn(
                    &headers("Set-Cookie", &[&wide, &narrow]),
                    &req(FROM),
                    &req(TO),
                    &none,
                    NOW,
                )
                .expect("learned");
            assert_eq!(changed, ["sid"]);
            assert_eq!(
                jar.header(&req(TO), NOW),
                Ok(Some(format!("sid=narrow-{n}; sid=wide-{n}").into_bytes()))
            );
        }
    }

    /// The jar's rules decide what is taken; the operator's names are left
    /// alone on every path.
    #[test]
    fn the_jar_rules_and_the_operators_names_hold() {
        let got = after(
            "mine=operator",
            TO,
            "http://app.test/app/csrf/form",
            &[
                "stray=1; Domain=other.test",
                "__Secure-x=1",
                "__Host-y=1; Domain=app.test; Path=/",
                "elsewhere=1; Path=/admin",
                "gone=1; Max-Age=0",
                "fresh=2; Path=/",
                "mine=2; Path=/",
                "mine=3; Path=/app",
                "mine=; Max-Age=0; Path=/",
            ],
            &["mine"],
        );
        assert_eq!(
            got,
            (names(&["fresh"]), "mine=operator; fresh=2".to_owned())
        );
    }

    /// Opaque pairs (a name twice, a pair with no name) stay as written
    /// where they were. A page cookie for such a name is refused, set or
    /// deleted, when it is in the scope of the copy (review th-kxvyw9);
    /// one that cannot reach it (another path) is stored and the copy goes
    /// with its pairs as written.
    #[test]
    fn opaque_pairs_stay_and_their_names_are_refused_in_scope() {
        let got = after(
            "a=1; sid=wide; sid=narrow; bare; b=2",
            TO,
            FROM,
            &["aux=x; Path=/"],
            &[],
        );
        assert_eq!(
            got,
            (
                names(&["aux"]),
                "a=1; sid=wide; sid=narrow; bare; b=2; aux=x".to_owned()
            )
        );
        let got = after("sid=wide; sid=narrow", TO, FROM, &["aux=x; Path=/"], &[]);
        assert_eq!(got.1, "sid=wide; sid=narrow; aux=x");
        let jar = || {
            RequestJar::from_headers(&headers("Cookie", &["sid=wide; sid=narrow"]), &req(TO), NOW)
        };
        for line in [
            "sid=page; Path=/",
            "sid=page; Path=/app",
            "sid=page",
            "sid=; Max-Age=0; Path=/app",
            "sid=; Max-Age=0; Path=/",
        ] {
            let got = jar().learn(
                &headers("Set-Cookie", &[line]),
                &req(FROM),
                &req(TO),
                &|_| false,
                NOW,
            );
            assert!(
                matches!(&got, Err(Refusal::Opaque { name, count: 2, .. }) if name == "sid"),
                "{line}: {got:?}"
            );
        }
        for line in [
            "sid=admin; Path=/admin",
            "sid=; Max-Age=0; Path=/admin",
            "sid=page; Path=/app/other",
        ] {
            let mut jar = jar();
            let got = jar.learn(
                &headers("Set-Cookie", &[line]),
                &req(FROM),
                &req(TO),
                &|_| false,
                NOW,
            );
            assert_eq!(got, names(&[]), "{line}");
            assert_eq!(
                jar.header(&req(TO), NOW),
                Ok(Some(b"sid=wide; sid=narrow".to_vec())),
                "{line}"
            );
        }
    }

    /// A page cookie for an opaque name stored while out of scope is
    /// refused for a later copy whose URL it reaches, and goes on being left
    /// out of a copy it does not.
    #[test]
    fn an_out_of_scope_opaque_name_is_refused_where_it_reaches() {
        let mut jar =
            RequestJar::from_headers(&headers("Cookie", &["sid=wide; sid=narrow"]), &req(TO), NOW);
        let admin = req("http://app.test/admin/submit");
        let page = headers("Set-Cookie", &["sid=admin; Path=/admin"]);
        assert_eq!(
            jar.learn(&page, &req(FROM), &req(TO), &|_| false, NOW),
            names(&[])
        );
        assert!(
            matches!(jar.header(&admin, NOW), Err(Refusal::Opaque { ref name, count: 2, deletes: false }) if name == "sid"),
            "{:?}",
            jar.header(&admin, NOW)
        );
        assert_eq!(
            jar.header(&req(TO), NOW),
            Ok(Some(b"sid=wide; sid=narrow".to_vec()))
        );
        // Learnt for a copy to /admin, it is refused there and then.
        let got = jar.learn(&page, &req(FROM), &admin, &|_| false, NOW);
        assert!(matches!(got, Err(Refusal::Opaque { .. })), "{got:?}");
    }

    /// The recorded cookies are pinned: 400 page cookies evict page cookies
    /// only, and a `__Host-` pair on http is kept as written.
    #[test]
    fn recorded_cookies_are_never_evicted() {
        let lines: Vec<String> = (0..400).map(|n| format!("c{n}=v; Path=/")).collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut jar = RequestJar::from_headers(
            &headers("Cookie", &["sid=operator; __Host-h=1"]),
            &req(TO),
            NOW,
        );
        let page = headers("Set-Cookie", &lines[..200]);
        jar.learn(&page, &req(FROM), &req(TO), &|_| false, NOW)
            .expect("learned");
        let page = headers("Set-Cookie", &lines[200..]);
        jar.learn(&page, &req(FROM), &req(TO), &|_| false, NOW)
            .expect("learned");
        let header = String::from_utf8(jar.header(&req(TO), NOW).expect("cap").expect("a header"))
            .expect("utf-8");
        assert!(
            header.starts_with("sid=operator; __Host-h=1; c"),
            "{header}"
        );
        assert_eq!(
            header.matches("; c").count(),
            super::super::MAX_COOKIES_PER_DOMAIN
        );
    }

    /// Over the cap is refused, never cut.
    #[test]
    fn a_header_over_the_cap_is_refused() {
        let value = "v".repeat(3000);
        let mut jar =
            RequestJar::from_headers(&headers("Cookie", &["sid=operator"]), &req(TO), NOW);
        let mut refused = None;
        for round in 0..5 {
            let lines: Vec<String> = (0..20)
                .map(|n| format!("c{round}x{n}={value}; Path=/app"))
                .collect();
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            jar.learn(
                &headers("Set-Cookie", &lines),
                &req(FROM),
                &req(TO),
                &|_| false,
                NOW,
            )
            .expect("learned");
            match jar.header(&req(TO), NOW) {
                Ok(Some(h)) => assert!(h.ends_with(b"; sid=operator"), "round {round}"),
                Ok(None) => panic!("a header"),
                Err(e) => {
                    refused = Some((round, e));
                    break;
                }
            }
        }
        let Some((4, Refusal::OverCap { bytes })) = refused else {
            panic!("{refused:?}");
        };
        assert!(bytes > MAX_COOKIE_HEADER_LEN);
    }
}
