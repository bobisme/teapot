//! Steps 1 to 3 of the algorithm (module doc): candidates from requests,
//! checked sources from responses.

use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;

use super::extract::{self, View};
use super::headers;
use super::search::{self, Budget, Form, Patterns, Tag};
use super::value::{self, Strength};
use super::{
    Encoding, Exchange, MAX_BODY, MAX_CANDIDATES_PER_REQUEST, MAX_COMPARISONS, MAX_CSS_CHECKS,
    MAX_HEADERS, MAX_JSON_DEPTH, MAX_JSON_LEAVES, MAX_PARSED_BYTES, MAX_REGEX_RULES,
    MAX_SEARCHED_BYTES, MAX_SET_COOKIES, MAX_SOURCES, MAX_SOURCES_PER_STEP, Stats,
};
use crate::edit::json_path::JsonPath;
use crate::macros::{Extract, ExtractFrom, Macro, Step, StepRequest, Template};
use crate::shape::{self, Location, Part};
use crate::sniff::{Kind, sniff};

/// Bytes of literal text before a value that a regex rule may quote.
pub const REGEX_CONTEXT: usize = 32;
/// Fewest bytes of literal text before a value for a regex rule.
pub const MIN_REGEX_CONTEXT: usize = 4;
/// Bytes of literal text after a value that a regex rule may quote.
const REGEX_SUFFIX: usize = 8;
/// Evidence of unreadable or encoded places kept per value.
const MAX_EVIDENCE: usize = 8;

/// One value at one place in one request.
pub struct Occ {
    /// The request's step.
    pub step: usize,
    /// The candidate (index into [`Found::cands`]).
    pub cand: usize,
    /// Where.
    pub location: Location,
    /// The parameter's name.
    pub name: String,
    /// Which occurrence of the location and name.
    pub occurrence: usize,
    /// How many parameters of the request have this location and name
    /// (bn-3pn5): a substitution of a repeated name must say which.
    pub count: usize,
    /// Literal text before the value in the parameter (`Bearer `).
    pub prefix: String,
    /// For JSON, the concrete path.
    pub json_path: Option<JsonPath>,
    /// For a path segment written as decoded, its byte range in the path.
    pub path_range: Option<(usize, usize)>,
    /// A request header read by correlation's own reader (`headers.rs`),
    /// not by `core::shape`: reported unexplained only when some response
    /// held it.
    pub wide: bool,
}

/// A checked source: a rule that reads exactly the value from a response.
pub struct Source {
    /// The step whose response it reads.
    pub step: usize,
    /// The rule (its `name` is unset).
    pub rule: Extract,
    /// The kind's rank, most stable first.
    pub rank: u8,
    /// The source's own name (cookie, header, field or JSON key), for
    /// affinity and the variable name.
    pub name: String,
}

/// A distinct candidate value.
pub struct Cand {
    /// The value.
    pub value: String,
    /// How it can be explained.
    pub strength: Strength,
    /// The first request that sends it.
    pub first_request: usize,
    /// The last request that sends it.
    pub last_use: usize,
    /// Checked sources, in step order.
    pub sources: Vec<Source>,
    /// Steps whose response holds it where no rule reads it.
    pub unreadable: Vec<usize>,
    /// Steps whose response holds it only encoded.
    pub encoded: Vec<(usize, Encoding)>,
}

/// Candidates and their occurrences.
pub struct Found {
    /// Every occurrence, in request order.
    pub occs: Vec<Occ>,
    /// The distinct values.
    pub cands: Vec<Cand>,
    index: HashMap<String, usize>,
}

/// Step 1: the candidate occurrences of every request.
pub fn candidates(exchanges: &[Exchange<'_>], stats: &mut Stats) -> Found {
    let mut found = Found {
        occs: Vec::new(),
        cands: Vec::new(),
        index: HashMap::new(),
    };
    for (step, ex) in exchanges.iter().enumerate() {
        let mut count = 0;
        // `core::shape`'s parameters first, then the other request headers
        // (`headers.rs`), so the wider reader never displaces one of them.
        let (extra, cut) = ex
            .request
            .headers
            .map_or_else(|| (Vec::new(), false), headers::params);
        stats.limited |= cut;
        let all: Vec<_> = shape::params(&ex.request)
            .into_iter()
            .map(|p| (p, false))
            .chain(extra.into_iter().map(|p| (p, true)))
            .collect();
        // bn-3pn5: how often each name is sent, weak values included.
        let mut counts: HashMap<(Location, String), usize> = HashMap::new();
        for (p, _) in &all {
            *counts.entry(count_key(p.location, &p.name)).or_default() += 1;
        }
        for (p, wide) in all {
            let (prefix, token) = split_scheme(p.location, &p.value);
            if token.is_empty() {
                continue;
            }
            let strength = value::strength(token);
            // A weak value is never explained; only a credential named in
            // `core::shape`'s list is reported anyway.
            if strength == Strength::Weak && (wide || !value::is_credential_name(&p.name)) {
                continue;
            }
            if count == MAX_CANDIDATES_PER_REQUEST {
                stats.limited = true;
                break;
            }
            count += 1;
            let cand = *found.index.entry(token.to_owned()).or_insert_with(|| {
                found.cands.push(Cand {
                    value: token.to_owned(),
                    strength,
                    first_request: step,
                    last_use: step,
                    sources: Vec::new(),
                    unreadable: Vec::new(),
                    encoded: Vec::new(),
                });
                found.cands.len() - 1
            });
            found.cands[cand].last_use = step;
            let path_range = p
                .value_range
                .filter(|r| r.part == Part::Path)
                .and_then(|r| {
                    (ex.request.path.get(r.start..r.end) == Some(token.as_bytes()))
                        .then_some((r.start, r.end))
                });
            let count = counts
                .get(&count_key(p.location, &p.name))
                .copied()
                .unwrap_or(1);
            found.occs.push(Occ {
                step,
                cand,
                location: p.location,
                count,
                name: p.name,
                occurrence: p.occurrence,
                prefix: prefix.to_owned(),
                json_path: p.json_path,
                path_range,
                wide,
            });
        }
    }
    stats.candidates = found.cands.len();
    stats.occurrences = found.occs.len();
    found
}

/// The key parameters of one name are counted under: a header name in
/// any case is one name.
fn count_key(location: Location, name: &str) -> (Location, String) {
    if location == Location::Header {
        (location, name.to_ascii_lowercase())
    } else {
        (location, name.to_owned())
    }
}

/// `("Bearer ", token)` for a header value `<scheme> <token>`; else the
/// whole value.
fn split_scheme(location: Location, value: &str) -> (&str, &str) {
    if location == Location::Header
        && let Some((scheme, token)) = value.split_once(' ')
        && !scheme.is_empty()
        && scheme.len() <= 16
        && scheme.bytes().all(|b| b.is_ascii_alphabetic())
        && !token.contains(' ')
    {
        return (&value[..=scheme.len()], token);
    }
    ("", value)
}

/// Shared state of step 3.
struct Run<'f> {
    found: &'f mut Found,
    patterns: Patterns,
    budget: Budget,
    regex_left: usize,
    sources_left: usize,
    css_checks_left: usize,
}

/// Steps 2 and 3: index the values, then read each response once.
pub fn sources(exchanges: &[Exchange<'_>], found: &mut Found, stats: &mut Stats) {
    let mut patterns = Patterns::new();
    for (i, c) in found.cands.iter().enumerate() {
        if c.strength == Strength::Weak {
            continue;
        }
        for (form, text) in forms(&c.value) {
            patterns.add(text.into_bytes(), Tag { candidate: i, form });
        }
    }
    stats.patterns = patterns.len();
    let mut run = Run {
        found,
        patterns,
        budget: Budget {
            comparisons: MAX_COMPARISONS,
            used: 0,
            spent: false,
        },
        regex_left: MAX_REGEX_RULES,
        sources_left: MAX_SOURCES,
        css_checks_left: MAX_CSS_CHECKS,
    };
    for (step, ex) in exchanges.iter().enumerate() {
        let Some(reply) = ex.response else {
            continue;
        };
        if !run
            .found
            .cands
            .iter()
            .any(|c| c.last_use > step && c.strength != Strength::Weak)
        {
            continue;
        }
        stats.responses_read += 1;
        let view = View::new(reply.headers, reply.body, MAX_BODY);
        read_response(&mut run, step, &view, stats);
    }
    stats.comparisons = run.budget.used;
    stats.limited |= run.budget.spent;
}

/// The forms of a value that are searched for: itself, then each encoding
/// that differs from it.
fn forms(value: &str) -> Vec<(Form, String)> {
    let mut out = vec![(Form::Raw, value.to_owned())];
    let encoded = [
        (Form::UrlEncoded, search::url_encode(value)),
        (
            Form::Base64,
            base64::engine::general_purpose::STANDARD.encode(value),
        ),
        (Form::JsonEscaped, search::json_escape(value)),
    ];
    for (form, text) in encoded {
        if text != value && !out.iter().any(|(_, t)| *t == text) {
            out.push((form, text));
        }
    }
    out
}

const RANK_SET_COOKIE: u8 = 0;
const RANK_HEADER: u8 = 1;
const RANK_JSON: u8 = 2;
const RANK_META: u8 = 3;
const RANK_INPUT: u8 = 4;
/// The rank of a regex rule.
pub const RANK_REGEX: u8 = 5;

/// One structured value of a response that may be a candidate's.
struct Offer {
    value: String,
    from: ExtractFrom,
    expr: String,
    rank: u8,
    name: String,
}

fn read_response(run: &mut Run<'_>, step: usize, view: &View<'_>, stats: &mut Stats) {
    let mut offers = Vec::new();
    set_cookie_offers(view, &mut offers);
    header_offers(view, &mut offers);
    let kind = sniff(view.headers.get(b"content-type"), view.body).kind;
    let parse = matches!(
        kind,
        Kind::Json | Kind::Html | Kind::Xml | Kind::GraphQl { .. }
    );
    if parse && stats.parsed_bytes + view.body.len() as u64 > MAX_PARSED_BYTES {
        stats.limited = true;
    } else if parse {
        stats.parsed_bytes += view.body.len() as u64;
        if matches!(kind, Kind::Json | Kind::GraphQl { .. }) {
            json_offers(view, &mut offers, stats);
        } else {
            html_offers(view, &mut offers);
        }
    }
    for offer in offers {
        stats.lookups += 1;
        let Some(&cand) = run.found.index.get(&offer.value) else {
            continue;
        };
        let c = &run.found.cands[cand];
        if c.strength == Strength::Weak || c.last_use <= step {
            continue;
        }
        let rule = Extract {
            name: String::new(),
            from: offer.from,
            expr: offer.expr,
        };
        // A selector is run over the whole page: bounded in number.
        if rule.from == ExtractFrom::CssSelector {
            if run.css_checks_left == 0 {
                stats.limited = true;
                continue;
            }
            run.css_checks_left -= 1;
        }
        // Checked by reading it back, and against the model's rules.
        if view.extract(&rule).as_deref() != Some(c.value.as_str()) || !valid(&rule) {
            continue;
        }
        add_source(run, cand, step, rule, offer.rank, offer.name, stats);
    }
    search_text(run, step, view, stats);
}

fn add_source(
    run: &mut Run<'_>,
    cand: usize,
    step: usize,
    rule: Extract,
    rank: u8,
    name: String,
    stats: &mut Stats,
) {
    let sources = &mut run.found.cands[cand].sources;
    let here = sources.iter().filter(|s| s.step == step).count();
    if here >= MAX_SOURCES_PER_STEP
        || sources
            .iter()
            .any(|s| s.step == step && s.rule.from == rule.from && s.rule.expr == rule.expr)
    {
        return;
    }
    if run.sources_left == 0 {
        stats.limited = true;
        return;
    }
    run.sources_left -= 1;
    sources.push(Source {
        step,
        rule,
        rank,
        name,
    });
}

/// Whether a rule passes [`Macro::validate`] for its kind.
fn valid(rule: &Extract) -> bool {
    let probe = Macro::new(
        "probe",
        vec![Step {
            state_changing: false,
            compute: None,
            request: StepRequest {
                http_version: None,
                method: "GET".to_owned(),
                url: Template::literal("http://correlate.invalid/"),
                headers: Vec::new(),
                body: None,
            },
            extract: vec![Extract {
                name: "v".to_owned(),
                from: rule.from,
                expr: rule.expr.clone(),
            }],
            substitute: Vec::new(),
        }],
    );
    probe.validate().is_ok()
}

/// The last `Set-Cookie` of each name (what a `set_cookie` rule reads).
fn set_cookie_offers(view: &View<'_>, out: &mut Vec<Offer>) {
    let mut last: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for (n, raw) in view
        .headers
        .get_all(b"set-cookie")
        .take(MAX_SET_COOKIES)
        .enumerate()
    {
        if let Some((name, value)) = extract::set_cookie_pair(raw) {
            last.insert(name, (n, value));
        }
    }
    let mut by_order: Vec<(usize, String, String)> = last
        .into_iter()
        .map(|(name, (n, v))| (n, name, v))
        .collect();
    by_order.sort_by_key(|(n, _, _)| *n);
    for (_, name, value) in by_order {
        out.push(Offer {
            value,
            from: ExtractFrom::SetCookie,
            expr: name.clone(),
            rank: RANK_SET_COOKIE,
            name,
        });
    }
}

/// The first header of each name but `Set-Cookie` (what a `header` rule
/// reads).
fn header_offers(view: &View<'_>, out: &mut Vec<Offer>) {
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for h in view.headers.iter().take(MAX_HEADERS) {
        let lower = h.name().to_ascii_lowercase();
        if lower == b"set-cookie" || seen.contains(&lower) {
            continue;
        }
        seen.push(lower);
        let name = String::from_utf8_lossy(h.name()).into_owned();
        out.push(Offer {
            value: String::from_utf8_lossy(h.value()).trim().to_owned(),
            from: ExtractFrom::Header,
            expr: name.clone(),
            rank: RANK_HEADER,
            name,
        });
    }
}

/// RFC 6901 escaping of one key.
fn pointer_key(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// Every string and number leaf, by pointer, in document order.
fn json_offers(view: &View<'_>, out: &mut Vec<Offer>, stats: &mut Stats) {
    let Some(root) = view.json() else {
        return;
    };
    let mut stack: Vec<(&serde_json::Value, String, String, usize)> =
        vec![(root, String::new(), String::new(), 0)];
    let mut leaves = 0;
    while let Some((v, pointer, key, depth)) = stack.pop() {
        match v {
            serde_json::Value::Object(map) if depth < MAX_JSON_DEPTH => {
                for (k, child) in map.iter().rev() {
                    let p = format!("{pointer}/{}", pointer_key(k));
                    stack.push((child, p, k.clone(), depth + 1));
                }
            }
            serde_json::Value::Array(items) if depth < MAX_JSON_DEPTH => {
                for (i, child) in items.iter().enumerate().rev() {
                    stack.push((child, format!("{pointer}/{i}"), key.clone(), depth + 1));
                }
            }
            serde_json::Value::String(_) | serde_json::Value::Number(_) => {
                if leaves == MAX_JSON_LEAVES {
                    stats.limited = true;
                    return;
                }
                leaves += 1;
                out.push(Offer {
                    value: extract::json_text(v),
                    from: ExtractFrom::JsonPointer,
                    expr: pointer,
                    rank: RANK_JSON,
                    name: key,
                });
            }
            _ => {}
        }
    }
}

/// A name that can be quoted in a CSS attribute selector as is.
fn css_quotable(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| !c.is_control() && c != '"' && c != '\\')
}

/// The first `<input>` and the first `<meta>` of each name (what
/// `input[name="..."]` and `meta[name="..."]` read).
fn html_offers(view: &View<'_>, out: &mut Vec<Offer>) {
    let Some(doc) = view.html() else {
        return;
    };
    for (tag, rank) in [("input", RANK_INPUT), ("meta", RANK_META)] {
        let Ok(selection) = doc.select(&format!("{tag}[name]")) else {
            continue;
        };
        let mut seen: Vec<&str> = Vec::new();
        for item in &selection.items {
            let Some(name) = item.attr("name") else {
                continue;
            };
            if seen.contains(&name) {
                continue;
            }
            seen.push(name);
            if !css_quotable(name) {
                continue;
            }
            out.push(Offer {
                value: extract::selected_value(item),
                from: ExtractFrom::CssSelector,
                expr: format!("{tag}[name=\"{name}\"]"),
                rank,
                name: name.to_owned(),
            });
        }
    }
}

/// Walks the body text and the header values with the pattern index.
fn search_text(run: &mut Run<'_>, step: usize, view: &View<'_>, stats: &mut Stats) {
    if run.patterns.is_empty() {
        return;
    }
    let text = view.text();
    let mut hits: Vec<(Tag, usize, bool)> = Vec::new();
    {
        let cands = &run.found.cands;
        let wanted = |t: Tag| cands[t.candidate].last_use > step;
        let mut walk = |bytes: &[u8], in_body: bool, budget: &mut Budget, stats: &mut Stats| {
            if stats.searched_bytes + bytes.len() as u64 > MAX_SEARCHED_BYTES {
                stats.limited = true;
                return;
            }
            stats.searched_bytes += bytes.len() as u64;
            let bounded = |_: Tag, start: usize, end: usize| {
                let before = start.checked_sub(1).and_then(|i| bytes.get(i));
                !before.is_some_and(u8::is_ascii_alphanumeric)
                    && !bytes.get(end).is_some_and(u8::is_ascii_alphanumeric)
            };
            run.patterns
                .search(bytes, budget, wanted, bounded, |t, pos| {
                    hits.push((t, pos, in_body));
                });
        };
        walk(text.as_bytes(), true, &mut run.budget, stats);
        for h in view.headers.iter().take(MAX_HEADERS) {
            walk(h.value(), false, &mut run.budget, stats);
        }
    }
    for (tag, pos, in_body) in hits {
        let c = &run.found.cands[tag.candidate];
        // A rule reads it here already (a structured one, or a regex).
        if c.sources.iter().any(|s| s.step == step) {
            continue;
        }
        let evidence = match tag.form {
            Form::Raw => {
                if in_body && c.strength == Strength::Text {
                    if run.regex_left == 0 {
                        stats.limited = true;
                    } else {
                        run.regex_left -= 1;
                        stats.regex_rules += 1;
                        if let Some(rule) = regex_rule(view, pos, &c.value) {
                            add_source(
                                run,
                                tag.candidate,
                                step,
                                rule,
                                RANK_REGEX,
                                String::new(),
                                stats,
                            );
                            continue;
                        }
                    }
                }
                None
            }
            Form::UrlEncoded => Some(Encoding::UrlEncoded),
            Form::Base64 => Some(Encoding::Base64),
            Form::JsonEscaped => Some(Encoding::JsonEscaped),
        };
        let c = &mut run.found.cands[tag.candidate];
        match evidence {
            None if c.unreadable.len() < MAX_EVIDENCE && !c.unreadable.contains(&step) => {
                c.unreadable.push(step);
            }
            Some(e) if c.encoded.len() < MAX_EVIDENCE && !c.encoded.contains(&(step, e)) => {
                c.encoded.push((step, e));
            }
            _ => {}
        }
    }
}

/// `[...]` of the value's own characters: ranges for letters and digits,
/// every other byte as `\x{..}`.
fn char_class(value: &str) -> String {
    use std::fmt::Write as _;
    let mut class = String::from("[");
    let b = value.as_bytes();
    if b.iter().any(u8::is_ascii_uppercase) {
        class.push_str("A-Z");
    }
    if b.iter().any(u8::is_ascii_lowercase) {
        class.push_str("a-z");
    }
    if b.iter().any(u8::is_ascii_digit) {
        class.push_str("0-9");
    }
    let mut others: Vec<u8> = b
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_alphanumeric())
        .collect();
    others.sort_unstable();
    others.dedup();
    for c in others {
        let _ = write!(class, "\\x{{{c:02x}}}");
    }
    class.push(']');
    class
}

/// A regex rule reading the value at byte `pos` of the body text, or
/// `None` when no rule built from its context reads exactly it.
fn regex_rule(view: &View<'_>, pos: usize, value: &str) -> Option<Extract> {
    let text = view.text();
    if !text.is_char_boundary(pos) {
        return None;
    }
    let from = text.ceil_char_boundary(pos.saturating_sub(REGEX_CONTEXT));
    let mut prefix = &text[from..pos];
    if let Some(nl) = prefix.rfind(['\n', '\r']) {
        prefix = &prefix[nl + 1..];
    }
    if prefix.len() < MIN_REGEX_CONTEXT {
        return None;
    }
    let class = char_class(value);
    let end = pos + value.len();
    let after = text.get(end..)?;
    let mut tries = vec![format!("{}({class}+)", regex::escape(prefix))];
    let suffix_end = after.floor_char_boundary(REGEX_SUFFIX.min(after.len()));
    let suffix = after[..suffix_end]
        .split(['\n', '\r'])
        .next()
        .unwrap_or_default();
    if !suffix.is_empty() {
        tries.push(format!(
            "{}({class}+?){}",
            regex::escape(prefix),
            regex::escape(suffix)
        ));
    }
    tries.into_iter().find_map(|expr| {
        let re = extract::compile(&expr)?;
        let rule = Extract {
            name: String::new(),
            from: ExtractFrom::Regex,
            expr,
        };
        (extract::regex_value(&re, text).as_deref() == Some(value) && valid(&rule)).then_some(rule)
    })
}
