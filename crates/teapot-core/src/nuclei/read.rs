//! From the YAML of a template to its [`Template`], noting every reason on the
//! way; the first in the order of [`Why`] is kept.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::expr::{self, Bad};
use super::pattern::{self, No};
use super::place::{self, At, Breaks, Goes, Piece, Places};
use super::{
    Attack, Block, Expr, Extractor, Form, Info, Judged, MAX_COST, MAX_ID, MAX_NAME, MAX_TAG,
    MAX_TAGS, Matcher, Payloads, Reason, Redirects, Request, Severity, Source, Step, Template,
    Test, Text, Why,
};
use crate::redact::cut_for_message;

type Object = Map<String, Value>;

/// The variables that the target gives.
pub(super) const TARGET: &[&str] = &[
    "BaseURL", "RootURL", "Hostname", "Host", "Port", "Path", "Query", "File", "Scheme", "Input",
    "FQDN", "RDN", "DN", "TLD", "SD", "ip",
];

const PROTOCOLS: &[&str] = &[
    "dns",
    "file",
    "network",
    "tcp",
    "headless",
    "ssl",
    "websocket",
    "whois",
    "code",
    "javascript",
    "workflows",
];

/// Reads a template from the `root` of its file.
pub(super) fn template(root: &Value, bytes: &[u8]) -> Judged {
    let mut reader = Reader {
        budget: MAX_COST,
        ..Reader::default()
    };
    let Some(root) = root.as_object() else {
        return Judged {
            info: None,
            template: Err(Reason::new(Why::Malformed, "it is not a mapping")),
            cost: 0,
        };
    };
    let info = reader.info(root);
    if bytes
        .windows(INCLUDE.len())
        .any(|at| at.eq_ignore_ascii_case(INCLUDE))
    {
        reader.no(Why::Construct, "`# !include:` of another file");
    }
    let template = reader.root(root);
    Judged {
        info,
        template: reader.first.map_or(Ok(template), Err),
        cost: MAX_COST - reader.budget,
    }
}

const INCLUDE: &[u8] = b"# !include:";

#[derive(Default)]
struct Reader {
    first: Option<Reason>,
    /// The template's own variables, payloads and extracted values.
    names: HashSet<String>,
    /// What they are, to see where requests go.
    places: Places,
    oob: bool,
    /// What is left of [`MAX_COST`].
    budget: u64,
}

/// A text, if there is one.
fn text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// A piece of the template for a reason.
fn quote(text: &str) -> String {
    cut_for_message(text, 100)
}

/// What Nuclei makes of every answer, for `part`. A header or cookie of any name is
/// one too, so those that servers usually send are here as well: another word is
/// more likely a mistake, and then it would never match.
const PARTS: &[&str] = &[
    "accept_ranges",
    "access_control_allow_origin",
    "all",
    "all_headers",
    "body",
    "cache_control",
    "content_disposition",
    "content_encoding",
    "content_language",
    "content_length",
    "content_location",
    "content_security_policy",
    "content_type",
    "etag",
    "header",
    "host",
    "interactsh_ip",
    "interactsh_protocol",
    "interactsh_request",
    "interactsh_response",
    "last_modified",
    "link",
    "location",
    "refresh",
    "request",
    "response",
    "server",
    "set_cookie",
    "status_code",
    "strict_transport_security",
    "vary",
    "via",
    "www_authenticate",
];

impl Reader {
    fn no(&mut self, why: Why, detail: &str) {
        if self.first.as_ref().is_none_or(|first| why < first.why) {
            self.first = Some(Reason::new(why, detail));
        }
    }

    fn info(&mut self, root: &Object) -> Option<Info> {
        let info = root.get("info").and_then(Value::as_object);
        let id = text(root.get("id")).unwrap_or_default();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
        let edge = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_alphanumeric());
        let taken = id.len() <= MAX_ID
            && id.bytes().all(word)
            && edge(id.bytes().next())
            && edge(id.bytes().last());
        let Some(info) = info.filter(|_| taken) else {
            self.no(Why::Malformed, "no `info`, or no `id` that can be one");
            return None;
        };
        let name = cut_for_message(self.one("name", info).unwrap_or_default(), MAX_NAME);
        let severity = match self.one("severity", info).map(Severity::named) {
            None => Severity::Unknown,
            Some(Some(severity)) => severity,
            Some(None) => {
                self.wrong("severity", "one that teapot knows");
                return None;
            }
        };
        let tags: Vec<&str> = match info.get("tags") {
            Some(Value::String(tags)) => tags.split(',').collect(),
            Some(tags) => self.strings("tags", tags),
            None => Vec::new(),
        };
        // Who it is decides what the filters do with it, so it is not given in part.
        if self.first.is_some() {
            return None;
        }
        let tags = tags.iter().map(|tag| tag.trim().to_lowercase());
        let tags = tags.filter(|tag| !tag.is_empty() && tag.len() <= MAX_TAG);
        Some(Info {
            id: id.to_owned(),
            name,
            severity,
            tags: tags.take(MAX_TAGS).collect(),
        })
    }

    fn root(&mut self, root: &Object) -> Template {
        let mut blocks = Vec::new();
        for (key, value) in root {
            match key.as_str() {
                "id" | "info" | "variables" | "flow" => {}
                "http" | "requests" => blocks.extend(self.list(key, value)),
                "self-contained" => {
                    if self.flag(key, value) {
                        self.no(Why::SelfContained, "`self-contained`");
                    }
                }
                other if PROTOCOLS.contains(&other) => {
                    self.no(Why::OtherProtocol, &format!("`{other}`"));
                }
                other => self.no(Why::Construct, &format!("the key `{}`", quote(other))),
            }
        }
        if blocks.is_empty() && self.first.is_none() {
            self.no(Why::Malformed, "no `http` requests");
        }
        // Names first: a request may use what a later one is declared to find.
        let variables = root.get("variables").and_then(Value::as_object);
        for (name, value) in variables.into_iter().flatten() {
            self.names.insert(name.clone());
            if let Some(value) = value.as_str() {
                self.places.give(name, value);
            }
        }
        for block in &blocks {
            let payloads = block.get("payloads").and_then(Value::as_object);
            for (name, values) in payloads.into_iter().flatten() {
                self.names.insert(name.clone());
                match values {
                    Value::String(lines) if lines.contains('\n') => {
                        for line in payload_lines(lines) {
                            self.places.give(name, line);
                        }
                    }
                    Value::Array(values) => {
                        for value in values.iter().filter_map(Value::as_str) {
                            self.places.give(name, value);
                        }
                    }
                    // A file.
                    _ => self.places.later(name),
                }
            }
            let extractors = block.get("extractors").and_then(Value::as_array);
            let found = extractors.into_iter().flatten();
            for name in found.filter_map(|one| text(one.get("name"))) {
                self.names.insert(name.to_owned());
                self.places.later(name);
            }
        }
        let variables = self.texts("variables", root.get("variables"));
        let blocks: Vec<Block> = blocks.iter().map(|block| self.block(block)).collect();
        let flow = self.one("flow", root).and_then(|flow| {
            let read = expr::flow(flow, blocks.len());
            if read.is_none() {
                self.no(Why::FlowScript, "more than `http(N)`, `&&`, `||` and `!`");
            }
            read
        });
        Template {
            variables,
            blocks,
            flow,
            oob: self.oob,
        }
    }

    // ---- Values ------------------------------------------------------------

    fn wrong(&mut self, key: &str, wanted: &str) {
        self.no(Why::Malformed, &format!("`{}` is not {wanted}", quote(key)));
    }

    /// The text of a key. One without a value is not set; a list or a mapping is wrong.
    fn one<'v>(&mut self, key: &str, map: &'v Object) -> Option<&'v str> {
        let value = map.get(key)?;
        if !value.is_string() {
            self.wrong(key, "a text");
        }
        text(Some(value))
    }

    fn list<'v>(&mut self, key: &str, value: &'v Value) -> Vec<&'v Value> {
        match value {
            Value::Array(items) => items.iter().collect(),
            Value::String(text) if text.is_empty() => Vec::new(),
            _ => {
                self.wrong(key, "a list");
                Vec::new()
            }
        }
    }

    fn strings<'v>(&mut self, key: &str, value: &'v Value) -> Vec<&'v str> {
        let items = self.list(key, value);
        let texts: Vec<&str> = items.iter().filter_map(|item| item.as_str()).collect();
        if texts.len() < items.len() {
            self.wrong(key, "a list of texts");
        }
        texts
    }

    fn flag(&mut self, key: &str, value: &Value) -> bool {
        match value.as_str().map(str::to_ascii_lowercase).as_deref() {
            Some("true" | "yes" | "on") => true,
            // A key without a value is not set.
            Some("false" | "no" | "off" | "") => false,
            _ => {
                self.wrong(key, "true or false");
                false
            }
        }
    }

    fn number<T: std::str::FromStr>(&mut self, key: &str, value: &Value) -> Option<T> {
        let number = value.as_str().and_then(|text| text.trim().parse().ok());
        if number.is_none() {
            self.wrong(key, "a number teapot takes");
        }
        number
    }

    fn numbers<T: std::str::FromStr>(&mut self, key: &str, value: &Value) -> Vec<T> {
        let items = self.list(key, value);
        let numbers = items.iter().filter_map(|item| self.number(key, item));
        numbers.collect()
    }

    /// `and`, or not.
    fn all(&mut self, key: &str, value: &Value) -> bool {
        match value.as_str().map(str::to_ascii_lowercase).as_deref() {
            Some("and") => true,
            Some("or") => false,
            _ => {
                self.wrong(key, "`and` or `or`");
                false
            }
        }
    }

    /// A mapping of texts, if there is one.
    fn texts(&mut self, key: &str, value: Option<&Value>) -> Vec<(String, Text)> {
        let map = match value {
            Some(Value::Object(map)) => map,
            Some(Value::String(none)) if none.is_empty() => return Vec::new(),
            Some(_) => {
                self.wrong(key, "a mapping");
                return Vec::new();
            }
            None => return Vec::new(),
        };
        let mut texts = Vec::new();
        for (name, value) in map {
            if let Some(value) = value.as_str() {
                texts.push((name.clone(), self.fill(value)));
            } else {
                self.wrong(name, "a text");
            }
        }
        texts
    }

    // ---- Expressions ---------------------------------------------------------

    fn bad(&mut self, bad: &Bad, whole: &str) {
        match bad {
            Bad::Function(name) => {
                self.no(Why::Function, &format!("the function `{}`", quote(name)));
            }
            Bad::Syntax(why) => self.no(Why::Expression, &format!("{why}: `{}`", quote(whole))),
        }
    }

    /// A text that is sent or compared, with its placeholders.
    fn fill(&mut self, text: &str) -> Text {
        match Text::parse(text) {
            Ok(text) => {
                text.names(&mut |name| self.value(name));
                text.patterns(&mut |pattern| self.pattern(pattern));
                text
            }
            Err(bad) => {
                self.bad(&bad, text);
                Text::default()
            }
        }
    }

    /// A name that has to have a value before a request is sent.
    fn value(&mut self, name: &str) {
        if name.starts_with("interactsh") {
            self.oob = true;
            return;
        }
        let numbered = name.trim_end_matches(|c: char| c.is_ascii_digit());
        let numbered = numbered.strip_suffix('_').unwrap_or(numbered);
        let known = |name: &str| self.names.contains(name) || TARGET.contains(&name);
        if !(known(name) || known(numbered) || numbered == "randstr") {
            self.no(
                Why::MissingValue,
                &format!("nothing defines `{}`", quote(name)),
            );
        }
    }

    /// An expression about an answer: a name in it can be any header or cookie,
    /// which may be missing there.
    fn dsl(&mut self, text: &str) -> Option<Expr> {
        let expr = match expr::parse(text) {
            Ok(expr) => expr,
            Err(bad) => {
                self.bad(&bad, text);
                return None;
            }
        };
        expr.names(&mut |name| {
            if name == "duration" || name.starts_with("duration_") {
                self.no(Why::Timing, "a matcher on `duration`");
            }
            self.oob |= name.starts_with("interactsh");
        });
        expr.patterns(&mut |pattern| self.pattern(pattern));
        Some(expr)
    }

    fn dsls(&mut self, key: &str, value: &Value) -> Vec<Expr> {
        let texts = self.strings(key, value);
        texts.iter().filter_map(|text| self.dsl(text)).collect()
    }

    /// Compiles a pattern to see that teapot can, and drops it. Once they were too
    /// much, the others are not looked at.
    fn pattern(&mut self, pattern: &Text) {
        if self.budget == 0 {
            return;
        }
        let sample = pattern.sample("x");
        match pattern::compiles(&sample, &mut self.budget) {
            Ok(()) => {}
            Err(No::TooDear) => {
                self.no(
                    Why::TooLarge,
                    "its patterns together take too long to compile",
                );
            }
            Err(No::TooLarge) => {
                self.no(
                    Why::Pattern,
                    &format!("over 1 MiB compiled: `{}`", quote(&sample)),
                );
            }
            Err(No::Syntax) => {
                self.no(
                    Why::Pattern,
                    &format!("not a pattern here: `{}`", quote(&sample)),
                );
            }
        }
    }

    fn patterns(&mut self, key: &str, value: &Value) -> Vec<Text> {
        let mut patterns = Vec::new();
        for text in self.strings(key, value) {
            let pattern = self.fill(text);
            self.pattern(&pattern);
            patterns.push(pattern);
        }
        patterns
    }

    // ---- Requests ------------------------------------------------------------

    fn block(&mut self, value: &Value) -> Block {
        let mut block = Block {
            requests: Vec::new(),
            headers: Vec::new(),
            body: None,
            payloads: Vec::new(),
            attack: None,
            matchers: Vec::new(),
            all_matchers: false,
            extractors: Vec::new(),
            redirects: Redirects::None,
            max_redirects: None,
            max_size: None,
            stop_at_first_match: false,
            cookies: true,
        };
        let Some(map) = value.as_object() else {
            self.wrong("http", "a list of mappings");
            return block;
        };
        let (mut same_host, mut every) = (false, false);
        for (key, value) in map {
            match key.as_str() {
                // Read below, together.
                "path" | "method" | "headers" | "body" => {}
                // For people.
                "id" | "name" => {
                    self.one(key, map);
                }
                "raw" => {
                    for raw in self.strings(key, value) {
                        block.requests.extend(self.raw(raw));
                    }
                }
                "payloads" => block.payloads = self.payloads(value),
                "attack" => block.attack = self.attack(value),
                "matchers" => {
                    for matcher in self.list(key, value) {
                        block.matchers.extend(self.matcher(matcher));
                    }
                }
                "extractors" => {
                    for extractor in self.list(key, value) {
                        block.extractors.extend(self.extractor(extractor));
                    }
                }
                "matchers-condition" => block.all_matchers = self.all(key, value),
                "redirects" => every = self.flag(key, value),
                "host-redirects" => same_host = self.flag(key, value),
                "max-redirects" => block.max_redirects = self.number(key, value),
                "max-size" => block.max_size = self.number(key, value),
                "stop-at-first-match" => block.stop_at_first_match = self.flag(key, value),
                "disable-cookie" => block.cookies = !self.flag(key, value),
                // Neither value does anything in Nuclei 464f8b0. The first two are
                // deprecated and nothing reads them (`CookieReuse` and `ReqCondition` in
                // pkg/protocols/http/http.go): cookies are kept unless `disable-cookie`,
                // and `NeedsRequestCondition` sees from the names whether earlier
                // answers are. The third is of `unsafe` requests (`ForceReadAllBody` in
                // request.go), which teapot does not take.
                "cookie-reuse" | "req-condition" | "read-all" => {
                    self.flag(key, value);
                }
                // How fast, which teapot's own limits say.
                "threads" => {
                    self.number::<u32>(key, value);
                }
                "unsafe" => {
                    if self.flag(key, value) {
                        self.no(Why::Unsafe, "`unsafe`");
                    }
                }
                "self-contained" => {
                    if self.flag(key, value) {
                        self.no(Why::SelfContained, "`self-contained`");
                    }
                }
                other => self.no(
                    Why::Construct,
                    &format!("the request key `{}`", quote(other)),
                ),
            }
        }
        // As with Nuclei (validate.go).
        if same_host && every {
            self.no(Why::Malformed, "`redirects` and `host-redirects` together");
        }
        block.redirects = match (same_host, every) {
            (true, _) => Redirects::SameHost,
            (false, true) => Redirects::All,
            (false, false) => Redirects::None,
        };
        block.headers = self.texts("headers", map.get("headers"));
        block.body = self.one("body", map).map(|body| self.fill(body));
        block.requests.extend(self.paths(map));
        if block.requests.is_empty() {
            self.no(Why::Malformed, "a request without `path` or `raw`");
        }
        block
    }

    /// Unless `text` leads to the target; `what` names it for the reason.
    fn on_target(&mut self, text: &[Piece<'_>], start: At, what: &str) {
        match self.places.goes(text, start) {
            Goes::Target => {}
            Goes::Elsewhere => self.no(Why::OtherHost, what),
            Goes::Unknown => {
                self.no(Why::OtherHost, &format!("only a run can tell: {what}"));
            }
        }
    }

    /// Unless `text` is one line whatever the template fills in, as each of a head is.
    fn one_line(&mut self, text: &[Piece<'_>], what: &str) {
        match self.places.breaks(text) {
            Breaks::No => {}
            Breaks::Yes => {
                self.no(
                    Why::Unsafe,
                    &format!("a line break or control character in {what}"),
                );
            }
            Breaks::Maybe => {
                let detail = format!("only a run can tell if a line break is in {what}");
                self.no(Why::Unsafe, &detail);
            }
        }
    }

    fn paths(&mut self, map: &Object) -> Vec<Request> {
        let headers = map.get("headers").and_then(Value::as_object);
        for (name, value) in headers.into_iter().flatten() {
            // `Host:other.example#` would be another header than it looks like.
            let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
            if name.is_empty() || !name.bytes().all(token) {
                self.no(Why::Unsafe, &format!("the header name `{}`", quote(name)));
            }
            if let Some(Ok(value)) = value.as_str().map(Text::parse) {
                let what = format!("the header `{}`", quote(name));
                self.one_line(&place::pieces(&value), &what);
            }
            if name.trim().eq_ignore_ascii_case("host") {
                // One that cannot be read has its reason already.
                let value = value.as_str().and_then(|value| Text::parse(value).ok());
                let value = value.unwrap_or_default();
                let what = "a `Host` header that is not the target's";
                self.on_target(&place::pieces(&value), At::Host, what);
            }
        }
        let method = self.one("method", map).unwrap_or("GET");
        let method = method.to_ascii_uppercase();
        if !method.bytes().all(|b| b.is_ascii_uppercase()) {
            self.wrong("method", "a method");
        }
        let Some(paths) = map.get("path") else {
            return Vec::new();
        };
        let mut requests = Vec::new();
        for path in self.strings("path", paths) {
            let url = self.fill(path);
            // One that cannot be read has its reason already.
            if url != Text::default() || path.is_empty() {
                let what = format!("the path `{}`", quote(path));
                self.on_target(&place::pieces(&url), At::Url, &what);
                self.one_line(&place::pieces(&url), &what);
            }
            requests.push(Request {
                method: method.clone(),
                form: Form::Path(url),
            });
        }
        requests
    }

    fn raw(&mut self, raw: &str) -> Option<Request> {
        for line in raw.lines() {
            match line.split([':', ' ']).next().unwrap_or_default() {
                "@timeout" => self.no(Why::Timing, "`@timeout`"),
                // Whatever it names: teapot has no request that goes to one place and
                // names another.
                "@Host" => self.no(Why::OtherHost, "`@Host`"),
                other @ ("@once" | "@tls-sni") => {
                    self.no(Why::Construct, &format!("`{other}`"));
                }
                _ => {}
            }
        }
        let text = self.fill(raw);
        let head = place::head(&text);
        for line in &head {
            self.one_line(line, &format!("`{}`", quote(&place::shown(line))));
        }
        let mut lines = head.iter();
        let words = place::words(lines.next().map_or(&[], Vec::as_slice));
        let [method, target, ..] = &words[..] else {
            self.no(Why::Malformed, "a `raw` request without a request line");
            return None;
        };
        if self.places.goes(method, At::Method) != Goes::Target {
            let detail = format!("the method `{}`", quote(&place::shown(method)));
            self.no(Why::Unsafe, &detail);
        }
        let shown = quote(&place::shown(target));
        let relative = matches!(target.first(), Some(Piece::Plain(text)) if !text.contains("://"));
        if relative && self.places.goes(target, At::Target) == Goes::Elsewhere {
            self.no(Why::Unsafe, "a request line without a path");
        } else {
            self.on_target(target, At::Target, &format!("the request for `{shown}`"));
        }
        for line in lines {
            let Some((name, value)) = place::header(line) else {
                // It could become `Host`, or a line of another kind.
                if line.iter().any(|piece| matches!(piece, Piece::Filled(_))) {
                    let detail = format!("a filled header name: `{}`", quote(&place::shown(line)));
                    self.no(Why::Unsafe, &detail);
                }
                continue;
            };
            if name.eq_ignore_ascii_case("host") {
                let what = format!("`Host: {}`", quote(&place::shown(&value)));
                self.on_target(&value, At::Host, &what);
            }
        }
        let method = place::shown(method).to_ascii_uppercase();
        Some(Request {
            method,
            form: Form::Raw(text),
        })
    }

    fn payloads(&mut self, value: &Value) -> Vec<(String, Payloads)> {
        let Some(map) = value.as_object() else {
            self.wrong("payloads", "a mapping");
            return Vec::new();
        };
        let mut payloads = Vec::new();
        for (name, value) in map {
            let values = match value {
                Value::String(path) if !path.contains('\n') => {
                    let names = path.split('/');
                    let plain = |name: &str| !matches!(name, "" | "." | "..");
                    if path.contains('\0') || !names.clone().all(plain) {
                        self.no(
                            Why::PayloadFile,
                            &format!("outside the directory: `{}`", quote(path)),
                        );
                    }
                    Payloads::File(path.clone())
                }
                Value::String(lines) => {
                    Payloads::List(payload_lines(lines).map(|line| self.fill(line)).collect())
                }
                list => {
                    let values = self.strings(name, list);
                    Payloads::List(values.iter().map(|value| self.fill(value)).collect())
                }
            };
            payloads.push((name.clone(), values));
        }
        payloads
    }

    fn attack(&mut self, value: &Value) -> Option<Attack> {
        match value.as_str().map(str::to_ascii_lowercase).as_deref() {
            Some("batteringram") => Some(Attack::BatteringRam),
            Some("pitchfork") => Some(Attack::Pitchfork),
            Some("clusterbomb") => Some(Attack::ClusterBomb),
            _ => {
                self.wrong("attack", "one of the three");
                None
            }
        }
    }

    // ---- Matchers and extractors -----------------------------------------------

    /// `part`; without it the body.
    fn part(&mut self, map: &Object) -> String {
        let part = self.one("part", map).unwrap_or("body");
        // `body_2` is of the second request, `http_1_body` of the first block.
        let digits = |c: char| c.is_ascii_digit();
        let number = |text: &str| !text.is_empty() && text.chars().all(digits);
        let one = match part.strip_prefix("http_").and_then(|p| p.split_once('_')) {
            Some((block, one)) if number(block) => one,
            _ => part,
        };
        let one = match one.rsplit_once('_') {
            Some((one, request)) if number(request) => one,
            _ => one,
        };
        if one == "duration" {
            self.no(Why::Timing, "the part `duration`");
        } else if !(PARTS.contains(&one) || one.starts_with("x_") || self.names.contains(part)) {
            self.no(Why::Construct, &format!("the part `{}`", quote(part)));
        }
        self.oob |= part.starts_with("interactsh");
        part.to_owned()
    }

    fn matcher(&mut self, value: &Value) -> Option<Matcher> {
        let Some(map) = value.as_object() else {
            self.wrong("matchers", "a list of mappings");
            return None;
        };
        let kind = self.one("type", map).unwrap_or_default();
        let values = match kind {
            "status" | "size" | "regex" | "binary" | "dsl" => kind,
            "word" => "words",
            "xpath" => {
                self.no(Why::Query, "an `xpath` matcher");
                return None;
            }
            other => {
                self.no(
                    Why::Construct,
                    &format!("the matcher type `{}`", quote(other)),
                );
                return None;
            }
        };
        let empty = Value::String(String::new());
        let given = map.get(values).unwrap_or(&empty);
        let test = match kind {
            "status" => Test::Status(self.numbers(values, given)),
            "size" => Test::Size(self.numbers(values, given)),
            "word" => {
                let words = self.strings(values, given);
                Test::Word(words.iter().map(|word| self.fill(word)).collect())
            }
            "regex" => Test::Regex(self.patterns(values, given)),
            "binary" => Test::Binary(self.binary(given)),
            _ => Test::Dsl(self.dsls(values, given)),
        };
        if self.list(values, given).is_empty() {
            self.no(Why::Malformed, &format!("a matcher without `{values}`"));
        }
        let mut matcher = Matcher {
            test,
            part: self.part(map),
            all: false,
            negative: false,
            internal: false,
            any_case: false,
            name: self.one("name", map).map(str::to_owned),
        };
        for (key, value) in map {
            match key.as_str() {
                "type" | "part" | "name" => {}
                "condition" => matcher.all = self.all(key, value),
                "negative" => matcher.negative = self.flag(key, value),
                "internal" => matcher.internal = self.flag(key, value),
                "case-insensitive" => matcher.any_case = self.flag(key, value),
                "encoding" if value.as_str() == Some("hex") && kind == "word" => {
                    self.no(Why::Construct, "words in `encoding: hex`");
                }
                key if key == values => {}
                other => self.no(
                    Why::Construct,
                    &format!("the matcher key `{}`", quote(other)),
                ),
            }
        }
        Some(matcher)
    }

    fn binary(&mut self, value: &Value) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        for text in self.strings("binary", value) {
            let digits: String = text.split_whitespace().collect();
            match crate::codec_text::hex::decode(&digits, digits.len()) {
                Ok(bytes) => all.push(bytes),
                Err(_) => self.wrong("binary", "hexadecimal"),
            }
        }
        all
    }

    fn extractor(&mut self, value: &Value) -> Option<Extractor> {
        let Some(map) = value.as_object() else {
            self.wrong("extractors", "a list of mappings");
            return None;
        };
        let kind = self.one("type", map).unwrap_or_default();
        let empty = Value::String(String::new());
        let given = map.get(kind).unwrap_or(&empty);
        let from = match kind {
            "regex" => Source::Regex {
                patterns: self.patterns(kind, given),
                group: map
                    .get("group")
                    .and_then(|group| self.number("group", group))
                    .unwrap_or_default(),
            },
            "kval" => {
                let names = self.strings(kind, given);
                Source::Kval(names.into_iter().map(str::to_owned).collect())
            }
            "json" => {
                let mut paths = Vec::new();
                for filter in self.strings(kind, given) {
                    match json_path(filter) {
                        Some(path) => paths.push(path),
                        None => self.no(Why::Query, &format!("the jq filter `{}`", quote(filter))),
                    }
                }
                Source::Json(paths)
            }
            "dsl" => Source::Dsl(self.dsls(kind, given)),
            "xpath" => {
                self.no(Why::Query, "an `xpath` extractor");
                return None;
            }
            other => {
                self.no(
                    Why::Construct,
                    &format!("the extractor type `{}`", quote(other)),
                );
                return None;
            }
        };
        if self.list(kind, given).is_empty() {
            self.no(Why::Malformed, &format!("an extractor without `{kind}`"));
        }
        let mut extractor = Extractor {
            from,
            part: self.part(map),
            name: self.one("name", map).map(str::to_owned),
            internal: false,
            any_case: false,
        };
        for (key, value) in map {
            match key.as_str() {
                "type" | "part" | "name" => {}
                // Of patterns only; others have it too, for nothing.
                "group" => {
                    self.number::<usize>(key, value);
                }
                "internal" => extractor.internal = self.flag(key, value),
                "case-insensitive" => extractor.any_case = self.flag(key, value),
                key if key == kind => {}
                other => self.no(
                    Why::Construct,
                    &format!("the extractor key `{}`", quote(other)),
                ),
            }
        }
        Some(extractor)
    }
}

/// The values of a payload that is written as lines.
fn payload_lines(lines: &str) -> impl Iterator<Item = &str> {
    lines.lines().filter(|line| !line.is_empty())
}

/// A jq filter that is only a path: `.data[0].id`, `.[]."a-b"`.
fn json_path(filter: &str) -> Option<Vec<Step>> {
    let mut rest = filter.trim().strip_prefix('.')?;
    let mut steps = Vec::new();
    // `.` alone is the whole body, and a name can follow the first dot at once.
    let mut dot = true;
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix('[') {
            let (index, after) = inner.split_once(']')?;
            let quoted = index.strip_prefix('"').and_then(|i| i.strip_suffix('"'));
            steps.push(match (index, quoted) {
                ("", _) => Step::Each,
                (_, Some(key)) if !key.contains(['"', '\\']) => Step::Key(key.to_owned()),
                _ => Step::At(index.parse().ok()?),
            });
            rest = after;
        } else if dot {
            let (key, after) = if let Some(inner) = rest.strip_prefix('"') {
                inner.split_once('"')?
            } else {
                let name = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
                rest.split_at(rest.find(|c| !name(c)).unwrap_or(rest.len()))
            };
            if key.is_empty() || key.contains('\\') {
                return None;
            }
            steps.push(Step::Key(key.to_owned()));
            rest = after;
        } else {
            return None;
        }
        rest = rest.strip_prefix('?').unwrap_or(rest);
        dot = false;
        if let Some(after) = rest.strip_prefix('.') {
            if after.is_empty() {
                return None;
            }
            rest = after;
            dot = true;
        }
    }
    Some(steps)
}
