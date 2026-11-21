//! URL candidates in JavaScript text.
//!
//! A single left-to-right pass (see the module doc of `discover` for why it
//! is linear). It knows just enough JavaScript to not be fooled: quoted
//! strings, template literals (with `${...}` nesting), `//` and `/* */`
//! comments, and regular-expression literals (a `/` after an operator or
//! keyword, so `/["'&<>]/g` in a minified escape function does not open a
//! string). Strings that are classified as URLs or rooted paths are
//! returned; so are bare relative paths in the places that name a request:
//! `fetch(`, `axios.get(`, `$.ajax(`, `.open("GET", ...)` and router
//! `path:` entries.
//!
//! What it cannot see: URLs built at run time (`"/api/" + name`: only the
//! literal part is found, as a candidate), strings produced by decoding or
//! concatenation of pieces, and anything after the 8 MiB cap.

use memchr::{memchr, memmem};
use url::Url;

use super::classify::{Class, Ctx, classify};
use super::{At, Discovery, DocKind, MAX_FOUND, MAX_LITERAL, MAX_TEXT_BYTES, Sink, Via, capped};

/// Longest regex literal the lexer will guess at (bytes).
const MAX_REGEX: usize = 4096;
/// Most `${` templates open at once; deeper ones are read as code.
const MAX_TEMPLATE_NESTING: usize = 32;
/// Receivers whose `.get(`, `.post(` ... take a URL first.
const RECEIVERS: &[&str] = &[
    "axios",
    "$",
    "jQuery",
    "jquery",
    "http",
    "$http",
    "api",
    "client",
    "ky",
    "request",
    "got",
    "superagent",
    "instance",
    "fetcher",
];
const METHODS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "request", "getJSON", "ajax",
    "load",
];
const HTTP_VERBS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
/// Words after which a `/` starts a regex literal, not a division.
const REGEX_KEYWORDS: &[&str] = &[
    "return", "typeof", "case", "void", "delete", "throw", "in", "of", "else", "do", "new",
    "yield", "await",
];

/// Candidate URLs in a script. `base` is the script's own URL.
///
/// Reads at most [`MAX_TEXT_BYTES`]; returns at most [`MAX_FOUND`] URLs.
#[must_use]
pub fn from_script(base: &Url, text: &str) -> Discovery {
    let (text, cut) = capped(text, MAX_TEXT_BYTES);
    let mut sink = Sink::new(base, DocKind::Script, MAX_FOUND);
    scan(&mut sink, text, true, None);
    sink.out.truncated |= cut;
    sink.finish()
}

/// Scan `text` into `sink`. `content` is the source map `sourcesContent`
/// index when the text is one of those (offsets are then reported as keys,
/// and `./x` module specifiers, which are source imports, are not taken).
pub fn scan(sink: &mut Sink<'_>, text: &str, relative: bool, content: Option<usize>) {
    let mut lx = Lexer {
        text,
        b: text.as_bytes(),
        i: 0,
        brace: 0,
        tmpl: Vec::new(),
        regex_budget: text.len().saturating_mul(16).saturating_add(65_536),
        relative,
        content,
    };
    lx.run(sink);
    if sink.full() && lx.i < text.len() {
        // Stopped at the URL cap with text left unread.
        sink.out.truncated = true;
    }
}

struct Lexer<'a> {
    text: &'a str,
    b: &'a [u8],
    i: usize,
    brace: usize,
    /// Brace depth of each open `${`.
    tmpl: Vec<usize>,
    regex_budget: usize,
    relative: bool,
    content: Option<usize>,
}

impl Lexer<'_> {
    fn run(&mut self, sink: &mut Sink<'_>) {
        let n = self.b.len();
        while self.i < n && !sink.full() {
            match self.b[self.i] {
                q @ (b'"' | b'\'') => self.string(sink, q),
                b'`' => {
                    let open = self.i;
                    self.i = self.template_text(sink, open + 1, Some(open));
                }
                b'/' => self.slash(),
                b'{' => {
                    self.brace += 1;
                    self.i += 1;
                }
                b'}' => {
                    if self.tmpl.last() == Some(&self.brace) {
                        self.tmpl.pop();
                        self.brace -= 1;
                        self.i = self.template_text(sink, self.i + 1, None);
                    } else {
                        self.brace = self.brace.saturating_sub(1);
                        self.i += 1;
                    }
                }
                _ => self.i += 1,
            }
        }
    }

    fn at(&self, offset: usize) -> At {
        self.content.map_or(At::Offset(offset), |idx| {
            At::Key(format!("sourcesContent[{idx}]@{offset}"))
        })
    }

    /// Record `raw` (a literal's text between its delimiters).
    fn emit(&self, sink: &mut Sink<'_>, raw: &str, offset: usize, quote_at: usize, prefix: bool) {
        if raw.len() > MAX_LITERAL * 2 {
            return;
        }
        let value = unescape(raw);
        let ctx = ctx_before(self.b, quote_at);
        let Some(Class { templated }) = classify(&value, ctx, self.relative) else {
            return;
        };
        let via = match ctx {
            Ctx::Call => Via::CallArg,
            Ctx::Route => Via::RoutePath,
            Ctx::None if prefix => Via::TemplatePrefix,
            Ctx::None => Via::Literal,
        };
        sink.push(&value, via, self.at(offset), templated);
    }

    /// A `"` or `'` string at `self.i`. One that is not closed before the
    /// end of its line is skipped to that line end.
    fn string(&mut self, sink: &mut Sink<'_>, quote: u8) {
        let open = self.i;
        let start = open + 1;
        let n = self.b.len();
        let mut j = start;
        loop {
            if j >= n {
                self.i = n;
                return;
            }
            match self.b[j] {
                b'\\' => j += 2,
                c if c == quote => break,
                b'\n' => {
                    self.i = j;
                    return;
                }
                _ => j += 1,
            }
        }
        self.emit(sink, &self.text[start..j], start, open, false);
        self.i = j + 1;
    }

    /// Template text from `start` up to the closing backtick or the next
    /// `${`. `open` is the opening backtick when this is the start of the
    /// literal (the static prefix is a candidate); it is `None` when text
    /// resumes after an expression. Returns where code resumes.
    fn template_text(&mut self, sink: &mut Sink<'_>, start: usize, open: Option<usize>) -> usize {
        let n = self.b.len();
        let mut j = start;
        while j < n {
            match self.b[j] {
                b'\\' => j += 2,
                b'`' => {
                    if let Some(o) = open {
                        self.emit(sink, &self.text[start..j.min(n)], start, o, false);
                    }
                    return j + 1;
                }
                b'$' if self.b.get(j + 1) == Some(&b'{') => {
                    if let Some(o) = open {
                        self.emit(sink, &self.text[start..j], start, o, true);
                    }
                    if self.tmpl.len() < MAX_TEMPLATE_NESTING {
                        self.brace += 1;
                        self.tmpl.push(self.brace);
                    }
                    return j + 2;
                }
                _ => j += 1,
            }
        }
        n
    }

    /// A `/` at `self.i`: a comment, a regex literal, or an operator.
    fn slash(&mut self) {
        let n = self.b.len();
        let rest = &self.b[self.i + 1..];
        match rest.first() {
            Some(b'/') => {
                self.i = memchr(b'\n', rest).map_or(n, |p| self.i + 1 + p);
            }
            Some(b'*') => {
                self.i = memmem::find(&rest[1..], b"*/").map_or(n, |p| self.i + 4 + p);
            }
            _ => {
                if self.regex_budget > 0 && self.regex_allowed() && self.regex() {
                    return;
                }
                self.i += 1;
            }
        }
    }

    /// Whether the previous significant token lets a regex start here.
    fn regex_allowed(&self) -> bool {
        let end = back_ws(self.b, self.i);
        if self.i - end > 64 {
            return false;
        }
        if end == 0 {
            return true;
        }
        let p = self.b[end - 1];
        // Not after `<`: that is a JSX closing tag (`</div>`), never a regex.
        if b"(,=:[!&|?{};+-*%>~^".contains(&p) {
            return true;
        }
        if p.is_ascii_alphabetic() {
            let w = word_before(self.b, end);
            return REGEX_KEYWORDS.iter().any(|k| k.as_bytes() == w);
        }
        false
    }

    /// Try to skip a regex literal starting at `self.i`. On failure nothing
    /// is consumed and the cost is charged to the budget.
    fn regex(&mut self) -> bool {
        let n = self.b.len();
        let limit = n.min(self.i + 1 + MAX_REGEX);
        let mut j = self.i + 1;
        let mut class = false;
        while j < limit {
            match self.b[j] {
                b'\\' => j += 2,
                b'\n' => break,
                b'[' => {
                    class = true;
                    j += 1;
                }
                b']' => {
                    class = false;
                    j += 1;
                }
                b'/' if !class => {
                    j += 1;
                    while j < n && self.b[j].is_ascii_alphabetic() {
                        j += 1;
                    }
                    self.i = j;
                    return true;
                }
                _ => j += 1,
            }
        }
        self.regex_budget = self
            .regex_budget
            .saturating_sub(j.saturating_sub(self.i).max(1));
        false
    }
}

/// Index just before the whitespace that ends at `end`.
fn back_ws(b: &[u8], end: usize) -> usize {
    let mut e = end.min(b.len());
    while e > 0 && b[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    e
}

const fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// The identifier ending at `end` (empty when none).
fn word_before(b: &[u8], end: usize) -> &[u8] {
    let mut s = end;
    while s > 0 && end - s < 32 && is_ident(b[s - 1]) {
        s -= 1;
    }
    &b[s..end]
}

/// The dotted name ending at `end`, `window.fetch` or `this.$http.get`.
fn chain_before(b: &[u8], end: usize) -> &str {
    let mut s = end;
    while s > 0 && end - s < 48 && (is_ident(b[s - 1]) || b[s - 1] == b'.') {
        s -= 1;
    }
    std::str::from_utf8(&b[s..end]).unwrap_or("")
}

fn is_request_callee(chain: &str) -> bool {
    let last = chain.rsplit('.').next().unwrap_or("");
    if matches!(
        last,
        "fetch" | "axios" | "$http" | "URL" | "Request" | "EventSource"
    ) {
        return true;
    }
    let Some((recv, method)) = chain.rsplit_once('.') else {
        return false;
    };
    let recv = recv.rsplit('.').next().unwrap_or("");
    METHODS.contains(&method) && RECEIVERS.contains(&recv)
}

/// What names the string that starts at the quote `start`.
#[allow(
    clippy::many_single_char_names,
    reason = "index arithmetic over one buffer"
)]
fn ctx_before(b: &[u8], start: usize) -> Ctx {
    let e = back_ws(b, start);
    if e == 0 {
        return Ctx::None;
    }
    match b[e - 1] {
        b'(' => {
            let k = back_ws(b, e - 1);
            if is_request_callee(chain_before(b, k)) {
                Ctx::Call
            } else {
                Ctx::None
            }
        }
        b':' | b'=' => {
            let mut k = back_ws(b, e - 1);
            if k > 0 && matches!(b[k - 1], b'"' | b'\'' | b'`') {
                k -= 1;
            }
            if word_before(b, k) == b"path" {
                Ctx::Route
            } else {
                Ctx::None
            }
        }
        b',' => {
            // `.open("GET", url)`
            let k = back_ws(b, e - 1);
            if k < 3 || !matches!(b[k - 1], b'"' | b'\'') {
                return Ctx::None;
            }
            let w = word_before(b, k - 1);
            let before = k - 1 - w.len();
            if before == 0 || b[before - 1] != b[k - 1] {
                return Ctx::None;
            }
            let verb_ok = HTTP_VERBS
                .iter()
                .any(|v| v.as_bytes().eq_ignore_ascii_case(w));
            let p = back_ws(b, before - 1);
            if verb_ok && p > 0 && b[p - 1] == b'(' {
                let chain = chain_before(b, back_ws(b, p - 1));
                if chain.rsplit('.').next() == Some("open") {
                    return Ctx::Call;
                }
            }
            Ctx::None
        }
        _ => Ctx::None,
    }
}

/// Decode the escapes of a string literal that matter for a URL: `\/`,
/// `\\`, quotes, `\xNN`, `\uNNNN`, `\u{N}`, and the control escapes (which
/// make the value unusable, so it is refused later). An unknown escape stays
/// as written, backslash included, which classification refuses.
fn unescape(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains('\\') {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut it = raw.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some(e @ ('/' | '\\' | '"' | '\'' | '`')) => out.push(e),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('x') => {
                let hex: String = (0..2)
                    .filter_map(|_| it.next_if(char::is_ascii_hexdigit))
                    .collect();
                push_code(&mut out, &hex, 2);
            }
            Some('u') => {
                if it.next_if_eq(&'{').is_some() {
                    let hex: String = std::iter::from_fn(|| it.next_if(char::is_ascii_hexdigit))
                        .take(8)
                        .collect();
                    it.next_if_eq(&'}');
                    push_code(&mut out, &hex, 1);
                } else {
                    let hex: String = (0..4)
                        .filter_map(|_| it.next_if(char::is_ascii_hexdigit))
                        .collect();
                    push_code(&mut out, &hex, 4);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    std::borrow::Cow::Owned(out)
}

fn push_code(out: &mut String, hex: &str, want: usize) {
    if hex.len() < want {
        out.push('\\');
        return;
    }
    match u32::from_str_radix(hex, 16).ok().and_then(char::from_u32) {
        Some(c) => out.push(c),
        None => out.push('\u{fffd}'),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::assert_is_empty,
    clippy::format_push_string,
    reason = "tests"
)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://app.test/static/main.js").unwrap()
    }

    fn urls(text: &str) -> Vec<String> {
        from_script(&base(), text)
            .found
            .into_iter()
            .map(|f| f.url)
            .collect()
    }

    #[test]
    fn literals_calls_templates_routes() {
        let js = r#"
            const a = "/api/users";
            fetch('/api/orders?limit=5').then(r => r.json());
            axios.post("api/login", {u: 1});
            $.ajax("/legacy/search");
            const x = `/api/items/${id}/details`;
            const r = [{path: "/dashboard"}, {path: "settings/:tab"}, <Route path="/about" />];
            const xhr = new XMLHttpRequest(); xhr.open("GET", "/xhr/data");
            const cdn = "https://cdn.test/lib.js";
            const e = "\/escaped\/path";
        "#;
        let f = from_script(&base(), js).found;
        let get = |u: &str| {
            f.iter()
                .find(|x| x.url == u)
                .unwrap_or_else(|| panic!("missing {u}"))
        };
        assert_eq!(get("https://app.test/api/users").via, Via::Literal);
        assert_eq!(get("https://app.test/api/orders?limit=5").via, Via::CallArg);
        assert_eq!(get("https://app.test/static/api/login").via, Via::CallArg);
        assert_eq!(get("https://app.test/legacy/search").via, Via::CallArg);
        assert_eq!(get("https://app.test/api/items/").via, Via::TemplatePrefix);
        assert_eq!(get("https://app.test/dashboard").via, Via::RoutePath);
        let tab = get("https://app.test/static/settings/:tab");
        assert!(tab.templated);
        assert_eq!(get("https://app.test/about").via, Via::RoutePath);
        assert_eq!(get("https://app.test/xhr/data").via, Via::CallArg);
        get("https://cdn.test/lib.js");
        get("https://app.test/escaped/path");
        assert!(matches!(
            get("https://app.test/api/users").at,
            At::Offset(_)
        ));
    }

    #[test]
    fn regex_with_quotes_does_not_flip_strings() {
        let js = r#"function e(t){return t.replace(/["'&<>]/g,function(c){return"&#"+c})}var u="/api/after";"#;
        assert_eq!(urls(js), vec!["https://app.test/api/after"]);
    }

    #[test]
    fn comments_and_nested_templates() {
        let js = "// it's \"/not/here\"\n/* \"/nor/here\" */ var a = `/api/${`/inner/${x}`}/tail`; var b = \"/b/ok\";";
        let u = urls(js);
        assert!(u.contains(&"https://app.test/api/".to_owned()), "{u:?}");
        assert!(u.contains(&"https://app.test/b/ok".to_owned()), "{u:?}");
        assert!(
            !u.iter()
                .any(|x| x.contains("not/here") || x.contains("nor/here"))
        );
    }

    #[test]
    fn runtime_built_urls_are_not_found() {
        // Built at run time from pieces, as the testbed SPA does.
        let js = r#"const p=["a","p","i"].join(""); fetch("/"+p+"/"+["sec","ret"].join("")); const k=atob("L2FwaS9oaWRkZW4=");"#;
        assert!(urls(js).is_empty(), "{:?}", urls(js));
    }

    #[test]
    fn unterminated_and_hostile() {
        for s in [
            "\"", "'abc\\", "`", "`${", "${`", "/", "//", "/*", "(/[", "\\u{", "\"\\u",
        ] {
            let _ = from_script(&base(), s);
        }
        let deep = "`${".repeat(10_000);
        let _ = from_script(&base(), &deep);
        let braces = "{".repeat(100_000) + &"}".repeat(100_000);
        let _ = from_script(&base(), &braces);
    }

    #[test]
    fn url_cap() {
        let mut js = String::new();
        for i in 0..(MAX_FOUND + 50) {
            js.push_str(&format!("a(\"/p/{i}\");"));
        }
        let d = from_script(&base(), &js);
        assert_eq!(d.found.len(), MAX_FOUND);
        assert!(d.truncated);
    }

    #[test]
    fn input_cap() {
        let mut js = "x;".repeat(MAX_TEXT_BYTES / 2 + 10);
        js.push_str("var a=\"/past/the/cap\";");
        let d = from_script(&base(), &js);
        assert!(d.truncated);
        assert!(d.found.is_empty());
    }

    #[test]
    fn multibyte_cut_is_safe() {
        let js = "é".repeat(MAX_TEXT_BYTES);
        let d = from_script(&base(), &js);
        assert!(d.truncated);
    }
}
