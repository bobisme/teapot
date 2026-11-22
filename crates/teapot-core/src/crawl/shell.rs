//! The crawl mode guess (plan 2, 9.1): is the first page a JavaScript shell?
//!
//! `crawl start` fetches the seed once and calls [`is_js_shell`]. A shell is
//! a page whose HTML holds almost nothing and whose content a script draws:
//! an HTTP crawl would find the shell and the bundle and nothing behind
//! them, so the guess is browser mode (when a Chromium is installed). The
//! caller prints [`Reason`] and the override (`--mode http|browser`).
//!
//! # Public API (for `crawl start`, bn-3572 part 2, and for bn-11yf)
//!
//! * [`is_js_shell`] (`fn(html: &[u8]) -> Option<Reason>`): `Some` when the page
//!   is a shell. The body is the decoded response body; invalid UTF-8 is
//!   replaced, nothing fails, nothing panics.
//! * [`inspect`] (`fn(html: &[u8]) -> Inspection`): the same decision with every
//!   fact it was made from ([`Facts`]), also for a page that is not a shell
//!   (for a verbose line, a test, or a log).
//! * [`Reason`] and [`Facts`] are plain serializable data (`serde::Serialize`).
//!   [`Reason::code`] is a kebab-case [`ReasonCode`]. Nothing in either holds
//!   page text: the mount selector is one of the literals of [`MOUNTS`]
//!   (also [`mount_selectors`]), never an attribute value from the page.
//!
//! # The three signals
//!
//! 1. **Visible text** ([`Facts::visible_chars`]): the characters a person
//!    would see once whitespace is collapsed (runs of whitespace count as
//!    one space, the ends are trimmed), in the document outside `<head>`,
//!    `<script>`, `<style>`, `<noscript>` and `<template>`. Little is under
//!    [`LITTLE_TEXT_CHARS`]; almost none is under [`ALMOST_NO_TEXT_CHARS`].
//! 2. **A mount element**, one of [`MOUNTS`]: the element a framework mounts
//!    into. Several are common (`#root`, `#app`, `#__next`, ...); the table
//!    carries a comment per entry. The first entry (table order) that
//!    matches is reported.
//! 3. **Scripts that make the page** ([`Facts::scripts`]): a
//!    `<script type="module">` (inline or `src`), a `<script src defer>`,
//!    or a `<script src>` at the end of `<body>` (nothing but scripts,
//!    whitespace, comments and `<noscript>` after it). A `<script src>`
//!    elsewhere (an `async` analytics tag in the head) is not counted. A
//!    script inside `<noscript>` or `<template>` is not counted.
//!
//! Supporting signal: a `<noscript>` that mentions JavaScript
//! ([`Facts::noscript_hint`], "You need to enable JavaScript to run this
//! app"). It is never required.
//!
//! # The rule
//!
//! A page is a shell when **it has at least one script, and little visible
//! text, and one more sign**:
//!
//! | Scripts | Visible chars | Other | Result |
//! |---|---|---|---|
//! | 0 | any | any | not a shell (nothing draws the page) |
//! | 1 or more | [`LITTLE_TEXT_CHARS`] or more | any | not a shell (a server-rendered page, a Next.js page with its text in `#__next`) |
//! | 1 or more | under [`LITTLE_TEXT_CHARS`] | a mount element | shell, [`ReasonCode::MountElement`] |
//! | 1 or more | under [`LITTLE_TEXT_CHARS`] | no mount; the noscript hint | shell, [`ReasonCode::NoscriptHint`] |
//! | 1 or more | under [`ALMOST_NO_TEXT_CHARS`] | no mount, no hint | shell, [`ReasonCode::LittleText`] |
//! | 1 or more | between the two | no mount, no hint | not a shell (a short static page that has a script) |
//!
//! The codes are tried in the order `mount-element`, `noscript-hint`,
//! `little-text`; the first that holds is the reason.
//!
//! # Hostile input
//!
//! The page is attacker-controlled. It is parsed by core's one HTML parser
//! ([`crate::html::Document::parse`], the `scraper` wrapper with its caps:
//! [`MAX_INPUT_BYTES`] bytes, nesting depth 256, 250,000 nodes, attribute
//! and parse-error caps; see the `html` module docs). The walk over the
//! tree is a loop over an explicit stack (no recursion, so a deeply nested
//! document cannot blow the call stack) that visits at most
//! [`MAX_NODES_VISITED`] nodes ([`Facts::nodes_visited`] counts them, so a
//! test proves the bound without a clock). The noscript scan reads at most
//! [`NOSCRIPT_SCAN_BYTES`] bytes in all.
//!
//! Owner: bn-3572 (M4, notes/m4-layout.md). The engine side (fetch the seed
//! once, pick the mode, print the guess, fall back to http when no Chromium
//! is installed) is part 2 and lives in `engine/commands/crawl.rs`.

use scraper::Node;
use scraper::node::Element;
use serde::Serialize;
use url::Url;

use crate::html::{self, Document, Limits};

/// Visible text under this many characters is "little" (N of the plan).
/// A sign-in form is about 60; a Next.js shell with only a spinner, fewer.
pub const LITTLE_TEXT_CHARS: usize = 200;

/// Visible text under this many characters is "almost none": enough on its
/// own (with a script) to call a page a shell when no mount element is found.
pub const ALMOST_NO_TEXT_CHARS: usize = 16;

/// The input cap: bytes handed to the parser (the HTML module's default,
/// 4 MiB). The rest of a larger page is ignored.
pub const MAX_INPUT_BYTES: usize = html::DEFAULT_MAX_BYTES;

/// The walk visits at most this many nodes (the parser's node cap); the
/// body scan may visit the children of `<body>` once more, so at most
/// twice this in all.
pub const MAX_NODES_VISITED: usize = html::DEFAULT_MAX_NODES;

/// Bytes of `<noscript>` text read for the JavaScript hint, in all.
pub const NOSCRIPT_SCAN_BYTES: usize = 8 * 1024;

/// How an entry of [`MOUNTS`] recognises its element.
#[derive(Debug, Clone, Copy)]
enum Test {
    /// `id` equals the value.
    Id(&'static str),
    /// The attribute is present (any value).
    Attr(&'static str),
    /// The tag name equals the value.
    Tag(&'static str),
    /// `<body>` has exactly one content element, a `<div>` with no children
    /// but whitespace (the rest of the body is scripts, `<noscript>`,
    /// `<link>`, `<meta>`, `<style>`, `<template>`).
    LoneBodyDiv,
}

/// One mount element: the selector reported and how it is recognised.
#[derive(Debug, Clone, Copy)]
struct Mount {
    selector: &'static str,
    test: Test,
}

/// The mount elements, in priority order: the first that matches is
/// reported. The selector is a literal of this table, never page text.
const MOUNTS: &[Mount] = &[
    // React (create-react-app, Vite): `createRoot(document.getElementById("root"))`.
    Mount {
        selector: "#root",
        test: Test::Id("root"),
    },
    // Vue, Svelte kit templates and many hand-made apps: `createApp(...).mount("#app")`.
    Mount {
        selector: "#app",
        test: Test::Id("app"),
    },
    // Next.js pages router: the server renders into `<div id="__next">`.
    Mount {
        selector: "#__next",
        test: Test::Id("__next"),
    },
    // Nuxt 2 and 3: the app mounts into `<div id="__nuxt">`.
    Mount {
        selector: "#__nuxt",
        test: Test::Id("__nuxt"),
    },
    // React's server renderer marks its root (React 15 and older SSR output).
    Mount {
        selector: "[data-reactroot]",
        test: Test::Attr("data-reactroot"),
    },
    // AngularJS 1.x: `ng-app` on the element that is the application.
    Mount {
        selector: "[ng-app]",
        test: Test::Attr("ng-app"),
    },
    // Angular 2+: the runtime writes `ng-version` on the root component.
    Mount {
        selector: "[ng-version]",
        test: Test::Attr("ng-version"),
    },
    // Angular CLI's default root component selector.
    Mount {
        selector: "app-root",
        test: Test::Tag("app-root"),
    },
    // Any bundler's template with one empty `<div>` in the body and a script.
    Mount {
        selector: "body > div:only-child:empty",
        test: Test::LoneBodyDiv,
    },
];

/// The selectors of [`MOUNTS`] in priority order: the only values
/// [`Facts::mount`] and [`Reason::mount`] can hold.
pub fn mount_selectors() -> impl Iterator<Item = &'static str> {
    MOUNTS.iter().map(|m| m.selector)
}

/// Why a page is a shell: the first rule of the module docs that held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReasonCode {
    /// Little visible text, a mount element and a script.
    MountElement,
    /// Little visible text, a script and a `<noscript>` that mentions
    /// JavaScript, but no mount element.
    NoscriptHint,
    /// Almost no visible text and a script; no mount element, no hint.
    LittleText,
}

impl ReasonCode {
    /// The kebab-case code (`mount-element`), as serialized.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MountElement => "mount-element",
            Self::NoscriptHint => "noscript-hint",
            Self::LittleText => "little-text",
        }
    }
}

/// Why [`is_js_shell`] said yes: the code and the facts that decided it.
/// No page text: counts, and a selector literal from [`MOUNTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Reason {
    /// The rule that held.
    pub code: ReasonCode,
    /// Visible characters (whitespace collapsed).
    pub visible_chars: usize,
    /// The mount selector matched (a literal of the table), if any.
    pub mount: Option<&'static str>,
    /// Scripts counted (module, deferred, or at the end of the body).
    pub scripts: usize,
}

/// Everything one look at a page found. `Serialize` for a verbose line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Facts {
    /// Visible characters (whitespace collapsed).
    pub visible_chars: usize,
    /// The first mount selector that matched (a literal of the table).
    pub mount: Option<&'static str>,
    /// Module scripts, deferred `src` scripts and `src` scripts at the end
    /// of the body.
    pub scripts: usize,
    /// A `<noscript>` mentions JavaScript.
    pub noscript_hint: bool,
    /// Nodes the walk visited (at most twice the parser's node cap).
    pub nodes_visited: usize,
    /// The page was read only in part (an input or parser cap cut it) or
    /// the walk stopped at [`MAX_NODES_VISITED`].
    pub cut: bool,
}

/// The decision and the facts behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Inspection {
    /// `Some` when the page is a shell.
    pub reason: Option<Reason>,
    /// What the page held.
    pub facts: Facts,
}

/// Is `html` (a decoded response body) a JavaScript shell? See the module
/// docs for the rule. Never fails, never panics, bounded on any input.
#[must_use]
pub fn is_js_shell(html: &[u8]) -> Option<Reason> {
    inspect(html).reason
}

/// [`is_js_shell`] with the facts it was decided from.
#[must_use]
pub fn inspect(html: &[u8]) -> Inspection {
    let limits = Limits {
        max_bytes: MAX_INPUT_BYTES,
        ..Limits::DEFAULT
    };
    // The URL only resolves `<base>` and links, which this reads neither of.
    let Ok(url) = Url::parse("http://shell.invalid/") else {
        return decide(Facts::default());
    };
    let doc = Document::parse(html, &url, &limits);
    let mut facts = walk(&doc);
    facts.cut |= doc.cut().is_some();
    decide(facts)
}

/// The rule of the module docs.
fn decide(facts: Facts) -> Inspection {
    let code = if facts.scripts == 0 || facts.visible_chars >= LITTLE_TEXT_CHARS {
        None
    } else if facts.mount.is_some() {
        Some(ReasonCode::MountElement)
    } else if facts.noscript_hint {
        Some(ReasonCode::NoscriptHint)
    } else if facts.visible_chars < ALMOST_NO_TEXT_CHARS {
        Some(ReasonCode::LittleText)
    } else {
        None
    };
    Inspection {
        reason: code.map(|code| Reason {
            code,
            visible_chars: facts.visible_chars,
            mount: facts.mount,
            scripts: facts.scripts,
        }),
        facts,
    }
}

/// Where a node sits, for what its text and scripts mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    /// Rendered: text counts, mount elements count, scripts count.
    Visible,
    /// In `<head>`: no text, scripts count.
    Head,
    /// In `<noscript>`: text feeds the hint; nothing else counts.
    Noscript,
    /// In `<script>`, `<style>` or `<template>`: nothing counts.
    Inert,
}

impl Ctx {
    /// The context of the children of element `name` in this context.
    fn child(self, name: &str) -> Self {
        match self {
            Self::Noscript | Self::Inert => self,
            Self::Visible | Self::Head => match name {
                "script" | "style" | "template" => Self::Inert,
                "noscript" => Self::Noscript,
                "head" => Self::Head,
                _ => self,
            },
        }
    }
}

/// What a `<script>` is for the count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptKind {
    /// `type="module"`, inline or `src`.
    Module,
    /// `src` with `defer`.
    Deferred,
    /// `src` alone: counts only at the end of the body.
    PlainSrc,
    /// Anything else (inline code, a data block).
    Other,
}

fn script_kind(e: &Element) -> ScriptKind {
    if e.attr("type")
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("module"))
    {
        ScriptKind::Module
    } else if e.attr("src").is_some_and(|s| !s.trim().is_empty()) {
        if e.attr("defer").is_some() {
            ScriptKind::Deferred
        } else {
            ScriptKind::PlainSrc
        }
    } else {
        ScriptKind::Other
    }
}

/// Counts the characters of text with whitespace collapsed, across nodes.
#[derive(Default)]
struct Visible {
    len: usize,
    started: bool,
    pending_space: bool,
}

impl Visible {
    fn push(&mut self, text: &str) {
        for c in text.chars() {
            if c.is_whitespace() {
                self.pending_space = self.started;
            } else {
                if self.pending_space {
                    self.len = self.len.saturating_add(1);
                    self.pending_space = false;
                }
                self.len = self.len.saturating_add(1);
                self.started = true;
            }
        }
    }
}

/// Does a `<noscript>` text mention JavaScript? Reads at most `budget`
/// bytes (a prefix cut on a character boundary).
fn mentions_javascript(text: &str, budget: &mut usize) -> bool {
    let take = text.floor_char_boundary(text.len().min(*budget));
    *budget -= take;
    text[..take].to_ascii_lowercase().contains("javascript")
}

/// Does element `e` match the table entry `test` by itself? (`LoneBodyDiv`
/// is a fact about the body, not one element.)
fn matches(test: Test, e: &Element) -> bool {
    match test {
        Test::Id(id) => e.id() == Some(id),
        Test::Attr(name) => e.attr(name).is_some(),
        Test::Tag(tag) => e.name() == tag,
        Test::LoneBodyDiv => false,
    }
}

/// Elements of `<body>` that are not content: they draw nothing.
fn is_furniture(name: &str) -> bool {
    matches!(
        name,
        "script" | "noscript" | "style" | "template" | "link" | "meta"
    )
}

/// The facts about the direct children of `<body>`: scripts at the end,
/// and whether the body is one empty `<div>`.
#[derive(Default)]
struct BodyScan {
    trailing_plain_scripts: usize,
    lone_empty_div: bool,
    visited: usize,
}

/// A direct child of `<body>`, as far as [`scan_body`] needs it.
enum Child<'a> {
    /// A text node.
    Text(&'a str),
    /// An element, and (for a `<div>`) whether it holds nothing but
    /// whitespace.
    Element(&'a Element, bool),
    /// A comment or anything else: ignored.
    Other,
}

/// Reads the children of `<body>` in order, once.
fn scan_body<'a>(children: impl Iterator<Item = Child<'a>>) -> BodyScan {
    let mut scan = BodyScan::default();
    let mut content = 0_usize;
    let mut only_div_empty = false;
    for child in children {
        scan.visited += 1;
        match child {
            Child::Text(t) if t.trim().is_empty() => {}
            Child::Text(_) => {
                content += 1;
                only_div_empty = false;
                scan.trailing_plain_scripts = 0;
            }
            Child::Element(e, _) if e.name() == "script" => {
                if script_kind(e) == ScriptKind::PlainSrc {
                    scan.trailing_plain_scripts += 1;
                }
            }
            Child::Element(e, _) if is_furniture(e.name()) => {}
            Child::Element(e, empty) => {
                content += 1;
                only_div_empty = e.name() == "div" && empty;
                scan.trailing_plain_scripts = 0;
            }
            Child::Other => {}
        }
    }
    scan.lone_empty_div = content == 1 && only_div_empty;
    scan
}

/// One walk over the tree: the facts of the page.
fn walk(doc: &Document) -> Facts {
    let mut facts = Facts::default();
    let mut visible = Visible::default();
    let mut noscript_budget = NOSCRIPT_SCAN_BYTES;
    let mut mount: Option<usize> = None;
    let mut body = None;
    // An explicit stack: depth never touches the call stack. Children are
    // pushed in reverse so they pop in document order.
    let mut stack = vec![(doc.tree().tree.root(), Ctx::Visible)];
    while let Some((node, ctx)) = stack.pop() {
        if facts.nodes_visited >= MAX_NODES_VISITED {
            facts.cut = true;
            break;
        }
        facts.nodes_visited += 1;
        match node.value() {
            Node::Text(t) => match ctx {
                Ctx::Visible => visible.push(t),
                Ctx::Noscript if !facts.noscript_hint => {
                    facts.noscript_hint = mentions_javascript(t, &mut noscript_budget);
                }
                _ => {}
            },
            Node::Element(e) => {
                let name = e.name();
                if matches!(ctx, Ctx::Visible | Ctx::Head) {
                    match script_kind(e) {
                        ScriptKind::Module | ScriptKind::Deferred if name == "script" => {
                            facts.scripts += 1;
                        }
                        _ => {}
                    }
                }
                if ctx == Ctx::Visible {
                    if name == "body" && body.is_none() {
                        body = Some(node);
                    }
                    if let Some(i) = MOUNTS.iter().position(|m| matches(m.test, e)) {
                        mount = Some(mount.map_or(i, |m| m.min(i)));
                    }
                }
                let inner = ctx.child(name);
                for child in node.children().rev() {
                    stack.push((child, inner));
                }
            }
            Node::Document | Node::Fragment => {
                for child in node.children().rev() {
                    stack.push((child, ctx));
                }
            }
            _ => {}
        }
    }
    if let Some(body) = body {
        let scan = scan_body(body.children().map(|c| {
            match c.value() {
                Node::Text(t) => Child::Text(t),
                Node::Element(e) => Child::Element(
                    e,
                    e.name() == "div"
                        && c.children()
                            .all(|g| matches!(g.value(), Node::Text(t) if t.trim().is_empty())),
                ),
                _ => Child::Other,
            }
        }));
        facts.nodes_visited += scan.visited;
        facts.scripts += scan.trailing_plain_scripts;
        if scan.lone_empty_div
            && let Some(i) = MOUNTS
                .iter()
                .position(|m| matches!(m.test, Test::LoneBodyDiv))
        {
            mount = Some(mount.map_or(i, |m| m.min(i)));
        }
    }
    facts.visible_chars = visible.len;
    facts.mount = mount.and_then(|i| MOUNTS.get(i)).map(|m| m.selector);
    facts
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "tests: fixtures and a property driver"
    )]

    use proptest::prelude::*;

    use super::*;

    const SPA: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>App</title>\n</head>\n<body>\n<div id=\"root\"></div>\n<noscript>This page needs JavaScript.</noscript>\n<script src=\"/app.js\"></script>\n</body></html>\n";

    const LOGIN: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Sign in</title></head>\n<body>\n<nav><a href=\"/\">Home</a></nav>\n<h1>Sign in</h1>\n<p>Please sign in</p>\n<form method=\"post\" action=\"/login\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"x\">\n<label>Username <input type=\"text\" name=\"username\"></label>\n<label>Password <input type=\"password\" name=\"password\"></label>\n<button type=\"submit\">Sign in</button>\n</form>\n</body></html>\n";

    fn prose(words: usize) -> String {
        "lorem ipsum dolor sit amet ".repeat(words)
    }

    fn article() -> String {
        format!(
            "<html><head><title>T</title></head><body><article><h1>Title</h1><p>{}</p></article></body></html>",
            prose(40)
        )
    }

    fn code(html: &str) -> Option<ReasonCode> {
        is_js_shell(html.as_bytes()).map(|r| r.code)
    }

    #[test]
    fn the_spa_shell_is_a_shell() {
        let r = is_js_shell(SPA.as_bytes()).expect("a shell");
        assert_eq!(r.code, ReasonCode::MountElement);
        assert_eq!(r.mount, Some("#root"));
        assert_eq!(r.scripts, 1);
        assert_eq!(r.visible_chars, 0);
        assert!(inspect(SPA.as_bytes()).facts.noscript_hint);
    }

    #[test]
    fn the_login_page_and_a_static_article_are_not() {
        assert_eq!(code(LOGIN), None);
        assert_eq!(code(&article()), None);
    }

    #[test]
    fn a_server_rendered_page_with_a_bundle_and_text_is_not_a_shell() {
        let page = format!(
            "<html><body><main><p>{}</p></main><script type=\"module\" src=\"/b.js\"></script></body></html>",
            prose(20)
        );
        assert_eq!(code(&page), None);
    }

    #[test]
    fn an_empty_root_with_no_script_is_not_a_shell() {
        assert_eq!(
            code("<html><body><div id=\"root\"></div></body></html>"),
            None
        );
        // Inline code is not a bundle either.
        assert_eq!(
            code("<html><body><div id=\"root\"></div><script>var x = 1;</script></body></html>"),
            None
        );
    }

    #[test]
    fn a_next_page_with_server_rendered_text_is_not_a_shell() {
        let page = format!(
            "<html><body><div id=\"__next\"><h1>Shop</h1><p>{}</p></div><script src=\"/_next/static/a.js\" defer></script></body></html>",
            prose(20)
        );
        let i = inspect(page.as_bytes());
        assert_eq!(i.reason, None);
        assert_eq!(i.facts.mount, Some("#__next"));
        assert!(i.facts.visible_chars >= LITTLE_TEXT_CHARS);
    }

    /// One row per mount entry: markup, and the selector reported.
    #[test]
    fn every_mount_element_is_found() {
        let rows: &[(&str, &str)] = &[
            ("<div id=\"root\"></div>", "#root"),
            ("<div id=\"app\">Loading</div>", "#app"),
            ("<div id=\"__next\"></div>", "#__next"),
            ("<div id=\"__nuxt\"></div>", "#__nuxt"),
            ("<div data-reactroot=\"\"></div>", "[data-reactroot]"),
            ("<div ng-app=\"x\"></div>", "[ng-app]"),
            ("<div ng-version=\"17.0.0\"></div>", "[ng-version]"),
            ("<app-root></app-root>", "app-root"),
            ("<div></div>", "body > div:only-child:empty"),
        ];
        // Every table entry has a row, in table order.
        assert_eq!(
            rows.iter().map(|r| r.1).collect::<Vec<_>>(),
            mount_selectors().collect::<Vec<_>>()
        );
        for (markup, selector) in rows {
            let page = format!(
                "<html><body>{markup}<script type=\"module\" src=\"/m.js\"></script></body></html>"
            );
            let r = is_js_shell(page.as_bytes()).unwrap_or_else(|| panic!("{selector}: {page}"));
            assert_eq!(r.mount, Some(*selector), "{page}");
            assert_eq!(r.code, ReasonCode::MountElement, "{page}");
        }
    }

    #[test]
    fn a_lone_div_is_a_mount_only_when_it_is_the_one_empty_content_element() {
        let s = "<script src=\"/a.js\" defer></script>";
        assert_eq!(
            code(&format!("<body><div></div><div></div>{s}")),
            Some(ReasonCode::LittleText)
        );
        assert_eq!(
            code(&format!("<body><div> \n </div>{s}")),
            Some(ReasonCode::MountElement)
        );
        // Not empty: little text, but no mount (and 5 chars is almost none).
        assert_eq!(
            code(&format!("<body><div>hello</div>{s}")),
            Some(ReasonCode::LittleText)
        );
        assert_eq!(
            code(&format!("<body><div><span></span></div>{s}")),
            Some(ReasonCode::LittleText)
        );
        let facts = inspect(format!("<body><div><span></span></div>{s}").as_bytes()).facts;
        assert_eq!(facts.mount, None);
    }

    #[test]
    fn the_script_signals() {
        let root = "<div id=\"root\"></div>";
        let scripts = |head: &str, body: &str| {
            inspect(format!("<html><head>{head}</head><body>{root}{body}</body></html>").as_bytes())
                .facts
                .scripts
        };
        // Module: in the head, inline or with src.
        assert_eq!(
            scripts("<script type=\"module\" src=\"/m.js\"></script>", ""),
            1
        );
        assert_eq!(
            scripts("", "<script type=\" Module \">import './a.js'</script>"),
            1
        );
        // Deferred src counts anywhere; async or plain src in the head does not.
        assert_eq!(scripts("<script src=\"/a.js\" defer></script>", ""), 1);
        assert_eq!(scripts("<script src=\"/a.js\" async></script>", ""), 0);
        assert_eq!(scripts("<script src=\"/a.js\"></script>", ""), 0);
        // Plain src at the end of the body counts, several of them too.
        assert_eq!(
            scripts(
                "",
                "<script src=\"/a.js\"></script><script src=\"/b.js\"></script>"
            ),
            2
        );
        // ... but not when content follows it.
        assert_eq!(
            scripts("", "<script src=\"/a.js\"></script><footer>x</footer>"),
            0
        );
        assert_eq!(scripts("", "<script src=\"/a.js\"></script>tail text"), 0);
        // An empty src is no script; neither is a script in noscript or template.
        assert_eq!(scripts("", "<script src=\"\"></script>"), 0);
        assert_eq!(
            scripts("", "<template><script type=\"module\"></script></template>"),
            0
        );
        assert_eq!(
            scripts(
                "",
                "<noscript><script src=\"/a.js\" defer></script></noscript>"
            ),
            0
        );
        // An element that merely has the attributes is not a script.
        assert_eq!(
            scripts("", "<div type=\"module\" src=\"/a.js\" defer></div>"),
            0
        );
    }

    #[test]
    fn text_in_scripts_styles_templates_head_and_noscript_is_not_visible() {
        let page = format!(
            "<html><head><title>{0}</title><style>{0}</style></head><body><div id=\"root\"></div><template>{0}</template><noscript>{0}</noscript><script type=\"module\">{0}</script></body></html>",
            prose(30)
        );
        let i = inspect(page.as_bytes());
        assert_eq!(i.facts.visible_chars, 0);
        assert_eq!(i.reason.map(|r| r.code), Some(ReasonCode::MountElement));
    }

    #[test]
    fn whitespace_is_collapsed() {
        let one = |s: &str| {
            inspect(format!("<body><p>{s}</p><script type=\"module\"></script>").as_bytes())
                .facts
                .visible_chars
        };
        assert_eq!(one("  a \n\n\t b  "), 3);
        assert_eq!(one("ab"), 2);
        // Across nodes: one separating space, none at the ends.
        assert_eq!(
            inspect(b"<body><b>a </b> <i> b</i><script type=module></script>")
                .facts
                .visible_chars,
            3
        );
    }

    #[test]
    fn the_text_threshold_is_exact() {
        let page = |n: usize| {
            format!(
                "<body><div id=\"root\"><p>{}</p></div><script type=\"module\"></script>",
                "x".repeat(n)
            )
        };
        assert!(is_js_shell(page(LITTLE_TEXT_CHARS - 1).as_bytes()).is_some());
        assert!(is_js_shell(page(LITTLE_TEXT_CHARS).as_bytes()).is_none());
        let bare = |n: usize| {
            format!(
                "<body><p>{}</p><script type=\"module\"></script>",
                "x".repeat(n)
            )
        };
        assert_eq!(
            code(&bare(ALMOST_NO_TEXT_CHARS - 1)),
            Some(ReasonCode::LittleText)
        );
        assert_eq!(code(&bare(ALMOST_NO_TEXT_CHARS)), None);
    }

    #[test]
    fn the_noscript_hint_is_a_supporting_signal() {
        let page = |note: &str| {
            format!(
                "<body><p>{}</p><noscript>{note}</noscript><script type=\"module\"></script>",
                "x".repeat(50)
            )
        };
        // Little text, no mount: the hint decides.
        assert_eq!(
            code(&page("Please ENABLE JavaScript to continue")),
            Some(ReasonCode::NoscriptHint)
        );
        assert_eq!(code(&page("Sorry")), None);
        // The hint alone is not enough: no script, no shell.
        assert_eq!(code("<body><noscript>needs javascript</noscript>"), None);
        // With a mount element the mount is the reason.
        assert_eq!(
            code(
                "<body><div id=\"app\"></div><noscript>javascript</noscript><script type=\"module\"></script>"
            ),
            Some(ReasonCode::MountElement)
        );
    }

    #[test]
    fn the_reason_is_data_and_never_page_text() {
        let page = "<body><div id=\"root\" class=\"SECRET-CLASS\" data-token=\"SECRET-VALUE\"></div><script type=\"module\"></script>";
        let r = is_js_shell(page.as_bytes()).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(
            json,
            r##"{"code":"mount-element","visible_chars":0,"mount":"#root","scripts":1}"##
        );
        assert!(!json.contains("SECRET"));
        assert_eq!(r.code.as_str(), "mount-element");
        // Whatever the page holds, the mount is a literal of the table.
        let nasty =
            "<body><div id=\"root\"></div><div id=\"EVIL\"></div><script type=\"module\"></script>";
        let m = is_js_shell(nasty.as_bytes()).unwrap().mount.unwrap();
        assert!(mount_selectors().any(|s| s == m));
    }

    #[test]
    fn the_first_mount_in_table_order_is_reported() {
        let page =
            "<body><div id=\"app\"></div><div id=\"root\"></div><script type=\"module\"></script>";
        assert_eq!(is_js_shell(page.as_bytes()).unwrap().mount, Some("#root"));
    }

    #[test]
    fn a_five_mib_page_of_nested_divs_stays_bounded() {
        let page = "<div>".repeat(5 * 1024 * 1024 / 5);
        assert!(page.len() >= 5 * 1024 * 1024 - 5);
        let i = inspect(page.as_bytes());
        assert!(i.facts.cut, "the input cap or a parser cap cut it");
        assert!(
            i.facts.nodes_visited <= 2 * MAX_NODES_VISITED,
            "{}",
            i.facts.nodes_visited
        );
        // Depth is capped by the parser, so the walk is far below the node cap.
        assert!(
            i.facts.nodes_visited <= html::DEFAULT_MAX_DEPTH + 16,
            "{}",
            i.facts.nodes_visited
        );
        assert_eq!(i.reason, None);
    }

    #[test]
    fn a_five_mib_flat_page_stays_bounded() {
        let page = "<p>x".repeat(5 * 1024 * 1024 / 4);
        let i = inspect(page.as_bytes());
        assert!(i.facts.cut);
        assert!(i.facts.nodes_visited <= 2 * MAX_NODES_VISITED);
        let bytes = "<a>".repeat(1_700_000);
        assert!(inspect(bytes.as_bytes()).facts.nodes_visited <= 2 * MAX_NODES_VISITED);
    }

    #[test]
    fn a_hostile_attribute_page_is_bounded() {
        let page = format!(
            "<div {}>x</div><script type=module></script>",
            "a=1 ".repeat(100_000)
        );
        let i = inspect(page.as_bytes());
        assert!(i.facts.nodes_visited <= 2 * MAX_NODES_VISITED);
    }

    fn nested() -> impl Strategy<Value = String> {
        let tag = prop_oneof![
            Just("div"),
            Just("span"),
            Just("p"),
            Just("b"),
            Just("script"),
            Just("noscript"),
            Just("template"),
            Just("body"),
            Just("head"),
            Just("table"),
            Just("a"),
            Just("app-root"),
        ];
        let atom = prop_oneof![
            tag.clone().prop_map(|t| format!("<{t}>")),
            tag.clone().prop_map(|t| format!("</{t}>")),
            tag.prop_map(|t| format!("<{t} id=root type=module src=/x defer>")),
            "[a-z ]{0,12}".prop_map(String::from),
        ];
        proptest::collection::vec(atom, 0..400).prop_map(|v| v.concat())
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_are_deterministic(
            bytes in proptest::collection::vec(any::<u8>(), 0..4096)
        ) {
            let a = inspect(&bytes);
            let b = inspect(&bytes);
            prop_assert_eq!(a, b);
            prop_assert!(a.facts.nodes_visited <= 2 * MAX_NODES_VISITED);
            if let Some(r) = a.reason {
                prop_assert!(r.scripts >= 1);
                prop_assert!(r.visible_chars < LITTLE_TEXT_CHARS);
                prop_assert!(r.mount.is_none_or(|m| mount_selectors().any(|s| s == m)));
            }
        }

        #[test]
        fn generated_nested_markup_never_panics_and_is_deterministic(page in nested()) {
            let a = inspect(page.as_bytes());
            prop_assert_eq!(a, inspect(page.as_bytes()));
            prop_assert!(a.facts.nodes_visited <= 2 * MAX_NODES_VISITED);
        }

        #[test]
        fn deep_nesting_never_overflows_the_stack(depth in 0usize..20_000, tag in "div|span|b|p|template|noscript") {
            let page = format!("{}x{}", format!("<{tag}>").repeat(depth), format!("</{tag}>").repeat(depth));
            let i = inspect(page.as_bytes());
            // Some tags close each other (`<p>`), so this is a count of
            // the markup, not of the nesting; the cap is what bounds it.
            prop_assert!(i.facts.nodes_visited <= 5 * depth + 16);
            prop_assert!(i.facts.nodes_visited <= 2 * MAX_NODES_VISITED);
        }
    }
}
