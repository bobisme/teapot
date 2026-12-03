//! `t.html.parse(text)`: read a page with CSS selectors (plan 8.2).
//!
//! ```lua
//! local doc = t.html.parse(flow.response.text)
//! for _, a in ipairs(doc:select("a[href^='/admin']")) do
//!   t.log.info(a:attr("href"), a.text)
//! end
//! local token = doc:select("input[name=csrf]")[1]:attr("value")
//! ```
//!
//! Over [`teapot_core::html`] only (html5ever through scraper, the one
//! parser): the document is a [`teapot_core::html::Document`], the
//! selectors are its [`Query`] subset, and every cap is core's. Nothing
//! here waits or sends, so the same table is installed in the hook, check
//! and lint states.
//!
//! # Bounds (every one a named constant)
//!
//! | What | Bound | When passed |
//! |---|---|---|
//! | input text | [`MAX_INPUT_BYTES`] (2 MiB) | `input-too-large`, nothing parsed |
//! | nodes parsed | core's 250,000, depth 256 | the page is cut, `doc.cut` says why |
//! | selector | 1,024 bytes, 16 compounds, 32 in a list ([`teapot_core::html`]) | `bad-selector` with the byte position |
//! | nodes per query | [`MAX_NODES_PER_QUERY`] (10,000) | the first 10,000 come back, `truncated` is `true`, `cut` is `"results"` |
//! | work per query | 1,000,000 steps | the matches found so far come back, `truncated` is `true`, `cut` is `"work"` |
//! | work per document | 4,000,000 steps over every query, read, `links()` and `forms()` | `html-budget` |
//! | text of a node | 64 KiB | cut on a character boundary |
//! | markup of a node | 256 KiB | cut |
//! | live documents per state | [`MAX_LIVE_DOCUMENTS`] (8), after a collection | `html-budget` |
//!
//! The work is counted in steps inside core (an element visited, a memo
//! entry made, a node written out), so a hostile selector on a hostile page
//! costs a bounded number of steps, not time; the tests prove it by count.
//! Text, markup and attributes of a node are read when asked for, not copied
//! by the query, so 10,000 nodes cost 10,000 small userdata.
//!
//! # Errors
//!
//! The shared error shape (`{code, reason, message, fix}`) with the reasons
//! `bad-selector`, `input-too-large` and `html-budget`. A wrong argument
//! type is an ordinary Lua error.
//!
//! Owner: bn-hpz2 (M5, notes/m5-layout.md).

use std::cell::Cell;
use std::rc::Rc;

use mlua::{Lua, MetaMethod, Table, UserData, UserDataFields, UserDataMethods};
use teapot_core::html::{
    Document, Enctype, Form, FormMethod, Found, Limits, NodeHandle, Query, Url, WorkExhausted,
};

use crate::api::Role;
use crate::api::reference::{ApiEntry, Availability};
use crate::error::{Reason, raised};

/// The most text `t.html.parse` reads: 2 MiB.
pub const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
/// The most nodes one `select` returns.
pub const MAX_NODES_PER_QUERY: usize = 10_000;
/// Documents of one state alive at once.
///
/// A parsed page is tens of MiB that Lua's own memory limit does not see: a
/// ninth `parse` first collects garbage and raises `html-budget` if all
/// eight are still referenced.
pub const MAX_LIVE_DOCUMENTS: usize = 8;

/// The reason of a selector the engine refuses.
pub const BAD_SELECTOR: Reason = Reason::BadSelector;
/// The reason of an input past [`MAX_INPUT_BYTES`].
pub const INPUT_TOO_LARGE: Reason = Reason::InputTooLarge;
/// The reason of a document or state that has spent its work or its share
/// of documents.
pub const HTML_BUDGET: Reason = Reason::HtmlBudget;

/// The base URL of a document parsed without one (relative links resolve
/// against it; the name never resolves).
const DEFAULT_URL: &str = "http://document.invalid/";

/// The error a script sees (the shared shape: bn-kmq3).
fn fail(reason: Reason, message: impl Into<String>, fix: Option<String>) -> mlua::Error {
    raised(reason.error(message, fix))
}

fn budget_spent(_: WorkExhausted) -> mlua::Error {
    fail(
        HTML_BUDGET,
        "t.html: this document's work budget is spent (4,000,000 steps over its queries, reads, links() and forms()); parse the page again to start over, and select narrower",
        None,
    )
}

/// The count of live documents of a state (Lua app data).
struct Live(Rc<Cell<usize>>);

/// A parsed page and its place in the state's live count.
struct Shared {
    doc: Document,
    live: Rc<Cell<usize>>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.live.set(self.live.get().saturating_sub(1));
    }
}

/// The userdata `t.html.parse` returns.
struct HtmlDoc(Rc<Shared>);

/// An element of a document.
struct HtmlNode {
    shared: Rc<Shared>,
    handle: NodeHandle,
}

/// The reference rows of `t.html` (`api/reference.rs`, slot bn-hpz2).
pub const REFERENCE: [ApiEntry; 15] = [
    ApiEntry {
        name: "t.html.parse",
        availability: Availability::Both,
        signature: "t.html.parse(text [, url])",
        summary: "parse an HTML page and return a document (the one parser the proxy uses; hostile pages are safe). text is at most 2 MiB, else it raises input-too-large; a page nested deeper than 256 or with more than 250,000 nodes is read up to there (doc.cut says why). url (http or https, default http://document.invalid/) is what relative links and form actions resolve against. At most 8 documents are alive at once per state, else html-budget. Pure: it works in hooks and checks and waits for nothing",
    },
    ApiEntry {
        name: "doc:select",
        availability: Availability::Both,
        signature: "doc:select(css)",
        summary: "the elements matching a CSS selector, in document order, as a list of nodes. Supported: type and *, #id, .class, [attr], [attr=v] with = ~= |= ^= $= *= and a trailing i or s flag, :first-child :last-child :only-child, the combinators space > + ~, and comma lists (at most 1,024 bytes, 16 parts joined, 32 selectors). Anything else (:not, :nth-child, :has, pseudo-elements, escapes, namespaces) raises bad-selector naming the construct and its byte position. At most 10,000 nodes: the list has truncated = true (and cut = \"results\", or \"work\" when the query's 1,000,000 steps ran out first) when it was cut. A document's work over all its calls is bounded (4,000,000 steps), then html-budget",
    },
    ApiEntry {
        name: "doc:links",
        availability: Availability::Both,
        signature: "doc:links()",
        summary: "the links of the page, resolved against the url and <base href>, http and https only, in document order: a list of {url, source, rel, text}; the list has truncated (more than 10,000), dropped_scheme and invalid counts. Counts against the document's work budget",
    },
    ApiEntry {
        name: "doc:forms",
        availability: Availability::Both,
        signature: "doc:forms()",
        summary: "the forms of the page, in document order: a list of {action, method, enctype, id, name, fields, fields_truncated}; each field is {kind, name, value, hidden, required, disabled, checked, multiple, min, max, max_length, options, options_truncated} (the page's own values: a hidden field's token is there). At most 256 forms of 1,000 fields; the list has truncated. Counts against the document's work budget",
    },
    ApiEntry {
        name: "doc.cut",
        availability: Availability::Both,
        signature: "doc.cut",
        summary: "nil when the whole page was read; else why it was cut (bytes, depth, nodes, attributes or errors)",
    },
    ApiEntry {
        name: "doc.url",
        availability: Availability::Both,
        signature: "doc.url",
        summary: "the url the document was parsed with (the default when none was given)",
    },
    ApiEntry {
        name: "node:select",
        availability: Availability::Both,
        signature: "node:select(css)",
        summary: "doc:select over the descendants of the node (the node itself is not a candidate; its ancestors still count for combinators, as in querySelectorAll)",
    },
    ApiEntry {
        name: "node:attr",
        availability: Availability::Both,
        signature: "node:attr(name)",
        summary: "the value of an attribute (name in any case), or nil",
    },
    ApiEntry {
        name: "node:attrs",
        availability: Availability::Both,
        signature: "node:attrs()",
        summary: "every attribute of the node as a table of name to value (names lower case)",
    },
    ApiEntry {
        name: "node:disabled",
        availability: Availability::Both,
        signature: "node:disabled()",
        summary: "whether a form control is actually disabled: it has the disabled attribute, or it sits in a fieldset that has one and not in that fieldset's first legend element child. Computed from the real tree; the first call (of this or has_form_owner()) makes one pass over the tree, charged once; each later call costs 1",
    },
    ApiEntry {
        name: "node:has_form_owner",
        availability: Availability::Both,
        signature: "node:has_form_owner()",
        summary: "whether the element has a form owner, as a browser decides it: with a form attribute, the FIRST element of the document with that id must be a form; without one, the parser's form association (a misnested control outside the form's subtree is still owned) or a form ancestor. The first call of this or disabled() makes one pass over the tree (charged once to the document's work budget); each later call costs 1",
    },
    ApiEntry {
        name: "node.tag",
        availability: Availability::Both,
        signature: "node.tag",
        summary: "the lower-case tag name",
    },
    ApiEntry {
        name: "node.parent_tag",
        availability: Availability::Both,
        signature: "node.parent_tag",
        summary: "the lower-case tag name of the node's parent element, or nil for a root; no work charge. For a decision that depends on where the parser put an element (a button inside a select)",
    },
    ApiEntry {
        name: "node.text",
        availability: Availability::Both,
        signature: "node.text",
        summary: "all text below the node, concatenated as the page has it (whitespace not collapsed), cut at 64 KiB. Each read counts against the document's work budget (html-budget when spent)",
    },
    ApiEntry {
        name: "node.html",
        availability: Availability::Both,
        signature: "node.html",
        summary: "the markup of the node (its tag, attributes and everything below it), re-serialised from the parsed tree, so it is the parser's reading of the page and not the source bytes; cut at 256 KiB. Each read counts against the document's work budget",
    },
];

/// Installs `t.html` into `t`.
///
/// # Errors
///
/// A Lua error while making the tables (out of memory).
pub fn install(lua: &Lua, t: &Table, _role: Role) -> mlua::Result<()> {
    if lua.app_data_ref::<Live>().is_none() {
        lua.set_app_data(Live(Rc::new(Cell::new(0))));
    }
    let html = lua.create_table()?;
    html.set(
        "parse",
        lua.create_function(|lua, (text, url): (mlua::LuaString, Option<String>)| {
            parse(lua, &text, url.as_deref())
        })?,
    )?;
    t.set("html", html)
}

fn parse(lua: &Lua, text: &mlua::LuaString, url: Option<&str>) -> mlua::Result<HtmlDoc> {
    let bytes = text.as_bytes();
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(fail(
            INPUT_TOO_LARGE,
            format!(
                "t.html.parse: the text is {} bytes; at most {MAX_INPUT_BYTES} (2 MiB) are read; cut it first (string.sub) or select from a smaller part of the page",
                bytes.len()
            ),
            None,
        ));
    }
    let url = match url {
        Some(u) => Url::parse(u)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .ok_or_else(|| {
                mlua::Error::runtime("t.html.parse: url must be an absolute http or https URL")
            })?,
        None => Url::parse(DEFAULT_URL).map_err(mlua::Error::external)?,
    };
    let live = lua
        .app_data_ref::<Live>()
        .map(|l| Rc::clone(&l.0))
        .ok_or_else(|| mlua::Error::runtime("t.html is not installed in this state"))?;
    if live.get() >= MAX_LIVE_DOCUMENTS {
        // Unreferenced documents are only freed by the collector.
        lua.gc_collect()?;
        lua.gc_collect()?;
        if live.get() >= MAX_LIVE_DOCUMENTS {
            return Err(fail(
                HTML_BUDGET,
                format!(
                    "t.html.parse: {MAX_LIVE_DOCUMENTS} documents are alive already; drop the ones you are done with (set the variables to nil) before parsing another"
                ),
                None,
            ));
        }
    }
    let doc = Document::parse(&bytes, &url, &Limits::DEFAULT);
    live.set(live.get() + 1);
    Ok(HtmlDoc(Rc::new(Shared { doc, live })))
}

/// The nodes a query found, as the list a script gets.
fn node_list(lua: &Lua, shared: &Rc<Shared>, found: &Found) -> mlua::Result<Table> {
    let list = lua.create_table_with_capacity(found.nodes.len(), 2)?;
    for (i, &handle) in found.nodes.iter().enumerate() {
        list.raw_set(
            i + 1,
            lua.create_userdata(HtmlNode {
                shared: Rc::clone(shared),
                handle,
            })?,
        )?;
    }
    let cut = if found.truncated {
        Some("results")
    } else if found.work_cut {
        Some("work")
    } else {
        None
    };
    list.set("truncated", cut.is_some())?;
    list.set("cut", cut)?;
    Ok(list)
}

fn select(
    lua: &Lua,
    shared: &Rc<Shared>,
    scope: Option<NodeHandle>,
    css: &mlua::LuaString,
) -> mlua::Result<Table> {
    let css = css.to_str().map_err(|_| {
        fail(
            BAD_SELECTOR,
            "t.html: the selector is not valid UTF-8",
            None,
        )
    })?;
    let query = Query::parse(&css).map_err(|e| {
        fail(
            BAD_SELECTOR,
            format!("t.html: bad selector `{}`: {e}", shown(&css)),
            None,
        )
    })?;
    let found = shared
        .doc
        .query(&query, scope, MAX_NODES_PER_QUERY)
        .map_err(budget_spent)?;
    node_list(lua, shared, &found)
}

/// A selector for a message: the first 80 characters.
fn shown(css: &str) -> String {
    let mut out: String = css.chars().take(80).collect();
    if out.len() < css.len() {
        out.push_str("...");
    }
    out
}

fn links(lua: &Lua, shared: &Shared) -> mlua::Result<Table> {
    let doc = &shared.doc;
    doc.charge_work(doc.stats().nodes_in_tree as u64 + 1)
        .map_err(budget_spent)?;
    let found = doc.links();
    doc.charge_work(found.links.len() as u64 * 4)
        .map_err(budget_spent)?;
    let list = lua.create_table_with_capacity(found.links.len(), 3)?;
    for (i, link) in found.links.iter().enumerate() {
        let row = lua.create_table_with_capacity(0, 4)?;
        row.set("url", link.url.as_str())?;
        row.set("source", link.source.as_str())?;
        row.set(
            "rel",
            lua.create_sequence_from(link.rel.iter().map(String::as_str))?,
        )?;
        row.set("text", link.text.as_str())?;
        list.raw_set(i + 1, row)?;
    }
    list.set("truncated", found.truncated)?;
    list.set("dropped_scheme", found.dropped_scheme)?;
    list.set("invalid", found.invalid)?;
    Ok(list)
}

const fn method_name(method: FormMethod) -> &'static str {
    match method {
        FormMethod::Get => "get",
        FormMethod::Post => "post",
        FormMethod::Dialog => "dialog",
    }
}

const fn enctype_name(enctype: Enctype) -> &'static str {
    match enctype {
        Enctype::UrlEncoded => "application/x-www-form-urlencoded",
        Enctype::Multipart => "multipart/form-data",
        Enctype::TextPlain => "text/plain",
    }
}

fn form_table(lua: &Lua, form: &Form) -> mlua::Result<Table> {
    let row = lua.create_table_with_capacity(0, 7)?;
    row.set("action", form.action.as_ref().map(Url::as_str))?;
    row.set("method", method_name(form.method))?;
    row.set("enctype", enctype_name(form.enctype))?;
    row.set("id", form.id.as_deref())?;
    row.set("name", form.name.as_deref())?;
    row.set("fields_truncated", form.fields_truncated)?;
    let fields = lua.create_table_with_capacity(form.fields.len(), 0)?;
    for (i, f) in form.fields.iter().enumerate() {
        let field = lua.create_table_with_capacity(0, 13)?;
        field.set("kind", f.kind.as_str())?;
        field.set("name", f.name.as_str())?;
        field.set("value", f.value.as_str())?;
        field.set("hidden", f.hidden)?;
        field.set("required", f.required)?;
        field.set("disabled", f.disabled)?;
        field.set("checked", f.checked)?;
        field.set("multiple", f.multiple)?;
        field.set("min", f.min.as_deref())?;
        field.set("max", f.max.as_deref())?;
        field.set("max_length", f.max_length)?;
        field.set("options_truncated", f.options_truncated)?;
        let options = lua.create_table_with_capacity(f.options.len(), 0)?;
        for (j, o) in f.options.iter().enumerate() {
            let option = lua.create_table_with_capacity(0, 4)?;
            option.set("value", o.value.as_str())?;
            option.set("label", o.label.as_str())?;
            option.set("selected", o.selected)?;
            option.set("disabled", o.disabled)?;
            options.raw_set(j + 1, option)?;
        }
        field.set("options", options)?;
        fields.raw_set(i + 1, field)?;
    }
    row.set("fields", fields)?;
    Ok(row)
}

fn forms(lua: &Lua, shared: &Shared) -> mlua::Result<Table> {
    let doc = &shared.doc;
    doc.charge_work(doc.stats().nodes_in_tree as u64 + 1)
        .map_err(budget_spent)?;
    let found = doc.forms();
    let fields: usize = found.forms.iter().map(|f| f.fields.len()).sum();
    doc.charge_work((found.forms.len() + fields) as u64 * 4)
        .map_err(budget_spent)?;
    let list = lua.create_table_with_capacity(found.forms.len(), 1)?;
    for (i, form) in found.forms.iter().enumerate() {
        list.raw_set(i + 1, form_table(lua, form)?)?;
    }
    list.set("truncated", found.truncated)?;
    Ok(list)
}

impl UserData for HtmlDoc {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("cut", |_, this| {
            Ok(this.0.doc.cut().map(|c| c.reason.as_str()))
        });
        fields.add_field_method_get("url", |_, this| Ok(this.0.doc.url().as_str().to_owned()));
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("select", |lua, this, css: mlua::LuaString| {
            select(lua, &this.0, None, &css)
        });
        methods.add_method("links", |lua, this, ()| links(lua, &this.0));
        methods.add_method("forms", |lua, this, ()| forms(lua, &this.0));
        methods.add_meta_method(MetaMethod::ToString, |_, _, ()| Ok("html document"));
    }
}

impl UserData for HtmlNode {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("tag", |_, this| Ok(this.shared.doc.node_tag(this.handle)));
        fields.add_field_method_get("parent_tag", |_, this| {
            Ok(this.shared.doc.node_parent_tag(this.handle))
        });
        fields.add_field_method_get("text", |_, this| {
            this.shared
                .doc
                .node_text(this.handle)
                .map(|(text, _)| text)
                .map_err(budget_spent)
        });
        fields.add_field_method_get("html", |_, this| {
            this.shared
                .doc
                .node_html(this.handle)
                .map(|(html, _)| html)
                .map_err(budget_spent)
        });
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("select", |lua, this, css: mlua::LuaString| {
            select(lua, &this.shared, Some(this.handle), &css)
        });
        methods.add_method("attr", |_, this, name: String| {
            Ok(this.shared.doc.node_attr(this.handle, &name))
        });
        methods.add_method("disabled", |_, this, ()| {
            this.shared
                .doc
                .node_disabled(this.handle)
                .map_err(budget_spent)
        });
        methods.add_method("has_form_owner", |_, this, ()| {
            this.shared
                .doc
                .node_has_form_owner(this.handle)
                .map_err(budget_spent)
        });
        methods.add_method("attrs", |lua, this, ()| {
            let attrs = this.shared.doc.node_attrs(this.handle);
            let table = lua.create_table_with_capacity(0, attrs.len())?;
            for (name, value) in attrs {
                table.set(name, value)?;
            }
            Ok(table)
        });
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            Ok(format!(
                "html node <{}>",
                this.shared.doc.node_tag(this.handle).unwrap_or_default()
            ))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::command::Refusal;
    use crate::api::module;

    #[test]
    fn a_script_catches_the_shared_error_table() {
        for role in [Role::Hook, Role::Check] {
            let lua = state(role);
            crate::error::install_raised(&lua).expect("pcall");
            let out: String = run(
                &lua,
                r#"
                local ok, e = pcall(function() return t.html.parse("<p>"):select("p:not(a)") end)
                local ok2, e2 = pcall(t.html.parse, string.rep("x", 3 * 1024 * 1024))
                return table.concat({ tostring(ok), e.reason, tostring(e.code), tostring(ok2), e2.reason }, "|")"#,
            );
            assert_eq!(
                out, "false|bad-selector|1|false|input-too-large",
                "{role:?}"
            );
        }
    }

    fn state(role: Role) -> Lua {
        let lua = Lua::new();
        lua.globals()
            .set("t", module(&lua, role).expect("module"))
            .expect("set");
        lua
    }

    const PAGE: &str = r#"<html><head><title>T</title></head><body>
<div id="main" class="box wide"><a id="a1" href="/x">one</a><a id="a2" href="https://o.test/y" rel="nofollow">two</a></div>
<form id="f" action="/login" method="post"><input type="hidden" name="csrf" value="tok"><input name="user"><select name="s"><option value="1" selected>One</option><option>Two</option></select></form>
</body></html>"#;

    fn run<T: mlua::FromLuaMulti>(lua: &Lua, code: &str) -> T {
        lua.load(code).eval().expect("script")
    }

    fn reason_of(lua: &Lua, code: &str) -> (String, String) {
        let error = lua.load(code).exec().expect_err("an error");
        let mut e: &dyn std::error::Error = &error;
        loop {
            if let Some(r) = e.downcast_ref::<Refusal>() {
                return (r.0.reason.clone(), r.0.message.clone());
            }
            match e.source() {
                Some(s) => e = s,
                None => break,
            }
        }
        if let mlua::Error::CallbackError { cause, .. } = &error
            && let mlua::Error::ExternalError(ext) = cause.as_ref()
            && let Some(r) = ext.downcast_ref::<Refusal>()
        {
            return (r.0.reason.clone(), r.0.message.clone());
        }
        panic!("not a refusal: {error:?}");
    }

    #[test]
    fn select_reads_nodes_in_both_states() {
        for role in [Role::Hook, Role::Check, Role::Lint] {
            let lua = state(role);
            lua.globals().set("page", PAGE).expect("set");
            let out: String = run(
                &lua,
                r##"
                local doc = t.html.parse(page)
                local links = doc:select("div.box > a")
                local main = doc:select("#main")[1]
                local inner = main:select("a[rel=nofollow]")
                return table.concat({
                  #links, links[1].tag, links[1]:attr("HREF"), links[2].text,
                  tostring(links[1]:attr("nope")), main:attr("class"),
                  #inner, inner[1].html, tostring(links.truncated), tostring(links.cut),
                  doc:select("input[name=csrf]")[1]:attr("value"),
                  main:attrs().id, tostring(doc.cut), tostring(links[1]),
                }, "|")"##,
            );
            assert_eq!(
                out,
                "2|a|/x|two|nil|box wide|1|<a id=\"a2\" href=\"https://o.test/y\" rel=\"nofollow\">two</a>|false|nil|tok|main|nil|html node <a>",
                "{role:?}"
            );
        }
    }

    #[test]
    fn links_and_forms_come_from_core() {
        let lua = state(Role::Hook);
        lua.globals().set("page", PAGE).expect("set");
        let out: String = run(
            &lua,
            r#"
            local doc = t.html.parse(page, "https://app.test/dir/")
            local links, forms = doc:links(), doc:forms()
            local f = forms[1]
            return table.concat({
              #links, links[1].url, links[2].url, links[2].rel[1], links[2].source,
              #forms, f.action, f.method, f.id, #f.fields,
              f.fields[1].kind, tostring(f.fields[1].hidden), f.fields[1].value,
              f.fields[3].kind, #f.fields[3].options, tostring(f.fields[3].options[1].selected),
              doc.url,
            }, "|")"#,
        );
        assert_eq!(
            out,
            "3|https://app.test/x|https://o.test/y|nofollow|a|1|https://app.test/login|post|f|3|hidden|true|tok|select|2|true|https://app.test/dir/"
        );
    }

    #[test]
    fn a_bad_selector_is_bad_selector_with_the_position() {
        let lua = state(Role::Check);
        lua.globals().set("page", PAGE).expect("set");
        for (css, word) in [
            ("p:not(.x)", "byte 1"),
            ("a >", "byte 3"),
            ("li:nth-child(2)", "nth-child"),
            ("[href", "never closed"),
        ] {
            lua.globals().set("css", css).expect("set");
            let (reason, message) = reason_of(&lua, "t.html.parse(page):select(css)");
            assert_eq!(reason, BAD_SELECTOR.as_str(), "{css}");
            assert!(message.contains(word), "{css}: {message}");
        }
        let (reason, _) = reason_of(&lua, "t.html.parse(page):select(string.rep('a', 2000))");
        assert_eq!(reason, BAD_SELECTOR.as_str());
        let (reason, _) = reason_of(&lua, "t.html.parse(page):select('a\\xff')");
        assert_eq!(reason, BAD_SELECTOR.as_str());
        // Scoped selects check too.
        let (reason, _) = reason_of(
            &lua,
            "t.html.parse(page):select('#main')[1]:select('a:hover')",
        );
        assert_eq!(reason, BAD_SELECTOR.as_str());
    }

    #[test]
    fn three_mib_of_input_is_input_too_large_and_two_mib_parses() {
        let lua = state(Role::Hook);
        let (reason, message) = reason_of(&lua, "t.html.parse(string.rep('x', 3 * 1024 * 1024))");
        assert_eq!(reason, INPUT_TOO_LARGE.as_str());
        assert!(message.contains("3145728"), "{message}");
        let n: i64 = run(
            &lua,
            "local d = t.html.parse(string.rep('x', 2 * 1024 * 1024)); return #d:select('p')",
        );
        assert_eq!(n, 0);
    }

    #[test]
    fn twenty_thousand_matches_come_back_as_ten_thousand_and_say_so() {
        let lua = state(Role::Check);
        let (n, truncated, cut, after): (i64, bool, String, i64) = run(
            &lua,
            r#"
            local doc = t.html.parse(string.rep("<p>x</p>", 20000))
            local all = doc:select("p")
            local few = doc:select("p:first-child")
            return #all, all.truncated, all.cut, #few"#,
        );
        assert_eq!((n, truncated, cut.as_str()), (10_000, true, "results"));
        assert!(after >= 1);
        let ten: (i64, bool) = run(
            &lua,
            r#"local l = t.html.parse(string.rep("<p>x</p>", 10000)):select("p")
            return #l, l.truncated"#,
        );
        assert_eq!(ten, (10_000, false));
    }

    /// The hostile page of the bone: 2 MiB, nested to the cap, and the worst
    /// selectors in a loop, in a hook-state module. The work is counted in
    /// steps in core; a document refuses past its budget, so a script that
    /// loops cannot make the native side run away.
    #[test]
    fn a_hook_on_a_hostile_page_is_bounded_by_steps_not_time() {
        let lua = state(Role::Hook);
        // A loop of 100,000 hostile selects: the document's budget stops it
        // (the error is not caught), long before the loop ends.
        let (reason, message) = reason_of(
            &lua,
            r#"
            local page = string.rep("<div class=d>", 300) .. string.rep("<span>x</span>", 100000)
            page = page .. string.rep(" ", 2 * 1024 * 1024 - #page)
            local doc = t.html.parse(page)
            local nasty = string.rep("div ", 14) .. "span.nope"
            for i = 1, 100000 do
              doc:select(nasty)
            end"#,
        );
        assert_eq!(reason, HTML_BUDGET.as_str());
        assert!(message.contains("work budget"), "{message}");
    }

    #[test]
    fn a_document_that_ran_out_of_work_refuses_reads_too() {
        let lua = state(Role::Check);
        let (reason, _) = reason_of(
            &lua,
            r#"
            doc = t.html.parse(string.rep("<i>x</i>", 100000))
            node = doc:select("i")[1]
            for i = 1, 100000 do
              doc:select("i i i i")
            end"#,
        );
        assert_eq!(reason, HTML_BUDGET.as_str());
        for read in [
            "return node.text",
            "return node.html",
            "return #doc:links()",
            "return #doc:forms()",
            "return #node:select('i')",
        ] {
            let (reason, _) = reason_of(&lua, read);
            assert_eq!(reason, HTML_BUDGET.as_str(), "{read}");
        }
    }

    #[test]
    fn a_ninth_live_document_is_refused_until_one_is_dropped() {
        let lua = state(Role::Check);
        lua.load(r#"keep = {} for i = 1, 8 do keep[i] = t.html.parse("<p>x</p>") end"#)
            .exec()
            .expect("eight");
        let (reason, message) = reason_of(&lua, r#"t.html.parse("<p>y</p>")"#);
        assert_eq!(reason, HTML_BUDGET.as_str());
        assert!(message.contains("8 documents"), "{message}");
        let again: bool = run(
            &lua,
            r#"keep[1] = nil; return #t.html.parse("<p>y</p>"):select("p") == 1"#,
        );
        assert!(again);
        // Garbage that nothing references does not count against the limit.
        let ok: bool = run(
            &lua,
            r#"for i = 1, 100 do t.html.parse("<p>x</p>") end return true"#,
        );
        assert!(ok);
    }

    #[test]
    fn arguments_are_checked_and_urls_must_be_http() {
        let lua = state(Role::Hook);
        for code in [
            "t.html.parse()",
            "t.html.parse({})",
            "t.html.parse('x', 'ftp://x/')",
            "t.html.parse('x', 'not a url')",
            "t.html.parse('x'):select()",
            "t.html.parse('x'):select({})",
        ] {
            assert!(lua.load(code).exec().is_err(), "{code}");
        }
    }

    #[test]
    fn the_reference_rows_name_what_is_installed() {
        let names: Vec<&str> = REFERENCE.iter().map(|e| e.name).collect();
        for name in [
            "t.html.parse",
            "doc:select",
            "doc:links",
            "doc:forms",
            "doc.cut",
            "doc.url",
            "node:select",
            "node:attr",
            "node:attrs",
            "node:disabled",
            "node:has_form_owner",
            "node.tag",
            "node.parent_tag",
            "node.text",
            "node.html",
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }
}
