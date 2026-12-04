//! The text the avoid matcher reads for a link or a form control (bn-2ixs).
//!
//! ONE set of sources, read completely, the same as the browser driver's
//! (`driver.js`, `matchOf`) and the same as `docs/crawl.md`, "What the avoid
//! list reads". For a link, a button or a form control:
//!
//! - `aria-label`;
//! - every id of `aria-labelledby`, each resolved to that element's text;
//! - every associated `<label>` (`label[for=id]`, and a wrapping label) of a
//!   labelable control;
//! - the element's own text content;
//! - EVERY descendant `img[alt]`;
//! - `title`, `alt`, `name` and `id`;
//! - `value` of a button input and `placeholder` of a text control, and the
//!   `value` of a `<button>`.
//!
//! They are joined with ` | ` so that the words of two sources never fuse.
//! The budget is one: the matcher's own [`MAX_TEXT_BYTES`] for the joined
//! text, and the node caps below. Reaching a cap sets `cut` (`label-too-long`
//! at the frontier); an `aria-labelledby` id that names no element sets
//! `unresolved` (`label-unresolved`). Both refuse before a link is queued.
//!
//! The id and label lookups are built once per document ([`Names::new`], one
//! pass over the tree), never walked per link.

use std::collections::HashMap;

use scraper::{ElementRef, Html, Node};

use super::sink::Handle;
use crate::crawl::MAX_TEXT_BYTES;

/// Nodes under one element looked at for its text, so an element wrapping a
/// whole page costs a constant. Nodes past it make the name `cut`.
const MAX_NAME_NODES: usize = 4096;
/// Ids of one `aria-labelledby`, labels of one control and images under one
/// element read; more makes the name `cut`.
const MAX_REFS: usize = 64;
/// Images under one element read.
const MAX_IMAGES: usize = 1024;

/// What was read for one element.
#[derive(Debug, Default)]
pub(super) struct Name {
    /// The joined text, at most [`MAX_TEXT_BYTES`].
    pub text: String,
    /// More existed than was read (a cap).
    pub cut: bool,
    /// An `aria-labelledby` id names no element.
    pub unresolved: bool,
}

/// The id and `label[for]` lookups of one document.
#[derive(Debug, Default)]
pub(super) struct Names {
    by_id: HashMap<String, Handle>,
    labels_for: HashMap<String, Vec<Handle>>,
}

impl Names {
    /// One pass over the tree.
    pub(super) fn new(html: &Html) -> Self {
        let mut names = Self::default();
        for element in html.tree.root().descendants().filter_map(ElementRef::wrap) {
            let e = element.value();
            if let Some(id) = e.attr("id") {
                names
                    .by_id
                    .entry(id.to_owned())
                    .or_insert_with(|| element.id());
            }
            if e.name() == "label"
                && let Some(target) = e.attr("for")
            {
                names
                    .labels_for
                    .entry(target.to_owned())
                    .or_default()
                    .push(element.id());
            }
        }
        names
    }

    /// Whether a `label[for]` or a control's `form` names an id that this
    /// document does not hold: its other end lies outside (a tail window, the
    /// other side of the parse cut), so the names read here are not all the
    /// names there are.
    pub(super) fn dangling(&self, html: &Html) -> bool {
        html.tree
            .root()
            .descendants()
            .filter_map(ElementRef::wrap)
            .any(|element| {
                let e = element.value();
                let target = match e.name() {
                    "label" => e.attr("for"),
                    "button" | "input" | "select" | "textarea" | "fieldset" | "output"
                    | "object" => e.attr("form"),
                    _ => None,
                };
                target.is_some_and(|id| !self.by_id.contains_key(id))
            })
    }

    /// The name of `element`.
    pub(super) fn of(&self, html: &Html, element: ElementRef<'_>) -> Name {
        let mut reader = Reader {
            parts: Vec::new(),
            total: 0,
            name: Name::default(),
        };
        let e = element.value();
        reader.attr(e.attr("aria-label"));
        if let Some(by) = e.attr("aria-labelledby") {
            let ids: Vec<&str> = by.split_ascii_whitespace().collect();
            reader.name.cut |= ids.len() > MAX_REFS;
            for id in ids.into_iter().take(MAX_REFS) {
                match self
                    .by_id
                    .get(id)
                    .and_then(|h| html.tree.get(*h))
                    .and_then(ElementRef::wrap)
                {
                    Some(target) => reader.text(target),
                    None => reader.name.unresolved = true,
                }
            }
        }
        if is_labelable(e.name()) {
            let mut labels: Vec<ElementRef<'_>> = Vec::new();
            if let Some(id) = e.attr("id") {
                for h in self.labels_for.get(id).into_iter().flatten() {
                    if let Some(l) = html.tree.get(*h).and_then(ElementRef::wrap) {
                        labels.push(l);
                    }
                }
            }
            // A wrapping label counts too (not twice when it is also `for`).
            for ancestor in element.ancestors().filter_map(ElementRef::wrap) {
                if ancestor.value().name() == "label"
                    && !labels.iter().any(|l| l.id() == ancestor.id())
                {
                    labels.push(ancestor);
                }
            }
            reader.name.cut |= labels.len() > MAX_REFS;
            for label in labels.into_iter().take(MAX_REFS) {
                reader.text(label);
            }
        }
        match e.name() {
            "input" => {
                let ty = e.attr("type").map(str::to_ascii_lowercase);
                if matches!(ty.as_deref(), Some("submit" | "button" | "reset")) {
                    reader.attr(e.attr("value"));
                } else {
                    reader.attr(e.attr("placeholder"));
                }
            }
            "textarea" => reader.attr(e.attr("placeholder")),
            "button" => reader.attr(e.attr("value")),
            _ => {}
        }
        reader.text(element);
        reader.attr(e.attr("title"));
        reader.attr(e.attr("alt"));
        reader.attr(e.attr("name"));
        reader.attr(e.attr("id"));
        let mut images = 0_usize;
        for img in element
            .descendants()
            .filter_map(ElementRef::wrap)
            .filter(|d| d.value().name() == "img")
        {
            if let Some(alt) = img.value().attr("alt") {
                images += 1;
                if images > MAX_IMAGES {
                    reader.name.cut = true;
                    break;
                }
                reader.attr(Some(alt));
            }
        }
        reader.finish()
    }
}

const fn is_labelable(name: &str) -> bool {
    matches!(
        name.as_bytes(),
        b"button" | b"input" | b"select" | b"textarea" | b"meter" | b"output" | b"progress"
    )
}

/// The parts read so far, under the one budget.
struct Reader {
    parts: Vec<String>,
    total: usize,
    name: Name,
}

impl Reader {
    /// One attribute's text, whitespace collapsed.
    fn attr(&mut self, text: Option<&str>) {
        if let Some(text) = text {
            self.push(&collapse(text));
        }
    }

    /// An element's descendant text, up to the node cap.
    fn text(&mut self, element: ElementRef<'_>) {
        let mut raw = String::new();
        let mut nodes = element.descendants();
        for node in nodes.by_ref().take(MAX_NAME_NODES) {
            if let Node::Text(t) = node.value() {
                raw.push_str(t);
                raw.push(' ');
            }
            if raw.len() > MAX_TEXT_BYTES * 4 {
                self.name.cut = true;
                break;
            }
        }
        self.name.cut |= nodes.next().is_some();
        self.push(&collapse(&raw));
    }

    fn push(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if self.total >= MAX_TEXT_BYTES {
            self.name.cut = true;
            return;
        }
        let room = MAX_TEXT_BYTES - self.total;
        if text.len() > room {
            self.parts
                .push(text[..text.floor_char_boundary(room)].to_owned());
            self.total = MAX_TEXT_BYTES;
            self.name.cut = true;
        } else {
            self.total += text.len() + 3;
            self.parts.push(text.to_owned());
        }
    }

    fn finish(mut self) -> Name {
        self.name.text = self.parts.join(" | ");
        if self.name.text.len() > MAX_TEXT_BYTES {
            self.name
                .text
                .truncate(self.name.text.floor_char_boundary(MAX_TEXT_BYTES));
            self.name.cut = true;
        }
        self.name
    }
}

/// `text` with ASCII whitespace runs collapsed to one space, trimmed.
fn collapse(text: &str) -> String {
    text.split(['\t', '\n', '\x0C', '\r', ' '])
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}
