//! The capped tree sink: scraper's `HtmlTreeSink` behind a wrapper that
//! counts the nodes html5ever creates, measures the depth of every insertion
//! and freezes the tree the first time a cap is passed.
//!
//! Frozen means every later tree mutation is dropped: the document stays as
//! it was when the cap was hit, a prefix of the page. html5ever keeps its own
//! stack of handles and never reads the tree back except through
//! `elem_name`, `get_template_contents` and `same_node`, which stay valid for
//! every handle (scraper never frees a node), so dropping mutations cannot
//! panic it. The driver ([`super::parse`]) stops feeding input at the end of
//! the chunk in which the sink froze, which bounds the work done after a cap
//! to one chunk.
//!
//! Parse errors are counted, not stored (a hostile page can make one per
//! byte), and capped: html5ever's costly paths (a scope scan of the whole
//! open-element stack for an end tag that matches nothing) are error paths,
//! so the error cap bounds them where the node cap cannot (an ignored end
//! tag creates no node).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use html5ever::tendril::StrTendril;
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::{Attribute, QualName};
use scraper::{Html, HtmlTreeSink};

use super::{CutReason, Limits};

/// A node handle (scraper's arena id); named through the trait so that
/// `ego_tree` stays out of teapot-core's dependency list.
pub(super) type Handle = <HtmlTreeSink as TreeSink>::Handle;

/// What the driver and the extractor read after (and during) the parse.
#[derive(Debug, Default)]
pub(super) struct Shared {
    /// Nodes made: elements, comments, processing instructions, the
    /// doctype, and text nodes (text merged into a neighbour is not a new
    /// node); a `<template>` counts two for its contents fragment.
    pub created: Cell<usize>,
    /// The deepest insertion that was allowed.
    pub max_depth: Cell<usize>,
    /// Set once, by the first cap that was passed.
    pub frozen: Cell<Option<CutReason>>,
    /// Parse errors html5ever reported (counted, never stored).
    pub errors: Cell<usize>,
    /// Form owner set by the parser's form element pointer (control to
    /// form), the association a browser makes for misnested markup.
    pub form_owner: RefCell<HashMap<Handle, Handle>>,
}

/// scraper's sink with the caps of [`super::Limits`].
pub(super) struct CappedSink {
    inner: HtmlTreeSink,
    shared: Rc<Shared>,
    max_depth: usize,
    max_nodes: usize,
    max_errors: usize,
    max_attrs: usize,
}

impl CappedSink {
    pub(super) fn new(shared: Rc<Shared>, limits: &Limits) -> Self {
        Self {
            inner: HtmlTreeSink::new(Html::new_document()),
            shared,
            max_depth: limits.max_depth,
            max_nodes: limits.max_nodes,
            max_errors: limits.max_parse_errors,
            max_attrs: limits.max_attributes_per_tag,
        }
    }

    fn frozen(&self) -> bool {
        self.shared.frozen.get().is_some()
    }

    fn freeze(&self, why: CutReason) {
        if self.shared.frozen.get().is_none() {
            self.shared.frozen.set(Some(why));
        }
    }

    fn count(&self, n: usize) {
        let created = self.shared.created.get().saturating_add(n);
        self.shared.created.set(created);
        if created > self.max_nodes {
            self.freeze(CutReason::Nodes);
        }
    }

    /// Depth of a node in the document tree: the document is 0, `<html>` 1.
    /// A node not attached to the document (yet) counts from its own root.
    /// The walk is iterative and stops one past the cap: it only has to say
    /// "over".
    fn depth(&self, node: Handle) -> usize {
        let html = self.inner.0.borrow();
        html.tree.get(node).map_or(0, |n| {
            n.ancestors().take(self.max_depth.saturating_add(1)).count()
        })
    }

    /// May a child go under `parent`? Freezes (and says no) when the child
    /// would be deeper than the cap.
    fn admit_under(&self, parent: Handle) -> bool {
        if self.frozen() {
            return false;
        }
        let depth = self.depth(parent).saturating_add(1);
        if depth > self.max_depth {
            self.freeze(CutReason::Depth);
            return false;
        }
        if depth > self.shared.max_depth.get() {
            self.shared.max_depth.set(depth);
        }
        true
    }

    /// Is `node` a text node? Text appended next to one is merged into it
    /// (no new node); anywhere else it is a new node and counts.
    fn is_text(&self, node: Option<Handle>) -> bool {
        let html = self.inner.0.borrow();
        node.and_then(|n| html.tree.get(n))
            .is_some_and(|n| n.value().is_text())
    }

    fn last_child(&self, node: Handle) -> Option<Handle> {
        let html = self.inner.0.borrow();
        html.tree
            .get(node)
            .and_then(|n| n.last_child())
            .map(|c| c.id())
    }

    fn prev_sibling(&self, node: Handle) -> Option<Handle> {
        let html = self.inner.0.borrow();
        html.tree
            .get(node)
            .and_then(|n| n.prev_sibling())
            .map(|c| c.id())
    }

    fn has_parent(&self, node: Handle) -> bool {
        let html = self.inner.0.borrow();
        html.tree.get(node).is_some_and(|n| n.parent().is_some())
    }

    fn parent_of(&self, node: Handle) -> Option<Handle> {
        let html = self.inner.0.borrow();
        html.tree.get(node).and_then(|n| n.parent()).map(|p| p.id())
    }
}

impl TreeSink for CappedSink {
    type Handle = Handle;
    type Output = Html;
    type ElemName<'a>
        = <HtmlTreeSink as TreeSink>::ElemName<'a>
    where
        Self: 'a;

    fn finish(self) -> Html {
        self.inner.finish()
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {
        let errors = self.shared.errors.get().saturating_add(1);
        self.shared.errors.set(errors);
        if errors > self.max_errors {
            self.freeze(CutReason::Errors);
        }
    }

    fn get_document(&self) -> Handle {
        self.inner.get_document()
    }

    fn elem_name<'a>(&'a self, target: &'a Handle) -> Self::ElemName<'a> {
        self.inner.elem_name(target)
    }

    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> Handle {
        let template = &*name.local == "template";
        self.count(if template { 2 } else { 1 });
        self.inner.create_element(name, attrs, flags)
    }

    fn create_comment(&self, text: StrTendril) -> Handle {
        self.count(1);
        self.inner.create_comment(text)
    }

    fn create_pi(&self, target: StrTendril, data: StrTendril) -> Handle {
        self.count(1);
        self.inner.create_pi(target, data)
    }

    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        if !self.admit_under(*parent) {
            return;
        }
        if matches!(child, NodeOrText::AppendText(_)) && !self.is_text(self.last_child(*parent)) {
            self.count(1);
            if self.frozen() {
                return;
            }
        }
        self.inner.append(parent, child);
    }

    fn append_based_on_parent_node(
        &self,
        element: &Handle,
        prev_element: &Handle,
        child: NodeOrText<Handle>,
    ) {
        // scraper's own version calls its own `append*`, which would skip
        // the caps: route through ours.
        if self.has_parent(*element) {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        public_id: StrTendril,
        system_id: StrTendril,
    ) {
        self.count(1);
        if !self.frozen() {
            self.inner
                .append_doctype_to_document(name, public_id, system_id);
        }
    }

    fn mark_script_already_started(&self, node: &Handle) {
        self.inner.mark_script_already_started(node);
    }

    fn get_template_contents(&self, target: &Handle) -> Handle {
        self.inner.get_template_contents(target)
    }

    fn same_node(&self, x: &Handle, y: &Handle) -> bool {
        self.inner.same_node(x, y)
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.inner.set_quirks_mode(mode);
    }

    fn append_before_sibling(&self, sibling: &Handle, new_node: NodeOrText<Handle>) {
        // The new node lands beside `sibling`, under its parent; a sibling
        // without a parent makes this a no-op in scraper.
        let admitted = self
            .parent_of(*sibling)
            .is_none_or(|parent| self.admit_under(parent));
        if admitted
            && matches!(new_node, NodeOrText::AppendText(_))
            && !self.is_text(self.prev_sibling(*sibling))
        {
            self.count(1);
        }
        if admitted && !self.frozen() {
            self.inner.append_before_sibling(sibling, new_node);
        }
    }

    fn add_attrs_if_missing(&self, target: &Handle, mut attrs: Vec<Attribute>) {
        // A repeated `<html>` or `<body>` adds its attributes to the first:
        // each tag is within the attribute cap, the sum need not be. Keep
        // the element within it too.
        if self.frozen() {
            return;
        }
        let has = {
            let html = self.inner.0.borrow();
            html.tree
                .get(*target)
                .and_then(|n| n.value().as_element().map(|e| e.attrs().count()))
                .unwrap_or(0)
        };
        attrs.truncate(self.max_attrs.saturating_sub(has));
        self.inner.add_attrs_if_missing(target, attrs);
    }

    fn associate_with_form(
        &self,
        target: &Handle,
        form: &Handle,
        _nodes: (&Handle, Option<&Handle>),
    ) {
        if !self.frozen() {
            self.shared.form_owner.borrow_mut().insert(*target, *form);
        }
    }

    fn remove_from_parent(&self, target: &Handle) {
        if !self.frozen() {
            self.inner.remove_from_parent(target);
        }
    }

    fn reparent_children(&self, node: &Handle, new_parent: &Handle) {
        // The adoption agency moves a node's children under a new element;
        // the children land one below `new_parent`. (Their own subtrees move
        // with them; the node cap bounds how often that can happen.)
        if self.admit_under(*new_parent) {
            self.inner.reparent_children(node, new_parent);
        }
    }
}
