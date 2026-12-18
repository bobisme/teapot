//! What a browser visit watches (bn-32o40, bn-34q2l): the page's execution
//! contexts and frames, the sentinel binding's calls, and the dialogs.
//!
//! Fed by [`super::driver::Driver`] with every `DevTools` event of the
//! visit's tab ([`Watch::event`]), in the order the browser sent them.
//!
//! # A call's context comes from the browser
//!
//! `Runtime.bindingCalled` carries the call's argument and the
//! `executionContextId` of the context that called. Everything else is
//! looked up here, in what the browser reported before the call:
//!
//! - the context (`Runtime.executionContextCreated`): its origin, whether it
//!   is its frame's main world (`auxData.isDefault`), and its frame
//!   (`auxData.frameId`); a context destroyed or cleared is forgotten, so a
//!   reused ID names the new context;
//! - the frame (`Page.getFrameTree`, `Page.frameAttached`,
//!   `Page.frameNavigated`, `Page.navigatedWithinDocument`,
//!   `Page.frameDetached`): its URL now and whether it has a parent.
//!
//! The world is `verifier` only for a context the visit made itself
//! ([`Watch::verifier_context`], the ID `Page.createIsolatedWorld`
//! answered), `page` for a frame's main world, and `unknown` for anything
//! else (a context the browser did not describe). The page can call the
//! binding with any argument, but it cannot choose any of these fields.
//!
//! # Bounds
//!
//! Calls past `max_calls` are counted, not kept; an argument past
//! `max_arg_bytes` is cut at a character boundary and counted. At most
//! [`MAX_CONTEXTS`] contexts and [`MAX_FRAMES`] frames are tracked (a call
//! from one past the bound is `unknown`); dialogs past
//! `teapot_api::commands::browser_visit::MAX_DIALOGS` are counted.
//!
//! Owner: bn-34q2l.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::browser_visit::{MAX_DIALOGS, world};
use time::OffsetDateTime;

use crate::clock::SharedClock;

pub use teapot_api::commands::browser_visit::VERIFIER_WORLD;

/// Execution contexts tracked at once.
pub const MAX_CONTEXTS: usize = 4_096;

/// Frames tracked at once.
pub const MAX_FRAMES: usize = 1_024;

/// Characters kept of an origin or a frame URL.
const MAX_URL: usize = 8_192;

/// Characters kept of a dialog's message.
pub const MAX_DIALOG_MESSAGE: usize = 256;

/// Bytes of a frame or context ID kept; a longer one is not tracked.
const MAX_ID: usize = 128;

fn cap(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// `s` cut to at most `max` bytes at a character boundary.
fn cut_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn short<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|s| s.len() <= MAX_ID)
}

#[derive(Debug, Clone)]
struct Context {
    origin: String,
    frame: Option<String>,
    main_world: bool,
}

#[derive(Debug, Clone)]
struct Frame {
    url: String,
    parent: Option<String>,
}

/// One binding call as the browser reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenCall {
    /// Its order among all calls received (1 first).
    pub seq: u64,
    /// The argument, cut to `max_arg_bytes`.
    pub arg: String,
    /// The argument's whole length.
    pub arg_bytes: u64,
    /// It was cut.
    pub arg_cut: bool,
    /// `page`, `verifier` or `unknown`.
    pub world: &'static str,
    /// The context's origin.
    pub origin: Option<String>,
    /// The context's frame's URL now.
    pub frame_url: Option<String>,
    /// That frame has no parent.
    pub top: Option<bool>,
    /// When it was received.
    pub at: OffsetDateTime,
    /// Since the watch's start ([`Watch::start_at`]).
    pub after: Duration,
}

/// One dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenDialog {
    /// `alert`, `confirm`, `prompt`, `beforeunload`.
    pub kind: String,
    /// The message, capped.
    pub message: String,
    /// The page's URL.
    pub url: String,
    /// When it was received.
    pub at: OffsetDateTime,
}

/// The watch of one visit (module docs).
#[derive(Debug)]
pub struct Watch {
    binding: Option<String>,
    max_calls: usize,
    max_arg_bytes: usize,
    start: Duration,
    contexts: BTreeMap<i64, Context>,
    verifier: BTreeSet<i64>,
    frames: BTreeMap<String, Frame>,
    calls: Vec<SeenCall>,
    calls_total: u64,
    calls_dropped: u64,
    args_cut: u64,
    verifier_calls: u64,
    dialogs: Vec<SeenDialog>,
    dialogs_total: u64,
}

impl Watch {
    /// A watch for `binding` (none: dialogs and frames only), counting time
    /// from `start` (the engine clock's monotonic reading).
    #[must_use]
    pub fn new(
        binding: Option<&str>,
        max_calls: usize,
        max_arg_bytes: usize,
        start: Duration,
    ) -> Self {
        Self {
            binding: binding.map(str::to_owned),
            max_calls,
            max_arg_bytes,
            start,
            contexts: BTreeMap::new(),
            verifier: BTreeSet::new(),
            frames: BTreeMap::new(),
            calls: Vec::new(),
            calls_total: 0,
            calls_dropped: 0,
            args_cut: 0,
            verifier_calls: 0,
            dialogs: Vec::new(),
            dialogs_total: 0,
        }
    }

    /// The binding's name.
    #[must_use]
    pub fn binding(&self) -> Option<&str> {
        self.binding.as_deref()
    }

    /// Counts time from `start` from now on.
    pub const fn start_at(&mut self, start: Duration) {
        self.start = start;
    }

    /// The context `id` is one the visit made for its own call.
    pub fn verifier_context(&mut self, id: i64) {
        if self.verifier.len() < MAX_CONTEXTS {
            self.verifier.insert(id);
        }
    }

    /// Calls received from the visit's own world.
    #[must_use]
    pub const fn verifier_calls(&self) -> u64 {
        self.verifier_calls
    }

    /// The calls kept, in the order received.
    #[must_use]
    pub fn calls(&self) -> &[SeenCall] {
        &self.calls
    }

    /// Every call received.
    #[must_use]
    pub const fn calls_total(&self) -> u64 {
        self.calls_total
    }

    /// Calls past `max_calls`.
    #[must_use]
    pub const fn calls_dropped(&self) -> u64 {
        self.calls_dropped
    }

    /// Calls whose argument was cut.
    #[must_use]
    pub const fn args_cut(&self) -> u64 {
        self.args_cut
    }

    /// The dialogs kept.
    #[must_use]
    pub fn dialogs(&self) -> &[SeenDialog] {
        &self.dialogs
    }

    /// Every dialog.
    #[must_use]
    pub const fn dialogs_total(&self) -> u64 {
        self.dialogs_total
    }

    /// Reads a `Page.getFrameTree` frame tree (`frameTree`).
    pub fn frame_tree(&mut self, tree: &Value, parent: Option<&str>) {
        let frame = tree.get("frame").unwrap_or(&Value::Null);
        let Some(id) = short(frame, "/id") else {
            return;
        };
        let url = frame.get("url").and_then(Value::as_str).unwrap_or("");
        self.set_frame(id, url, parent.map(str::to_owned));
        if let Some(children) = tree.get("childFrames").and_then(Value::as_array) {
            let id = id.to_owned();
            for child in children.iter().take(MAX_FRAMES) {
                self.frame_tree(child, Some(&id));
            }
        }
    }

    fn set_frame(&mut self, id: &str, url: &str, parent: Option<String>) {
        if self.frames.len() >= MAX_FRAMES && !self.frames.contains_key(id) {
            return;
        }
        self.frames.insert(
            id.to_owned(),
            Frame {
                url: cap(url, MAX_URL),
                parent,
            },
        );
    }

    /// One event of the visit's tab.
    pub fn event(&mut self, method: &str, params: &Value, clock: &SharedClock) {
        match method {
            "Runtime.executionContextCreated" => {
                let context = params.get("context").unwrap_or(&Value::Null);
                let Some(id) = context.get("id").and_then(Value::as_i64) else {
                    return;
                };
                if self.contexts.len() >= MAX_CONTEXTS && !self.contexts.contains_key(&id) {
                    return;
                }
                let origin = context
                    .get("origin")
                    .and_then(Value::as_str)
                    .map_or_else(String::new, |o| cap(o, MAX_URL));
                let main_world = context
                    .pointer("/auxData/isDefault")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let frame = short(context, "/auxData/frameId").map(str::to_owned);
                self.contexts.insert(
                    id,
                    Context {
                        origin,
                        frame,
                        main_world,
                    },
                );
            }
            "Runtime.executionContextDestroyed" => {
                if let Some(id) = params.get("executionContextId").and_then(Value::as_i64) {
                    self.contexts.remove(&id);
                }
            }
            "Runtime.executionContextsCleared" => self.contexts.clear(),
            "Page.frameAttached" => {
                if let Some(id) = short(params, "/frameId") {
                    let parent = short(params, "/parentFrameId").map(str::to_owned);
                    if !self.frames.contains_key(id) {
                        self.set_frame(id, "", parent);
                    }
                }
            }
            "Page.frameNavigated" => {
                let frame = params.get("frame").unwrap_or(&Value::Null);
                if let Some(id) = short(frame, "/id") {
                    let url = frame.get("url").and_then(Value::as_str).unwrap_or("");
                    let parent = short(frame, "/parentId").map(str::to_owned);
                    self.set_frame(id, url, parent);
                }
            }
            "Page.navigatedWithinDocument" => {
                if let Some(id) = short(params, "/frameId")
                    && let Some(url) = params.get("url").and_then(Value::as_str)
                    && let Some(frame) = self.frames.get_mut(id)
                {
                    frame.url = cap(url, MAX_URL);
                }
            }
            "Page.frameDetached" => {
                if let Some(id) = short(params, "/frameId") {
                    self.frames.remove(id);
                }
            }
            "Page.javascriptDialogOpening" => {
                self.dialogs_total = self.dialogs_total.saturating_add(1);
                if self.dialogs.len() < MAX_DIALOGS {
                    let text = |key: &str| params.get(key).and_then(Value::as_str).unwrap_or("");
                    self.dialogs.push(SeenDialog {
                        kind: cap(text("type"), 32),
                        message: cap(text("message"), MAX_DIALOG_MESSAGE),
                        url: cap(text("url"), MAX_URL),
                        at: clock.now_utc(),
                    });
                }
            }
            "Runtime.bindingCalled" => self.binding_called(params, clock),
            _ => {}
        }
    }

    fn binding_called(&mut self, params: &Value, clock: &SharedClock) {
        let Some(binding) = self.binding.as_deref() else {
            return;
        };
        if params.get("name").and_then(Value::as_str) != Some(binding) {
            return;
        }
        self.calls_total = self.calls_total.saturating_add(1);
        let id = params.get("executionContextId").and_then(Value::as_i64);
        let context = id.and_then(|id| self.contexts.get(&id));
        let world = match (id, context) {
            (Some(id), Some(_)) if self.verifier.contains(&id) => world::VERIFIER,
            (_, Some(c)) if c.main_world => world::PAGE,
            _ => world::UNKNOWN,
        };
        if world == world::VERIFIER {
            self.verifier_calls = self.verifier_calls.saturating_add(1);
        }
        if self.calls.len() >= self.max_calls {
            self.calls_dropped = self.calls_dropped.saturating_add(1);
            return;
        }
        let payload = params.get("payload").and_then(Value::as_str).unwrap_or("");
        let kept = cut_bytes(payload, self.max_arg_bytes);
        let arg_cut = kept.len() < payload.len();
        if arg_cut {
            self.args_cut = self.args_cut.saturating_add(1);
        }
        let frame = context
            .and_then(|c| c.frame.as_deref())
            .and_then(|f| self.frames.get(f));
        self.calls.push(SeenCall {
            seq: self.calls_total,
            arg: kept.to_owned(),
            arg_bytes: payload.len() as u64,
            arg_cut,
            world,
            origin: context.map(|c| c.origin.clone()),
            frame_url: frame.map(|f| f.url.clone()),
            top: frame.map(|f| f.parent.is_none()),
            at: clock.now_utc(),
            after: clock.monotonic().saturating_sub(self.start),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::clock::SystemClock;

    fn clock() -> SharedClock {
        Arc::new(SystemClock::new())
    }

    fn watch() -> Watch {
        let mut w = Watch::new(Some("s1"), 2, 8, Duration::ZERO);
        let tree = json!({
            "frame": {"id": "TOP", "url": "http://a.test/page"},
            "childFrames": [{"frame": {"id": "SUB", "url": "http://a.test/frame"}}]
        });
        w.frame_tree(&tree, None);
        let c = clock();
        for (id, frame, default) in [(1, "TOP", true), (2, "SUB", true), (3, "TOP", false)] {
            w.event(
                "Runtime.executionContextCreated",
                &json!({"context": {"id": id, "origin": "http://a.test", "name": "",
                    "auxData": {"isDefault": default, "type": if default {"default"} else {"isolated"}, "frameId": frame}}}),
                &c,
            );
        }
        w
    }

    fn call(w: &mut Watch, context: i64, payload: &str) {
        w.event(
            "Runtime.bindingCalled",
            &json!({"name": "s1", "payload": payload, "executionContextId": context}),
            &clock(),
        );
    }

    #[test]
    fn the_world_origin_and_frame_come_from_the_browsers_reports() {
        let mut w = watch();
        w.verifier_context(3);
        call(&mut w, 1, "a");
        call(&mut w, 3, "b");
        let calls = w.calls();
        assert_eq!(calls[0].world, world::PAGE);
        assert_eq!(calls[0].frame_url.as_deref(), Some("http://a.test/page"));
        assert_eq!(calls[0].top, Some(true));
        assert_eq!(calls[0].origin.as_deref(), Some("http://a.test"));
        assert_eq!(calls[1].world, world::VERIFIER);
        assert_eq!(w.verifier_calls(), 1);
    }

    #[test]
    fn a_subframe_is_not_top_and_an_isolated_world_not_made_by_the_visit_is_unknown() {
        let mut w = watch();
        call(&mut w, 2, "a");
        call(&mut w, 3, "b");
        assert_eq!(w.calls()[0].top, Some(false));
        assert_eq!(
            w.calls()[0].frame_url.as_deref(),
            Some("http://a.test/frame")
        );
        assert_eq!(w.calls()[1].world, world::UNKNOWN);
    }

    #[test]
    fn a_destroyed_context_is_unknown_and_another_bindings_call_is_ignored() {
        let mut w = watch();
        w.event(
            "Runtime.executionContextDestroyed",
            &json!({"executionContextId": 1}),
            &clock(),
        );
        call(&mut w, 1, "a");
        w.event(
            "Runtime.bindingCalled",
            &json!({"name": "other", "payload": "x", "executionContextId": 2}),
            &clock(),
        );
        assert_eq!(w.calls_total(), 1);
        assert_eq!(w.calls()[0].world, world::UNKNOWN);
        assert_eq!(w.calls()[0].origin, None);
    }

    #[test]
    fn calls_and_arguments_past_the_caps_are_counted() {
        let mut w = watch();
        call(&mut w, 1, "0123456789");
        call(&mut w, 1, "ééé\u{1F600}");
        call(&mut w, 1, "c");
        assert_eq!(w.calls().len(), 2);
        assert_eq!(w.calls_total(), 3);
        assert_eq!(w.calls_dropped(), 1);
        assert_eq!(w.args_cut(), 2);
        assert_eq!(w.calls()[0].arg, "01234567");
        assert_eq!(w.calls()[0].arg_bytes, 10);
        // Cut at a character boundary.
        assert_eq!(w.calls()[1].arg, "ééé");
        assert!(w.calls()[1].arg_cut);
    }

    #[test]
    fn a_navigated_frame_reports_its_new_url() {
        let mut w = watch();
        w.event(
            "Page.frameNavigated",
            &json!({"frame": {"id": "SUB", "parentId": "TOP", "url": "http://a.test/next"}}),
            &clock(),
        );
        call(&mut w, 2, "a");
        assert_eq!(
            w.calls()[0].frame_url.as_deref(),
            Some("http://a.test/next")
        );
        assert_eq!(w.calls()[0].top, Some(false));
    }
}
