//! What the recorder does to every text and JSON value before the store
//! sees it: redact, then cut.
//!
//! The store writes what it is given and refuses a value over its bound
//! (layout rule 8). So the recorder redacts first (the engine's one
//! redactor, `teapot_store::export::redact`: secret formats anywhere in
//! a text, and the value of a sensitive key in JSON) and cuts second, at a
//! character boundary, with a visible mark. Order matters: cutting first
//! could split a credential in two halves that no pattern recognises.
//! A text far over its bound is first cut roughly (to a multiple of the
//! bound, at a space when there is one near) so the patterns never scan
//! megabytes; that cut also happens at a boundary a credential rarely
//! spans, and the second pass sees only whole tokens.

use serde_json::{Map, Value};
use teapot_store::export::redact::{MASK, Redactor};

/// What marks a cut text.
pub const CUT_MARK: &str = " [cut]";

/// Texts are scanned up to this many times their bound before the cut.
const SCAN_FACTOR: usize = 4;

/// How far back from a rough cut a space is looked for.
const SPACE_WINDOW: usize = 256;

/// Longest key kept in a JSON object, in bytes.
const MAX_KEY: usize = 256;

/// Longest string inside a JSON value, in bytes.
pub const MAX_STRING: usize = 4 * 1024;

/// Deepest JSON kept; below it a value is the mark.
const MAX_DEPTH: usize = 12;

/// Most JSON nodes (values and keys) kept from one value.
const MAX_NODES: usize = 4_000;

/// Most elements of one array kept.
const MAX_ARRAY: usize = 256;

/// What took the place of a value that had to be dropped whole.
fn dropped() -> Value {
    Value::String(CUT_MARK.trim_start().to_owned())
}

/// The redactor and the rules around it.
#[derive(Debug, Clone, Default)]
pub struct Cleaner {
    redactor: Redactor,
}

/// How a JSON value is read.
#[derive(Clone, Copy)]
enum Keys {
    /// The value of a sensitive key is masked whole (detail, notes).
    Sensitive,
    /// Only strings are scrubbed; keys are structure (a point's JSON).
    Plain,
}

/// The state of one walk.
struct Walk {
    nodes: usize,
    cut: bool,
}

impl Cleaner {
    /// The standard rules.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            redactor: Redactor::standard(),
        }
    }

    /// `text` redacted and then at most `max` bytes. The flag is true when
    /// it was cut.
    #[must_use]
    pub fn text(&self, text: &str, max: usize) -> (String, bool) {
        let scan = max.saturating_mul(SCAN_FACTOR);
        let rough = if text.len() > scan {
            let end = floor(text, scan);
            let head = &text[..end];
            let back = floor(head, head.len().saturating_sub(SPACE_WINDOW));
            // Back up to the last space in the window, so a token is not
            // cut in half; none: keep the rough cut.
            head[back..].rfind(' ').map_or(head, |i| &head[..back + i])
        } else {
            text
        };
        let clean = self.redactor.text(rough);
        let (clean, cut) = cut(&clean, max);
        (clean, cut || rough.len() < text.len())
    }

    /// bn-bpe4 (review th-zpzef8): `text` redacted whole, nothing cut. The
    /// caller bounds the length first (withholds a text too long to scrub
    /// whole) and cuts only what this returns.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        self.redactor.text(text)
    }

    /// A JSON value redacted, bounded in depth, nodes, array length and
    /// string length. An object stays an object. `keys` says whether the
    /// value of a sensitive key is masked. The flag is true when anything
    /// was dropped or cut.
    fn value(&self, value: &Value, keys: Keys) -> (Value, bool) {
        let mut walk = Walk {
            nodes: 0,
            cut: false,
        };
        let out = self.walk(value, keys, 0, &mut walk);
        (out, walk.cut)
    }

    fn walk(&self, value: &Value, keys: Keys, depth: usize, walk: &mut Walk) -> Value {
        walk.nodes += 1;
        if walk.nodes > MAX_NODES || depth > MAX_DEPTH {
            walk.cut = true;
            return dropped();
        }
        match value {
            Value::String(s) => {
                let (text, cut) = self.text(s, MAX_STRING);
                walk.cut |= cut;
                Value::String(text)
            }
            Value::Array(items) => {
                if items.len() > MAX_ARRAY {
                    walk.cut = true;
                }
                Value::Array(
                    items
                        .iter()
                        .take(MAX_ARRAY)
                        .map(|v| self.walk(v, keys, depth + 1, walk))
                        .collect(),
                )
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, v) in map {
                    walk.nodes += 1;
                    if walk.nodes > MAX_NODES {
                        walk.cut = true;
                        break;
                    }
                    let (key_text, key_cut) = self.text(key, MAX_KEY);
                    walk.cut |= key_cut;
                    let hide = matches!(keys, Keys::Sensitive)
                        && self.redactor.is_sensitive_name(key.as_bytes())
                        && !matches!(v, Value::Null | Value::Bool(_));
                    let kept = if hide {
                        Value::String(String::from_utf8_lossy(MASK).into_owned())
                    } else {
                        self.walk(v, keys, depth + 1, walk)
                    };
                    out.insert(key_text, kept);
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    /// A JSON object for a `detail` or a `note`: sensitive keys masked,
    /// strings scrubbed, bounded. A value that is not an object is wrapped
    /// as `{"value": ...}` (`null` is `{}`); one still over `max` bytes
    /// once written becomes `{"cut": true, "bytes": N}`.
    #[must_use]
    pub fn object(&self, value: &Value, max: usize) -> (Value, bool) {
        let wrapped;
        let value = match value {
            Value::Object(_) => value,
            Value::Null => {
                wrapped = Value::Object(Map::new());
                &wrapped
            }
            other => {
                let mut m = Map::new();
                m.insert("value".to_owned(), other.clone());
                wrapped = Value::Object(m);
                &wrapped
            }
        };
        self.fit(self.value(value, Keys::Sensitive), max)
    }

    /// A point's JSON: like [`Cleaner::object`] but keys are structure, so
    /// only strings are scrubbed.
    #[must_use]
    pub fn point(&self, value: &Value, max: usize) -> (Value, bool) {
        self.fit(self.value(value, Keys::Plain), max)
    }

    #[allow(clippy::unused_self)] // part of the cleaner's surface, kept beside its peers
    fn fit(&self, (value, cut): (Value, bool), max: usize) -> (Value, bool) {
        let bytes = serde_json::to_string(&value).map_or(usize::MAX, |t| t.len());
        if bytes <= max {
            return (value, cut);
        }
        let mut m = Map::new();
        m.insert("cut".to_owned(), Value::Bool(true));
        m.insert("bytes".to_owned(), Value::from(bytes as u64));
        (Value::Object(m), true)
    }
}

/// The largest char boundary of `text` at or below `at`.
fn floor(text: &str, at: usize) -> usize {
    let mut i = at.min(text.len());
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// `text` at most `max` bytes, ending in [`CUT_MARK`] when it was cut.
#[must_use]
pub fn cut(text: &str, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text.to_owned(), false);
    }
    let keep = floor(text, max.saturating_sub(CUT_MARK.len()));
    let mut out = String::with_capacity(max);
    out.push_str(&text[..keep]);
    if max >= CUT_MARK.len() {
        out.push_str(CUT_MARK);
    }
    (out, true)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const AWS: &str = "AKIAIOSFODNN7EXAMPLE";

    #[test]
    fn a_text_is_redacted_then_cut_at_a_character_boundary_with_a_mark() {
        let c = Cleaner::standard();
        let (t, cut) = c.text(&format!("key {AWS} here"), 100);
        assert!(!cut && !t.contains(AWS) && t.contains("[REDACTED]"), "{t}");
        let long = "\u{e9}".repeat(100);
        let (t, cut) = c.text(&long, 31);
        assert!(cut && t.len() <= 31 && t.ends_with(CUT_MARK), "{t:?}");
        // Over the scan limit: still bounded, and a secret near the front is masked.
        let huge = format!("{AWS} {}", "word ".repeat(100_000));
        let (t, cut) = c.text(&huge, 64);
        assert!(cut && t.len() <= 64 && !t.contains(AWS), "{t}");
    }

    /// bn-13yf round 16 (th-1b61vc): a stored finding's text reads a field
    /// by the one header-kind decision: every cookie of a `Cookie` field and
    /// every parameter of a lookalike `Authorization` lose their values, in
    /// the thread's cases and in the whole header-kind matrix, and a string
    /// of a stored object is read the same way.
    #[test]
    fn a_stored_text_masks_every_field_by_its_kind() {
        use teapot_core::redact::scan;
        let c = Cleaner::standard();
        let cases = scan::field_cases();
        let mut leaked = Vec::new();
        for case in &cases {
            let (t, _) = c.text(&case.text, 4096);
            let (o, _) = c.object(&json!({ "note": case.text }), 8192);
            let o = o.to_string();
            if case.secrets.iter().any(|s| t.contains(s) || o.contains(s)) {
                leaked.push(format!("{} -> {t} / {o}", case.text));
            }
        }
        assert!(
            leaked.is_empty(),
            "{} of {} leak:\n{}",
            leaked.len(),
            cases.len(),
            leaked[..leaked.len().min(5)].join("\n")
        );
        let (t, _) = c.text("sent Cookie: first=C1X16; second=C2X16", 1000);
        assert_eq!(t, "sent Cookie: first=[REDACTED]; second=[REDACTED]");
        let (t, _) = c.text(
            "sent Authorizati\u{43e}n: Digest realm=RLM16X, nonce=NNC16X",
            1000,
        );
        assert_eq!(t, "sent Authorizati\u{43e}n: Digest [REDACTED]");
        let (t, _) = c.text("got Set-Cookie: sid=SID16X; Path=/; HttpOnly", 1000);
        assert_eq!(t, "got Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly");
    }

    #[test]
    fn a_secret_that_would_be_split_by_the_cut_is_masked_first() {
        let c = Cleaner::standard();
        let text = format!("{}{AWS}", "x ".repeat(10));
        // Cut right through the key: the key is masked before the cut, so no half of it is left.
        for max in 20..text.len() {
            let (t, _) = c.text(&text, max);
            assert!(!t.contains("AKIAIOSF"), "max {max}: {t}");
        }
    }

    #[test]
    fn json_masks_sensitive_keys_and_scrubs_strings_at_any_depth() {
        let c = Cleaner::standard();
        let v = json!({
            "api_key": "plain-value-123",
            "ok": true,
            "n": { "list": [ {"password": 12345}, format!("tok {AWS}") ], "token": null },
        });
        let (out, _) = c.object(&v, 64 * 1024);
        let text = out.to_string();
        assert!(
            !text.contains("plain-value-123") && !text.contains(AWS),
            "{text}"
        );
        assert!(!text.contains("12345"), "{text}");
        assert_eq!(out["api_key"], "[REDACTED]");
        assert_eq!(out["ok"], true);
        assert_eq!(out["n"]["token"], Value::Null);
    }

    #[test]
    fn a_point_keeps_its_keys_and_scrubs_its_strings() {
        let c = Cleaner::standard();
        let v = json!({ "location": "query", "name": format!("q:{AWS}"), "address": {"key": "x"} });
        let (out, _) = c.point(&v, 64 * 1024);
        assert_eq!(out["address"]["key"], "x");
        assert!(!out.to_string().contains(AWS));
    }

    #[test]
    fn hostile_json_is_bounded_and_stays_an_object() {
        let c = Cleaner::standard();
        let mut deep = json!("leaf");
        for _ in 0..500 {
            deep = json!({ "a": deep });
        }
        let (out, cut) = c.object(&deep, 64 * 1024);
        assert!(cut && out.is_object());
        let wide: Vec<Value> = (0..100_000).map(|i| json!(i)).collect();
        let (out, cut) = c.object(&json!({ "xs": wide }), 64 * 1024);
        assert!(cut && out["xs"].as_array().is_some_and(|a| a.len() <= MAX_ARRAY));
        let many: Map<String, Value> = (0..50_000)
            .map(|i| (format!("k{i}"), json!("v".repeat(50))))
            .collect();
        let (out, cut) = c.object(&Value::Object(many), 64 * 1024);
        assert!(cut && out.is_object());
        assert!(serde_json::to_string(&out).expect("json").len() <= 64 * 1024);
        // Not an object: wrapped.
        assert_eq!(c.object(&json!(7), 1024).0, json!({ "value": 7 }));
        assert_eq!(c.object(&Value::Null, 1024).0, json!({}));
        // Over the bound once written: a small stand-in.
        let (out, cut) = c.object(
            &json!({ "a": "b".repeat(3000), "c": "d".repeat(3000) }),
            100,
        );
        assert!(cut && out["cut"] == true);
    }
}
