//! What the recorder does to every text and JSON value before the store
//! sees it: redact, then cut.
//!
//! The store writes what it is given and refuses a value over its bound
//! (layout rule 8). So the recorder redacts first (the engine's one
//! redactor, `teapot_store::export::redact`: secret formats anywhere in
//! a text, and the value of a sensitive key in JSON) and cuts second, at a
//! character boundary, with a visible mark. Order matters: cutting first
//! could split a credential in two halves that no pattern recognises.
//!
//! bn-s7kt3: every text is kept by one rule, [`kept`] (the rule bn-bpe4
//! made for a blind finding's callback fields). A text over
//! [`SCAN_FACTOR`] times its bound is too long to scrub whole, and it is
//! withheld whole ([`WITHHELD`]), never cut roughly first. Any other text
//! is scrubbed whole and only the scrubbed text is cut. A cut text that
//! scrubbing again would change (a cut at the edge of a mask) is withheld
//! too, so a kept text is final: cleaning it again leaves it as it is.

use serde_json::{Map, Value};
use teapot_store::export::redact::{MASK, Redactor};

/// What marks a cut text.
pub const CUT_MARK: &str = " [cut]";

/// bn-s7kt3: a text is scrubbed whole when it is at most this many times
/// its bound; a longer one is withheld ([`kept`]).
pub const SCAN_FACTOR: usize = 4;

/// bn-bpe4 (review th-zpzef8), bn-s7kt3: what takes the place of a text
/// that could not be scrubbed whole and then cut (cut to the text's bound
/// when that is shorter).
pub const WITHHELD: &str = "[withheld: too long]";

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

    /// `text` redacted and then at most `max` bytes, by the one rule
    /// ([`kept`]): withheld when it is over [`SCAN_FACTOR`] times `max`,
    /// else scrubbed whole and cut with [`CUT_MARK`]. The flag is true when
    /// it was cut or withheld.
    #[must_use]
    pub fn text(&self, text: &str, max: usize) -> (String, bool) {
        kept(
            &|t| self.redactor.text(t),
            text,
            max.saturating_mul(SCAN_FACTOR),
            &|t| cut(t, max),
        )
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

/// bn-s7kt3: the one way a finding's or a lead's text is kept (bn-bpe4's
/// rule for a blind finding's callback fields, review th-zpzef8, made the
/// rule for every text):
///
/// 1. A text longer than `whole` bytes is withheld whole ([`WITHHELD`],
///    through `cut`).
/// 2. Otherwise it is scrubbed whole (`scrub`, the recorder's redactor),
///    and only the scrubbed text is cut (`cut`, which says whether it cut).
/// 3. A result that scrubbing again would change (a cut at the edge of a
///    mask) is withheld too. So a later cleaning leaves a kept text as it
///    is.
///
/// Never cut, then scrub: a cut can split a credential from what the
/// redactor needs to see it (`user:secret@host` cut before its `@`, a key
/// cut in half). The flag is true when the text was cut or withheld.
pub fn kept(
    scrub: &dyn Fn(&str) -> String,
    text: &str,
    whole: usize,
    cut: &dyn Fn(&str) -> (String, bool),
) -> (String, bool) {
    let withheld = || (cut(WITHHELD).0, true);
    if text.len() > whole {
        return withheld();
    }
    let clean = scrub(text);
    let (kept, was_cut) = cut(&clean);
    if scrub(&kept) != kept {
        return withheld();
    }
    (kept, was_cut)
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
        let long = "\u{e9}".repeat(60);
        let (t, cut) = c.text(&long, 31);
        assert!(cut && t.len() <= 31 && t.ends_with(CUT_MARK), "{t:?}");
        // bn-s7kt3: over the scan limit, withheld whole: never cut first.
        let huge = format!("{AWS} {}", "word ".repeat(100_000));
        assert_eq!(c.text(&huge, 64), (WITHHELD.to_owned(), true));
        // A bound shorter than WITHHELD: withheld, the mark cut to the bound.
        let (t, cut) = c.text(&"x".repeat(40), 9);
        assert!(cut && t.len() <= 9, "{t:?}");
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

    /// Secrets the rules mask whole in a text: the text around one, and
    /// the secret.
    const SECRETS: &[(&str, &str)] = &[
        ("/https://alice:TopSecret123@host/", "TopSecret123"),
        ("/https://alice:TopSecret123%40host/", "TopSecret123"),
        (" AKIAIOSFODNN7EXAMPLE ", "AKIAIOSFODNN7EXAMPLE"),
        (
            "\nAuthorization: Bearer Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5\n",
            "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5",
        ),
    ];

    /// Every 4-byte piece of `secret` that `shown` holds.
    fn pieces_of(secret: &str, shown: &str) -> Vec<String> {
        secret
            .as_bytes()
            .windows(4)
            .filter_map(|w| std::str::from_utf8(w).ok())
            .filter(|w| shown.contains(w))
            .map(str::to_owned)
            .collect()
    }

    /// The bound of the proptest's text.
    const MAX: usize = 256;

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1024))]

        /// bn-s7kt3: a secret at every offset around a cut, after filler
        /// JSON writes long or short, multi-byte or a space. The cut is the
        /// final one (at `MAX`) or the old rough one (at `SCAN_FACTOR`
        /// times `MAX`), there after a long URL password the rules mask,
        /// so that what is left once it is masked fits `MAX` and a piece of
        /// the secret cut from what the redactor needs would be kept. No 4-byte piece
        /// of the secret is in the kept text, which is at most `MAX` bytes.
        #[test]
        fn no_piece_of_a_secret_survives_the_cut_at_any_offset(
            rough in proptest::bool::ANY,
            into in 0_usize..64,
            filler in proptest::sample::select(vec!['x', '"', '\u{1}', '\u{e9}', ' ']),
            which in 0_usize..SECRETS.len(),
        ) {
            let c = Cleaner::standard();
            let (tail, secret) = SECRETS[which];
            // The cut falls `into` bytes after 4 bytes before the tail.
            let (at, head) = if rough {
                let at = SCAN_FACTOR * MAX;
                (at, format!("https://u:{}@h\n", "c".repeat(at - 64 - 14)))
            } else {
                (MAX, String::new())
            };
            let pad = (at + 4).saturating_sub(into + head.len());
            let text = format!(
                "{head}{}{tail}",
                filler.to_string().repeat(pad / filler.len_utf8())
            );
            proptest::prop_assume!(!c.scrub(&text).contains(secret));
            let (kept, _) = c.text(&text, MAX);
            proptest::prop_assert!(pieces_of(secret, &kept).is_empty(), "{kept:?}");
            proptest::prop_assert!(kept.len() <= MAX, "{}", kept.len());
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
