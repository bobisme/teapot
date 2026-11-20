//! `replace`: regex or literal on body or headers, buffered phase only.
//!
//! A literal pattern is searched as an escaped regex (linear time, no
//! backtracking), its replacement inserted as written; a regex pattern may
//! name groups in its replacement (`$1`, `${name}`). Both work on bytes, so a
//! body that is not UTF-8 is searched too. Output is bounded: a replacement
//! that would grow the text past [`MAX_OUTPUT`] (a short pattern, a long
//! replacement) leaves it unchanged.
//!
//! - **Body**: the buffered body as it is on the wire. A body with a
//!   `Content-Encoding` other than `identity` is skipped (the flow gets the
//!   tag `rule-skipped:<name>`): replacing inside compressed bytes would
//!   corrupt it. A streamed body is never seen (the flow says
//!   `body-stages-skipped`).
//! - **Headers**: each header value on its own; a result holding CR, LF or
//!   NUL is not written.
//!
//! Owner: bn-g4f.

use regex::bytes::{Regex, RegexBuilder};
use teapot_core::flow::Headers;
use teapot_store::config::rules::{REGEX_SIZE_LIMIT, Rule, compile_regex};

/// The longest text a replacement may produce.
pub const MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// The longest header value a replacement may produce.
pub const MAX_HEADER_OUTPUT: usize = 64 * 1024;

/// A compiled `replace` rule.
#[derive(Debug, Clone)]
pub struct Replace {
    finder: Regex,
    with: Vec<u8>,
    expand: bool,
}

/// What [`Replace::apply`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// No match.
    Unchanged,
    /// The new text.
    Changed(Vec<u8>),
    /// The result would pass the bound; nothing changed.
    TooLarge,
}

impl Replace {
    /// Compiles `rule`'s `pattern`, `replacement` and `regex`.
    ///
    /// # Errors
    ///
    /// The regex error, in words.
    pub fn new(rule: &Rule) -> Result<Self, String> {
        let pattern = rule.pattern.as_deref().unwrap_or_default();
        let finder = if rule.regex {
            compile_regex(pattern)?
        } else {
            RegexBuilder::new(&regex::escape(pattern))
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|e| format!("`pattern`: {e}"))?
        };
        Ok(Self {
            finder,
            with: rule.replacement.clone().unwrap_or_default().into_bytes(),
            expand: rule.regex,
        })
    }

    /// Replaces every match in `input`, producing at most `max` bytes.
    #[must_use]
    pub fn apply(&self, input: &[u8], max: usize) -> Applied {
        let mut out = Vec::new();
        let mut last = 0;
        let mut any = false;
        for caps in self.finder.captures_iter(input) {
            let Some(whole) = caps.get(0) else { continue };
            out.extend_from_slice(&input[last..whole.start()]);
            if self.expand {
                caps.expand(&self.with, &mut out);
            } else {
                out.extend_from_slice(&self.with);
            }
            last = whole.end();
            any = true;
            if out.len() > max {
                return Applied::TooLarge;
            }
        }
        if !any {
            return Applied::Unchanged;
        }
        out.extend_from_slice(&input[last..]);
        if out.len() > max {
            return Applied::TooLarge;
        }
        if out == input {
            Applied::Unchanged
        } else {
            Applied::Changed(out)
        }
    }

    /// Replaces in every header value; true when one changed.
    pub fn apply_headers(&self, headers: &mut Headers) -> bool {
        let mut changed = false;
        let mut out = Headers::default();
        for header in headers.iter() {
            let value = match self.apply(header.value(), MAX_HEADER_OUTPUT) {
                Applied::Changed(v) if !v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) => {
                    changed = true;
                    v
                }
                _ => header.value().to_vec(),
            };
            out.push(header.name().to_vec(), value);
        }
        if changed {
            *headers = out;
        }
        changed
    }
}

/// True when `headers` declare a content coding other than `identity`.
#[must_use]
pub fn is_encoded(headers: &Headers) -> bool {
    headers.get_all(b"content-encoding").any(|v| {
        v.split(|&b| b == b',').any(|c| {
            let c = c.trim_ascii();
            !c.is_empty() && !c.eq_ignore_ascii_case(b"identity")
        })
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use teapot_store::config::rules::Kind;

    use super::*;

    fn rule(pattern: &str, with: &str, regex: bool) -> Replace {
        let mut r = Rule::new("r", Kind::Replace);
        r.pattern = Some(pattern.to_owned());
        r.replacement = Some(with.to_owned());
        r.regex = regex;
        Replace::new(&r).expect("compile")
    }

    #[test]
    fn literal_and_regex() {
        let lit = rule("a.b", "[$1]", false);
        assert_eq!(
            lit.apply(b"xa.bya.b axb", 100),
            Applied::Changed(b"x[$1]y[$1] axb".to_vec())
        );
        assert_eq!(lit.apply(b"none", 100), Applied::Unchanged);
        let re = rule("a(b+)", "<$1>", true);
        assert_eq!(
            re.apply(b"abbb ab a", 100),
            Applied::Changed(b"<bbb> <b> a".to_vec())
        );
        // Bytes that are not UTF-8 are searched too.
        assert_eq!(
            lit.apply(b"\xffa.b\xfe", 100),
            Applied::Changed(b"\xff[$1]\xfe".to_vec())
        );
    }

    #[test]
    fn output_is_bounded() {
        let grow = rule("a", "aaaaaaaaaa", false);
        assert_eq!(grow.apply(&[b'a'; 100], 500), Applied::TooLarge);
        assert!(matches!(grow.apply(&[b'a'; 10], 500), Applied::Changed(_)));
    }

    #[test]
    fn headers_are_replaced_value_by_value_and_never_split() {
        let re = rule("tok-(\\d+)", "tok-x", true);
        let mut h = Headers::default();
        h.push("Authorization", "Bearer tok-123");
        h.push("X-Other", "tok-1 tok-2");
        assert!(re.apply_headers(&mut h));
        assert_eq!(h.get(b"authorization"), Some(&b"Bearer tok-x"[..]));
        assert_eq!(h.get(b"x-other"), Some(&b"tok-x tok-x"[..]));
        let mut gz = Headers::default();
        gz.push("Content-Encoding", "gzip");
        assert!(is_encoded(&gz));
        let mut id = Headers::default();
        id.push("Content-Encoding", " identity ");
        assert!(!is_encoded(&id));
    }

    proptest! {
        /// Hostile input never panics and never passes the bound.
        #[test]
        fn never_panics_or_passes_the_bound(input in proptest::collection::vec(any::<u8>(), 0..512),
                                            pattern in "[a-c.*+?()|]{1,6}",
                                            with in "[a-c$1]{0,8}") {
            let mut r = Rule::new("p", Kind::Replace);
            r.pattern = Some(pattern);
            r.replacement = Some(with);
            r.regex = true;
            if let Ok(rep) = Replace::new(&r)
                && let Applied::Changed(out) = rep.apply(&input, 1024)
            {
                prop_assert!(out.len() <= 1024);
            }
        }
    }
}
