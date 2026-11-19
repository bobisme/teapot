//! Glob matching for `field:value` patterns.
//!
//! Owner: bn-3nu.
//!
//! `*` matches any run of characters (including none). It is the only
//! wildcard: `?` is an ordinary character, so a URL with a query string is
//! matched as typed. Everything else is a literal byte. A pattern with wildcards covers the whole value
//! (plan 6.4; [`TextMatch`](super::fields::TextMatch)). Case folding is ASCII
//! only, the same fold the field table uses.
//!
//! Matching is the usual two-cursor walk with one backtrack point, so it is
//! `O(pattern * value)` in the worst case, never exponential, and it does not
//! allocate.

/// A compiled glob. Build once with [`Glob::new`], match many values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    /// The pattern bytes, already lower-cased when `ignore_case` is set.
    pattern: Box<[u8]>,
    ignore_case: bool,
}

impl Glob {
    /// Compile `pattern`. With `ignore_case` ASCII letters match without
    /// regard to case.
    #[must_use]
    pub fn new(pattern: &str, ignore_case: bool) -> Self {
        let pattern = if ignore_case {
            pattern.to_ascii_lowercase()
        } else {
            pattern.to_owned()
        };
        Self {
            pattern: pattern.into_bytes().into_boxed_slice(),
            ignore_case,
        }
    }

    /// True when the whole of `value` matches the pattern.
    #[must_use]
    pub fn matches(&self, value: &str) -> bool {
        let pat: &[u8] = &self.pattern;
        let val = value.as_bytes();
        let (mut pi, mut vi) = (0usize, 0usize);
        // Where to resume after the last `*`: (pattern index after it, value index).
        let mut star: Option<(usize, usize)> = None;
        loop {
            if vi < val.len() {
                let mut advanced = false;
                if let Some(&p) = pat.get(pi) {
                    match p {
                        b'*' => {
                            star = Some((pi + 1, vi));
                            pi += 1;
                            advanced = true;
                        }
                        lit => {
                            let v = if self.ignore_case {
                                val[vi].to_ascii_lowercase()
                            } else {
                                val[vi]
                            };
                            if lit == v {
                                pi += 1;
                                vi += 1;
                                advanced = true;
                            }
                        }
                    }
                }
                if advanced {
                    continue;
                }
                match star {
                    Some((sp, sv)) => {
                        let next = (sv + char_len(val[sv])).min(val.len());
                        star = Some((sp, next));
                        pi = sp;
                        vi = next;
                    }
                    None => return false,
                }
            } else {
                while pat.get(pi) == Some(&b'*') {
                    pi += 1;
                }
                return pi == pat.len();
            }
        }
    }
}

/// Length of the UTF-8 sequence that starts with `lead`. A stray continuation
/// byte counts as one; the input is a `str`, so that does not occur.
const fn char_len(lead: u8) -> usize {
    match lead {
        0xF0..=0xFF => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, v: &str) -> bool {
        Glob::new(p, false).matches(v)
    }

    #[test]
    fn literals_and_wildcards() {
        assert!(m("abc", "abc"));
        assert!(!m("abc", "abcd"));
        assert!(!m("abc", "ab"));
        assert!(m("*", ""));
        assert!(m("*", "anything"));
        assert!(m("a*c", "ac"));
        assert!(m("a*c", "abbbc"));
        assert!(!m("a*c", "abbbd"));
        assert!(m("a?c", "a?c"));
        assert!(!m("a?c", "abc"));
        assert!(m("*.example.com", "api.example.com"));
        assert!(!m("*.example.com", "example.com"));
        assert!(m("/api/*/users", "/api/v1/users"));
        assert!(m("**a**", "xax"));
        assert!(m("a*b*c", "aXbYbZc"));
        assert!(!m("a*b*c", "aXbYbZ"));
    }

    #[test]
    fn question_mark_is_literal() {
        assert!(m("/a?x=1*", "/a?x=1&y=2"));
        assert!(!m("/a?x=1*", "/ab?x=1"));
        assert!(!m("?", "é"));
        assert!(m("*é", "€€é"));
    }

    #[test]
    fn case_folding_is_ascii_only() {
        assert!(Glob::new("*.EXAMPLE.com", true).matches("API.example.COM"));
        assert!(!m("*.EXAMPLE.com", "api.example.com"));
        assert!(!Glob::new("É", true).matches("é"));
        assert!(Glob::new("É", true).matches("É"));
    }

    #[test]
    fn pathological_pattern_is_not_exponential() {
        let pattern = "a*".repeat(200) + "b";
        assert!(!m(&pattern, &"a".repeat(2000)));
    }
}
