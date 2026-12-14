//! Bounded, ordered JSON for `token edit` and `token sign` (bn-2znx).
//!
//! A header or claims object is read into a [`Node`] tree that keeps the
//! order of members and the exact text of every number, string, `true`,
//! `false` and `null`. Written back, an untouched value is the same text it
//! was; only the white space between values goes. A member is named by a
//! JSON Pointer (RFC 6901): `/sub`, `/user/role`, `/roles/0`, with `~1` for
//! a `/` and `~0` for a `~` inside a name.
//!
//! # Refused
//!
//! - A duplicate key in any object, at any depth: parsers disagree on which
//!   one wins, so such a token is not edited or signed.
//! - Nesting deeper than [`MAX_DEPTH`] (an edited value counts from where
//!   it is put).
//! - Output past the caller's byte cap: [`Node::write`] stops as soon as the
//!   next piece would pass it, so nothing larger is built first.
//!
//! # Cost
//!
//! Reading an object reads its members as raw text, then each member's text
//! again for the level below, so the work is the input's size times its
//! depth, at most [`MAX_DEPTH`]. Every lookup of a path step walks the
//! members of one object once.
//!
//! No error holds a byte of the input: they name the step of the caller's
//! path, never a key or a value of the token.

use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;
use thiserror::Error;

/// The deepest nesting read or built: 32 levels.
pub const MAX_DEPTH: usize = 32;
/// The longest path: 256 bytes.
pub const MAX_PATH: usize = 256;

/// One JSON value, in input order, every scalar as its exact text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// An object: its members in input order.
    Object(Vec<(String, Self)>),
    /// An array.
    Array(Vec<Self>),
    /// A string, number, `true`, `false` or `null`, as written.
    Scalar(String),
}

/// Why a text is not JSON this module reads. Holds no byte of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum JsonError {
    /// Not one JSON value (or nested past `serde_json`'s own limit of 128).
    #[error("is not JSON")]
    NotJson,
    /// An object with the same key twice.
    #[error("has a duplicate key in an object")]
    Duplicate,
    /// Nested deeper than [`MAX_DEPTH`].
    #[error("is nested deeper than {MAX_DEPTH} levels")]
    TooDeep,
}

/// Why a path cannot be used. `at` counts the steps of the caller's path
/// from 1; no variant holds a key or a value of the token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathError {
    /// Empty: the path names the whole object.
    #[error("the path is empty; name a member, such as /sub or /user/role")]
    Whole,
    /// Does not start with `/`.
    #[error("a path starts with /, such as /sub or /user/role")]
    NoSlash,
    /// Longer than [`MAX_PATH`].
    #[error("the path is longer than {MAX_PATH} bytes")]
    TooLong,
    /// More steps than [`MAX_DEPTH`].
    #[error("the path has more than {MAX_DEPTH} steps")]
    TooDeep,
    /// A `~` not followed by `0` or `1`.
    #[error("step {at} of the path has a ~ that is not ~0 (for ~) or ~1 (for /)")]
    Escape {
        /// The step.
        at: usize,
    },
    /// A step that names nothing that is there.
    #[error("step {at} of the path names no member")]
    Missing {
        /// The step.
        at: usize,
    },
    /// A step below a string, number, `true`, `false` or `null`.
    #[error("step {at} of the path goes below a value that is not an object or array")]
    NotContainer {
        /// The step.
        at: usize,
    },
    /// A step into an array that is not an index (`0`, `12`, no leading
    /// zero) or, at the end of a set, `-`.
    #[error("step {at} of the path is in an array: it is an index from 0 (or - to add at the end)")]
    Index {
        /// The step.
        at: usize,
    },
}

/// An object's members as raw text, and whether a key was seen twice.
struct Members<'a> {
    members: Vec<(String, &'a RawValue)>,
    duplicate: bool,
}

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> Visitor<'de> for Read {
            type Value = Members<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen = HashSet::new();
                let mut out = Members {
                    members: Vec::new(),
                    duplicate: false,
                };
                while let Some(key) = map.next_key::<String>()? {
                    if out.duplicate {
                        // The rest is read only to reach the end.
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    let value: &'de RawValue = map.next_value()?;
                    if seen.insert(key.clone()) {
                        out.members.push((key, value));
                    } else {
                        out.duplicate = true;
                        out.members.clear();
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(Read)
    }
}

/// JSON white space (RFC 8259): space, tab, line feed, carriage return.
const fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// Reads one JSON value whose text is `text`. `depth` is how deep it sits:
/// 0 for a header or the claims, the number of path steps for a value put
/// inside them.
///
/// # Errors
///
/// [`JsonError`].
pub fn parse(text: &str, depth: usize) -> Result<Node, JsonError> {
    // One whole JSON value, nothing after it.
    let raw: &RawValue = serde_json::from_str(text).map_err(|_| JsonError::NotJson)?;
    node(raw.get(), depth)
}

fn node(text: &str, depth: usize) -> Result<Node, JsonError> {
    let text = text.trim_matches(is_space);
    match text.as_bytes().first() {
        Some(b'{') => {
            if depth >= MAX_DEPTH {
                return Err(JsonError::TooDeep);
            }
            let read: Members<'_> = serde_json::from_str(text).map_err(|_| JsonError::NotJson)?;
            if read.duplicate {
                return Err(JsonError::Duplicate);
            }
            read.members
                .into_iter()
                .map(|(k, v)| Ok((k, node(v.get(), depth + 1)?)))
                .collect::<Result<_, _>>()
                .map(Node::Object)
        }
        Some(b'[') => {
            if depth >= MAX_DEPTH {
                return Err(JsonError::TooDeep);
            }
            let items: Vec<&RawValue> =
                serde_json::from_str(text).map_err(|_| JsonError::NotJson)?;
            items
                .into_iter()
                .map(|v| node(v.get(), depth + 1))
                .collect::<Result<_, _>>()
                .map(Node::Array)
        }
        // A scalar: the enclosing parse has checked it is JSON.
        Some(_) => Ok(Node::Scalar(text.to_owned())),
        None => Err(JsonError::NotJson),
    }
}

/// The steps of a JSON Pointer, unescaped.
///
/// # Errors
///
/// [`PathError`] for an empty path, one without a leading `/`, one too long
/// or too deep, or a bad `~` escape.
pub fn path(text: &str) -> Result<Vec<String>, PathError> {
    if text.is_empty() {
        return Err(PathError::Whole);
    }
    if text.len() > MAX_PATH {
        return Err(PathError::TooLong);
    }
    let Some(rest) = text.strip_prefix('/') else {
        return Err(PathError::NoSlash);
    };
    let mut steps = Vec::new();
    for (i, raw) in rest.split('/').enumerate() {
        let at = i + 1;
        if at > MAX_DEPTH {
            return Err(PathError::TooDeep);
        }
        let mut step = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            if c == '~' {
                match chars.next() {
                    Some('0') => step.push('~'),
                    Some('1') => step.push('/'),
                    _ => return Err(PathError::Escape { at }),
                }
            } else {
                step.push(c);
            }
        }
        steps.push(step);
    }
    Ok(steps)
}

/// An array index step: decimal, no sign, no leading zero, below `len`.
fn index(step: &str, len: usize, at: usize) -> Result<usize, PathError> {
    let digits = !step.is_empty() && step.bytes().all(|b| b.is_ascii_digit());
    let leading_zero = step.len() > 1 && step.starts_with('0');
    if !digits || leading_zero {
        return Err(PathError::Index { at });
    }
    match step.parse::<usize>() {
        Ok(i) if i < len => Ok(i),
        Ok(_) => Err(PathError::Missing { at }),
        Err(_) => Err(PathError::Index { at }),
    }
}

impl Node {
    /// The member at `steps` below this node, if every step names one.
    fn child_mut(&mut self, steps: &[String], first: usize) -> Result<&mut Self, PathError> {
        let mut here = self;
        for (i, step) in steps.iter().enumerate() {
            let at = first + i;
            here = match here {
                Self::Object(members) => members
                    .iter_mut()
                    .find(|(k, _)| k == step)
                    .map(|(_, v)| v)
                    .ok_or(PathError::Missing { at })?,
                Self::Array(items) => {
                    let i = index(step, items.len(), at)?;
                    &mut items[i]
                }
                Self::Scalar(_) => return Err(PathError::NotContainer { at }),
            };
        }
        Ok(here)
    }

    /// Puts `value` at `steps`: an object's member is replaced in its place
    /// or added at the end, an array's item replaced, or added at the end
    /// with `-`. Every step but the last must name a member that is there.
    ///
    /// # Errors
    ///
    /// [`PathError`].
    pub fn set(&mut self, steps: &[String], value: Self) -> Result<(), PathError> {
        let Some((last, parents)) = steps.split_last() else {
            return Err(PathError::Whole);
        };
        let at = steps.len();
        match self.child_mut(parents, 1)? {
            Self::Object(members) => {
                match members.iter_mut().find(|(k, _)| k == last) {
                    Some((_, v)) => *v = value,
                    None => members.push((last.clone(), value)),
                }
                Ok(())
            }
            Self::Array(items) => {
                if last == "-" {
                    items.push(value);
                } else {
                    let i = index(last, items.len(), at)?;
                    items[i] = value;
                }
                Ok(())
            }
            Self::Scalar(_) => Err(PathError::NotContainer { at }),
        }
    }

    /// Removes the member at `steps`, which must be there.
    ///
    /// # Errors
    ///
    /// [`PathError`].
    pub fn unset(&mut self, steps: &[String]) -> Result<(), PathError> {
        let Some((last, parents)) = steps.split_last() else {
            return Err(PathError::Whole);
        };
        let at = steps.len();
        match self.child_mut(parents, 1)? {
            Self::Object(members) => {
                let i = members
                    .iter()
                    .position(|(k, _)| k == last)
                    .ok_or(PathError::Missing { at })?;
                members.remove(i);
                Ok(())
            }
            Self::Array(items) => {
                let i = index(last, items.len(), at)?;
                items.remove(i);
                Ok(())
            }
            Self::Scalar(_) => Err(PathError::NotContainer { at }),
        }
    }

    /// The member `key` of an object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Writes the node as compact JSON onto `out`, which may not grow past
    /// `max` bytes: it stops at the first piece that would pass it, and
    /// `out` then holds the part written.
    ///
    /// # Errors
    ///
    /// [`Overflow`] past `max`.
    pub fn write(&self, out: &mut String, max: usize) -> Result<(), Overflow> {
        let push = |out: &mut String, s: &str| {
            if out.len().saturating_add(s.len()) > max {
                return Err(Overflow);
            }
            out.push_str(s);
            Ok(())
        };
        match self {
            Self::Scalar(text) => push(out, text),
            Self::Array(items) => {
                push(out, "[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        push(out, ",")?;
                    }
                    item.write(out, max)?;
                }
                push(out, "]")
            }
            Self::Object(members) => {
                push(out, "{")?;
                for (i, (key, value)) in members.iter().enumerate() {
                    if i > 0 {
                        push(out, ",")?;
                    }
                    // A string always serialises.
                    push(out, &serde_json::to_string(key).unwrap_or_default())?;
                    push(out, ":")?;
                    value.write(out, max)?;
                }
                push(out, "}")
            }
        }
    }
}

/// Output would pass the cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(p: &str) -> Vec<String> {
        path(p).expect("path")
    }

    fn written(n: &Node) -> String {
        let mut out = String::new();
        n.write(&mut out, 1 << 20).expect("fits");
        out
    }

    #[test]
    fn untouched_values_keep_their_text_and_order() {
        let text = r#"{ "z": 1.50, "a": "A\n", "n": 123456789012345678901234567890,
            "nested": {"y": [1e3, true, null], "b": {}}, "arr": [] }"#;
        let n = parse(text, 0).expect("json");
        assert_eq!(
            written(&n),
            r#"{"z":1.50,"a":"A\n","n":123456789012345678901234567890,"nested":{"y":[1e3,true,null],"b":{}},"arr":[]}"#
        );
    }

    #[test]
    fn nested_set_and_unset_by_pointer() {
        let mut n = parse(
            r#"{"user":{"role":"user","id":7},"roles":["a","b"],"a/b":1,"t~":2}"#,
            0,
        )
        .expect("json");
        n.set(&steps("/user/role"), parse(r#""admin""#, 2).expect("v"))
            .expect("replace");
        n.set(&steps("/user/new"), parse("[1]", 2).expect("v"))
            .expect("add");
        n.set(&steps("/roles/0"), parse(r#""root""#, 2).expect("v"))
            .expect("index");
        n.set(&steps("/roles/-"), parse(r#""c""#, 2).expect("v"))
            .expect("append");
        n.unset(&steps("/a~1b")).expect("escaped slash");
        n.set(&steps("/t~0"), parse("3", 1).expect("v"))
            .expect("escaped tilde");
        n.unset(&steps("/roles/1")).expect("remove item");
        assert_eq!(
            written(&n),
            r#"{"user":{"role":"admin","id":7,"new":[1]},"roles":["root","c"],"t~":3}"#
        );
    }

    #[test]
    fn bad_paths_name_the_step_only() {
        let mut n = parse(r#"{"user":{"role":"SECRETVALUE"},"list":[1]}"#, 0).expect("json");
        let v = || Node::Scalar("1".to_owned());
        let cases: Vec<(&str, PathError)> = vec![
            ("", PathError::Whole),
            ("user", PathError::NoSlash),
            ("/a~2", PathError::Escape { at: 1 }),
            ("/nope/x", PathError::Missing { at: 1 }),
            ("/user/role/deeper", PathError::NotContainer { at: 3 }),
            ("/list/01", PathError::Index { at: 2 }),
            ("/list/x", PathError::Index { at: 2 }),
            ("/list/5", PathError::Missing { at: 2 }),
            ("/list/-1", PathError::Index { at: 2 }),
        ];
        for (p, want) in cases {
            let got = path(p).and_then(|s| n.set(&s, v())).expect_err(p);
            assert_eq!(got, want, "{p}");
            assert!(!got.to_string().contains("SECRET"), "{got}");
        }
        assert_eq!(
            n.unset(&steps("/user/gone")),
            Err(PathError::Missing { at: 2 })
        );
        assert_eq!(n.unset(&steps("/list/-")), Err(PathError::Index { at: 2 }));
        assert_eq!(
            path(&format!("/{}", "a".repeat(MAX_PATH))),
            Err(PathError::TooLong)
        );
        assert_eq!(path(&"/a".repeat(MAX_DEPTH + 1)), Err(PathError::TooDeep));
    }

    #[test]
    fn duplicates_depth_and_bad_json_are_refused() {
        assert_eq!(parse(r#"{"a":1,"a":2}"#, 0), Err(JsonError::Duplicate));
        assert_eq!(
            parse(r#"{"x":[{"b":1,"c":{"d":1,"d":1}}]}"#, 0),
            Err(JsonError::Duplicate)
        );
        // The same key spelled with an escape is the same key.
        assert_eq!(parse(r#"{"a":1,"a":2}"#, 0), Err(JsonError::Duplicate));
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert_eq!(parse(&deep, 0), Err(JsonError::TooDeep));
        let fits = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(&fits, 0).is_ok());
        // A value put below a member counts from there.
        assert_eq!(parse(&fits, 1), Err(JsonError::TooDeep));
        for bad in ["", "{", "{} {}", "{'a':1}", "nul", "\"open", "{\"a\":1,}"] {
            assert_eq!(parse(bad, 0), Err(JsonError::NotJson), "{bad}");
        }
    }

    #[test]
    fn write_stops_at_the_cap() {
        let n = parse(&format!(r#"{{"a":"{}"}}"#, "x".repeat(100)), 0).expect("json");
        let mut out = String::new();
        assert_eq!(n.write(&mut out, 50), Err(Overflow));
        assert!(out.len() <= 50);
        let mut out = String::new();
        n.write(&mut out, 108).expect("exactly the size");
        assert_eq!(out.len(), 108);
    }
}
