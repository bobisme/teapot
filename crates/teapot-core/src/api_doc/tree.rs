//! The bounded tree: JSON and YAML read into a `serde_json::Value`, every
//! value charged to the document's [`Budget`] before it is made (module
//! docs of [`super`], "Input is hostile").
//!
//! JSON: `serde_json`'s streaming deserializer drives a visitor
//! ([`Node`]) that charges each value, key and string, and each level of
//! nesting, before it builds it. A refusal stops the parse where it is:
//! nothing past the limit is made. (The visitor refuses at
//! [`super::Limits::max_depth`], before `serde_json`'s own recursion limit of 128.)
//!
//! YAML: `saphyr_parser` gives events one at a time and this module builds
//! the tree from them, charging each event as it arrives. An alias is
//! charged the size its anchor recorded (values, text and height) before
//! anything is copied, and the height it adds is carried up to the
//! collection it is placed in. Only the first document of a stream is read;
//! a second one is refused, as is a key that is not a scalar and a key given
//! twice.
//!
//! The depth limit also bounds recursion over an accepted tree (dropping a
//! `Value` recurses once per level).

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;

use saphyr_parser::{Event, Parser, ScalarStyle, Tag};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::DocError;
use super::budget::Budget;

/// The size of a built subtree: what copying it adds.
#[derive(Debug, Clone, Copy, Default)]
struct Size {
    /// Values.
    nodes: u64,
    /// Bytes of strings and keys.
    bytes: u64,
    /// Levels of objects and arrays (0 for a scalar).
    height: usize,
}

// ---- JSON ----------------------------------------------------------------------

/// Reads JSON text, charging `budget` as it goes.
pub(super) fn json(text: &str, budget: &Budget) -> Result<Value, DocError> {
    let refusal = Cell::new(None);
    let mut parser = serde_json::Deserializer::from_str(text);
    let read = Node {
        budget,
        refusal: &refusal,
        level: 0,
    }
    .deserialize(&mut parser)
    .and_then(|value| parser.end().map(|()| value));
    read.map_err(|e| {
        refusal.take().unwrap_or_else(|| DocError::Syntax {
            syntax: "JSON",
            detail: e.to_string(),
        })
    })
}

/// One JSON value under `level` collections; what a refusal was is put in
/// `refusal` (the deserializer's error type cannot carry it).
#[derive(Clone, Copy)]
struct Node<'b> {
    budget: &'b Budget,
    refusal: &'b Cell<Option<DocError>>,
    level: usize,
}

impl Node<'_> {
    /// `charged`, or the deserializer's error with the refusal kept.
    fn charge<E: de::Error>(self, charged: Result<(), DocError>) -> Result<(), E> {
        charged.map_err(|refused| {
            let message = refused.to_string();
            self.refusal.set(Some(refused));
            E::custom(message)
        })
    }

    const fn below(self) -> Self {
        Self {
            level: self.level + 1,
            ..self
        }
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.charge(self.budget.scalar(0))?;
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        self.charge(self.budget.scalar(0))?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        self.charge(self.budget.scalar(0))?;
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        self.charge(self.budget.scalar(0))?;
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        self.charge(self.budget.scalar(0))?;
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        self.charge(self.budget.scalar(v.len()))?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        self.charge(self.budget.collection(self.level + 1))?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.below())? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        self.charge(self.budget.collection(self.level + 1))?;
        let mut object = Map::new();
        while let Some(key) = map.next_key_seed(Key(self))? {
            let value = map.next_value_seed(self.below())?;
            // A repeated name is ambiguous: a reader that keeps the last one
            // would show later checks (a GraphQL result's `errors`) a
            // different document than the first reading. YAML refuses it
            // too (bn-33ahf, review cr-1mvq7y th-26uzrq).
            if object.insert(key, value).is_some() {
                self.charge(Err(DocError::Syntax {
                    syntax: "JSON",
                    detail: "an object repeats a member name".to_owned(),
                }))?;
            }
        }
        Ok(Value::Object(object))
    }
}

/// An object key: a string, charged as a value and its text.
struct Key<'b>(Node<'b>);

impl<'de> DeserializeSeed<'de> for Key<'_> {
    type Value = String;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for Key<'_> {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
        self.0.charge(self.0.budget.scalar(v.len()))?;
        Ok(v.to_owned())
    }
}

// ---- YAML ----------------------------------------------------------------------

/// An anchored subtree: its value and size.
#[derive(Debug)]
struct Anchored {
    value: Value,
    size: Size,
}

/// A collection being built.
#[derive(Debug)]
enum Frame {
    Seq {
        items: Vec<Value>,
        anchor: usize,
        start: (u64, u64),
        height: usize,
    },
    Map {
        map: Map<String, Value>,
        key: Option<String>,
        anchor: usize,
        start: (u64, u64),
        height: usize,
    },
}

impl Frame {
    const fn height_mut(&mut self) -> &mut usize {
        match self {
            Self::Seq { height, .. } | Self::Map { height, .. } => height,
        }
    }
}

/// What a YAML file may hold and how its scalars are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reading {
    /// The core schema's types, aliases and tags.
    Typed,
    /// Every scalar as the text it was written as (`1.10` is not 1.1), so that
    /// the reader decides what it is. Aliases and tags are refused.
    Text,
}

/// Builds the first document of a YAML stream.
struct Builder<'a> {
    reading: Reading,
    budget: &'a Budget,
    stack: Vec<Frame>,
    anchors: HashMap<usize, Anchored>,
    root: Option<Value>,
    documents: u32,
}

/// Reads YAML text, charging `budget` as it goes.
pub(super) fn yaml(text: &str, budget: &Budget) -> Result<Value, DocError> {
    yaml_as(text, budget, Reading::Typed)
}

/// [`yaml`], with what the file may hold.
pub(super) fn yaml_as(text: &str, budget: &Budget, reading: Reading) -> Result<Value, DocError> {
    let max_depth = budget.limits().max_depth;
    let mut builder = Builder {
        reading,
        budget,
        stack: Vec::new(),
        anchors: HashMap::new(),
        root: None,
        documents: 0,
    };
    let mut parser = Parser::new_from_str(text);
    while let Some(next) = parser.next_event() {
        let (event, _) = next.map_err(|e| {
            // The scanner reads ahead of the events, looking for keys, and
            // stops at 255 open flow collections (`[[[[...`) before teapot's
            // own depth check sees them. That is the same refusal.
            if e.info() == "recursion limit exceeded" {
                return DocError::TooDeep { limit: max_depth };
            }
            DocError::Syntax {
                syntax: "YAML",
                detail: format!(
                    "{} at line {}, column {}",
                    super::normal::clip(e.info(), 200),
                    e.marker().line(),
                    e.marker().col() + 1
                ),
            }
        })?;
        if builder.event(event)? {
            break;
        }
    }
    builder
        .root
        .ok_or_else(|| DocError::Malformed("the YAML stream holds no document".to_owned()))
}

impl Builder<'_> {
    /// Takes one event; true when the document is complete.
    #[allow(
        clippy::too_many_lines,
        reason = "one arm per YAML event kind, each checked against the limits"
    )]
    fn event(&mut self, event: Event<'_>) -> Result<bool, DocError> {
        if self.reading == Reading::Text {
            refuse_alias_and_tag(&event)?;
        }
        match event {
            Event::Nothing | Event::StreamStart | Event::DocumentEnd => {}
            Event::StreamEnd => return Ok(true),
            Event::DocumentStart(_) => {
                self.documents += 1;
                if self.documents > 1 {
                    return Err(DocError::Malformed(
                        "the YAML stream holds more than one document".to_owned(),
                    ));
                }
            }
            Event::Scalar(text, style, anchor, tag) => {
                let start = self.budget.bytes();
                self.budget.scalar(text.len())?;
                let value = match self.reading {
                    Reading::Typed => scalar(text, style, tag.as_deref()),
                    Reading::Text => Value::String(text.into_owned()),
                };
                if anchor != 0 {
                    let size = Size {
                        nodes: 1,
                        bytes: self.budget.bytes() - start,
                        height: 0,
                    };
                    self.keep(
                        anchor,
                        Anchored {
                            value: value.clone(),
                            size,
                        },
                    )?;
                }
                self.place(value, 0)?;
            }
            Event::Alias(id) => {
                let Some(anchored) = self.anchors.get(&id) else {
                    return Err(DocError::Malformed(
                        "a YAML alias names no anchor".to_owned(),
                    ));
                };
                // Charged before the copy is made.
                let size = anchored.size;
                self.budget
                    .copy(size.nodes, size.bytes, size.height, self.stack.len())?;
                let value = anchored.value.clone();
                self.place(value, size.height)?;
            }
            Event::SequenceStart(anchor, _) => {
                self.budget.collection(self.stack.len() + 1)?;
                self.stack.push(Frame::Seq {
                    items: Vec::new(),
                    anchor,
                    start: (self.budget.nodes() - 1, self.budget.bytes()),
                    height: 1,
                });
            }
            Event::MappingStart(anchor, _) => {
                self.budget.collection(self.stack.len() + 1)?;
                self.stack.push(Frame::Map {
                    map: Map::new(),
                    key: None,
                    anchor,
                    start: (self.budget.nodes() - 1, self.budget.bytes()),
                    height: 1,
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let Some(frame) = self.stack.pop() else {
                    return Err(DocError::Malformed("unbalanced YAML collection".to_owned()));
                };
                let (value, anchor, start, height) = match frame {
                    Frame::Seq {
                        items,
                        anchor,
                        start,
                        height,
                    } => (Value::Array(items), anchor, start, height),
                    Frame::Map {
                        map,
                        key,
                        anchor,
                        start,
                        height,
                    } => {
                        if key.is_some() {
                            return Err(DocError::Malformed("a YAML key has no value".to_owned()));
                        }
                        (Value::Object(map), anchor, start, height)
                    }
                };
                if anchor != 0 {
                    let size = Size {
                        nodes: self.budget.nodes() - start.0,
                        bytes: self.budget.bytes() - start.1,
                        height,
                    };
                    self.keep(
                        anchor,
                        Anchored {
                            value: value.clone(),
                            size,
                        },
                    )?;
                }
                self.place(value, height)?;
            }
        }
        Ok(false)
    }

    /// Records an anchor, counting what it keeps.
    fn keep(&mut self, id: usize, anchored: Anchored) -> Result<(), DocError> {
        self.budget.hold(anchored.size.nodes)?;
        self.anchors.insert(id, anchored);
        Ok(())
    }

    /// Puts a finished value of `height` levels where it belongs: the root,
    /// the next item of a sequence, a key, or the value of the pending key.
    /// The collection it goes into is at least one level higher, so an
    /// anchor on that collection records the height an alias carries in.
    fn place(&mut self, value: Value, height: usize) -> Result<(), DocError> {
        if let Some(parent) = self.stack.last_mut() {
            let parent_height = parent.height_mut();
            *parent_height = (*parent_height).max(height + 1);
        }
        match self.stack.last_mut() {
            None => {
                if self.root.is_some() {
                    return Err(DocError::Malformed(
                        "the YAML document has more than one root".to_owned(),
                    ));
                }
                self.root = Some(value);
            }
            Some(Frame::Seq { items, .. }) => items.push(value),
            Some(Frame::Map { map, key, .. }) => match key.take() {
                None => {
                    let name = match value {
                        Value::String(s) => s,
                        Value::Null => String::new(),
                        Value::Bool(b) => b.to_string(),
                        Value::Number(n) => n.to_string(),
                        Value::Array(_) | Value::Object(_) => {
                            return Err(DocError::Malformed(
                                "a YAML mapping key is not a scalar".to_owned(),
                            ));
                        }
                    };
                    if map.contains_key(&name) {
                        return Err(DocError::Malformed(format!(
                            "the YAML key {:?} is given twice",
                            super::normal::clip(&name, 64)
                        )));
                    }
                    *key = Some(name);
                }
                Some(name) => {
                    map.insert(name, value);
                }
            },
        }
        Ok(())
    }
}

/// For [`Reading::Text`].
fn refuse_alias_and_tag(event: &Event<'_>) -> Result<(), DocError> {
    let what = match event {
        Event::Alias(_) => "alias",
        Event::Scalar(_, _, _, Some(_))
        | Event::SequenceStart(_, Some(_))
        | Event::MappingStart(_, Some(_)) => "tag",
        _ => return Ok(()),
    };
    Err(DocError::Malformed(format!("a YAML {what} is not taken")))
}

/// A scalar under the YAML 1.2 core schema: plain `null`, `true`, integers
/// and floats are typed; quoted, block and unknown-tagged scalars are text.
fn scalar(text: Cow<'_, str>, style: ScalarStyle, tag: Option<&Tag>) -> Value {
    if let Some(tag) = tag {
        if !tag.is_yaml_core_schema() {
            return Value::String(text.into_owned());
        }
        return match tag.suffix.as_str() {
            "null" => Value::Null,
            "bool" | "int" | "float" => {
                plain(&text).unwrap_or_else(|| Value::String(text.into_owned()))
            }
            _ => Value::String(text.into_owned()),
        };
    }
    if style != ScalarStyle::Plain {
        return Value::String(text.into_owned());
    }
    plain(&text).unwrap_or_else(|| Value::String(text.into_owned()))
}

/// The typed value of a plain scalar, if it is not text.
fn plain(text: &str) -> Option<Value> {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Some(Value::Null),
        "true" | "True" | "TRUE" => return Some(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Some(Value::Bool(false)),
        _ => {}
    }
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return text
            .strip_prefix('+')
            .unwrap_or(text)
            .parse::<i64>()
            .ok()
            .map(|n| Value::Number(n.into()));
    }
    if let Some(hex) = text.strip_prefix("0x") {
        return i64::from_str_radix(hex, 16)
            .ok()
            .map(|n| Value::Number(n.into()));
    }
    if let Some(oct) = text.strip_prefix("0o") {
        return i64::from_str_radix(oct, 8)
            .ok()
            .map(|n| Value::Number(n.into()));
    }
    if is_float(digits) {
        return text
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map(Value::Number);
    }
    None
}

/// `[0-9]*(\.[0-9]*)?([eE][-+]?[0-9]+)?` with at least one digit before the
/// exponent: the core schema's float, without `.inf` and `.nan`.
fn is_float(text: &str) -> bool {
    let (mantissa, exponent) = text
        .find(['e', 'E'])
        .map_or((text, None), |at| (&text[..at], Some(&text[at + 1..])));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || !digits(fraction) || whole.len() + fraction.len() == 0 {
        return false;
    }
    if !mantissa.contains('.') && exponent.is_none() {
        return false;
    }
    exponent.is_none_or(|e| {
        let e = e.strip_prefix(['-', '+']).unwrap_or(e);
        !e.is_empty() && digits(e)
    })
}
