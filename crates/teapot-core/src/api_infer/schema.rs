//! Schemas folded from observed values (module docs of [`super`],
//! "Unions").
//!
//! A [`Node`] is what was seen at one place of a JSON document across every
//! body folded into it: the set of JSON types, for objects the properties
//! (each with how many of the objects held it) and one node for the values
//! under variable keys, for arrays one node for every item, and the example.
//! Folding is a union: it only adds, so the result does not depend on the
//! order of the bodies. A JSON body is folded straight from its bytes by a
//! `serde` visitor ([`fold_json`]): no tree of the document is built, and
//! each node is charged to the [`Budget`] before it is made.
//!
//! Text values (query, header, cookie, path, form and multipart values) are
//! typed by [`Scalar`], a join that only widens: `integer` and `number` make
//! `number`, anything with text makes `string`.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::budget::Budget;
use super::wire::Wire;
use crate::flow::FlowId;

use super::{InferError, MAX_EXAMPLE, MAX_JSON_DEPTH, Seen, Sensitive};
use crate::api_doc::ParamType;
use crate::shape::{self, Location};

// ---- Types ----------------------------------------------------------------------

/// The JSON types seen at a node, as bits.
pub(super) mod kind {
    pub const NULL: u8 = 1;
    pub const BOOLEAN: u8 = 1 << 1;
    pub const INTEGER: u8 = 1 << 2;
    pub const NUMBER: u8 = 1 << 3;
    pub const STRING: u8 = 1 << 4;
    pub const ARRAY: u8 = 1 << 5;
    pub const OBJECT: u8 = 1 << 6;
}

/// The type names of `kinds`, in the one order every list is written in:
/// the most structured first, `null` last. `integer` is left out when
/// `number` is there (every integer is a number).
pub(super) fn type_names(kinds: u8) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (bit, name) in [
        (kind::OBJECT, "object"),
        (kind::ARRAY, "array"),
        (kind::STRING, "string"),
        (kind::NUMBER, "number"),
        (kind::INTEGER, "integer"),
        (kind::BOOLEAN, "boolean"),
        (kind::NULL, "null"),
    ] {
        if kinds & bit == 0 || (bit == kind::INTEGER && kinds & kind::NUMBER != 0) {
            continue;
        }
        out.push(name);
    }
    out
}

/// The first type of [`type_names`] that is not `null`, as `api_doc` types a
/// parameter whose schema lists several.
pub(super) fn primary(kinds: u8) -> ParamType {
    match type_names(kinds).into_iter().find(|n| *n != "null") {
        Some("object") => ParamType::Object,
        Some("array") => ParamType::Array,
        Some("string") => ParamType::String,
        Some("number") => ParamType::Number,
        Some("integer") => ParamType::Integer,
        Some("boolean") => ParamType::Boolean,
        _ => ParamType::Unknown,
    }
}

/// The type of a text value, and the join of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scalar {
    Integer,
    Number,
    Boolean,
    String,
}

impl Scalar {
    /// What `text` looks like, in JSON's own spelling: an optional `-` and
    /// 1 to 18 digits with no leading zero is an integer; with a `.` and
    /// digits after it a number; `true` or `false` a boolean; anything
    /// else (the empty text too) a string. So the example of an integer or
    /// number field is always JSON number text.
    pub(super) fn of(text: &str) -> Self {
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        let unsigned = text.strip_prefix('-').unwrap_or(text);
        let (whole, fraction) = match unsigned.split_once('.') {
            Some((whole, fraction)) => (whole, Some(fraction)),
            None => (unsigned, None),
        };
        let whole_ok = digits(whole) && (whole == "0" || !whole.starts_with('0'));
        match fraction {
            None if whole_ok && whole.len() <= 18 => return Self::Integer,
            Some(fraction) if whole_ok && digits(fraction) && unsigned.len() <= 32 => {
                return Self::Number;
            }
            _ => {}
        }
        if text == "true" || text == "false" {
            return Self::Boolean;
        }
        Self::String
    }

    /// The narrowest type that holds both.
    pub(super) fn join(self, other: Self) -> Self {
        match (self, other) {
            (a, b) if a == b => a,
            (Self::Integer | Self::Number, Self::Integer | Self::Number) => Self::Number,
            _ => Self::String,
        }
    }

    pub(super) const fn param_type(self) -> ParamType {
        match self {
            Self::Integer => ParamType::Integer,
            Self::Number => ParamType::Number,
            Self::Boolean => ParamType::Boolean,
            Self::String => ParamType::String,
        }
    }

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::String => "string",
        }
    }
}

// ---- Examples -------------------------------------------------------------------

/// What kind of value a [`Sample`] is. Samples order by kind, then text:
/// booleans, then numbers, then text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank {
    /// `true` or `false`.
    Boolean,
    /// A JSON number, as JSON text.
    Number,
    /// Text.
    Text,
}

/// One observed value that may be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Sample {
    pub(super) rank: Rank,
    pub(super) text: String,
}

/// The example of a node or a parameter: the smallest observed value that
/// is not sensitive, and whether a sensitive one was seen.
///
/// Order-independent: `best` is the minimum over every value that is not
/// sensitive. A value is checked only when it would be the new minimum; when
/// no value is ever kept, every value was checked, so `masked` then says
/// whether any was sensitive. Values longer than [`MAX_EXAMPLE`] are never
/// candidates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Example {
    pub(super) best: Option<Sample>,
    pub(super) masked: bool,
}

impl Example {
    /// Offers a value; `judge` says whether it is sensitive. It is copied
    /// only when it is the new minimum.
    pub(super) fn offer(&mut self, rank: Rank, text: &str, judge: impl FnOnce(&str) -> bool) {
        if text.len() > MAX_EXAMPLE {
            return;
        }
        if self
            .best
            .as_ref()
            .is_some_and(|best| (rank, text) >= (best.rank, best.text.as_str()))
        {
            return;
        }
        if judge(text) {
            self.masked = true;
        } else {
            self.best = Some(Sample {
                rank,
                text: text.to_owned(),
            });
        }
    }

    /// What is shown: the value, the mask, or nothing.
    pub(super) const fn shown(&self) -> Option<Shown<'_>> {
        match &self.best {
            Some(sample) => Some(Shown::Sample(sample)),
            None if self.masked => Some(Shown::Masked),
            None => None,
        }
    }
}

/// What an [`Example`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shown<'a> {
    Sample(&'a Sample),
    Masked,
}

// ---- Nodes ----------------------------------------------------------------------

/// What one node costs besides its key: itself and the most its example can
/// hold.
pub(super) const NODE_COST: usize = std::mem::size_of::<Node>() + MAX_EXAMPLE;

/// What was seen at one place of a JSON document (module docs).
#[derive(Debug, Default)]
pub(super) struct Node {
    /// [`kind`] bits.
    pub(super) kinds: u8,
    /// Objects seen here.
    pub(super) objects: u64,
    /// Their named properties.
    pub(super) props: BTreeMap<String, Prop>,
    /// The values under variable keys (`shape::is_variable_name`).
    pub(super) additional: Option<Box<Self>>,
    /// The items of the arrays seen here.
    pub(super) items: Option<Box<Self>>,
    /// The example (scalars only).
    pub(super) example: Example,
    /// Objects or arrays here were deeper than [`MAX_JSON_DEPTH`] and were
    /// typed, not walked.
    pub(super) cut: bool,
}

/// A named property of an object node.
#[derive(Debug, Default)]
pub(super) struct Prop {
    pub(super) node: Node,
    /// What its key was (bn-3907); a variable key is not a property.
    pub(super) seen: Seen,
    /// Objects that held it.
    pub(super) present: u64,
    /// The object of its node it was last counted for, by that node's
    /// [`Node::objects`] (a key repeated in one object counts once).
    stamp: u64,
}

impl Node {
    /// Every property present in every object seen here.
    pub(super) fn required(&self) -> impl Iterator<Item = &str> {
        self.props
            .iter()
            .filter(|(_, p)| p.present == self.objects)
            .map(|(name, _)| name.as_str())
    }

    /// Nodes in this subtree whose example is the mask.
    pub(super) fn masked(&self) -> u64 {
        let own = u64::from(matches!(self.example.shown(), Some(Shown::Masked)));
        own + self.props.values().map(|p| p.node.masked()).sum::<u64>()
            + self.additional.as_ref().map_or(0, |n| n.masked())
            + self.items.as_ref().map_or(0, |n| n.masked())
    }
}

/// A child node, charged before it is made.
fn child<'n>(
    slot: &'n mut Option<Box<Node>>,
    budget: &mut Budget,
) -> Result<&'n mut Node, InferError> {
    if slot.is_none() {
        budget.spend(NODE_COST)?;
    }
    Ok(slot.get_or_insert_with(Box::default))
}

// ---- Folding JSON ---------------------------------------------------------------

/// What a fold needs besides the node.
pub(super) struct Ctx<'a> {
    /// The flow the document is a request body of, for [`Seen`].
    pub(super) flow: Option<FlowId>,
    pub(super) budget: &'a mut Budget,
    pub(super) sensitive: Sensitive,
    /// The judge of the keys (`wire`).
    wire: Wire,
    /// The JSON path of the value being folded (`$.user.token`, `[]` for an
    /// item), for the sensitivity rule.
    path: String,
    /// A budget charge that stopped the fold.
    failed: Option<InferError>,
    /// Properties made at the top of the document, which `limit` caps:
    /// `(made, limit)`, for a request body whose fields are parameters.
    top: Option<(&'a mut usize, usize)>,
}

impl<'a> Ctx<'a> {
    pub(super) const fn new(
        budget: &'a mut Budget,
        sensitive: Sensitive,
        wire: Wire,
        top: Option<(&'a mut usize, usize)>,
    ) -> Self {
        Self {
            flow: None,
            budget,
            sensitive,
            wire,
            path: String::new(),
            failed: None,
            top,
        }
    }

    fn fail<E: de::Error>(&mut self, error: InferError) -> E {
        let text = error.to_string();
        self.failed = Some(error);
        E::custom(text)
    }
}

/// Whether `body` is one whole JSON document. Nothing is built.
pub(super) fn is_json(body: &[u8]) -> bool {
    serde_json::from_slice::<IgnoredAny>(body).is_ok()
}

/// Folds one JSON document into `node`. The caller checked it with
/// [`is_json`], so the only error is a budget charge.
pub(super) fn fold_json(node: &mut Node, body: &[u8], ctx: &mut Ctx<'_>) -> Result<(), InferError> {
    ctx.path.clear();
    ctx.path.push('$');
    let mut de = serde_json::Deserializer::from_slice(body);
    let folded = At {
        ctx: &mut *ctx,
        node,
        depth: 0,
    }
    .deserialize(&mut de);
    match (folded, ctx.failed.take()) {
        (_, Some(error)) => Err(error),
        (Ok(()), None) => Ok(()),
        // The body was checked whole first, with the same parser and
        // nesting limit, so this does not happen; if it did, the run is
        // refused rather than keep half a body.
        (Err(error), None) => Err(InferError::Internal(error.to_string())),
    }
}

/// One value to fold, at `node`.
struct At<'c, 'a, 'n> {
    ctx: &'c mut Ctx<'a>,
    node: &'n mut Node,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for At<'_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl At<'_, '_, '_> {
    fn scalar(self, bit: u8, rank: Rank, text: &str) {
        self.node.kinds |= bit;
        let (sensitive, path) = (self.ctx.sensitive, &self.ctx.path);
        self.node
            .example
            .offer(rank, text, |v| sensitive(Location::Json, path, v));
    }
}

impl<'de> Visitor<'de> for At<'_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<(), E> {
        self.scalar(
            kind::BOOLEAN,
            Rank::Boolean,
            if v { "true" } else { "false" },
        );
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<(), E> {
        self.scalar(kind::INTEGER, Rank::Number, &v.to_string());
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<(), E> {
        self.scalar(kind::INTEGER, Rank::Number, &v.to_string());
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<(), E> {
        if v.is_finite() {
            self.scalar(kind::NUMBER, Rank::Number, &v.to_string());
        } else {
            self.node.kinds |= kind::NUMBER;
        }
        Ok(())
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        self.scalar(kind::STRING, Rank::Text, v);
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.node.kinds |= kind::NULL;
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.node.kinds |= kind::ARRAY;
        if self.depth >= MAX_JSON_DEPTH {
            self.node.cut = true;
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(());
        }
        let ctx = self.ctx;
        let items = match child(&mut self.node.items, ctx.budget) {
            Ok(items) => items,
            Err(error) => return Err(ctx.fail(error)),
        };
        let len = ctx.path.len();
        ctx.path.push_str("[]");
        loop {
            let seed = At {
                ctx: &mut *ctx,
                node: &mut *items,
                depth: self.depth + 1,
            };
            if seq.next_element_seed(seed)?.is_none() {
                break;
            }
        }
        ctx.path.truncate(len);
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.node.kinds |= kind::OBJECT;
        if self.depth >= MAX_JSON_DEPTH {
            self.node.cut = true;
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(());
        }
        let ctx = self.ctx;
        let node = self.node;
        node.objects += 1;
        let serial = node.objects;
        while let Some(key) = map.next_key::<String>()? {
            let len = ctx.path.len();
            ctx.path.push('.');
            ctx.path.push_str(&key);
            let target = if shape::is_variable_name(&key) {
                match child(&mut node.additional, ctx.budget) {
                    Ok(n) => n,
                    Err(error) => return Err(ctx.fail(error)),
                }
            } else {
                // A key that holds a secret is the mark (`wire`); keys that
                // do fold into one property, which keeps that it was
                // withheld (bn-3907).
                let named = ctx.wire.name(&key);
                let key = named.text().to_owned();
                if !node.props.contains_key(&key) {
                    let made = if self.depth == 0 {
                        match ctx.top.as_mut() {
                            Some((made, limit)) if **made >= *limit => {
                                let limit = *limit;
                                return Err(ctx.fail(InferError::TooManyParameters { limit }));
                            }
                            Some((made, _)) => Some(made),
                            None => None,
                        }
                    } else {
                        None
                    };
                    if let Err(error) = ctx.budget.spend(NODE_COST + key.len()) {
                        return Err(ctx.fail(error));
                    }
                    if let Some(made) = made {
                        **made += 1;
                    }
                }
                let prop = node.props.entry(key).or_default();
                prop.seen.add(named, false, ctx.flow);
                if prop.stamp != serial {
                    prop.stamp = serial;
                    prop.present += 1;
                }
                &mut prop.node
            };
            map.next_value_seed(At {
                ctx: &mut *ctx,
                node: target,
                depth: self.depth + 1,
            })?;
            ctx.path.truncate(len);
        }
        Ok(())
    }
}
