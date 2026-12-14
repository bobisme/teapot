//! Writing an [`Inferred`] as an `OpenAPI` 3.1 document (JSON).
//!
//! The document is serialized straight from the folded state through
//! `serde` views: no second tree is built. Keys are written in one fixed
//! order and every map is ordered, so the bytes depend only on what was
//! folded. Every character outside printable ASCII is written as a `\u`
//! escape, so the document is ASCII whatever the flows held and is inert in
//! a terminal. The writer stops at the document limit.
//!
//! The gate (review th-5saxbb): every string the writer writes, keys and
//! values, teapot's own texts and those built from judged parts (a server
//! URL, a path) included, is checked whole by the caller's secret rule
//! (`wire`) as it is written. A hit stops the writer: the run fails, no
//! document is given and the error names no text. The folded state holds
//! no such string (`wire` judged each part as it was folded), so the gate
//! is the proof that none is written, not a second redaction.

use std::io::{self, Write};

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::ser::{CharEscape, Formatter, PrettyFormatter};

use super::schema::{self, Node, Rank, Scalar, Shown};
use super::wire::Wire;
use super::{
    Field, Fields, InferError, Inferred, MASK, OPENAPI_VERSION, Op, PathItem, Place, chosen_media,
};
use crate::api_doc::Origin;

/// What the gate says when it stops the writer: no text of the document.
pub(super) const WITHHELD: &str =
    "a text of the description holds a secret format, so nothing is given (the text is withheld)";

/// Writes `inferred`, at most `max` bytes, through the gate.
pub(super) fn write(inferred: &Inferred, max: usize) -> Result<Vec<u8>, InferError> {
    write_value(&Doc(inferred), max, inferred.wire)
}

/// Writes `value` as the document is written: ASCII, at most `max` bytes,
/// every string through the gate (module docs).
pub(super) fn write_value<T: Serialize>(
    value: &T,
    max: usize,
    wire: Wire,
) -> Result<Vec<u8>, InferError> {
    let mut out = Capped {
        bytes: Vec::new(),
        max,
        over: false,
    };
    let mut leaked = false;
    let written = {
        let mut ser = serde_json::Serializer::with_formatter(
            &mut out,
            Ascii {
                pretty: PrettyFormatter::with_indent(b"  "),
                wire,
                text: String::new(),
                leaked: &mut leaked,
            },
        );
        value.serialize(&mut ser)
    };
    if leaked {
        return Err(InferError::Internal(WITHHELD.to_owned()));
    }
    if out.over {
        return Err(InferError::DocumentTooLarge { limit: max });
    }
    // A view's own error (a number that is not one): its text is fixed.
    written.map_err(|e| InferError::Internal(e.to_string()))?;
    if out.write_all(b"\n").is_err() {
        return Err(InferError::DocumentTooLarge { limit: max });
    }
    Ok(out.bytes)
}

/// A writer that fails once more than `max` bytes are written.
struct Capped {
    bytes: Vec<u8>,
    max: usize,
    over: bool,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(buf.len()) > self.max {
            self.over = true;
            return Err(io::Error::other("the document is too large"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `serde_json`'s pretty layout, with every character outside `' '..='~'`
/// written as a `\u` escape (UTF-16, as JSON spells it), and the gate: each
/// string is kept as it is written and judged when it ends.
struct Ascii<'l> {
    pretty: PrettyFormatter<'static>,
    wire: Wire,
    /// The string being written, decoded.
    text: String,
    /// The gate stopped the writer.
    leaked: &'l mut bool,
}

impl Formatter for Ascii<'_> {
    fn begin_string<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.text.clear();
        w.write_all(b"\"")
    }

    fn end_string<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        if self.wire.holds_secret(&self.text) {
            *self.leaked = true;
            return Err(io::Error::other(WITHHELD));
        }
        w.write_all(b"\"")
    }

    fn write_char_escape<W: ?Sized + Write>(
        &mut self,
        w: &mut W,
        escape: CharEscape,
    ) -> io::Result<()> {
        self.text.push(match escape {
            CharEscape::Quote => '"',
            CharEscape::ReverseSolidus => '\\',
            CharEscape::Solidus => '/',
            CharEscape::Backspace => '\u{8}',
            CharEscape::FormFeed => '\u{c}',
            CharEscape::LineFeed => '\n',
            CharEscape::CarriageReturn => '\r',
            CharEscape::Tab => '\t',
            CharEscape::AsciiControl(byte) => char::from(byte),
        });
        self.pretty.write_char_escape(w, escape)
    }

    fn begin_array<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.pretty.begin_array(w)
    }

    fn end_array<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.pretty.end_array(w)
    }

    fn begin_array_value<W: ?Sized + Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.pretty.begin_array_value(w, first)
    }

    fn end_array_value<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.pretty.end_array_value(w)
    }

    fn begin_object<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.pretty.begin_object(w)
    }

    fn end_object<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.pretty.end_object(w)
    }

    fn begin_object_key<W: ?Sized + Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.pretty.begin_object_key(w, first)
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.pretty.begin_object_value(w)
    }

    fn end_object_value<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.pretty.end_object_value(w)
    }

    fn write_string_fragment<W: ?Sized + Write>(
        &mut self,
        w: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        self.text.push_str(fragment);
        let mut start = 0;
        for (at, c) in fragment.char_indices() {
            if (' '..='~').contains(&c) {
                continue;
            }
            w.write_all(&fragment.as_bytes()[start..at])?;
            let mut units = [0_u16; 2];
            for unit in c.encode_utf16(&mut units) {
                write!(w, "\\u{unit:04x}")?;
            }
            start = at + c.len_utf8();
        }
        w.write_all(&fragment.as_bytes()[start..])
    }
}

// ---- Views ----------------------------------------------------------------------

struct Doc<'a>(&'a Inferred);

impl Serialize for Doc<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let inferred = self.0;
        let origins: Vec<String> = inferred.origins().into_iter().map(Origin::label).collect();
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("openapi", OPENAPI_VERSION)?;
        map.serialize_entry("info", &Info(inferred))?;
        if !origins.is_empty() {
            map.serialize_entry("servers", &Servers(&origins))?;
        }
        let items = inferred.path_items();
        map.serialize_entry(
            "paths",
            &Paths {
                items: &items,
                root: &origins,
            },
        )?;
        map.serialize_entry("x-teapot", &Totals(inferred))?;
        map.end()
    }
}

struct Info<'a>(&'a Inferred);

impl Serialize for Info<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let title = self.0.host().map_or_else(
            || "Observed API".to_owned(),
            |host| format!("Observed API of {host}"),
        );
        let mut map = s.serialize_map(Some(3))?;
        map.serialize_entry("title", &title)?;
        map.serialize_entry("version", "observed")?;
        map.serialize_entry(
            "description",
            &format!(
                "Inferred by teapot api infer from {} captured flows. Flows that teapot's own \
                 scans, fuzzing, races and minimisation sent are not read. Each example is the \
                 smallest value seen that is not a credential; {MASK} marks a place where every \
                 value seen was one.",
                self.0.flows()
            ),
        )?;
        map.end()
    }
}

struct Totals<'a>(&'a Inferred);

impl Serialize for Totals<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(2))?;
        map.serialize_entry("flows", &self.0.flows())?;
        map.serialize_entry("operations", &self.0.operation_count())?;
        map.end()
    }
}

struct Servers<'a>(&'a [String]);

impl Serialize for Servers<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for url in self.0 {
            seq.serialize_element(&Url(url))?;
        }
        seq.end()
    }
}

struct Url<'a>(&'a str);

impl Serialize for Url<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(1))?;
        map.serialize_entry("url", self.0)?;
        map.end()
    }
}

struct Paths<'a> {
    items: &'a [PathItem<'a>],
    root: &'a [String],
}

impl Serialize for Paths<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.items.len()))?;
        for item in self.items {
            map.serialize_entry(
                &item.path,
                &Methods {
                    item,
                    root: self.root,
                },
            )?;
        }
        map.end()
    }
}

struct Methods<'a> {
    item: &'a PathItem<'a>,
    root: &'a [String],
}

impl Serialize for Methods<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.item.ops.len()))?;
        for (method, op) in &self.item.ops {
            map.serialize_entry(
                method,
                &OpView {
                    item: self.item,
                    op,
                    root: self.root,
                },
            )?;
        }
        map.end()
    }
}

struct OpView<'a> {
    item: &'a PathItem<'a>,
    op: &'a Op,
    root: &'a [String],
}

impl Serialize for OpView<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let op = self.op;
        let mut map = s.serialize_map(None)?;
        let own: Vec<String> = op.origins.iter().map(Origin::label).collect();
        if own.as_slice() != self.root {
            map.serialize_entry("servers", &Servers(&own))?;
        }
        if !op.path.is_empty() || !op.params.is_empty() {
            map.serialize_entry(
                "parameters",
                &Parameters {
                    item: self.item,
                    op,
                },
            )?;
        }
        if chosen_media(op).is_some() {
            map.serialize_entry("requestBody", &RequestBody(op))?;
        }
        map.serialize_entry("responses", &Responses(op))?;
        map.serialize_entry("x-teapot", &OpTotals(op))?;
        map.end()
    }
}

struct OpTotals<'a>(&'a Op);

impl Serialize for OpTotals<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("flows", &self.0.flows)?;
        if !self.0.sessions.is_empty() {
            map.serialize_entry("sessions", &self.0.sessions)?;
        }
        map.end()
    }
}

struct Parameters<'a> {
    item: &'a PathItem<'a>,
    op: &'a Op,
}

impl Serialize for Parameters<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let op = self.op;
        let mut seq = s.serialize_seq(None)?;
        for (n, path) in &op.path {
            let Some(name) = self.item.names.get(n) else {
                continue;
            };
            let format = match path.names.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["uuid"] => Some("uuid"),
                ["date"] => Some("date"),
                _ => None,
            };
            seq.serialize_element(&ParamView {
                name,
                place: "path",
                required: true,
                field: &path.field,
                format,
            })?;
        }
        for ((place, name), field) in &op.params {
            seq.serialize_element(&ParamView {
                name,
                place: match place {
                    Place::Query => "query",
                    Place::Header => "header",
                    Place::Cookie => "cookie",
                },
                required: field.present == op.flows,
                field,
                format: None,
            })?;
        }
        seq.end()
    }
}

struct ParamView<'a> {
    name: &'a str,
    place: &'static str,
    required: bool,
    field: &'a Field,
    format: Option<&'static str>,
}

impl Serialize for ParamView<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("name", self.name)?;
        map.serialize_entry("in", self.place)?;
        map.serialize_entry("required", &self.required)?;
        map.serialize_entry(
            "schema",
            &FieldSchema {
                field: self.field,
                format: self.format,
            },
        )?;
        if let Some(shown) = self.field.example.shown() {
            map.serialize_entry("example", &TextExample(shown, self.field.scalar))?;
        }
        map.end()
    }
}

/// The schema of a text field: its type (and format).
struct FieldSchema<'a> {
    field: &'a Field,
    format: Option<&'static str>,
}

impl Serialize for FieldSchema<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let scalar = self.field.scalar.unwrap_or(Scalar::String);
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("type", scalar.name())?;
        if let Some(format) = self.format.filter(|_| scalar == Scalar::String) {
            map.serialize_entry("format", format)?;
        }
        map.end()
    }
}

/// A text field's example, written as its type: a number for an integer or
/// number, a boolean for a boolean, else text.
struct TextExample<'a>(Shown<'a>, Option<Scalar>);

impl Serialize for TextExample<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Shown::Sample(sample) = self.0 else {
            return s.serialize_str(MASK);
        };
        match self.1 {
            // Every value of an integer or number field is JSON number text
            // (`Scalar::of`).
            Some(Scalar::Integer | Scalar::Number) => sample
                .text
                .parse::<serde_json::Number>()
                .map_err(serde::ser::Error::custom)?
                .serialize(s),
            Some(Scalar::Boolean) => s.serialize_bool(sample.text == "true"),
            _ => s.serialize_str(&sample.text),
        }
    }
}

struct RequestBody<'a>(&'a Op);

impl Serialize for RequestBody<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let op = self.0;
        let mut map = s.serialize_map(Some(2))?;
        map.serialize_entry("required", &(op.bodies == op.flows))?;
        map.serialize_entry("content", &RequestContent(op))?;
        map.end()
    }
}

struct RequestContent<'a>(&'a Op);

impl Serialize for RequestContent<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let op = self.0;
        let mut map = s.serialize_map(None)?;
        if let Some((_, node)) = &op.json {
            map.serialize_entry("application/json", &Media(Some(&SchemaView(node))))?;
        }
        if let Some(fields) = &op.form {
            map.serialize_entry(
                "application/x-www-form-urlencoded",
                &Media(Some(&FieldsSchema(fields))),
            )?;
        }
        if let Some(fields) = &op.multipart {
            map.serialize_entry("multipart/form-data", &Media(Some(&FieldsSchema(fields))))?;
        }
        for media in &op.other_media {
            map.serialize_entry(media, &Media::<SchemaView<'_>>(None))?;
        }
        map.end()
    }
}

/// A media type object: `{"schema": ...}`, or `{}`.
struct Media<'a, T: Serialize>(Option<&'a T>);

impl<T: Serialize> Serialize for Media<'_, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let Some(schema) = self.0 {
            map.serialize_entry("schema", schema)?;
        }
        map.end()
    }
}

/// Form or multipart fields as an object schema.
struct FieldsSchema<'a>(&'a Fields);

impl Serialize for FieldsSchema<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let fields = self.0;
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("type", "object")?;
        map.serialize_entry("properties", &FieldProps(fields))?;
        let required: Vec<&str> = fields
            .fields
            .iter()
            .filter(|(_, f)| f.present == fields.bodies)
            .map(|(name, _)| name.as_str())
            .collect();
        if !required.is_empty() {
            map.serialize_entry("required", &required)?;
        }
        map.end()
    }
}

struct FieldProps<'a>(&'a Fields);

impl Serialize for FieldProps<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.fields.len()))?;
        for (name, field) in &self.0.fields {
            map.serialize_entry(name, &FieldWithExample(field))?;
        }
        map.end()
    }
}

struct FieldWithExample<'a>(&'a Field);

impl Serialize for FieldWithExample<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let scalar = self.0.scalar.unwrap_or(Scalar::String);
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("type", scalar.name())?;
        if let Some(shown) = self.0.example.shown() {
            map.serialize_entry("example", &TextExample(shown, self.0.scalar))?;
        }
        map.end()
    }
}

struct Responses<'a>(&'a Op);

impl Serialize for Responses<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let op = self.0;
        let mut map = s.serialize_map(None)?;
        if op.responses.is_empty() {
            map.serialize_entry("default", &NoResponse)?;
        }
        for (status, response) in &op.responses {
            map.serialize_entry(&status.to_string(), &ResponseView(response))?;
        }
        map.end()
    }
}

struct NoResponse;

impl Serialize for NoResponse {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(1))?;
        map.serialize_entry("description", "No response was observed")?;
        map.end()
    }
}

struct ResponseView<'a>(&'a super::Response);

impl Serialize for ResponseView<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let response = self.0;
        let mut map = s.serialize_map(None)?;
        map.serialize_entry(
            "description",
            &format!(
                "Observed {} time{}",
                response.count,
                if response.count == 1 { "" } else { "s" }
            ),
        )?;
        if !response.media.is_empty() {
            map.serialize_entry("content", &ResponseContent(response))?;
        }
        map.end()
    }
}

struct ResponseContent<'a>(&'a super::Response);

impl Serialize for ResponseContent<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.media.len()))?;
        for (media, node) in &self.0.media {
            match node {
                Some(node) => map.serialize_entry(media, &Media(Some(&SchemaView(node))))?,
                None => map.serialize_entry(media, &Media::<SchemaView<'_>>(None))?,
            }
        }
        map.end()
    }
}

/// A folded JSON node as a JSON Schema.
struct SchemaView<'a>(&'a Node);

impl Serialize for SchemaView<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let node = self.0;
        let names = schema::type_names(node.kinds);
        let mut map = s.serialize_map(None)?;
        match names.as_slice() {
            [] => {}
            [one] => map.serialize_entry("type", one)?,
            many => map.serialize_entry("type", many)?,
        }
        if !node.props.is_empty() {
            map.serialize_entry("properties", &Props(node))?;
            let required: Vec<&str> = node.required().collect();
            if !required.is_empty() {
                map.serialize_entry("required", &required)?;
            }
        }
        if let Some(additional) = &node.additional {
            map.serialize_entry("additionalProperties", &SchemaView(additional))?;
        }
        if let Some(items) = &node.items {
            map.serialize_entry("items", &SchemaView(items))?;
        }
        if node.cut {
            map.serialize_entry(
                "description",
                "Nested deeper than teapot reads: what is inside was not read",
            )?;
        }
        if let Some(shown) = node.example.shown() {
            map.serialize_entry("example", &JsonExample(shown))?;
        }
        map.end()
    }
}

struct Props<'a>(&'a Node);

impl Serialize for Props<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.props.len()))?;
        for (name, prop) in &self.0.props {
            map.serialize_entry(name, &SchemaView(&prop.node))?;
        }
        map.end()
    }
}

/// A JSON value's example, written as it was seen.
struct JsonExample<'a>(Shown<'a>);

impl Serialize for JsonExample<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Shown::Sample(sample) = self.0 else {
            return s.serialize_str(MASK);
        };
        match sample.rank {
            Rank::Boolean => s.serialize_bool(sample.text == "true"),
            // Written by `Display` of an integer or a finite float.
            Rank::Number => sample
                .text
                .parse::<serde_json::Number>()
                .map_err(serde::ser::Error::custom)?
                .serialize(s),
            Rank::Text => s.serialize_str(&sample.text),
        }
    }
}
