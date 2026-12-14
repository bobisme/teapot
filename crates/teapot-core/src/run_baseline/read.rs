//! The reader of a baseline file: untrusted input, every limit charged as
//! it is read (module docs of [`super`], "The file").
//!
//! - The size is checked before anything is parsed.
//! - `serde_json`'s streaming deserializer drives typed visitors. Every list
//!   element is charged to its limit (endpoints, points, evaluations,
//!   findings, the items of one list) and to the count of entries
//!   ([`Limits::max_entries`]) before it is built; every string is checked
//!   against its bound in the visitor, before it is copied. A refusal stops
//!   the parse where it is: nothing past a limit is made.
//! - Depth is bounded by the types: no field takes free JSON, every
//!   struct refuses unknown fields before it reads their values, so input
//!   deeper than [`super::MAX_DEPTH`] is refused where it starts.
//! - The first key must be `format` and the second `version`: a file of
//!   another format or version is refused before the rest is read.
//! - The result is then checked whole ([`super::RunBaseline::validate`]) and
//!   its digest recomputed.
//!
//! The budget lives in a thread-local for the length of one [`read`]; the
//! `deserialize_with` functions of the types refuse when no read is going
//! on, so nothing deserializes these types around it.

use std::cell::RefCell;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use super::{
    Endpoint, FORMAT, FileError, Finding, Identities, Limits, Point, Problem, Run, RunBaseline,
    Source, VERSION,
};

/// Bytes of an ID string (a shape key, a fingerprint, a check ID, a word).
const SHORT: usize = 128;

/// Bytes of a point ID (`points::id::MAX_ID_LEN`).
const ID: usize = 512;

/// The longest key of any object in the file.
const KEY: usize = 32;

/// What one read has spent, and why it stopped.
struct Budget {
    limits: Limits,
    entries: u64,
    endpoints: u64,
    points: u64,
    evaluations: u64,
    findings: u64,
    refusal: Option<FileError>,
}

thread_local! {
    static BUDGET: RefCell<Option<Budget>> = const { RefCell::new(None) };
}

/// Clears the budget when the read ends, however it ends.
struct Reading;

impl Drop for Reading {
    fn drop(&mut self) {
        BUDGET.with(|b| *b.borrow_mut() = None);
    }
}

/// What one charge is for.
#[derive(Clone, Copy)]
enum Kind {
    Value,
    Endpoint,
    Point,
    Evaluation,
    Finding,
}

/// Charges one value of `kind`, or stops the read with the refusal kept.
fn charge<E: de::Error>(kind: Kind) -> Result<(), E> {
    let refused = BUDGET.with(|b| {
        let mut b = b.borrow_mut();
        let Some(b) = b.as_mut() else {
            return Some(malformed(Problem::OutsideReader));
        };
        let l = b.limits;
        b.entries += 1;
        let over = if b.entries > l.max_entries {
            Some(("entries", l.max_entries))
        } else {
            match kind {
                Kind::Value => None,
                Kind::Endpoint => {
                    b.endpoints += 1;
                    (b.endpoints > l.max_endpoints).then_some(("endpoints", l.max_endpoints))
                }
                Kind::Point => {
                    b.points += 1;
                    (b.points > l.max_points).then_some(("insertion points", l.max_points))
                }
                Kind::Evaluation => {
                    b.evaluations += 1;
                    (b.evaluations > l.max_evaluations)
                        .then_some(("evaluations", l.max_evaluations))
                }
                Kind::Finding => {
                    b.findings += 1;
                    (b.findings > l.max_findings).then_some(("findings", l.max_findings))
                }
            }
        };
        over.map(|(what, limit)| {
            let refusal = FileError::TooMany { what, limit };
            b.refusal = Some(refusal.clone());
            refusal
        })
    });
    refused.map_or(Ok(()), |r| Err(E::custom(r)))
}

const fn malformed(problem: Problem) -> FileError {
    FileError::Malformed {
        problem,
        byte: None,
    }
}

/// Stops the read with `refusal` kept: the error the caller sees, in fixed
/// words. The serde error carries only its position out.
fn refuse<E: de::Error>(refusal: FileError) -> E {
    let message = refusal.to_string();
    BUDGET.with(|b| {
        if let Some(b) = b.borrow_mut().as_mut() {
            b.refusal = Some(refusal);
        }
    });
    E::custom(message)
}

fn max_text() -> usize {
    BUDGET.with(|b| b.borrow().as_ref().map_or(0, |b| b.limits.max_text))
}

fn max_list() -> u64 {
    BUDGET.with(|b| b.borrow().as_ref().map_or(0, |b| b.limits.max_list))
}

// ---- Strings --------------------------------------------------------------------

/// A string of at most `max` bytes, checked before it is copied.
#[derive(Clone, Copy)]
struct Text {
    max: usize,
    kind: Kind,
}

impl Visitor<'_> for Text {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a string of at most {} bytes", self.max)
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<String, E> {
        charge(self.kind)?;
        if s.len() > self.max {
            return Err(refuse(FileError::TooLong { limit: self.max }));
        }
        Ok(s.to_owned())
    }
}

impl<'de> DeserializeSeed<'de> for Text {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
        d.deserialize_str(self)
    }
}

/// An optional [`Text`].
struct OptText(Text);

impl<'de> Visitor<'de> for OptText {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "null or a string of at most {} bytes", self.0.max)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(d).map(Some)
    }
}

const fn text(max: usize) -> Text {
    Text {
        max,
        kind: Kind::Value,
    }
}

pub(super) fn short<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    text(SHORT).deserialize(d)
}

pub(super) fn long<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    text(max_text()).deserialize(d)
}

pub(super) fn id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    text(ID).deserialize(d)
}

pub(super) fn opt_short<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    d.deserialize_option(OptText(text(SHORT)))
}

pub(super) fn opt_long<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    d.deserialize_option(OptText(text(max_text())))
}

pub(super) fn opt_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    d.deserialize_option(OptText(text(ID)))
}

// ---- Lists ----------------------------------------------------------------------

/// One list element: charged before it is built.
struct Item<S> {
    kind: Kind,
    inner: S,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Item<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<S::Value, D::Error> {
        charge(self.kind)?;
        self.inner.deserialize(d)
    }
}

/// The seed of a type with its own `Deserialize`.
struct Typed<T>(PhantomData<T>);

impl<T> Clone for Typed<T> {
    fn clone(&self) -> Self {
        Self(PhantomData)
    }
}

impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for Typed<T> {
    type Value = T;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<T, D::Error> {
        T::deserialize(d)
    }
}

/// A list of elements made by `seed`, each charged as `kind`, at most
/// `max` of them in this list.
struct List<S> {
    kind: Kind,
    seed: S,
    max: Option<(u64, &'static str)>,
}

impl<'de, S: DeserializeSeed<'de> + Clone> Visitor<'de> for List<S> {
    type Value = Vec<S::Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        let mut n = 0_u64;
        while let Some(item) = seq.next_element_seed(Item {
            kind: self.kind,
            inner: self.seed.clone(),
        })? {
            n += 1;
            if let Some((max, what)) = self.max
                && n > max
            {
                return Err(refuse(FileError::TooMany { what, limit: max }));
            }
            out.push(item);
        }
        Ok(out)
    }
}

impl<'de, S: DeserializeSeed<'de> + Clone> DeserializeSeed<'de> for List<S> {
    type Value = Vec<S::Value>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

fn strings<'de, D: Deserializer<'de>>(
    d: D,
    max: usize,
    what: &'static str,
) -> Result<Vec<String>, D::Error> {
    List {
        kind: Kind::Value,
        seed: text(max),
        max: Some((max_list(), what)),
    }
    .deserialize(d)
}

/// A bool that is there: `null` is refused, and an absent key is the
/// field's default (`None`), not this.
pub(super) fn present_bool<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(d).map(Some)
}

pub(super) fn short_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    strings(d, SHORT, "items in one list")
}

pub(super) fn long_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    strings(d, max_text(), "items in one list")
}

pub(super) fn evaluations<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    List {
        kind: Kind::Evaluation,
        seed: text(SHORT),
        max: None,
    }
    .deserialize(d)
}

pub(super) fn points<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Point>, D::Error> {
    List {
        kind: Kind::Point,
        seed: Typed::<Point>(PhantomData),
        max: None,
    }
    .deserialize(d)
}

// ---- The top object -------------------------------------------------------------

/// A key of the top object, checked before it is copied.
struct Key;

impl Visitor<'_> for Key {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key")
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<String, E> {
        charge(Kind::Value)?;
        if s.len() > KEY {
            return Err(refuse(malformed(Problem::UnknownKey)));
        }
        Ok(s.to_owned())
    }
}

impl<'de> DeserializeSeed<'de> for Key {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
        d.deserialize_str(self)
    }
}

struct Top;

/// Sets `slot` once.
fn once<T, E: de::Error>(slot: &mut Option<T>, key: &'static str, value: T) -> Result<(), E> {
    if slot.is_some() {
        return Err(refuse(malformed(Problem::Duplicate(key))));
    }
    *slot = Some(value);
    Ok(())
}

fn required<T, E: de::Error>(slot: Option<T>, key: &'static str) -> Result<T, E> {
    slot.ok_or_else(|| refuse(malformed(Problem::Missing(key))))
}

impl<'de> Visitor<'de> for Top {
    type Value = RunBaseline;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a teapot baseline object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<RunBaseline, A::Error> {
        // The header first: another format or version is refused here, before
        // the rest is read.
        if map.next_key_seed(Key)?.as_deref() != Some("format")
            || map.next_value_seed(text(SHORT))? != FORMAT
        {
            return Err(refuse(FileError::NotABaseline));
        }
        if map.next_key_seed(Key)?.as_deref() != Some("version") {
            return Err(refuse(malformed(Problem::SecondKey)));
        }
        let version: u64 = map.next_value()?;
        if version != u64::from(VERSION) {
            return Err(refuse(FileError::UnsupportedVersion { found: version }));
        }
        let mut name = None;
        let mut saved = None;
        let mut teapot = None;
        let mut digest = None;
        let mut source = None;
        let mut identities = None;
        let mut run = None;
        let mut endpoints = None;
        let mut findings = None;
        while let Some(key) = map.next_key_seed(Key)? {
            match key.as_str() {
                "name" => once(&mut name, "name", map.next_value_seed(text(SHORT))?)?,
                "saved" => once(&mut saved, "saved", map.next_value_seed(text(SHORT))?)?,
                "teapot" => once(&mut teapot, "teapot", map.next_value_seed(text(SHORT))?)?,
                "digest" => once(&mut digest, "digest", map.next_value_seed(text(SHORT))?)?,
                "source" => once(&mut source, "source", map.next_value::<Source>()?)?,
                "identities" => once(
                    &mut identities,
                    "identities",
                    map.next_value::<Identities>()?,
                )?,
                "run" => once(&mut run, "run", map.next_value::<Run>()?)?,
                "endpoints" => once(
                    &mut endpoints,
                    "endpoints",
                    map.next_value_seed(List {
                        kind: Kind::Endpoint,
                        seed: Typed::<Endpoint>(PhantomData),
                        max: None,
                    })?,
                )?,
                "findings" => once(
                    &mut findings,
                    "findings",
                    map.next_value_seed(List {
                        kind: Kind::Finding,
                        seed: Typed::<Finding>(PhantomData),
                        max: None,
                    })?,
                )?,
                _ => return Err(refuse(malformed(Problem::UnknownKey))),
            }
        }
        Ok(RunBaseline {
            name: required(name, "name")?,
            saved: required(saved, "saved")?,
            teapot: required(teapot, "teapot")?,
            digest: required(digest, "digest")?,
            source: required(source, "source")?,
            identities: required(identities, "identities")?,
            run: required(run, "run")?,
            endpoints: required(endpoints, "endpoints")?,
            findings: required(findings, "findings")?,
        })
    }
}

/// The byte offset of serde's line and column in `bytes`.
fn offset(bytes: &[u8], line: usize, column: usize) -> u64 {
    let start: usize = bytes
        .split_inclusive(|b| *b == b'\n')
        .take(line.saturating_sub(1))
        .map(<[u8]>::len)
        .sum();
    u64::try_from(start + column.saturating_sub(1)).unwrap_or(u64::MAX)
}

/// The refusal of a failed parse: the one the reader kept (with the
/// position of the error that carried it when it has none), else the
/// serde error's category in fixed words and its position. The serde
/// error's text is never used: it can quote the file.
fn diagnosis(bytes: &[u8], error: &serde_json::Error, kept: Option<FileError>) -> FileError {
    use serde_json::error::Category;
    let byte = (error.line() > 0).then(|| offset(bytes, error.line(), error.column()));
    match kept {
        Some(FileError::Malformed {
            problem,
            byte: None,
        }) => FileError::Malformed { problem, byte },
        Some(other) => other,
        None => FileError::Malformed {
            problem: match error.classify() {
                Category::Syntax | Category::Io => Problem::NotJson,
                Category::Eof => Problem::CutShort,
                Category::Data => Problem::Structure,
            },
            byte,
        },
    }
}

/// Reads a baseline file under `limits` (module docs).
///
/// # Errors
///
/// [`FileError`]: over a limit, not a baseline, an unsupported version or
/// identity, malformed, invalid, or content that does not match its digest.
/// Nothing is returned but the error: the caller writes nothing.
pub fn read(bytes: &[u8], limits: &Limits) -> Result<RunBaseline, FileError> {
    if bytes.len() > limits.max_bytes {
        return Err(FileError::TooLarge {
            limit: limits.max_bytes,
        });
    }
    BUDGET.with(|b| {
        *b.borrow_mut() = Some(Budget {
            limits: *limits,
            entries: 0,
            endpoints: 0,
            points: 0,
            evaluations: 0,
            findings: 0,
            refusal: None,
        });
    });
    let reading = Reading;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let parsed = de
        .deserialize_map(Top)
        .and_then(|baseline| de.end().map(|()| baseline));
    let refusal = BUDGET.with(|b| b.borrow_mut().as_mut().and_then(|b| b.refusal.take()));
    drop(reading);
    let baseline = parsed.map_err(|e| diagnosis(bytes, &e, refusal))?;
    baseline.validate(limits)?;
    if baseline.content_digest() != baseline.digest {
        return Err(FileError::DigestMismatch);
    }
    Ok(baseline)
}
