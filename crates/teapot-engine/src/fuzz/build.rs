//! The request a payload makes: the positions of a run and how a payload is
//! written at each.
//!
//! Two kinds of position (`teapot_api::commands::fuzz`):
//!
//! - **Points** (`--at`): the request of a captured flow, its insertion
//!   points extracted once (`teapot_core::points`). One payload at one point
//!   is `teapot_core::points::write::write` from the ORIGINAL request, so it
//!   escapes only what the location cannot carry and never shifts another
//!   point. Several payloads in one request (pitchfork, cluster) are written
//!   one after the other: after each write the edited request's points are
//!   extracted again and the next point is found by its id; a point the
//!   previous payload removed (a `/` in a path segment, a rewritten array)
//!   gives a `stale-point` skip, never a wrong request.
//! - **Template** (`--raw`): a `§...§` template written exactly
//!   (`teapot_core::points::spec::Template`), no escaping, no
//!   `Content-Length` correction, sent as raw bytes.
//!
//! A payload that cannot be written is [`Skip`] data with the writer's own
//! reason code, never an error: the run records a `skipped` row and goes on.
//!
//! Owner: bn-1hcj (M5, notes/m5-layout.md).

use teapot_api::commands::fuzz::FuzzPosition;
use teapot_core::codec_text::jwt::Refusal;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{Headers, Request};
use teapot_core::points::spec::{DEFAULT_MAX_SELECTED, SelectError, Spec, Template, select};
use teapot_core::points::write::{MAX_PAYLOAD, Options as WriteOptions, Source, write};
use teapot_core::points::{self, Extraction, Options as PointOptions, Parts, Point};

use crate::replay::Message;

/// A payload that could not be written, and the reason code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    /// The writer's code (`read-only`, `unwritable-bytes`, `stale-point`,
    /// `payload-too-large`, ...).
    pub reason: &'static str,
}

/// The body of a request, content-decoded for point extraction.
///
/// A body that cannot be decoded is read as it is: the points then come from
/// the coded bytes (the writer says `stale-point` if that is wrong).
#[must_use]
pub fn decoded(headers: &Headers, wire: &[u8]) -> Vec<u8> {
    match decode_body(headers, wire, &DecodeLimits::default()) {
        Ok(d) => d.data,
        Err(_) => wire.to_vec(),
    }
}

/// The points of `request` and its decoded body.
fn extract(
    request: &Request,
    wire: Option<&[u8]>,
    options: &PointOptions,
) -> (Vec<u8>, Vec<Point>) {
    let (body, extraction) = extraction(request, wire, options);
    (body, extraction.points)
}

/// [`extract`] with the extraction's notes.
fn extraction(
    request: &Request,
    wire: Option<&[u8]>,
    options: &PointOptions,
) -> (Vec<u8>, Extraction) {
    let body = wire.map_or_else(Vec::new, |w| decoded(&request.headers, w));
    let found = points::extract(&Parts::of(request, &body), options);
    (body, found)
}

/// The header names an `--at` spec names (`header:X-Api`, also inside a nested
/// chain), so a header the request does not carry can be a position.
#[must_use]
pub fn header_names(specs: &[String]) -> Vec<String> {
    let mut names = Vec::new();
    for spec in specs {
        let spec = spec.trim();
        let spec = spec.strip_prefix("p1:").unwrap_or(spec);
        // A header is the outermost step of a chain: the spec starts with it.
        let Some(tail) = spec.strip_prefix("header:") else {
            continue;
        };
        let end = tail.find(['#', '>', '~']).unwrap_or(tail.len());
        let name = tail[..end].trim();
        if !name.is_empty() && name.len() <= 128 && !names.iter().any(|n: &String| n == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// The point options of a run: the default header points plus the headers
/// the `--at` specs name.
#[must_use]
pub fn point_options(specs: &[String]) -> PointOptions {
    let mut options = PointOptions::default();
    for name in header_names(specs) {
        if !options
            .headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&name))
        {
            options.headers.push(name);
        }
    }
    options
}

/// The chosen points of one request.
#[derive(Debug, Clone)]
pub struct PointSet {
    /// The extraction options (the same for every re-extraction, so ids
    /// agree).
    pub options: PointOptions,
    /// Every point of the request.
    pub points: Vec<Point>,
    /// The request's body after content decoding: what the points were read
    /// from.
    pub body: Vec<u8>,
    /// Indexes into `points` of the positions, in position order.
    pub selected: Vec<usize>,
    /// How each payload is written: the default, or raw payload mode
    /// (`write.raw`, `--raw-payloads`, bn-1iab), which nothing sets
    /// implicitly.
    pub write: WriteOptions,
    /// bn-1u5ys: a value of the request is a JWT the shared token reader
    /// refuses (a `jwt-refused-*` note), so no point inside it is listed: why, for
    /// `fuzz start` to say instead of a bare "matches no point".
    pub jwt_refused: Option<Refusal>,
}

/// The positions of a run.
#[derive(Debug, Clone)]
pub enum Positions {
    /// `--at`: insertion points.
    Points(PointSet),
    /// `--raw`: a template.
    Template(Template),
}

impl Positions {
    /// How many positions.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self {
            Self::Points(p) => p.selected.len(),
            Self::Template(t) => t.len(),
        }
    }

    /// True with no position.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `points` or `raw`.
    #[must_use]
    pub const fn source(&self) -> &'static str {
        match self {
            Self::Points(_) => "points",
            Self::Template(_) => "raw",
        }
    }

    /// The positions as the result names them (ids and markers, never
    /// values).
    #[must_use]
    pub fn describe(&self) -> Vec<FuzzPosition> {
        match self {
            Self::Points(p) => p
                .selected
                .iter()
                .enumerate()
                .filter_map(|(index, &at)| {
                    let point = p.points.get(at)?;
                    Some(FuzzPosition {
                        index: index as u64,
                        at: point.id.as_str().to_owned(),
                        location: Some(point.location.as_str().to_owned()),
                    })
                })
                .collect(),
            Self::Template(t) => (0..t.len())
                .map(|index| FuzzPosition {
                    index: index as u64,
                    at: format!("§{}", index + 1),
                    location: None,
                })
                .collect(),
        }
    }

    /// The request as it stands, every position at its own value: the
    /// baseline's request.
    #[must_use]
    pub fn original(&self, request: &Request, wire: Option<&[u8]>) -> Message {
        match self {
            Self::Points(_) => Message::Request {
                request: Box::new(request.clone()),
                body: wire.map(<[u8]>::to_vec),
            },
            Self::Template(t) => Message::Raw(t.render_defaults()),
        }
    }

    /// The request with `payload` at `position` for each pair of `assigns`.
    ///
    /// # Errors
    ///
    /// [`Skip`]: the payload cannot be written there.
    pub fn build(
        &self,
        request: &Request,
        wire: Option<&[u8]>,
        assigns: &[(usize, &[u8])],
    ) -> Result<Message, Skip> {
        match self {
            Self::Template(t) => template(t, assigns),
            Self::Points(set) => write_points(set, request, wire, assigns),
        }
    }
}

fn template(t: &Template, assigns: &[(usize, &[u8])]) -> Result<Message, Skip> {
    if assigns.iter().any(|(_, p)| p.len() > MAX_PAYLOAD) {
        return Err(Skip {
            reason: "payload-too-large",
        });
    }
    let bytes = if let [(at, payload)] = assigns {
        t.render_one(*at, payload)
    } else {
        let mut ordered: Vec<&[u8]> = t.positions().iter().map(|p| p.default.as_slice()).collect();
        for (at, payload) in assigns {
            if let Some(slot) = ordered.get_mut(*at) {
                *slot = payload;
            }
        }
        t.render(&ordered)
    };
    bytes.map(Message::Raw).map_err(|_| Skip {
        reason: "stale-point",
    })
}

fn write_points(
    set: &PointSet,
    request: &Request,
    wire: Option<&[u8]>,
    assigns: &[(usize, &[u8])],
) -> Result<Message, Skip> {
    let options = set.write;
    let mut current: Option<(Request, Option<Vec<u8>>)> = None;
    // Last point of the request first: a payload that changes the structure
    // (a `/` in a path segment, a rewritten array) can only move what comes
    // after it, so the points still to write are where their ids say.
    let mut order: Vec<(usize, &(usize, &[u8]))> = assigns
        .iter()
        .map(|a| (set.selected.get(a.0).copied().unwrap_or(usize::MAX), a))
        .collect();
    order.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (n, (_, (position, payload))) in order.into_iter().enumerate() {
        let stale = || Skip {
            reason: "stale-point",
        };
        let chosen = set
            .selected
            .get(*position)
            .and_then(|&at| set.points.get(at))
            .ok_or_else(stale)?;
        let outcome = if n == 0 {
            // The first write is from the original request and its points.
            let mut src = Source::new(request, &set.body, &set.points);
            if let Some(raw) = wire.filter(|_| request.headers.contains(b"content-encoding")) {
                src = src.with_raw_body(raw);
            }
            write(&src, chosen, payload, &options, None)
        } else {
            let (req, held) = current.as_ref().ok_or_else(stale)?;
            let (body, found) = extract(req, held.as_deref(), &set.options);
            let again = found.iter().find(|p| p.id == chosen.id).ok_or_else(stale)?;
            let mut src = Source::new(req, &body, &found);
            if let Some(raw) = held
                .as_deref()
                .filter(|_| req.headers.contains(b"content-encoding"))
            {
                src = src.with_raw_body(raw);
            }
            write(&src, again, payload, &options, None)
        };
        let Some(edited) = outcome.edited else {
            return Err(Skip {
                reason: outcome.report.skip.map_or("unwritable", |s| s.as_str()),
            });
        };
        let body = edited.body().map(<[u8]>::to_vec);
        current = Some((edited.request, body));
    }
    let (request, body) = current.ok_or(Skip {
        reason: "stale-point",
    })?;
    Ok(Message::Request {
        request: Box::new(request),
        body,
    })
}

impl PointSet {
    /// The points of `request` (whose stored body is `wire`) under
    /// `options`; [`Self::choose`] fills `selected` from `--at`.
    #[must_use]
    pub fn of(request: &Request, wire: Option<&[u8]>, options: PointOptions) -> Self {
        let (body, found) = extraction(request, wire, &options);
        Self {
            options,
            points: found.points,
            body,
            selected: Vec::new(),
            write: WriteOptions::default(),
            jwt_refused: found.jwt_refused,
        }
    }

    /// Chooses the positions: the points of each spec in the order the specs
    /// were given (so `--at a --at b` and two lists pair `a` with the first),
    /// and within a spec in the request's order, each point once. At most
    /// [`DEFAULT_MAX_SELECTED`] in all.
    ///
    /// # Errors
    ///
    /// [`SelectError`]: a spec that chooses no point (with the near ids), or
    /// more positions than a run takes.
    pub fn choose(&mut self, specs: &[Spec]) -> Result<(), SelectError> {
        let mut taken = vec![false; self.points.len()];
        let mut selected = Vec::new();
        for spec in specs {
            for point in select(
                &self.points,
                std::slice::from_ref(spec),
                DEFAULT_MAX_SELECTED,
            )? {
                if let Some(at) = self.points.iter().position(|p| std::ptr::eq(p, point))
                    && !std::mem::replace(&mut taken[at], true)
                {
                    selected.push(at);
                }
            }
        }
        if selected.len() > DEFAULT_MAX_SELECTED {
            return Err(SelectError::TooMany {
                selected: selected.len(),
                limit: DEFAULT_MAX_SELECTED,
            });
        }
        self.selected = selected;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
