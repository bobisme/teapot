//! A raw request template with `§...§` markers (plan 9.2, `fuzz start --raw
//! <file>`): the bytes between a pair of `§` are one position and the
//! default there; everything else is written exactly.
//!
//! ```text
//! GET /search?q=§test§&page=§1§ HTTP/1.1\r\n...
//! ```
//!
//! gives two positions with the defaults `test` and `1`. [`Template::render`]
//! writes the template with a payload at each position, byte for byte: no
//! escaping, no `Content-Length` correction, nothing parsed (a raw send,
//! plan 6.2). A check that wants the request kept valid writes through
//! [`crate::points::write`] instead.
//!
//! * `§` is the two bytes `C2 A7` (UTF-8 of U+00A7). A lone `C2` or `A7`
//!   byte is not a marker.
//! * Markers pair off left to right: the 1st opens, the 2nd closes, the
//!   3rd opens. `§a§§b§` is two positions. An odd count leaves a position
//!   open: [`TemplateError::Unclosed`] names the byte offset of that `§`.
//! * A template that holds a literal `§` cannot say so; use `--at` for it.
//! * At most [`MAX_POSITIONS`] positions and [`MAX_TEMPLATE`] bytes.
//!
//! Owner: bn-3ig5 (M5, notes/m5-layout.md).

use memchr::memmem;

/// The marker: U+00A7 in UTF-8.
pub const MARKER: &[u8] = "§".as_bytes();

/// Most positions in one template.
pub const MAX_POSITIONS: usize = 128;

/// Largest template, in bytes.
pub const MAX_TEMPLATE: usize = 8 * 1024 * 1024;

/// One position: where it is in the template text and what it held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    /// Byte offset in the template of the opening `§`.
    pub offset: usize,
    /// The bytes between the two `§`: the default.
    pub default: Vec<u8>,
}

/// Why text is not a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TemplateError {
    /// A `§` opened a position and no `§` closes it.
    #[error("unclosed § marker opened at byte offset {offset}")]
    Unclosed {
        /// Offset of the opening `§`.
        offset: usize,
    },
    /// More than [`MAX_POSITIONS`] positions.
    #[error(
        "more than {MAX_POSITIONS} § positions (the {MAX_POSITIONS}th ends at byte offset {offset})"
    )]
    TooManyPositions {
        /// Offset just after the last allowed position.
        offset: usize,
    },
    /// Over [`MAX_TEMPLATE`] bytes.
    #[error("the template is {len} bytes (limit {MAX_TEMPLATE})")]
    TooLarge {
        /// Its length.
        len: usize,
    },
    /// [`Template::render`] was given the wrong number of payloads.
    #[error("the template has {positions} positions and {given} payloads were given")]
    PayloadCount {
        /// How many positions.
        positions: usize,
        /// How many payloads.
        given: usize,
    },
}

/// A parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// The literal pieces: `positions.len() + 1` of them.
    literals: Vec<Vec<u8>>,
    positions: Vec<Position>,
}

impl Template {
    /// Reads `text`.
    ///
    /// # Errors
    ///
    /// [`TemplateError`]: too large, too many positions, or an unclosed
    /// marker (with its offset).
    pub fn parse(text: &[u8]) -> Result<Self, TemplateError> {
        if text.len() > MAX_TEMPLATE {
            return Err(TemplateError::TooLarge { len: text.len() });
        }
        let finder = memmem::Finder::new(MARKER);
        let mut literals = Vec::new();
        let mut positions: Vec<Position> = Vec::new();
        let mut from = 0;
        let mut open: Option<usize> = None;
        for at in finder.find_iter(text) {
            match open.take() {
                None => {
                    literals.push(text[from..at].to_vec());
                    open = Some(at);
                }
                Some(start) => {
                    positions.push(Position {
                        offset: start,
                        default: text[start + MARKER.len()..at].to_vec(),
                    });
                    if positions.len() > MAX_POSITIONS {
                        return Err(TemplateError::TooManyPositions {
                            offset: at + MARKER.len(),
                        });
                    }
                }
            }
            from = at + MARKER.len();
        }
        if let Some(offset) = open {
            return Err(TemplateError::Unclosed { offset });
        }
        literals.push(text[from..].to_vec());
        Ok(Self {
            literals,
            positions,
        })
    }

    /// The positions, in order.
    #[must_use]
    pub fn positions(&self) -> &[Position] {
        &self.positions
    }

    /// How many positions.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.positions.len()
    }

    /// True with no position (the template is a plain request).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.positions.is_empty()
    }

    /// The template with `payloads[i]` at position `i`, byte for byte.
    ///
    /// # Errors
    ///
    /// [`TemplateError::PayloadCount`] unless there is one payload per
    /// position.
    pub fn render(&self, payloads: &[&[u8]]) -> Result<Vec<u8>, TemplateError> {
        if payloads.len() != self.positions.len() {
            return Err(TemplateError::PayloadCount {
                positions: self.positions.len(),
                given: payloads.len(),
            });
        }
        let size: usize = self.literals.iter().map(Vec::len).sum::<usize>()
            + payloads.iter().map(|p| p.len()).sum::<usize>();
        let mut out = Vec::with_capacity(size);
        for (literal, payload) in self.literals.iter().zip(payloads) {
            out.extend_from_slice(literal);
            out.extend_from_slice(payload);
        }
        if let Some(last) = self.literals.last() {
            out.extend_from_slice(last);
        }
        Ok(out)
    }

    /// The template with every position's default: the request as the
    /// person wrote it, markers removed.
    #[must_use]
    pub fn render_defaults(&self) -> Vec<u8> {
        let defaults: Vec<&[u8]> = self
            .positions
            .iter()
            .map(|p| p.default.as_slice())
            .collect();
        // One default per position: the count always matches.
        self.render(&defaults).unwrap_or_default()
    }

    /// The template with `payload` at position `at` and every other position
    /// at its default (one position at a time: the sniper form).
    ///
    /// # Errors
    ///
    /// [`TemplateError::PayloadCount`] when `at` is not a position.
    pub fn render_one(&self, at: usize, payload: &[u8]) -> Result<Vec<u8>, TemplateError> {
        if at >= self.positions.len() {
            return Err(TemplateError::PayloadCount {
                positions: self.positions.len(),
                given: at + 1,
            });
        }
        let payloads: Vec<&[u8]> = self
            .positions
            .iter()
            .enumerate()
            .map(|(i, p)| {
                if i == at {
                    payload
                } else {
                    p.default.as_slice()
                }
            })
            .collect();
        self.render(&payloads)
    }
}
