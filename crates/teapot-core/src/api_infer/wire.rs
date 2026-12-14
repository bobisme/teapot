//! The one step a text taken from a flow passes before the description
//! holds it (review th-5saxbb).
//!
//! Examples are judged by the caller's [`super::Sensitive`] rule. Everything
//! else the document takes from a flow (a path segment, a parameter, header,
//! cookie, form or JSON name, a media type, a session label, the host) is
//! judged here by the caller's [`super::Secret`] rule, the export redaction
//! rules' (`teapot_store::sitemap::text_is_secret`). Each text is judged as
//! it is and, when it holds a `%`, percent-decoded, before it becomes a key
//! of the folded state, so two texts that both hold a secret fold into one
//! place and the counts never depend on the secret:
//!
//! - a path segment becomes the placeholder [`SECRET_SEGMENT`], as an
//!   identifier becomes `{id}`: the path keeps its shape and its parameter;
//! - a name or a session label becomes [`MASK`], the mark the export and
//!   the examples use: the place stays and says a name was withheld. The
//!   folded state keeps that it was withheld ([`Named`]), so a literal
//!   name spelled `[REDACTED]` is not taken for one (bn-3907);
//! - a media type becomes [`REDACTED_MEDIA`], so the content map stays a map
//!   of media types; its body is not described;
//! - a host is not written: no title names it, no server is written, and the
//!   caller is not given it ([`super::Inferred::host`]).
//!
//! The writer checks every string it writes again by the same rule
//! (`openapi`'s gate), so a text built from judged parts (a server URL, a
//! path) cannot carry one past it either: a hit fails the run and names no
//! text.

use std::borrow::Cow;

use super::{MASK, Secret};
use crate::shape;

/// The placeholder of a path segment that holds a secret.
pub const SECRET_SEGMENT: &str = "{secret}";

/// The media type written for one that holds a secret.
pub const REDACTED_MEDIA: &str = "application/x-redacted";

/// What [`Wire::name`] made of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Named<'a> {
    /// Shown as it is, whatever it spells.
    Shown(&'a str),
    /// It holds a secret: written [`MASK`].
    Withheld,
}

impl<'a> Named<'a> {
    /// The text written: the name, or [`MASK`].
    pub(super) const fn text(self) -> &'a str {
        match self {
            Self::Shown(text) => text,
            Self::Withheld => MASK,
        }
    }
}

/// The judge of wire text (module docs).
#[derive(Debug, Clone, Copy)]
pub(super) struct Wire {
    secret: Secret,
}

impl Wire {
    pub(super) const fn new(secret: Secret) -> Self {
        Self { secret }
    }

    /// Whether `text`, as it is or percent-decoded, holds a secret.
    pub(super) fn holds_secret(self, text: &str) -> bool {
        if (self.secret)(text) {
            return true;
        }
        text.contains('%') && {
            let decoded = shape::percent_decode(text.as_bytes());
            (self.secret)(&String::from_utf8_lossy(&decoded))
        }
    }

    /// A name, key or session label: shown as it is, or withheld (written
    /// [`MASK`]). bn-3907: the decision is the value, so a literal
    /// `[REDACTED]` is [`Named::Shown`].
    pub(super) fn name(self, text: &str) -> Named<'_> {
        if self.holds_secret(text) {
            Named::Withheld
        } else {
            Named::Shown(text)
        }
    }

    /// A media type: itself, or [`REDACTED_MEDIA`].
    pub(super) fn media(self, text: &str) -> Cow<'_, str> {
        if self.holds_secret(text) {
            Cow::Borrowed(REDACTED_MEDIA)
        } else {
            Cow::Borrowed(text)
        }
    }

    /// A path template with every segment that holds a secret (a literal
    /// one, or the extension of a placeholder) written [`SECRET_SEGMENT`].
    pub(super) fn template(self, template: &str) -> Cow<'_, str> {
        let secret = |segment: &str| !segment.is_empty() && self.holds_secret(segment);
        if !template.split('/').any(secret) {
            return Cow::Borrowed(template);
        }
        let written: Vec<&str> = template
            .split('/')
            .map(|segment| {
                if secret(segment) {
                    SECRET_SEGMENT
                } else {
                    segment
                }
            })
            .collect();
        Cow::Owned(written.join("/"))
    }
}
