//! Exports (plan 3.1, 13): HAR, curl, `HTTPie` and raw, with redaction.
//!
//! Every exporter is a pure function from loaded flows (and their body bytes)
//! to bytes: no I/O, no clock, so the `flows export` command (bn-30v) and the
//! TUI share them. The I/O that goes with them is in this file: reading the
//! bodies ([`load_bodies`]) and writing a private file ([`write_private_file`]).
//!
//! # What leaves the project
//!
//! The stored data is complete. A HAR is meant for other people, so it is
//! redacted by default ([`Format::redacts_by_default`]); curl, `HTTPie` and raw
//! exist to be run again, so they include every captured logical field, say so
//! ([`Format::completeness_notice`]) and go to a file with mode 0600
//! ([`write_private_file`]). Redaction is a [`Redactor`] that any format can
//! apply, so `--no-redact` and a redacted curl command mean the same thing in
//! every format: [`ExportOptions::redactor`] is `Some` or `None`, and the
//! default comes from the format. One provenance-bound exception is stricter:
//! a flow with immutable clearance provenance always masks the applied
//! clearance cookie, User-Agent and client hints because this command has no
//! `--values` path.
//!
//! Owner: bn-148.

pub mod curl;
// bn-2zjr (M5, notes/m5-layout.md): findings export as JSON, SARIF, Markdown.
pub mod findings;
pub mod har;
pub mod httpie;
pub mod msg;
pub mod raw;
pub mod redact;
pub mod request;
pub mod shell;
pub mod url;

#[cfg(test)]
mod tests;

use std::io::Write as _;
use std::path::Path;

use teapot_core::flow::{Flow, FlowId};

pub use redact::Redactor;

use crate::query::{BodyRead, FlowReader, MAX_BODY_READ, QueryError};
use crate::record::MessageKind;

/// A format `flows export` writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// HTTP Archive 1.2, a JSON document. Redacted by default.
    Har,
    /// A `curl` command line. Complete by default.
    Curl,
    /// An `HTTPie` (`http`) command line. Complete by default.
    Httpie,
    /// The captured bytes of one message. Complete by default.
    Raw,
}

impl Format {
    /// Every format.
    pub const ALL: [Self; 4] = [Self::Har, Self::Curl, Self::Httpie, Self::Raw];

    /// The name used on the command line and in JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Har => "har",
            Self::Curl => "curl",
            Self::Httpie => "httpie",
            Self::Raw => "raw",
        }
    }

    /// True when the format is redacted unless the person opts out (plan 13):
    /// the ones meant to be shared.
    #[must_use]
    pub const fn redacts_by_default(self) -> bool {
        matches!(self, Self::Har)
    }

    /// What to print on stderr when the output is complete (not redacted): it
    /// holds credentials and a person must know. `None` when redacted output
    /// is what is written. The command writes it, and writes a file with
    /// [`write_private_file`].
    #[must_use]
    pub const fn completeness_notice(self, redacted: bool) -> Option<&'static str> {
        if redacted {
            return None;
        }
        Some(match self {
            Self::Har => {
                "warning: this export is not redacted: it contains cookies, tokens and other credentials from the project"
            }
            Self::Curl | Self::Httpie | Self::Raw => {
                "note: this export is complete, not redacted: it contains captured credentials and says when a physical upstream request or origin response is unavailable, so that it can be used without a false wire-evidence claim; a file is written with mode 0600"
            }
        })
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A format name that is not one of [`Format::ALL`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown export format {0:?}: use har, curl, httpie or raw")]
pub struct UnknownFormat(pub String);

impl std::str::FromStr for Format {
    type Err = UnknownFormat;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|f| f.as_str() == text)
            .ok_or_else(|| UnknownFormat(teapot_core::redact::cut_for_message(text, 32)))
    }
}

/// The bytes of one body, as stored (content coding kept).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBody {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// True when they are less than the whole stored body (a read bound).
    pub cut: bool,
}

impl ExportBody {
    /// A whole body.
    #[must_use]
    pub const fn whole(bytes: Vec<u8>) -> Self {
        Self { bytes, cut: false }
    }
}

/// The body bytes of a flow's four messages. A message whose body is not here
/// and not inline in the flow is reported as "not loaded", never as empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bodies {
    /// The request as received.
    pub request: Option<ExportBody>,
    /// The request as sent.
    pub request_sent: Option<ExportBody>,
    /// The captured upstream response, qualified by the flow's response
    /// representation.
    pub response: Option<ExportBody>,
    /// The response as sent.
    pub response_sent: Option<ExportBody>,
}

/// One flow to export, with its bodies.
#[derive(Debug, Clone, Copy)]
pub struct ExportItem<'a> {
    /// The flow.
    pub flow: &'a Flow,
    /// Its body bytes.
    pub bodies: &'a Bodies,
}

/// Which message [`raw`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RawPart {
    /// The request as it arrived from the client.
    Request,
    /// The request as physically captured upstream. Unavailable for an
    /// alternate transport whose emitted representation was not exposed.
    RequestSent,
    /// The response physically captured from the origin. Unavailable when an
    /// alternate transport exposed only a parsed/rebuilt response or when the
    /// stored representation is unknown.
    Response,
    /// The response as written to the client.
    ResponseSent,
    /// The physically captured upstream request if there was one, else as
    /// received. Unavailable for an alternate transport whose emitted
    /// representation was not exposed.
    #[default]
    Best,
}

/// How much of a body a HAR carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BodyPolicy {
    /// The bodies (redacted when the export is).
    #[default]
    Include,
    /// Sizes and types only: the safest form to share.
    Omit,
}

/// Options for [`render`].
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// The ordinary redaction to apply, or `None` when ordinary captured
    /// credentials are complete. Clearance-bound identity remains masked.
    pub redactor: Option<Redactor>,
    /// Which messages of a flow the request/response formats show.
    pub view: msg::View,
    /// Which message [`raw`] writes.
    pub raw_part: RawPart,
    /// Whether a HAR carries bodies.
    pub har_bodies: BodyPolicy,
}

impl ExportOptions {
    /// The defaults for `format`: redacted for a HAR, complete otherwise.
    #[must_use]
    pub fn for_format(format: Format) -> Self {
        Self {
            redactor: format.redacts_by_default().then(Redactor::standard),
            view: msg::View::default(),
            raw_part: RawPart::default(),
            har_bodies: BodyPolicy::default(),
        }
    }

    /// `--no-redact`: disables ordinary redaction, not the provenance-bound
    /// clearance credential rule.
    #[must_use]
    pub fn no_redact(mut self) -> Self {
        self.redactor = None;
        self
    }

    /// Redacts with `redactor`, in any format.
    #[must_use]
    pub fn redact(mut self, redactor: Redactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Whether this flow is redacted by ordinary rules or by its clearance
    /// provenance. Used by command results as well as the format renderers.
    #[must_use]
    pub const fn redacts(&self, flow: &Flow) -> bool {
        self.redactor.is_some() || flow.provenance.is_clearance()
    }

    fn redactor_for_flow(&self, flow: &Flow) -> Option<Redactor> {
        let clearance = flow.provenance.is_clearance();
        match (&self.redactor, clearance) {
            (Some(redactor), _) => Some(redactor.clone()),
            (None, true) => Some(Redactor::standard()),
            (None, false) => None,
        }
    }

    /// Redaction for the request selected by `view`. Clearance-bound browser
    /// identity is present in the upstream form; on originated flows there is
    /// no separate client form, so the one recorded request is also upstream.
    fn request_redactor(&self, flow: &Flow) -> Option<Redactor> {
        let redactor = ambiguous_request(self.redactor_for_flow(flow)?, flow);
        let clearance = match self.view {
            msg::View::Upstream => flow.provenance.clearance_on_sent(),
            msg::View::Client => flow.provenance.clearance_on_received(),
        };
        Some(if clearance {
            redactor.with_clearance_identity()
        } else {
            redactor
        })
    }

    fn raw_redactor(&self, flow: &Flow) -> Option<Redactor> {
        let mut redactor = self.redactor_for_flow(flow)?;
        let clearance = match self.raw_part {
            RawPart::Request => flow.provenance.clearance_on_received(),
            RawPart::RequestSent | RawPart::Best => flow.provenance.clearance_on_sent(),
            RawPart::Response | RawPart::ResponseSent => false,
        };
        if !matches!(self.raw_part, RawPart::Response | RawPart::ResponseSent) {
            redactor = ambiguous_request(redactor, flow);
        }
        Some(if clearance {
            redactor.with_clearance_identity()
        } else {
            redactor
        })
    }
}

/// `redactor` for the request of `flow`: one sent in raw payload mode (its
/// `raw-payload` tag, bn-1iab) may be deliberately ambiguous, so its
/// doubtful query and body are masked whole
/// ([`Redactor::with_ambiguous_request`]).
pub(crate) fn ambiguous_request(redactor: Redactor, flow: &Flow) -> Redactor {
    if flow.annotations.raw_payload() {
        redactor.with_ambiguous_request()
    } else {
        redactor
    }
}

/// What an export produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The output.
    pub bytes: Vec<u8>,
    /// Caveats for the person, one line each, for stderr: what the output
    /// does not reproduce, and anything cut. Also in the output as comments
    /// where the format has them.
    pub notes: Vec<String>,
}

/// Why an export could not be made.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExportError {
    /// No flow was given.
    #[error("nothing to export")]
    NoFlows,
    /// The format writes one message and was given several flows.
    #[error("the {0} format exports one flow at a time")]
    OneFlowOnly(Format),
    /// The flow has no such message.
    #[error("flow {flow} has no {part}")]
    NoSuchPart {
        /// The flow.
        flow: FlowId,
        /// The message asked for.
        part: &'static str,
    },
    /// The body is in the store and the caller did not supply it, so the
    /// export would silently drop it.
    #[error("flow {flow}: the {part} body was not loaded")]
    BodyNotLoaded {
        /// The flow.
        flow: FlowId,
        /// The message.
        part: &'static str,
    },
    /// The HAR could not be written as JSON.
    #[error("cannot write the HAR: {0}")]
    Json(#[from] serde_json::Error),
}

/// Writes `items` in `format`.
///
/// # Errors
///
/// [`ExportError`] when nothing is given, when raw is given several flows or
/// a message the flow lacks, or when a body was not loaded.
pub fn render(
    format: Format,
    items: &[ExportItem<'_>],
    options: &ExportOptions,
) -> Result<Rendered, ExportError> {
    if items.is_empty() {
        return Err(ExportError::NoFlows);
    }
    match format {
        Format::Har => har::render(items, options),
        Format::Curl => Ok(curl::render(items, options)),
        Format::Httpie => Ok(httpie::render(items, options)),
        Format::Raw => raw::render(items, options),
    }
}

/// Reads the four bodies of `flow` from the store, as stored, at most
/// [`MAX_BODY_READ`] bytes each (a longer body is marked cut).
///
/// # Errors
///
/// Store errors: a missing or damaged blob is an error, never an empty body.
pub fn load_bodies(reader: &FlowReader, flow: &Flow) -> Result<Bodies, QueryError> {
    let read = BodyRead {
        decode: false,
        max_bytes: MAX_BODY_READ,
    };
    let one = |kind: MessageKind, present: bool| -> Result<Option<ExportBody>, QueryError> {
        if !present {
            return Ok(None);
        }
        Ok(reader.read_body(flow.id, kind, read)?.map(|b| ExportBody {
            bytes: b.bytes,
            cut: b.cut,
        }))
    };
    let has = |m: Option<&teapot_core::flow::Body>| m.is_some();
    Ok(Bodies {
        request: one(MessageKind::Request, has(flow.request.body.as_ref()))?,
        request_sent: one(
            MessageKind::RequestSent,
            has(flow.request_sent.as_ref().and_then(|r| r.body.as_ref())),
        )?,
        response: one(
            MessageKind::Response,
            has(flow.response.as_ref().and_then(|r| r.body.as_ref())),
        )?,
        response_sent: one(
            MessageKind::ResponseSent,
            has(flow.response_sent.as_ref().and_then(|r| r.body.as_ref())),
        )?,
    })
}

/// Whether [`write_private_file`] could write at `path` now, without writing: its
/// refusals, and that its directory is there and may be written to. The disk may still
/// be full.
///
/// # Errors
///
/// The I/O error the write would give.
pub fn check_private_file(path: &Path) -> std::io::Result<()> {
    use rustix::fs::Access;

    file_name_of(path)?;
    Ok(rustix::fs::access(
        directory_of(path),
        Access::WRITE_OK | Access::EXEC_OK,
    )?)
}

fn directory_of(path: &Path) -> &Path {
    path.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Whether `euid` may not replace a file of user `file` in a directory of this owner and
/// mode: in a sticky one only the owner of the file, that of the directory and root may.
const fn is_kept_by_its_owner(euid: u32, file: u32, (owner, mode): (u32, u32)) -> bool {
    mode & 0o1000 != 0 && euid != 0 && euid != file && euid != owner
}

/// The name of the file at `path`. Refused: a path that ends in none (`new/` and `new/.`
/// can only be a directory), and a symlink, anything but a regular file, or another user's
/// file that only they may replace, that is there.
fn file_name_of(path: &Path) -> std::io::Result<&std::ffi::OsStr> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::MetadataExt as _;

    // `Path` reads past a `/` or `/.` at the end.
    let ends_with = |name: &&std::ffi::OsStr| {
        let (path, name) = (path.as_os_str(), name.as_encoded_bytes());
        path.as_encoded_bytes().ends_with(name)
    };
    let name = path
        .file_name()
        .filter(ends_with)
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "the path names no file"))?;
    match path.symlink_metadata() {
        Ok(meta) if !meta.file_type().is_file() => Err(Error::new(
            ErrorKind::InvalidInput,
            format!("{} exists and is not a regular file", path.display()),
        )),
        Ok(meta) => {
            let dir = directory_of(path).metadata()?;
            let euid = rustix::process::geteuid().as_raw();
            if is_kept_by_its_owner(euid, meta.uid(), (dir.uid(), dir.mode())) {
                let why = format!(
                    "{} is another user's, in a directory where only its owner may replace it",
                    path.display()
                );
                return Err(Error::new(ErrorKind::PermissionDenied, why));
            }
            Ok(name)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(name),
        Err(e) => Err(e),
    }
}

/// Writes `bytes` to `path` with mode 0600, whatever the umask.
///
/// An existing file is replaced by a new one with mode 0600. A symlink, or
/// anything but a regular file, at `path` is refused.
///
/// All or nothing (bn-3g8): the bytes go to a new temporary file beside
/// `path` (`.<name>.tmp-<32 hex>`, mode 0600), which is synced and then
/// renamed over `path`. A failure on the way (a full disk) removes the
/// temporary file and leaves `path` as it was: never a truncated export that
/// looks like a whole one.
///
/// # Errors
///
/// The I/O error.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let name = file_name_of(path)?;
    let dir = directory_of(path);
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(".tmp-");
    for b in random {
        temp_name.push(format!("{b:02x}"));
    }
    let temp = dir.join(temp_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&temp)?;
    let written = file
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}
