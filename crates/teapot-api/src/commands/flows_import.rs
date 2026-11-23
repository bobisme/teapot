//! `flows import <file.har>` arguments and results: counts, `--dry-run`, `--tag`.
//!
//! Owner: bn-2p7. The reader and the writer are `teapot_store::import`; the
//! handler is `teapot-engine::commands::flows_import`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, ValueHint};

/// Arguments of `teapot flows import`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FlowsImportArgs {
    /// The HAR file. A relative path is relative to where you run teapot.
    pub file: String,
    /// Tag every imported flow (repeat for several). Printable ASCII, no
    /// spaces, up to 64 characters.
    #[serde(default)]
    pub tag: Vec<String>,
    /// Read the file and report what would be imported, without writing.
    #[serde(default)]
    pub dry_run: bool,
}

/// An entry of the HAR that was not imported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkippedEntry {
    /// Its position in `log.entries`, from 0.
    pub index: u64,
    /// Why it was skipped.
    pub reason: String,
}

/// What `flows import` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportResult {
    /// The file read.
    pub file: String,
    /// True when nothing was written.
    pub dry_run: bool,
    /// The tool that wrote the HAR (`log.creator.name`), when it says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    /// Entries in the HAR.
    pub entries: u64,
    /// Flows imported (with `--dry-run`, that would be).
    pub imported: u64,
    /// Entries not imported.
    pub skipped: u64,
    /// The first of them, with the reason each was skipped.
    pub skipped_entries: Vec<SkippedEntry>,
    /// Imported flows whose request or response body is not whole
    /// (truncated or interrupted): the HAR did not carry it, or said it was
    /// cut. Replay refuses these with the reason.
    pub incomplete: u64,
    /// Headers dropped: HTTP/2 pseudo-headers and names that are not HTTP
    /// tokens.
    pub dropped_headers: u64,
    /// Header values in which CR, LF or NUL were replaced by a space.
    pub sanitized_headers: u64,
    /// Messages whose `Content-Encoding` and `Transfer-Encoding` were removed
    /// because the HAR carries the body decoded (`Content-Length` follows the
    /// stored length). Those flows are tagged `import-decoded`.
    pub encodings_removed: u64,
    /// The tags added to each flow.
    pub tags: Vec<String>,
    /// The first imported flow's ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_flow: Option<u64>,
    /// The last imported flow's ID. Flows are numbered in file order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_flow: Option<u64>,
}

/// `teapot flows import <file.har>`.
#[derive(Debug)]
pub struct FlowsImport;

impl Command for FlowsImport {
    type Args = FlowsImportArgs;
    type Output = ImportResult;
    const SPEC: CommandSpec =
        CommandSpec::new("flows.import", "Import a HAR file as flows", "import")
            .about(
                "Reads a HAR 1.2 file (from a browser's developer tools, another proxy or \
         `flows export`) and stores each entry as a flow with origin `import`. \
         Nothing is sent: imported flows are records, which you can list, show, \
         diff and replay like any other (a replay is a new request, checked by \
         the scope and the pass). A HAR is untrusted input and is read with \
         limits (512 MiB, 100000 entries, 20 MiB per body, 128 levels of nesting); \
         a file over a limit, or not a HAR, is refused whole and writes nothing. An \
         entry that cannot be a request (a URL that is not http or https, a \
         method or host that is not valid) is skipped and listed with its reason. \
         Completeness is never implied: a body the HAR does not carry, or says \
         was cut, is stored as truncated with the size the HAR declared, and \
         replay refuses such a flow. HTTP/2 pseudo-headers and header names that \
         are not tokens are dropped, and CR, LF and NUL in a header value are \
         replaced by a space; the counts are reported. A HAR carries bodies decoded, so \
         `Content-Encoding` and `Transfer-Encoding` are removed from a message whose \
         body is stored, `Content-Length` is set to the stored length, and the flow \
         is tagged `import-decoded`. The bytes of a head are not in a HAR, so \
         `flows export --as raw` has none for an imported flow. With --dry-run \
         the file is read and checked and nothing is written. Works with no \
         engine running; with one, the engine's writer stores the flows.",
            )
            .mutating()
            .offline()
            .args(&[
                ArgHint::positional("file")
                    .value_name("FILE")
                    .hint(ValueHint::FilePath)
                    .path(PathForm::File),
                ArgHint::flag("tag").value_name("TAG"),
            ])
            .examples(&[
                Example::new(
                    "See what a HAR holds before importing it",
                    "teapot flows import ./capture.har --dry-run",
                ),
                Example::new(
                    "Import it and tag every flow",
                    "teapot flows import ./capture.har --tag browser --tag login",
                ),
            ])
            .workflow(&[
                Example::new(
                    "Check the file",
                    "teapot flows import ./capture.har --dry-run --json",
                ),
                Example::new(
                    "Import it",
                    "teapot flows import ./capture.har --tag browser",
                ),
                Example::new("Find the flows", "teapot flows list --limit 20"),
                Example::new("Read one", "teapot flows show @last"),
            ]);
}
