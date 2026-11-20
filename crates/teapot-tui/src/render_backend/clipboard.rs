//! OSC 52 copy (ftui-extras `clipboard`), gated on the terminal's capability.
//!
//! This is the one place where bytes that came from a capture are written to
//! the terminal on purpose, and only in one shape: an OSC 52 "set clipboard"
//! sequence, `ESC ] 52 ; c ; <base64> BEL`. The text is base64-encoded, so no
//! captured byte reaches the terminal as itself (plan 7.2): the terminal
//! decodes it into the system clipboard. Everything else that draws goes
//! through the frame and its escaping.
//!
//! - **Capability.** [`Clipboard::from_terminal`] asks ftui's capability
//!   detection. A terminal it does not know to take OSC 52, or any
//!   multiplexer (tmux, screen, zellij: they swallow or mangle the sequence
//!   unless set up for it), gets no sequence at all: [`Clipboard::copy`]
//!   answers [`CopyError::Unsupported`] and the caller shows a toast.
//!   External tools (`xclip`, `pbcopy`) are never run.
//! - **Size cap.** At most [`MAX_COPY`] bytes of text, so the base64 payload
//!   stays under the limit most terminals accept (about 74 KB); longer text
//!   is refused with [`CopyError::TooLarge`], never cut silently.
//! - **One writer.** The sequence is written from `update`, on the UI thread,
//!   between frames, to the stream the render loop writes frames to, and
//!   flushed, so it never lands inside a frame.
//! - **Tests.** [`Clipboard::recording`] writes into a buffer instead of the
//!   terminal, with the capability given, so a test sees the exact bytes.
//!
//! Owner: bn-1ti.

use std::fmt;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};

use ftui_core::terminal_capabilities::TerminalCapabilities;
use ftui_extras::clipboard::{Clipboard as Osc52, ClipboardError, ClipboardSelection};

/// The most bytes of text one copy carries. Base64 makes 4 bytes of 3, so the
/// payload is at most 65,536 bytes, under ftui's default OSC 52 limit.
pub const MAX_COPY: usize = 48 * 1024;

/// Why nothing was copied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyError {
    /// The terminal is not known to take OSC 52 (or runs in a multiplexer).
    #[error("this terminal does not take OSC 52 clipboard writes")]
    Unsupported,
    /// The text is longer than [`MAX_COPY`].
    #[error("{len} bytes is more than the {max}-byte copy limit")]
    TooLarge {
        /// Bytes of text.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// Writing the sequence failed.
    #[error("the clipboard write failed: {0}")]
    Write(String),
}

/// Where the sequence goes.
#[derive(Clone)]
enum Sink {
    /// The terminal: the stream the render loop draws on.
    Terminal,
    /// A buffer, for tests.
    Recording(Arc<Mutex<Vec<u8>>>),
}

/// Copies text to the system clipboard through the terminal. See the module
/// docs.
#[derive(Clone)]
pub struct Clipboard {
    osc52: Osc52,
    sink: Sink,
}

impl fmt::Debug for Clipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Clipboard")
            .field("osc52", &self.supported())
            .field("recording", &matches!(self.sink, Sink::Recording(_)))
            .finish()
    }
}

impl Default for Clipboard {
    fn default() -> Self {
        Self::from_terminal()
    }
}

/// The bytes a [`Clipboard::recording`] clipboard wrote.
#[derive(Debug, Clone, Default)]
pub struct Recorded(Arc<Mutex<Vec<u8>>>);

impl Recorded {
    /// Everything written so far.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A writer into a shared buffer.
struct Buffer<'a>(&'a Mutex<Vec<u8>>);

impl Write for Buffer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Clipboard {
    /// The controlling terminal's clipboard, as far as its environment says
    /// it takes OSC 52.
    #[must_use]
    pub fn from_terminal() -> Self {
        Self::new(TerminalCapabilities::detect(), Sink::Terminal)
    }

    /// A clipboard that records what it would write, for tests: `osc52` says
    /// whether the pretend terminal takes OSC 52.
    #[must_use]
    pub fn recording(osc52: bool) -> (Self, Recorded) {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let caps = TerminalCapabilities::builder()
            .osc52_clipboard(osc52)
            .build();
        (
            Self::new(caps, Sink::Recording(Arc::clone(&buffer))),
            Recorded(buffer),
        )
    }

    fn new(caps: TerminalCapabilities, sink: Sink) -> Self {
        // OSC 52 only: no external tools, no multiplexer passthrough.
        let payload = MAX_COPY.div_ceil(3) * 4;
        Self {
            osc52: Osc52::with_max_payload(caps, payload),
            sink,
        }
    }

    /// Whether a copy can work here.
    #[must_use]
    pub const fn supported(&self) -> bool {
        self.osc52.is_available()
    }

    /// Puts `text` on the clipboard: writes one OSC 52 sequence and flushes
    /// it. Returns the bytes of text copied.
    ///
    /// # Errors
    ///
    /// [`CopyError::Unsupported`] (nothing is written),
    /// [`CopyError::TooLarge`] (nothing is written), [`CopyError::Write`].
    pub fn copy(&self, text: &str) -> Result<usize, CopyError> {
        if !self.supported() {
            return Err(CopyError::Unsupported);
        }
        if text.len() > MAX_COPY {
            return Err(CopyError::TooLarge {
                len: text.len(),
                max: MAX_COPY,
            });
        }
        let result = match &self.sink {
            Sink::Terminal => {
                // The deliberate exception to the one-writer rule (module
                // docs): the frame stream, between frames, flushed.
                let out = io::stdout();
                let mut out = out.lock();
                self.osc52
                    .set(text, ClipboardSelection::Clipboard, &mut out)
            }
            Sink::Recording(buffer) => {
                self.osc52
                    .set(text, ClipboardSelection::Clipboard, &mut Buffer(buffer))
            }
        };
        result.map(|()| text.len()).map_err(|e| match e {
            ClipboardError::NotAvailable => CopyError::Unsupported,
            other => CopyError::Write(other.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capable_terminal_gets_one_base64_sequence() {
        let (clipboard, recorded) = Clipboard::recording(true);
        assert_eq!(clipboard.copy("a\u{1b}[2Jb"), Ok(6));
        // The escape byte is inside the base64, never sent as itself.
        assert_eq!(recorded.bytes(), b"\x1b]52;c;YRtbMkpi\x07");
    }

    #[test]
    fn an_incapable_terminal_gets_nothing() {
        let (clipboard, recorded) = Clipboard::recording(false);
        assert!(!clipboard.supported());
        assert_eq!(clipboard.copy("x"), Err(CopyError::Unsupported));
        assert_eq!(recorded.bytes(), b"");
    }

    #[test]
    fn text_over_the_cap_is_refused_whole() {
        let (clipboard, recorded) = Clipboard::recording(true);
        let max = "x".repeat(MAX_COPY);
        assert_eq!(clipboard.copy(&max), Ok(MAX_COPY));
        let before = recorded.bytes().len();
        assert_eq!(
            clipboard.copy(&format!("{max}y")),
            Err(CopyError::TooLarge {
                len: MAX_COPY + 1,
                max: MAX_COPY
            })
        );
        assert_eq!(recorded.bytes().len(), before, "nothing more was written");
    }
}
