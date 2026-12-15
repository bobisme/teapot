//! bn-12nr: the one rule that writes a value as a shell word.
//!
//! Every command teapot prints for a person or a script to paste or run is
//! quoted word by word with [`word`] (or [`word_bytes`], the same rule over
//! bytes). No other function in teapot quotes text for a shell, and a source
//! guard (`crates/teapot/tests/cli/quoting.rs`) fails on a new one.
//!
//! It lives in this crate, the bottom of the stack, so that core, Lua, the
//! store and the engine all reach it; `teapot_api::shell` re-exports it.
//! The words must read back unchanged in sh, bash, zsh and fish; the tests
//! in `teapot-api` run hostile words through all four.

/// The characters a word may hold unquoted, besides ASCII letters and
/// digits. None of them means anything to sh, bash, zsh or fish inside a
/// word.
const BARE: &[u8] = b"/._-+,:@%=";

/// `text` as one word that sh, bash, zsh and fish all read back as `text`.
///
/// It is bare when it uses only ASCII letters, digits and `/._-+,:@%=` and
/// does not start with `=` (zsh expands `=name` to a path) or `%` (job and
/// process expansion in older shells). Otherwise it is single-quoted: a `'`
/// is written `'\''` and a `\` is written `'\\'`, both outside the quotes,
/// because fish reads `\\` and `\'` inside single quotes as escapes and the
/// others do not; outside quotes all four read them alike.
#[must_use]
pub fn word(text: &str) -> String {
    let bytes = word_bytes(text.as_bytes());
    // The rule adds only ASCII to what it was given.
    String::from_utf8(bytes).unwrap_or_default()
}

/// [`word`] over bytes: the same rule, for a value that is not text (a
/// header value, a body). A NUL cannot be in an argument at all, so the
/// caller must keep it out (`export` sends such a body through `printf`).
#[must_use]
pub fn word_bytes(bytes: &[u8]) -> Vec<u8> {
    let bare = !bytes.is_empty()
        && !matches!(bytes[0], b'=' | b'%')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || BARE.contains(b));
    if bare {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len() + 2);
    out.push(b'\'');
    for &b in bytes {
        match b {
            b'\'' => out.extend_from_slice(br"'\''"),
            b'\\' => out.extend_from_slice(br"'\\'"),
            b => out.push(b),
        }
    }
    out.push(b'\'');
    out
}

/// A word that is never built from captured data: text a person is meant to
/// see expanded by their own shell (`$HOME`, `~`), written in the source
/// next to the command it belongs to.
///
/// It is not a second quoting rule: it quotes nothing. The only way to make
/// one is [`Literal::new`] with a `&'static str`, so a value read from a
/// flow, a file or a lead cannot become one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Literal(&'static str);

impl Literal {
    /// A literal word, written in the source.
    #[must_use]
    pub const fn new(text: &'static str) -> Self {
        Self(text)
    }

    /// The word, as printed.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for Literal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
