//! Quoting for POSIX `sh`: every byte string but one with a NUL has a safe
//! single-quoted form, and a NUL has a `printf` form.
//!
//! The command lines in `curl.rs` and `httpie.rs` carry hostile bytes (header
//! values, bodies), so nothing is ever put in a command except through these
//! two functions. Inside single quotes `sh` interprets nothing: no `$()`, no
//! backticks, no backslash, no glob; only the quote itself ends the string, and
//! it is written as `'\''`. A NUL cannot be in an argument at all (it ends the C
//! string), so a value with a NUL has no quoted form; such a body goes through
//! `printf` and a pipe instead ([`printf_command`]).

/// `bytes` as one `sh` word, or `None` when it holds a NUL (no argument can).
///
/// The word is always single-quoted, even when it would not need quotes, so
/// the form is the same for every input.
#[must_use]
pub fn quote(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.contains(&0) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() + 2);
    out.push(b'\'');
    for &b in bytes {
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(b);
        }
    }
    out.push(b'\'');
    Some(out)
}

/// A `printf` command that writes exactly `bytes` to standard output.
///
/// The command is `printf '<format>'`. Every byte outside printable ASCII is an octal escape
/// of exactly three digits, and `\`, `%` and `'` are escaped, so the format
/// has no conversion and no other escape. Works in any POSIX `sh`, where
/// `printf` is a built-in, so the length of the body is not limited by the
/// size of one argument. A leading `-` is an escape too, or `printf` would
/// take the format for an option.
#[must_use]
pub fn printf_command(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 12);
    out.extend_from_slice(b"printf '");
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            // A format that starts with `-` would be read as an option.
            b'-' if i == 0 => out.extend_from_slice(b"\\055"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'%' => out.extend_from_slice(b"%%"),
            b'\'' => out.extend_from_slice(b"'\\''"),
            0x20..=0x7e => out.push(b),
            _ => out.extend_from_slice(format!("\\{b:03o}").as_bytes()),
        }
    }
    out.push(b'\'');
    out
}

/// True when `bytes` can sit inside a quoted argument and still be pasted
/// into a terminal: UTF-8 with no control character but newline and tab.
#[must_use]
pub fn is_plain_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.chars()
            .all(|c| !c.is_control() || c == '\n' || c == '\t')
    })
}

/// A command under construction: words, written one per line with `\`
/// continuations so a long command stays readable.
#[derive(Debug, Default)]
pub struct CommandLine {
    words: Vec<Vec<u8>>,
}

impl CommandLine {
    /// A command starting with `program`.
    #[must_use]
    pub fn new(program: &str) -> Self {
        Self {
            words: vec![program.as_bytes().to_vec()],
        }
    }

    /// Adds a word that is already safe (a fixed option name).
    pub fn flag(&mut self, flag: &str) {
        self.words.push(flag.as_bytes().to_vec());
    }

    /// Adds `bytes` as a quoted word. Returns false (adding nothing) when it
    /// holds a NUL.
    pub fn arg(&mut self, bytes: &[u8]) -> bool {
        quote(bytes).is_some_and(|word| {
            self.words.push(word);
            true
        })
    }

    /// Adds `flag` and `bytes` as one line: `flag 'bytes'`. Returns false
    /// (adding nothing) when `bytes` holds a NUL.
    pub fn opt(&mut self, flag: &str, bytes: &[u8]) -> bool {
        quote(bytes).is_some_and(|word| {
            let mut line = flag.as_bytes().to_vec();
            line.push(b' ');
            line.extend_from_slice(&word);
            self.words.push(line);
            true
        })
    }

    /// The command text, ending in a newline.
    #[must_use]
    pub fn finish(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, word) in self.words.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b" \\\n  ");
            }
            out.extend_from_slice(word);
        }
        out.push(b'\n');
        out
    }
}

/// One comment line: `# ` and the text, with every byte outside printable
/// ASCII escaped, so peer data cannot end the line or start a command.
#[must_use]
pub fn comment(text: &str) -> Vec<u8> {
    let mut out = b"# ".to_vec();
    for &b in text.as_bytes() {
        match b {
            0..=0x1f | 0x7f => {
                out.extend_from_slice(format!("\\x{b:02x}").as_bytes());
            }
            _ => out.push(b),
        }
    }
    out.push(b'\n');
    out
}

/// Escapes peer bytes for use inside a message text.
#[must_use]
pub fn show(bytes: &[u8]) -> String {
    let shown: String = bytes
        .iter()
        .take(120)
        .flat_map(|b| std::ascii::escape_default(*b))
        .map(char::from)
        .collect();
    if bytes.len() > 120 {
        format!("{shown}...")
    } else {
        shown
    }
}
