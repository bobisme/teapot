//! Script identity: where a script comes from, its name, its digest, and the
//! generation of the loaded set.
//!
//! - **Name**: the file stem (`add-debug-header` for
//!   `.teapot/scripts/add-debug-header.lua`). A later source overrides an
//!   earlier one of the same name (plan 8.3: bundled, then user, then
//!   project; bn-3vtc). Lua commands are named `<script>.<name>` or any
//!   dotted name that is not a built-in (lead decision, bn-6keo).
//! - **Digest**: SHA-256 of the file and of every project file it
//!   `require`s, which is what trust approves (plan 8.3, 13; bn-2o5i
//!   computes it, with `sha2`, in the engine's approval code).
//! - **Generation**: the number of the loaded set. A reload makes a new
//!   generation and swaps the whole set in at once (bn-3vtc), so a hook
//!   call names the generation it was matched against.
//!
//! Owner: bn-3pqx (the types). bn-3vtc fills them in at discovery; bn-2o5i
//! computes [`Digest`].

use std::fmt;
use std::path::PathBuf;

/// Where a script was found (plan 8.3). Order is load order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Source {
    /// Compiled into the binary (bn-3vtc). Trusted as teapot's own.
    Bundled,
    /// `~/.config/teapot/scripts/`. Trusted as the user's own (lead
    /// decision, bn-3pqx): no approval needed.
    User,
    /// `.teapot/scripts/` of the project. Runs only at an approved digest
    /// (bn-2o5i).
    Project,
}

impl Source {
    /// The stable spelling (`scripts list`, JSON).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::User => "user",
            Self::Project => "project",
        }
    }

    /// True when the script runs only once its digest is approved.
    #[must_use]
    pub const fn needs_trust(self) -> bool {
        matches!(self, Self::Project)
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One script: its name, where it was found, and its file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScriptId {
    /// The file stem; unique in a loaded set.
    pub name: String,
    /// Where it was found.
    pub source: Source,
    /// The file; `None` for a bundled script (its name is its path).
    pub path: Option<PathBuf>,
}

impl ScriptId {
    /// A script called `name` from `source` at `path`.
    #[must_use]
    pub fn new(name: impl Into<String>, source: Source, path: Option<PathBuf>) -> Self {
        Self {
            name: name.into(),
            source,
            path,
        }
    }
}

impl fmt::Display for ScriptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name, self.source)
    }
}

/// A SHA-256 digest of a script and the project files it requires.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Lower-case hex, 64 characters (what `scripts trust` shows and the
    /// approval store keeps).
    #[must_use]
    pub fn to_hex(&self) -> String {
        use fmt::Write as _;
        let mut out = String::with_capacity(64);
        for b in self.0 {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    /// Parses [`Digest::to_hex`]'s form; `None` for anything else.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0_u8; 32];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (slot, pair) in out.iter_mut().zip(pairs) {
            let hi = char::from(pair[0]).to_digit(16)?;
            let lo = char::from(pair[1]).to_digit(16)?;
            *slot = u8::try_from(hi * 16 + lo).ok()?;
        }
        Some(Self(out))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// The number of a loaded script set; 0 before the first load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Generation(pub u64);

impl Generation {
    /// The generation after this one.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_hex_round_trips() {
        let d = Digest([0xab; 32]);
        assert_eq!(d.to_hex().len(), 64);
        assert_eq!(Digest::from_hex(&d.to_hex()), Some(d));
        assert_eq!(Digest::from_hex("ab"), None);
        assert_eq!(Digest::from_hex(&"zz".repeat(32)), None);
    }

    #[test]
    fn load_order_is_bundled_user_project() {
        assert!(Source::Bundled < Source::User && Source::User < Source::Project);
        assert!(Source::Project.needs_trust());
        assert!(!Source::User.needs_trust());
    }
}
