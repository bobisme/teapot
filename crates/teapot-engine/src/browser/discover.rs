//! Browser discovery.
//!
//! Find Chromium, Chrome, Brave or Edge, including Playwright's under
//! `~/.cache/ms-playwright/`, or `browser.path` (approval needed when it comes
//! from a project).
//!
//! Order: `browser.path` when set (the caller checks the approval first);
//! else the first of [`NAMES`] in a `PATH` directory; else the newest
//! Playwright Chromium (`chromium-<revision>/chrome-linux64/chrome`, under
//! `$PLAYWRIGHT_BROWSERS_PATH` or `~/.cache/ms-playwright`). Nothing is
//! downloaded or installed (plan 9.1, "Browser choice"). Only absolute `PATH`
//! entries are searched, so a relative entry cannot make the working
//! directory choose the browser.
//!
//! Owner: bn-1a5. Read by bn-2sw (doctor).

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use teapot_core::dirs::Env;

/// Program names looked for in `PATH`, in order.
pub const NAMES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
    "brave-browser",
    "brave",
    "microsoft-edge",
    "microsoft-edge-stable",
];

/// Overrides where Playwright keeps its browsers (Playwright's own variable).
pub const PLAYWRIGHT_ENV: &str = "PLAYWRIGHT_BROWSERS_PATH";

/// How the browser was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundBy {
    /// `browser.path` in `config.toml`.
    Config,
    /// A name of [`NAMES`] in `PATH`.
    Path,
    /// Playwright's download.
    Playwright,
}

impl FoundBy {
    /// The word in results.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Path => "path",
            Self::Playwright => "playwright",
        }
    }
}

/// A browser executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The executable.
    pub executable: PathBuf,
    /// How it was found.
    pub found_by: FoundBy,
}

/// `browser.path` does not name a usable program.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("browser.path {}: {why}", path.display())]
pub struct BadPath {
    /// The configured path.
    pub path: PathBuf,
    /// What is wrong.
    pub why: String,
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The configured `browser.path`, checked to be an executable file.
///
/// # Errors
///
/// [`BadPath`] when it is missing, not a file or not executable.
pub fn configured(path: &Path) -> Result<Found, BadPath> {
    let bad = |why: &str| BadPath {
        path: path.to_owned(),
        why: why.to_owned(),
    };
    match fs::metadata(path) {
        Err(e) => Err(bad(&e.to_string())),
        Ok(m) if !m.is_file() => Err(bad("not a file")),
        Ok(_) if !is_executable(path) => Err(bad("not executable")),
        Ok(_) => Ok(Found {
            executable: path.to_owned(),
            found_by: FoundBy::Config,
        }),
    }
}

/// The first of [`NAMES`] in an absolute `PATH` directory.
#[must_use]
pub fn on_path(env: &Env) -> Option<PathBuf> {
    let path = env.get("PATH")?;
    let dirs: Vec<PathBuf> = std::env::split_paths(path)
        .filter(|d| d.is_absolute())
        .collect();
    NAMES.iter().find_map(|name| {
        dirs.iter()
            .map(|dir| dir.join(name))
            .find(|candidate| is_executable(candidate))
    })
}

/// Where Playwright keeps its browsers.
fn playwright_root(env: &Env) -> Option<PathBuf> {
    if let Some(dir) = env.get(PLAYWRIGHT_ENV).map(Path::new)
        && dir.is_absolute()
    {
        return Some(dir.to_owned());
    }
    env.get("HOME")
        .map(Path::new)
        .filter(|h| h.is_absolute())
        .map(|home| home.join(".cache").join("ms-playwright"))
}

/// The newest Playwright Chromium: the highest `chromium-<revision>` that
/// holds an executable `chrome`.
#[must_use]
pub fn playwright(env: &Env) -> Option<PathBuf> {
    let root = playwright_root(env)?;
    let mut builds: Vec<(u64, PathBuf)> = fs::read_dir(&root)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let revision = name.to_str()?.strip_prefix("chromium-")?.parse().ok()?;
            Some((revision, entry.path()))
        })
        .collect();
    builds.sort_by_key(|b| std::cmp::Reverse(b.0));
    builds.into_iter().find_map(|(_, dir)| {
        ["chrome-linux64", "chrome-linux"]
            .iter()
            .map(|sub| dir.join(sub).join("chrome"))
            .find(|c| is_executable(c))
    })
}

/// The browser to start when `browser.path` is not set: `PATH` first, then
/// Playwright's.
#[must_use]
pub fn discover(env: &Env) -> Option<Found> {
    on_path(env)
        .map(|executable| Found {
            executable,
            found_by: FoundBy::Path,
        })
        .or_else(|| {
            playwright(env).map(|executable| Found {
                executable,
                found_by: FoundBy::Playwright,
            })
        })
}

/// What to tell a person when no browser was found.
pub const NOT_FOUND_FIX: &str = "install Chromium or Chrome (any of chromium, google-chrome, brave-browser, microsoft-edge on PATH), or set browser.path: teapot config set browser.path /path/to/chrome";

#[cfg(test)]
mod tests {
    use super::*;

    fn exe(path: &Path) {
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, "#!/bin/sh\n").expect("write");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    #[test]
    fn path_comes_first_in_name_order_and_relative_entries_are_skipped() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        exe(&a.join("google-chrome"));
        exe(&b.join("chromium"));
        // Not executable: skipped.
        fs::create_dir_all(tmp.path().join("c")).expect("c");
        fs::write(tmp.path().join("c/chromium"), "").expect("w");
        exe(&tmp
            .path()
            .join(".cache/ms-playwright/chromium-1217/chrome-linux64/chrome"));
        let joined =
            std::env::join_paths([Path::new("rel"), &tmp.path().join("c"), &a, &b]).expect("join");
        let env = Env::new().with("PATH", joined).with("HOME", tmp.path());
        let found = discover(&env).expect("found");
        assert_eq!(found.executable, b.join("chromium"));
        assert_eq!(found.found_by, FoundBy::Path);
    }

    #[test]
    fn playwright_newest_revision_with_a_chrome() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join(".cache/ms-playwright");
        exe(&root.join("chromium-1181/chrome-linux/chrome"));
        exe(&root.join("chromium-1217/chrome-linux64/chrome"));
        // Newer, but no executable inside; and a headless shell, not a browser.
        fs::create_dir_all(root.join("chromium-1300")).expect("dir");
        exe(&root.join("chromium_headless_shell-1400/chrome-linux/chrome"));
        let env = Env::new().with("HOME", tmp.path()).with("PATH", "");
        let found = discover(&env).expect("found");
        assert_eq!(
            found.executable,
            root.join("chromium-1217/chrome-linux64/chrome")
        );
        assert_eq!(found.found_by, FoundBy::Playwright);

        // A relative Playwright override is ignored in favor of HOME, matching
        // the absolute-path rule used by browser-tests.sh for its shell probes.
        let env = env.with(PLAYWRIGHT_ENV, "relative/browsers");
        assert_eq!(
            playwright(&env),
            Some(root.join("chromium-1217/chrome-linux64/chrome"))
        );

        let no_absolute_root = Env::new()
            .with("HOME", "relative-home")
            .with(PLAYWRIGHT_ENV, "relative-browsers")
            .with("PATH", "");
        assert_eq!(discover(&no_absolute_root), None);

        // The override wins over HOME.
        let other = tmp.path().join("pw");
        exe(&other.join("chromium-1/chrome-linux64/chrome"));
        let env = env.with(PLAYWRIGHT_ENV, &other);
        assert_eq!(
            playwright(&env),
            Some(other.join("chromium-1/chrome-linux64/chrome"))
        );
    }

    #[test]
    fn nothing_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let env = Env::new().with("HOME", tmp.path()).with("PATH", tmp.path());
        assert_eq!(discover(&env), None);
    }

    #[test]
    fn configured_path_must_be_an_executable_file() {
        let tmp = tempfile::tempdir().expect("tmp");
        let good = tmp.path().join("chrome");
        exe(&good);
        assert_eq!(configured(&good).expect("ok").found_by, FoundBy::Config);
        assert!(configured(tmp.path()).is_err());
        assert!(configured(&tmp.path().join("missing")).is_err());
        let plain = tmp.path().join("plain");
        fs::write(&plain, "").expect("w");
        assert!(
            configured(&plain)
                .expect_err("not executable")
                .why
                .contains("executable")
        );
    }
}
