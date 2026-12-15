//! bn-1n7m: a fake `ssh` for `teapot --remote` tests (bn-23n5 reuses it).
//!
//! [`FakeSsh::new`] writes a script named `ssh` into a directory of its own;
//! [`FakeSsh::path`] puts that directory first on a `PATH`. The script:
//!
//! 1. writes its arguments to a log, one per line, then a `--end--` line
//!    ([`FakeSsh::calls`]);
//! 2. with `FAKE_SSH_EXIT` set, writes `FAKE_SSH_STDERR` on standard error
//!    and exits with that code, as a real ssh that cannot connect, verify
//!    the host key or log in exits 255;
//! 3. checks the shape teapot must use, `-T -- DEST WORDS...` with a DEST
//!    that is not an option, else exits 254;
//! 4. joins the words after DEST with blanks, as ssh does, and runs them
//!    with `/bin/sh -c` (a real remote shell) on `FAKE_SSH_REMOTE_PATH`, so
//!    the "remote" `teapot` is whatever that path holds: the built binary
//!    ([`FakeSsh::remote_teapot`]), a stand-in script ([`FakeSsh::remote_script`])
//!    or nothing.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPT: &str = r#"#!/bin/sh
for arg in "$@"; do printf '%s\n' "$arg" >> "$FAKE_SSH_LOG"; done
printf '%s\n' '--end--' >> "$FAKE_SSH_LOG"
if [ -n "$FAKE_SSH_EXIT" ]; then
    printf '%s\n' "$FAKE_SSH_STDERR" >&2
    exit "$FAKE_SSH_EXIT"
fi
if [ "$1" != "-T" ] || [ "$2" != "--" ]; then
    echo "fake ssh: teapot must run ssh -T -- DEST ..., not: $*" >&2
    exit 254
fi
case "$3" in
    ''|-*) echo "fake ssh: a destination that is an option: $3" >&2; exit 254 ;;
esac
shift 3
PATH="$FAKE_SSH_REMOTE_PATH" exec /bin/sh -c "$*"
"#;

/// A fake ssh and the remote `PATH` it runs commands on.
pub struct FakeSsh {
    dir: PathBuf,
}

impl FakeSsh {
    /// The script and its log under `root/fake-ssh`.
    pub fn new(root: &Path) -> Self {
        let dir = root.join("fake-ssh");
        for sub in ["bin", "remote-bin"] {
            fs::create_dir_all(dir.join(sub)).expect("fake ssh dirs");
        }
        write_executable(&dir.join("bin/ssh"), SCRIPT);
        Self { dir }
    }

    /// `PATH` for teapot: the fake ssh first, then the system's.
    pub fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.dir.join("bin").display())
    }

    /// The environment `cmd` needs for the fake: `PATH`, the log, and the
    /// remote `PATH` (`remote-bin`, then the system's).
    pub fn apply(&self, cmd: &mut Command) {
        cmd.env("PATH", self.path())
            .env("FAKE_SSH_LOG", self.log())
            .env(
                "FAKE_SSH_REMOTE_PATH",
                format!("{}:/usr/bin:/bin", self.remote_bin().display()),
            )
            .env_remove("FAKE_SSH_EXIT")
            .env_remove("FAKE_SSH_STDERR");
    }

    fn log(&self) -> PathBuf {
        self.dir.join("calls.log")
    }

    fn remote_bin(&self) -> PathBuf {
        self.dir.join("remote-bin")
    }

    /// The built `teapot` as the remote host's.
    pub fn remote_teapot(&self) {
        let link = self.remote_bin().join("teapot");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_teapot"), link).expect("link teapot");
    }

    /// A shell script as the remote host's `teapot`.
    pub fn remote_script(&self, body: &str) {
        let path = self.remote_bin().join("teapot");
        let _ = fs::remove_file(&path);
        write_executable(&path, &format!("#!/bin/sh\n{body}\n"));
    }

    /// No `teapot` on the remote `PATH`.
    pub fn no_remote_teapot(&self) {
        let _ = fs::remove_file(self.remote_bin().join("teapot"));
    }

    /// Each run's arguments, in order.
    pub fn calls(&self) -> Vec<Vec<String>> {
        let text = fs::read_to_string(self.log()).unwrap_or_default();
        let mut calls = Vec::new();
        let mut call = Vec::new();
        for line in text.lines() {
            if line == "--end--" {
                calls.push(std::mem::take(&mut call));
            } else {
                call.push(line.to_owned());
            }
        }
        calls
    }

    /// Forgets the runs so far.
    pub fn clear(&self) {
        let _ = fs::remove_file(self.log());
    }
}

fn write_executable(path: &Path, text: &str) {
    fs::write(path, text).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}
