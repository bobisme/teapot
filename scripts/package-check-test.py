"""Plant faults in the release notices, the rider policy and the forks."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock

import deny_forks
import rustls_fork
from package_check import (
    CheckError, REPO, RIDER, check_deny, check_notices, check_rustls, crate_named,
    fixture_archive, host_target, release_crates, rider_crates,
)


SUPPORT_CRATES = ("asupersync-macros", "franken-decision", "franken-evidence", "franken-kernel")


class PackageCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = os.environ.get("TEAPOT_RELEASE_TARGET") or host_target()
        cls.crates = release_crates(cls.target)
        cls.rider = rider_crates(cls.crates)
        cls.notices = (REPO / "THIRD-PARTY-NOTICES").read_bytes()
        cls.without_tokio, count = re.subn(rb"(?m)^  tokio [^\n]+\n", b"", cls.notices)
        if not count:
            raise AssertionError("fixture lost its Tokio notice")

    def test_missing_dependency_notice(self):
        with self.assertRaisesRegex(CheckError, r"ordinary notice crates: missing tokio \d"):
            check_notices(self.without_tokio, self.crates, self.rider)

    def test_edited_rider_text(self):
        edited = self.notices.replace(b"ADDITIONAL RIDER / RESTRICTION", b"ADDITIONAL RIDER / restriction", 1)
        self.assertNotEqual(edited, self.notices)
        with self.assertRaisesRegex(CheckError, r"rider differs from asupersync .* LICENSE"):
            check_notices(edited, self.crates, self.rider)

    def test_rider_under_wrong_crate(self):
        edited, count = re.subn(rb"(?m)^  ftui-tty ([^\n]+)$", rb"  tokio \1", self.notices, count=1)
        self.assertEqual(count, 1)
        with self.assertRaisesRegex(CheckError, r"rider notice crates: missing ftui-tty .*unexpected tokio"):
            check_notices(edited, self.crates, self.rider)

    def test_new_rider_declaration_requires_deny_exception(self):
        with (REPO / "deny.toml").open("rb") as config:
            licenses = tomllib.load(config)["licenses"]
        check_deny(licenses, self.rider)
        tokio, = [key for key in self.crates if key[0] == "tokio"]
        changed = {**self.crates, tokio: {**self.crates[tokio], "license": RIDER}}
        with self.assertRaisesRegex(CheckError, "deny.toml rider exceptions: missing tokio"):
            check_deny(licenses, rider_crates(changed))

    def test_rider_support_versions_are_pinned(self):
        for name in SUPPORT_CRATES:
            with self.subTest(crate=name):
                old, = [key for key in self.rider if key[0] == name]
                new = (name, "9.9.9")
                changed = self.crates.copy()
                changed[new] = {**changed.pop(old), "version": new[1]}
                notices = self.notices.replace(f"  {' '.join(old)} (".encode(), f"  {' '.join(new)} (".encode())
                self.assertNotEqual(notices, self.notices)
                with self.assertRaisesRegex(CheckError, f"{name} rider version differs"):
                    check_notices(notices, changed, rider_crates(changed))

    def test_rider_support_revisions_are_pinned(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / ".cargo_vcs_info.json").write_text(json.dumps({"git": {"sha1": "0" * 40}}))
            for name in SUPPORT_CRATES:
                with self.subTest(crate=name):
                    key, = [key for key in self.rider if key[0] == name]
                    changed = {**self.crates, key: {**self.crates[key], "manifest_path": str(directory / "Cargo.toml")}}
                    with self.assertRaisesRegex(CheckError, f"{name} rider revision differs"):
                        check_notices(self.notices, changed, self.rider)

    def test_rider_support_origins_are_pinned(self):
        for name in SUPPORT_CRATES:
            key, = [key for key in self.rider if key[0] == name]
            for field, value in [("repository", "https://example.invalid/asupersync"), ("source", None)]:
                with self.subTest(crate=name, field=field):
                    changed = {**self.crates, key: {**self.crates[key], field: value}}
                    with self.assertRaisesRegex(CheckError, f"{name} rider {field} differs"):
                        check_notices(self.notices, changed, self.rider)

    def test_rustls_is_the_pinned_fork(self):
        check_rustls(self.crates)
        rustls = crate_named(self.crates, "rustls")
        fork = rustls_fork.pinned()[2]
        for source in ["registry+https://github.com/rust-lang/crates.io-index",
                       rustls["source"].replace(fork, "0" * 40),
                       rustls["source"].replace("bobisme", "example")]:
            with self.subTest(source=source):
                changed = {**self.crates, (rustls["name"], rustls["version"]): {**rustls, "source": source}}
                with self.assertRaisesRegex(CheckError, "teapot is built with rustls from"):
                    check_rustls(changed)

    def test_rustls_is_the_one_at_the_root_of_the_fork(self):
        rustls = crate_named(self.crates, "rustls")
        checkout = Path(rustls["manifest_path"]).parents[1]
        # cargo takes a package of that name from anywhere in a repository
        for place in ["rustls/src/rustls", "bogo"]:
            with self.subTest(place=place):
                moved = {**rustls, "manifest_path": str(checkout / place / "Cargo.toml")}
                with self.assertRaisesRegex(CheckError, "is not the rustls of the fork"):
                    check_rustls({(rustls["name"], rustls["version"]): moved})

    def test_rustls_fork_is_the_release_and_our_diff(self):
        diff = Path(rustls_fork.DIFF).read_text()
        line = "+        if theirs < 64 {\n"
        self.assertEqual(diff.count(line), 1)
        with tempfile.TemporaryDirectory() as temp:
            changed = Path(temp) / "changed.diff"
            changed.write_text(diff.replace(line, "+        if theirs < 63 {\n"))
            with mock.patch.object(rustls_fork, "DIFF", str(changed)):
                with self.assertRaisesRegex(CheckError, "is not the difference between"):
                    check_rustls(self.crates)

    def test_rustls_is_refused_when_nothing_can_be_told(self):
        rustls = crate_named(self.crates, "rustls")
        checkout = Path(rustls["manifest_path"]).parents[1]
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            # the right commit without its history, and files that are not git's
            subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{checkout}", work / "shallow"],
                           check=True)
            (work / "copy/rustls").mkdir(parents=True)
            for tree, why in [("shallow", "`git rev-list` failed"), ("copy", "`git rev-parse` failed"),
                              ("missing", "`git rev-parse` failed")]:
                with self.subTest(tree=tree):
                    moved = {**rustls, "manifest_path": str(work / tree / "rustls/Cargo.toml")}
                    with self.assertRaisesRegex(CheckError, why):
                        check_rustls({(rustls["name"], rustls["version"]): moved})
            # `just rustls-fork check` asks cargo itself
            project = work / "project"
            (project / "src").mkdir(parents=True)
            (project / "src/lib.rs").touch()
            with mock.patch.object(rustls_fork, "REPO", str(project)):
                args = argparse.Namespace(published=False)
                with self.assertRaisesRegex(SystemExit, "`cargo metadata` failed"):
                    rustls_fork.check(args)
                (project / "Cargo.toml").write_text('[package]\nname = "project"\nversion = "0.0.0"\n')
                (project / "Cargo.lock").write_text(
                    'version = 4\n\n[[package]]\nname = "project"\nversion = "0.0.0"\n')
                with self.assertRaisesRegex(SystemExit, "0 crates named rustls"):
                    rustls_fork.check(args)

    def test_packager_withholds_archive_when_check_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            fixture_archive(work, self.target)
            stage = work / "stage"
            (stage / "THIRD-PARTY-NOTICES").write_bytes(self.without_tokio)
            output = work / "output"
            result = subprocess.run(
                ["bash", "scripts/package-release.sh", "teapot", "0.0.0", self.target,
                 stage, output, "--check"], cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ordinary notice crates: missing tokio", result.stderr)
            self.assertEqual(list(output.iterdir()), [])


class PublishedRustlsTests(unittest.TestCase):
    """A small release of rustls, as a repository and as the crate made from it."""

    MANIFEST = b'''[package]
name = "rustls"
version = "0.0.1"
[dependencies]
subtle = { workspace = true }
ring = { workspace = true, optional = true, features = ["b"] }
[build-dependencies]
rustversion = "1"
'''
    WORKSPACE = b'''[workspace]
members = ["rustls"]
[workspace.dependencies]
subtle = "2.5"
ring = { version = "0.17", default-features = false, features = ["a"] }
'''
    PUBLISHED = b'''[package]
name = "rustls"
version = "0.0.1"
[dependencies.subtle]
version = "2.5"
[dependencies.ring]
version = "0.17"
optional = true
default-features = false
features = ["a", "b"]
[build-dependencies.rustversion]
version = "1"
'''

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.repo = self.work / "repo"
        self.git("init", "-q", "-b", "teapot-0.0.1", self.repo, cwd=self.work)
        for path, body in {
            "Cargo.toml": self.WORKSPACE, "README.md": b"readme", "LICENSE": b"licence",
            "rustls/Cargo.toml": self.MANIFEST, "rustls/build.rs": b"fn main() {}",
            "rustls/src/lib.rs": b"//! rustls", "rustls/src/testdata/key.der": b"key",
            "rustls/tests/api.rs": b"// tests", "bogo/src/main.rs": b"// not in the crate",
        }.items():
            self.write(path, body)
        (self.repo / "rustls/LICENSE").symlink_to("../LICENSE")
        self.crate = {
            "Cargo.toml": self.PUBLISHED, "Cargo.toml.orig": self.MANIFEST, "Cargo.lock": b"by cargo",
            "README.md": b"readme", "LICENSE": b"licence", "build.rs": b"fn main() {}", "src/lib.rs": b"//! rustls",
        }
        self.base = self.commit()
        self.release = self.base

    def git(self, *args, cwd=None):
        return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                               "-c", "commit.gpgsign=false", *args], cwd=cwd or self.repo, check=True,
                              stdout=subprocess.PIPE, text=True).stdout.strip()

    def write(self, path, body):
        (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / path).write_bytes(body)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "a commit")
        return self.git("rev-parse", "HEAD")

    def published(self, made_from):
        crate = {**self.crate, ".cargo_vcs_info.json": json.dumps({"git": {"sha1": made_from}}).encode()}
        return mock.patch.object(rustls_fork, "published_crate", lambda name: crate)

    def check(self, made_from):
        with self.published(made_from):
            rustls_fork.check_published(str(self.repo), "v/0.0.1", self.git("rev-parse", "HEAD"))

    def test_the_release_is_accepted(self):
        self.check(self.release)

    def test_another_commit_is_refused(self):
        self.write("rustls/build.rs", b'fn main() { panic!("not published") }')
        self.commit()
        with self.assertRaisesRegex(SystemExit, "was not made from"):
            self.check(self.release)

    def test_each_file_cargo_reads_or_runs_is_compared(self):
        # as if the crate said that it was made from the changed commit
        for path, body, why in [
            ("rustls/build.rs", b'fn main() { panic!("not published") }', "build.rs is not the same"),
            ("rustls/src/lib.rs", b"//! not rustls", "src/lib.rs is not the same"),
            ("rustls/Cargo.toml", self.MANIFEST + b"# not published", "Cargo.toml.orig is not the same"),
            ("LICENSE", b"another", "LICENSE is not the same"),
            ("rustls/src/more.rs", b"// not published", "rustls/src/more.rs of v/0.0.1 is not in"),
            ("rustls/testsuite.rs", b"// not published", "rustls/testsuite.rs of v/0.0.1 is not in"),
            ("Cargo.toml", self.WORKSPACE.replace(b"2.5", b"2.4"), "does not have the dependencies"),
            ("Cargo.toml", self.WORKSPACE.replace(b'"a"', b'"c"'), "does not have the dependencies"),
            ("Cargo.toml", self.WORKSPACE.replace(b"false", b"true"), "does not have the dependencies"),
        ]:
            with self.subTest(path=path, body=body):
                self.write(path, body)
                changed = self.commit()
                with self.assertRaisesRegex(SystemExit, why):
                    self.check(changed)
                self.git("switch", "-q", "--detach", self.release)
        # not in the crate, and cargo does not read them for a dependency
        for path in ["rustls/tests/more.rs", "rustls/src/testdata/more.der", "bogo/build.rs"]:
            self.write(path, b"more")
        self.check(self.commit())

    def test_a_file_that_is_only_in_the_crate_is_refused(self):
        self.crate["src/more.rs"] = b"// not in git"
        with self.assertRaisesRegex(SystemExit, "src/more.rs is not the same"):
            self.check(self.release)

    def test_a_crate_without_the_manifest_it_was_made_from_is_refused(self):
        del self.crate["Cargo.toml.orig"]
        with self.assertRaisesRegex(SystemExit, "does not have .'Cargo.toml.orig'"):
            self.check(self.release)

    def test_no_crate_is_not_a_pass(self):
        with mock.patch("glob.glob", lambda _: []), \
                mock.patch("urllib.request.urlopen", side_effect=OSError("no network")):
            with self.assertRaisesRegex(SystemExit, "to compare with: no network"):
                rustls_fork.check_published(str(self.repo), "v/0.0.1", self.release)

    def test_pin_refuses_a_base_that_was_not_published(self):
        self.write("rustls/build.rs", b'fn main() { panic!("not published") }')
        self.commit()
        self.git("tag", "v/0.0.1")
        self.write("rustls/src/lib.rs", b"//! rustls, and ours")
        self.commit()
        diff = self.work / "fork.diff"
        with mock.patch.object(rustls_fork, "DIFF", str(diff)), self.published(self.release), \
                mock.patch.object(rustls_fork, "REPO", str(self.work)):
            with self.assertRaisesRegex(SystemExit, "was not made from"):
                rustls_fork.pin(argparse.Namespace(clone=str(self.repo)))
        self.assertFalse(diff.exists())


class DenyForksTests(unittest.TestCase):
    def test_each_crate_from_git_is_one_that_is_patched(self):
        package = '[[package]]\nname = "{}"\nversion = "{}"\nsource = "{}"\n'
        rustls = package.format("rustls", "0.23.49", "git+https://example.invalid/rustls#1")
        with tempfile.TemporaryDirectory() as temp:
            lock, manifest = Path(temp) / "Cargo.lock", Path(temp) / "Cargo.toml"
            manifest.write_text('[patch.crates-io]\nrustls = { git = "https://example.invalid/rustls" }\n')
            lock.write_text(rustls + package.format("log", "0.4.8", deny_forks.CRATES_IO))
            self.assertEqual(deny_forks.forks_of(lock, manifest), [("rustls", "0.23.49")])
            for wrong in [
                rustls + package.format("rustls", "0.23.50", "git+https://example.invalid/rustls#2"),
                rustls + package.format("log", "0.4.8", "git+https://example.invalid/log#1"),
                package.format("rustls", "0.23.49", deny_forks.CRATES_IO),
            ]:
                with self.subTest(lock=wrong):
                    lock.write_text(wrong)
                    with self.assertRaisesRegex(SystemExit, "Cargo.toml patches"):
                        deny_forks.forks_of(lock, manifest)


if __name__ == "__main__":
    unittest.main()
