"""Plant faults in the release notices and rider policy."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import unittest

from package_check import (
    CheckError, REPO, RIDER, check_deny, check_notices, fixture_archive,
    host_target, release_crates, rider_crates,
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


if __name__ == "__main__":
    unittest.main()
