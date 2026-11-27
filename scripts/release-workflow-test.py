"""Run the release workflow's tag and draft steps against local fixtures."""

from itertools import takewhile
import os
from pathlib import Path
import subprocess
from textwrap import dedent
import unittest


WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/release.yml").read_text()
TAG_STEPS = ("Require a release tag", "Match the tag to the Cargo version")
DRAFT_STEP = "Attach the verified archive and checksum to a new draft"
TARGET = "x86_64-unknown-linux-gnu"
STEM = f"teapot-0.1.0-{TARGET}"
COMMIT = "1" * 40
REPO = "fixture/teapot"

CARGO_FIXTURE = """
cargo() { printf '%s\\n' 'path+file:///checkout/crates/teapot#0.1.0'; }
git() { printf '%s\\n' "$COMMIT"; }
"""

DRAFT_FIXTURE = """
sha256sum() { :; }
created=false
gh() {
    case "$1 $2" in
        'api --paginate')
            if [[ $created == true ]]; then
                jq -n --arg tag "$GITHUB_REF_NAME" --arg stem "$STEM" \\
                    --argjson draft "$DRAFT" --argjson prerelease "$PRERELEASE" '
                    [{tag_name: $tag, draft: $draft, prerelease: $prerelease, assets: [
                        {name: ($stem + ".tar.gz"), state: "uploaded"},
                        {name: ($stem + ".tar.gz.sha256"), state: "uploaded"}
                    ]}]'
            else
                printf '[]\\n'
            fi
            ;;
        "api repos/$GITHUB_REPOSITORY/git/ref/tags/$GITHUB_REF_NAME")
            jq -n --arg commit "$COMMIT" '{object: {type: "commit", sha: $commit}}'
            ;;
        'release create')
            created=true
            printf '%s\\n' "$@"
            ;;
        *) return 1 ;;
    esac
}
"""


def run_steps(tag, *names, fixture, **env):
    scripts = [fixture]
    # Isolate the literal Bash blocks so the tests execute the workflow's commands.
    for name in names:
        step = WORKFLOW.split(f"\n      - name: {name}\n", 1)[1].split("\n      - ", 1)[0]
        block = step.split("        run: |\n", 1)[1]
        lines = takewhile(lambda line: line.startswith("          ") or not line.strip(),
                          block.splitlines())
        scripts.append(dedent("\n".join(lines)))
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", "\n".join(scripts)],
        env={**os.environ, "GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": tag,
             "GITHUB_OUTPUT": "/dev/stdout", "GITHUB_REPOSITORY": REPO,
             "TEAPOT_RELEASE_TARGET": TARGET, "COMMIT": COMMIT, "STEM": STEM, **env},
        capture_output=True, text=True, check=False,
    )


class ReleaseWorkflowTests(unittest.TestCase):
    def test_valid_tags_keep_cargo_artifact_metadata(self):
        for tag in ("v0.1.0", "v0.1.0-rc.1", "v0.1.0-0", "v0.1.0-01a", "v0.1.0-rc--preview.0"):
            with self.subTest(tag=tag):
                result = run_steps(tag, *TAG_STEPS, fixture=CARGO_FIXTURE)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.splitlines(), [
                    f"stem={STEM}", "version=0.1.0", f"commit={COMMIT}",
                ])

    def test_mismatched_base_version_is_rejected(self):
        for tag in ("v0.2.0", "v0.2.0-rc.1"):
            with self.subTest(tag=tag):
                result = run_steps(tag, *TAG_STEPS, fixture=CARGO_FIXTURE)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("must match the Teapot version v0.1.0", result.stdout)

    def test_malformed_tags_are_rejected(self):
        for tag in ("v0.1.0-rc..1", "v0.1.0-01", "v0.1.0-rc.01", "v0.01.0-rc.1"):
            with self.subTest(tag=tag):
                result = run_steps(tag, *TAG_STEPS, fixture=CARGO_FIXTURE)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Select a vX.Y.Z or vX.Y.Z-prerelease tag", result.stdout)

    def test_branch_is_rejected(self):
        result = run_steps("v0.1.0", *TAG_STEPS, fixture=CARGO_FIXTURE, GITHUB_REF_TYPE="branch")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Select a vX.Y.Z or vX.Y.Z-prerelease tag", result.stdout)

    def test_draft_flags_for_final_and_rc(self):
        for tag, prerelease, extra_flags in (("v0.1.0", "false", []),
                                             ("v0.1.0-rc.1", "true", ["--prerelease"])):
            with self.subTest(tag=tag):
                result = run_steps(tag, DRAFT_STEP, fixture=DRAFT_FIXTURE,
                                   DRAFT="true", PRERELEASE=prerelease)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.splitlines(), [
                    "release", "create", tag, f"{STEM}.tar.gz", f"{STEM}.tar.gz.sha256",
                    "--draft", "--verify-tag", "--generate-notes", "--repo", REPO, *extra_flags,
                ])

    def test_draft_verification_rejects_wrong_release_flags(self):
        for draft, prerelease in (("false", "true"), ("true", "false")):
            with self.subTest(draft=draft, prerelease=prerelease):
                result = run_steps("v0.1.0-rc.1", DRAFT_STEP, fixture=DRAFT_FIXTURE,
                                   DRAFT=draft, PRERELEASE=prerelease)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertTrue(result.stdout.startswith("release\ncreate\n"), result.stdout)


if __name__ == "__main__":
    unittest.main()
