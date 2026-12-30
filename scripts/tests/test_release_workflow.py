"""Run the shell steps that move image tags, with stand-ins for the registry and GitHub."""

from itertools import takewhile
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40
DIGEST = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64

# Each file in $STATE/tags holds the digest that tag names.
DOCKER = """#!/bin/sh
case "$1 $2 $3" in
  "buildx imagetools inspect")
    tag="$STATE/tags/${4##*:}"
    if [ -f "$STATE/registry-down" ]; then echo "connection refused" >&2; exit 1; fi
    if [ -f "$STATE/unreadable/${4##*:}" ]; then
      echo "ERROR: $4: not found" >&2; echo "ERROR: connection refused" >&2; exit 1
    fi
    if [ ! -f "$tag" ]; then echo "ERROR: $4: not found" >&2; exit 1; fi
    cat "$tag" ;;
  "buildx imagetools create")
    echo "$*" >> "$STATE/created"
    printf '%s' "${7##*@}" > "$STATE/tags/${6##*:}" ;;
  "login ghcr.io --username"|"logout ghcr.io "|"pull ghcr.io/"*) ;;
  *) echo "unexpected docker command: $*" >&2; exit 1 ;;
esac
"""
GH = """#!/bin/sh
echo "$*" >> "$STATE/verified"
test -f "$STATE/attested"
"""


def step_script(workflow, name):
    text = (ROOT / ".github/workflows" / workflow).read_text()
    step = text.split("      - name: " + name + "\n", 1)[1].split("\n      - ", 1)[0]
    script = step.split("        run: |\n", 1)[1].splitlines(keepends=True)
    # The last step of a job ends where the indentation does.
    return textwrap.dedent("".join(takewhile(lambda line: line.startswith(" " * 10) or not line.strip(), script)))


class WorkflowStepTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        (self.state / "tags").mkdir()
        (self.state / "bin").mkdir()
        (self.state / "unreadable").mkdir()
        for name, source in {"docker": DOCKER, "gh": GH}.items():
            (self.state / "bin" / name).write_text(source)
            (self.state / "bin" / name).chmod(0o755)

    def run_step(self, workflow, name, **environment):
        # The runner uses these options for a step without an explicit shell.
        # An old bash lacks ${VALUE,,}; the repository name here is already lower case.
        script = step_script(workflow, name).replace("${GITHUB_REPOSITORY,,}", "${GITHUB_REPOSITORY}")
        return subprocess.run(
            ["bash", "-e", "-c", script], cwd=self.state, capture_output=True, text=True, check=False,
            env={"PATH": f"{self.state / 'bin'}:{os.environ['PATH']}", "STATE": str(self.state),
                 "GITHUB_REPOSITORY": "chrisbennight/mcp-komodo-rs", "GITHUB_SHA": COMMIT, "GITHUB_REF_NAME": "v1.2.3",
                 "GITHUB_ACTOR": "synthetic", "GHCR_TOKEN": "synthetic", **environment})

    def created(self):
        log = self.state / "created"
        return log.read_text().splitlines() if log.exists() else []

    def release(self, *, attested=True, image=DIGEST, version=None):
        if attested:
            (self.state / "attested").touch()
        for tag, digest in {"sha-" + COMMIT: image, "v1.2.3": version}.items():
            if digest:
                (self.state / "tags" / tag).write_text(digest)
        return self.run_step("release.yml", "Add the version to the published image")

    def test_a_version_names_the_image_main_published(self):
        for version in (None, DIGEST):
            with self.subTest(version=version):
                result = self.release(version=version)
                self.assertEqual(result.returncode, 0, result.stderr)
                image = "ghcr.io/chrisbennight/mcp-komodo-rs"
                self.assertEqual(self.created().pop(),
                                 f"buildx imagetools create --prefer-index=false --tag {image}:v1.2.3 {image}@{DIGEST}")

    def test_a_version_needs_an_image_main_attested(self):
        self.assertNotEqual(self.release(attested=False).returncode, 0)
        self.assertEqual(self.created(), [])
        self.assertIn(f"@{DIGEST} --repo chrisbennight/mcp-komodo-rs --source-ref refs/heads/main "
                      f"--source-digest {COMMIT}", (self.state / "verified").read_text())

    def test_a_version_needs_a_published_image(self):
        self.assertNotEqual(self.release(image=None).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_is_not_written_when_the_lookup_is_uncertain(self):
        (self.state / "unreadable/v1.2.3").touch()
        self.assertNotEqual(self.release().returncode, 0)
        self.assertEqual(self.created(), [])

    def test_a_version_never_moves_to_another_image(self):
        self.assertNotEqual(self.release(version=OTHER).returncode, 0)
        self.assertEqual(self.created(), [])

    def test_only_exact_versions_are_accepted(self):
        for tag, valid in {"v1.2.3": True, "v0.2.0-rc.1": True, "v01.2.3": False, "v1.2.3+build": False,
                           "v1.2.3-": False, "v1.2": False}.items():
            with self.subTest(tag=tag):
                result = self.run_step("release.yml", "Validate release tag", GITHUB_REF_NAME=tag)
                self.assertEqual(result.returncode == 0, valid)

    def test_a_run_publishes_only_a_commit_without_a_tag(self):
        output, tag = self.state / "output", "sha-" + COMMIT
        def look():
            return self.run_step("ci.yml", "Look for the commit tag", GITHUB_OUTPUT=str(output)).returncode
        self.assertEqual(look(), 0)
        self.assertFalse(output.exists())
        (self.state / "unreadable" / tag).touch()
        self.assertNotEqual(look(), 0)
        self.assertFalse(output.exists())
        (self.state / "unreadable" / tag).unlink()
        (self.state / "tags" / tag).write_text(DIGEST)
        self.assertEqual(look(), 0)
        self.assertEqual(output.read_text(), "published=true\n")

    def test_the_commit_tag_is_assigned_once(self):
        image, tag = "ghcr.io/chrisbennight/mcp-komodo-rs", "sha-" + COMMIT
        def assign():
            return self.run_step("ci.yml", "Assign the commit tag", IMAGE=image, IMAGE_DIGEST=DIGEST).returncode
        (self.state / "unreadable" / tag).touch()
        self.assertNotEqual(assign(), 0)
        self.assertEqual(self.created(), [])
        (self.state / "unreadable" / tag).unlink()
        self.assertEqual(assign(), 0)
        self.assertEqual((self.state / "tags" / tag).read_text(), DIGEST)
        self.assertEqual(assign(), 0, "the tag already names this image")
        (self.state / "tags" / tag).write_text(OTHER)
        self.assertNotEqual(assign(), 0, "another run published this commit")
        self.assertEqual((self.state / "tags" / tag).read_text(), OTHER)
        self.assertEqual(len(self.created()), 1)

    def test_the_commit_tag_follows_the_evidence(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        publish, tag = text.split("\n  publish:\n", 1)[1].split("\n  tag:\n", 1)
        find = text.split("\n  find:\n", 1)[1].split("    steps:\n", 1)[0]
        self.assertIn("github.ref == 'refs/heads/main' &&\n      needs.test.outputs.publish == 'true'\n", find)
        self.assertNotIn("event_name", find)
        self.assertTrue(publish.startswith("    needs: find\n    if: needs.find.outputs.published != 'true'\n"))
        self.assertLess(publish.index("uses: actions/attest@"), publish.index("name: Retain the complete release evidence bundle"))
        self.assertTrue(tag.startswith("    needs: publish\n"))


if __name__ == "__main__":
    unittest.main()
