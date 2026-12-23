from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
IMAGE = "ghcr.io/chrisbennight/mcp-komodo-rs"
DIGEST = "sha256:" + "c" * 64


def step_script(name: str) -> str:
    step = WORKFLOW.read_text().split(f"      - name: {name}\n", 1)[1].split("\n\n", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


class ReleaseWorkflowTests(unittest.TestCase):
    def run_step(self, name: str, ref: str = "v1.2.3", **fake: str) -> tuple[int, list[str]]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "calls"
            log.touch()
            for tool in ("docker", "gh"):
                path = root / tool
                path.write_text(
                    f'#!/bin/sh\necho "{tool} $*" >> "$CALLS"\n'
                    'case "$*" in\n'
                    f'  *" inspect "*) [ -z "$MISSING" ] || exit 1; echo "{DIGEST}" ;;\n'
                    '  "attestation verify"*) [ -z "$UNATTESTED" ] || exit 1 ;;\n'
                    "esac\n"
                )
                path.chmod(0o755)
            result = subprocess.run(
                ["bash", "-e", "-c", step_script(name)], check=False, capture_output=True,
                env={"PATH": f"{root}:{os.environ['PATH']}", "CALLS": str(log), "MISSING": "", "UNATTESTED": "",
                     "GITHUB_REPOSITORY": "chrisbennight/mcp-komodo-rs", "GITHUB_SHA": "a" * 40,
                     "GITHUB_REF_NAME": ref, **fake},
            )
            return result.returncode, log.read_text().splitlines()

    def test_version_names_the_attested_digest_without_building(self) -> None:
        status, calls = self.run_step("Add the version to the published image")
        self.assertEqual(status, 0)
        self.assertEqual(len(calls), 3)
        self.assertIn(f"{IMAGE}:sha-{'a' * 40}", calls[0])
        self.assertIn(f"oci://{IMAGE}@{DIGEST}", calls[1])
        self.assertIn("--source-ref refs/heads/main --source-digest " + "a" * 40, calls[1])
        self.assertTrue(calls[2].endswith(f"--tag {IMAGE}:v1.2.3 {IMAGE}@{DIGEST}"))

    def test_missing_or_unattested_image_gets_no_version(self) -> None:
        for fake in ({"MISSING": "1"}, {"UNATTESTED": "1"}):
            with self.subTest(fake=fake):
                status, calls = self.run_step("Add the version to the published image", **fake)
                self.assertNotEqual(status, 0)
                self.assertFalse(any("create" in call for call in calls))

    def test_only_exact_versions_are_accepted(self) -> None:
        for ref, accepted in [("v1.2.3", True), ("v0.2.0-rc.1", True), ("v01.2.3", False), ("v1.2.3+build", False),
                              ("v1.2.3-", False), ("v1.2", False)]:
            with self.subTest(ref=ref):
                self.assertEqual(self.run_step("Validate release tag", ref)[0] == 0, accepted)


if __name__ == "__main__":
    unittest.main()
