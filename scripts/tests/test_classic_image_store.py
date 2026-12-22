import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "use_classic_image_store.py"
SPEC = importlib.util.spec_from_file_location("use_classic_image_store", SCRIPT)
store = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(store)

CLASSIC_STATUS = [["Backing Filesystem", "extfs"], ["Supports d_type", "true"]]
CONTAINERD_STATUS = [["driver-type", "io.containerd.snapshotter.v1"]]


class ClassicImageStoreTests(unittest.TestCase):
    def test_configuration_turns_off_the_containerd_store_and_keeps_other_settings(self):
        for text in ("", '{"features": {"containerd-snapshotter": true, "other": true}, "debug": true}'):
            with self.subTest(text=text):
                config = json.loads(store.classic_store_config(text))
                self.assertIs(config["features"]["containerd-snapshotter"], False)
                if text:
                    self.assertIs(config["features"]["other"], True)
                    self.assertIs(config["debug"], True)

    def test_configuration_rejects_unexpected_shapes(self):
        for text in ("[]", '{"features": []}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                store.classic_store_config(text)

    def test_store_check_recognizes_both_stores(self):
        self.assertFalse(store.uses_containerd_store(CLASSIC_STATUS))
        self.assertTrue(store.uses_containerd_store(CONTAINERD_STATUS))
        with self.assertRaises(ValueError):
            store.uses_containerd_store(None)

    def test_script_restarts_docker_and_fails_while_containerd_remains(self):
        for status, expected in ((CLASSIC_STATUS, 0), (CONTAINERD_STATUS, 1)):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                binary = root / "bin"
                binary.mkdir()
                log = root / "calls"
                for name, body in (
                    ("systemctl", ""),
                    ("docker", f"print({json.dumps(json.dumps(status))})"),
                ):
                    command = binary / name
                    command.write_text(
                        "#!/usr/bin/env python3\nimport json, os, sys\n"
                        "open(os.environ['CALL_LOG'], 'a').write(json.dumps(sys.argv) + '\\n')\n"
                        + body + "\n"
                    )
                    command.chmod(0o755)
                config = root / "etc" / "docker" / "daemon.json"
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), "--config", str(config)],
                    env={**os.environ, "PATH": f"{binary}{os.pathsep}{os.environ['PATH']}", "CALL_LOG": str(log)},
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIs(json.loads(config.read_text())["features"]["containerd-snapshotter"], False)
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual([Path(call[0]).name for call in calls], ["systemctl", "docker"])
                self.assertEqual(calls[0][1:], ["restart", "docker"])

    def test_every_job_that_builds_an_image_switches_stores_first(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        # Split at job headers: two-space indented keys directly under `jobs:`.
        jobs = re.split(r"(?m)^(?=  [a-z][\w-]*:$)", workflow.split("\njobs:\n", 1)[1])
        building = [job for job in jobs if "bash scripts/test_image.sh" in job]
        self.assertEqual(len(building), 2)
        for job in building:
            with self.subTest(job=job.splitlines()[0]):
                switch = job.find("sudo python3 scripts/use_classic_image_store.py")
                self.assertNotEqual(switch, -1)
                self.assertLess(switch, job.find("bash scripts/test_image.sh"))


if __name__ == "__main__":
    unittest.main()
