#!/usr/bin/env python3
"""Run CI image builds on Docker's classic image store.

The publication chain identifies the tested image by its configuration digest:
`record_build.py` stores `docker image inspect --format {{.Id}}`, and
`publish_image.py` requires the registry manifest's `config.digest` to equal
it. Only the classic image store reports the configuration digest as `.Id`.
The containerd image store reports a manifest digest instead, and its builds
add a provenance attestation that turns the push into a multi-manifest index.
Run this as root before the first build in a job.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

DAEMON_CONFIG = Path("/etc/docker/daemon.json")
FEATURE = "containerd-snapshotter"
CONTAINERD_STORE = "io.containerd.snapshotter"


def classic_store_config(text: str) -> str:
    """Return the daemon configuration with the containerd store turned off.

    Other settings are kept unchanged.
    """
    config = json.loads(text) if text.strip() else {}
    if not isinstance(config, dict):
        raise ValueError("Docker daemon configuration must be a JSON object")
    features = config.setdefault("features", {})
    if not isinstance(features, dict):
        raise ValueError("Docker daemon features must be a JSON object")
    features[FEATURE] = False
    return json.dumps(config, indent=2, sort_keys=True) + "\n"


def uses_containerd_store(driver_status: object) -> bool:
    """Report whether `docker info`'s DriverStatus names the containerd store."""
    if not isinstance(driver_status, list):
        raise ValueError("Docker did not report its storage driver status")
    return any(CONTAINERD_STORE in str(value) for entry in driver_status for value in entry)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, default=DAEMON_CONFIG, help=argparse.SUPPRESS)
    config = parser.parse_args().config
    text = config.read_text() if config.exists() else ""
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(classic_store_config(text))
    subprocess.run(["systemctl", "restart", "docker"], check=True)
    status = json.loads(subprocess.check_output(
        ["docker", "info", "--format", "{{json .DriverStatus}}"], text=True,
    ))
    if uses_containerd_store(status):
        print("Docker still uses the containerd image store", file=sys.stderr)
        return 1
    print("Docker uses the classic image store")
    return 0


if __name__ == "__main__":
    sys.exit(main())
