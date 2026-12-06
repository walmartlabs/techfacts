# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""`python -m techfacts.sbom_summary` prints SBOM text without terminal control characters."""

import json
import os
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_ESC = chr(0x1B)


def test_summary_replaces_control_characters_from_the_sbom(tmp_path):
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": f"library{_ESC}[2J",
                "name": f"openssl{_ESC}[1A\rforged",
                "version": "3.0.0",
                "licenses": [{"license": {"id": f"MIT{chr(0x9B)}2J"}}],
            }
        ],
    }
    (tmp_path / "sbom.json").write_text(json.dumps(sbom), encoding="utf-8")
    env = {name: value for name, value in os.environ.items() if name != "FORCE_COLOR"}
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")

    result = subprocess.run(
        [sys.executable, "-m", "techfacts.sbom_summary", "sbom.json"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stderr.decode()
    stdout = result.stdout.replace(b"\r\n", b"\n")  # Windows line endings
    assert b"SBOM SUMMARY" in stdout
    assert b"openssl" in stdout
    for control in (_ESC, "\r", chr(0x9B)):
        assert control.encode() not in stdout
