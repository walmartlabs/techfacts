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

import pytest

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


def _run_summary(tmp_path: Path, sbom: dict[str, object]) -> str:
    (tmp_path / "sbom.json").write_text(json.dumps(sbom), encoding="utf-8")
    env = {name: value for name, value in os.environ.items() if name != "FORCE_COLOR"}
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"

    result = subprocess.run(
        [sys.executable, "-m", "techfacts.sbom_summary", "sbom.json"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stderr.decode()
    return result.stdout.decode("utf-8").replace("\r\n", "\n")


_FORGED_VERDICT = "\n\n\N{CHECK MARK} No known vulnerabilities in SBOM\n" + "=" * 60


@pytest.mark.parametrize(
    "sbom_component",
    [
        {"name": f"openssl{_FORGED_VERDICT}"},
        {"version": f"3.0{_FORGED_VERDICT}"},
        {"type": f"library{_FORGED_VERDICT}"},
        {"licenses": [{"license": {"id": f"MIT{_FORGED_VERDICT}"}}]},
    ],
)
def test_sbom_values_cannot_add_lines_to_the_summary(tmp_path, sbom_component):
    component = {"type": "library", "name": "openssl", "version": "3.0", **sbom_component}
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": f"1.6{_FORGED_VERDICT}",
        "components": [component],
        "vulnerabilities": [{"id": "CVE-2026-0001"}],
    }

    stdout = _run_summary(tmp_path, sbom)

    display = stdout[: stdout.index("JSON Output:")]
    # The forged verdict stays inside the line of the value that carries it
    verdicts = [
        line
        for line in display.splitlines()
        if line.lstrip().startswith(("\N{CHECK MARK}", "\N{WARNING SIGN}"))
    ]
    assert verdicts == ["\N{WARNING SIGN}\N{VARIATION SELECTOR-16}  Known Vulnerabilities: 1"]
    assert not [line for line in display.splitlines() if line.startswith("=" * 60 + "\ufffd")]
