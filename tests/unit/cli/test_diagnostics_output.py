# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Log records and Python warnings that quote template text reach stderr neutralized.

Python writes a log record or a warning to stderr unchanged when nothing else
handles it, so a section heading or key name holding escape sequences could
rewrite lines on the operator's terminal. Each test runs the command in a fresh
interpreter, where no test harness has set up logging.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SBOM = _REPO_ROOT / "examples" / "bom" / "acme-edgeguard-x9-sbom.json"
_ESC = chr(0x1B)


def _run(command: str, *args: str, cwd: Path) -> subprocess.CompletedProcess[bytes]:
    """Run ``main`` from the module ``command`` with ``args`` in a new interpreter."""
    env = {name: value for name, value in os.environ.items() if name != "FORCE_COLOR"}
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    return subprocess.run(
        [sys.executable, "-c", f"from {command} import main; main()", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=120,
        check=False,
    )


@pytest.mark.parametrize("extra", [[], ["--json"]], ids=["text", "json"])
def test_tf_validate_template_logs_a_heading_neutralized(tmp_path, extra):
    template = tmp_path / "template.md"
    template.write_text(
        "## Product Identity\n\n"
        "- **Vendor:** Example\n"
        "- **Product Name:** Gateway\n"
        "- **Version:** 1.0\n\n"
        f"## Intro{_ESC}[2J{_ESC}[H\n\n"
        "```json\n{not json\n```\n",
        encoding="utf-8",
    )

    result = _run("techfacts.cli.validate_template", str(template), *extra, cwd=tmp_path)

    assert b"failed to parse" in result.stderr
    assert _ESC.encode() not in result.stderr


def test_tf_generate_warns_about_an_unknown_key_neutralized(tmp_path):
    template = {
        "product_identity": {"vendor": "Example", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
        "security_profiles": {
            "compliance": {"security_contact": "security@example.com"},
            "security": {f"mystery{_ESC}[2J{_ESC}[Hkey": "yes"},
        },
    }
    (tmp_path / "template.json").write_text(json.dumps(template), encoding="utf-8")
    shutil.copyfile(_SBOM, tmp_path / "sbom.json")

    result = _run(
        "techfacts.cli.generate",
        "--input",
        "template.json",
        "--sbom",
        "sbom.json",
        "--baseline",
        "TF_CORE_V1",
        "--no-interactive",
        "--no-sign",
        "--output",
        "artifact.json",
        cwd=tmp_path,
    )

    assert result.returncode == 0, result.stdout.decode() + result.stderr.decode()
    assert b"name no profile field" in result.stderr
    assert _ESC.encode() not in result.stderr
    assert _ESC.encode() not in result.stdout
