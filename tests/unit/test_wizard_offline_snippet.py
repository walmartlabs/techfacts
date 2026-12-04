# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Runs the Python snippet that docs/wizard/index.html hands to Pyodide.

The offline wizard repeats the pipeline that wizard_cmd.py runs in connected
mode, and no browser test executes it. Without this test the two copies drift
apart unnoticed: the offline label once lost every BOM panel that way.
"""

import contextlib
import io
import json
import re
import shutil
from pathlib import Path

import pytest

from techfacts.exceptions import TemplateError

_REPO_ROOT = Path(__file__).resolve().parents[2]
_INDEX_HTML = _REPO_ROOT / "docs" / "wizard" / "index.html"
_BOM_DIR = _REPO_ROOT / "examples" / "bom"
_TEMPLATE_MD = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.md"
_BOM_TYPES = ("sbom", "vex", "cbom", "hbom", "mbom", "obom", "saasbom")
_PANEL_TITLES = (
    "Software Bill of Materials (SBOM)",
    "Vulnerability Exploitability eXchange (VEX)",
    "Cryptographic Bill of Materials (CBOM)",
    "Hardware Bill of Materials (HBOM)",
    "Manufacturing Bill of Materials (MBOM)",
    "Operations Bill of Materials (OBOM)",
    "Software-as-a-Service BOM (SaaSBOM)",
)


class _PyodideListStub:
    """Stands in for the Pyodide proxy of a JavaScript array."""

    def __init__(self, items: list[str]):
        self._items = items

    def to_py(self) -> list[str]:
        return list(self._items)


def _offline_snippet() -> str:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    match = re.search(r"pyodide\.runPythonAsync\(`\n(?P<code>.*?)`\);", html, re.DOTALL)
    assert match, "no pyodide.runPythonAsync snippet found in docs/wizard/index.html"
    return match.group("code")


def test_offline_snippet_label_expands_every_bom(tmp_path):
    template = tmp_path / "template.md"
    shutil.copyfile(_TEMPLATE_MD, template)
    label = tmp_path / "label.html"
    # The wizard writes uploads to the Pyodide file system as /bom-<index>-<name>.
    bom_paths = []
    for index, bom_type in enumerate(_BOM_TYPES):
        path = tmp_path / f"bom-{index}-upload-{bom_type}.json"
        shutil.copyfile(_BOM_DIR / f"acme-edgeguard-x9-{bom_type}.json", path)
        bom_paths.append(str(path))

    code = (
        _offline_snippet()
        .replace('"/template.md"', repr(str(template)))
        .replace('"/label.html"', repr(str(label)))
    )
    # Pyodide returns the value of the last expression, so run the body and
    # evaluate that last line separately.
    body, _, last_expression = code.rstrip().rpartition("\n")
    namespace = {"_bom_paths": _PyodideListStub(bom_paths)}
    with contextlib.redirect_stdout(io.StringIO()):
        exec(body, namespace)  # noqa: S102 - repository-owned code under test
        result = json.loads(eval(last_expression, namespace))  # noqa: S307

    for title in _PANEL_TITLES:
        assert title in result["label_html"]


def test_offline_snippet_rejects_a_section_that_is_not_an_object(tmp_path):
    """The offline wizard runs the same pre-flight check as tf-generate."""
    template = tmp_path / "template.md"
    template.write_text(
        '## Product Identity\n\n```json\n"n/a"\n```\n\n'
        "## Vendor Governance\n\n- **SDLC Attestation:** No\n",
        encoding="utf-8",
    )
    code = _offline_snippet().replace('"/template.md"', repr(str(template)))
    body, _, _ = code.rstrip().rpartition("\n")

    with pytest.raises(TemplateError, match="must be objects of fields: product_identity"):
        exec(body, {"_bom_paths": _PyodideListStub([])})  # noqa: S102 - repository-owned code
