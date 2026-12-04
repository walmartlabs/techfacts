# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The wizard's BOM cards escape what a dropped BOM file says about itself.

The wizard reads specVersion (or spdxVersion, csaf_version, version) from a
dropped file and saves the card state to localStorage, so a hostile BOM must
not be able to put markup into the BOM step.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")

_FUNCTIONS = (
    "escapeHtml",
    "buildBomCard",
    "buildBomDashboard",
    "renderBomSummaryDetails",
    "bomDetailRow",
    "formatFileSize",
)

PAYLOAD = '"><script>alert(1)</script><img src=x onerror=alert(2)>'

_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, input] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const context = vm.createContext({ INPUT: input });
vm.runInContext('"use strict";\n' + code + `
var given = JSON.parse(INPUT);
var state = { bomFiles: given.bomFiles, bomReferences: {} };
var RESULT = buildBomDashboard(null) + Object.keys(state.bomFiles).map(function(t) {
    return buildBomCard(state.bomFiles[t]);
}).join("");`, context);
process.stdout.write(context.RESULT);
"""


def _function(html: str, name: str) -> str:
    match = re.search(rf"^function {name}\(.*?^}}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function {name} not found in {_WIZARD_HTML.name}"
    return match.group(0)


def _render(tmp_path: Path, bom_files: dict) -> str:
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    code = "\n".join(_function(html, name) for name in _FUNCTIONS)
    files = {
        "wizard.js": code,
        "input.json": json.dumps({"bomFiles": bom_files}),
        "harness.js": _HARNESS,
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [_NODE, *(str(tmp_path / name) for name in ("harness.js", "wizard.js", "input.json"))],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_bom_card_escapes_file_metadata(tmp_path):
    output = _render(
        tmp_path,
        {
            "SBOM": {
                "type": "SBOM",
                "name": "sbom.json",
                "format": f"CycloneDX{PAYLOAD}",
                "specVersion": f"1.6{PAYLOAD}",
                "size": 2048,
                "validation": {"valid": True, "errors": [], "warnings": []},
                "summary": {"componentCount": 3},
            },
        },
    )

    assert "<script>" not in output
    assert "<img" not in output
    assert "1.6&quot;&gt;&lt;script&gt;" in output
    assert "2.0 KB" in output


def test_bom_card_escapes_restored_state(tmp_path):
    output = _render(
        tmp_path,
        {
            "VEX": {
                "type": f"VEX{PAYLOAD}",
                "name": "vex.json",
                "size": f"1{PAYLOAD}",
                "stale": True,
                "summary": {"vulnCount": f"2{PAYLOAD}"},
            },
            "SBOM": {
                "type": "SBOM",
                "name": "sbom.json",
                "size": 10,
                "summary": {"componentCount": f"3{PAYLOAD}"},
            },
        },
    )

    assert "<script>" not in output
    assert "<img" not in output
    assert 'class="bom-type-badge type-vex&quot;&gt;' in output


_ESCAPE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(process.argv[2], "utf8") + `
var RESULT = JSON.stringify([0, false, null, undefined, "", "<b>"].map(escapeHtml));`, context);
process.stdout.write(context.RESULT);
"""


def test_escape_html_keeps_zero_and_false(tmp_path):
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    (tmp_path / "wizard.js").write_text(_function(html, "escapeHtml"), encoding="utf-8")
    (tmp_path / "harness.js").write_text(_ESCAPE_HARNESS, encoding="utf-8")

    done = subprocess.run(
        [_NODE, str(tmp_path / "harness.js"), str(tmp_path / "wizard.js")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == ["0", "false", "", "", "", "&lt;b&gt;"]
