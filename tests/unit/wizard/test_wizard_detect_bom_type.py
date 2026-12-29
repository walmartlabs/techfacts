# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The wizard types an uploaded BOM the way tf-generate does.

The wizard runs its own JavaScript copy of the content detection in
techfacts.bom.aggregator.detect_bom_type, and it refuses an upload it cannot
type. The copies disagreed: the JavaScript counted operational property names,
the Python counted components that hold one. Both called the Moxa OBOM UNKNOWN.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from techfacts.bom.aggregator import detect_bom_type
from techfacts.bom.types import load_json_with_encoding

_REPO_ROOT = Path(__file__).resolve().parents[3]
_WIZARD_HTML = _REPO_ROOT / "docs" / "wizard" / "index.html"
_EXAMPLES = sorted((_REPO_ROOT / "examples" / "bom").glob("*.json"))
_SUFFIX_TYPES = {
    "sbom": "SBOM",
    "vex": "VEX",
    "cbom": "CBOM",
    "hbom": "HBOM",
    "mbom": "MBOM",
    "obom": "OBOM",
    "saasbom": "SaaSBOM",
}
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")

_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, input] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const context = vm.createContext({ INPUT: input });
vm.runInContext('"use strict";\n' + code + `
var RESULT = JSON.stringify(JSON.parse(INPUT).map(detectBomType));`, context);
process.stdout.write(context.RESULT);
"""

_EDGE_CASES = {
    "one component with two operational properties": {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "type": "application",
                "name": "agent",
                "properties": [{"name": "monitoring.enabled"}, {"name": "backup.schedule"}],
            }
        ],
    },
    "two components with an operational property each": {
        "bomFormat": "CycloneDX",
        "components": [
            {"type": "application", "name": "a", "properties": [{"name": "snmp.version"}]},
            {"type": "application", "name": "b", "properties": [{"name": "watchdog.timeout"}]},
        ],
    },
    "data and file components": {
        "bomFormat": "CycloneDX",
        "components": [{"type": "data", "name": "eth0"}, {"type": "file", "name": "syslog.conf"}],
    },
    "file components only": {
        "bomFormat": "CycloneDX",
        "components": [{"type": "file", "name": "firmware.bin"}],
    },
    "no components": {"bomFormat": "CycloneDX"},
    "components and an empty vulnerabilities list": {
        "bomFormat": "CycloneDX",
        "components": [{"type": "library", "name": "demo-lib", "version": "1.0.0"}],
        "vulnerabilities": [],
    },
    "components and one vulnerability": {
        "bomFormat": "CycloneDX",
        "components": [{"type": "library", "name": "demo-lib", "version": "1.0.0"}],
        "vulnerabilities": [{"id": "CVE-2024-0001"}],
    },
    "an empty vulnerabilities list and no components": {
        "bomFormat": "CycloneDX",
        "vulnerabilities": [],
    },
}


def _detect_in_wizard(tmp_path: Path, boms: list[dict]) -> list[str]:
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    match = re.search(r"^function detectBomType\(.*?^}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function detectBomType not found in {_WIZARD_HTML.name}"
    files = {"wizard.js": match.group(0), "input.json": json.dumps(boms), "harness.js": _HARNESS}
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
    return json.loads(done.stdout)


def test_the_wizard_types_every_example_bom_by_its_content(tmp_path):
    boms = [load_json_with_encoding(str(path)) for path in _EXAMPLES]

    detected = dict(
        zip((path.stem for path in _EXAMPLES), _detect_in_wizard(tmp_path, boms), strict=True)
    )

    # The four example products hold seven BOMs each. A fixture added to the
    # folder is typed too, so the count is a floor and not an exact match.
    assert len(detected) >= 28
    assert detected == {path.stem: _SUFFIX_TYPES[path.stem.rsplit("-", 1)[1]] for path in _EXAMPLES}


def test_the_wizard_agrees_with_tf_generate_on_edge_cases(tmp_path):
    names = list(_EDGE_CASES)
    boms = [_EDGE_CASES[name] for name in names]

    in_wizard = dict(zip(names, _detect_in_wizard(tmp_path, boms), strict=True))

    assert in_wizard == {
        name: detect_bom_type(bom).value for name, bom in zip(names, boms, strict=True)
    }
