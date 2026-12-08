# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Wizard functions that build object paths and inline handlers from text.

These tests run the page's functions in Node. setPath must never reach
Object.prototype, and the pre-fill badge's override button must call
removePrefill with the label as written, whatever quotes or backslashes it holds.
"""

import html
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")


def _function(name: str) -> str:
    page = _WIZARD_HTML.read_text(encoding="utf-8")
    match = re.search(rf"^function {name}\(.*?^}}\n", page, re.MULTILINE | re.DOTALL)
    assert match, f"function {name} not found in {_WIZARD_HTML.name}"
    return match.group(0)


def _node(tmp_path: Path, script: str) -> object:
    path = tmp_path / "run.js"
    path.write_text(script, encoding="utf-8")
    done = subprocess.run(
        [_NODE, str(path)], capture_output=True, text=True, timeout=60, check=True
    )
    return json.loads(done.stdout)


@pytest.mark.parametrize(
    "dotted",
    ["__proto__.polluted", "a.__proto__.polluted", "constructor.prototype.polluted"],
)
def test_set_path_never_writes_to_object_prototype(tmp_path, dotted):
    code = _function("isPlainObject") + _function("setPath")
    result = _node(
        tmp_path,
        code
        + f"""
const target = {{}};
setPath(target, {json.dumps(dotted)}, "yes");
process.stdout.write(JSON.stringify({{
  polluted: ({{}}).polluted === undefined ? null : ({{}}).polluted,
  own: Object.keys(target),
}}));
""",
    )

    assert result["polluted"] is None


def test_set_path_still_builds_nested_objects(tmp_path):
    code = _function("isPlainObject") + _function("setPath")
    result = _node(
        tmp_path,
        code
        + """
const target = {};
setPath(target, "security_profiles.security.tls_enforced", true);
process.stdout.write(JSON.stringify(target));
""",
    )

    assert result == {"security_profiles": {"security": {"tls_enforced": True}}}


@pytest.mark.parametrize(
    "label",
    ["SDLC Attestation", "Vendor's \\ path", 'Quoted "label"', "<b>Tag</b> & more"],
)
def test_the_override_button_passes_the_label_as_written(tmp_path, label):
    code = _function("escapeHtml") + _function("getPrefillSource") + _function("buildPrefillBadge")
    badge = _node(
        tmp_path,
        code
        + f"""
var state = {{
  sections: [{{ json_path: "vendor_governance" }}],
  prefillSources: {{ ["vendor_governance|" + {json.dumps(label)}]: {{ certName: "SOC 2", basis: "b" }} }},
}};
process.stdout.write(JSON.stringify(buildPrefillBadge(0, {json.dumps(label)})));
""",
    )
    onclick = re.search(r'onclick="([^"]*)"', badge)
    assert onclick, badge

    # The browser decodes the attribute, then runs it as script
    handler = html.unescape(onclick.group(1))
    called = _node(
        tmp_path,
        f"""
const calls = [];
function removePrefill(sectionIdx, fieldLabel) {{ calls.push([sectionIdx, fieldLabel]); }}
{handler};
process.stdout.write(JSON.stringify(calls));
""",
    )

    assert called == [[0, label]]
