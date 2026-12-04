# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Run the wizard's import code for the removed vulnerability disclosure section.

The wizard reads templates in the browser, so these tests run its JavaScript
in Node and compare the result with what tf-generate does with the same input.
"""

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from techfacts.cli.legacy_template import move_vulnerability_disclosure

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")

# Loads the wizard's import helpers into a fresh context, runs each case and
# prints the results as JSON
_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, cases] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const context = vm.createContext({ CASES: cases });
vm.runInContext('"use strict";\n' + code + `
var RESULT = JSON.stringify(JSON.parse(CASES).map(function (c) {
    if (c.json !== undefined) {
        var notes = moveLegacyDisclosure(c.json);
        return { json: c.json, notes: notes };
    }
    foldDisclosureSection(c.sections);
    return { sections: c.sections };
}));`, context);
process.stdout.write(context.RESULT);
"""

_CONTACT = "psirt@acme.example.com"
_URL = "https://acme.example.com/security.txt"


def _run(tmp_path: Path, *cases: dict) -> list[dict]:
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    helpers = html[
        html.index("var LEGACY_DISCLOSURE_LABELS") : html.index("function parseMarkdownTemplate")
    ]
    files = {"helpers.js": helpers, "cases.json": json.dumps(list(cases)), "harness.js": _HARNESS}
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [
            _NODE,
            str(tmp_path / "harness.js"),
            str(tmp_path / "helpers.js"),
            str(tmp_path / "cases.json"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize(
    "template",
    [
        pytest.param(
            {
                "vulnerability_disclosure": {"contact_email": _CONTACT, "policy_url": _URL},
                "security_profiles": {},
            },
            id="old-names",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {
                    "contact_email": "old@acme.example.com",
                    "security_contact": _CONTACT,
                    "assurance_level": "certified",
                },
                "security_profiles": {},
            },
            id="compliance-names-win",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {
                    "contact_email": "old@acme.example.com",
                    "iso_29147": True,
                },
                "security_profiles": {
                    "compliance": {"security_contact": _CONTACT, "iso_29147_compliant": False}
                },
            },
            id="filled-compliance-wins",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {
                    "pgp_key": "0x1234ABCD",
                    "vdp_url": "https://acme.example.com/report",
                    "policy_url": _URL,
                },
                "security_profiles": {},
            },
            id="aliases",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {
                    "bug_bounty_url": _URL,
                    "response_sla": "",
                    "_comment": "Filled in by the PSIRT",
                },
                "security_profiles": {},
            },
            id="unknown-keys",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {"contact_email": _CONTACT},
                "security_profiles": {"compliance": "n/a"},
            },
            id="compliance-not-an-object",
        ),
        pytest.param(
            {"vulnerability_disclosure": "n/a", "security_profiles": {}},
            id="section-not-an-object",
        ),
        pytest.param(
            {"vulnerability_disclosure": {"iso_29147": False}, "security_profiles": {}},
            id="old-no-moves",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {"contact": _CONTACT, "iso_29147": False},
                "security_profiles": {
                    "compliance": {"security_contact": _CONTACT, "iso_29147_compliant": False}
                },
            },
            id="same-values",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {
                    "patch_sla_critical_hours": 48,
                    "security_standards_compliance": ["iec_62443"],
                },
                "security_profiles": {
                    "compliance": {
                        "patch_sla_critical_hours": 72,
                        "security_standards_compliance": ["iec_62443"],
                    }
                },
            },
            id="conflict-and-same-list",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {"iso_29147": 0},
                "security_profiles": {"compliance": {"iso_29147_compliant": False}},
            },
            id="zero-is-not-false",
        ),
        pytest.param(
            {
                "vulnerability_disclosure": {"iso_29147": 1},
                "security_profiles": {"compliance": {"iso_29147_compliant": True}},
            },
            id="one-is-not-true",
        ),
        pytest.param({"security_profiles": {"compliance": {}}}, id="no-section"),
    ],
)
def test_json_import_moves_what_tf_generate_moves(tmp_path, template):
    move = move_vulnerability_disclosure(copy.deepcopy(template))

    (result,) = _run(tmp_path, {"json": template})

    # JSON text tells false from 0, which == does not
    assert json.dumps(result["json"], sort_keys=True) == json.dumps(move.template, sort_keys=True)
    notes = " ".join(result["notes"])
    assert all(key in notes for key in move.moved + move.ignored + move.conflicts), notes
    assert ("not an object" in notes) == move.unreadable
    assert bool(notes) == bool(move.moved or move.ignored or move.conflicts or move.unreadable)


def test_json_import_creates_security_profiles(tmp_path):
    """The Compliance step reads security_profiles.compliance, so the import writes there."""
    (result,) = _run(tmp_path, {"json": {"vulnerability_disclosure": {"contact": _CONTACT}}})

    assert result["json"] == {"security_profiles": {"compliance": {"security_contact": _CONTACT}}}


def test_markdown_import_folds_the_heading_into_compliance(tmp_path):
    sections = {
        "Vulnerability Disclosure": {
            "fields": {"Contact Email": _CONTACT, "PGP Key": "0x1234ABCD", "Security Contact": ""},
            "table": [],
        },
        "Compliance": {
            "fields": {
                "Assurance Level": "certified",
                "Security Contact": "TODO: your PSIRT address",
            },
            "table": [],
        },
    }

    (result,) = _run(tmp_path, {"sections": sections})

    assert result["sections"] == {
        "Compliance": {
            "fields": {
                "Assurance Level": "certified",
                "Security Contact": _CONTACT,
                "PGP Key ID": "0x1234ABCD",
            },
            "table": [],
        }
    }
