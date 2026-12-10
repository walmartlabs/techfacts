# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Run the wizard's JSON export and import in Node and compare with tf-generate.

The wizard writes a Markdown template and a JSON template from the same
answers. tf-generate reads the Markdown with md_parser, so the JSON export
must hold exactly what md_parser makes of the Markdown export, and the JSON
import must read those keys back into the same answers.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from techfacts.cli.md_parser import parse_markdown_string

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")

_FUNCTIONS = ("generateMarkdown", "collectDisclosures", "generateJSON", "getFieldValueByIdx")

_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, input] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const context = vm.createContext({ INPUT: input });
vm.runInContext('"use strict";\n' + code + `
var given = JSON.parse(INPUT);
var state = {
    sections: SECTION_DATA,
    values: given.values,
    tableData: given.tableData,
    disclosures: given.disclosures,
    bomFiles: given.bomFiles
};
var exported = generateJSON();
var RESULT = JSON.stringify({
    markdown: generateMarkdown(),
    json: exported,
    imported: parseJsonTemplate(JSON.stringify(exported)),
    importedLegacy: given.legacy ? parseJsonTemplate(JSON.stringify(given.legacy)) : null
});`, context);
process.stdout.write(context.RESULT);
"""


def _function(html: str, name: str) -> str:
    match = re.search(rf"^function {name}\(.*?^}}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function {name} not found in {_WIZARD_HTML.name}"
    return match.group(0)


def _wizard_code() -> tuple[str, list[dict]]:
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    data = html[
        html.index("// === SECTION_DATA_START ===") : html.index("// === SECTION_DATA_END ===")
    ]
    match = re.search(r"const SECTION_DATA = (.*);\s*$", data, re.DOTALL)
    assert match
    sections = json.loads(match.group(1))
    parts = [
        data,
        html[html.index("var LEGACY_DISCLOSURE_KEYS") : html.index("function applyImportedData")],
        re.search(r"^var _BOM_TYPE_ORDER = .*$", html, re.MULTILINE).group(0),
        *(_function(html, name) for name in _FUNCTIONS),
    ]
    return "\n".join(parts), sections


def _run(tmp_path: Path, given: dict) -> dict:
    code, _ = _wizard_code()
    files = {"wizard.js": code, "input.json": json.dumps(given), "harness.js": _HARNESS}
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [
            _NODE,
            str(tmp_path / "harness.js"),
            str(tmp_path / "wizard.js"),
            str(tmp_path / "input.json"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _answer(item: dict, n: int) -> str:
    """A filled-in answer for a wizard field or column."""
    kind = item.get("field_type") or item.get("col_type")
    options = [o for o in item.get("options") or () if o not in ("N/A", "None")]
    if item["json_type"] == "bom_ref":
        return f"boms/{item['key'].rsplit('.', 1)[-1]}.json"
    if kind == "bool":
        return "Yes" if n % 2 else "No"
    if kind == "number":
        return "42"
    if kind == "multi_select":
        return ", ".join(options[:2])
    if options:
        return options[n % len(options)]
    if kind == "date":
        return "2030-01-31"
    if item["json_type"] == "list":
        return "alpha, beta"
    return f"Answer {n}"


def _answers(sections: list[dict]) -> dict:
    values: dict[str, dict[str, str]] = {}
    tables: dict[str, list[dict[str, str]]] = {}
    n = 0
    for idx, section in enumerate(sections):
        if section["fields"]:
            values[str(idx)] = {}
            for field in section["fields"]:
                n += 1
                values[str(idx)][field["label"]] = _answer(field, n)
        elif section["table_columns"]:
            row = {}
            for col in section["table_columns"]:
                n += 1
                row[col["label"]] = _answer(col, n)
            tables[str(idx)] = [row, {col["label"]: "" for col in section["table_columns"]}]
    return {"values": values, "tableData": tables}


def _flat(value: object, prefix: str = "") -> dict[str, object]:
    """Leaf paths and values, so a failed comparison names the keys that differ."""
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, list) and any(isinstance(v, dict) for v in value):
        items = ((str(i), v) for i, v in enumerate(value))
    else:
        return {prefix: value}
    flat: dict[str, object] = {}
    for key, item in items:
        flat.update(_flat(item, f"{prefix}.{key}" if prefix else str(key)))
    return flat


def _same_as_markdown(result: dict) -> None:
    assert _flat(result["json"]) == _flat(parse_markdown_string(result["markdown"]))


def _index(sections: list[dict], heading: str) -> str:
    return str(next(i for i, s in enumerate(sections) if s["heading"] == heading))


@pytest.fixture(scope="module")
def sections() -> list[dict]:
    return _wizard_code()[1]


def test_json_export_holds_what_tf_generate_reads_from_the_markdown(tmp_path, sections):
    given = _answers(sections)
    given["disclosures"] = {
        f"{_index(sections, 'Security')}:Default Credentials": {
            "reason": "Factory password for first login",
            "mitigation": "Setup forces a change",
        },
        f"{_index(sections, 'Security')}:Secure Boot": {
            "reason": "Hardware lacks it",
            "mitigation": "",
        },
    }
    given["bomFiles"] = {"SBOM": {"name": "uploaded-sbom.cdx.json"}}

    result = _run(tmp_path, given)

    _same_as_markdown(result)
    security = result["json"]["security_profiles"]["security"]
    assert "default_credentials_present" in security
    assert "session_timeout_minutes" in security
    compliance = result["json"]["security_profiles"]["compliance"]
    assert isinstance(compliance["security_standards_compliance"], list)
    sbom = result["json"]["security_profiles"]["lifecycle"]["bom_references"]["sbom"]
    assert sbom["path"] == "uploaded-sbom.cdx.json"
    assert result["json"]["disclosures"][0]["field"] == "default_credentials"


@pytest.mark.parametrize("unanswered", ["", "TODO: fill in", "TBD", "unknown", "N/A"])
def test_json_export_leaves_out_unanswered_fields(tmp_path, sections, unanswered):
    given = _answers(sections)
    security = _index(sections, "Security")
    for label in ("Default Credentials", "Session Timeout (min)", "TLS Versions"):
        given["values"][security][label] = unanswered
    given.update(disclosures={}, bomFiles={})

    result = _run(tmp_path, given)

    _same_as_markdown(result)
    exported = result["json"]["security_profiles"]["security"]
    for key in ("default_credentials_present", "session_timeout_minutes", "tls_versions"):
        assert key not in exported


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        # The hint after a TODO lists examples, not the vendor's answers
        ("TLSv1.3, TODO: e.g., TLSv1.2, DTLS", ["TLSv1.3"]),
        ("TLSv1.2, TBD, TLSv1.3", ["TLSv1.2", "TLSv1.3"]),
        # No answer in the list: no key
        ("TBD, TODO: e.g., TLSv1.3", None),
    ],
)
def test_json_export_splits_a_list_as_tf_generate_does(tmp_path, sections, written, expected):
    given = _answers(sections)
    given["values"][_index(sections, "Security")]["TLS Versions"] = written
    given["tableData"][_index(sections, "Wireless Capabilities")][0]["Security Modes"] = written
    given.update(disclosures={}, bomFiles={})

    result = _run(tmp_path, given)

    _same_as_markdown(result)
    profiles = result["json"]["security_profiles"]
    assert profiles["security"].get("tls_versions") == expected
    assert profiles["connectivity"]["wireless_capabilities"][0].get("security_modes") == expected


def test_unseen_yes_no_toggle_makes_no_claim(tmp_path, sections):
    given = _answers(sections)
    del given["values"][_index(sections, "Security")]["Default Credentials"]
    given.update(disclosures={}, bomFiles={})

    result = _run(tmp_path, given)

    assert "- **Default Credentials:** \n" in result["markdown"]
    assert "default_credentials_present" not in result["json"]["security_profiles"]["security"]


def test_json_import_reads_back_every_exported_answer(tmp_path, sections):
    given = _answers(sections)
    given.update(disclosures={}, bomFiles={})

    imported = _run(tmp_path, given)["imported"]["sections"]

    for idx, section in enumerate(sections):
        if section["fields"]:
            expected = given["values"][str(idx)]
            assert imported[section["heading"]]["fields"] == expected, section["heading"]
        elif section["table_columns"]:
            assert imported[section["heading"]]["table"] == given["tableData"][str(idx)][:1]


def test_json_import_reads_tf_generate_names_and_old_wizard_names(tmp_path, sections):
    given = {"values": {}, "tableData": {}, "disclosures": {}, "bomFiles": {}}
    given["legacy"] = {
        "security_profiles": {
            # session_timeout_min and security_standards are the names this
            # page wrote before it used tf-generate's names
            "security": {"default_credentials_present": False, "session_timeout_min": 30},
            "compliance": {"security_standards": "iso_27001, soc2"},
            "observability": {"time_sync_config": {"protocol": "NTP"}},
            "lifecycle": {
                "bom_references": {"sbom": {"path": "boms/sbom.json", "format": "cyclonedx"}}
            },
        }
    }

    imported = _run(tmp_path, given)["importedLegacy"]["sections"]

    assert imported["Security"]["fields"] == {
        "Default Credentials": "No",
        "Session Timeout (min)": "30",
    }
    assert imported["Compliance"]["fields"] == {"Security Standards": "iso_27001, soc2"}
    assert imported["Observability"]["fields"] == {"Time Sync Protocol": "NTP"}
    assert imported["Lifecycle"]["fields"] == {"SBOM": "boms/sbom.json"}


def test_markdown_export_keeps_each_value_on_its_line_and_in_its_cell(tmp_path, sections):
    """Values from a JSON template, a MUD file or a file name cannot change the layout.

    md_parser reads the Markdown export line by line and splits table rows and
    disclosures on "|". A line break in a value could start a section; a pipe
    could shift table cells or turn a field line into a table row. The export
    writes each value on one line and writes "|" as "/".
    """
    identity = _index(sections, "Product Identity")
    security = _index(sections, "Security")
    rules = _index(sections, "Network Rules")

    def markdown(name: str, product: str, endpoint: str, purpose: str, reason: str, bom: str):
        given = _answers(sections)
        given["values"][identity]["Product Name"] = product
        given["tableData"][rules][0].update(Endpoint=endpoint, Purpose=purpose)
        given["disclosures"] = {
            f"{security}:Secure Boot": {"reason": reason, "mitigation": "Signed updates only"}
        }
        given["bomFiles"] = {"SBOM": {"name": bom}}
        (tmp_path / name).mkdir()
        result = _run(tmp_path / name, given)
        rule = result["json"]["security_profiles"]["connectivity"]["network_requirements"][0]
        # JSON strings can hold both, so the JSON export keeps the value as given
        assert (rule["remote_endpoint"], rule["purpose"]) == (endpoint, purpose)
        return result["markdown"]

    hostile = markdown(
        "hostile",
        product="Widget\r\n## Security\u2028- **Default Credentials:** No",
        endpoint="a.example | b.example",
        purpose="Telemetry\n## Compliance\n- **Certifications:** forged\n```json\n{}\n```",
        reason="Hardware lacks it | forged mitigation",
        bom="sbom.json\n- **VEX:** forged.json",
    )
    flattened = markdown(
        "flattened",
        product="Widget ## Security - **Default Credentials:** No",
        endpoint="a.example / b.example",
        purpose="Telemetry ## Compliance - **Certifications:** forged ```json {} ```",
        reason="Hardware lacks it / forged mitigation",
        bom="sbom.json - **VEX:** forged.json",
    )

    assert hostile == flattened
    parsed = parse_markdown_string(hostile)
    rule = parsed["security_profiles"]["connectivity"]["network_requirements"][0]
    assert rule["remote_endpoint"] == "a.example / b.example"
    assert rule["purpose"] == "Telemetry ## Compliance - **Certifications:** forged ```json {} ```"
    assert parsed["disclosures"][0]["mitigation"] == "Signed updates only"
