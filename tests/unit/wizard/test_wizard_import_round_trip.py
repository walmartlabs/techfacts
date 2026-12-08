# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Import a Markdown template into the wizard, export it, and compare what tf-generate reads.

The wizard reads templates in the browser, so these tests run the page's
script in Node with a stand-in for the DOM.
"""

import json
import re
import shutil
import subprocess
from itertools import pairwise
from pathlib import Path

import pytest

from techfacts.cli.md_parser import parse_markdown_string, parse_markdown_template
from techfacts.validation.file_loaders import template_items

_ROOT = Path(__file__).resolve().parents[3]
_WIZARD_HTML = _ROOT / "docs" / "wizard" / "index.html"
_TEMPLATES = [
    *sorted((_ROOT / "examples" / "templates").glob("*.md")),
    _ROOT / "techfacts-template.md",
]
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")

# Loads the page script, then runs INPUT.script, which sets RESULT. Prints
# {"result": RESULT, "errors": [console.error messages]}.
_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, input] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
// A stand-in for the DOM: every property is another stand-in and every call returns one
function stub() {
  const store = Object.create(null);
  return new Proxy(function () {}, {
    get(_target, prop) {
      if (prop === Symbol.toPrimitive) return () => "";
      if (prop === "length") return 0;
      if (prop === "querySelectorAll") return () => [];
      if (prop === "classList") return { add() {}, remove() {}, toggle() {}, contains() { return false; } };
      if (prop === "then") return undefined;
      return prop in store ? store[prop] : (store[prop] = stub());
    },
    set(_target, prop, value) { store[prop] = value; return true; },
    apply() { return stub(); },
  });
}
const saved = new Map();
const errors = [];
const context = vm.createContext({
  document: stub(),
  window: { scrollTo() {}, innerWidth: 1000 },
  console: { log() {}, warn() {}, error: (...args) => errors.push(args.map(String).join(" ")) },
  localStorage: {
    getItem: (key) => (saved.has(key) ? saved.get(key) : null),
    setItem: (key, value) => { saved.set(key, String(value)); },
    removeItem: (key) => { saved.delete(key); },
  },
  setTimeout() { return 0; },
  clearTimeout() {},
  INPUT: JSON.parse(input),
});
vm.runInContext(code, context);
vm.runInContext(`
function importMarkdown(text) { return applyImportedData(parseMarkdownTemplate(text)); }
// state.values and state.tableData by section heading in place of step number
function byHeading(map) {
  var out = {};
  state.sections.forEach(function (section, idx) {
    if (map[idx] !== undefined) out[section.heading] = map[idx];
  });
  return out;
}
// state.disclosures by "heading:label" in place of "step:label"
function disclosuresByHeading() {
  var out = {};
  Object.keys(state.disclosures).forEach(function (key) {
    var parts = key.split(":");
    out[state.sections[Number(parts[0])].heading + ":" + parts.slice(1).join(":")] = state.disclosures[key];
  });
  return out;
}
` + context.INPUT.script, context);
process.stdout.write(JSON.stringify({ result: context.RESULT, errors }));
"""

# Exports the import, then imports and exports that export
_ROUND_TRIP = """
importMarkdown(INPUT.text);
var first = generateMarkdown();
importMarkdown(first);
var RESULT = { markdown: first, again: generateMarkdown() };
"""

# The state an import leaves, by section heading
_STATE = """
var RESULT = RESULT || {};
RESULT.summary = SUMMARY;
RESULT.values = byHeading(state.values);
RESULT.tables = byHeading(state.tableData);
RESULT.disclosures = disclosuresByHeading();
RESULT.markdown = generateMarkdown();
"""


def _page_script() -> str:
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    match = re.search(r'<script>\n("use strict";.*?)</script>', html, re.DOTALL)
    assert match, f"no inline script in {_WIZARD_HTML.name}"
    return match.group(1)


def _run(tmp_path: Path, script: str, **data: object) -> object:
    files = {
        "page.js": _page_script(),
        "input.json": json.dumps({"script": script, **data}),
        "harness.js": _HARNESS,
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [_NODE, *(str(tmp_path / name) for name in ("harness.js", "page.js", "input.json"))],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    assert out["errors"] == []  # The page caught and logged an error
    return out["result"]


def _imported(tmp_path: Path, text: str, script: str = "") -> dict:
    """Import a Markdown template, run ``script``, and return the state by heading."""
    return _run(
        tmp_path, "var SUMMARY = importMarkdown(INPUT.text);\n" + script + _STATE, text=text
    )


def _flat(value: object, prefix: str = "") -> dict[str, object]:
    """Dotted path -> value for each leaf of a parsed template. Lists stay whole."""
    if isinstance(value, dict) and value:
        found: dict[str, object] = {}
        for key, item in value.items():
            found.update(_flat(item, f"{prefix}.{key}" if prefix else key))
        return found
    return {prefix: value}


@pytest.mark.parametrize("template", _TEMPLATES, ids=lambda path: path.name)
def test_markdown_export_holds_every_claim_of_the_imported_template(tmp_path, template):
    result = _run(tmp_path, _ROUND_TRIP, text=template.read_text(encoding="utf-8"))

    before = _flat(parse_markdown_template(template))
    after = _flat(parse_markdown_string(result["markdown"]))
    assert sorted(before.keys() - after.keys()) == []  # Claims the export dropped
    changed = {key: (before[key], after[key]) for key in before.keys() & after.keys()}
    assert {key: pair for key, pair in changed.items() if pair[0] != pair[1]} == {}
    assert sorted(after.keys() - before.keys()) == []  # Claims the template never made


@pytest.mark.parametrize("template", _TEMPLATES, ids=lambda path: path.name)
def test_the_markdown_export_starts_no_table_or_block_inside_a_list(tmp_path, template):
    """A table or code fence right after a list item renders inside the item."""
    result = _run(tmp_path, _ROUND_TRIP, text=template.read_text(encoding="utf-8"))

    lines = result["markdown"].split("\n")
    joined = [
        (before, line)
        for before, line in pairwise(lines)
        if before.startswith("- ") and line.startswith(("|", "```"))
    ]
    assert joined == []


@pytest.mark.parametrize("template", _TEMPLATES, ids=lambda path: path.name)
def test_importing_an_export_gives_the_same_export(tmp_path, template):
    result = _run(tmp_path, _ROUND_TRIP, text=template.read_text(encoding="utf-8"))

    assert result["again"] == result["markdown"]


def test_a_blank_cell_leaves_the_next_cells_in_their_columns(tmp_path):
    text = (
        "## Network Rules\n\n"
        "| Direction | Port | Protocol | Endpoint | Purpose |\n|---|---|---|---|---|\n"
        "| outbound | | udp | ntp.example.com | Time sync |\n"
    )

    (row,) = _imported(tmp_path, text)["tables"]["Network Rules"]

    assert row["Port"] == ""
    assert {column: cell for column, cell in row.items() if cell} == {
        "Direction": "outbound",
        "Protocol": "udp",
        "Endpoint": "ntp.example.com",
        "Purpose": "Time sync",
    }


def test_an_imported_row_shows_no_defaults_and_no_guessed_type(tmp_path):
    text = (
        "## Network Rules\n\n"
        "| Direction | Port | Protocol | Endpoint | Purpose |\n|---|---|---|---|---|\n"
        "| inbound | 443 | TCP | * | Web UI |\n"
    )
    script = """
    var idx = state.sections.findIndex(function (s) { return s.heading === "Network Rules"; });
    var detail = splitTwoTierColumns(state.sections[idx].table_columns).detail;
    var RESULT = { html: buildDetailPanel(idx, detail, 0, state.tableData[idx][0]) };
    """

    state = _imported(tmp_path, text, script)

    assert state["tables"]["Network Rules"][0]["Type"] == ""
    assert 'value="WEB_SERVICE" selected' not in state["html"]
    assert 'value="TLS 1.2" selected' not in state["html"]
    assert "default:" not in state["html"]
    (rule,) = parse_markdown_string(state["markdown"])["security_profiles"]["connectivity"][
        "network_requirements"
    ]
    assert "behavior_type" not in rule
    assert "encryption_method" not in rule


def test_reads_subsection_headings_other_headings_and_heading_notes(tmp_path):
    text = (
        "## Vendor Governance\n\n- **Privacy Policy:** https://acme.example.com/privacy\n\n"
        "## Security\n\n- **Secure Boot:** Yes\n\n"
        "### Kernel Hardening Flags (Linux only)\n\n"
        "| Flag | Enabled |\n|---|---|\n| kernel.kptr_restrict | Yes |\n"
    )

    state = _imported(tmp_path, text)

    assert state["values"]["Governance"]["Privacy Policy"] == "https://acme.example.com/privacy"
    assert state["values"]["Security"]["Secure Boot"] == "Yes"
    assert state["tables"]["Kernel Hardening"] == [
        {"Flag": "kernel.kptr_restrict", "Enabled": "Yes", "Notes": ""}
    ]


def test_reads_each_label_tf_generate_reads_for_a_field(tmp_path):
    text = (
        "## Cloud\n\n- **Requires Cloud:** Yes\n- **cloud provider:** AWS\n\n"
        "## Physical\n\n- **TPM:** Yes\n\n"
        "## Compliance\n\n- **Contact Email:** psirt@acme.example.com\n"
    )

    values = _imported(tmp_path, text)["values"]

    assert values["Cloud"]["Cloud Required"] == "Yes"
    assert values["Cloud"]["Cloud Providers"] == "AWS"
    assert values["Physical"]["Has TPM"] == "Yes"
    assert values["Compliance"]["Security Contact"] == "psirt@acme.example.com"


def test_reads_each_label_tf_generate_gives_the_same_key(tmp_path):
    """md_parser reads a label it has no entry for in snake_case."""
    text = (
        "## Connectivity\n\n- **network_required:** No\n- **IPv6-Supported:** Yes\n\n"
        "## Network Rules\n\n"
        "| Direction | Port | Behavior Type | Encryption Method | Frequency |\n|---|---|---|---|---|\n"
        "| outbound | 443 | TELEMETRY | TLS 1.3 | Continuous |\n"
    )

    state = _imported(tmp_path, text)

    assert state["values"]["Connectivity"]["Network Required"] == "No"
    assert state["values"]["Connectivity"]["IPv6 Supported"] == "Yes"
    (row,) = state["tables"]["Network Rules"]
    assert (row["Type"], row["Encryption"], row["Freq"]) == ("TELEMETRY", "TLS 1.3", "Continuous")
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


def test_the_last_label_for_a_key_wins_as_in_tf_generate(tmp_path):
    text = (
        "## Product Identity\n\n- **Vendor:** Acme\n"
        "- **Model Year:** 2025\n- **model_year:** 2026\n- **Model Year:** 2027\n\n"
        "## Connectivity\n\n- **Network Required:** No\n- **network_required:** Yes\n\n"
        "## Network Rules\n\n"
        "| behavior_type | Type | Direction |\n|---|---|---|\n| TELEMETRY | WEB_SERVICE | inbound |\n"
    )

    state = _imported(tmp_path, text)

    assert state["values"]["Connectivity"]["Network Required"] == "Yes"
    assert state["tables"]["Network Rules"][0]["Type"] == "WEB_SERVICE"
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


def test_a_header_md_parser_names_otherwise_stays_its_own_column(tmp_path):
    """md_parser reads a "port" header as port_range, so it is not the Listen Port column."""
    text = (
        "## Management Interfaces\n\n"
        "| Interface | Listen Port | port |\n|---|---|---|\n| SSH | 22 | 2222 |\n"
    )

    state = _imported(tmp_path, text)

    (row,) = state["tables"]["Management Interfaces"]
    assert row["Listen Port"] == "22"
    assert row["port"] == "2222"
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


def test_a_list_item_with_a_bar_in_a_table_section_is_no_table_line(tmp_path):
    """md_parser reads a "- " line as a key-value line, before or after the header."""
    text = (
        "## Network Rules\n\n"
        "- **Notes:** inbound | outbound\n\n"
        "| Direction | Port |\n|---|---|\n"
        "- **Owner:** netops | secops\n"
        "| outbound | 443 |\n"
    )

    state = _imported(tmp_path, text)

    assert [row["Direction"] for row in state["tables"]["Network Rules"]] == ["outbound"]
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


def test_a_table_in_a_section_of_answers_replaces_them_as_in_tf_generate(tmp_path):
    text = (
        "## Security\n\n- **TLS Enforced:** Yes\n\n"
        "| Cipher | Strength |\n|---|---|\n| AES-256-GCM | strong |\n"
        "- **Secure Boot:** Yes\n"
    )
    script = (
        "var RESULT = { notes: parseMarkdownTemplate(INPUT.text).notes, note: jsonExportNote() };"
    )

    state = _imported(tmp_path, text, script)

    assert parse_markdown_string(text)["security_profiles"]["security"] == [
        {"cipher": "AES-256-GCM", "strength": "strong"}
    ]
    assert state["values"]["Security"]["TLS Enforced"] == ""
    assert state["values"]["Security"]["Secure Boot"] == ""
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)
    assert state["notes"] == [
        "Security has a table, so tf-generate reads its rows in place of the section's answers "
        "and the step shows no answers. To answer there, remove the table from the template "
        "and import it again."
    ]
    assert state["note"].startswith("The JSON export leaves out the table in Security,")


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "## Security\n\n- **Secure Boot:** Yes\n\n"
            "| Cipher | Strength |\n|---|---|\n| AES-256-GCM | strong |\n\n"
            "## Security Settings\n\n- **TLS Enforced:** Yes\n",
            id="answers under a later heading",
        ),
        pytest.param(
            "## Security\n\n| Cipher | Strength |\n|---|---|\n| AES-256-GCM | strong |\n\n"
            '## Security Settings\n\n```json\n{"tls_enforced": true}\n```\n',
            id="a JSON block under a later heading",
        ),
        pytest.param(
            "## Security\n\n- **TLS Enforced:** Yes\n\n| Cipher | Strength |\n|---|---|\n| | - |\n",
            id="a table without rows",
        ),
    ],
)
def test_a_table_in_a_section_of_answers_counts_only_as_tf_generate_reads_it(tmp_path, text):
    assert parse_markdown_string(text)["security_profiles"]["security"] == {"tls_enforced": True}

    state = _imported(tmp_path, text)

    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


# A table section with its rows in a JSON block, as SKILL.md writes one
_AUTH_ROWS = [
    {
        "method": "oauth2",
        "supported": True,
        "default_enabled": True,
        "requires_external_service": True,
        "external_service_ports": [443],
        "mfa_compatible": True,
    }
]
_ROW_BLOCK = (
    "## Security\n\n- **Authentication Required:** Yes\n\n"
    "### Authentication Methods\n\n```json\n" + json.dumps(_AUTH_ROWS, indent=2) + "\n```\n"
)


def test_rows_in_a_json_block_come_back_as_written(tmp_path):
    script = (
        "var RESULT = { notes: parseMarkdownTemplate(INPUT.text).notes, note: jsonExportNote() };"
    )

    state = _imported(tmp_path, _ROW_BLOCK, script)

    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(_ROW_BLOCK)
    assert "```json\n" + json.dumps(_AUTH_ROWS, indent=2) + "\n```" in state["markdown"]
    assert state["notes"] == [
        "Authentication Methods lists its rows in a JSON block, which the step does not show. "
        "Rows you add there join the block."
    ]
    assert state["note"] == ""  # The JSON export holds the rows


def test_rows_you_add_join_the_rows_of_a_json_block(tmp_path):
    """md_parser reads table rows in place of a JSON block, so the export merges them."""
    script = """
    var idx = state.sections.findIndex(function (s) { return s.heading === "Authentication Methods"; });
    state.tableData[idx] = [{ "Method": "saml", "MFA Compatible": "No" }];
    var RESULT = { json: generateJSON() };
    """
    added = parse_markdown_string(
        "### Authentication Methods\n\n| Method | MFA Compatible |\n|---|---|\n| saml | No |\n"
    )["security_profiles"]["security"]["authentication_methods"]

    state = _imported(tmp_path, _ROW_BLOCK, script)

    methods = parse_markdown_string(state["markdown"])["security_profiles"]["security"]
    assert methods["authentication_methods"] == [*_AUTH_ROWS, *added]
    assert state["json"]["security_profiles"]["security"]["authentication_methods"] == [
        *_AUTH_ROWS,
        *added,
    ]


def test_an_import_adds_no_defaults_and_no_starter_rows(tmp_path):
    state = _imported(tmp_path, "## Product Identity\n\n- **Vendor:** Acme\n")

    answered = {
        (heading, label): value
        for heading, fields in state["values"].items()
        for label, value in fields.items()
        if value != ""
    }
    assert answered == {("Product Identity", "Vendor"): "Acme"}
    assert all(not row for rows in state["tables"].values() for row in rows)
    assert parse_markdown_string(state["markdown"]) == {"product_identity": {"vendor": "Acme"}}


def test_a_yes_no_question_the_template_leaves_open_reads_not_stated(tmp_path):
    script = """
    var idx = state.sections.findIndex(function (s) { return s.heading === "Connectivity"; });
    var section = state.sections[idx];
    var field = section.fields.find(function (f) { return f.label === "Network Required"; });
    var RESULT = { html: buildBoolField(field, section, idx) };
    """

    state = _imported(tmp_path, "## Connectivity\n\n- **IPv6 Supported:** Yes\n", script)

    assert "Not stated" in state["html"]
    assert " checked" not in state["html"]


def test_a_placeholder_is_no_answer(tmp_path):
    text = "## Product Identity\n\n- **Vendor:** TODO: Your company name\n- **Version:** 2.1\n"

    state = _imported(tmp_path, text)

    assert state["values"]["Product Identity"]["Vendor"] == ""
    assert state["summary"] == {"answers": 1}


def test_a_later_answer_replaces_an_earlier_one_as_in_tf_generate(tmp_path):
    text = (
        "## Vulnerability Disclosure\n\n"
        "- **Contact Email:** old@acme.example.com\n- **PGP Key:** 0x1234ABCD\n\n"
        "## Compliance\n\n"
        "- **Security Contact:** psirt@acme.example.com\n- **PGP Key ID:** TODO: key ID\n"
    )

    state = _imported(tmp_path, text)

    compliance = state["values"]["Compliance"]
    assert compliance["Security Contact"] == "psirt@acme.example.com"
    assert compliance["PGP Key ID"] == "0x1234ABCD"
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


_CONTACT_BLOCK = '```json\n{"contact_email": "security@acme.example.com"}\n```\n'
_CONTACT_ANSWER = "- **Security Contact:** psirt@acme.example.com\n"
# tf-generate reads the PGP key ID from the answer and the contact from the last block
_BLOCKS_AROUND_ANSWERS = (
    '## Vulnerability Disclosure\n\n```json\n{"pgp_key": "0xAAAA0000"}\n```\n\n'
    "## Compliance\n\n- **PGP Key ID:** 0x1234ABCD\n"
    + _CONTACT_ANSWER
    + "\n## Vulnerability Disclosure\n\n"
    + _CONTACT_BLOCK
)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "## Compliance\n\n"
            + _CONTACT_ANSWER
            + "\n## Vulnerability Disclosure\n\n"
            + _CONTACT_BLOCK,
            id="a block after the answer",
        ),
        pytest.param(
            "## Vulnerability Disclosure\n\n"
            + _CONTACT_BLOCK
            + "\n## Compliance\n\n"
            + _CONTACT_ANSWER,
            id="a block before the answer",
        ),
        pytest.param(
            "## Vulnerability Disclosure\n\n- **Contact Email:** psirt@acme.example.com\n\n"
            + _CONTACT_BLOCK,
            id="a block beside an answer to the same field",
        ),
        pytest.param(
            "## Compliance\n\n"
            + _CONTACT_ANSWER
            + "\n## Vulnerability Disclosure\n\n"
            + _CONTACT_BLOCK
            + "\n- **PGP Key:** 0x1234ABCD\n",
            id="a block after the answer, beside an answer to another field",
        ),
        pytest.param(_BLOCKS_AROUND_ANSWERS, id="blocks before and after the answers"),
        pytest.param(
            "## Vulnerability Disclosure\n\n" + _CONTACT_BLOCK + "\n## Compliance\n\n"
            '```json\n{"security_contact": "psirt@acme.example.com"}\n```\n',
            id="a block before a Compliance block",
        ),
        pytest.param(
            '## Compliance\n\n```json\n{"security_contact": "psirt@acme.example.com"}\n```\n\n'
            "## Vulnerability Disclosure\n\n" + _CONTACT_BLOCK,
            id="a block after a Compliance block",
        ),
    ],
)
def test_a_vulnerability_disclosure_block_keeps_its_place_among_the_answers(tmp_path, text):
    result = _run(tmp_path, _ROUND_TRIP, text=text)

    assert parse_markdown_string(result["markdown"]) == parse_markdown_string(text)
    assert result["again"] == result["markdown"]


_LINE_SEPARATOR = chr(0x2028)
_PARAGRAPH_SEPARATOR = chr(0x2029)


def test_a_line_separator_stays_inside_its_line_as_in_tf_generate(tmp_path):
    """md_parser splits a template at newlines only, so U+2028 and U+2029 end no line."""
    text = (
        "## Product Identity\n\n"
        f"- **Vendor:** Acme{_LINE_SEPARATOR}Corp\n"
        f"- Product Name: Edge{_PARAGRAPH_SEPARATOR}Gateway\n\n"
        f"## Notes{_LINE_SEPARATOR}Draft\n\n- **Version:** 9.9\n"
    )

    state = _imported(tmp_path, text)

    identity = state["values"]["Product Identity"]
    assert [identity[label] for label in ("Vendor", "Product Name", "Version")] == [
        f"Acme{_LINE_SEPARATOR}Corp",
        f"Edge{_PARAGRAPH_SEPARATOR}Gateway",
        "",
    ]
    # The export writes each separator in an answer as a space
    spaced = text.replace(_LINE_SEPARATOR, " ").replace(_PARAGRAPH_SEPARATOR, " ")
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(spaced)


def test_disclosures_come_back_under_their_question(tmp_path):
    text = (
        "## Connectivity\n\n- **Allows Unrestricted Outbound:** Yes\n\n"
        "## Disclosures\n\n"
        "- **Allows Unrestricted Outbound:** Cloud sync needs it | Egress proxy allowlist\n"
    )

    state = _imported(tmp_path, text)

    assert state["disclosures"] == {
        "Connectivity:Allows Unrestricted Outbound": {
            "reason": "Cloud sync needs it",
            "mitigation": "Egress proxy allowlist",
            "listed": True,
        }
    }
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


def test_json_disclosures_come_back_under_their_question(tmp_path):
    template = {
        "security_profiles": {"connectivity": {"allows_unrestricted_outbound": True}},
        "disclosures": [
            {
                "field": "allows_unrestricted_outbound",
                "reason": "Cloud sync needs it",
                "mitigation": "Egress proxy allowlist",
            },
            {"field": "model_year", "reason": "Not a security field", "mitigation": None},
        ],
    }
    script = """
    applyImportedData(parseJsonTemplate(INPUT.json));
    var RESULT = { disclosures: disclosuresByHeading(), json: generateJSON() };
    """

    result = _run(tmp_path, script, json=json.dumps(template))

    assert result["disclosures"] == {
        "Connectivity:Allows Unrestricted Outbound": {
            "reason": "Cloud sync needs it",
            "mitigation": "Egress proxy allowlist",
            "listed": True,
        }
    }
    assert result["json"]["disclosures"] == template["disclosures"]


def _disclosed(reading: dict) -> dict:
    """The reason and mitigation tf-generate applies to each field, as apply_disclosures_to_results reads them."""
    return {
        d["field"]: (d.get("reason"), d.get("mitigation"))
        for d in template_items(reading, "disclosures")
        if isinstance(d.get("field"), str)
    }


def test_a_disclosure_without_text_stays(tmp_path):
    """tf-generate marks the failure disclosed even when the line gives no reason."""
    text = (
        "## Security\n\n- **Default Credentials:** Yes\n\n"
        "## Disclosures\n\n- **Default Credentials:**\n- **Model Year:**\n"
    )

    state = _imported(tmp_path, text)

    assert state["disclosures"] == {
        "Security:Default Credentials": {"reason": "", "mitigation": "", "listed": True}
    }
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


def test_an_emptied_disclosure_drops_out(tmp_path):
    """Once the vendor edits a listed disclosure, its text decides whether it stays."""
    script = """
    var key = Object.keys(state.disclosures)[0];
    setDisclosureText(key, "reason", "Needed for setup");
    var typed = collectDisclosures();
    setDisclosureText(key, "reason", "");
    var RESULT = { typed: typed, emptied: collectDisclosures() };
    """
    text = "## Security\n\n- **Default Credentials:** Yes\n\n## Disclosures\n\n- **Default Credentials:**\n"

    state = _imported(tmp_path, text, script)

    assert state["typed"] == [
        {"field": "Default Credentials", "reason": "Needed for setup", "mitigation": ""}
    ]
    assert state["emptied"] == []


def test_a_mitigation_keeps_its_bars(tmp_path):
    """md_parser splits a disclosure at its first "|", so a mitigation may hold more."""
    # The export lists the disclosures for wizard questions first
    text = (
        "## Disclosures\n\n"
        "- **Default Credentials:**  | Forced change | audit log\n"
        "- **Model Year:** Not a security field | Signed builds | SBOM per release\n"
    )

    state = _imported(tmp_path, text)

    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


def test_a_json_list_under_disclosures_comes_back(tmp_path):
    """tf-convert writes the list as a JSON block when disclosure lines cannot hold it."""
    listed = [
        {
            "field": "default_credentials",
            "reason": "Factory reset only",
            "mitigation": "Forced change at first login",
        },
        {"field": "model_year", "reason": "Not a security field", "mitigation": None},
    ]
    text = (
        "## Security\n\n- **Default Credentials:** Yes\n\n"
        "## Disclosures\n\n```json\n" + json.dumps(listed, indent=2) + "\n```\n"
    )

    state = _imported(tmp_path, text)

    assert state["disclosures"] == {
        "Security:Default Credentials": {
            "reason": "Factory reset only",
            "mitigation": "Forced change at first login",
            "listed": True,
        }
    }
    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(text)


_LISTED = (
    "```json\n"
    + json.dumps([{"field": "model_year", "reason": "Kept", "mitigation": None}])
    + "\n```\n"
)


@pytest.mark.parametrize(
    ("disclosures", "expected"),
    [
        pytest.param(_LISTED, {"model_year": ("Kept", None)}, id="a list"),
        pytest.param(
            _LISTED + "\n- **Debug Port:** Lab use | Fused off\n",
            {"debug_port": ("Lab use", "Fused off")},
            id="a disclosure line after the list replaces it",
        ),
        pytest.param(
            "- **Debug Port:** Lab use | Fused off\n\n## Disclosures\n\n" + _LISTED,
            {"debug_port": ("Lab use", "Fused off")},
            id="a disclosure line before the list replaces it",
        ),
        pytest.param(
            _LISTED + "\n- note: see the PSIRT page\n",
            {},
            id="a plain key-value line turns the list into an object",
        ),
        pytest.param(
            _LISTED + f"\n- note: see the PSIRT{chr(0x2028)}page\n",
            {},
            id="a plain key-value line with a line separator turns the list into an object",
        ),
        pytest.param(
            "- note: see the PSIRT page\n\n## Disclosures\n\n" + _LISTED,
            {"model_year": ("Kept", None)},
            id="a list after a plain key-value section",
        ),
        pytest.param(_LISTED + "\n```json\n{}\n```\n", {}, id="a later object replaces the list"),
        pytest.param(
            '```json\n[{"field": "model_year",]\n```\n', {}, id="a block that fails to parse"
        ),
        pytest.param(
            '```json\n[{"field": "model_year", "reason": "Kept"}]\n```\n\n```json\n[}\n```\n',
            {"model_year": ("Kept", None)},
            id="a block that fails to parse keeps the list before it",
        ),
    ],
)
def test_a_json_block_under_disclosures_counts_as_tf_generate_reads_it(
    tmp_path, disclosures, expected
):
    text = "## Product Identity\n\n- **Vendor:** Acme\n\n## Disclosures\n\n" + disclosures
    assert _disclosed(parse_markdown_string(text)) == expected

    state = _imported(tmp_path, text)

    assert _disclosed(parse_markdown_string(state["markdown"])) == expected


# Parts of a template that no wizard step shows
_EXTRAS = (
    "## Product Identity\n\n- **Vendor:** Acme\n- **Model Year:** 2026\n\n"
    "## Wireless Capabilities\n\n"
    "| Technology | Enabled | Antenna |\n|---|---|---|\n| wifi_5ghz | Yes | internal |\n\n"
    "## DHCP Options\n\n```json\n" + json.dumps({"option_43_vendor_info": "acme"}) + "\n```\n\n"
    "## BOM References\n\n- **SBOM:** boms/sbom.json\n\n"
    "## Disclosures\n\n- **Model Year:** Not a security field | None\n\n"
    "## Support\n\nWrite to help@acme.example.com.\n"
)


def test_the_markdown_export_keeps_what_no_step_shows(tmp_path):
    state = _imported(tmp_path, _EXTRAS)

    assert parse_markdown_string(state["markdown"]) == parse_markdown_string(_EXTRAS)


def test_the_json_export_names_what_it_leaves_out(tmp_path):
    result = _run(
        tmp_path,
        "importMarkdown(INPUT.text); var RESULT = { note: jsonExportNote() };",
        text=_EXTRAS,
    )

    assert result["note"] == (
        "The JSON export leaves out Model Year in Product Identity, the Antenna column in "
        "Wireless Capabilities, a JSON block in DHCP Options, the BOM References section and "
        "the Support section, which no wizard step shows. The Markdown template and the "
        "bundle keep them."
    )


def test_the_json_export_names_the_vulnerability_disclosure_blocks(tmp_path):
    result = _run(
        tmp_path,
        "importMarkdown(INPUT.text); var RESULT = { note: jsonExportNote() };",
        text=_BLOCKS_AROUND_ANSWERS,
    )

    assert result["note"] == (
        "The JSON export leaves out 2 JSON blocks in Vulnerability Disclosure, which no wizard "
        "step shows. The Markdown template and the bundle keep them."
    )


def test_the_json_export_note_is_empty_without_such_parts(tmp_path):
    result = _run(
        tmp_path,
        "importMarkdown(INPUT.text); var RESULT = { note: jsonExportNote() };",
        text="## Product Identity\n\n- **Vendor:** Acme\n",
    )

    assert result["note"] == ""


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(_EXTRAS, id="extras"),
        pytest.param(_ROW_BLOCK, id="rows in a JSON block"),
        pytest.param(
            "## Security\n\n| Cipher | Strength |\n|---|---|\n| AES-256-GCM | strong |\n",
            id="a table in a section of answers",
        ),
        pytest.param(_BLOCKS_AROUND_ANSWERS, id="Vulnerability Disclosure blocks"),
    ],
)
def test_a_saved_session_keeps_what_no_step_shows(tmp_path, text):
    script = """
    importMarkdown(INPUT.text);
    var before = generateMarkdown();
    saveProgress();
    state = freshState();
    resumeProgress();
    var RESULT = { before: before, after: generateMarkdown() };
    """

    result = _run(tmp_path, script, text=text)

    assert result["after"] == result["before"]
    assert parse_markdown_string(result["after"]) == parse_markdown_string(text)


def test_an_import_starts_a_new_session(tmp_path):
    script = """
    selectProductType("iot");
    state.values[0] = { Vendor: "Old Corp", Version: "9.9" };
    state.bomFiles = { SBOM: { name: "old-sbom.json" } };
    state.prefillSources = { "product_identity|Vendor": { certName: "SOC 2" } };
    importMarkdown(INPUT.text);
    var RESULT = {
        identity: byHeading(state.values)["Product Identity"],
        bomFiles: state.bomFiles,
        prefill: state.prefillSources,
    };
    """

    result = _run(tmp_path, script, text="## Product Identity\n\n- **Product Name:** Box\n")

    assert result == {
        "identity": {"Vendor": "", "Product Name": "Box", "Version": "", "CPE": "", "SWID": ""},
        "bomFiles": {},
        "prefill": {},
    }


def test_start_over_leaves_a_session_that_builds(tmp_path):
    script = """
    selectProductType("iot");
    clearSavedProgress();
    selectProductType("iot");
    skipCertPrefill();
    var RESULT = { prefill: state.prefillSources };
    """

    assert _run(tmp_path, script) == {"prefill": {}}


# Picks the certifications in INPUT.certs on the certification step. A badge
# names the certification beside an answer.
_PICK_CERTIFICATIONS = """
getSelectedCerts = function () { return INPUT.certs; };
applyCertPrefillAndContinue();
var RESULT = { values: byHeading(state.values), badges: Object.keys(state.prefillSources).sort() };
"""


def test_a_certification_answers_the_toggles_a_new_session_left_at_their_defaults(tmp_path):
    script = 'selectProductType("iot");\n' + _PICK_CERTIFICATIONS

    result = _run(tmp_path, script, certs=["SOC 2 Type II", "IEC 62443-4-2 SL3"])

    values = result["values"]
    assert values["Governance"]["SDLC Attestation"] == "Yes"
    assert values["Governance"]["Background Checks"] == "Yes"
    assert values["Compliance"]["ISO 29147 Compliant"] == "Yes"
    assert values["Security"]["MFA Supported"] == "Yes"
    assert result["badges"] == [
        "security_profiles.compliance|ISO 29147 Compliant",
        "security_profiles.security|Authentication Required",
        "security_profiles.security|Default Credentials",
        "security_profiles.security|MFA Supported",
        "security_profiles.security|TLS Enforced",
        "vendor_governance|Background Checks",
        "vendor_governance|SDLC Attestation",
    ]


def test_a_certification_keeps_an_imported_answer(tmp_path):
    script = "importMarkdown(INPUT.text);\n" + _PICK_CERTIFICATIONS
    text = "## Governance\n\n- **SDLC Attestation:** No\n"

    result = _run(tmp_path, script, text=text, certs=["SOC 2 Type II"])

    assert result["values"]["Governance"]["SDLC Attestation"] == "No"
    assert result["values"]["Governance"]["Background Checks"] == "Yes"  # The import left it open
    assert result["badges"] == [
        "security_profiles.compliance|ISO 29147 Compliant",
        "vendor_governance|Background Checks",
    ]


def test_a_certification_keeps_a_toggle_the_vendor_set_to_its_default(tmp_path):
    script = (
        """
    selectProductType("iot");
    // The Security step's MFA Supported toggle, off by default
    var security = state.sections.findIndex(function (s) { return s.heading === "Security"; });
    var toggle = {
        id: "mfa-supported", checked: false, listeners: {},
        getAttribute: function (name) {
            return { "data-section": String(security), "data-field": "MFA Supported" }[name];
        },
        addEventListener: function (type, listener) { this.listeners[type] = listener; },
    };
    var page = document;
    document = Object.create(page, { querySelectorAll: { value: function (selector) {
        return selector === 'input[data-is-bool="true"]' ? [toggle] : [];
    } } });
    wireInputEvents();
    document = page;
    // The vendor switches it on and off again
    toggle.checked = true;
    toggle.listeners.change.call(toggle);
    toggle.checked = false;
    toggle.listeners.change.call(toggle);
    """
        + _PICK_CERTIFICATIONS
    )

    result = _run(tmp_path, script, certs=["IEC 62443-4-2 SL3"])

    assert result["values"]["Security"]["MFA Supported"] == "No"
    assert "security_profiles.security|MFA Supported" not in result["badges"]


def test_a_saved_session_lets_a_certification_answer_its_defaults(tmp_path):
    script = (
        """
    selectProductType("iot");
    saveProgress();
    state = freshState();
    resumeProgress();
    """
        + _PICK_CERTIFICATIONS
    )

    result = _run(tmp_path, script, certs=["SOC 2 Type II"])

    assert result["values"]["Governance"]["SDLC Attestation"] == "Yes"


@pytest.mark.parametrize(
    ("answers", "notes", "expected"),
    [
        (3, [], "Imported acme.md: 3 answers."),
        (1, [], "Imported acme.md: 1 answer."),
        (
            2,
            ["Moved security_contact into Compliance."],
            "Imported acme.md: 2 answers. Moved security_contact into Compliance.",
        ),
    ],
)
def test_the_import_status_counts_answers(tmp_path, answers, notes, expected):
    script = "var RESULT = importStatusText('acme.md', INPUT.answers, INPUT.notes);"

    assert _run(tmp_path, script, answers=answers, notes=notes) == expected


def test_the_import_counts_answers_not_lines(tmp_path):
    text = (
        "## Product Identity\n\n- **Vendor:** Acme\n- **Version:** TODO\n- **CPE:**\n\n"
        "## Network Rules\n\n| Direction | Port | Protocol |\n|---|---|---|\n| inbound | 443 | |\n"
    )

    assert _imported(tmp_path, text)["summary"] == {"answers": 3}
