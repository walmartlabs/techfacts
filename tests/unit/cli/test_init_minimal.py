# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for tf-init --minimal template generation."""

import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.init import (
    _build_blank_minimal_markdown,
    _build_blank_minimal_template,
    _build_minimal_from_archetype,
    _build_minimal_markdown_from_archetype,
    _count_fields,
    _count_markdown_fields,
    main,
)
from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.product_archetypes import ARCHETYPES, ProductArchetype
from techfacts.models.artifact import is_any_address
from techfacts.validation.file_loaders import template_profiles

_REPO = Path(__file__).resolve().parents[3]
# An archetype without network rules gets the fallback rows
_NO_RULES = ProductArchetype(
    name="No rules", description="", typical_vendors=[], default_template={}
)


class TestBlankMinimalTemplate:
    """Tests for the blank minimal template structure."""

    def test_has_required_sections(self):
        """Minimal template must have identity, governance, disclosure, connectivity."""
        template = _build_blank_minimal_template()
        assert "product_identity" in template
        assert "vendor_governance" in template
        assert "security_profiles" in template
        assert "lifecycle" in template["security_profiles"]
        compliance = template["security_profiles"]["compliance"]
        assert set(compliance) == {"security_contact", "vulnerability_disclosure_policy_url"}
        assert "vulnerability_disclosure" not in template

    def test_product_identity_fields(self):
        """Product identity has exactly 3 fields: vendor, product_name, version."""
        template = _build_blank_minimal_template()
        identity = template["product_identity"]
        assert set(identity.keys()) == {"vendor", "product_name", "version"}

    def test_governance_minimal(self):
        """Governance has only certifications and sdlc_attestation."""
        template = _build_blank_minimal_template()
        gov = template["vendor_governance"]
        assert "certifications" in gov
        assert "sdlc_attestation" in gov
        assert len(gov) == 2

    def test_network_rules_present(self):
        """Template includes at least one inbound and one outbound rule."""
        template = _build_blank_minimal_template()
        rules = template["security_profiles"]["connectivity"]["network_requirements"]
        directions = [r["direction"] for r in rules]
        assert "inbound" in directions
        assert "outbound" in directions

    def test_bom_references_included(self):
        """Template names the SBOM path and no format: tf-generate detects it."""
        template = _build_blank_minimal_template()
        bom_refs = template["security_profiles"]["lifecycle"]["bom_references"]
        assert bom_refs == {"sbom": {"path": "./bom/product-sbom.json"}}

    def test_field_count_under_25(self):
        """Minimal template should have fewer than 25 editable fields."""
        template = _build_blank_minimal_template()
        count = _count_fields(template)
        assert count < 25, f"Minimal template has {count} fields, expected < 25"

    def test_metadata_present(self):
        """Template includes _metadata with tier and time estimate."""
        template = _build_blank_minimal_template()
        meta = template["_metadata"]
        assert "tier" in meta
        assert "estimated_time" in meta
        assert "5 minutes" in meta["estimated_time"]


class TestArchetypeMinimalTemplate:
    """Tests for archetype-based minimal templates."""

    def test_all_archetypes_produce_valid_templates(self):
        """Every registered archetype produces a template with required sections."""
        for archetype_id, archetype in ARCHETYPES.items():
            template = _build_minimal_from_archetype(archetype)
            assert "product_identity" in template, f"{archetype_id} missing identity"
            assert "vendor_governance" in template, f"{archetype_id} missing governance"
            assert "security_profiles" in template, f"{archetype_id} missing profiles"

    def test_plc_archetype_has_industrial_protocols(self):
        """PLC archetype includes industrial protocols (Modbus, OPC UA)."""
        archetype = ARCHETYPES["plc"]
        template = _build_minimal_from_archetype(archetype)
        connectivity = template["security_profiles"]["connectivity"]
        assert "industrial_protocols" in connectivity
        protocol_names = [p["protocol"] for p in connectivity["industrial_protocols"]]
        assert any("Modbus" in p for p in protocol_names)
        assert any("OPC UA" in p for p in protocol_names)

    def test_archetype_prefills_certifications(self):
        """Archetype templates inherit governance certifications."""
        archetype = ARCHETYPES["medical_device"]
        template = _build_minimal_from_archetype(archetype)
        certs = template["vendor_governance"]["certifications"]
        assert len(certs) > 0
        assert any("ISO 13485" in c for c in certs)

    def test_archetype_keeps_todo_identity(self):
        """Identity fields remain TODO even with archetype (vendor must fill them)."""
        archetype = ARCHETYPES["iot_gateway"]
        template = _build_minimal_from_archetype(archetype)
        assert "TODO" in template["product_identity"]["vendor"]
        assert "TODO" in template["product_identity"]["product_name"]

    def test_archetype_metadata_includes_name(self):
        """Archetype metadata includes the archetype name."""
        archetype = ARCHETYPES["cloud_service"]
        template = _build_minimal_from_archetype(archetype)
        assert archetype.name in template["_metadata"]["archetype"]

    def test_cloud_archetype_no_industrial_protocols(self):
        """Cloud archetype should not include industrial protocols."""
        archetype = ARCHETYPES["cloud_service"]
        template = _build_minimal_from_archetype(archetype)
        connectivity = template["security_profiles"]["connectivity"]
        assert "industrial_protocols" not in connectivity


@pytest.mark.parametrize(
    "build",
    [_build_blank_minimal_template, lambda: _build_minimal_from_archetype(ARCHETYPES["plc"])],
    ids=["blank", "archetype"],
)
def test_lifecycle_sits_with_the_other_profiles(build):
    """The artifact and the checkers read no top-level profile next to security_profiles.

    A top-level lifecycle there kept only its bom_references, which the BOM
    loader still finds; an update_mechanism added beside them was lost.
    """
    template = build()
    assert "lifecycle" not in template
    lifecycle = template_profiles(template)["lifecycle"]
    assert lifecycle["bom_references"]["sbom"]["path"] == "./bom/product-sbom.json"


class TestFieldCount:
    """tf-init counts each field its template asks for once, as the docs count them.

    The blank starter asks for 8 labeled fields and the 7 columns of the
    network rules table: 15 fields, however many rules a vendor lists.
    """

    def test_the_blank_template_asks_for_15_fields_in_either_format(self):
        assert _count_markdown_fields(_build_blank_minimal_markdown()) == 15
        assert _count_fields(_build_blank_minimal_template()) == 15

    def test_another_network_rule_adds_no_field(self):
        template = _build_blank_minimal_template()
        rules = template["security_profiles"]["connectivity"]["network_requirements"]
        rules.append(dict(rules[0]))
        rows = "| outbound | 53 | UDP | dns.example.com | DNS lookups | none | DNS_LOOKUP |"
        markdown = _build_blank_minimal_markdown().replace(
            "| TIME_SYNC |", f"| TIME_SYNC |\n{rows}"
        )

        assert _count_fields(template) == 15
        assert _count_markdown_fields(markdown) == 15

    def test_the_json_template_asks_what_the_markdown_template_asks(self):
        """The Markdown starter has no Network Required line: the JSON starter has no key for it."""
        connectivity = _build_blank_minimal_template()["security_profiles"]["connectivity"]
        assert set(connectivity) == {"network_requirements"}

    @pytest.mark.parametrize("fmt", ["md", "json"])
    def test_the_summary_reports_the_count(self, tmp_path, monkeypatch, fmt):
        monkeypatch.chdir(tmp_path)

        result = CliRunner().invoke(main, ["--minimal", "--format", fmt])

        assert result.exit_code == 0, result.output
        assert "Fields: 15 (Tier 1 only)" in result.output

    def test_the_help_and_the_docs_state_the_count(self):
        count = _count_fields(_build_blank_minimal_template())
        minimal = next(option for option in main.params if option.name == "minimal")
        pages = [_REPO / "README.md", _REPO / "SKILL.md", _REPO / "techfacts-template.md"]
        pages += [*sorted((_REPO / "docs").glob("*.md")), *sorted((_REPO / "docs").glob("*.html"))]
        claims = {
            "tf-init --help": re.findall(r"(\d+)-field", f"{main.help} {minimal.help}"),
        }
        for page in pages:
            for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
                if "--minimal" in line:
                    claims[f"{page.name}:{number}"] = re.findall(r"(\d+)[- ]fields?\b", line)

        assert claims["tf-init --help"] == [str(count)] * 2
        assert {where: found for where, found in claims.items() if set(found) - {str(count)}} == {}


def test_committed_minimal_template_is_what_tf_init_writes():
    """techfacts-minimal-template.json is the tf-init --minimal --format json output."""
    committed = Path(__file__).resolve().parents[3] / "techfacts-minimal-template.json"
    assert json.loads(committed.read_text(encoding="utf-8")) == _build_blank_minimal_template()


class TestMinimalCLI:
    """Tests for the --minimal CLI flag via Click test runner."""

    @pytest.fixture(autouse=True)
    def _workspace(self, tmp_path, monkeypatch):
        """tf-init --minimal sets up a workspace in the current folder: keep it in tmp_path."""
        monkeypatch.chdir(tmp_path)

    def test_minimal_default_creates_markdown(self, tmp_path):
        """tf-init --minimal creates a Markdown file by default."""
        output = tmp_path / "test-template.md"
        runner = CliRunner()
        result = runner.invoke(main, ["--minimal", "-o", str(output)])
        assert result.exit_code == 0
        assert output.exists()
        content = output.read_text()
        assert "## Product Identity" in content
        assert "## Network Rules" in content

    def test_minimal_markdown_parses(self, tmp_path):
        """Default Markdown output is parseable by the md_parser."""
        output = tmp_path / "test-template.md"
        runner = CliRunner()
        result = runner.invoke(main, ["--minimal", "-o", str(output)])
        assert result.exit_code == 0
        data = parse_markdown_string(output.read_text())
        # Every identity field holds a TODO hint, so nothing is answered yet
        assert "product_identity" not in data
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        assert len(rules) >= 2

    def test_minimal_json_backward_compat(self, tmp_path):
        """tf-init --minimal --format json creates a JSON file."""
        output = tmp_path / "test-template.json"
        runner = CliRunner()
        result = runner.invoke(main, ["--minimal", "--format", "json", "-o", str(output)])
        assert result.exit_code == 0
        assert output.exists()
        data = json.loads(output.read_text())
        assert "product_identity" in data

    def test_minimal_with_archetype_markdown(self, tmp_path):
        """tf-init --minimal --archetype iot_gateway creates Markdown."""
        output = tmp_path / "iot-template.md"
        runner = CliRunner()
        result = runner.invoke(main, ["--minimal", "--archetype", "iot_gateway", "-o", str(output)])
        assert result.exit_code == 0
        data = parse_markdown_string(output.read_text())
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        assert len(rules) >= 3

    def test_minimal_with_archetype_json(self, tmp_path):
        """tf-init --minimal --archetype iot_gateway --format json creates JSON."""
        output = tmp_path / "iot-template.json"
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["--minimal", "--archetype", "iot_gateway", "--format", "json", "-o", str(output)],
        )
        assert result.exit_code == 0
        data = json.loads(output.read_text())
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        assert len(rules) >= 3

    def test_minimal_output_is_valid_json(self, tmp_path):
        """JSON output file is valid JSON that can be round-tripped."""
        output = tmp_path / "template.json"
        runner = CliRunner()
        runner.invoke(main, ["--minimal", "--format", "json", "-o", str(output)])
        data = json.loads(output.read_text())
        rewritten = json.dumps(data, indent=2)
        assert json.loads(rewritten) == data

    def test_minimal_points_to_the_command_that_writes_every_section(self, tmp_path):
        """Plain tf-init writes no vendor template; tf-init --type full writes every section."""
        output = tmp_path / "template.md"

        result = CliRunner().invoke(main, ["--minimal", "-o", str(output)])

        assert result.exit_code == 0, result.output
        assert "tf-init --type full" in result.output
        assert "without --minimal" not in result.output


_KEYS = Path(".techfacts") / "keys"


class TestMinimalWorkspace:
    """tf-init --minimal sets up the workspace plain tf-init does, then writes the template."""

    @pytest.fixture(autouse=True)
    def _workspace(self, tmp_path, monkeypatch):
        """Run in tmp_path, so a tf-init that ignores --path writes nothing into the repository."""
        monkeypatch.chdir(tmp_path)

    def test_minimal_creates_the_signing_keys_and_the_bom_folder(self, tmp_path):
        result = CliRunner().invoke(main, ["--minimal"])  # No input: no RSA-4096 key

        assert result.exit_code == 0, result.output
        expected = [
            "techfacts-template.md",
            "bom/README.md",
            ".techfacts/keys/ed25519-private.pem",
            ".techfacts/keys/ed25519-public.pem",
            ".techfacts/.gitignore",
        ]
        assert [name for name in expected if not (tmp_path / name).is_file()] == []
        assert not (tmp_path / _KEYS / "rsa4096-private.pem").exists()

    def test_minimal_writes_the_template_in_place_of_the_example_artifacts(self, tmp_path):
        result = CliRunner().invoke(main, ["--minimal"])

        assert result.exit_code == 0, result.output
        assert not (tmp_path / ".techfacts" / "templates").exists()

    def test_minimal_sets_up_the_folder_path_names(self, tmp_path, monkeypatch):
        elsewhere, project = tmp_path / "elsewhere", tmp_path / "project"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)

        result = CliRunner().invoke(main, ["--minimal", "--path", str(project)])

        assert result.exit_code == 0, result.output
        assert (project / "techfacts-template.md").is_file()
        assert (project / "bom").is_dir()
        assert (project / _KEYS / "ed25519-private.pem").is_file()
        assert list(elsewhere.iterdir()) == []

    def test_minimal_without_keys_still_creates_the_bom_folder(self, tmp_path):
        result = CliRunner().invoke(main, ["--minimal", "--no-generate-keys"])

        assert result.exit_code == 0, result.output
        assert (tmp_path / "techfacts-template.md").is_file()
        assert (tmp_path / "bom" / "README.md").is_file()
        assert list((tmp_path / _KEYS).glob("*.pem")) == []

    def test_minimal_keeps_the_key_tf_init_created(self, tmp_path):
        """Earlier docs said to run tf-init, then tf-init --minimal: the key must survive."""
        first = CliRunner().invoke(main, [], input="n\n")
        assert first.exit_code == 0, first.output
        key = tmp_path / _KEYS / "ed25519-private.pem"
        before = key.read_bytes()

        result = CliRunner().invoke(main, ["--minimal"])

        assert result.exit_code == 0, result.output
        assert key.read_bytes() == before
        assert (tmp_path / "techfacts-template.md").is_file()


# A template the vendor has started to fill in
_ANSWERED = "# TechFacts Vendor Template\n\n## Product Identity\n\n- **Vendor:** Example Vendor\n"


class TestTemplateAlreadyThere:
    """tf-init keeps a template at its output path, as it keeps every file it finds."""

    @pytest.fixture(autouse=True)
    def _workspace(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)

    @pytest.mark.parametrize(
        ("arguments", "name"),
        [
            (["--minimal"], "techfacts-template.md"),
            (["--minimal", "--format", "json"], "techfacts-template.json"),
            (["--minimal", "--archetype", "plc", "-o", "plc.md"], "plc.md"),
            (["--type", "iot"], "techfacts-template-iot.md"),
            (["--type", "saas", "-o", "saas.md"], "saas.md"),
        ],
    )
    def test_the_vendor_answers_survive_a_second_run(self, tmp_path, arguments, name):
        template = tmp_path / name
        template.write_text(_ANSWERED, encoding="utf-8")

        result = CliRunner().invoke(main, arguments)

        assert result.exit_code == 0, result.output
        assert template.read_text(encoding="utf-8") == _ANSWERED
        assert f"Exists: {name}" in result.output
        assert "--output" in result.output  # How to write a new template instead
        for claim in (f"Wrote: {name}", f"Created: {name}", "template created"):
            assert claim not in result.output

    def test_a_second_minimal_run_still_sets_up_the_workspace(self, tmp_path):
        """A template from an earlier release, which wrote no keys, gets its keys and bom/."""
        (tmp_path / "techfacts-template.md").write_text(_ANSWERED, encoding="utf-8")

        result = CliRunner().invoke(main, ["--minimal"])

        assert result.exit_code == 0, result.output
        assert (tmp_path / _KEYS / "ed25519-private.pem").is_file()
        assert (tmp_path / "bom" / "README.md").is_file()
        assert "Fields:" not in result.output  # tf-init did not write the template it kept

    @pytest.mark.parametrize(
        "arguments", [["--minimal"], ["--type", "iot"]], ids=["minimal", "type"]
    )
    def test_a_folder_at_the_output_path_stops_tf_init(self, tmp_path, arguments):
        (tmp_path / "template").mkdir()

        result = CliRunner().invoke(main, [*arguments, "-o", "template"])

        assert result.exit_code == 1
        assert "template is a folder" in result.output
        assert "Traceback" not in result.output
        assert list((tmp_path / "template").iterdir()) == []


class TestMarkdownMinimalTemplates:
    """Tests for Markdown minimal template builders."""

    def test_blank_markdown_has_all_sections(self):
        """Blank Markdown template has identity, governance, disclosure, rules, lifecycle."""
        md = _build_blank_minimal_markdown()
        for heading in ("Product Identity", "Governance", "Vulnerability Disclosure", "Lifecycle"):
            assert f"## {heading}" in md
        data = parse_markdown_string(md)
        # TODO hints are not answers: identity and contact stay out until filled in
        assert "product_identity" not in data
        assert data["vendor_governance"] == {"sdlc_attestation": False}
        assert "compliance" not in data["security_profiles"]

    def test_blank_markdown_has_network_rules(self):
        """Blank Markdown template includes inbound and outbound rules."""
        md = _build_blank_minimal_markdown()
        data = parse_markdown_string(md)
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        directions = [r["direction"] for r in rules]
        assert "inbound" in directions
        assert "outbound" in directions

    def test_blank_markdown_has_bom_reference(self):
        """Blank Markdown template includes SBOM reference."""
        md = _build_blank_minimal_markdown()
        data = parse_markdown_string(md)
        boms = data["security_profiles"]["lifecycle"]["bom_references"]
        assert "sbom" in boms

    def test_archetype_markdown_has_industrial_protocols(self):
        """PLC archetype Markdown includes industrial protocols table."""
        archetype = ARCHETYPES["plc"]
        md = _build_minimal_markdown_from_archetype(archetype)
        data = parse_markdown_string(md)
        conn = data["security_profiles"]["connectivity"]
        assert "industrial_protocols" in conn
        names = [p["protocol"] for p in conn["industrial_protocols"]]
        assert any("Modbus" in p for p in names)

    def test_archetype_markdown_keeps_todo_identity(self):
        """Archetype Markdown raw text has TODO placeholders in identity fields."""
        archetype = ARCHETYPES["iot_gateway"]
        md = _build_minimal_markdown_from_archetype(archetype)
        assert "TODO" in md
        # A TODO hint is not an answer, so the identity stays unfilled
        data = parse_markdown_string(md)
        assert "product_identity" not in data

    def test_cloud_archetype_markdown_no_protocols(self):
        """Cloud archetype Markdown should not include industrial protocols."""
        archetype = ARCHETYPES["cloud_service"]
        md = _build_minimal_markdown_from_archetype(archetype)
        assert "## Industrial Protocols" not in md


_MARKDOWN_STARTERS = {
    "blank": _build_blank_minimal_markdown,
    "examples/templates/minimal-template.md": lambda: (
        _REPO / "examples" / "templates" / "minimal-template.md"
    ).read_text(encoding="utf-8"),
    "archetype without rules": lambda: _build_minimal_markdown_from_archetype(_NO_RULES),
    **{
        f"archetype {key}": lambda archetype=archetype: _build_minimal_markdown_from_archetype(
            archetype
        )
        for key, archetype in ARCHETYPES.items()
    },
}
_JSON_STARTERS = {
    "blank": _build_blank_minimal_template,
    "archetype without rules": lambda: _build_minimal_from_archetype(_NO_RULES),
    **{
        f"archetype {key}": lambda archetype=archetype: _build_minimal_from_archetype(archetype)
        for key, archetype in ARCHETYPES.items()
    },
}


def _markdown_inbound_sources(markdown: str) -> list[str]:
    """The Endpoint cell of each inbound row of the Network Rules table."""
    rows = [
        [cell.strip() for cell in line.strip().strip("|").split("|")]
        for line in markdown.splitlines()
        if line.lstrip().startswith("|")
    ]
    endpoint = next(row for row in rows if row[0] == "Direction").index("Endpoint")
    return [row[endpoint] for row in rows if row[0] == "inbound"]


def _json_inbound_sources(template: dict) -> list:
    """The remote_endpoint of each inbound rule; a rule without one accepts any address."""
    rules = template_profiles(template)["connectivity"]["network_requirements"]
    return [rule.get("remote_endpoint", "*") for rule in rules if rule["direction"] == "inbound"]


@pytest.mark.parametrize("name", sorted(_MARKDOWN_STARTERS))
def test_no_markdown_starter_template_opens_an_inbound_port_to_any_address(name):
    """TF-NET-002 fails an any-source management port: a starter must not ship one."""
    sources = _markdown_inbound_sources(_MARKDOWN_STARTERS[name]())

    assert sources
    assert [s for s in sources if is_any_address(s)] == []


@pytest.mark.parametrize("name", sorted(_JSON_STARTERS))
def test_no_json_starter_template_opens_an_inbound_port_to_any_address(name):
    sources = _json_inbound_sources(_JSON_STARTERS[name]())

    assert sources
    assert [s for s in sources if is_any_address(s)] == []


@pytest.mark.parametrize(
    "sources",
    [
        _markdown_inbound_sources(_build_blank_minimal_markdown()),
        _json_inbound_sources(_build_blank_minimal_template()),
    ],
    ids=["markdown", "json"],
)
def test_the_blank_template_asks_which_addresses_connect(sources):
    """The blank template cannot know the vendor's addresses: it holds a TODO hint."""
    assert sources and all(s.startswith("TODO") for s in sources)
