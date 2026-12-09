# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for tf-init --minimal template generation."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.init import (
    _build_blank_minimal_markdown,
    _build_blank_minimal_template,
    _build_minimal_from_archetype,
    _build_minimal_markdown_from_archetype,
    _count_fields,
    main,
)
from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.product_archetypes import ARCHETYPES
from techfacts.validation.file_loaders import template_profiles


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


def test_committed_minimal_template_is_what_tf_init_writes():
    """techfacts-minimal-template.json is the tf-init --minimal --format json output."""
    committed = Path(__file__).resolve().parents[3] / "techfacts-minimal-template.json"
    assert json.loads(committed.read_text(encoding="utf-8")) == _build_blank_minimal_template()


class TestMinimalCLI:
    """Tests for the --minimal CLI flag via Click test runner."""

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
