# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for tf-init --type product-type template generation."""

from techfacts.cli.init import _build_typed_markdown
from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.template_sections import ProductType


class TestBuildTypedMarkdown:
    """Tests for _build_typed_markdown() template generation."""

    def test_saas_excludes_physical(self):
        """SaaS template should not contain Physical section."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "## Physical" not in md

    def test_saas_excludes_wireless(self):
        """SaaS template should not contain Wireless Capabilities."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "## Wireless Capabilities" not in md

    def test_saas_excludes_industrial(self):
        """SaaS template should not contain Industrial Protocols."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "## Industrial Protocols" not in md

    def test_saas_includes_core_sections(self):
        """SaaS template includes identity, governance, security, lifecycle."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "## Product Identity" in md
        assert "## Governance" in md
        assert "## Security" in md
        assert "## Lifecycle" in md

    def test_software_is_shortest(self):
        """Software template should be shortest (fewest sections)."""
        sw = _build_typed_markdown(ProductType.SOFTWARE)
        iot = _build_typed_markdown(ProductType.IOT)
        assert len(sw) < len(iot)

    def test_iot_includes_all_hardware_sections(self):
        """IoT template includes physical, wireless, industrial, network infra."""
        md = _build_typed_markdown(ProductType.IOT)
        assert "## Physical" in md
        assert "## Wireless Capabilities" in md
        assert "## Industrial Protocols" in md
        assert "## Network Infrastructure" in md

    def test_full_matches_iot(self):
        """Full template includes all sections (superset of IoT)."""
        full = _build_typed_markdown(ProductType.FULL)
        iot_sections = ["## Physical", "## Wireless", "## Network Infrastructure"]
        for section in iot_sections:
            assert section in full

    def test_parseable_by_md_parser(self):
        """Generated template can be parsed by the Markdown parser."""
        md = _build_typed_markdown(ProductType.SAAS)
        data = parse_markdown_string(md)
        assert "product_identity" in data
        assert "vendor_governance" in data

    def test_contains_helper_text(self):
        """Generated template includes blockquote helper text."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "> " in md

    def test_contains_product_type_header(self):
        """Generated template header identifies the product type."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "SaaS" in md.split("\n")[0] or "saas" in md.lower().split("\n")[0]

    def test_software_excludes_network_rules(self):
        """Software template should not contain Network Rules."""
        md = _build_typed_markdown(ProductType.SOFTWARE)
        assert "## Network Rules" not in md

    def test_appliance_includes_network_infra(self):
        """Network Appliance includes Network Infrastructure section."""
        md = _build_typed_markdown(ProductType.APPLIANCE)
        assert "## Network Infrastructure" in md


class TestDisclosureBlocksInTemplates:
    """Tests for disclosure prompt blocks in generated templates."""

    def test_security_section_has_disclosure_hint(self):
        """Security section includes a disclosure prompt block."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "## Disclosures" in md

    def test_disclosure_block_lists_triggering_fields(self):
        """Disclosure block references fields that can trigger disclosures."""
        md = _build_typed_markdown(ProductType.SAAS)
        assert "Default Credentials" in md.split("## Disclosures")[1]

    def test_disclosure_block_shows_format(self):
        """Disclosure block shows the expected format with pipe separator."""
        md = _build_typed_markdown(ProductType.SAAS)
        disclosure_section = md.split("## Disclosures")[1]
        assert "|" in disclosure_section

    def test_software_has_disclosure_section(self):
        """Even the minimal Software template has a Disclosures section."""
        md = _build_typed_markdown(ProductType.SOFTWARE)
        assert "## Disclosures" in md
