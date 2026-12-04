# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""End-to-end test: generate typed template -> parse -> verify disclosures."""

from techfacts.cli.init import _build_typed_markdown
from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.template_sections import ProductType


class TestTypedTemplateEndToEnd:
    """Integration: template generation through parser round-trip."""

    def test_saas_template_round_trip(self):
        """SaaS template generates, parses, and has expected structure."""
        md = _build_typed_markdown(ProductType.SAAS)
        data = parse_markdown_string(md)

        # Core sections present
        assert "product_identity" in data
        assert "vendor_governance" in data
        assert "security_profiles" in data
        # Disclosure fields live in the compliance profile
        assert "vulnerability_disclosure" not in data
        assert "compliance" in data["security_profiles"]

        # SaaS-excluded sections absent
        sp = data.get("security_profiles", {})
        assert "physical" not in sp
        assert "network_infrastructure" not in sp

    def test_software_template_is_compact(self):
        """Software template is significantly smaller than IoT."""
        sw_md = _build_typed_markdown(ProductType.SOFTWARE)
        iot_md = _build_typed_markdown(ProductType.IOT)
        # Software should be at most 60% of IoT template length
        assert len(sw_md) < len(iot_md) * 0.6

    def test_disclosure_section_parseable(self):
        """Disclosure section in generated template can be parsed."""
        md = _build_typed_markdown(ProductType.IOT)
        # Add a vendor disclosure to the generated template
        md += "\n- **Default Credentials:** Factory account for initial setup | Must change on first boot\n"
        data = parse_markdown_string(md)
        disclosures = data.get("disclosures", [])
        assert len(disclosures) >= 1
        d = [x for x in disclosures if x["field"] == "default_credentials"]
        assert len(d) == 1
        assert "Factory account" in d[0]["reason"]

    def test_all_types_generate_valid_markdown(self):
        """Every product type generates parseable Markdown."""
        for pt in ProductType:
            md = _build_typed_markdown(pt)
            data = parse_markdown_string(md)
            assert "product_identity" in data, f"{pt.value} missing product_identity"
            assert "vendor_governance" in data, f"{pt.value} missing vendor_governance"
