# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for disclosure line parsing in the Markdown parser."""

from techfacts.cli.md_parser import parse_markdown_string


class TestDisclosureParsing:
    """Tests for - **[Field]:** reason | mitigation disclosure format."""

    def test_single_disclosure_parsed(self):
        """A single disclosure line is parsed into disclosures list."""
        md = """\
## Security

- **Default Credentials:** Yes

## Disclosures

- **Default Credentials:** Hardware provisioning requires factory account | Commissioning guide mandates credential change
"""
        data = parse_markdown_string(md)
        assert "disclosures" in data
        assert len(data["disclosures"]) == 1
        d = data["disclosures"][0]
        assert d["field"] == "default_credentials"
        assert "factory account" in d["reason"]
        assert "credential change" in d["mitigation"]

    def test_multiple_disclosures(self):
        """Multiple disclosure lines are all captured."""
        md = """\
## Disclosures

- **Default Credentials:** Factory provisioning account | Forced password change on first login
- **Debug Interfaces Disabled:** JTAG required for field diagnostics | Physical access only; disabled in production firmware
"""
        data = parse_markdown_string(md)
        assert len(data["disclosures"]) == 2
        fields = [d["field"] for d in data["disclosures"]]
        assert "default_credentials" in fields
        assert "debug_interfaces_disabled" in fields

    def test_disclosure_without_mitigation(self):
        """Disclosure with no pipe separator -- reason only, no mitigation."""
        md = """\
## Disclosures

- **Secure Boot:** Legacy bootloader does not support secure boot chain
"""
        data = parse_markdown_string(md)
        assert len(data["disclosures"]) == 1
        d = data["disclosures"][0]
        assert d["field"] == "secure_boot"
        assert "Legacy bootloader" in d["reason"]
        assert d["mitigation"] is None

    def test_no_disclosures_section_produces_empty_list(self):
        """Template without disclosures section has no disclosures key."""
        md = """\
## Product Identity

- **Vendor:** Acme Corp
"""
        data = parse_markdown_string(md)
        assert data.get("disclosures", []) == []

    def test_disclosures_section_with_helper_text_ignored(self):
        """Blockquote helper text in disclosures section is skipped."""
        md = """\
## Disclosures

> If any field deviates from security best practice, explain below.

- **TLS Enforced:** Legacy device requires TLS 1.0 for backward compat | TLS 1.2 available via firmware update
"""
        data = parse_markdown_string(md)
        assert len(data["disclosures"]) == 1

    def test_disclosure_field_normalized_to_snake_case(self):
        """Disclosure field names are normalized to snake_case."""
        md = """\
## Disclosures

- **Allows Unrestricted Outbound:** Telemetry requires cloud endpoint | Rate-limited to 1 req/min
"""
        data = parse_markdown_string(md)
        d = data["disclosures"][0]
        assert d["field"] == "allows_unrestricted_outbound"

    def test_existing_sections_unaffected(self):
        """Disclosure parsing does not break existing section parsing."""
        md = """\
## Product Identity

- **Vendor:** Acme Corp
- **Product Name:** Widget Pro
- **Version:** 1.2.3

## Security

- **Default Credentials:** Yes
- **TLS Enforced:** Yes

## Disclosures

- **Default Credentials:** Factory provisioning | Forced change on first boot
"""
        data = parse_markdown_string(md)
        assert data["product_identity"]["vendor"] == "Acme Corp"
        assert data["security_profiles"]["security"]["default_credentials_present"] is True
        assert len(data["disclosures"]) == 1
