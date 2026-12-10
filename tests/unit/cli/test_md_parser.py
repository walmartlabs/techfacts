# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for the Markdown template parser.

Validates that Markdown vendor templates are parsed into dicts
matching the JSON template schema structure.
"""

import json

import pytest

from techfacts.cli.md_parser import (
    markdown_to_json,
    parse_markdown_string,
    parse_markdown_template,
    validate_markdown_template,
)

# ---------------------------------------------------------------------------
# Unit tests for parse_markdown_string
# ---------------------------------------------------------------------------


class TestKeyValueParsing:
    """Tests for - **Key:** Value list item parsing."""

    def test_product_identity(self):
        md = """
## Product Identity

- **Vendor:** Acme Corp
- **Product Name:** Widget Pro
- **Version:** 1.2.3
"""
        data = parse_markdown_string(md)
        assert data["product_identity"]["vendor"] == "Acme Corp"
        assert data["product_identity"]["product_name"] == "Widget Pro"
        assert data["product_identity"]["version"] == "1.2.3"

    def test_boolean_coercion(self):
        md = """
## Governance

- **SDLC Attestation:** Yes
- **Background Checks:** No
"""
        data = parse_markdown_string(md)
        assert data["vendor_governance"]["sdlc_attestation"] is True
        assert data["vendor_governance"]["background_checks"] is False

    def test_comma_separated_list(self):
        md = """
## Governance

- **Certifications:** ISO 27001, SOC 2, IEC 62443-4-1
"""
        data = parse_markdown_string(md)
        certs = data["vendor_governance"]["certifications"]
        assert len(certs) == 3
        assert "ISO 27001" in certs
        assert "IEC 62443-4-1" in certs

    def test_integer_coercion(self):
        md = """
## Security

- **Session Timeout (min):** 30
- **TLS Enforced:** Yes
"""
        data = parse_markdown_string(md)
        sec = data["security_profiles"]["security"]
        assert sec["session_timeout_minutes"] == 30
        assert sec["tls_enforced"] is True


class TestVulnerabilityDisclosureSection:
    """The Vulnerability Disclosure heading fills the compliance profile."""

    DISCLOSURE = """
## Vulnerability Disclosure

- **Security Contact:** psirt@acme.example.com
- **Vulnerability Disclosure Policy URL:** https://acme.example.com/security.txt
- **PGP Key ID:** 12345678
- **ISO 29147 Compliant:** Yes
"""
    COMPLIANCE = """
## Compliance

- **Assurance Level:** third_party_audited
- **Incident Notification Hours:** 24
"""

    @pytest.mark.parametrize("disclosure_first", [True, False])
    def test_merges_with_the_compliance_section(self, disclosure_first):
        sections = [self.DISCLOSURE, self.COMPLIANCE]
        if not disclosure_first:
            sections.reverse()

        data = parse_markdown_string("".join(sections))

        assert data["security_profiles"]["compliance"] == {
            "security_contact": "psirt@acme.example.com",
            "vulnerability_disclosure_policy_url": "https://acme.example.com/security.txt",
            "pgp_key_id": "12345678",
            "iso_29147_compliant": True,
            "assurance_level": "third_party_audited",
            "incident_notification_hours": 24,
        }
        assert "vulnerability_disclosure" not in data

    URL = "https://acme.example.com/security.txt"

    @pytest.mark.parametrize(
        ("label", "value", "expected"),
        [
            (
                "Contact Email",
                "psirt@acme.example.com",
                {"security_contact": "psirt@acme.example.com"},
            ),
            ("Policy URL", URL, {"vulnerability_disclosure_policy_url": URL}),
            ("VDP URL", URL, {"vulnerability_disclosure_policy_url": URL}),
            ("Disclosure Policy", URL, {"vulnerability_disclosure_policy_url": URL}),
            ("PGP Key", "0x1234ABCD", {"pgp_key_id": "0x1234ABCD"}),
            ("ISO 29147", "No", {"iso_29147_compliant": False}),
        ],
    )
    def test_pre_1_0_labels(self, label, value, expected):
        md = f"## Vulnerability Disclosure\n\n- **{label}:** {value}\n"

        data = parse_markdown_string(md)

        assert data["security_profiles"]["compliance"] == expected

    JSON_BLOCK = f"""
## Vulnerability Disclosure

```json
{{"contact_email": "psirt@acme.example.com", "policy_url": "{URL}", "pgp_key": "0x1234ABCD"}}
```
"""

    @pytest.mark.parametrize("disclosure_first", [True, False])
    def test_json_block_uses_compliance_names_and_merges(self, disclosure_first):
        sections = [self.JSON_BLOCK, self.COMPLIANCE]
        if not disclosure_first:
            sections.reverse()

        data = parse_markdown_string("".join(sections))

        assert data["security_profiles"]["compliance"] == {
            "security_contact": "psirt@acme.example.com",
            "vulnerability_disclosure_policy_url": self.URL,
            "pgp_key_id": "0x1234ABCD",
            "assurance_level": "third_party_audited",
            "incident_notification_hours": 24,
        }

    def test_json_block_names_keys_without_a_compliance_field(self, caplog):
        block = json.dumps({"bug_bounty_url": self.URL})
        md = f"## Vulnerability Disclosure\n\n```json\n{block}\n```\n"

        with caplog.at_level("WARNING", logger="techfacts.cli.md_parser"):
            data = parse_markdown_string(md)

        assert data["security_profiles"]["compliance"] == {}
        assert "bug_bounty_url" in caplog.text

    def test_json_block_keeps_a_no_answer(self):
        """False is an answer here, as it is in a block under the Compliance heading."""
        md = '## Vulnerability Disclosure\n\n```json\n{"iso_29147_compliant": false}\n```\n'

        data = parse_markdown_string(md)

        assert data["security_profiles"]["compliance"] == {"iso_29147_compliant": False}

    @pytest.mark.parametrize(
        ("fields_heading", "block_heading"),
        [("Compliance", "Vulnerability Disclosure"), ("Vulnerability Disclosure", "Compliance")],
    )
    def test_json_block_that_is_not_an_object_is_skipped(
        self, caplog, fields_heading, block_heading
    ):
        md = (
            f"## {fields_heading}\n\n- **Security Contact:** psirt@acme.example.com\n\n"
            f'## {block_heading}\n\n```json\n["psirt@acme.example.com"]\n```\n'
        )

        with caplog.at_level("WARNING", logger="techfacts.cli.md_parser"):
            data = parse_markdown_string(md)

        assert data["security_profiles"]["compliance"] == {
            "security_contact": "psirt@acme.example.com"
        }
        assert "not an object" in caplog.text


class TestTableParsing:
    """Tests for pipe-delimited table parsing."""

    def test_network_rules_table(self):
        md = """
## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Type |
|---|---|---|---|---|---|
| inbound | 443 | TCP | * | HTTPS management | WEB_SERVICE |
| outbound | 123 | UDP | pool.ntp.org | NTP time sync | TIME_SYNC |
"""
        data = parse_markdown_string(md)
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        assert len(rules) == 2
        assert rules[0]["direction"] == "inbound"
        assert rules[0]["port_range"] == "443"
        assert rules[0]["protocol"] == "TCP"
        assert rules[0]["remote_endpoint"] == "*"
        assert rules[0]["behavior_type"] == "WEB_SERVICE"
        assert rules[1]["direction"] == "outbound"
        assert rules[1]["remote_endpoint"] == "pool.ntp.org"

    def test_industrial_protocols_table(self):
        md = """
## Industrial Protocols

| Protocol | Enabled | Role | Security | Auth Required | Notes |
|---|---|---|---|---|---|
| Modbus TCP | Yes | server | No | No | Max 64 connections |
| OPC UA | Yes | both | Yes | Yes | Basic256Sha256 |
"""
        data = parse_markdown_string(md)
        protocols = data["security_profiles"]["connectivity"]["industrial_protocols"]
        assert len(protocols) == 2
        assert protocols[0]["protocol"] == "Modbus TCP"
        assert protocols[0]["enabled"] is True
        assert protocols[0]["security_enabled"] is False
        assert protocols[1]["security_enabled"] is True
        assert protocols[1]["authentication_required"] is True

    def test_column_aliases(self):
        """Short column names should be normalized to full field names."""
        md = """
## Network Rules

| Dir | Port | Proto | Endpoint | Purpose | Enc | Type |
|---|---|---|---|---|---|---|
| inbound | 443 | TCP | * | Web UI | TLS | WEB_SERVICE |
"""
        data = parse_markdown_string(md)
        rule = data["security_profiles"]["connectivity"]["network_requirements"][0]
        assert rule["direction"] == "inbound"
        assert rule["protocol"] == "TCP"
        assert rule["encryption_method"] == "TLS"
        assert rule["behavior_type"] == "WEB_SERVICE"

    def test_wireless_table(self):
        md = """
## Wireless Capabilities

| Technology | Purpose | Enabled | Bands | Security Modes | Cipher Suites |
|---|---|---|---|---|---|
| wifi_5ghz | Local connectivity | Yes | 2.4GHz, 5GHz | wpa2_enterprise | CCMP-128 |
"""
        data = parse_markdown_string(md)
        wireless = data["security_profiles"]["connectivity"]["wireless_capabilities"]
        assert len(wireless) == 1
        assert wireless[0]["technology"] == "wifi_5ghz"
        assert wireless[0]["enabled"] is True

    def test_key_value_lines_beside_a_table_stay_in_their_section(self):
        """The table's rows replace the section's key-value lines, which must not reach the next section."""
        md = """
## Kernel Hardening

- **kernel.dmesg_restrict:** 1

| Flag | Enabled |
|---|---|
| ASLR | Yes |

## Physical

- **Has TPM:** Yes
"""
        data = parse_markdown_string(md)
        assert data["security_profiles"]["physical"] == {"has_tpm": True}
        assert len(data["security_profiles"]["security"]["kernel_hardening_flags"]) == 1

    def test_a_pipe_in_a_list_item_value_starts_no_table(self):
        """A list item is a key-value line, even when its value holds a "|"."""
        md = """
## Product Identity

- **Vendor:** Acme
- **Product Name:** Widget | Pro
- **Version:** 2.1
"""
        data = parse_markdown_string(md)
        assert data["product_identity"] == {
            "vendor": "Acme",
            "product_name": "Widget | Pro",
            "version": "2.1",
        }

    def test_a_list_item_after_a_table_header_is_no_row(self):
        md = """
## Network Rules

| Direction | Port | Protocol |
|---|---|---|
- **Note:** inbound | 22 | TCP
| outbound | 443 | TCP |
"""
        data = parse_markdown_string(md)
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        assert rules == [{"direction": "outbound", "port_range": "443", "protocol": "TCP"}]


class TestObservabilityParsing:
    """Tests for observability with nested time_sync_config."""

    def test_time_sync_nesting(self):
        md = """
## Observability

- **Supports Remote Logging:** Yes
- **Time Sync Protocol:** ntp
- **Time Source:** pool.ntp.org
- **Required for Operation:** Yes
"""
        data = parse_markdown_string(md)
        obs = data["security_profiles"]["observability"]
        assert obs["supports_remote_logging"] is True
        assert "time_sync_config" in obs
        assert obs["time_sync_config"]["protocol"] == "ntp"
        assert obs["time_sync_config"]["external_time_source"] == "pool.ntp.org"
        assert obs["time_sync_config"]["required_for_operation"] is True


class TestLifecycleParsing:
    """Tests for lifecycle section with BOM references."""

    def test_bom_references_extraction(self):
        md = """
## Lifecycle

- **Update Mechanism:** automatic_update
- **Rollback Supported:** Yes
- **EOL Date:** 2032-12-31
- **SBOM:** ./bom/product-sbom.json
- **VEX:** ./bom/product-vex.json
"""
        data = parse_markdown_string(md)
        lc = data["security_profiles"]["lifecycle"]
        assert lc["update_mechanism"] == "automatic_update"
        assert lc["rollback_supported"] is True
        assert lc["eol_date"] == "2032-12-31"
        boms = lc["bom_references"]
        assert "sbom" in boms
        # A path says nothing about the file's format, so the parser claims none
        assert boms["sbom"] == {"path": "./bom/product-sbom.json"}
        assert boms["vex"] == {"path": "./bom/product-vex.json"}


class TestBlockquoteSkipping:
    """Tests that blockquotes (instructions) are ignored."""

    def test_blockquotes_ignored(self):
        md = """
> This is an instruction line that should be ignored.
> Another instruction.

## Product Identity

> Fill in your product details below.

- **Vendor:** TestCo
"""
        data = parse_markdown_string(md)
        assert data["product_identity"]["vendor"] == "TestCo"


class TestEdgeCases:
    """Edge cases and error handling."""

    def test_empty_document_raises(self):
        with pytest.raises(ValueError, match="No parseable sections"):
            parse_markdown_string("")

    def test_no_sections_raises(self):
        with pytest.raises(ValueError, match="No parseable sections"):
            parse_markdown_string("Just some text without any headers.")

    def test_extra_whitespace_tolerated(self):
        md = """
## Product Identity

-  **Vendor:**   Acme Corp
-  **Product Name:**  Widget
"""
        data = parse_markdown_string(md)
        assert data["product_identity"]["vendor"] == "Acme Corp"

    def test_horizontal_rules_skipped(self):
        md = """
## Product Identity

---

- **Vendor:** TestCo
"""
        data = parse_markdown_string(md)
        assert data["product_identity"]["vendor"] == "TestCo"


# ---------------------------------------------------------------------------
# Integration tests with example template files
# ---------------------------------------------------------------------------


class TestExampleTemplates:
    """Parse real example Markdown templates and validate structure."""

    @pytest.mark.parametrize(
        "template_name,expected_vendor,expected_rules",
        [
            ("ot-moxa-iot-gateway-intent-only", "Moxa Inc.", 10),
            ("ot-siemens-s7-1500-plc-intent-only", "Siemens AG", 10),
            ("ot-rockwell-factorytalk-hmi-intent-only", "Rockwell Automation, Inc.", 14),
        ],
    )
    def test_example_template_parses(self, template_name, expected_vendor, expected_rules):
        """Each example template parses with correct vendor and rule count."""
        from pathlib import Path

        md_path = Path("examples/templates") / f"{template_name}.md"
        if not md_path.exists():
            pytest.skip(f"Example template not found: {md_path}")

        data = parse_markdown_template(md_path)

        # Product identity
        assert data["product_identity"]["vendor"] == expected_vendor

        # Network rules
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        assert len(rules) == expected_rules

        # Required sections present
        assert "vendor_governance" in data
        assert "security_profiles" in data

        # The Vulnerability Disclosure heading fills the compliance profile
        assert "vulnerability_disclosure" not in data
        compliance = data["security_profiles"]["compliance"]
        assert compliance["security_contact"]
        assert compliance["vulnerability_disclosure_policy_url"].startswith("https://")
        assert compliance["iso_29147_compliant"] is True
        # The Compliance section in the same template still lands in the same dict
        assert compliance["assurance_level"] == "third_party_audited"

    def test_moxa_has_7_bom_references(self):
        """Moxa template should have all 7 BOM types."""
        from pathlib import Path

        md_path = Path("examples/templates/ot-moxa-iot-gateway-intent-only.md")
        if not md_path.exists():
            pytest.skip("Moxa template not found")

        data = parse_markdown_template(md_path)
        boms = data["security_profiles"]["lifecycle"]["bom_references"]
        assert len(boms) == 7
        for bom_type in ("sbom", "cbom", "hbom", "mbom", "obom", "saasbom", "vex"):
            assert bom_type in boms, f"Missing BOM type: {bom_type}"

    def test_moxa_has_7_industrial_protocols(self):
        """Moxa template should have 7 industrial protocols."""
        from pathlib import Path

        md_path = Path("examples/templates/ot-moxa-iot-gateway-intent-only.md")
        if not md_path.exists():
            pytest.skip("Moxa template not found")

        data = parse_markdown_template(md_path)
        protocols = data["security_profiles"]["connectivity"]["industrial_protocols"]
        assert len(protocols) == 7


class TestGoldStandardTemplate:
    """Tests for the gold-standard full-coverage Markdown template."""

    @pytest.fixture()
    def gold_data(self):
        from pathlib import Path

        md_path = Path("examples/templates/gold-standard-full-coverage.md")
        if not md_path.exists():
            pytest.skip("Gold standard template not found")
        return parse_markdown_template(md_path)

    def test_product_identity(self, gold_data):
        pi = gold_data["product_identity"]
        assert pi["vendor"] == "Acme Industrial Systems"
        assert pi["product_name"] == "EdgeGuard X9 Industrial Edge Controller"
        assert pi["version"] == "5.4.2 (Ubuntu 22.04 LTS)"
        assert "cpe" in pi
        assert "swid" in pi

    def test_governance_certifications(self, gold_data):
        gov = gold_data["vendor_governance"]
        assert len(gov["certifications"]) == 7
        assert gov["sdlc_attestation"] is True
        assert gov["background_checks"] is True

    def test_governance_sdlc_practices(self, gold_data):
        gov = gold_data["vendor_governance"]
        practices = gov["sdlc_practices"]
        assert len(practices) == 7
        assert "threat_modeling" in practices
        assert "bug_bounty" in practices

    def test_vulnerability_disclosure(self, gold_data):
        assert "vulnerability_disclosure" not in gold_data
        comp = gold_data["security_profiles"]["compliance"]
        assert comp["security_contact"] == "psirt@example.com"
        assert comp["vulnerability_disclosure_policy_url"] == (
            "https://www.example.com/security/report"
        )
        assert comp["pgp_key_id"] == "7F3A9B2C1D4E6F80"
        assert comp["iso_29147_compliant"] is True
        assert comp["coordinated_disclosure_window_days"] == 90
        assert comp["cve_publication_process"].startswith("CNA authority.")

    def test_connectivity_fields(self, gold_data):
        conn = gold_data["security_profiles"]["connectivity"]
        assert conn["network_required"] is True
        assert conn["supports_802_1x"] is True
        assert conn["supports_macsec"] is True
        assert conn["allows_unrestricted_outbound"] is False
        assert conn["remote_access_methods"] == ["SSH", "IPsec VPN", "WireGuard"]

    def test_wireless_capabilities(self, gold_data):
        wireless = gold_data["security_profiles"]["connectivity"]["wireless_capabilities"]
        assert len(wireless) == 3
        techs = [w["technology"] for w in wireless]
        assert "wifi" in techs
        assert "bluetooth" in techs
        assert "cellular" in techs

    def test_industrial_protocols(self, gold_data):
        protos = gold_data["security_profiles"]["connectivity"]["industrial_protocols"]
        assert len(protos) == 7
        names = [p["protocol"] for p in protos]
        assert "OPC UA" in names
        assert "MQTT" in names
        assert "DNP3" in names

    def test_network_rules_count(self, gold_data):
        rules = gold_data["security_profiles"]["connectivity"]["network_requirements"]
        assert len(rules) == 15

    def test_network_rules_have_extended_fields(self, gold_data):
        """Gold standard rules should have auth, encryption, classification."""
        rules = gold_data["security_profiles"]["connectivity"]["network_requirements"]
        ssh_rule = next(r for r in rules if r["port_range"] == "22")
        assert ssh_rule["authentication_method"] == "certificate"
        assert ssh_rule["encryption_method"] == "TLS 1.3"
        assert ssh_rule["data_classification"] == "restricted"
        assert ssh_rule["max_connections"] == 5
        assert ssh_rule["fallback_behavior"] == "fail-closed"

    def test_security_basic_fields(self, gold_data):
        sec = gold_data["security_profiles"]["security"]
        assert sec["authentication_required"] is True
        assert sec["default_credentials_present"] is False
        assert sec["session_timeout_minutes"] == 15
        assert sec["tls_enforced"] is True
        assert sec["tls_versions"] == ["TLSv1.2", "TLSv1.3"]
        assert sec["mfa_supported"] is True
        assert sec["mfa_enforced_by_default"] is True

    def test_security_extended_fields(self, gold_data):
        sec = gold_data["security_profiles"]["security"]
        assert sec["sso_supported"] is True
        assert sec["rbac_supported"] is True
        assert sec["verified_boot_enabled"] is True
        assert sec["debug_interfaces_disabled"] is True
        assert sec["fips_140_compliance"] == "fips_140_3_level_1"
        assert sec["identity_provisioning_method"] == "scim"
        assert sec["waf_enabled"] is False
        assert sec["ddos_protection"] is False

    def test_authentication_methods_table(self, gold_data):
        """Authentication methods table should parse correctly."""
        methods = gold_data["security_profiles"]["security"]["authentication_methods"]
        assert len(methods) == 8
        names = [m["method"] for m in methods]
        assert "local_password" in names
        assert "saml" in names
        assert "802.1x" in names
        # Verify boolean and list coercion
        local = next(m for m in methods if m["method"] == "local_password")
        assert local["supported"] is True
        assert local["default_enabled"] is True
        assert local["mfa_compatible"] is True
        radius = next(m for m in methods if m["method"] == "radius")
        assert radius["requires_external_service"] is True
        assert radius["external_service_ports"] == [1812, 1813]

    def test_certificate_policies_table(self, gold_data):
        policies = gold_data["security_profiles"]["security"]["certificate_policies"]
        assert len(policies) == 5
        tls = next(p for p in policies if p["use_case"] == "tls_server")
        assert tls["required"] is True
        assert tls["validation_mode"] == "full_chain"
        assert tls["rotation_policy_days"] == 365
        assert tls["key_algorithm"] == "ECDSA-P256"

    def test_encryption_capabilities_table(self, gold_data):
        """Encryption capabilities table should parse correctly."""
        caps = gold_data["security_profiles"]["security"]["encryption_capabilities"]
        assert len(caps) == 4
        types = [c["encryption_type"] for c in caps]
        assert "at_rest" in types
        assert "in_transit" in types
        assert "memory" in types
        # Verify field mapping
        at_rest = next(c for c in caps if c["encryption_type"] == "at_rest")
        assert at_rest["enabled_by_default"] is True
        assert at_rest["key_storage_method"] == "tpm"
        assert at_rest["key_rotation_supported"] is True
        assert at_rest["fips_140_validated"] is True

    def test_kernel_hardening_flags(self, gold_data):
        flags = gold_data["security_profiles"]["security"]["kernel_hardening_flags"]
        assert len(flags) == 11
        assert flags["kernel.dmesg_restrict"] == 1
        assert flags["kernel.randomize_va_space"] == 2
        assert flags["fs.protected_symlinks"] == 1

    def test_physical_basic_fields(self, gold_data):
        phys = gold_data["security_profiles"]["physical"]
        assert phys["has_tamper_detection"] is True
        assert phys["has_hardware_root_of_trust"] is True
        assert phys["form_factor"] == "DIN rail (9 TE width)"
        assert phys["has_tpm"] is True
        assert phys["has_hsm"] is False
        assert phys["fips_140_level"] == "level_2"
        assert phys["meets_cyber_resilience_act"] is True

    def test_physical_tamper_response_list(self, gold_data):
        actions = gold_data["security_profiles"]["physical"]["tamper_response_actions"]
        assert len(actions) == 4
        assert "Zeroize TPM keys" in actions

    def test_power_requirements_table(self, gold_data):
        power = gold_data["security_profiles"]["physical"]["power_requirements"]
        assert len(power) == 2
        dc = next(p for p in power if p["input_type"] == "dc_supply")
        assert dc["max_power_watts"] == 25.0
        assert dc["typical_power_watts"] == 18.0

    def test_environmental_specs(self, gold_data):
        env = gold_data["security_profiles"]["physical"]["environmental_specs"]
        assert env["operating_temp_min_celsius"] == -40
        assert env["operating_temp_max_celsius"] == 70
        assert env["shock_rating_g"] == 50

    def test_regulatory_certifications_table(self, gold_data):
        certs = gold_data["security_profiles"]["physical"]["regulatory_certifications"]
        assert len(certs) == 7
        fcc = next(c for c in certs if c["certification_type"] == "radio_fcc")
        assert fcc["compliant"] is True
        assert fcc["region"] == "USA"

    def test_observability_time_sync(self, gold_data):
        obs = gold_data["security_profiles"]["observability"]
        ts = obs["time_sync_config"]
        assert ts["protocol"] == "ntp_authenticated"
        assert ts["external_time_source"] == "ntp.example.com"
        assert ts["required_for_operation"] is True

    def test_log_destinations_table(self, gold_data):
        dests = gold_data["security_profiles"]["observability"]["log_destinations"]
        assert len(dests) == 3
        local = next(d for d in dests if d["destination_type"] == "local_file")
        assert local["log_format"] == "json"
        assert local["tamper_proof"] is True
        assert local["retention_days"] == 90
        assert "system" in local["log_sources"]

    def test_management_interfaces_table(self, gold_data):
        """Management interfaces table should parse correctly."""
        ifaces = gold_data["security_profiles"]["observability"]["management_interfaces"]
        assert len(ifaces) == 6
        types = [i["interface_type"] for i in ifaces]
        assert "web_ui" in types
        assert "ssh" in types
        assert "cli_serial" in types
        # Verify field mapping
        ssh = next(i for i in ifaces if i["interface_type"] == "ssh")
        assert ssh["port"] == 22
        assert ssh["requires_authentication"] is True
        assert ssh["supports_rbac"] is True
        # cli_serial has no port
        serial = next(i for i in ifaces if i["interface_type"] == "cli_serial")
        assert "port" not in serial
        # SNMP has data_models list
        snmp = next(i for i in ifaces if i["interface_type"] == "snmp")
        assert len(snmp["data_models"]) == 4

    def test_lifecycle_with_extras(self, gold_data):
        lc = gold_data["security_profiles"]["lifecycle"]
        assert lc["update_mechanism"] == "automatic_update"
        assert lc["eol_date"] == "2036-12-31"
        assert len(lc["bom_references"]) == 7

    def test_cloud_extended_fields(self, gold_data):
        cloud = gold_data["security_profiles"]["cloud"]
        assert cloud["requires_cloud_connectivity"] is False
        assert len(cloud["cloud_providers"]) == 3
        assert cloud["offline_graceful_degradation"] is True
        assert cloud["rto_hours"] == 4
        assert cloud["rpo_hours"] == 1

    def test_ai_transparency(self, gold_data):
        ai = gold_data["security_profiles"]["ai_transparency"]
        assert ai["training_data_source"] == "vendor_proprietary"
        assert ai["privacy_preserving"] is True
        assert ai["bias_testing_performed"] is True
        assert ai["model_update_mechanism"] == "federated"

    def test_compliance_standards_and_slas(self, gold_data):
        comp = gold_data["security_profiles"]["compliance"]
        assert len(comp["security_standards_compliance"]) == 10
        assert "iec_62443" in comp["security_standards_compliance"]
        assert comp["assurance_level"] == "third_party_audited"
        assert comp["incident_notification_hours"] == 24
        assert comp["patch_sla_critical_hours"] == 48
        assert comp["patch_sla_high_hours"] == 168
        assert len(comp["third_party_attestations"]) == 3

    def test_compliance_keys_are_model_fields(self, gold_data):
        """ComplianceProfile ignores unknown keys, so a wrong label loses data silently."""
        from techfacts.models.artifact import ComplianceProfile

        comp = gold_data["security_profiles"]["compliance"]
        assert set(comp) <= set(ComplianceProfile.model_fields)

    def test_network_infrastructure_nested(self, gold_data):
        ni = gold_data["security_profiles"]["network_infrastructure"]
        assert ni["ip_assignment_method"] == "DHCP_WITH_STATIC_FALLBACK"
        assert ni["ip_protocol_support"] == "DUAL_STACK"
        assert ni["vlan_capable"] is True
        assert ni["native_vlan_id"] == 100
        # DHCP options subsection
        dhcp = ni["dhcp_options"]
        assert dhcp["option_42_ntp_servers"] == ["time.example.com"]
        # DNS requirements subsection
        dns = ni["dns_requirements"]
        assert dns["requires_dns"] is True
        assert dns["custom_dns_servers"] == ["10.0.0.1", "10.0.0.2"]
        assert dns["dnssec_required"] is True
        assert len(dns["dns_search_domains"]) == 2
        # QoS requirements subsection
        qos = ni["qos_requirements"]
        assert qos["dscp_marking_required"] == 46
        assert qos["latency_sensitive"] is True
        assert qos["jitter_tolerance_ms"] == 10


class TestJsonCodeBlockParsing:
    """Tests for fenced JSON code block parsing within sections."""

    def test_json_array_in_section(self):
        md = """
## Security

- **Authentication Required:** Yes

### Authentication Methods

```json
[
  {"method": "local_password", "supported": true},
  {"method": "ldap", "supported": true}
]
```
"""
        data = parse_markdown_string(md)
        sec = data["security_profiles"]["security"]
        assert sec["authentication_required"] is True
        assert len(sec["authentication_methods"]) == 2

    def test_json_object_in_section(self):
        md = """
## Network Infrastructure

### QoS Requirements

```json
{"dscp_marking_required": 46, "latency_sensitive": true}
```
"""
        data = parse_markdown_string(md)
        qos = data["security_profiles"]["network_infrastructure"]["qos_requirements"]
        assert qos["dscp_marking_required"] == 46
        assert qos["latency_sensitive"] is True


class TestNewTableTypes:
    """Tests for certificate policies, log destinations, power requirements, and regulatory cert tables."""

    def test_certificate_policies_table(self):
        md = """
## Security

### Certificate Policies

| Use Case | Required | Validation Mode | Rotation Days | Key Algorithm | Notes |
|---|---|---|---|---|---|
| tls_server | Yes | full_chain | 365 | ECDSA-P256 | Auto-renewed |
| code_signing | Yes | pinned_ca | 730 | RSA-4096 | Firmware signing |
"""
        data = parse_markdown_string(md)
        policies = data["security_profiles"]["security"]["certificate_policies"]
        assert len(policies) == 2
        assert policies[0]["use_case"] == "tls_server"
        assert policies[0]["rotation_policy_days"] == 365
        assert policies[1]["key_algorithm"] == "RSA-4096"

    def test_log_destinations_table(self):
        md = """
## Observability

### Log Destinations

| Destination | Log Format | Log Sources | Tamper Proof | Retention Days | TLS Required |
|---|---|---|---|---|---|
| local_file | json | system, security | Yes | 90 | No |
| remote_syslog | syslog | system, security, audit | No | 365 | Yes |
"""
        data = parse_markdown_string(md)
        dests = data["security_profiles"]["observability"]["log_destinations"]
        assert len(dests) == 2
        assert dests[0]["destination_type"] == "local_file"
        assert dests[0]["tamper_proof"] is True
        assert dests[0]["retention_days"] == 90
        assert dests[0]["log_sources"] == ["system", "security"]
        assert dests[1]["tls_required"] is True

    def test_power_requirements_table(self):
        md = """
## Physical

### Power Requirements

| Input Type | Voltage Range | Max Power (W) | Typical Power (W) |
|---|---|---|---|
| dc_supply | 9-36VDC | 25.0 | 18.0 |
"""
        data = parse_markdown_string(md)
        power = data["security_profiles"]["physical"]["power_requirements"]
        assert len(power) == 1
        assert power[0]["input_type"] == "dc_supply"
        assert power[0]["max_power_watts"] == 25.0

    def test_regulatory_certifications_table(self):
        md = """
## Physical

### Regulatory Certifications

| Certification Type | Compliant | Certification ID | Region |
|---|---|---|---|
| radio_fcc | Yes | FCC ID: ABC123 | USA |
| environmental_rohs | Yes | - | EU |
"""
        data = parse_markdown_string(md)
        certs = data["security_profiles"]["physical"]["regulatory_certifications"]
        assert len(certs) == 2
        assert certs[0]["certification_type"] == "radio_fcc"
        assert certs[0]["compliant"] is True
        assert certs[0]["region"] == "USA"


class TestTableBasedSections:
    """Tests for sections converted from JSON code blocks to pipe tables."""

    def test_auth_methods_table_basic(self):
        """Authentication methods table parses with correct field mapping."""
        md = """
## Security

### Authentication Methods

| Method | Supported | Default Enabled | External Service | External Ports | MFA Compatible |
|---|---|---|---|---|---|
| local_password | Yes | Yes | No | - | No |
| ldap | Yes | No | Yes | 389, 636 | Yes |
"""
        data = parse_markdown_string(md)
        methods = data["security_profiles"]["security"]["authentication_methods"]
        assert len(methods) == 2
        local = methods[0]
        assert local["method"] == "local_password"
        assert local["supported"] is True
        assert local["default_enabled"] is True
        assert local["requires_external_service"] is False
        assert local["mfa_compatible"] is False
        ldap = methods[1]
        assert ldap["method"] == "ldap"
        assert ldap["requires_external_service"] is True
        assert ldap["external_service_ports"] == [389, 636]
        assert ldap["mfa_compatible"] is True

    def test_auth_methods_single_port(self):
        """Single port in External Ports parses as integer list."""
        md = """
## Security

### Authentication Methods

| Method | Supported | Default Enabled | External Service | External Ports | MFA Compatible |
|---|---|---|---|---|---|
| radius | Yes | No | Yes | 1812 | Yes |
"""
        data = parse_markdown_string(md)
        methods = data["security_profiles"]["security"]["authentication_methods"]
        assert methods[0]["external_service_ports"] == [1812]

    def test_encryption_capabilities_table(self):
        """Encryption capabilities table parses with correct field mapping."""
        md = """
## Security

### Encryption Capabilities

| Encryption Type | Enabled by Default | Algorithm | Key Storage | Key Rotation | FIPS 140 |
|---|---|---|---|---|---|
| in_transit | Yes | TLS 1.3 | software_keystore | No | No |
| at_rest | No | AES-256-GCM | tpm | Yes | Yes |
"""
        data = parse_markdown_string(md)
        caps = data["security_profiles"]["security"]["encryption_capabilities"]
        assert len(caps) == 2
        transit = caps[0]
        assert transit["encryption_type"] == "in_transit"
        assert transit["enabled_by_default"] is True
        assert transit["algorithm"] == "TLS 1.3"
        assert transit["key_storage_method"] == "software_keystore"
        assert transit["key_rotation_supported"] is False
        assert transit["fips_140_validated"] is False
        rest = caps[1]
        assert rest["encryption_type"] == "at_rest"
        assert rest["key_storage_method"] == "tpm"
        assert rest["key_rotation_supported"] is True
        assert rest["fips_140_validated"] is True

    def test_encryption_with_extra_columns(self):
        """Extended encryption columns (Key Generation, BYOK) parse correctly."""
        md = """
## Security

### Encryption Capabilities

| Encryption Type | Enabled by Default | Algorithm | Key Storage | Key Rotation | FIPS 140 | Key Generation | BYOK |
|---|---|---|---|---|---|---|---|
| at_rest | Yes | AES-256-XTS | tpm | Yes | Yes | hardware_rng | Yes |
"""
        data = parse_markdown_string(md)
        caps = data["security_profiles"]["security"]["encryption_capabilities"]
        assert caps[0]["key_generation_method"] == "hardware_rng"
        assert caps[0]["byok_supported"] is True

    def test_management_interfaces_table(self):
        """Management interfaces table parses with correct field mapping."""
        md = """
## Observability

### Management Interfaces

| Interface | Enabled by Default | Listen Port | Requires Auth | RBAC |
|---|---|---|---|---|
| web_ui | Yes | 443 | Yes | No |
| ssh | No | 22 | Yes | Yes |
| cli_serial | No | - | Yes | No |
"""
        data = parse_markdown_string(md)
        ifaces = data["security_profiles"]["observability"]["management_interfaces"]
        assert len(ifaces) == 3
        web = ifaces[0]
        assert web["interface_type"] == "web_ui"
        assert web["enabled_by_default"] is True
        assert web["port"] == 443
        assert web["requires_authentication"] is True
        assert web["supports_rbac"] is False
        ssh = ifaces[1]
        assert ssh["port"] == 22
        assert ssh["supports_rbac"] is True
        serial = ifaces[2]
        assert "port" not in serial  # "-" is skipped
        assert serial["requires_authentication"] is True

    def test_management_with_extra_columns(self):
        """Extended management columns (API Docs, Data Models) parse correctly."""
        md = """
## Observability

### Management Interfaces

| Interface | Enabled by Default | Listen Port | Requires Auth | RBAC | API Docs | Data Models |
|---|---|---|---|---|---|---|
| rest_api | No | 443 | Yes | Yes | https://docs.example.com/api | OpenAPI 3.1 |
| snmp | No | 161 | Yes | No | - | MIB-II, IF-MIB, HOST-RESOURCES-MIB |
"""
        data = parse_markdown_string(md)
        ifaces = data["security_profiles"]["observability"]["management_interfaces"]
        assert ifaces[0]["api_documentation_url"] == "https://docs.example.com/api"
        assert ifaces[0]["data_models"] == ["OpenAPI 3.1"]
        assert len(ifaces[1]["data_models"]) == 3
        assert "MIB-II" in ifaces[1]["data_models"]


class TestConnectivitySection:
    """Tests for the Connectivity section (gold-standard specific)."""

    def test_connectivity_kv_fields(self):
        md = """
## Connectivity

- **Network Required:** Yes
- **Supports 802.1x:** Yes
- **Allows Unrestricted Outbound:** No
- **Remote Access Methods:** SSH, IPsec VPN
"""
        data = parse_markdown_string(md)
        conn = data["security_profiles"]["connectivity"]
        assert conn["network_required"] is True
        assert conn["supports_802_1x"] is True
        assert conn["allows_unrestricted_outbound"] is False
        assert conn["remote_access_methods"] == ["SSH", "IPsec VPN"]


class TestMarkdownToJson:
    """Tests for the markdown_to_json conversion function."""

    def test_writes_json_file(self, tmp_path):
        """markdown_to_json writes a valid JSON file."""
        md_file = tmp_path / "template.md"
        md_file.write_text("""
## Product Identity

- **Vendor:** TestCo
- **Product Name:** TestProduct
- **Version:** 1.0.0

## Governance

- **Certifications:** ISO 27001
- **SDLC Attestation:** Yes
""")
        json_file = tmp_path / "output.json"
        data = markdown_to_json(md_file, json_file)

        assert json_file.exists()
        loaded = json.loads(json_file.read_text())
        assert loaded["product_identity"]["vendor"] == "TestCo"
        assert loaded == data


# ---------------------------------------------------------------------------
# Placeholders: TODO, TBD, unknown
# ---------------------------------------------------------------------------


class TestTodoStripping:
    """A value that starts with TODO, or is TBD or unknown, is unanswered."""

    @pytest.mark.parametrize(
        "value", ["TODO: Your company name", "TODO Acme Corp", "todo: value", "TBD", "Unknown"]
    )
    def test_placeholder_value_is_dropped(self, value):
        """The text after TODO is the template's hint, never the vendor's answer."""
        data = parse_markdown_string(f"""
## Product Identity

- **Vendor:** {value}
- **Product Name:** Widget
- **Version:** 2.1.0
""")
        assert "vendor" not in data["product_identity"]
        assert data["product_identity"]["product_name"] == "Widget"

    def test_placeholder_hints_never_become_claims(self):
        """tf-init --minimal hints used to reach the artifact as answers."""
        data = parse_markdown_string("""
## Governance

- **Certifications:** TODO: e.g., ISO 27001, SOC 2, IEC 62443-4-1
- **SDLC Attestation:** Yes

## Security

- **Session Timeout (min):** TODO: 30
- **MFA Supported:** Yes
""")
        assert "certifications" not in data.get("vendor_governance", {})
        assert "session_timeout_minutes" not in data["security_profiles"]["security"]

    def test_an_unanswered_list_item_is_no_item(self):
        """A TODO item also ends the list: its hint names examples, not answers."""
        data = parse_markdown_string("""
## Governance

- **Certifications:** IEC 62443-4-1, TBD, TODO: e.g., ISO 27001, SOC 2
- **SDLC Attestation:** Yes

## Security

- **TLS Versions:** TBD, TODO
- **MFA Supported:** Yes
""")
        assert data["vendor_governance"]["certifications"] == ["IEC 62443-4-1"]
        assert "tls_versions" not in data["security_profiles"]["security"]

    def test_parser_bare_todo_becomes_none(self):
        """Bare TODO (no real value) produces None, field omitted."""
        data = parse_markdown_string("""
## Product Identity

- **Vendor:** Acme
- **Product Name:** Widget
- **Version:** 1.0
- **CPE:** TODO
""")
        assert "cpe" not in data["product_identity"]

    def test_parser_todo_hint_becomes_none(self):
        """TODO with only hint text (enum list) produces None."""
        data = parse_markdown_string("""
## Connectivity

- **Network Required:** Yes
- **Firewall Zone Recommendation:** TODO: DMZ | INTERNAL | OT | MGMT
""")
        conn = data["security_profiles"]["connectivity"]
        assert conn["network_required"] is True
        assert "firewall_zone_recommendation" not in conn


# ---------------------------------------------------------------------------
# Template validation
# ---------------------------------------------------------------------------


class TestValidateMarkdownTemplate:
    """Tests for validate_markdown_template."""

    def test_empty_required_fields(self):
        """Detects required fields with no value."""
        warnings = validate_markdown_template("""
## Product Identity

- **Vendor:**
- **Product Name:**
- **Version:**
""")
        assert len(warnings) == 3
        assert any("Vendor" in w and "required but empty" in w for w in warnings)
        assert any("Product Name" in w and "required but empty" in w for w in warnings)
        assert any("Version" in w and "required but empty" in w for w in warnings)

    def test_todo_placeholder_detected(self):
        """Detects TODO placeholders in values."""
        warnings = validate_markdown_template("""
## Product Identity

- **Vendor:** TODO: Company legal name
- **Product Name:** TODO: Acme Widget
- **Version:** TBD
""")
        assert len(warnings) == 3
        assert all("still holds a placeholder" in w for w in warnings)

    def test_filled_template_no_warnings(self):
        """Properly filled template produces no warnings."""
        warnings = validate_markdown_template("""
## Product Identity

- **Vendor:** Acme Corp
- **Product Name:** Widget 3000
- **Version:** 2.1.0

## Governance

- **Certifications:** ISO 27001
- **SDLC Attestation:** Yes

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Type | Auth | Encryption |
|---|---|---|---|---|---|---|---|
| inbound | 443 | TCP | * | API | WEB_SERVICE | certificate | TLS 1.3 |
""")
        assert len(warnings) == 0

    def test_invalid_json_block_detected(self):
        """Detects malformed JSON code blocks."""
        warnings = validate_markdown_template("""
## Security

- **TLS Enforced:** Yes

### Authentication Methods

```json
[
  {
    "method": "local_password",
    "supported": true,
  }
]
```
""")
        json_warnings = [w for w in warnings if "JSON block" in w]
        assert len(json_warnings) == 1
        assert "invalid" in json_warnings[0]

    def test_todo_inside_json_block_detected(self):
        """Detects TODO placeholders inside JSON code blocks."""
        warnings = validate_markdown_template("""
## Security

### Authentication Methods

```json
[
  {
    "method": "TODO: local_password",
    "supported": true
  }
]
```
""")
        assert any("TODO placeholder inside JSON" in w for w in warnings)

    def test_gold_standard_no_warnings(self):
        """Gold standard template produces zero warnings."""
        from pathlib import Path

        text = Path("examples/templates/gold-standard-full-coverage.md").read_text()
        warnings = validate_markdown_template(text)
        assert len(warnings) == 0

    def test_new_default_template_required_only(self):
        """Default template only warns about 3 required empty fields."""
        from pathlib import Path

        text = Path("techfacts-template.md").read_text()
        warnings = validate_markdown_template(text)
        assert len(warnings) == 3
        assert all("required but empty" in w for w in warnings)


# ---------------------------------------------------------------------------
# Updated template parsing
# ---------------------------------------------------------------------------


class TestUpdatedTemplate:
    """Tests for the revised techfacts-template.md format."""

    def test_template_parses(self):
        """Updated template parses without error."""
        data = parse_markdown_template("techfacts-template.md")
        assert "security_profiles" in data

    def test_network_rules_8_column(self):
        """Updated template uses 8-column network rules table."""
        data = parse_markdown_template("techfacts-template.md")
        rules = data["security_profiles"]["connectivity"]["network_requirements"]
        assert len(rules) >= 2
        # Check essential columns present
        first = rules[0]
        assert "direction" in first
        assert "port_range" in first
        assert "protocol" in first
        assert "purpose" in first
        assert "behavior_type" in first

    def test_auth_methods_are_complete(self):
        """Auth methods table has complete entries with correct field mapping."""
        data = parse_markdown_template("techfacts-template.md")
        auth = data["security_profiles"]["security"]["authentication_methods"]
        assert len(auth) >= 2
        for entry in auth:
            assert "method" in entry
            assert isinstance(entry["method"], str)
            assert "TODO" not in entry["method"]
            assert "supported" in entry
            assert isinstance(entry["supported"], bool)
        # Verify specific field mappings
        local = next(a for a in auth if a["method"] == "local_password")
        assert local["default_enabled"] is True
        assert local["requires_external_service"] is False

    def test_encryption_capabilities_complete(self):
        """Encryption table has complete entries with correct field mapping."""
        data = parse_markdown_template("techfacts-template.md")
        enc = data["security_profiles"]["security"]["encryption_capabilities"]
        assert len(enc) >= 1
        for entry in enc:
            assert "encryption_type" in entry
            assert "TODO" not in str(entry.get("encryption_type", ""))
            assert "key_storage_method" in entry
        # Verify specific field mappings
        transit = next(e for e in enc if e["encryption_type"] == "in_transit")
        assert transit["enabled_by_default"] is True
        assert transit["algorithm"] == "TLS 1.3"

    def test_management_interfaces_complete(self):
        """Management interfaces table has correct field mapping."""
        data = parse_markdown_template("techfacts-template.md")
        ifaces = data["security_profiles"]["observability"]["management_interfaces"]
        assert len(ifaces) >= 2
        for entry in ifaces:
            assert "interface_type" in entry
            assert "requires_authentication" in entry
        web = next(i for i in ifaces if i["interface_type"] == "web_ui")
        assert web["port"] == 443
        assert web["enabled_by_default"] is True

    def test_no_duplicate_tpm(self):
        """Has TPM appears only in Security, not Physical."""
        from pathlib import Path

        text = Path("techfacts-template.md").read_text()
        lines = text.split("\n")
        tpm_lines = [line for line in lines if "Has TPM" in line and line.strip().startswith("-")]
        assert len(tpm_lines) == 1, f"Expected 1 'Has TPM' line, found {len(tpm_lines)}"

    def test_optional_sections_marked(self):
        """Optional sections have '(if applicable)' or similar in heading."""
        from pathlib import Path

        text = Path("techfacts-template.md").read_text()
        optional_sections = [
            "Wireless",
            "Industrial Protocols",
            "Cloud",
            "AI Transparency",
            "Network Infrastructure",
        ]
        for section in optional_sections:
            # Find the heading line
            for line in text.split("\n"):
                if line.startswith("##") and section in line:
                    assert (
                        "if applicable" in line.lower()
                        or "hardware only" in line.lower()
                        or "linux only" in line.lower()
                    ), f"Section '{section}' heading missing optional marker: {line}"
                    break

    def test_product_type_guide_present(self):
        """Template header includes product-type routing guide."""
        from pathlib import Path

        text = Path("techfacts-template.md").read_text()
        assert "SaaS / Cloud API" in text
        assert "IoT / OT device" in text
        assert "Software package" in text

    def test_reads_the_sections_marked_optional(self):
        """tf-generate reads the answers under "## Cloud (if applicable)" and the like."""
        profiles = parse_markdown_template("techfacts-template.md")["security_profiles"]

        assert profiles["cloud"] == {
            "requires_cloud_connectivity": False,
            "offline_graceful_degradation": True,
        }
        assert profiles["physical"]["has_tpm"] is False
        assert profiles["connectivity"]["wireless_capabilities"][0]["technology"] == "wifi_5ghz"
        assert profiles["security"]["kernel_hardening_flags"]["kernel.dmesg_restrict"] == 1


class TestHeadingNotes:
    """A note after a heading leaves the section's answers in, as tf-validate-template expects."""

    @pytest.mark.parametrize("note", ["(if applicable)", "(hardware only)", " (Linux only) "])
    def test_note_after_the_heading(self, note):
        data = parse_markdown_string(f"## Physical {note}\n\n- **Has TPM:** Yes\n")

        assert data["security_profiles"]["physical"] == {"has_tpm": True}

    def test_note_after_a_subsection_heading(self):
        text = "### Kernel Hardening Flags (Linux only)\n\n- **kernel.dmesg_restrict:** 1\n"

        flags = parse_markdown_string(text)["security_profiles"]["security"]
        assert flags == {"kernel_hardening_flags": {"kernel.dmesg_restrict": 1}}


class TestSectionsMerge:
    """Observability and Lifecycle keep fields written before their list."""

    def test_json_block_and_list_in_observability(self):
        text = (
            "## Observability\n\n- **Supports Remote Logging:** Yes\n"
            '```json\n{"log_sources": ["kernel"]}\n```\n'
        )
        assert parse_markdown_string(text)["security_profiles"]["observability"] == {
            "supports_remote_logging": True,
            "log_sources": ["kernel"],
        }

    def test_child_section_before_its_parent(self):
        text = (
            "## Log Destinations\n\n| Destination | TLS Required |\n|---|---|\n| syslog | Yes |\n\n"
            "## BOM References\n\n- **SBOM:** boms/sbom.json\n\n"
            "## Observability\n\n- **Supports Remote Logging:** Yes\n\n"
            "## Lifecycle\n\n- **Rollback Supported:** Yes\n"
        )
        profiles = parse_markdown_string(text)["security_profiles"]
        assert profiles["observability"]["log_destinations"] == [
            {"destination_type": "syslog", "tls_required": True}
        ]
        assert profiles["lifecycle"] == {
            "bom_references": {"sbom": {"path": "boms/sbom.json"}},
            "rollback_supported": True,
        }

    def test_contains_ai_ml_label(self):
        data = parse_markdown_string("## AI Transparency\n\n- **Contains AI/ML:** No\n")
        assert data["security_profiles"]["ai_transparency"] == {"contains_ai_ml": False}
