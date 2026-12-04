# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for wizard section data JSON serialization."""

import json


def test_serialize_all_sections_returns_list():
    """serialize_all_sections returns a list of dicts."""
    from wizard.update_section_data import serialize_all_sections

    result = serialize_all_sections()
    assert isinstance(result, list)
    assert len(result) > 0


def test_serialize_all_sections_count_matches():
    """Serialized count matches ALL_SECTIONS."""
    from techfacts.cli.template_sections import ALL_SECTIONS
    from wizard.update_section_data import serialize_all_sections

    result = serialize_all_sections()
    assert len(result) == len(ALL_SECTIONS)


def test_serialized_section_has_required_keys():
    """Each serialized section has all required keys."""
    from wizard.update_section_data import serialize_all_sections

    required_keys = {
        "heading",
        "json_path",
        "helper_text",
        "applies_to",
        "fields",
        "table_columns",
        "disclosure_triggers",
    }
    for section in serialize_all_sections():
        assert required_keys <= set(section.keys()), (
            f"Section {section.get('heading', '?')} missing keys: "
            f"{required_keys - set(section.keys())}"
        )


def test_applies_to_uses_string_values():
    """applies_to contains lowercase string product type values."""
    from wizard.update_section_data import serialize_all_sections

    valid_types = {"saas", "iot", "software", "appliance"}
    for section in serialize_all_sections():
        for pt in section["applies_to"]:
            assert pt in valid_types, f"Section {section['heading']}: unexpected type {pt!r}"


def test_fields_format():
    """Fields are lists of dicts with field_type or null."""
    from wizard.update_section_data import serialize_all_sections

    for section in serialize_all_sections():
        if section["fields"] is None:
            continue
        assert isinstance(section["fields"], list)
        for field in section["fields"]:
            assert "label" in field
            assert "field_type" in field
            assert field["field_type"] in {
                "text",
                "bool",
                "select",
                "multi_select",
                "number",
                "date",
                "select_or_text",
            }


def test_fields_with_options_have_list():
    """Fields with select/multi_select/select_or_text have options list."""
    from wizard.update_section_data import serialize_all_sections

    needs_options = {"select", "multi_select", "select_or_text"}
    for section in serialize_all_sections():
        if section["fields"] is None:
            continue
        for field in section["fields"]:
            if field["field_type"] in needs_options:
                assert "options" in field and isinstance(field["options"], list), (
                    f"Field {field['label']} ({field['field_type']}) needs options list"
                )


def test_table_columns_format():
    """table_columns are lists of dicts with label and col_type, or null."""
    from wizard.update_section_data import serialize_all_sections

    for section in serialize_all_sections():
        if section["table_columns"] is None:
            continue
        assert isinstance(section["table_columns"], list)
        for col in section["table_columns"]:
            assert isinstance(col, dict)
            assert "label" in col
            assert "col_type" in col


def test_disclosure_triggers_format():
    """disclosure_triggers are lists of {field, non_compliant_value} dicts."""
    from wizard.update_section_data import serialize_all_sections

    for section in serialize_all_sections():
        assert isinstance(section["disclosure_triggers"], list)
        for trigger in section["disclosure_triggers"]:
            assert "field" in trigger
            assert "non_compliant_value" in trigger


def test_serialized_json_is_valid():
    """Serialized data round-trips through JSON without loss."""
    from wizard.update_section_data import serialize_all_sections

    data = serialize_all_sections()
    json_str = json.dumps(data, indent=2)
    roundtripped = json.loads(json_str)
    assert roundtripped == data


def test_fields_include_required_key():
    """Every serialized field has label and field_type at minimum."""
    from wizard.update_section_data import serialize_all_sections

    sections = serialize_all_sections()
    security = next(s for s in sections if s["heading"] == "Security")
    for field in security["fields"]:
        assert "label" in field
        assert "field_type" in field


def test_default_credentials_serialized_as_required():
    """Default Credentials field serializes with required=True."""
    from wizard.update_section_data import serialize_all_sections

    sections = serialize_all_sections()
    security = next(s for s in sections if s["heading"] == "Security")
    default_creds = next(f for f in security["fields"] if f["label"] == "Default Credentials")
    assert default_creds.get("required") is True


def test_tls_enforced_serialized_as_not_required():
    """TLS Enforced field does not have required=True."""
    from wizard.update_section_data import serialize_all_sections

    sections = serialize_all_sections()
    security = next(s for s in sections if s["heading"] == "Security")
    tls = next(f for f in security["fields"] if f["label"] == "TLS Enforced")
    assert tls.get("required") is not True


def test_product_identity_section_present():
    """Product Identity section exists and applies to all types."""
    from wizard.update_section_data import serialize_all_sections

    sections = serialize_all_sections()
    identity = next(s for s in sections if s["heading"] == "Product Identity")
    assert set(identity["applies_to"]) == {"saas", "iot", "software", "appliance"}
    assert identity["fields"] is not None
    assert len(identity["fields"]) == 5
    vendor = identity["fields"][0]
    assert vendor["label"] == "Vendor"
    assert vendor["field_type"] == "text"
    assert vendor["required"] is True


def test_security_section_has_encrypted_backups_field():
    """Security section exposes Encrypted Backups bool field for TF-LIFE-002."""
    from wizard.update_section_data import serialize_all_sections

    sections = serialize_all_sections()
    security = next(s for s in sections if s["heading"] == "Security")
    labels = [f["label"] for f in security["fields"]]
    assert "Encrypted Backups" in labels, (
        "Security section missing 'Encrypted Backups' field (required by TF-LIFE-002)"
    )
    field = next(f for f in security["fields"] if f["label"] == "Encrypted Backups")
    assert field["field_type"] == "bool"


def test_observability_section_has_log_retention_policy_field():
    """Observability section exposes Log Retention Policy text field for TF-LIFE-003."""
    from wizard.update_section_data import serialize_all_sections

    sections = serialize_all_sections()
    observability = next(s for s in sections if s["heading"] == "Observability")
    labels = [f["label"] for f in observability["fields"]]
    assert "Log Retention Policy" in labels, (
        "Observability section missing 'Log Retention Policy' field (required by TF-LIFE-003)"
    )
    field = next(f for f in observability["fields"] if f["label"] == "Log Retention Policy")
    assert field["field_type"] == "text"


def test_compliance_assurance_level_options_match_schema():
    """Assurance Level options must be valid ComplianceProfile.assurance_level Literal values."""
    from wizard.update_section_data import serialize_all_sections

    valid = {
        "vendor_self_assessed",
        "vendor_declared",
        "self_attested",
        "third_party_audited",
        "certified",
        "none",
    }
    sections = serialize_all_sections()
    compliance = next(s for s in sections if s["json_path"] == "security_profiles.compliance")
    field = next(f for f in compliance["fields"] if "assurance" in f["label"].lower())
    for opt in field["options"]:
        assert opt in valid, f"Invalid assurance_level option {opt!r}. Valid: {sorted(valid)}"


def test_compliance_security_standards_options_match_schema():
    """Security Standards options must be valid ComplianceProfile Literal values."""
    from wizard.update_section_data import serialize_all_sections

    valid = {
        "iec_62443",
        "iec_62351",
        "etsi_303_645",
        "nist_800_53",
        "nist_csf",
        "iso_27001",
        "iso_27002",
        "cis_benchmarks",
        "cis_benchmark",
        "pci_dss",
        "hipaa",
        "gdpr",
        "ccpa",
        "nerc_cip",
        "tisax",
        "ul_2900",
        "owasp_top_10",
        "owasp_asvs",
        "soc2",
        "common_criteria",
    }
    sections = serialize_all_sections()
    compliance = next(s for s in sections if s["json_path"] == "security_profiles.compliance")
    field = next(f for f in compliance["fields"] if "standard" in f["label"].lower())
    for opt in field["options"]:
        assert opt in valid, f"Invalid security standard option {opt!r}. Valid: {sorted(valid)}"
