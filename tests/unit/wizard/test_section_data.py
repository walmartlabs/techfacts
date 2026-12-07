# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for wizard section data JSON serialization."""

import json

import pytest

from techfacts.cli.md_parser import (
    _COLUMN_ALIASES,
    _KEY_MAP,
    _SECTION_MAP,
    _normalize_column,
    _normalize_key,
    parse_markdown_string,
)
from wizard.update_section_data import serialize_all_sections, serialize_parser_names


def _read(heading: str, lines: list[str]) -> dict:
    """What tf-generate reads from one section with these lines."""
    try:
        return parse_markdown_string(f"## {heading}\n\n" + "\n".join(lines) + "\n")
    except ValueError:  # No parseable sections
        return {}


def _answer(item: dict) -> str:
    kind = item.get("field_type") or item.get("col_type")
    return {"bool": "Yes", "number": "7"}.get(kind, "a, b")


def _field_lines(label: str, field: dict) -> list[str]:
    return [f"- **{label}:** {_answer(field)}"]


def _column_lines(label: str, column: dict) -> list[str]:
    # md_parser reads a data row only when it has 2 or more cells
    return [f"| {label} | Zz Other |", "|---|---|", f"| {_answer(column)} | 1 |"]


def _sections_with(kind: str) -> list[tuple[dict, dict]]:
    return [
        pytest.param(section, item, id=f"{section['heading']}/{item['label']}")
        for section in serialize_all_sections()
        for item in section[kind] or []
    ]


@pytest.mark.parametrize("section", serialize_all_sections(), ids=lambda s: s["heading"])
def test_heading_aliases_are_the_other_headings_for_the_section(section):
    """The wizard imports a section under each heading tf-generate reads into it."""
    own = section["heading"].lower()
    others = sorted(
        h for h, path in _SECTION_MAP.items() if path == section["json_path"] and h != own
    )

    assert section.get("aliases", []) == others
    lines = (
        _field_lines(section["fields"][0]["label"], section["fields"][0])
        if section["fields"]
        else _column_lines(section["table_columns"][0]["label"], section["table_columns"][0])
    )
    for alias in others:
        assert _read(alias, lines) == _read(section["heading"], lines) != {}


@pytest.mark.parametrize(("section", "field"), _sections_with("fields"))
def test_field_aliases_are_the_labels_tf_generate_reads_into_the_field(section, field):
    """A label is an alias when md_parser stores its answer where it stores the field's."""
    expected = _read(section["heading"], _field_lines(field["label"], field))
    reads_same = sorted(
        label
        for label in _KEY_MAP
        if label != field["label"].lower()
        and _read(section["heading"], _field_lines(label, field)) == expected
    )

    assert expected != {}
    assert field.get("aliases", []) == reads_same


@pytest.mark.parametrize(("section", "column"), _sections_with("table_columns"))
def test_column_aliases_are_the_headers_tf_generate_reads_into_the_column(section, column):
    expected = _read(section["heading"], _column_lines(column["label"], column))
    reads_same = sorted(
        header
        for header in _COLUMN_ALIASES
        if header != column["label"].lower()
        and _read(section["heading"], _column_lines(header, column)) == expected
    )

    assert expected != {}
    assert column.get("aliases", []) == reads_same


def _labels_named(key: str, normalize) -> list[str]:
    """Forms of ``key`` that md_parser gives the name ``key``.

    "port" is not one for the key "port": md_parser names that header "port_range".
    """
    forms = {key, key.replace("_", " "), key.replace("_", "-"), key.upper()}
    return sorted(form for form in forms if normalize(form) == key)


@pytest.mark.parametrize(("section", "field"), _sections_with("fields"))
def test_field_md_key_is_the_key_md_parser_gives_the_label(section, field):
    """The wizard matches each label md_parser gives this key, such as "network_required"."""
    assert field["md_key"] == _normalize_key(field["label"])
    expected = _read(section["heading"], _field_lines(field["label"], field))
    for label in _labels_named(field["md_key"], _normalize_key):
        assert _read(section["heading"], _field_lines(label, field)) == expected, label


@pytest.mark.parametrize(("section", "column"), _sections_with("table_columns"))
def test_column_md_key_is_the_key_md_parser_gives_the_header(section, column):
    assert column["md_key"] == _normalize_column(column["label"])
    expected = _read(section["heading"], _column_lines(column["label"], column))
    for header in _labels_named(column["md_key"], _normalize_column):
        assert _read(section["heading"], _column_lines(header, column)) == expected, header


def test_a_key_md_parser_maps_elsewhere_is_no_label_for_it():
    """The wizard must not read a "port" header into Listen Port."""
    assert _normalize_column("Listen Port") == "port"
    assert _normalize_column("port") == "port_range"
    assert _labels_named("port", _normalize_column) == []


@pytest.mark.parametrize("section", serialize_all_sections(), ids=lambda s: s["heading"])
def test_md_keys_differ_within_a_section(section):
    items = section["fields"] or section["table_columns"]
    keys = [item["md_key"] for item in items]

    assert len(keys) == len(set(keys))


def test_parser_names_are_md_parser_maps():
    assert serialize_parser_names() == {"labels": dict(_KEY_MAP), "headers": dict(_COLUMN_ALIASES)}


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
