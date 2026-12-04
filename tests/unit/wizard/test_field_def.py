# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for FieldDef and ColumnDef dataclasses."""

import pytest

from techfacts.cli.template_sections import ALL_SECTIONS, ColumnDef, FieldDef


def test_fielddef_minimal():
    """FieldDef with only required args has sane defaults."""
    f = FieldDef(label="Vendor", field_type="text")
    assert f.label == "Vendor"
    assert f.field_type == "text"
    assert f.placeholder == ""
    assert f.required is False
    assert f.options is None
    assert f.default is None
    assert f.help_text is None
    assert f.validation is None
    assert f.min_value is None
    assert f.max_value is None


def test_fielddef_bool():
    """FieldDef for a boolean field."""
    f = FieldDef(label="TLS Enforced", field_type="bool", default="Yes")
    assert f.field_type == "bool"
    assert f.default == "Yes"


def test_fielddef_select_with_options():
    """FieldDef for a select field has options tuple."""
    f = FieldDef(
        label="Assurance Level",
        field_type="select",
        options=("BASIC", "SUBSTANTIAL", "HIGH"),
    )
    assert f.options == ("BASIC", "SUBSTANTIAL", "HIGH")
    assert f.field_type == "select"


def test_fielddef_number_with_range():
    """FieldDef for a number field has min/max."""
    f = FieldDef(
        label="Session Timeout (min)",
        field_type="number",
        default="30",
        required=True,
        min_value=1,
        max_value=480,
        help_text="Max idle session duration. NIS2 recommends ≤ 30 min.",
    )
    assert f.min_value == 1
    assert f.max_value == 480
    assert f.required is True
    assert f.help_text is not None


def test_fielddef_with_validation():
    """FieldDef can carry a named validation rule."""
    f = FieldDef(label="CPE", field_type="text", validation="cpe")
    assert f.validation == "cpe"


def test_fielddef_multi_select():
    """FieldDef for multi_select has options tuple."""
    f = FieldDef(
        label="TLS Versions",
        field_type="multi_select",
        options=("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"),
        default="TLS 1.2, TLS 1.3",
    )
    assert f.field_type == "multi_select"
    assert len(f.options) == 4
    assert f.default == "TLS 1.2, TLS 1.3"


def test_fielddef_select_or_text():
    """FieldDef for select_or_text has options for the dropdown."""
    f = FieldDef(
        label="Cloud Provider",
        field_type="select_or_text",
        options=("AWS", "Azure", "GCP", "N/A"),
    )
    assert f.field_type == "select_or_text"
    assert "AWS" in f.options


def test_fielddef_date():
    """FieldDef for a date field."""
    f = FieldDef(
        label="EOL Date",
        field_type="date",
        required=True,
        validation="date_iso",
        help_text="End of support. Must be ≥ 18 months out per CRA.",
    )
    assert f.field_type == "date"
    assert f.validation == "date_iso"


def test_fielddef_is_frozen():
    """FieldDef instances are immutable."""
    f = FieldDef(label="Vendor", field_type="text")
    with pytest.raises(AttributeError):
        f.label = "Changed"  # type: ignore[misc]


def test_columndef_minimal():
    """ColumnDef with only label defaults to text type."""
    c = ColumnDef(label="Notes")
    assert c.label == "Notes"
    assert c.col_type == "text"
    assert c.options is None
    assert c.help_text is None


def test_columndef_select():
    """ColumnDef for a select column has options."""
    c = ColumnDef(
        label="Direction",
        col_type="select",
        options=("inbound", "outbound"),
    )
    assert c.col_type == "select"
    assert c.options == ("inbound", "outbound")


def test_columndef_bool():
    """ColumnDef for a bool column."""
    c = ColumnDef(label="Enabled", col_type="bool")
    assert c.col_type == "bool"


def test_columndef_is_frozen():
    """ColumnDef instances are immutable."""
    c = ColumnDef(label="Notes")
    with pytest.raises(AttributeError):
        c.label = "Changed"  # type: ignore[misc]


def test_all_sections_use_fielddef_or_none():
    """Every section's fields attribute is a tuple of FieldDef or None."""
    for section in ALL_SECTIONS:
        if section.fields is None:
            continue
        for field in section.fields:
            assert isinstance(field, FieldDef), (
                f"Section {section.heading}: field {field!r} is not a FieldDef"
            )


def test_all_sections_use_columndef_or_none():
    """Every section's table_columns is a tuple of ColumnDef or None."""
    for section in ALL_SECTIONS:
        if section.table_columns is None:
            continue
        for col in section.table_columns:
            assert isinstance(col, ColumnDef), (
                f"Section {section.heading}: column {col!r} is not a ColumnDef"
            )


def test_fielddef_types_are_valid():
    """Every FieldDef uses a recognized field_type."""
    valid_types = {"text", "bool", "select", "multi_select", "number", "date", "select_or_text"}
    for section in ALL_SECTIONS:
        if section.fields is None:
            continue
        for field in section.fields:
            assert field.field_type in valid_types, (
                f"Section {section.heading}, field {field.label}: "
                f"unknown field_type {field.field_type!r}"
            )


def test_columndef_types_are_valid():
    """Every ColumnDef uses a recognized col_type."""
    valid_types = {"text", "select", "bool", "number"}
    for section in ALL_SECTIONS:
        if section.table_columns is None:
            continue
        for col in section.table_columns:
            assert col.col_type in valid_types, (
                f"Section {section.heading}, column {col.label}: unknown col_type {col.col_type!r}"
            )


def test_select_fields_have_options():
    """Select, multi_select, and select_or_text fields must have options."""
    needs_options = {"select", "multi_select", "select_or_text"}
    for section in ALL_SECTIONS:
        if section.fields is None:
            continue
        for field in section.fields:
            if field.field_type in needs_options:
                assert field.options is not None and len(field.options) > 0, (
                    f"Section {section.heading}, field {field.label}: "
                    f"field_type={field.field_type!r} requires options"
                )


def test_select_columns_have_options():
    """Select columns must have options."""
    for section in ALL_SECTIONS:
        if section.table_columns is None:
            continue
        for col in section.table_columns:
            if col.col_type == "select":
                assert col.options is not None and len(col.options) > 0, (
                    f"Section {section.heading}, column {col.label}: "
                    f"col_type='select' requires options"
                )


def test_number_fields_have_range():
    """Number fields should have min_value and max_value set."""
    for section in ALL_SECTIONS:
        if section.fields is None:
            continue
        for field in section.fields:
            if field.field_type == "number":
                assert field.min_value is not None and field.max_value is not None, (
                    f"Section {section.heading}, field {field.label}: "
                    f"number fields should have min_value and max_value"
                )


def test_lifecycle_has_all_bom_fields():
    """Lifecycle section contains all 7 BOM path fields."""
    section = next(s for s in ALL_SECTIONS if s.heading == "Lifecycle")
    bom_labels = {"SBOM", "CBOM", "VEX", "HBOM", "MBOM", "SaaSBOM", "OBOM"}
    field_labels = {f.label for f in section.fields}
    missing = bom_labels - field_labels
    assert not missing, f"Missing BOM fields in Lifecycle: {missing}"
    assert len(section.fields) == 10, (
        f"Lifecycle should have 10 fields (3 non-BOM + 7 BOM), got {len(section.fields)}"
    )


def test_field_count_unchanged():
    """Total field count across all sections remains 82.

    Each field names a profile field (test_template_vocabulary.py). Power
    Requirements became a table, and Physical, Environmental Specs and QoS
    took the model's fields. Compliance gained the incident response plan,
    the two patch SLAs and third party attestations from the default template.
    """
    total = sum(len(section.fields) for section in ALL_SECTIONS if section.fields is not None)
    assert total == 82, f"Expected 82 fields, got {total}"


def test_table_section_count_unchanged():
    """11 sections have table_columns, Power Requirements among them."""
    table_count = sum(1 for section in ALL_SECTIONS if section.table_columns is not None)
    assert table_count == 11, f"Expected 11 table sections, got {table_count}"


def test_product_identity_fields():
    """Product Identity has correct FieldDefs."""
    section = next(s for s in ALL_SECTIONS if s.heading == "Product Identity")
    assert len(section.fields) == 5
    vendor = section.fields[0]
    assert vendor.label == "Vendor"
    assert vendor.field_type == "text"
    assert vendor.required is True
    cpe = section.fields[3]
    assert cpe.label == "CPE"
    assert cpe.validation == "cpe"


def test_security_section_fields():
    """Security section has correct types for key fields."""
    section = next(s for s in ALL_SECTIONS if s.heading == "Security")
    fields_by_label = {f.label: f for f in section.fields}
    assert fields_by_label["Session Timeout (min)"].field_type == "number"
    assert fields_by_label["Session Timeout (min)"].min_value == 1
    assert fields_by_label["Session Timeout (min)"].max_value == 480
    assert fields_by_label["TLS Versions"].field_type == "multi_select"
    assert "TLS 1.2" in fields_by_label["TLS Versions"].options
    assert fields_by_label["Authentication Required"].field_type == "bool"


def test_network_rules_columns():
    """Network Rules table has typed ColumnDefs."""
    section = next(s for s in ALL_SECTIONS if s.heading == "Network Rules")
    cols_by_label = {c.label: c for c in section.table_columns}
    assert cols_by_label["Direction"].col_type == "select"
    assert cols_by_label["Direction"].options == ("inbound", "outbound")
    assert cols_by_label["Protocol"].col_type == "select"
    assert cols_by_label["Port"].col_type == "text"
    assert cols_by_label["Critical"].col_type == "bool"
    assert cols_by_label["Max Conn"].col_type == "number"
