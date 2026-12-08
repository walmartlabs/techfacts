# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for wizard_extensions.json structure and data integrity."""

import json
import sys
from pathlib import Path

import pytest

_EXTENSIONS_PATH = Path(__file__).resolve().parents[3] / "wizard" / "wizard_extensions.json"


def _table_columns() -> dict[str, dict[str, dict]]:
    """Each table step's columns by label, by section heading."""
    sys.path.insert(0, str(_EXTENSIONS_PATH.parent))
    from update_section_data import serialize_all_sections

    return {
        section["heading"]: {column["label"]: column for column in section["table_columns"]}
        for section in serialize_all_sections()
        if section.get("table_columns")
    }


def _starter_rows() -> list:
    """Each starter row, and the row each preset adds, with the heading of its table."""
    extensions = json.loads(_EXTENSIONS_PATH.read_text(encoding="utf-8"))
    rows = [
        pytest.param(heading, row, id=f"{product_type} {heading} row {number}")
        for product_type, tables in extensions["starter_templates"].items()
        for heading, table in tables.items()
        for number, row in enumerate(table, start=1)
    ]
    rows += [
        pytest.param(
            heading,
            {preset["key_column"]: preset["key_value"], **preset["defaults"]},
            id=f"{heading} preset {preset['key_value']}",
        )
        for heading, presets in extensions["row_presets"].items()
        for preset in presets
    ]
    return rows


@pytest.fixture()
def extensions() -> dict:
    """Load wizard_extensions.json."""
    assert _EXTENSIONS_PATH.exists(), f"wizard_extensions.json not found at {_EXTENSIONS_PATH}"
    return json.loads(_EXTENSIONS_PATH.read_text(encoding="utf-8"))


def test_extensions_file_exists():
    """wizard_extensions.json exists at the expected path."""
    assert _EXTENSIONS_PATH.exists()


def test_extensions_has_required_top_level_keys(extensions: dict):
    """Extensions file has all three required top-level keys."""
    assert "starter_templates" in extensions
    assert "row_presets" in extensions
    assert "procurement_context" in extensions


def test_starter_templates_has_product_types(extensions: dict):
    """Starter templates exist for iot, saas, and appliance product types."""
    templates = extensions["starter_templates"]
    assert "iot" in templates
    assert "saas" in templates
    assert "appliance" in templates


def test_iot_starter_has_network_rules(extensions: dict):
    """IoT starter template includes Network Rules with 5 rows."""
    iot = extensions["starter_templates"]["iot"]
    assert "Network Rules" in iot
    assert len(iot["Network Rules"]) == 5


def test_iot_starter_network_rules_have_required_columns(extensions: dict):
    """Each IoT Network Rules starter row has Direction, Port, Protocol, Endpoint, Purpose."""
    required_cols = {"Direction", "Port", "Protocol", "Endpoint", "Purpose"}
    for row in extensions["starter_templates"]["iot"]["Network Rules"]:
        assert required_cols.issubset(set(row.keys())), (
            f"Row missing required columns: {required_cols - set(row.keys())}"
        )


def test_iot_starter_has_auth_methods(extensions: dict):
    """IoT starter template includes Authentication Methods with 2 rows."""
    iot = extensions["starter_templates"]["iot"]
    assert "Authentication Methods" in iot
    assert len(iot["Authentication Methods"]) == 2


def test_iot_starter_has_log_destinations(extensions: dict):
    """IoT starter template includes Log Destinations with 2 rows."""
    iot = extensions["starter_templates"]["iot"]
    assert "Log Destinations" in iot
    assert len(iot["Log Destinations"]) == 2


def test_iot_starter_has_management_interfaces(extensions: dict):
    """IoT starter template includes Management Interfaces with 2 rows."""
    iot = extensions["starter_templates"]["iot"]
    assert "Management Interfaces" in iot
    assert len(iot["Management Interfaces"]) == 2


def test_saas_starter_has_network_rules(extensions: dict):
    """SaaS starter template includes Network Rules with 3 rows."""
    saas = extensions["starter_templates"]["saas"]
    assert "Network Rules" in saas
    assert len(saas["Network Rules"]) == 3


def test_appliance_starter_has_network_rules(extensions: dict):
    """Appliance starter template includes Network Rules with 4 rows."""
    appliance = extensions["starter_templates"]["appliance"]
    assert "Network Rules" in appliance
    assert len(appliance["Network Rules"]) == 4


def test_row_presets_has_expected_sections(extensions: dict):
    """Row presets exist for Industrial Protocols, Certificate Policies, Encryption Capabilities."""
    presets = extensions["row_presets"]
    assert "Industrial Protocols" in presets
    assert "Certificate Policies" in presets
    assert "Encryption Capabilities" in presets


def test_row_preset_structure(extensions: dict):
    """Each row preset has key_column, key_value, and defaults."""
    for section_name, presets in extensions["row_presets"].items():
        for preset in presets:
            assert "key_column" in preset, f"{section_name}: preset missing key_column"
            assert "key_value" in preset, f"{section_name}: preset missing key_value"
            assert "defaults" in preset, f"{section_name}: preset missing defaults"
            assert isinstance(preset["defaults"], dict), f"{section_name}: defaults must be a dict"


@pytest.mark.parametrize(("heading", "row"), _starter_rows())
def test_a_starter_row_holds_only_cells_its_table_shows(heading, row):
    """A cell for a column the table lacks never shows. A select shows "-" for a
    value outside its options, and the export still writes the value."""
    columns = _table_columns()[heading]

    assert sorted(row.keys() - columns.keys()) == []  # Cells for columns the table lacks
    for label, value in row.items():
        kind = columns[label]["col_type"]
        if kind == "select":
            assert value in columns[label]["options"], label
        elif kind == "bool":
            assert value in ("Yes", "No"), label
        elif kind == "number":
            assert value.isdigit(), label


def test_procurement_context_is_dict_of_strings(extensions: dict):
    """Procurement context maps field labels to string explanations."""
    context = extensions["procurement_context"]
    assert isinstance(context, dict)
    assert len(context) >= 3, "Expected at least 3 procurement context entries"
    for key, value in context.items():
        assert isinstance(key, str)
        assert isinstance(value, str)
        assert len(value) > 10, f"Procurement context for {key!r} is too short"


def test_merge_extensions_adds_starter_templates():
    """update_section_data merges starter_templates into section dicts."""
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "wizard"))
    from update_section_data import merge_extensions, serialize_all_sections

    sections = serialize_all_sections()
    extensions = json.loads(_EXTENSIONS_PATH.read_text(encoding="utf-8"))
    merged = merge_extensions(sections, extensions)

    # Find the Network Rules section
    net_rules = next((s for s in merged if s["heading"] == "Network Rules"), None)
    assert net_rules is not None
    assert "starter_templates" in net_rules
    assert "iot" in net_rules["starter_templates"]
    assert len(net_rules["starter_templates"]["iot"]) == 5


def test_merge_extensions_adds_row_presets():
    """update_section_data merges row_presets into section dicts."""
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "wizard"))
    from update_section_data import merge_extensions, serialize_all_sections

    sections = serialize_all_sections()
    extensions = json.loads(_EXTENSIONS_PATH.read_text(encoding="utf-8"))
    merged = merge_extensions(sections, extensions)

    # Find Industrial Protocols section
    ind_proto = next((s for s in merged if s["heading"] == "Industrial Protocols"), None)
    assert ind_proto is not None
    assert "row_presets" in ind_proto
    assert len(ind_proto["row_presets"]) >= 2


def test_merge_extensions_adds_procurement_context():
    """update_section_data merges procurement_context into field help_text."""
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "wizard"))
    from update_section_data import merge_extensions, serialize_all_sections

    sections = serialize_all_sections()
    extensions = json.loads(_EXTENSIONS_PATH.read_text(encoding="utf-8"))
    merged = merge_extensions(sections, extensions)

    # Find a section with Secure Boot field
    for section in merged:
        if not section.get("fields"):
            continue
        for field in section["fields"]:
            if field["label"] == "Secure Boot":
                assert "procurement_context" in field
                assert "procurement" in field["procurement_context"].lower()
                return
    pytest.fail("No section contains a 'Secure Boot' field")
