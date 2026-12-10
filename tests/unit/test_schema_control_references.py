# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The baselines and controls that the schema, the source and the tests name exist.

A baseline or control that the published schema names on a field checks that
field. A docstring, comment or message in the source that names a control as
an example names one that ships, and so does a test fixture.
"""

import inspect
import json
import re
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.validation_runner import ValidationRunner
from techfacts.schema import artifact_json_schema
from techfacts.validation import SystemInventory, ValidationEngine

# A baseline ID (TF_CORE_V1) or a control ID (TF-NET-002, TF-SL-FR1-CR1.1). A
# control ID has three parts or more, so "TF-M" (Trusted Firmware-M) is not one.
_REFERENCE = re.compile(r"\bTF_[A-Z0-9_]*?_V\d+\b|\bTF-[A-Z0-9]+(?:[-.][A-Z0-9]+)+")

# The names a checker reads: the quoted snake_case words in its source
_QUOTED_NAME = re.compile(r"[\"']([a-z_][a-z0-9_]*)[\"']")

# JSON Schema keywords. The other keys of a property come from the model's
# json_schema_extra metadata, where a baseline or control ID is a claim that it
# checks the field: validation_baseline, why_we_need_this, if_value_is.
_SCHEMA_KEYWORDS = {
    "$ref",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "default",
    "description",
    "enum",
    "examples",
    "exclusiveMaximum",
    "exclusiveMinimum",
    "format",
    "items",
    "maxItems",
    "maxLength",
    "maximum",
    "minItems",
    "minLength",
    "minimum",
    "oneOf",
    "pattern",
    "prefixItems",
    "properties",
    "required",
    "title",
    "type",
    "uniqueItems",
}


@cache
def _schema() -> dict[str, Any]:
    return artifact_json_schema()


@cache
def _registry() -> BaselineRegistry:
    return BaselineRegistry(BaselineRegistry.get_bundled_registry_path(), load_plugins=False)


@cache
def _controls_by_baseline() -> dict[str, frozenset[str]]:
    registry = _registry()
    return {
        baseline_id: frozenset(registry.get_baseline(baseline_id).get_all_controls())
        for baseline_id in registry.list_baselines()
    }


@cache
def _checkers() -> dict[str, type]:
    """The checker class tf-generate registers for each control, with a template present."""
    runner = ValidationRunner(BaselineRegistry.get_bundled_registry_path())
    template = {"product_identity": {"product_type": "iot"}}
    found: dict[str, type] = {}
    for baseline_id in _controls_by_baseline():
        baseline = runner._get_baseline(baseline_id)
        engine = ValidationEngine(baseline)
        runner._register_checkers(engine, baseline, baseline_id, template, SystemInventory())
        found.update({cid: type(checker) for cid, checker in engine.checkers.items()})
    return found


def _names_read(control_ids: frozenset[str] | set[str]) -> set[str]:
    checkers = _checkers()
    return {
        name
        for cid in control_ids
        if cid in checkers
        for name in _QUOTED_NAME.findall(inspect.getsource(checkers[cid]))
    }


def _claims() -> list[tuple[str, str, str]]:
    """(object, field, ID) for each ID in a property's metadata."""
    schema = _schema()
    objects = {**schema.get("$defs", {}), "TechFactsArtifact": schema}
    found = []
    for object_name, definition in sorted(objects.items()):
        for field, prop in sorted(definition.get("properties", {}).items()):
            metadata = {k: v for k, v in prop.items() if k not in _SCHEMA_KEYWORDS}
            for ref in sorted(set(_REFERENCE.findall(json.dumps(metadata)))):
                found.append((object_name, field, ref))
    return found


def _held_fields(object_name: str, field: str) -> set[str]:
    """The fields of the object a property holds, alone or in a list."""
    schema = _schema()
    objects = {**schema.get("$defs", {}), "TechFactsArtifact": schema}
    prop = json.dumps(objects[object_name]["properties"][field])
    held = re.findall(r'"\$ref": "#/\$defs/([^"]+)"', prop)
    return {name for ref in held for name in objects.get(ref, {}).get("properties", {})}


def test_every_baseline_and_control_the_schema_names_exists():
    known = set(_controls_by_baseline())
    for controls in _controls_by_baseline().values():
        known |= controls

    named = set(_REFERENCE.findall(json.dumps(_schema())))

    assert sorted(named - known) == []


_REPO = Path(__file__).resolve().parents[2]
_SOURCE = _REPO / "src" / "techfacts"
_TESTS = _REPO / "tests"
# A plugin baseline takes an ID of its own under these prefixes, and the plugin
# docstrings and messages give examples of them
_PLUGIN_PREFIXES = ("TF_CUSTOM_", "TF-CUSTOM-")
# A note on a baseline that no longer ships
_RETIRED = {"TF_AI_TRANSPARENCY_V1"}
# IDs that no baseline has, which tests use to check how the code treats an
# unknown ID: tf-baselines on an unknown baseline, and the scan below
_UNKNOWN_ON_PURPOSE = {"TF_NOPE_V9", "TF-NOPE-001"}
# A character that continues a match into a longer token: TF-SL-FR{fr} in an
# f-string, TF-SL-FR\d in a pattern, TF-SL-FRn in a docstring
_CONTINUED = re.compile(r"[\w{\\]")


def _unknown_references(root: Path, allowed: set[str]) -> list[str]:
    """Each ID under root that names no shipped baseline or control."""
    known = set(_controls_by_baseline()) | allowed
    for controls in _controls_by_baseline().values():
        known |= controls
    return [
        f"{path.relative_to(root)}:{number}: {match.group()}"
        for path in sorted(root.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        for match in _REFERENCE.finditer(line)
        if match.group() not in known
        and not match.group().startswith(_PLUGIN_PREFIXES)
        and not _CONTINUED.match(line, match.end())
    ]


def test_every_baseline_and_control_the_source_names_exists():
    assert _unknown_references(_SOURCE, _RETIRED) == []


def test_every_baseline_and_control_the_tests_name_exists():
    assert _unknown_references(_TESTS, _RETIRED | _UNKNOWN_ON_PURPOSE) == []


def test_the_scan_reports_only_ids_that_do_not_ship(tmp_path):
    (tmp_path / "fixture.py").write_text(
        'ids = ["TF-CORE-013", "TF-NOPE-001", "TF_CUSTOM_A_V1", "TF_NOPE_V9"]\n'
        'name = f"TF-SL-FR{fr}-CR1.1"\n'
        'pattern = r"TF-SL-FR\\d-CR\\d"  # TF-SL-FRn-CRn\n',
        encoding="utf-8",
    )

    assert _unknown_references(tmp_path, {"TF_NOPE_V9"}) == ["fixture.py:1: TF-NOPE-001"]


def test_the_reference_pattern_finds_both_kinds_of_id():
    text = "TF_CORE_V1-TF-CORE-013, TF-SL-FR1-CR1.1 and TF-NET-002. ARM TrustZone with TF-M"

    assert _REFERENCE.findall(text) == [
        "TF_CORE_V1",
        "TF-CORE-013",
        "TF-SL-FR1-CR1.1",
        "TF-NET-002",
    ]


@pytest.mark.parametrize(("object_name", "field", "ref"), _claims())
def test_a_named_control_checks_the_field(object_name, field, ref):
    controls_by_baseline = _controls_by_baseline()
    if ref in controls_by_baseline:
        # A baseline checks a field, or the fields of the objects it holds
        read = _names_read(controls_by_baseline[ref])
        assert read & ({field} | _held_fields(object_name, field)), (
            f"{object_name}.{field} names {ref}, and no checker of {ref} reads it"
        )
    else:
        assert ref in _checkers(), f"{object_name}.{field} names {ref}, which has no checker"
        assert field in _names_read({ref}), (
            f"{object_name}.{field} names {ref}, whose checker does not read {field}"
        )
