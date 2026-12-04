# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Every key a shipped or generated template uses names a profile field.

The artifact stores only the fields the profile models define. A template key
with no field loses the vendor's answer without a word, so each template we
ship or generate must use the model's names.
"""

import json
import re
import typing
from pathlib import Path

import pytest
from pydantic import BaseModel, TypeAdapter

from techfacts.cli import md_parser
from techfacts.cli.init import (
    _build_blank_minimal_markdown,
    _build_blank_minimal_template,
    _build_minimal_from_archetype,
    _build_minimal_markdown_from_archetype,
    _build_typed_markdown,
)
from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.product_archetypes import ARCHETYPES
from techfacts.cli.profile_factory import (
    SecurityProfilesFactory,
    _field_keys,
    _model_in,
    _sanitize_template_data,
    unknown_template_keys,
)
from techfacts.cli.template_sections import ALL_SECTIONS, ProductType
from techfacts.models.artifact import (
    ObservabilityProfile,
    ProductIdentity,
    SecurityProfiles,
    TimeSyncConfig,
    VendorGovernance,
)
from techfacts.validation import SystemInventory
from techfacts.validation.file_loaders import template_profiles

ROOT = Path(__file__).resolve().parents[3]

TEMPLATE_FILES = sorted(
    [
        *(p.relative_to(ROOT).as_posix() for p in (ROOT / "examples" / "templates").glob("*.json")),
        *(p.relative_to(ROOT).as_posix() for p in (ROOT / "examples" / "templates").glob("*.md")),
        "techfacts-template.md",
        "techfacts-template.json",
        "techfacts-minimal-template.json",
    ]
)


def dropped_keys(template: dict[str, typing.Any]) -> list[str]:
    """Template keys under the security profiles that the artifact drops."""
    profiles = template_profiles(template)
    found = unknown_template_keys(profiles)
    # A template without a security_profiles object lists its profiles beside
    # the other sections (product_identity, disclosures), so only a
    # security_profiles object shows a section name that is not a profile
    if profiles is not template:
        fields = _field_keys(SecurityProfiles.model_fields)
        found += [name for name in profiles if not name.startswith("_") and name not in fields]
    return sorted(found)


def _filled(markdown: str) -> str:
    """Answer every TODO and blank field so the parser keeps each key.

    The parser drops a TODO answer ("TODO: Your company name") as unfilled.
    """
    markdown = re.sub(r"\bTODO\b(:[^|\n]*)?", "x", markdown)
    return re.sub(r"^(- \*\*[^*\n]+:\*\*)[ \t]*$", r"\1 x", markdown, flags=re.MULTILINE)


def _load(rel: str) -> dict[str, typing.Any]:
    path = ROOT / rel
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".md":
        return parse_markdown_string(_filled(text))
    return json.loads(text)


@pytest.mark.parametrize("rel", TEMPLATE_FILES)
def test_shipped_template_uses_profile_field_names(rel):
    assert dropped_keys(_load(rel)) == []


@pytest.mark.parametrize("product_type", list(ProductType), ids=lambda t: t.value)
def test_typed_template_uses_profile_field_names(product_type):
    markdown = _filled(_build_typed_markdown(product_type))
    assert dropped_keys(parse_markdown_string(markdown)) == []


def test_blank_minimal_templates_use_profile_field_names():
    assert dropped_keys(_build_blank_minimal_template()) == []
    assert dropped_keys(parse_markdown_string(_filled(_build_blank_minimal_markdown()))) == []


@pytest.mark.parametrize("archetype_id", sorted(ARCHETYPES))
def test_archetype_templates_use_profile_field_names(archetype_id):
    archetype = ARCHETYPES[archetype_id]
    assert dropped_keys(archetype.get_template()) == []
    assert dropped_keys(_build_minimal_from_archetype(archetype)) == []
    markdown = _filled(_build_minimal_markdown_from_archetype(archetype))
    assert dropped_keys(parse_markdown_string(markdown)) == []


def _section_model(json_path: str) -> type[BaseModel] | None:
    """The model a template section fills."""
    top_level = {"product_identity": ProductIdentity, "vendor_governance": VendorGovernance}
    if json_path in top_level:
        return top_level[json_path]
    parts = json_path.split(".")
    if parts[0] != "security_profiles" or len(parts) < 2:
        return None
    model: type[BaseModel] | None = SecurityProfiles
    for part in parts[1:]:
        fields = _field_keys(model.model_fields)
        if part not in fields:
            return None
        model = _model_in(model.model_fields[fields[part]].annotation)
        if model is None:
            return None
    return model


def _options() -> list[tuple[str, str, str, str]]:
    """(section heading, field label, json key, option) for every select option."""
    cases = []
    for section in ALL_SECTIONS:
        entries = [
            (f.label, f.options, md_parser._normalize_key(f.label)) for f in section.fields or ()
        ]
        entries += [
            (c.label, c.options, md_parser._normalize_column(c.label))
            for c in section.table_columns or ()
        ]
        for label, options, key in entries:
            for option in options or ():
                cases.append((section.heading, label, key, option))
    return cases


@pytest.mark.parametrize(
    ("heading", "label", "key", "option"),
    _options(),
    ids=lambda v: v if isinstance(v, str) else None,
)
def test_template_option_is_a_value_the_field_accepts(heading, label, key, option):
    """Each wizard and tf-init option is a value the profile stores.

    One value the field rejects drops the whole profile from the artifact.
    """
    section = next(s for s in ALL_SECTIONS if s.heading == heading)
    if section.json_path == "security_profiles.security.kernel_hardening_flags":
        # The model keys this table by flag name (kernel_flags_from_rows)
        row = {"flag": "ASLR", "enabled": True, key: md_parser._coerce_value(key, option)}
        profiles = SecurityProfilesFactory().build_from_inventory(
            SystemInventory(), {"security": {"kernel_hardening_flags": [row]}}
        )
        assert profiles.security is not None
        assert profiles.security.kernel_hardening_flags
        return
    model = _section_model(section.json_path)
    assert model is not None, f"{heading}: no model for {section.json_path}"
    fields = _field_keys(model.model_fields)
    if model is ObservabilityProfile and key in ("protocol", "external_time_source"):
        model, fields = TimeSyncConfig, _field_keys(TimeSyncConfig.model_fields)
    assert key in fields, f"{heading} / {label}: {key!r} is not a {model.__name__} field"
    if option in ("N/A", "None") and key not in ("method", "algorithm"):
        # "N/A" and "None" leave the field undeclared
        return
    raw = md_parser._coerce_value(key, option)
    value = _sanitize_template_data({key: raw}, model.model_fields)[key]
    # The field's bounds (ge, le) live in its FieldInfo, beside the annotation
    field = model.model_fields[fields[key]]
    TypeAdapter(typing.Annotated[field.annotation, field]).validate_python(value)


def test_dropped_keys_finds_a_key_the_model_lacks():
    template = {
        "security_profiles": {
            "security": {"tls_enforced": True, "has_tpm": True},
            "connectivity": {"network_requirements": [{"direction": "inbound", "port": 443}]},
            "ai_transparency": {"contains_ai/ml": True, "model_purpose": "x", "notes": "y"},
            "network_policy": {},
        }
    }
    assert dropped_keys(template) == [
        "ai_transparency.notes",
        "connectivity.network_requirements[].port",
        "network_policy",
        "security.has_tpm",
    ]


def test_factory_warns_about_template_keys_it_drops():
    profiles = {
        "security": {"tls_enforced": True, "has_tpm": True, "_comment": "x"},
        "physical": {"has_tpm": True},
    }
    with pytest.warns(UserWarning, match=r"leaves out 1 template key .*: security\.has_tpm$"):
        SecurityProfilesFactory().build_from_inventory(SystemInventory(), profiles)


def _dropped_key_warnings(recwarn) -> list[str]:
    return [str(w.message) for w in recwarn if "name no profile field" in str(w.message)]


def test_factory_does_not_warn_about_bom_keys(recwarn):
    # The BOM aggregator writes keys the checkers read and the profiles lack
    inventory = SystemInventory(profile_data={"lifecycle": {"installed_packages": []}})
    SecurityProfilesFactory().build_from_inventory(
        inventory, {"lifecycle": {"eol_date": "2030-01-01"}}
    )
    assert _dropped_key_warnings(recwarn) == []


# minimal-template.md is a blank form; its hints ("e.g., 30") are not answers
FILLED_EXAMPLES = [r for r in TEMPLATE_FILES if r.startswith("examples/") and "minimal" not in r]


@pytest.mark.parametrize("rel", FILLED_EXAMPLES)
def test_example_builds_every_profile_and_keeps_each_key(rel, recwarn, capsys):
    text = (ROOT / rel).read_text(encoding="utf-8")
    template = json.loads(text) if rel.endswith(".json") else parse_markdown_string(text)
    SecurityProfilesFactory().build_from_inventory(SystemInventory(), template_profiles(template))
    assert _dropped_key_warnings(recwarn) == []
    # One value a field rejects drops the whole profile
    assert [str(w.message) for w in recwarn if "Could not build" in str(w.message)] == []
    assert "Could not build" not in capsys.readouterr().out
