# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-validate-template reads templates as tf-generate does and reports what it would drop."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.validate_template import check_template, main

_TEMPLATES = Path(__file__).resolve().parents[3] / "examples" / "templates"


def _gold() -> dict:
    return json.loads((_TEMPLATES / "gold-standard-full-coverage.json").read_text())


def _run(path: Path, *args: str):
    return CliRunner().invoke(main, [str(path), *args])


@pytest.mark.parametrize(
    "name", ["gold-standard-full-coverage.md", "gold-standard-full-coverage.json"]
)
def test_the_gold_standard_template_passes_in_both_formats(name):
    result = _run(_TEMPLATES / name, "--json")

    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report == {"valid": True, "errors": [], "warnings": []}


def test_a_profile_the_builders_reject_is_an_error_naming_the_field(tmp_path):
    template = _gold()
    template["security_profiles"]["security"]["session_timeout_minutes"] = "soon"
    path = tmp_path / "t.json"
    path.write_text(json.dumps(template))

    result = _run(path, "--json")

    assert result.exit_code == 1
    errors = json.loads(result.output)["errors"]
    assert len(errors) == 1
    assert errors[0].startswith("Could not build SecurityProfile")
    assert "session_timeout_minutes: Input should be a valid integer" in errors[0]
    assert "\n" not in errors[0] and "[type=" not in errors[0]


def test_no_strict_exits_0_with_errors(tmp_path):
    path = tmp_path / "t.json"
    path.write_text(json.dumps({"vendor_governance": {}}))

    assert _run(path).exit_code == 1
    assert _run(path, "--no-strict").exit_code == 0


def test_profiles_at_the_top_level_are_checked(tmp_path):
    template = _gold()
    profiles = template.pop("security_profiles")
    profiles["security"]["session_timeout_minutes"] = "soon"
    template.update(profiles)

    report = check_template(template)

    assert [e.split(":")[0] for e in report.errors] == ["Could not build SecurityProfile"]


def test_a_missing_section_is_an_error_and_blank_required_fields_are_named():
    template = _gold()
    del template["product_identity"]

    report = check_template(template)

    assert report.errors == [
        "Vendor template missing required fields: product_identity "
        "(fill in Vendor, Product Name, Version)"
    ]
    assert "Required field missing: Vendor in Product Identity" in report.warnings


def test_unknown_keys_and_dropped_values_are_warnings():
    template = _gold()
    template["security_profiles"]["security"]["has_tpm_chip"] = True
    template["security_profiles"]["compliance"]["incident_notification_hours"] = "e.g., 72"

    report = check_template(template)

    assert report.valid
    assert any("security.has_tpm_chip" in w for w in report.warnings)
    assert any("incident_notification_hours" in w for w in report.warnings)


def test_the_check_leaves_the_template_unchanged():
    template = _gold()
    template["security_profiles"]["connectivity"]["wireless_capabilities"] = [
        {"technology": "wifi", "enabled": True}
    ]
    before = json.dumps(template, sort_keys=True)

    check_template(template)

    assert json.dumps(template, sort_keys=True) == before


@pytest.mark.parametrize("template", [[], "text", {"security_profiles": "connectivity"}])
def test_a_template_of_the_wrong_shape_is_an_error_not_a_crash(template):
    report = check_template(template)

    assert not report.valid


def test_a_file_that_is_not_json_is_one_error(tmp_path):
    path = tmp_path / "t.json"
    path.write_text("{not json")

    result = _run(path, "--json")

    assert result.exit_code == 1
    assert json.loads(result.output)["errors"][0].startswith("Cannot read t.json:")


def test_the_text_report_escapes_template_text(tmp_path):
    template = _gold()
    template["security_profiles"]["security"]["[red]x[/red]"] = 1
    path = tmp_path / "t.json"
    path.write_text(json.dumps(template))

    result = _run(path)

    assert result.exit_code == 0
    assert "security.[red]x[/red]" in result.output
