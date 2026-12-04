# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for tf-validate (techfacts.cli.validate)."""

import copy
import json

import pytest
from click.testing import CliRunner

from techfacts.cli.validate import main
from techfacts.version import SCHEMA_URL

_ARTIFACT = {
    "$schema": SCHEMA_URL,
    "meta": {
        "assurance_level": "SELF_ATTESTED",
        "baseline_standards": ["TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"],
    },
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"sdlc_attestation": True},
    "components": [
        {
            "name": "Gateway OS",
            "type": "OPERATING_SYSTEM",
            "inheritance": ["TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"],
            "security_profiles": {
                "compliance": {
                    "security_contact": "security@example.com",
                    "vulnerability_disclosure_policy_url": "https://example.com/security",
                }
            },
        }
    ],
}


def _artifact(**changes):
    data = copy.deepcopy(_ARTIFACT)
    for dotted, value in changes.items():
        target = data
        *parents, leaf = dotted.split("__")
        for key in parents:
            target = target[key]
        target[leaf] = value
    return data


def _run(tmp_path, data, *args):
    path = tmp_path / "artifact.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(main, [str(path), "--json", *args])
    return result, json.loads(result.output)


def _status(report, name):
    return next(check["status"] for check in report["checks"] if check["name"] == name)


def test_json_output_parses_and_names_each_baseline(tmp_path):
    result, report = _run(tmp_path, _ARTIFACT, "--no-strict")

    assert result.exit_code == 0
    assert report["valid"] is True
    assert _status(report, "Baseline: TF_CORE_V1") == "pass"
    assert _status(report, "Baseline: TF_CRYPTO_ASSURANCE_V1") == "pass"
    assert _status(report, "Format Version") == "pass"


def test_unknown_baseline_fails(tmp_path):
    data = _artifact(meta__baseline_standards=["TF_CORE_V1", "TF_NOT_A_BASELINE"])

    result, report = _run(tmp_path, data, "--no-strict")

    assert result.exit_code == 1
    assert _status(report, "Baseline: TF_NOT_A_BASELINE") == "fail"


def test_component_baseline_missing_from_meta_warns(tmp_path):
    data = _artifact(meta__baseline_standards=["TF_CORE_V1"])

    result, report = _run(tmp_path, data, "--no-strict")

    assert result.exit_code == 0
    assert _status(report, "Baseline Declaration") == "warn"


def test_unsigned_artifact_fails_only_in_strict_mode(tmp_path):
    strict_result, strict_report = _run(tmp_path, _ARTIFACT)
    lenient_result, _ = _run(tmp_path, _ARTIFACT, "--no-strict")

    assert _status(strict_report, "Signatures") == "warn"
    assert strict_result.exit_code == 1
    assert strict_report["valid"] is False
    assert lenient_result.exit_code == 0


def test_unknown_schema_url_warns(tmp_path):
    data = _artifact(**{"$schema": "https://example.com/schemas/v9.9/artifact.json"})

    result, report = _run(tmp_path, data, "--no-strict")

    assert result.exit_code == 0
    assert _status(report, "Format Version") == "warn"


@pytest.mark.parametrize("strict_flag", ["--strict", "--no-strict"])
def test_schema_failure_reports_errors_without_crashing(tmp_path, strict_flag):
    data = _artifact(meta__baseline_standards="TF_CORE_V1")

    result, report = _run(tmp_path, data, strict_flag)

    assert result.exit_code == 1
    assert _status(report, "Schema Validation") == "fail"
    assert "baseline_standards" in next(
        c["message"] for c in report["checks"] if c["name"] == "Schema Validation"
    )


def test_invalid_json_fails(tmp_path):
    result, report = _run(tmp_path, "{not json", "--no-strict")

    assert result.exit_code == 1
    assert _status(report, "JSON Parsing") == "fail"


def _check(report, name):
    return next(check for check in report["checks"] if check["name"] == name)


def test_disclosure_policy_url_from_compliance_profile_passes(tmp_path):
    result, report = _run(tmp_path, _ARTIFACT, "--no-strict")

    check = _check(report, "Vulnerability Disclosure")
    assert check["status"] == "pass"
    assert check["message"] == "Policy URL: https://example.com/security"


def test_disclosure_urls_from_every_component_are_listed_once(tmp_path):
    data = copy.deepcopy(_ARTIFACT)
    first = data["components"][0]
    data["components"] = [
        first,
        {**copy.deepcopy(first), "name": "Gateway App", "type": "APPLICATION"},
        {**copy.deepcopy(first), "name": "Gateway Cloud", "type": "APPLICATION"},
    ]
    data["components"][2]["security_profiles"]["compliance"][
        "vulnerability_disclosure_policy_url"
    ] = "https://example.com/.well-known/security.txt"

    _, report = _run(tmp_path, data, "--no-strict")

    assert _check(report, "Vulnerability Disclosure")["message"] == (
        "Policy URL: https://example.com/.well-known/security.txt, https://example.com/security"
    )


@pytest.mark.parametrize(
    "security_profiles",
    [{}, {"compliance": {"security_contact": "security@example.com"}}],
    ids=["no-compliance-profile", "contact-only"],
)
def test_missing_disclosure_policy_url_warns(tmp_path, security_profiles):
    data = copy.deepcopy(_ARTIFACT)
    data["components"][0]["security_profiles"] = security_profiles

    result, report = _run(tmp_path, data, "--no-strict")

    assert result.exit_code == 0
    check = _check(report, "Vulnerability Disclosure")
    assert check["status"] == "warn"
    assert "vulnerability_disclosure_policy_url" in check["message"]


def test_removed_top_level_disclosure_section_does_not_count(tmp_path):
    """Artifacts keep disclosure data in the compliance profile only."""
    data = copy.deepcopy(_ARTIFACT)
    data["components"][0]["security_profiles"] = {}
    data["vulnerability_disclosure"] = {"policy_url": "https://example.com/security"}

    _, report = _run(tmp_path, data, "--no-strict")

    assert _check(report, "Vulnerability Disclosure")["status"] == "warn"


def test_table_output_escapes_rich_markup(tmp_path):
    data = _artifact(product_identity__vendor="[bold red]Acme[/bold red]")
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    result = CliRunner().invoke(main, [str(path), "--no-strict"])

    assert result.exit_code == 0
    assert "[bold red]Acme[/bold red]" in result.output
