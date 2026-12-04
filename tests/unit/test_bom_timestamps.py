# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""BOM timestamps with and without a UTC offset (TF-CRYPTO-003, TF-VEX-003, TF-VEX-004).

The CBOM and VEX parsers compared timestamps that carry an offset ("Z",
"+02:00") with a local time that carries none, which raised TypeError. The
validation engine recorded an ERROR for the control, and an ERROR leaves no
deviation in the artifact.
"""

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from techfacts.cli.commands.generate_cmd import (
    extract_bom_paths_from_template,
    load_vendor_template,
)
from techfacts.cli.workflows.generate import load_inventory
from techfacts.cli.workflows.validation_runner import ValidationRunner
from techfacts.parsers.cbom_parser import CbomParser
from techfacts.parsers.vex_parser import VexParser
from techfacts.validation.engine import CheckResult

_REPO_ROOT = Path(__file__).resolve().parents[2]
_NOW = datetime.now(UTC)
STYLES = ("z", "offset", "naive")


def _stamp(days: int, style: str) -> str:
    """Return the time ``days`` from now as "...Z", with a +02:00 offset or with no offset."""
    moment = _NOW + timedelta(days=days)
    if style == "z":
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    if style == "offset":
        return moment.astimezone(timezone(timedelta(hours=2))).isoformat()
    return moment.replace(tzinfo=None).isoformat()


def _write(tmp_path: Path, name: str, data: dict) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return str(path)


def _cbom(not_after_by_subject: dict[str, str]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "name": subject,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": subject,
                        "issuerName": "CN=Test CA",
                        "notValidBefore": _stamp(-400, "z"),
                        "notValidAfter": not_after,
                    },
                },
            }
            for subject, not_after in not_after_by_subject.items()
        ],
    }


def _cyclonedx_vex(timestamp, vulnerabilities=()) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"timestamp": timestamp},
        "vulnerabilities": list(vulnerabilities),
    }


def _csaf_vex(release_date, vulnerabilities=()) -> dict:
    return {
        "document": {"tracking": {"current_release_date": release_date}},
        "vulnerabilities": list(vulnerabilities),
    }


def test_parse_timestamp_reads_a_missing_offset_as_utc():
    from techfacts.parsers.timestamps import parse_timestamp

    expected = datetime(2026, 1, 10, tzinfo=UTC)
    assert parse_timestamp("2026-01-10T00:00:00Z") == expected
    assert parse_timestamp("2026-01-10T02:00:00+02:00") == expected
    assert parse_timestamp("2026-01-10T00:00:00") == expected
    assert parse_timestamp("2026-01-10") == expected
    assert parse_timestamp("2026-01-10T00:00:00").tzinfo is UTC


@pytest.mark.parametrize("value", ["soon", "", 12345, None])
def test_parse_timestamp_rejects_a_value_that_is_not_a_timestamp(value):
    from techfacts.parsers.timestamps import parse_timestamp

    with pytest.raises(ValueError):
        parse_timestamp(value)


@pytest.mark.parametrize("style", STYLES)
def test_expiring_certificates_read_any_offset(tmp_path, style):
    cbom = _write(
        tmp_path,
        "cbom.json",
        _cbom(
            {
                "CN=expired": _stamp(-30, style),
                "CN=soon": _stamp(30, style),
                "CN=later": _stamp(400, style),
            }
        ),
    )

    expiring = CbomParser.get_expiring_certificates(cbom, days_threshold=90)

    assert {c["subject"]: c["expired"] for c in expiring} == {"CN=expired": True, "CN=soon": False}


@pytest.mark.parametrize("style", STYLES)
def test_certificate_chain_reads_any_offset(tmp_path, style):
    expired = _write(tmp_path, "expired.json", _cbom({"CN=expired": _stamp(-30, style)}))
    valid = _write(tmp_path, "valid.json", _cbom({"CN=valid": _stamp(400, style)}))

    assert CbomParser.validate_certificate_chain(expired)["issues"] == [
        "Certificate expired: CN=expired"
    ]
    assert CbomParser.validate_certificate_chain(valid)["issues"] == []


@pytest.mark.parametrize("style", STYLES)
@pytest.mark.parametrize("build", [_cyclonedx_vex, _csaf_vex], ids=["cyclonedx", "csaf"])
def test_vex_freshness_reads_any_offset(tmp_path, build, style):
    fresh = _write(tmp_path, "fresh.json", build(_stamp(-10, style)))
    stale = _write(tmp_path, "stale.json", build(_stamp(-200, style)))

    fresh_result = VexParser.validate_vex_freshness(fresh, max_age_days=180)
    stale_result = VexParser.validate_vex_freshness(stale, max_age_days=180)

    assert (fresh_result["fresh"], fresh_result["age_days"]) == (True, 10)
    assert (stale_result["fresh"], stale_result["age_days"]) == (False, 200)


@pytest.mark.parametrize("value", [12345, "soon"])
def test_vex_freshness_reports_a_timestamp_it_cannot_read(tmp_path, value):
    vex = _write(tmp_path, "vex.json", _cyclonedx_vex(value))

    assert VexParser.validate_vex_freshness(vex) == {
        "fresh": False,
        "age_days": None,
        "last_updated": None,
        "issues": [f"Invalid date format: {value}"],
    }


@pytest.mark.parametrize("style", STYLES)
def test_stale_investigations_read_any_offset(tmp_path, style):
    cyclonedx = _cyclonedx_vex(
        _stamp(-1, "z"),
        [
            {
                "id": "CVE-2026-0001",
                "analysis": {"state": "in_triage"},
                "updated": _stamp(-120, style),
            },
            {
                "id": "CVE-2026-0002",
                "analysis": {"state": "in_triage"},
                "updated": _stamp(-5, style),
            },
        ],
    )
    csaf = _csaf_vex(
        _stamp(-1, "z"),
        [
            {
                "cve": "CVE-2026-0003",
                "discovery_date": _stamp(-120, style),
                "product_status": {"under_investigation": ["PROD-1"]},
            },
            {
                "cve": "CVE-2026-0004",
                "discovery_date": _stamp(-5, style),
                "product_status": {"under_investigation": ["PROD-1"]},
            },
        ],
    )

    for name, document, stale_cve in (
        ("cyclonedx.json", cyclonedx, "CVE-2026-0001"),
        ("csaf.json", csaf, "CVE-2026-0003"),
    ):
        stale = VexParser.get_stale_investigations(
            _write(tmp_path, name, document), max_age_days=90
        )
        assert [(s["cve_id"], s["days_investigating"]) for s in stale] == [(stale_cve, 120)]


def test_resolved_vulnerabilities_are_not_stale_investigations(tmp_path):
    """Only open investigations count for TF-VEX-003, however old a resolved entry is."""
    old = _stamp(-400, "z")
    cyclonedx = _cyclonedx_vex(
        _stamp(-1, "z"),
        [
            {"id": f"CVE-2026-01{i:02d}", "analysis": {"state": state}, "updated": old}
            for i, state in enumerate(
                ("not_affected", "false_positive", "resolved", "exploitable", "in_triage")
            )
        ],
    )
    csaf = _csaf_vex(
        _stamp(-1, "z"),
        [
            {
                "cve": "CVE-2026-0200",
                "discovery_date": old,
                "product_status": {"known_not_affected": ["PROD-1"]},
                "remediations": [{"category": "workaround", "date": old}],
            },
            {
                "cve": "CVE-2026-0201",
                "discovery_date": old,
                "product_status": {"known_affected": ["PROD-1"]},
                "remediations": [{"category": "no_fix_planned", "date": old}],
            },
            {
                "cve": "CVE-2026-0202",
                "release_date": old,
                "product_status": {"under_investigation": ["PROD-1"]},
            },
            {"cve": "CVE-2026-0203", "product_status": {"under_investigation": ["PROD-1"]}},
        ],
    )

    def stale_ids(name: str, document: dict) -> list[str]:
        path = _write(tmp_path, name, document)
        return [s["cve_id"] for s in VexParser.get_stale_investigations(path, max_age_days=90)]

    assert stale_ids("cyclonedx.json", cyclonedx) == ["CVE-2026-0104"]
    assert stale_ids("csaf.json", csaf) == ["CVE-2026-0202"]


@pytest.mark.parametrize(
    "template_name",
    [
        "gold-standard-full-coverage.json",
        "ot-moxa-iot-gateway-intent-only.json",
        "ot-rockwell-factorytalk-hmi-intent-only.json",
        "ot-siemens-s7-1500-plc-intent-only.json",
    ],
)
def test_example_boms_leave_no_check_errors(monkeypatch, template_name):
    monkeypatch.chdir(_REPO_ROOT)  # BOM paths must resolve inside the working directory
    path = str(_REPO_ROOT / "examples" / "templates" / template_name)
    template = load_vendor_template(path)
    bom_paths = extract_bom_paths_from_template(template, path)
    inventory = load_inventory(
        bom_paths["sbom"], bom_paths["vex"], template, False, tuple(bom_paths["bom_files"])
    )
    assert inventory.cbom_ref and inventory.vex_ref

    runner = ValidationRunner()
    for baseline_id in ("TF_CRYPTO_ASSURANCE_V1", "TF_VEX_VALIDATION_V1"):
        result = runner.run_validation(baseline_id, inventory, template)
        errors = [r.message for r in result.check_results if r.status == CheckResult.ERROR]
        assert errors == []
