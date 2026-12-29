# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

import json
from pathlib import Path

from techfacts.baselines.registry import BaselineControl
from techfacts.validation.checkers.core_bom_validators import SBOMPresenceChecker
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import (
    SystemInventory,
    build_inventory_from_multiple_boms,
    load_sbom_from_file,
)


def _control() -> BaselineControl:
    return BaselineControl(
        control_id="TF-CORE-013",
        category="CORE",
        title="SBOM presence",
        description="Check the supplied SBOM",
        severity="HIGH",
    )


def test_direct_cyclonedx_summary_passes_presence_checker(tmp_path):
    path = tmp_path / "product-sbom.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": "demo-lib",
                        "version": "1.0.0",
                        "purl": "pkg:pypi/demo-lib@1.0.0",
                        "licenses": [{"license": {"id": "MIT"}}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_sbom_from_file(str(path))
    inventory = SystemInventory()
    inventory.sbom_ref = str(path)
    inventory.sbom_format = loaded["format"]
    inventory.sbom_summary = loaded["summary"]

    result = SBOMPresenceChecker(_control()).check(inventory)

    assert result.status is CheckResult.PASS
    assert result.details["component_count"] == 1
    assert result.details["license_count"] == 1


def test_minimal_cyclonedx_fixture_passes_real_loader_and_checker():
    path = Path(__file__).parents[3] / "examples/bom/minimal-cyclonedx-sbom.json"
    loaded = load_sbom_from_file(str(path))
    inventory = SystemInventory()
    inventory.sbom_ref = str(path)
    inventory.sbom_format = loaded["format"]
    inventory.sbom_summary = loaded["summary"]

    result = SBOMPresenceChecker(_control()).check(inventory)

    assert result.status is CheckResult.PASS
    assert loaded["summary"]["total_components"] == 1
    assert result.details["component_count"] == 1
    assert result.details["license_count"] == 1
    assert any("Low component count" in issue for issue in result.details["quality_issues"])


def test_minimal_spdx_fixture_passes_tf_generate_loader_and_checker():
    path = Path(__file__).parents[3] / "examples/bom/minimal-spdx-sbom.json"
    inventory = build_inventory_from_multiple_boms([{"path": str(path)}])

    result = SBOMPresenceChecker(_control()).check(inventory)

    assert inventory.sbom_format == "spdx"
    assert result.status is CheckResult.PASS
    assert result.details["component_count"] == 1
    assert result.details["license_count"] == 1
    assert any("Low component count" in issue for issue in result.details["quality_issues"])


def test_minimal_spdx_fixture_passes_real_loader_and_checker():
    path = Path(__file__).parents[3] / "examples/bom/minimal-spdx-sbom.json"
    loaded = load_sbom_from_file(str(path))
    inventory = SystemInventory()
    inventory.sbom_ref = str(path)
    inventory.sbom_format = loaded["format"]
    inventory.sbom_summary = loaded["summary"]

    result = SBOMPresenceChecker(_control()).check(inventory)

    assert loaded["format"] == "spdx"
    assert result.status is CheckResult.PASS
    assert loaded["summary"]["total_components"] == 1
    assert result.details["license_count"] == 1


def test_aggregate_summary_passes_presence_checker():
    inventory = SystemInventory()
    inventory.sbom_ref = "product-sbom.json"
    inventory.sbom_format = "cyclonedx"
    inventory.sbom_summary = {"component_count": 1, "licenses": ["MIT"]}

    result = SBOMPresenceChecker(_control()).check(inventory)

    assert result.status is CheckResult.PASS
    assert result.details["component_count"] == 1
    assert result.details["license_count"] == 1


def _check_sbom_file(tmp_path, document: dict):
    path = tmp_path / "product-sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    loaded = load_sbom_from_file(str(path))
    inventory = SystemInventory()
    inventory.sbom_ref = str(path)
    inventory.sbom_format = loaded["format"]
    inventory.sbom_summary = loaded["summary"]
    return SBOMPresenceChecker(_control()).check(inventory)


def test_sbom_file_without_components_still_fails_presence_checker(tmp_path):
    result = _check_sbom_file(tmp_path, {"bomFormat": "CycloneDX", "specVersion": "1.5"})

    assert result.status is CheckResult.FAIL
    assert result.details["component_count"] == 0


def test_sbom_file_without_licenses_passes_with_a_quality_issue(tmp_path):
    result = _check_sbom_file(
        tmp_path,
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [{"type": "library", "name": "demo-lib", "version": "1.0.0"}],
        },
    )

    assert result.status is CheckResult.PASS
    assert result.details["license_count"] == 0
    assert "No license information found in SBOM" in result.details["quality_issues"]
