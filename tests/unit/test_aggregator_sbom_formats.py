# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""SBOMs as Syft and Trivy write them reach the aggregator intact.

Trivy puts "vulnerabilities": [] in every CycloneDX SBOM it writes, and Syft
lists a dozen CPE references before the purl in its SPDX output. Both shapes
came from running those tools on a small project.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from techfacts.baselines.registry import BaselineControl
from techfacts.bom.aggregator import BomAggregator, detect_bom_type
from techfacts.bom.types import BomType
from techfacts.validation.checkers.core_bom_validators import SBOMPresenceChecker
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import build_inventory_from_multiple_boms

_CLICK_PURL = "pkg:pypi/click@8.1.7"
_CLICK_CPE = "cpe:2.3:a:python-click:python-click:8.1.7:*:*:*:*:*:*:*"


def _cyclonedx(**extra: Any) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {"type": "library", "name": "click", "version": "8.1.7", "purl": _CLICK_PURL}
        ],
        **extra,
    }


def _spdx_package(**fields: Any) -> dict[str, Any]:
    return {"name": "click", "SPDXID": "SPDXRef-click", "versionInfo": "8.1.7", **fields}


def _spdx(*packages: dict[str, Any]) -> dict[str, Any]:
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo",
        "packages": list(packages),
    }


def _write(tmp_path: Path, document: dict[str, Any]) -> str:
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


def _lifecycle(tmp_path: Path, document: dict[str, Any]) -> dict[str, Any]:
    profile = BomAggregator().aggregate_boms([{"path": _write(tmp_path, document), "type": None}])
    lifecycle: dict[str, Any] = profile["lifecycle"]
    return lifecycle


def _presence_check(tmp_path: Path, document: dict[str, Any]):
    inventory = build_inventory_from_multiple_boms([{"path": _write(tmp_path, document)}])
    control = BaselineControl(
        control_id="TF-CORE-013",
        category="CORE",
        title="SBOM presence",
        description="Check the supplied SBOM",
        severity="HIGH",
    )
    return SBOMPresenceChecker(control).check(inventory)


def test_cyclonedx_with_components_and_an_empty_vulnerabilities_list_is_an_sbom():
    assert detect_bom_type(_cyclonedx(vulnerabilities=[])) is BomType.SBOM


def test_cyclonedx_with_vulnerability_entries_is_a_vex():
    assert detect_bom_type(_cyclonedx(vulnerabilities=[{"id": "CVE-2024-0001"}])) is BomType.VEX


def test_cyclonedx_with_an_empty_vulnerabilities_list_and_no_components_is_a_vex():
    document = {"bomFormat": "CycloneDX", "specVersion": "1.5", "vulnerabilities": []}

    assert detect_bom_type(document) is BomType.VEX


def test_trivy_style_sbom_passes_the_presence_check(tmp_path):
    result = _presence_check(tmp_path, _cyclonedx(vulnerabilities=[]))

    assert result.status is CheckResult.PASS
    assert result.details["component_count"] == 1


def test_spdx_package_reads_purl_and_cpe_by_reference_type(tmp_path):
    package = _spdx_package(
        externalRefs=[
            {
                "referenceCategory": "SECURITY",
                "referenceType": "cpe23Type",
                "referenceLocator": _CLICK_CPE,
            },
            {
                "referenceCategory": "SECURITY",
                "referenceType": "cpe23Type",
                "referenceLocator": "cpe:2.3:a:click:click:8.1.7:*:*:*:*:*:*:*",
            },
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": _CLICK_PURL,
            },
        ]
    )

    [component] = _lifecycle(tmp_path, _spdx(package))["critical_components"]

    assert component["purl"] == _CLICK_PURL
    assert component["cpe"] == _CLICK_CPE
    assert component["ecosystem"] == "pypi"


def test_spdx_package_with_only_a_cpe_has_no_purl(tmp_path):
    package = _spdx_package(
        externalRefs=[
            {
                "referenceCategory": "SECURITY",
                "referenceType": "cpe23Type",
                "referenceLocator": _CLICK_CPE,
            }
        ]
    )

    [component] = _lifecycle(tmp_path, _spdx(package))["critical_components"]

    assert component["purl"] is None
    assert component["cpe"] == _CLICK_CPE


@pytest.mark.parametrize(
    ("concluded", "declared", "expected"),
    [
        ("MIT", "Apache-2.0", ["MIT"]),
        ("NOASSERTION", "Apache-2.0", ["Apache-2.0"]),
        ("NONE", "NOASSERTION", []),
        ("NOASSERTION", "NOASSERTION", []),
    ],
)
def test_spdx_license_fields_skip_noassertion_and_none(tmp_path, concluded, declared, expected):
    package = _spdx_package(
        licenseConcluded=concluded,
        licenseDeclared=declared,
        externalRefs=[
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": _CLICK_PURL,
            }
        ],
    )

    assert _lifecycle(tmp_path, _spdx(package))["licenses"] == expected


def test_spdx_sbom_with_only_noassertion_licenses_passes_with_a_quality_issue(tmp_path):
    package = _spdx_package(
        licenseConcluded="NOASSERTION",
        licenseDeclared="NOASSERTION",
        externalRefs=[
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": _CLICK_PURL,
            }
        ],
    )

    result = _presence_check(tmp_path, _spdx(package))

    assert result.status is CheckResult.PASS
    assert result.details["license_count"] == 0
    assert "No license information found in SBOM" in result.details["quality_issues"]


def test_spdx_inside_a_document_wrapper_reads_the_same_fields(tmp_path):
    package = _spdx_package(
        licenseConcluded="MIT",
        externalRefs=[
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": _CLICK_PURL,
            }
        ],
    )

    lifecycle = _lifecycle(tmp_path, {"Document": _spdx(package)})

    [component] = lifecycle["critical_components"]
    assert component["purl"] == _CLICK_PURL
    assert lifecycle["licenses"] == ["MIT"]
