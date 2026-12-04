# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The compliance profile built from BOM metadata claims only what the BOM states."""

import json

import pytest

from techfacts.bom.aggregator import BomAggregator
from techfacts.bom.types import BomType


def _compliance(tmp_path, *properties: dict) -> dict:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"properties": list(properties)},
        "components": [],
    }
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    profile_data = BomAggregator().aggregate_boms([{"path": str(path), "type": BomType.SBOM}])
    return profile_data["compliance"]


def test_a_stated_standard_is_claimed(tmp_path):
    compliance = _compliance(tmp_path, {"name": "compliance", "value": "IEC 62443-4-2 SL2"})

    assert compliance["security_standards_compliance"] == ["iec_62443"]


def test_no_invented_framework_mappings(tmp_path):
    """The BOM names a standard; it states no zones, controls or coverage."""
    compliance = _compliance(tmp_path, {"name": "standard", "value": "ISO 27001"})

    assert compliance["security_standards_compliance"] == ["iso_27001"]
    assert "framework_mappings" not in compliance


@pytest.mark.parametrize(
    "value",
    [
        "not compliant with IEC 62443",
        "IEC 62443 non-compliant",
        "IEC 62443 certification pending",
        "Planned: IEC 62443-4-2",
        "Partially aligned with ISO 27001",
        "IEC 62443-4-2 certificate expired",
        "ISO 27001 certification withdrawn",
    ],
)
def test_text_that_does_not_claim_the_standard(tmp_path, value):
    compliance = _compliance(tmp_path, {"name": "compliance", "value": value})

    assert compliance["security_standards_compliance"] == []
