# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for IEC 62443 SL-C field on TechFactsArtifact."""

import json

from techfacts.models.artifact import (
    AssuranceLevel,
    Component,
    Meta,
    ProductIdentity,
    SecurityProfiles,
    TechFactsArtifact,
    VendorGovernance,
)
from techfacts.models.sl_capability import (
    FRScore,
    IEC62443SLScore,
    SLConfidence,
)


def _make_minimal_artifact(**overrides):
    """Build a minimal valid TechFactsArtifact for testing."""
    defaults = {
        "schema_": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
        "meta": Meta(
            assurance_level=AssuranceLevel.SELF_ATTESTED,
            baseline_standards=["TF_CORE_V1"],
        ),
        "product_identity": ProductIdentity(
            vendor="Test Corp",
            product_name="Test Device",
            version="1.0.0",
        ),
        "vendor_governance": VendorGovernance(
            certifications=["ISO-27001"],
            sdlc_attestation=True,
        ),
        "components": [
            Component(
                name="TestOS",
                type="OPERATING_SYSTEM",
                inheritance=["TF_CORE_V1"],
                security_profiles=SecurityProfiles(),
            )
        ],
    }
    defaults.update(overrides)
    return TechFactsArtifact(**defaults)


def _make_sl_score():
    """Build a representative IEC62443SLScore for testing."""
    return IEC62443SLScore(
        overall_sl=2,
        per_fr={
            "FR1": FRScore(
                fr_id="FR1", fr_name="Identification and Authentication Control", sl_achieved=3
            ),
            "FR2": FRScore(fr_id="FR2", fr_name="Use Control", sl_achieved=2),
            "FR3": FRScore(fr_id="FR3", fr_name="System Integrity", sl_achieved=3),
            "FR4": FRScore(fr_id="FR4", fr_name="Data Confidentiality", sl_achieved=2),
            "FR5": FRScore(fr_id="FR5", fr_name="Restricted Data Flow", sl_achieved=2),
            "FR6": FRScore(fr_id="FR6", fr_name="Timely Response to Events", sl_achieved=2),
            "FR7": FRScore(fr_id="FR7", fr_name="Resource Availability", sl_achieved=3),
        },
        limiting_factor="FR2",
        overall_confidence=SLConfidence.ATTESTED,
        total_crs_evaluated=10,
        total_crs_passed=8,
    )


class TestArtifactSLCapabilityField:
    """Tests for iec62443_sl_capability on TechFactsArtifact."""

    def test_artifact_without_sl_omits_field(self):
        """When iec62443_sl_capability is None, JSON output excludes the field."""
        artifact = _make_minimal_artifact()
        data = artifact.model_dump(by_alias=True, exclude_none=True)
        assert "iec62443_sl_capability" not in data

    def test_artifact_with_sl_includes_field(self):
        """When iec62443_sl_capability is set, JSON output includes the full structure."""
        sl_score = _make_sl_score()
        artifact = _make_minimal_artifact(iec62443_sl_capability=sl_score)
        data = artifact.model_dump(by_alias=True, exclude_none=True)
        assert "iec62443_sl_capability" in data
        assert data["iec62443_sl_capability"]["overall_sl"] == 2
        assert data["iec62443_sl_capability"]["limiting_factor"] == "FR2"
        assert len(data["iec62443_sl_capability"]["per_fr"]) == 7

    def test_artifact_sl_round_trip(self):
        """Serialize then deserialize preserves SL-C data."""
        sl_score = _make_sl_score()
        artifact = _make_minimal_artifact(iec62443_sl_capability=sl_score)
        json_str = json.dumps(artifact.model_dump(by_alias=True, exclude_none=True), default=str)
        data = json.loads(json_str)
        assert data["iec62443_sl_capability"]["overall_sl"] == 2
        assert data["iec62443_sl_capability"]["per_fr"]["FR1"]["sl_achieved"] == 3
        assert data["iec62443_sl_capability"]["overall_confidence"] == "ATTESTED"

    def test_artifact_sl_none_by_default(self):
        """iec62443_sl_capability defaults to None."""
        artifact = _make_minimal_artifact()
        assert artifact.iec62443_sl_capability is None

    def test_to_json_dict_excludes_none_sl(self):
        """to_json_dict() excludes iec62443_sl_capability when None."""
        artifact = _make_minimal_artifact()
        data = artifact.to_json_dict()
        assert "iec62443_sl_capability" not in data

    def test_to_json_dict_includes_sl(self):
        """to_json_dict() includes iec62443_sl_capability when set."""
        sl_score = _make_sl_score()
        artifact = _make_minimal_artifact(iec62443_sl_capability=sl_score)
        data = artifact.to_json_dict()
        assert "iec62443_sl_capability" in data
        assert data["iec62443_sl_capability"]["standard"] == "IEC 62443-4-2:2019"
