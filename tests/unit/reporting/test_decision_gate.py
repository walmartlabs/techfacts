# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for decision gate JSON extraction.

The tests build real artifact models: a mock answers any attribute name, so it
cannot catch a read of a name the artifact lacks.
"""

from techfacts.models.artifact import (
    AssuranceLevel,
    CloudProfile,
    ComplianceProfile,
    Component,
    ComponentType,
    ConnectivityProfile,
    Deviation,
    DeviationStatus,
    LifecycleProfile,
    Meta,
    NetworkRequirement,
    ObservabilityProfile,
    ProductIdentity,
    RiskLevel,
    SecurityProfile,
    SecurityProfiles,
    TechFactsArtifact,
    VendorGovernance,
    VulnerabilitySummary,
)
from techfacts.reporting.decision_gate import extract_decision_gate
from techfacts.version import SCHEMA_URL


def _make_artifact(deviations=None, *, vex=True):
    """Build an artifact with decision gate fields.

    ``vex=False`` leaves out the vulnerability summary, as tf-generate does
    when the vendor supplies no VEX.
    """
    component = Component(
        type=ComponentType.OPERATING_SYSTEM,
        name="Widget",
        inheritance=["TF_CORE_V1"],
        deviations=deviations,
        security_profiles=SecurityProfiles(
            connectivity=ConnectivityProfile(
                network_requirements=[
                    NetworkRequirement(direction="inbound", port_range="443", purpose="HTTPS"),
                    NetworkRequirement(
                        direction="outbound",
                        port_range="443",
                        protocol="TCP",
                        remote_endpoint="api.example.com",
                        purpose="Vendor API",
                    ),
                ]
            ),
            security=SecurityProfile(
                default_credentials_exist=False,
                tls_enforced=True,
                mfa_supported=True,
                secure_boot_enabled=True,
            ),
            lifecycle=LifecycleProfile(eol_date="2030-12-31", update_mechanism="automatic_update"),
            observability=ObservabilityProfile(
                vulnerability_summary=VulnerabilitySummary(critical_count=0) if vex else None
            ),
            cloud=CloudProfile(requires_cloud_connectivity=False),
            compliance=ComplianceProfile(incident_notification_hours=72),
        ),
    )
    artifact = TechFactsArtifact(
        schema_=SCHEMA_URL,
        meta=Meta(assurance_level=AssuranceLevel.SELF_ATTESTED, baseline_standards=["TF_CORE_V1"]),
        product_identity=ProductIdentity(vendor="TestCo", product_name="Widget", version="1.0"),
        vendor_governance=VendorGovernance(certifications=["ISO 27001"], sdlc_attestation=True),
        components=[component],
    )
    return artifact, component


def test_extract_returns_all_15_fields():
    """Decision gate extraction returns all 15 expected fields."""
    artifact, component = _make_artifact()
    result = extract_decision_gate(artifact, component)

    expected_keys = {
        "product",
        "outbound_connections",
        "default_credentials",
        "update_mechanism",
        "critical_cve_count",
        "encrypted_at_rest",
        "encrypted_in_transit",
        "auth_methods",
        "mfa_supported",
        "eol_date",
        "cloud_dependencies",
        "inbound_port_count",
        "secure_boot",
        "certifications",
        "incident_sla_hours",
        "deviations",
    }
    assert expected_keys <= set(result.keys()), (
        f"Missing keys: {expected_keys - set(result.keys())}"
    )


def test_correct_values():
    """Extracted values match the artifact."""
    artifact, component = _make_artifact()
    result = extract_decision_gate(artifact, component)

    assert result["product"] == "TestCo Widget v1.0"
    assert result["default_credentials"] is False
    assert result["encrypted_in_transit"] is True
    assert result["mfa_supported"] is True
    assert result["eol_date"] == "2030-12-31"
    assert result["update_mechanism"] == "automatic_update"
    assert result["critical_cve_count"] == 0
    assert result["cloud_dependencies"] is False
    assert result["inbound_port_count"] == 1
    assert result["secure_boot"] is True
    assert result["incident_sla_hours"] == 72
    assert result["certifications"] == ["ISO 27001"]
    assert result["deviations"] == []


def test_critical_cve_count_is_null_without_a_vex():
    """A count of 0 would pass a gate that checks for > 0; null makes it fail closed."""
    artifact, component = _make_artifact(vex=False)

    assert extract_decision_gate(artifact, component)["critical_cve_count"] is None


def test_outbound_connections_filtered():
    """Only outbound rules appear in outbound_connections."""
    artifact, component = _make_artifact()
    result = extract_decision_gate(artifact, component)

    assert len(result["outbound_connections"]) == 1
    assert result["outbound_connections"][0]["endpoint"] == "api.example.com"


def test_deviations_come_from_the_component():
    """The artifact keeps deviations on each component; the gate lists them."""
    deviation = Deviation(
        id="TF_VEX_VALIDATION_V1-TF-VEX-004",
        requirement="VEX documents must be updated at least every 90 days.",
        status=DeviationStatus.NON_COMPLIANT,
        justification="Auto-generated: Review required",
        risk_level=RiskLevel.INFO,
    )
    artifact, component = _make_artifact(deviations=[deviation])

    assert extract_decision_gate(artifact, component)["deviations"] == [
        {
            "control_id": "TF_VEX_VALIDATION_V1-TF-VEX-004",
            "status": "NON_COMPLIANT",
            "risk_level": "INFO",
            "requirement": "VEX documents must be updated at least every 90 days.",
            "justification": "Auto-generated: Review required",
        }
    ]
