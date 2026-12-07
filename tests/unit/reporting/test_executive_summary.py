# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for the enhanced executive risk summary on the HTML label.

The tests build real artifact models: a mock answers any attribute name, so it
cannot catch a read of a name the artifact lacks.
"""

from techfacts.models.artifact import (
    AssuranceLevel,
    Component,
    ComponentType,
    ConnectivityProfile,
    LifecycleProfile,
    Meta,
    NetworkRequirement,
    ObservabilityProfile,
    ProductIdentity,
    SecurityProfile,
    SecurityProfiles,
    TechFactsArtifact,
    VendorGovernance,
    VulnerabilitySummary,
)
from techfacts.reporting.label_generator import _build_executive_summary
from techfacts.validation.engine import CheckResult, ControlCheckResult, ValidationResult
from techfacts.version import SCHEMA_URL


def _make_component(
    *,
    inbound_ports: int = 0,
    outbound_ports: int = 0,
    default_creds: bool = False,
    tls_enforced: bool = True,
    eol_date: str | None = None,
    update_mechanism: str | None = None,
    critical_vulns: int | None = 0,
):
    """Build a component with configurable security profile data.

    ``critical_vulns=None`` builds a component without a vulnerability summary,
    as tf-generate does when the vendor supplies no VEX.
    """
    requirements = [
        NetworkRequirement(direction="inbound", port_range="443", purpose="HTTPS")
        for _ in range(inbound_ports)
    ] + [
        NetworkRequirement(
            direction="outbound",
            port_range="443",
            remote_endpoint="api.example.com",
            purpose="Vendor API",
        )
        for _ in range(outbound_ports)
    ]
    security = SecurityProfile(default_credentials_exist=default_creds, tls_enforced=tls_enforced)
    component = Component(
        type=ComponentType.OPERATING_SYSTEM,
        name="Test Device",
        inheritance=["TF_CORE_V1"],
        security_profiles=SecurityProfiles(
            connectivity=ConnectivityProfile(network_requirements=requirements),
            security=security,
            lifecycle=LifecycleProfile(
                eol_date=eol_date, update_mechanism=update_mechanism, rollback_supported=True
            ),
            observability=ObservabilityProfile(
                vulnerability_summary=None
                if critical_vulns is None
                else VulnerabilitySummary(
                    total_vulnerabilities=critical_vulns, critical_count=critical_vulns
                )
            ),
        ),
    )
    return component, security


def _make_artifact(component):
    return TechFactsArtifact(
        schema_=SCHEMA_URL,
        meta=Meta(assurance_level=AssuranceLevel.SELF_ATTESTED, baseline_standards=["TF_CORE_V1"]),
        product_identity=ProductIdentity(
            vendor="Test Vendor", product_name="Test Device", version="1.0.0"
        ),
        vendor_governance=VendorGovernance(sdlc_attestation=True),
        components=[component],
    )


def _summary(metrics, baseline_results=None, **component_args):
    component, security = _make_component(**component_args)
    return _build_executive_summary(
        _make_artifact(component), component, security, metrics, baseline_results or {}
    )


def test_compliance_gauge_green():
    """Compliance >90% renders green gauge."""
    html = _summary({"passed": 24, "failed": 1, "manual": 1, "total": 26})
    assert "compliance-gauge-fill green" in html


def test_compliance_gauge_red():
    """Compliance <70% renders red gauge."""
    html = _summary({"passed": 15, "failed": 10, "manual": 1, "total": 26})
    assert "compliance-gauge-fill red" in html


def test_port_exposure_indicator():
    """Port exposure shows inbound and outbound counts."""
    html = _summary(
        {"passed": 20, "failed": 0, "manual": 0, "total": 20}, inbound_ports=3, outbound_ports=4
    )
    assert "3 inbound ports, 4 outbound endpoints" in html


def test_default_credentials_warning():
    """Default credentials shown as risk indicator."""
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20}, default_creds=True)
    assert "Default credentials present, see disclosure" in html


def test_no_default_credentials_ok():
    """No default credentials shown as safe."""
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20}, default_creds=False)
    assert '<span class="value risk-ok">No default credentials</span>' in html


def test_vulnerability_status_clean():
    """Zero critical CVEs shown."""
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20}, critical_vulns=0)
    assert '<span class="value risk-ok">0 critical CVEs</span>' in html


def test_vulnerability_status_without_a_vex():
    """Without a VEX the label cannot count CVEs, so it must not show a green zero."""
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20}, critical_vulns=None)

    assert '<span class="value risk-unknown">Not reported (no VEX supplied)</span>' in html
    assert "0 critical CVEs" not in html


def test_vulnerability_status_critical():
    """Critical CVEs shown as risk."""
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20}, critical_vulns=3)
    assert '<span class="value risk-high">3 critical unpatched CVEs</span>' in html


def test_vulnerability_status_one_critical_is_singular():
    """One critical CVE reads "1 critical unpatched CVE", not "CVEs"."""
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20}, critical_vulns=1)
    assert '<span class="value risk-high">1 critical unpatched CVE</span>' in html


def test_eol_color_coding_green():
    """EOL >2 years gets green color."""
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20}, eol_date="2099-12-31")
    assert '<span class="eol-green">2099-12-31' in html


def test_disclosures_rendered():
    """A failed control the vendor disclosed appears with the vendor's reason."""
    disclosed = ControlCheckResult(
        control_id="TF-IAM-001",
        status=CheckResult.DISCLOSED,
        message="Default credentials present",
        details={"reason": "A first-boot wizard forces a password change"},
    )
    results = {
        "TF_IDENTITY_ACCESS_V1": {
            "result": ValidationResult(
                baseline_id="TF_IDENTITY_ACCESS_V1",
                target_info={},
                total_controls=1,
                passed=0,
                failed=0,
                manual=0,
                errors=0,
                disclosed=1,
                check_results=[disclosed],
            )
        }
    }

    html = _summary({"passed": 0, "failed": 0, "manual": 0, "total": 1}, results)

    assert "Critical Disclosures" in html
    assert "TF-IAM-001: A first-boot wizard forces a password change" in html


def test_no_disclosures_no_list():
    html = _summary({"passed": 20, "failed": 0, "manual": 0, "total": 20})
    assert "Critical Disclosures" not in html
