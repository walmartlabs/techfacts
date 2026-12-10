# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Decision Gate extraction — 15 key security questions from a TechFacts artifact.

Produces a compact JSON suitable for API ingestion by internal security
review automation (ServiceNow, CMDB, compliance checklists).
"""

from __future__ import annotations

from typing import Any

from techfacts.models.artifact import covers_direction


def extract_decision_gate(artifact: Any, component: Any) -> dict[str, Any]:
    """Extract the 15 decision gate fields from an artifact and component.

    Args:
        artifact: TechFactsArtifact with product_identity and vendor_governance.
        component: Component with security_profiles and deviations.

    Returns:
        Dict with 16 keys (product + 15 questions).
    """
    product = artifact.product_identity.display_name()

    # Network requirements
    connectivity = getattr(component.security_profiles, "connectivity", None)
    requirements = getattr(connectivity, "network_requirements", []) if connectivity else []
    inbound_count = sum(
        1 for r in requirements if covers_direction(getattr(r, "direction", None), "inbound")
    )
    outbound_connections = [
        {
            "endpoint": getattr(r, "remote_endpoint", "*"),
            "port": getattr(r, "port_range", ""),
            "protocol": getattr(r, "protocol", "TCP"),
        }
        for r in requirements
        if covers_direction(getattr(r, "direction", None), "outbound")
    ]

    # Security profile. None means the vendor did not declare the answer.
    security = getattr(component.security_profiles, "security", None)
    default_creds = security.default_credentials_exist if security else None
    tls_enforced = security.tls_enforced if security else None
    mfa = getattr(security, "mfa_supported", None) if security else None
    secure_boot = getattr(security, "secure_boot_enabled", None) if security else None
    # Encrypted at rest in the shipped configuration (an at_rest capability on by default)
    at_rest = bool(security.at_rest_encryption()) if security else False
    auth_methods = [
        getattr(m, "method", str(m))
        for m in (getattr(security, "authentication_methods", []) if security else [])
    ]

    # Lifecycle
    lifecycle = getattr(component.security_profiles, "lifecycle", None)
    eol_date = getattr(lifecycle, "eol_date", None) if lifecycle else None
    update_mech = getattr(lifecycle, "update_mechanism", None) if lifecycle else None

    # Vulnerability. tf-generate counts CVEs from the VEX only, so None means no VEX.
    observability = getattr(component.security_profiles, "observability", None)
    vuln_summary = getattr(observability, "vulnerability_summary", None) if observability else None
    critical_count = getattr(vuln_summary, "critical_count", 0) if vuln_summary else None

    # Cloud
    cloud = getattr(component.security_profiles, "cloud", None)
    cloud_required = getattr(cloud, "requires_cloud_connectivity", None) if cloud else None

    # Compliance
    compliance = getattr(component.security_profiles, "compliance", None)
    incident_hours = (
        getattr(compliance, "incident_notification_hours", None) if compliance else None
    )

    # Deviations of the component: every control the product did not pass
    deviations = [
        {
            "control_id": d.id,
            "status": d.status.value,
            "risk_level": d.risk_level.value,
            "requirement": d.requirement,
            "justification": d.justification,
        }
        for d in component.deviations or []
    ]

    return {
        "product": product,
        "outbound_connections": outbound_connections,
        "default_credentials": default_creds,
        "update_mechanism": str(update_mech) if update_mech else None,
        "critical_cve_count": critical_count,
        "encrypted_at_rest": at_rest,
        "encrypted_in_transit": tls_enforced,
        "auth_methods": auth_methods,
        "mfa_supported": mfa,
        "eol_date": str(eol_date) if eol_date else None,
        "cloud_dependencies": cloud_required,
        "inbound_port_count": inbound_count,
        "secure_boot": secure_boot,
        "certifications": list(getattr(artifact.vendor_governance, "certifications", [])),
        "incident_sla_hours": incident_hours,
        "deviations": deviations,
    }
