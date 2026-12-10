# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""TechFacts Label Generator - Create procurement-friendly visual summaries.

Generates HTML "Nutrition Label" style reports showing complete security posture
at a glance for procurement and security review teams.

Security: All vendor-supplied values interpolated into HTML are escaped via
``html.escape()`` through the ``_esc()`` helper to prevent XSS injection.
``_esc_join()`` escapes each item of a text list, and ``_safe_href()`` lets only
http, https and mailto URLs into a link. Escape once, at the point where a value
joins markup, and never escape a fragment that is already HTML.
"""

import html
import logging
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel

from techfacts.models.artifact import (
    AITransparencyProfile,
    CloudProfile,
    ComplianceProfile,
    Component,
    ConnectivityProfile,
    LifecycleProfile,
    NetworkInfrastructure,
    NetworkRequirement,
    ObservabilityProfile,
    PhysicalProfile,
    SecurityProfile,
    TechFactsArtifact,
    covers_direction,
    is_any_address,
)
from techfacts.models.sl_capability import FRScore, IEC62443SLScore
from techfacts.parsers.cbom_refs import key_is_weak

logger = logging.getLogger(__name__)


def _esc(value: object) -> str:
    """HTML-escape a value for safe interpolation into generated HTML.

    Accepts any type; converts to str first, then escapes ``<``, ``>``,
    ``&``, ``"``, and ``'`` characters.
    """
    if value is None:
        return ""
    return html.escape(str(value))


def _esc_join(items: Iterable[object], sep: str = ", ") -> str:
    """Escape each item as text, then join the items with ``sep``.

    Use this for lists of vendor text. ``sep`` must be markup or plain text that
    needs no escaping.
    """
    return sep.join(_esc(item) for item in items)


def _comma_join(items: Iterable[str]) -> str:
    """Join items with ", " for inline HTML text.

    The items must already be HTML: escape text items with ``_esc`` first, or use
    ``_esc_join`` for a list of vendor text.

    Nested f-strings call this helper instead of ``", ".join(...)`` so the
    replacement field holds no quote characters. Python 3.11 rejects a nested
    f-string that reuses the quote character of the f-string around it.
    """
    return ", ".join(items)


_SAFE_HREF_SCHEMES = frozenset({"http", "https", "mailto"})

# The label and dashboard carry no script and load nothing from the network.
# tf-wizard opens the label from a blob URL that shares the wizard's origin,
# so this policy stops a value that slipped past _esc from running there.
_CSP_META = (
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
)


def _safe_href(url: object) -> str | None:
    """Return ``url`` when it is safe as a link target, else None.

    Only the http, https and mailto schemes pass. Control characters are dropped
    first because browsers ignore them inside a scheme ("java\\tscript:"). The
    result is not escaped: pass it through ``_esc`` when it goes into an attribute.
    """
    if url is None:
        return None
    cleaned = "".join(ch for ch in str(url).strip() if ch >= " " and ch != "\x7f")
    try:
        scheme = urlsplit(cleaned).scheme.lower()
    except ValueError:
        return None
    return cleaned if scheme in _SAFE_HREF_SCHEMES else None


def _status_name(check_result: Any) -> str:
    """Upper-case status of a check result ("PASS", "FAIL", "ERROR", ...)."""
    status = getattr(check_result, "status", "")
    return str(status.value if hasattr(status, "value") else status).upper()


def _failed_count(result: Any) -> int:
    """FAIL and ERROR results of a baseline.

    A check that raised (ERROR) verified nothing. The artifact lists it as an
    UNVERIFIED deviation that counts against compliance, so the label counts it
    as failed.
    """
    return int(result.failed + getattr(result, "errors", 0))


def _check_message(check_result: Any) -> str:
    """Message to show for a check result.

    An ERROR shows its summary: the message holds exception text, which can include
    local paths.
    """
    if _status_name(check_result) == "ERROR":
        return str(check_result.error_summary)
    message = getattr(check_result, "message", None)
    return message if isinstance(message, str) else ""


def _signature_status(artifact: TechFactsArtifact) -> str:
    """Footer line naming who signed. The label cannot check signatures; tf-verify does."""
    signers = [
        f"{_esc(signature.role.value)} ({_esc(signature.signer_identity)})"
        for signature in artifact.meta.signatures
    ]
    if not signers:
        return "⚠ Not Signed"
    return f"Signatures: {_comma_join(signers)}. Check them with tf-verify."


def generate_html_label(
    artifact: TechFactsArtifact,
    baseline_results: dict,
    output_path: str,
    bom_dir: Path | None = None,
    product_bom_prefix: str | None = None,
    bom_documents: Mapping[str, dict[str, Any]] | None = None,
) -> Path:
    """
    Generate procurement-friendly HTML TechFacts Label.

    The label expands every BOM into a component-level breakdown when it gets BOM
    data in one of two forms. Without either, the label has no breakdown section.

    Args:
        artifact: The TechFacts artifact
        baseline_results: Dict of baseline validation results
        output_path: Path to output HTML file
        bom_dir: Optional directory containing BOM files for detailed breakdown.
            The files must be named <product_bom_prefix>-<type>.json. A name that
            links to a file outside bom_dir is skipped.
        product_bom_prefix: Optional product-specific BOM file prefix
        bom_documents: Optional parsed BOMs keyed by lowercase type (sbom, vex, cbom,
            hbom, mbom, obom, saasbom), as load_bom_documents() returns them. Use this
            to show exactly the BOM files you loaded, or when they have no
            predictable names. It wins over bom_dir.

    Returns:
        Path to generated HTML file
    """

    component = artifact.components[0] if artifact.components else None
    if not component:
        raise ValueError("Artifact must contain at least one component")

    # Calculate objective validation metrics (no compliance scoring)
    total_passed = sum(r["result"].passed for r in baseline_results.values())
    total_failed = sum(_failed_count(r["result"]) for r in baseline_results.values())
    total_manual = sum(r["result"].manual for r in baseline_results.values())
    validation_metrics = {
        "passed": total_passed,
        "failed": total_failed,
        "manual": total_manual,
        "total": total_passed + total_failed + total_manual,
    }

    # Generate HTML
    html = _generate_html_content(
        artifact,
        component,
        baseline_results,
        validation_metrics,
        bom_dir,
        product_bom_prefix,
        bom_documents,
    )

    # Write to file
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html, encoding="utf-8")

    return output


def generate_executive_dashboard(
    artifact: TechFactsArtifact, baseline_results: dict, output_path: str
) -> Path:
    """
    Generate simplified executive dashboard (one-page summary).

    This is a condensed, executive-friendly version focusing on:
    - Traffic light status (Red/Yellow/Green)
    - Top 3 risks
    - Procurement recommendation
    - Key metrics only

    Args:
        artifact: The TechFactsArtifact
        baseline_results: Dict of baseline validation results
        output_path: Path to output HTML file

    Returns:
        Path to generated HTML file
    """
    component = artifact.components[0] if artifact.components else None
    if not component:
        raise ValueError("Artifact must contain at least one component")

    # Calculate metrics
    total_passed = sum(r["result"].passed for r in baseline_results.values())
    total_failed = sum(_failed_count(r["result"]) for r in baseline_results.values())
    total_manual = sum(r["result"].manual for r in baseline_results.values())
    total_controls = total_passed + total_failed + total_manual

    # Calculate risk level (traffic light)
    if total_controls > 0:
        pass_rate = (total_passed / total_controls) * 100
    else:
        pass_rate = 0

    if pass_rate >= 90 and total_failed == 0:
        risk_status = "GREEN"
        risk_color = "#28a745"
        risk_label = "LOW RISK"
        recommendation = "APPROVE"
        rec_color = "#28a745"
    elif pass_rate >= 70 or total_failed <= 3:
        risk_status = "YELLOW"
        risk_color = "#ffc107"
        risk_label = "MEDIUM RISK"
        recommendation = "REVIEW"
        rec_color = "#ffc107"
    else:
        risk_status = "RED"
        risk_color = "#dc3545"
        risk_label = "HIGH RISK"
        recommendation = "REJECT"
        rec_color = "#dc3545"

    # Build comprehensive risks grouped by type (vulnerabilities and control failures)
    vulnerabilities_list: list[dict[str, Any]] = []
    control_failures_list: list[dict[str, Any]] = []

    # Extract ALL Critical/High vulnerabilities from VEX (no truncation, no limit)
    if component.security_profiles and component.security_profiles.observability:
        vuln_summary = getattr(
            component.security_profiles.observability, "vulnerability_summary", None
        )
        if vuln_summary:
            detailed_vulns = getattr(vuln_summary, "detailed_vulnerabilities", [])
            for vuln in detailed_vulns:
                severity = getattr(vuln, "severity", "unknown")
                if severity in ["critical", "high"]:
                    analysis_state = getattr(vuln, "analysis_state", "unknown")

                    # Skip if already resolved/fixed
                    if analysis_state not in ["resolved", "not_affected"]:
                        vulnerabilities_list.append(
                            {
                                "cve_id": getattr(vuln, "cve_id", "Unknown CVE"),
                                "severity": severity.upper(),
                                "cvss_score": getattr(vuln, "cvss_score", None),
                                "cvss_vector": getattr(vuln, "cvss_vector", None),
                                "threat_description": getattr(
                                    vuln, "threat_description", "No description available"
                                ),
                                "remediation_guidance": getattr(vuln, "remediation_guidance", None),
                                "affected_versions": getattr(vuln, "affected_versions", None),
                                "fixed_versions": getattr(vuln, "fixed_versions", None),
                                "cwes": getattr(vuln, "cwes", None),
                                "analysis_state": analysis_state,
                                "vendor_response": getattr(vuln, "vendor_response", None),
                            }
                        )

    # Extract ALL Failed baseline controls
    for baseline_id, result_data in baseline_results.items():
        result = result_data["result"]
        baseline = result_data["baseline"]  # Get the baseline object with control definitions

        for check_result in result.check_results:
            # CheckResult is an enum with uppercase values (PASS, FAIL, MANUAL, ERROR)
            status_str = (
                str(check_result.status.value).lower()
                if hasattr(check_result.status, "value")
                else str(check_result.status).lower()
            )

            if status_str in ("fail", "error"):  # An ERROR verified nothing (_failed_count)
                control_id = getattr(check_result, "control_id", "Unknown")

                # Look up the control title from the baseline object
                title = control_id  # Default to control_id if title not found
                if baseline and hasattr(baseline, "controls"):
                    control = baseline.controls.get(control_id)
                    if control and hasattr(control, "title"):
                        title = control.title

                message = _check_message(check_result)

                control_failures_list.append(
                    {
                        "control_id": control_id,
                        "title": title,
                        "message": message,
                        "baseline": baseline_id,
                    }
                )

    # Sort vulnerabilities by severity (CRITICAL first, then HIGH)
    severity_order = {"CRITICAL": 0, "HIGH": 1}
    vulnerabilities_list.sort(key=lambda x: severity_order.get(x["severity"], 99))

    # Build detailed controls breakdown for expandable cards
    controls_details = []
    for baseline_id, result_data in baseline_results.items():
        result = result_data["result"]
        baseline = result_data["baseline"]  # Get the baseline object with control definitions

        baseline_controls = {"baseline_id": baseline_id, "passed": [], "failed": [], "manual": []}

        for check_result in result.check_results:
            control_id = getattr(check_result, "control_id", "Unknown")

            # Look up the control title from the baseline object
            control_title = "Unknown control"
            if baseline and hasattr(baseline, "controls"):
                control = baseline.controls.get(control_id)
                if control and hasattr(control, "title"):
                    control_title = control.title

            control_info = {
                "control_id": control_id,
                "title": control_title,
                "message": _check_message(check_result),
                "status": check_result.status,
            }

            # CheckResult is an enum with uppercase values (PASS, FAIL, MANUAL, ERROR)
            status_str = (
                str(check_result.status.value).lower()
                if hasattr(check_result.status, "value")
                else str(check_result.status).lower()
            )

            if status_str == "pass":
                baseline_controls["passed"].append(control_info)
            elif status_str in ("fail", "error"):
                baseline_controls["failed"].append(control_info)
            elif status_str == "manual":
                baseline_controls["manual"].append(control_info)

        controls_details.append(baseline_controls)

    # Generate executive HTML
    html = _generate_executive_html(
        artifact=artifact,
        component=component,
        risk_status=risk_status,
        risk_color=risk_color,
        risk_label=risk_label,
        recommendation=recommendation,
        rec_color=rec_color,
        total_passed=total_passed,
        total_failed=total_failed,
        total_manual=total_manual,
        vulnerabilities_list=vulnerabilities_list,
        control_failures_list=control_failures_list,
        baseline_results=baseline_results,
        controls_details=controls_details,
    )

    # Write to file
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html, encoding="utf-8")

    return output


def _generate_html_content(
    artifact: TechFactsArtifact,
    component: Component,
    baseline_results: dict,
    validation_metrics: dict,
    bom_dir: Path | None = None,
    product_bom_prefix: str | None = None,
    bom_documents: Mapping[str, dict[str, Any]] | None = None,
) -> str:
    """Generate the HTML content for the TechFacts Label - Nutrition Facts style."""

    # Extract profiles (Consolidated v1.0 schema)
    connectivity = component.security_profiles.connectivity if component.security_profiles else None
    security = component.security_profiles.security if component.security_profiles else None
    physical = component.security_profiles.physical if component.security_profiles else None
    observability = (
        component.security_profiles.observability if component.security_profiles else None
    )
    lifecycle = component.security_profiles.lifecycle if component.security_profiles else None
    cloud = component.security_profiles.cloud if component.security_profiles else None
    ai_transparency = (
        component.security_profiles.ai_transparency if component.security_profiles else None
    )
    compliance = component.security_profiles.compliance if component.security_profiles else None

    _network_infrastructure = (
        component.security_profiles.network_infrastructure
        if component.security_profiles
        and hasattr(component.security_profiles, "network_infrastructure")
        else None
    )

    # Determine actual product name from discovered services or component
    product_name = _get_product_display_name(artifact, component)

    # Build detailed compliance findings (not just summary)
    findings_html = _build_detailed_findings(baseline_results, component)

    # Build "ingredients" list (discovered components - Tier 1 & 2)
    ingredients_html = _build_ingredients_section(
        connectivity, security, observability, lifecycle, physical, cloud, compliance
    )

    # Build executive summary section (NEW - procurement focus)
    exec_summary_html = _build_executive_summary(
        artifact, component, security, validation_metrics, baseline_results
    )

    # Build network onboarding cheat sheet (NetOps focus)
    network_requirements = getattr(connectivity, "network_requirements", []) if connectivity else []
    network_onboarding_html = _build_network_onboarding_section(
        network_requirements, _network_infrastructure
    )

    # Build vulnerability drill-down section (Phase 3 - rich CVE cards with NVD links)
    vulnerability_drilldown_html = _build_vulnerability_drilldown_section(observability)

    # Build certificate expiration table (Phase 3 - color-coded expiration warnings)
    certificate_table_html = _build_certificate_table_section(security)

    # Build hardware inventory table (Phase 3 - BOM tracking)
    hardware_inventory_html = _build_hardware_inventory_section(physical)

    # Build supply chain transparency section (Phase 3 - NIS2 Article 21)
    supply_chain_html = _build_supply_chain_section(lifecycle)

    # Build cloud service registry section (Phase 3 - firewall/GDPR compliance)
    cloud_service_html = _build_cloud_service_section(cloud)

    # Build security critical section (NEW - security analyst focus)
    security_critical_html = _build_security_critical_section(security, observability)

    # Generate Nutrition Facts style HTML document
    html_output = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    {_CSP_META}
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TechFacts Label - {_esc(artifact.product_identity.product_name)}</title>
    <style>
        {_get_nutrition_label_css()}
    </style>
</head>
<body>
    <div class="nutrition-label">
        <!-- Header - Like "Nutrition Facts" -->
        <div class="label-header">
            <h1>TechFacts</h1>
            <div class="serving-info">
                <p class="product-name">{_esc(product_name)}</p>
                <p class="description">{_esc(component.description) if component.description else f"Security attestation for {_esc(artifact.product_identity.product_name)}"}</p>
            </div>
        </div>

        <!-- Assurance Level Badge -->
        {_build_assurance_level_badge(artifact)}

        <!-- Thick divider line -->
        <div class="thick-line"></div>

        <!-- PROCUREMENT VIEW: Executive Summary (most important info at top) -->
        {exec_summary_html}

        <!-- NETOPS VIEW: Network Onboarding Cheat Sheet -->
        {network_onboarding_html}

        <!-- VENDOR GOVERNANCE: Certifications, policies, SDLC (NIS2 compliance) -->
        {_build_vendor_governance_section(artifact)}

        <div class="thick-line"></div>

        <!-- Validation Summary (Objective Metrics) -->
        <div class="compliance-stat">
            <span class="stat-label">Validation Summary</span>
            <div style="display: flex; justify-content: space-around; margin-top: 8px; font-size: 0.95em;">
                <span style="color: #44cc11; font-weight: 600;">✓ {validation_metrics["passed"]} Passed</span>
                <span style="color: #e05d44; font-weight: 600;">✗ {validation_metrics["failed"]} Failed</span>
                <span style="color: #dfb317; font-weight: 600;">⚠ {validation_metrics["manual"]} Manual</span>
            </div>
        </div>

        <div class="thick-line"></div>

        <!-- Framework Validation Results -->
        <div class="framework-section">
            <details style="cursor: pointer;">
                <summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #000; cursor: pointer;">
                    <p class="section-title" style="display: inline; margin: 0;">Framework Validation Results</p>
                    <span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ {len(baseline_results)} baselines validated</span>
                </summary>
                {_build_validation_results_rows(baseline_results)}
            </details>
        </div>

        <div class="medium-line"></div>

        <!-- IEC 62443 SL Capability (conditional) -->
        {_build_sl_capability_section(artifact.iec62443_sl_capability)}

        {"<div class='medium-line'></div>" if artifact.iec62443_sl_capability else ""}

        <!-- Detailed Findings -->
        <div class="findings-section">
            <details style="cursor: pointer;">
                <summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #000; cursor: pointer;">
                    <p class="section-title" style="display: inline; margin: 0;">Security Control Findings</p>
                    <span style="float: right; font-size: 1.0em; font-weight: 600; color: #333;">▼ Exception-based reporting (failures & manual reviews only)</span>
                </summary>
                {findings_html}
            </details>
        </div>

        <div class="medium-line"></div>

        <!-- SECURITY ANALYST VIEW: Critical Security Items -->
        {security_critical_html}

        <div class="thick-line"></div>

        <!-- VULNERABILITY DRILL-DOWN: Rich CVE cards with threat details -->
        {vulnerability_drilldown_html}

        <!-- CERTIFICATE MANAGEMENT: Expiration tracking table -->
        {certificate_table_html}

        <!-- HARDWARE INVENTORY: Component BOM tracking -->
        {hardware_inventory_html}

        <!-- SUPPLY CHAIN: Supplier transparency (NIS2 Article 21) -->
        {supply_chain_html}

        <!-- CLOUD SERVICES: Endpoint registry (Firewall/GDPR) -->
        {cloud_service_html}

        <!-- OBSERVABILITY: Logging, Monitoring, Telemetry -->
        {_build_observability_section(observability)}

        <!-- INDUSTRIAL PROTOCOLS: OT/ICS protocol configuration -->
        {_build_industrial_protocols_section(component)}

        <!-- NETOPS VIEW: Infrastructure Requirements (DHCP, QoS, DNS, MTU) -->
        {_build_infrastructure_requirements_section(component)}

        <!-- COMPLIANCE & INCIDENT RESPONSE: Vulnerability disclosure, patch SLAs -->
        {_build_compliance_incident_response_section(compliance)}

        <!-- AI TRANSPARENCY: Model purpose, training data, bias testing (EU AI Act) -->
        {_build_ai_transparency_section(ai_transparency)}

        <div class="thick-line"></div>

        <!-- Ingredients (Discovered Components) -->
        <div class="ingredients-section">
            <details style="cursor: pointer;">
                <summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #000; cursor: pointer; display: flex; align-items: center; justify-content: space-between;">
                    <span class="section-title" style="margin: 0; font-weight: 700; font-size: 1.1em;">Ingredients (Discovered Components)</span>
                    <span style="font-size: 1.0em; font-weight: 600; color: #333; white-space: nowrap; margin-left: 12px;">▼ Network, protocols, compliance</span>
                </summary>
                {ingredients_html}
            </details>
        </div>

        <!-- Complete BOM Breakdown Section -->
        {_build_bom_breakdown_wrapper(bom_dir, product_bom_prefix, bom_documents)}

        <div class="thin-line"></div>

        <!-- Footer -->
        <div class="label-footer">
            <p><strong>Assurance Level:</strong> {artifact.meta.assurance_level.value}</p>
            <p><strong>Generated:</strong> {artifact.meta.generated_at}</p>
            <p><strong>Report ID:</strong> {artifact.meta.report_uuid}</p>
            <p class="signature">{_signature_status(artifact)}</p>
        </div>
    </div>
</body>
</html>"""

    return html_output


def _build_assurance_level_badge(artifact: TechFactsArtifact) -> str:
    """Build a prominent assurance level indicator for the label header.

    Color-coded to clearly communicate the verification rigor:
    - SELF_ATTESTED (amber): vendor-declared, not independently verified
    - LAB_VERIFIED (blue): runtime scans confirm template declarations
    - THIRD_PARTY_AUDITED (green): independent auditor validated the artifact
    """
    assurance = getattr(artifact.meta, "assurance_level", None) if artifact.meta else None
    level = getattr(assurance, "value", None) or str(assurance or "SELF_ATTESTED")

    generated_at = getattr(artifact.meta, "generated_at", None) if artifact.meta else None
    generated_date = str(generated_at)[:10] if generated_at else ""

    badge_config = {
        "SELF_ATTESTED": {
            "color": "#d97706",
            "bg": "#fffbeb",
            "border": "#f59e0b",
            "icon": "⚠",
            "label": "Self-Attested",
            "description": "Vendor-declared. Not independently verified.",
        },
        "LAB_VERIFIED": {
            "color": "#2563eb",
            "bg": "#eff6ff",
            "border": "#3b82f6",
            "icon": "🔬",
            "label": "Lab Verified",
            "description": "Runtime scans confirm template declarations.",
        },
        "THIRD_PARTY_AUDITED": {
            "color": "#16a34a",
            "bg": "#f0fdf4",
            "border": "#22c55e",
            "icon": "✓",
            "label": "Third-Party Audited",
            "description": "Independently verified by an authorized auditor.",
        },
    }

    config = badge_config.get(level, badge_config["SELF_ATTESTED"])

    return f"""
        <div style="
            margin: 8px 0;
            padding: 10px 16px;
            background: {config["bg"]};
            border: 2px solid {config["border"]};
            border-radius: 6px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        ">
            <div>
                <span style="
                    font-size: 1.1em;
                    font-weight: 700;
                    color: {config["color"]};
                ">{config["icon"]} Assurance Level: {_esc(config["label"])}</span>
                <span style="
                    display: block;
                    font-size: 0.85em;
                    color: #666;
                    margin-top: 2px;
                ">{_esc(config["description"])}</span>
            </div>
            <span style="
                font-size: 0.8em;
                color: #888;
                text-align: right;
            ">Generated: {_esc(generated_date)}</span>
        </div>
    """


def _get_product_display_name(artifact: TechFactsArtifact, component: Component | None) -> str:
    """Determine the product name from the product identity or component info."""

    # First priority: Use vendor-provided product identity if it's not the default placeholder
    if artifact.product_identity:
        vendor = artifact.product_identity.vendor
        product = artifact.product_identity.product_name

        # Check if this is NOT the default placeholder ("Example Vendor Example Product")
        if "Example" not in vendor and "Example" not in product:
            return artifact.product_identity.display_name()

    # Fallback to component description if available
    if component and component.description:
        # Extract product name from description (e.g., "HTTP/HTTPS web server...")
        desc = component.description
        if "web server" in desc.lower():
            return "Web Server Application"
        elif "database" in desc.lower():
            return "Database System"
        elif "cache" in desc.lower() or "redis" in desc.lower():
            return "Cache / Message Broker"

        elif "operating system" in desc.lower() or "base image" in desc.lower():
            # For OS/container base images, try to extract from artifact metadata
            image = artifact.meta.source_image if artifact.meta else None
            if image is not None:
                # Extract image name (e.g., "node:20-alpine" -> "Node 20 Alpine")
                if ":" in image:
                    name_part = image.split(":")[0].split("/")[-1]  # Get last part after /
                    tag_part = image.split(":")[1]
                    return f"{name_part.capitalize()} {tag_part}"
                return image.split("/")[-1].capitalize()

    # Last resort: use artifact product identity, but check if it's the default placeholder
    product_name = f"{artifact.product_identity.vendor} {artifact.product_identity.product_name}"
    if "Example" in product_name:
        # Try to extract from artifact meta source_image as final fallback
        image = artifact.meta.source_image if artifact.meta else None
        if image is not None:
            if ":" in image:
                name_part = image.split(":")[0].split("/")[-1]
                tag_part = image.split(":")[1]
                return f"{name_part.capitalize()} {tag_part}"
            return image.split("/")[-1].capitalize()

    return product_name


def _build_executive_summary(
    artifact: TechFactsArtifact,
    component: Component,
    security: SecurityProfile | None,
    validation_metrics: dict[str, int],
    baseline_results: dict,
) -> str:
    """Build executive summary section - enhanced risk indicators and compliance gauge."""
    from datetime import datetime

    items = []
    items.append('<div class="executive-summary">')
    items.append('<h3 class="section-header">📋 Security Posture Summary</h3>')

    # --- Compliance gauge ---
    passed = validation_metrics.get("passed", 0)
    total = validation_metrics.get("total", 0)
    pct = round(passed / total * 100) if total > 0 else 0
    if pct > 90:
        gauge_color = "green"
    elif pct >= 70:
        gauge_color = "amber"
    else:
        gauge_color = "red"

    items.append(
        f'<div class="compliance-gauge">'
        f'<div class="compliance-gauge-fill {gauge_color}" style="width: {pct}%"></div>'
        f"</div>"
    )
    items.append(f'<div class="exec-summary-item">{passed}/{total} controls passed ({pct}%)</div>')

    # --- 5 Key Risk Indicators ---

    # 1. Baseline Compliance
    items.append(
        f'<div class="risk-indicator">'
        f'<span class="label">Baseline Compliance:</span>'
        f'<span class="value">{passed}/{total} controls passed ({pct}%)</span>'
        f"</div>"
    )

    # 2. Port Exposure
    connectivity = getattr(component.security_profiles, "connectivity", None)
    requirements = getattr(connectivity, "network_requirements", []) if connectivity else []
    inbound = sum(
        1 for r in requirements if covers_direction(getattr(r, "direction", None), "inbound")
    )
    outbound = sum(
        1 for r in requirements if covers_direction(getattr(r, "direction", None), "outbound")
    )
    items.append(
        f'<div class="risk-indicator">'
        f'<span class="label">Port Exposure:</span>'
        f'<span class="value">{inbound} inbound ports, {outbound} outbound endpoints</span>'
        f"</div>"
    )

    # 3. Credential Risk. None means the vendor did not declare it.
    default_creds = security.default_credentials_exist if security else None
    if default_creds:
        cred_text = "Default credentials present, see disclosure"
        cred_class = "value risk-high"
    elif default_creds is False:
        cred_text = "No default credentials"
        cred_class = "value risk-ok"
    else:
        cred_text = "Default credential status not declared"
        cred_class = "value risk-unknown"
    items.append(
        f'<div class="risk-indicator">'
        f'<span class="label">Credential Risk:</span>'
        f'<span class="{cred_class}">{_esc(cred_text)}</span>'
        f"</div>"
    )

    # 4. Encryption Coverage
    tls_enforced = security.tls_enforced if security else None
    if tls_enforced:
        enc_parts = ["TLS enforced"]
    elif tls_enforced is False:
        enc_parts = ["TLS not enforced"]
    else:
        enc_parts = ["TLS enforcement not declared"]
    at_rest = security.at_rest_encryption() if security else None
    if at_rest:
        enc_parts.append("data at rest encrypted")
    elif at_rest is False:
        enc_parts.append("at-rest encryption off by default")
    enc_text = ", ".join(enc_parts)
    items.append(
        f'<div class="risk-indicator">'
        f'<span class="label">Encryption Coverage:</span>'
        f'<span class="value">{_esc(enc_text)}</span>'
        f"</div>"
    )

    # 5. Vulnerability Status
    vuln_summary = None
    observability = getattr(component.security_profiles, "observability", None)
    if observability:
        vuln_summary = getattr(observability, "vulnerability_summary", None)

    # tf-generate counts CVEs from the VEX only, so without one there is no count
    critical_count = getattr(vuln_summary, "critical_count", 0) if vuln_summary else None
    if critical_count is None:
        vuln_text = "Not reported (no VEX supplied)"
        vuln_class = "value risk-unknown"
    elif critical_count > 0:
        cve_noun = "CVE" if critical_count == 1 else "CVEs"
        vuln_text = f"{critical_count} critical unpatched {cve_noun}"
        vuln_class = "value risk-high"
    else:
        vuln_text = "0 critical CVEs"
        vuln_class = "value risk-ok"
    items.append(
        f'<div class="risk-indicator">'
        f'<span class="label">Vulnerability Status:</span>'
        f'<span class="{vuln_class}">{_esc(vuln_text)}</span>'
        f"</div>"
    )

    # --- Critical Disclosures: failed controls the vendor disclosed with a reason ---
    disclosed = [
        check
        for result_data in baseline_results.values()
        for check in result_data["result"].get_disclosed()
    ]
    if disclosed:
        items.append('<div class="disclosure-list">')
        items.append("<strong>Critical Disclosures</strong>")
        for check in disclosed:
            control_id = _esc(check.control_id)
            reason = _esc(check.details.get("reason") or check.message)
            items.append(f'<div class="disclosure-list-item">{control_id}: {reason}</div>')
        items.append("</div>")

    # --- EOL / Update with color coding ---
    lifecycle = getattr(component.security_profiles, "lifecycle", None)
    if lifecycle:
        update_mech = getattr(lifecycle, "update_mechanism", None)
        if update_mech:
            items.append(
                f'<div class="exec-summary-item">'
                f'<span class="label">Update Mechanism:</span> '
                f"{_esc(str(update_mech).replace('_', ' ').title())}"
                f"</div>"
            )

        eol = getattr(lifecycle, "eol_date", None)
        if eol:
            try:
                eol_str = str(eol)
                if "T" in eol_str:
                    eol_date = datetime.fromisoformat(eol_str.replace("Z", "+00:00"))
                else:
                    eol_date = datetime.fromisoformat(f"{eol_str}T00:00:00+00:00")
                days_remaining = (eol_date - datetime.now(eol_date.tzinfo)).days
                if days_remaining > 730:
                    eol_css = "eol-green"
                elif days_remaining >= 180:
                    eol_css = "eol-amber"
                else:
                    eol_css = "eol-red"
            except (ValueError, TypeError):
                eol_css = ""
                days_remaining = None

            eol_display = _esc(str(eol))
            days_suffix = f" ({days_remaining} days)" if days_remaining is not None else ""
            items.append(
                f'<div class="exec-summary-item">'
                f'<span class="label">End-of-Life:</span> '
                f'<span class="{eol_css}">{eol_display}{days_suffix}</span>'
                f"</div>"
            )

    # IEC 62443 SL-C (conditional — only when baseline was validated)
    sl_cap = getattr(artifact, "iec62443_sl_capability", None)
    if sl_cap is not None:
        sl_colors = {0: "#6b7280", 1: "#d97706", 2: "#2563eb", 3: "#16a34a", 4: "#065f46"}
        sl_color = sl_colors.get(sl_cap.overall_sl, "#6b7280")
        sl_conf = _esc(_sl_confidence_text(sl_cap.overall_confidence))
        items.append(
            f'<div class="risk-indicator">'
            f'<span class="label">IEC 62443 SL-C:</span>'
            f'<span class="value" style="color: {sl_color}; font-weight: 700;">'
            f"Level {sl_cap.overall_sl} (of 4)</span>"
            f'<span style="margin-left: 8px; font-size: 0.85em; color: #666;">{sl_conf}</span>'
            f"</div>"
        )

    items.append("</div>")
    return "".join(items)


def _build_network_onboarding_section(
    requirements: list[NetworkRequirement] | None,
    network_infrastructure: NetworkInfrastructure | None,
) -> str:
    """Build network onboarding cheat sheet section (NetOps focus).

    Renders a collapsible section with:
    - Firewall rules table (monospace, copy-pasteable)
    - Required outbound allowlist
    """
    if not requirements:
        return ""

    rule_count = len(requirements)

    # Build firewall rules (monospace formatted)
    firewall_lines = []
    for req in requirements:
        direction = _esc(str(getattr(req, "direction", "unknown")).upper())
        port = _esc(str(getattr(req, "port_range", "?")))
        protocol = _esc(str(getattr(req, "protocol", "?")))
        endpoint = _esc(str(getattr(req, "remote_endpoint", "*")))
        purpose = _esc(str(getattr(req, "purpose", "")))
        encryption = getattr(req, "encryption_method", "")
        auth = getattr(req, "authentication_method", "")

        # Build detail suffix
        detail_parts = []
        if encryption:
            detail_parts.append(_esc(str(encryption)))
        if auth:
            detail_parts.append(_esc(str(auth)))
        detail_suffix = f" ({', '.join(detail_parts)})" if detail_parts else ""

        firewall_lines.append(
            f"ALLOW  {direction:<9} {protocol}/{port:<6} {endpoint:<20} -> {purpose}{detail_suffix}"
        )

    firewall_text = "\n".join(firewall_lines)

    # Build outbound allowlist (non-wildcard outbound endpoints only)
    allowlist_lines = []
    for req in requirements:
        direction = getattr(req, "direction", "")
        endpoint = str(getattr(req, "remote_endpoint", "*"))
        if covers_direction(direction, "outbound") and not is_any_address(endpoint):
            port = str(getattr(req, "port_range", "?"))
            protocol = str(getattr(req, "protocol", "?"))
            allowlist_lines.append(f"{_esc(endpoint)}:{_esc(port)}/{_esc(protocol)}")

    # Build allowlist block
    allowlist_html = ""
    if allowlist_lines:
        allowlist_text = "\n".join(allowlist_lines)
        allowlist_html = (
            '<h4 style="margin-top: 16px;">Required Outbound Allowlist</h4>\n'
            f'            <pre class="code-block">{allowlist_text}</pre>'
        )

    return (
        '<div class="network-onboarding">\n'
        '    <details style="cursor: pointer;">\n'
        '        <summary style="list-style: none; padding: 12px; background: #f8f9fa;'
        ' border: 3px solid #000; cursor: pointer;">\n'
        '            <p class="section-title" style="display: inline; margin: 0;">'
        "Network Onboarding Summary</p>\n"
        '            <span style="float: right; font-size: 1.1em; font-weight: 600;'
        f' color: #333;">▼ {rule_count} firewall rules</span>\n'
        "        </summary>\n"
        '        <div style="padding: 12px;">\n'
        "            <h4>Firewall Rules</h4>\n"
        f'            <pre class="code-block">{firewall_text}</pre>\n'
        f"            {allowlist_html}\n"
        "        </div>\n"
        "    </details>\n"
        "</div>"
    )


def _build_vulnerability_drilldown_section(observability: ObservabilityProfile | None) -> str:
    """Build vulnerability drill-down section with rich CVE cards (Phase 3 Enhancement).

    Displays:
    - CVE ID with clickable NVD link
    - CVSS score badge (color-coded: critical/high/medium/low)
    - CVSS vector string
    - Threat description (what the attacker can do)
    - Remediation guidance (how to fix)
    - Fixed versions
    - Reference links (NVD, vendor advisory, ICS-CERT)
    """
    if not observability:
        return ""

    vuln_summary = getattr(observability, "vulnerability_summary", None)
    if not vuln_summary:
        return ""

    detailed_vulns = getattr(vuln_summary, "detailed_vulnerabilities", None)
    if not detailed_vulns or len(detailed_vulns) == 0:
        return ""

    items = []

    # Count vulnerabilities by severity for summary
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in detailed_vulns:
        severity = getattr(v, "severity", "unknown").lower()
        if severity in severity_counts:
            severity_counts[severity] += 1

    # Build summary text
    summary_parts = []
    if severity_counts["critical"] > 0:
        summary_parts.append(
            f"<span style='color: #dc3545; font-weight: 700;'>{severity_counts['critical']} Critical</span>"
        )
    if severity_counts["high"] > 0:
        summary_parts.append(
            f"<span style='color: #fd7e14; font-weight: 600;'>{severity_counts['high']} High</span>"
        )
    if severity_counts["medium"] > 0:
        summary_parts.append(
            f"<span style='color: #ffc107;'>{severity_counts['medium']} Medium</span>"
        )
    if severity_counts["low"] > 0:
        summary_parts.append(f"<span style='color: #28a745;'>{severity_counts['low']} Low</span>")

    summary_text = (
        f"{len(detailed_vulns)} Total: " + ", ".join(summary_parts)
        if summary_parts
        else f"{len(detailed_vulns)} Total"
    )

    items.append('<div id="vulnerability-details" class="vulnerability-drilldown">')
    items.append('<details style="cursor: pointer;">')
    items.append(
        '<summary style="list-style: none; padding: 16px; background: #f8f9fa; border: 5px solid #000; margin-bottom: 16px;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">🔍 Vulnerability Details</h3>'
    )
    items.append(
        f'<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ {summary_text}</span>'
    )
    items.append("</summary>")
    items.append(
        '<p class="section-description" style="margin-top: 12px;">Detailed threat analysis and remediation guidance for identified vulnerabilities</p>'
    )

    # Sort vulnerabilities by severity (critical → high → medium → low)
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "unknown": 5}
    sorted_vulns = sorted(
        detailed_vulns,
        key=lambda v: (
            severity_order.get(getattr(v, "severity", "unknown").lower(), 5),
            -(getattr(v, "cvss_score", None) or 0),
        ),
    )

    for vuln in sorted_vulns:
        cve_id = getattr(vuln, "cve_id", "Unknown")
        severity = getattr(vuln, "severity", "unknown").lower()
        cvss_score = getattr(vuln, "cvss_score", None)
        cvss_vector = getattr(vuln, "cvss_vector", None)
        threat_desc = getattr(vuln, "threat_description", None)
        remediation = getattr(vuln, "remediation_guidance", None)
        fixed_versions = getattr(vuln, "fixed_versions", None)
        references = getattr(vuln, "references", None)

        # Determine severity CSS class
        if severity == "critical" or (cvss_score and cvss_score >= 9.0):
            severity_class = "severity-critical"
            severity_icon = "🔴"
        elif severity == "high" or (cvss_score and cvss_score >= 7.0):
            severity_class = "severity-high"
            severity_icon = "🟠"
        elif severity == "medium" or (cvss_score and cvss_score >= 4.0):
            severity_class = "severity-medium"
            severity_icon = "🟡"
        else:
            severity_class = "severity-low"
            severity_icon = "🟢"

        # Create CVE card
        items.append(f'<div class="cve-card {severity_class}-card">')

        # Card header: CVE ID + Severity badge
        items.append('<div class="cve-header">')
        if cve_id.startswith("CVE-"):
            items.append(
                f'<a href="https://nvd.nist.gov/vuln/detail/{_esc(cve_id)}" target="_blank" rel="noopener noreferrer" class="cve-id">{_esc(cve_id)}</a>'
            )
        else:
            items.append(f'<span class="cve-id">{_esc(cve_id)}</span>')

        items.append(
            f'<span class="severity-badge {severity_class}">{severity_icon} {_esc(severity.upper())}'
        )
        if cvss_score:
            items.append(f" • CVSS {cvss_score}")
        items.append("</span>")

        # Ecosystem badges (shows which package ecosystem this CVE targets)
        vuln_ecosystems = getattr(vuln, "affected_ecosystems", None)
        if vuln_ecosystems:
            eco_badge_colors = {
                "golang": "#00ADD8",
                "npm": "#CB3837",
                "pypi": "#3775A9",
                "maven": "#C71A36",
                "nuget": "#004880",
                "cargo": "#DEA584",
            }
            for eco in vuln_ecosystems:
                color = eco_badge_colors.get(eco, "#6c757d")
                items.append(
                    f'<span style="background: {color}; color: #fff; padding: 1px 6px; '
                    f'border-radius: 8px; font-size: 0.75em; font-weight: 600; margin-left: 6px;">'
                    f"{_esc(eco)}</span>"
                )

        items.append("</div>")  # End header

        # CVSS Vector (if available)
        if cvss_vector:
            items.append(f'<div class="cvss-vector"><code>{_esc(cvss_vector)}</code></div>')

        # Threat Description
        if threat_desc:
            items.append('<div class="cve-section">')
            items.append("<strong>🎯 Threat:</strong>")
            items.append(f'<p class="cve-description">{_esc(threat_desc)}</p>')
            items.append("</div>")

        # Affected Components (PURLs from VEX)
        vuln_affected_components = getattr(vuln, "affected_components", None)
        if vuln_affected_components:
            items.append('<div class="cve-section">')
            items.append("<strong>📦 Affected Packages:</strong>")
            # Show cleaned-up PURLs (strip URL-encoded query params for readability)
            clean_purls = []
            for purl in vuln_affected_components[:5]:  # Limit display to 5
                # Strip query parameters for display clarity
                clean_purl = purl.split("?")[0] if "?" in purl else purl
                clean_purls.append(f'<code style="font-size: 0.85em;">{_esc(clean_purl)}</code>')
            items.append(f"<p>{', '.join(clean_purls)}</p>")
            items.append("</div>")

        # Remediation Guidance
        if remediation:
            items.append('<div class="cve-section">')
            items.append("<strong>🔧 Remediation:</strong>")
            items.append(f'<p class="cve-description">{_esc(remediation)}</p>')
            items.append("</div>")

        # Fixed Versions
        if fixed_versions:
            items.append('<div class="cve-section">')
            items.append("<strong>✅ Fixed In:</strong> ")
            items.append(_esc_join(fixed_versions))
            items.append("</div>")

        # Reference Links
        if references:
            items.append('<div class="cve-references">')
            items.append("<strong>📚 References:</strong> ")
            ref_links = []
            for ref in references:
                ref_type = (
                    ref.get("type", "external")
                    if isinstance(ref, dict)
                    else getattr(ref, "type", "external")
                )
                ref_url = ref.get("url", "#") if isinstance(ref, dict) else getattr(ref, "url", "#")
                ref_summary = (
                    ref.get("summary", ref_type)
                    if isinstance(ref, dict)
                    else getattr(ref, "summary", ref_type)
                )

                # Add emoji based on reference type
                if ref_type == "nvd":
                    icon = "🗂️"
                elif ref_type == "vendor_advisory":
                    icon = "📄"
                elif ref_type == "ics_cert":
                    icon = "🏭"
                else:
                    icon = "🔗"

                ref_href = _safe_href(ref_url)
                if ref_href is None:
                    ref_links.append(f"{icon} {_esc(ref_summary)}")
                else:
                    ref_links.append(
                        f'<a href="{_esc(ref_href)}" target="_blank" rel="noopener noreferrer" class="ref-link">{icon} {_esc(ref_summary)}</a>'
                    )

            items.append(" • ".join(ref_links))
            items.append("</div>")

        items.append("</div>")  # End CVE card

    items.append("</details>")  # Close the collapsible section
    items.append("</div>")  # End vulnerability-drilldown section
    return "".join(items)


def _build_certificate_table_section(security: SecurityProfile | None) -> str:
    """Build certificate expiration table with color-coded warnings (Phase 3 Enhancement).

    Displays:
    - Certificate subject (Common Name)
    - Issuer (Certificate Authority)
    - Valid from / Valid until dates
    - Key size badge (2048, 3072, 4096, etc.)
    - Days remaining until expiration
    - Color coding:
      * 🔴 <30 days: CRITICAL (red background)
      * ⚠️ <90 days: WARNING (yellow background)
      * ✓ >90 days: OK (green text)
    - Sorted by expiration date (soonest first)
    """
    if not security:
        return ""

    certificates = getattr(security, "certificates", None)
    if not certificates or len(certificates) == 0:
        return ""

    from datetime import datetime

    items = []

    items.append('<div class="certificate-table">')
    items.append('<details style="cursor: pointer;">')
    items.append(
        '<summary style="list-style: none; padding: 16px; background: #f8f9fa; border: 5px solid #000; margin-bottom: 16px; cursor: pointer;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">📜 Certificate Expiration Management</h3>'
    )
    items.append(
        f'<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ {len(certificates)} certificates</span>'
    )
    items.append("</summary>")
    items.append(
        '<p class="section-description" style="margin-top: 12px;">X.509 certificate validity tracking with automated expiration warnings</p>'
    )

    # Calculate expiration info for all certificates
    cert_info = []
    for cert in certificates:
        subject = cert.subject
        issuer = cert.issuer or "Not stated"
        not_after = cert.not_after
        not_before = cert.not_before
        sig_alg = cert.signature_algorithm or "Not stated"
        key_size = cert.key_size
        curve = cert.curve

        # Calculate days remaining. A certificate without an expiry date is
        # undated, not valid.
        days_remaining = None
        expiry_class = "cert-ok" if not_after else "cert-undated"
        expiry_icon = "✓" if not_after else "?"

        if not_after:
            try:
                # Parse expiry date (may be datetime object or string)
                if isinstance(not_after, datetime):
                    expiry_date = not_after
                else:
                    expiry_date = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))

                now = datetime.now(expiry_date.tzinfo)
                days_remaining = (expiry_date - now).days

                # Determine color coding
                if days_remaining < 0:
                    expiry_class = "cert-expired"
                    expiry_icon = "❌"
                elif days_remaining < 30:
                    expiry_class = "cert-critical"
                    expiry_icon = "🔴"
                elif days_remaining < 90:
                    expiry_class = "cert-warning"
                    expiry_icon = "⚠️"
            except Exception:
                days_remaining = None

        cert_info.append(
            {
                "subject": subject,
                "issuer": issuer,
                "not_before": not_before,
                "not_after": not_after,
                "sig_alg": sig_alg,
                "key_size": key_size,
                "curve": curve,
                "days_remaining": days_remaining
                if days_remaining is not None
                else 99999,  # Sort unknown to end
                "expiry_class": expiry_class,
                "expiry_icon": expiry_icon,
            }
        )

    # Sort by days_remaining (ascending - soonest expiration first)
    cert_info.sort(key=lambda x: x["days_remaining"])

    # Build HTML table
    items.append('<table class="cert-table">')
    items.append("<thead>")
    items.append("<tr>")
    items.append("<th>Status</th>")
    items.append("<th>Subject (Common Name)</th>")
    items.append("<th>Issuer (CA)</th>")
    items.append("<th>Valid From</th>")
    items.append("<th>Expires</th>")
    items.append("<th>Key Size</th>")
    items.append("<th>Days Remaining</th>")
    items.append("</tr>")
    items.append("</thead>")
    items.append("<tbody>")

    for cert in cert_info:
        items.append(f'<tr class="{cert["expiry_class"]}">')

        # Status icon
        items.append(f'<td class="cert-status">{cert["expiry_icon"]}</td>')

        # Subject (CN)
        subject_display = cert["subject"]
        if subject_display.startswith("CN="):
            subject_display = subject_display[3:]  # Strip "CN=" prefix
        items.append(f'<td class="cert-subject">{_esc(subject_display)}</td>')

        # Issuer (CA)
        issuer_display = cert["issuer"]
        if issuer_display.startswith("CN="):
            issuer_display = issuer_display[3:]
        items.append(f'<td class="cert-issuer">{_esc(issuer_display)}</td>')

        # Valid From
        not_before_str = str(cert["not_before"]).split(" ")[0] if cert["not_before"] else "N/A"
        items.append(f'<td class="cert-date">{_esc(not_before_str)}</td>')

        # Expires (Valid Until)
        not_after_str = str(cert["not_after"]).split(" ")[0] if cert["not_after"] else "N/A"
        items.append(f'<td class="cert-date cert-expiry">{_esc(not_after_str)}</td>')

        # Key Size badge: an EC key shows its curve and meets the EC minimum,
        # not the RSA one
        if cert["key_size"] or cert["curve"]:
            weak = key_is_weak(cert["key_size"], cert["curve"])
            if weak:
                key_size_class = "key-weak"
            elif cert["curve"] or cert["key_size"] < 4096:
                key_size_class = "key-ok"
            else:
                key_size_class = "key-strong"
            key_text = _esc(cert["curve"] or cert["key_size"])
            items.append(
                f'<td class="cert-key"><span class="key-badge {key_size_class}">{key_text}</span></td>'
            )
        else:
            items.append('<td class="cert-key">Not stated</td>')

        # Days Remaining
        if cert["days_remaining"] != 99999:
            if cert["days_remaining"] < 0:
                days_text = f"EXPIRED ({abs(cert['days_remaining'])} days ago)"
            else:
                days_text = f"{cert['days_remaining']} days"
            items.append(f'<td class="cert-days">{days_text}</td>')
        else:
            items.append('<td class="cert-days">Unknown</td>')

        items.append("</tr>")

    items.append("</tbody>")
    items.append("</table>")

    # Summary stats
    critical_count = sum(
        1
        for c in cert_info
        if c["expiry_class"] == "cert-critical" or c["expiry_class"] == "cert-expired"
    )
    warning_count = sum(1 for c in cert_info if c["expiry_class"] == "cert-warning")
    ok_count = sum(1 for c in cert_info if c["expiry_class"] == "cert-ok")

    items.append('<div class="cert-summary">')
    items.append(
        f'<span class="cert-summary-item cert-summary-critical">🔴 Critical/Expired: {critical_count}</span>'
    )
    items.append(
        f'<span class="cert-summary-item cert-summary-warning">⚠️ Warning (&lt;90 days): {warning_count}</span>'
    )
    items.append(
        f'<span class="cert-summary-item cert-summary-ok">✓ OK (&gt;90 days): {ok_count}</span>'
    )
    items.append("</div>")

    items.append("</details>")  # Close collapsible section
    items.append("</div>")  # End certificate-table section
    return "".join(items)


def _build_hardware_inventory_section(physical: PhysicalProfile | None) -> str:
    """Build hardware component inventory table (Phase 3 Enhancement).

    Displays:
    - Part numbers (for procurement/CVE lookup)
    - Component names
    - Supplier information
    - Version/revision
    - Specifications (processor, memory, ports, etc.)
    - Sortable by supplier for diversity analysis
    """
    if not physical:
        return ""

    hardware_components = physical.hardware_components
    if not hardware_components or len(hardware_components) == 0:
        return ""

    items = []

    items.append('<div class="hardware-inventory">')
    items.append('<details style="cursor: pointer;">')
    items.append(
        '<summary style="list-style: none; padding: 16px; background: #f8f9fa; border: 5px solid #000; margin-bottom: 16px; cursor: pointer;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">🔧 Hardware Component Inventory</h3>'
    )
    items.append(
        f'<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ {len(hardware_components)} components</span>'
    )
    items.append("</summary>")
    items.append(
        '<p class="section-description" style="margin-top: 12px;">Bill of Materials (BOM) for procurement tracking and vulnerability assessment</p>'
    )

    # Build HTML table
    items.append('<table class="hardware-table">')
    items.append("<thead>")
    items.append("<tr>")
    items.append("<th>Part Number</th>")
    items.append("<th>Component</th>")
    items.append("<th>Supplier</th>")
    items.append("<th>Version</th>")
    items.append("<th>Key Specifications</th>")
    items.append("</tr>")
    items.append("</thead>")
    items.append("<tbody>")

    for hw in hardware_components:
        # Extract fields (support both dict and Pydantic model)
        if isinstance(hw, dict):
            part_number = hw.get("partNumber") or hw.get("part_number", "N/A")
            name = hw.get("name", "Unknown Component")
            supplier = hw.get("supplier", "Unknown")
            version = hw.get("version", "N/A")
            specs = hw.get("specifications", {})
        else:
            part_number = hw.part_number or "N/A"
            name = getattr(hw, "name", "Unknown Component")
            supplier = getattr(hw, "supplier", "Unknown")
            version = getattr(hw, "version", "N/A")
            specs = getattr(hw, "specifications", {})

        items.append("<tr>")

        # Part Number (monospace, clickable - future: link to CVE database)
        items.append(
            f'<td class="hw-part"><code class="part-number">{_esc(part_number)}</code></td>'
        )

        # Component Name
        items.append(f'<td class="hw-name">{_esc(name)}</td>')

        # Supplier
        items.append(f'<td class="hw-supplier">{_esc(supplier)}</td>')

        # Version
        items.append(f'<td class="hw-version">{_esc(version)}</td>')

        # Specifications (formatted as key-value pairs)
        items.append('<td class="hw-specs">')
        if specs:
            if isinstance(specs, dict):
                spec_items = []
                # Prioritize important specs
                priority_keys = [
                    "processor",
                    "memory",
                    "work_memory",
                    "storage",
                    "ethernet_ports",
                    "power_supply",
                ]

                # Show priority specs first
                for key in priority_keys:
                    if key in specs:
                        display_key = key.replace("_", " ").title()
                        spec_items.append(
                            f'<span class="spec-item"><strong>{_esc(display_key)}:</strong> {_esc(specs[key])}</span>'
                        )

                # Add remaining specs (limit to prevent clutter)
                other_specs = [k for k in specs.keys() if k not in priority_keys]
                for key in other_specs[:3]:  # Show up to 3 additional specs
                    display_key = key.replace("_", " ").title()
                    spec_items.append(
                        f'<span class="spec-item"><strong>{_esc(display_key)}:</strong> {_esc(specs[key])}</span>'
                    )

                items.append("<br>".join(spec_items))
            else:
                items.append(_esc(specs))
        else:
            items.append('<span class="spec-none">No specifications available</span>')
        items.append("</td>")

        items.append("</tr>")

    items.append("</tbody>")
    items.append("</table>")

    # Summary stats
    total_components = len(hardware_components)
    unique_suppliers = len(
        {
            hw.get("supplier", "Unknown")
            if isinstance(hw, dict)
            else getattr(hw, "supplier", "Unknown")
            for hw in hardware_components
        }
    )

    items.append('<div class="hw-summary">')
    items.append(
        f'<span class="hw-summary-item">📦 Total Components: <strong>{total_components}</strong></span>'
    )
    items.append(
        f'<span class="hw-summary-item">🏭 Unique Suppliers: <strong>{unique_suppliers}</strong></span>'
    )
    items.append("</div>")

    items.append("</details>")  # Close collapsible section
    items.append("</div>")  # End hardware-inventory section
    return "".join(items)


def _build_supply_chain_section(lifecycle: LifecycleProfile | None) -> str:
    """Build supply chain transparency section (Phase 3 Enhancement).

    Displays:
    - Supplier names and components
    - Supplier locations as the vendor declared them (NIS2 Article 21)
    - Manufacturing processes
    """
    if not lifecycle:
        return ""

    suppliers = lifecycle.suppliers
    manufacturing_processes = lifecycle.manufacturing_processes

    if (not suppliers or len(suppliers) == 0) and (
        not manufacturing_processes or len(manufacturing_processes) == 0
    ):
        return ""

    items = []

    items.append('<div class="supply-chain">')
    items.append('<details style="cursor: pointer;">')
    items.append(
        '<summary style="list-style: none; padding: 16px; background: #f8f9fa; border: 5px solid #000; margin-bottom: 16px; cursor: pointer;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">🏭 Supply Chain Transparency</h3>'
    )
    supplier_count = len(
        [
            s
            for s in (suppliers or [])
            if (s.get("name", "") if isinstance(s, dict) else getattr(s, "name", "")).lower()
            != "unknown"
        ]
    )
    items.append(
        f'<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ {supplier_count} suppliers</span>'
    )
    items.append("</summary>")
    items.append(
        '<p class="section-description" style="margin-top: 12px;">Supplier and manufacturing traceability for NIS2 Article 21 compliance</p>'
    )

    # Suppliers Section
    if suppliers and len(suppliers) > 0:
        items.append('<h4 class="subsection-header">📦 Supplier Network</h4>')
        items.append('<table class="supply-table">')
        items.append("<thead>")
        items.append("<tr>")
        items.append("<th>Supplier</th>")
        items.append("<th>Component/Service</th>")
        items.append("<th>Part Number</th>")
        items.append("<th>Location</th>")
        items.append("</tr>")
        items.append("</thead>")
        items.append("<tbody>")

        for supplier in suppliers:
            # Extract fields (support both dict and Pydantic model)
            if isinstance(supplier, dict):
                name = supplier.get("name", "Unknown")
                component_name = supplier.get("componentName") or supplier.get(
                    "component_name", "N/A"
                )
                part_number = supplier.get("partNumber") or supplier.get("part_number", "N/A")
                location = supplier.get("location", None)
            else:
                name = supplier.name
                component_name = supplier.component_name or "N/A"
                part_number = supplier.part_number or "N/A"
                location = supplier.location

            # Skip "unknown" suppliers (test entries)
            if name.lower() == "unknown":
                continue

            items.append("<tr>")

            # Supplier Name
            items.append(f'<td class="supply-name">{_esc(name)}</td>')

            # Component/Service
            items.append(f'<td class="supply-component">{_esc(component_name)}</td>')

            # Part Number
            items.append(
                f'<td class="supply-part"><code class="part-number-small">{_esc(part_number)}</code></td>'
            )

            # Location as the vendor declared it
            items.append(f'<td class="supply-location">{_esc(location or "Not declared")}</td>')

            items.append("</tr>")

        items.append("</tbody>")
        items.append("</table>")

    # Manufacturing Processes Section
    if manufacturing_processes and len(manufacturing_processes) > 0:
        items.append('<h4 class="subsection-header">⚙️ Manufacturing Processes</h4>')
        items.append('<div class="mfg-processes">')

        for process in manufacturing_processes:
            # Extract fields - ManufacturingProcess model uses 'step' not 'name'
            if isinstance(process, dict):
                name = process.get("step") or process.get("name", "Unknown Process")
                description = process.get("description", "")
            else:
                name = process.step or "Unknown Process"
                description = process.description

            items.append('<div class="mfg-process-card">')
            items.append(f'<div class="mfg-process-name">{_esc(name)}</div>')
            if description:
                items.append(f'<div class="mfg-process-desc">{_esc(description)}</div>')
            items.append("</div>")

        items.append("</div>")

    # Summary Stats
    unique_suppliers_count = (
        len(
            [
                s
                for s in suppliers
                if (
                    s.get("name", "unknown")
                    if isinstance(s, dict)
                    else getattr(s, "name", "unknown")
                ).lower()
                != "unknown"
            ]
        )
        if suppliers
        else 0
    )

    items.append('<div class="supply-summary">')
    items.append(
        f'<span class="supply-summary-item">🏭 Suppliers: <strong>{unique_suppliers_count}</strong></span>'
    )
    if manufacturing_processes:
        items.append(
            f'<span class="supply-summary-item">⚙️ Manufacturing Steps: <strong>{len(manufacturing_processes)}</strong></span>'
        )
    items.append("</div>")

    items.append("</details>")  # Close collapsible section
    items.append("</div>")  # End supply-chain section
    return "".join(items)


def _build_cloud_service_section(cloud: CloudProfile | None) -> str:
    """Build cloud service registry section (Phase 3 Enhancement).

    Renders cloud profile data from two possible sources:
    1. Structured cloud_services/cloudServices array (legacy format with name/provider/endpoints)
    2. Flat cloud profile fields: cloud_providers, cloud_services_used, cloud_endpoints,
       data_transmitted_to_cloud, data_residency_regions, api_rate_limits (current schema)
    """
    if not cloud:
        return ""

    # Check for structured cloud_services (legacy format)
    cloud_services = cloud.cloud_services
    # Check for flat cloud profile fields (current schema)
    cloud_providers = getattr(cloud, "cloud_providers", None)
    cloud_services_used = getattr(cloud, "cloud_services_used", None)
    cloud_endpoints = getattr(cloud, "cloud_endpoints", None)
    data_transmitted = getattr(cloud, "data_transmitted_to_cloud", None)
    data_residency = getattr(cloud, "data_residency_regions", None)
    api_rate_limits = getattr(cloud, "api_rate_limits", None)
    offline_degradation = getattr(cloud, "offline_graceful_degradation", None)
    requires_connectivity = getattr(cloud, "requires_cloud_connectivity", None)

    # Determine if we have enough data to render
    has_structured = bool(cloud_services)
    has_flat = (
        (cloud_providers and len(cloud_providers) > 0)
        or (cloud_services_used and len(cloud_services_used) > 0)
        or (cloud_endpoints and len(cloud_endpoints) > 0)
    )

    if not has_structured and not has_flat:
        return ""

    items = []
    items.append('<div class="cloud-services">')
    items.append('<details style="cursor: pointer;">')

    # Calculate summary count
    service_count = 0
    if cloud_services:
        service_count = len(cloud_services)
    elif cloud_services_used:
        service_count = len(cloud_services_used)

    items.append(
        '<summary style="list-style: none; padding: 16px; background: #f8f9fa; border: 5px solid #000; margin-bottom: 16px; cursor: pointer;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">☁️ Cloud Service Registry</h3>'
    )
    items.append(
        f'<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ {service_count} services</span>'
    )
    items.append("</summary>")
    items.append('<div style="padding: 16px;">')
    items.append(
        '<p class="section-description">External service endpoints and data flow disclosure for firewall configuration and GDPR compliance</p>'
    )

    # --- Render structured cloud_services (legacy format) ---
    if cloud_services:
        for service in cloud_services:
            if isinstance(service, dict):
                name = service.get("name", "Unknown Service")
                provider = service.get("provider", "Unknown")
                endpoints = service.get("endpoints", [])
                authenticated = service.get("authenticated", False)
                data_types = service.get("dataTypes") or service.get("data_types", [])
            else:
                name = getattr(service, "name", "Unknown Service")
                provider = getattr(service, "provider", "Unknown")
                endpoints = getattr(service, "endpoints", [])
                authenticated = getattr(service, "authenticated", False)
                data_types = service.data_types or []

            items.append('<div class="cloud-service-card">')
            items.append('<div class="cloud-service-header">')
            items.append(f'<span class="cloud-service-name">{_esc(name)}</span>')
            items.append(f'<span class="cloud-provider-badge">{_esc(provider)}</span>')
            items.append("</div>")

            auth_icon = "🔒" if authenticated else "🔓"
            auth_text = "Authentication Required" if authenticated else "Authentication Optional"
            items.append(
                f'<div class="cloud-auth {"auth-required" if authenticated else "auth-optional"}">{auth_icon} {auth_text}</div>'
            )

            if endpoints:
                items.append('<div class="cloud-endpoints"><strong>🌐 Endpoints:</strong>')
                items.append('<ul class="endpoint-list">')
                for endpoint in endpoints:
                    items.append(f'<li><code class="endpoint-url">{_esc(endpoint)}</code></li>')
                items.append("</ul></div>")

            if data_types:
                items.append('<div class="cloud-data-types"><strong>📊 Data Types:</strong> ')
                items.append(
                    " ".join(
                        f'<span class="data-type-badge">{_esc(dt)}</span>' for dt in data_types
                    )
                )
                items.append("</div>")

            items.append("</div>")

    # --- Render flat cloud profile fields (current schema) ---
    elif has_flat:
        # Cloud connectivity status
        items.append(
            '<div style="margin-bottom: 16px; padding: 12px; background: #e3f2fd; border-left: 4px solid #1976d2;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #1976d2;">🔗 Cloud Connectivity</h4>')
        if requires_connectivity is not None:
            conn_icon = "✓ Required" if requires_connectivity else "○ Optional"
            items.append(
                f'<div class="infra-item"><span class="infra-label">Cloud Required:</span> <strong>{conn_icon}</strong></div>'
            )
        if offline_degradation is not None:
            degrade_icon = "✓ Supported" if offline_degradation else "✗ No offline mode"
            degrade_color = "#28a745" if offline_degradation else "#dc3545"
            items.append(
                f'<div class="infra-item"><span class="infra-label">Offline Graceful Degradation:</span> <strong style="color: {degrade_color};">{degrade_icon}</strong></div>'
            )
        items.append("</div>")

        # Cloud providers
        if cloud_providers and len(cloud_providers) > 0:
            items.append(
                '<div style="margin-bottom: 16px; padding: 12px; background: #f3e5f5; border-left: 4px solid #9c27b0;">'
            )
            items.append('<h4 style="margin: 0 0 10px 0; color: #9c27b0;">☁️ Cloud Providers</h4>')
            provider_badges = " ".join(
                f'<span style="display: inline-block; background: #9c27b0; color: white; padding: 3px 10px; border-radius: 12px; margin: 2px; font-size: 0.9em; font-weight: 600;">{_esc(p.upper())}</span>'
                for p in cloud_providers
            )
            items.append(f"<div>{provider_badges}</div>")
            items.append("</div>")

        # Cloud services used
        if cloud_services_used and len(cloud_services_used) > 0:
            items.append(
                '<div style="margin-bottom: 16px; padding: 12px; background: #fff3e0; border-left: 4px solid #ff9800;">'
            )
            items.append('<h4 style="margin: 0 0 10px 0; color: #f57c00;">⚙️ Services Used</h4>')
            items.append('<ul style="margin: 0; padding-left: 20px;">')
            for svc in cloud_services_used:
                items.append(f'<li style="margin: 4px 0;">{_esc(svc)}</li>')
            items.append("</ul>")
            items.append("</div>")

        # Cloud endpoints (for firewall configuration)
        if cloud_endpoints and len(cloud_endpoints) > 0:
            items.append(
                '<div style="margin-bottom: 16px; padding: 12px; background: #e8f5e9; border-left: 4px solid #4caf50;">'
            )
            items.append(
                '<h4 style="margin: 0 0 10px 0; color: #388e3c;">🌐 Endpoints (Firewall Whitelist)</h4>'
            )
            items.append('<ul class="endpoint-list" style="margin: 0; padding-left: 20px;">')
            for endpoint in cloud_endpoints:
                items.append(
                    f'<li style="margin: 4px 0;"><code class="endpoint-url" style="background: #e8f5e9; padding: 2px 6px; border-radius: 3px;">{_esc(endpoint)}</code></li>'
                )
            items.append("</ul>")
            items.append("</div>")

        # Data transmitted to cloud (GDPR compliance)
        if data_transmitted and len(data_transmitted) > 0:
            items.append(
                '<div style="margin-bottom: 16px; padding: 12px; background: #fce4ec; border-left: 4px solid #e91e63;">'
            )
            items.append(
                '<h4 style="margin: 0 0 10px 0; color: #c2185b;">📊 Data Transmitted (GDPR)</h4>'
            )
            data_badges = " ".join(
                f'<span class="data-type-badge" style="display: inline-block; background: #e91e63; color: white; padding: 3px 10px; border-radius: 12px; margin: 2px; font-size: 0.9em;">{_esc(dt)}</span>'
                for dt in data_transmitted
            )
            items.append(f"<div>{data_badges}</div>")
            items.append("</div>")

        # Data residency regions
        if data_residency and len(data_residency) > 0:
            items.append(
                '<div style="margin-bottom: 16px; padding: 12px; background: #e0f7fa; border-left: 4px solid #00bcd4;">'
            )
            items.append(
                '<h4 style="margin: 0 0 10px 0; color: #00838f;">🌍 Data Residency Regions</h4>'
            )
            region_badges = " ".join(
                f'<span style="display: inline-block; background: #00bcd4; color: white; padding: 3px 10px; border-radius: 12px; margin: 2px; font-size: 0.9em;">{_esc(r)}</span>'
                for r in data_residency
            )
            items.append(f"<div>{region_badges}</div>")
            items.append("</div>")

        # API rate limits
        if api_rate_limits:
            items.append(
                '<div style="margin-bottom: 16px; padding: 12px; background: #fff8e1; border-left: 4px solid #ffc107; border-radius: 4px;">'
            )
            items.append('<h4 style="margin: 0 0 10px 0; color: #f57c00;">⏱️ API Rate Limits</h4>')

            # Parse rate limit string into structured rows
            # Supports formats: "Service: limit. Service2: limit2." or "Service: limit; Service2: limit2"
            rate_str = str(api_rate_limits).strip()
            # Split on sentence boundaries (". ") or semicolons, keeping "Service: detail" pairs
            import re as _re

            # Split on ". " but not on decimal numbers like "1.5" — look for ". " followed by uppercase or end
            rate_entries = _re.split(r"\.\s+(?=[A-Z@])", rate_str)
            # Also handle semicolon-delimited
            expanded: list[str] = []
            for entry in rate_entries:
                expanded.extend(e.strip() for e in entry.split(";") if e.strip())
            rate_entries = [e.rstrip(".") for e in expanded if e]

            if len(rate_entries) > 1 or ":" in rate_str:
                # Render as a structured table
                items.append(
                    '<table style="width: 100%; border-collapse: collapse; font-size: 0.92em;">'
                )
                items.append('<thead><tr style="border-bottom: 2px solid #ffe082;">')
                items.append(
                    '<th style="text-align: left; padding: 6px 10px; color: #e65100; font-weight: 600;">Service</th>'
                )
                items.append(
                    '<th style="text-align: left; padding: 6px 10px; color: #e65100; font-weight: 600;">Rate Limit</th>'
                )
                items.append("</tr></thead><tbody>")
                for entry in rate_entries:
                    if ":" in entry:
                        limit_service, _, limit = entry.partition(":")
                        limit_service = limit_service.strip()
                        limit = limit.strip()
                    else:
                        limit_service = ""
                        limit = entry.strip()
                    items.append('<tr style="border-bottom: 1px solid #fff0c4;">')
                    if limit_service:
                        items.append(
                            f'<td style="padding: 6px 10px; font-weight: 600; white-space: nowrap;">'
                            f'<code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px; '
                            f'font-size: 0.9em;">{_esc(limit_service)}</code></td>'
                        )
                    else:
                        items.append('<td style="padding: 6px 10px;">—</td>')
                    items.append(
                        f'<td style="padding: 6px 10px; color: #5d4037;">{_esc(limit)}</td>'
                    )
                    items.append("</tr>")
                items.append("</tbody></table>")
            else:
                # Single entry or unparseable — render as styled paragraph
                items.append(
                    f'<div style="font-size: 0.95em; color: #5d4037;">{_esc(api_rate_limits)}</div>'
                )

            items.append("</div>")

    # Backup & Recovery (TCA Section 13)
    backup_supported = getattr(cloud, "backup_supported", None)
    backup_frequency = getattr(cloud, "backup_frequency", None)
    backup_encrypted = getattr(cloud, "backup_encrypted", None)
    backup_location = getattr(cloud, "backup_storage_location", None)
    rto_hours = getattr(cloud, "rto_hours", None)
    rpo_hours = getattr(cloud, "rpo_hours", None)
    dr_plan = getattr(cloud, "dr_plan_url", None)

    backup_parts = []
    if backup_supported is not None:
        if backup_supported:
            backup_parts.append(
                '<span style="color: #1a7f37; font-weight: 600;">✓ Backup Supported</span>'
            )
        else:
            backup_parts.append(
                '<span style="color: #d1242f; font-weight: 600;">✗ No Backup</span>'
            )
    if backup_frequency:
        backup_parts.append(f"<strong>Frequency:</strong> {_esc(backup_frequency)}")
    if backup_encrypted is not None:
        enc_text = "✓ Encrypted" if backup_encrypted else "⚠ Not Encrypted"
        enc_color = "#1a7f37" if backup_encrypted else "#dfb317"
        backup_parts.append(
            f'<span style="color: {enc_color}; font-weight: 600;">{enc_text}</span>'
        )
    if backup_location:
        backup_parts.append(f"<strong>Storage:</strong> {_esc(backup_location)}")
    if rto_hours is not None:
        backup_parts.append(f"<strong>RTO:</strong> {rto_hours}h")
    if rpo_hours is not None:
        backup_parts.append(f"<strong>RPO:</strong> {rpo_hours}h")
    dr_plan_href = _safe_href(dr_plan)
    if dr_plan_href:
        backup_parts.append(
            f'<strong>DR Plan:</strong> <a href="{_esc(dr_plan_href)}" target="_blank" rel="noopener noreferrer">View</a>'
        )
    elif dr_plan:
        backup_parts.append(f"<strong>DR Plan:</strong> {_esc(dr_plan)}")

    if backup_parts:
        items.append(
            '<div style="margin-bottom: 16px; padding: 12px; background: #f3e5f5; border-left: 4px solid #9c27b0; border-radius: 4px;">'
        )
        items.append(
            '<h4 style="margin: 0 0 10px 0; color: #7b1fa2;">💾 Backup & Disaster Recovery</h4>'
        )
        items.append('<div style="display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.95em;">')
        for part in backup_parts:
            items.append(f"<div>{part}</div>")
        items.append("</div></div>")

    # Summary Stats
    items.append(
        '<div class="cloud-summary" style="margin-top: 12px; padding: 10px; background: #f5f5f5; border-top: 2px solid #ddd; display: flex; justify-content: space-around;">'
    )
    if cloud_providers:
        items.append(
            f'<span class="cloud-summary-item">☁️ Providers: <strong>{len(cloud_providers)}</strong></span>'
        )
    if cloud_endpoints:
        items.append(
            f'<span class="cloud-summary-item">🌐 Endpoints: <strong>{len(cloud_endpoints)}</strong></span>'
        )
    if cloud_services_used:
        items.append(
            f'<span class="cloud-summary-item">⚙️ Services: <strong>{len(cloud_services_used)}</strong></span>'
        )
    items.append("</div>")

    items.append("</div>")  # Close padding div
    items.append("</details>")
    items.append("</div>")
    return "".join(items)


def _build_observability_section(observability: ObservabilityProfile | None) -> str:
    """Build comprehensive observability section for logging, monitoring, and telemetry.

    Covers 5 key areas:
    1. Logging & Audit Trail - log destinations, formats, remote logging capability
    2. Management Interfaces - API, CLI, SNMP, web UI access methods
    3. Time Synchronization - NTP, PTP, GPS configuration
    4. Monitoring & Telemetry - health checks, metrics export, alerting
    5. Operational Context - deployment metadata, backup procedures
    """
    if not observability:
        return ""

    items = []

    items.append('<div class="observability-section">')
    items.append('<details style="cursor: pointer;">')

    # Calculate summary statistics
    log_dest_count = len(observability.log_destinations) if observability.log_destinations else 0
    mgmt_if_count = (
        len(observability.management_interfaces) if observability.management_interfaces else 0
    )
    _has_time_sync = observability.time_sync_config is not None
    _has_metrics = (
        observability.metrics_export_formats is not None
        and len(observability.metrics_export_formats) > 0
    )
    _has_alerts = (
        observability.alerting_mechanisms is not None and len(observability.alerting_mechanisms) > 0
    )

    items.append(
        '<summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #000; cursor: pointer;">'
    )
    items.append(
        '<p class="section-title" style="display: inline; margin: 0;">📊 Observability & Operations</p>'
    )
    items.append(
        '<span style="float: right; font-size: 1.0em; font-weight: 600; color: #333;">▼ Logging, Monitoring, Management</span>'
    )
    items.append("</summary>")

    items.append('<div style="padding: 16px;">')
    items.append(
        '<p class="section-description">System logging, monitoring, telemetry, and operational management capabilities</p>'
    )

    # =========================================================================
    # SECTION 1: LOGGING & AUDIT TRAIL
    # =========================================================================
    items.append(
        '<div style="margin-top: 16px; padding: 12px; background: #f0f8ff; border-left: 4px solid #0066cc;">'
    )
    items.append('<h4 style="margin: 0 0 10px 0; color: #0066cc;">📝 Logging & Audit Trail</h4>')

    # Remote logging capability
    remote_logging_status = (
        "✓ Supported" if observability.supports_remote_logging else "○ Local Only"
    )
    items.append(
        f'<div class="infra-item"><span class="infra-label">🌐 Remote Logging:</span> <strong>{remote_logging_status}</strong></div>'
    )

    # Log destinations
    if observability.log_destinations and len(observability.log_destinations) > 0:
        items.append(
            f'<div class="infra-item"><span class="infra-label">📍 Log Destinations:</span> <strong>{log_dest_count} configured</strong></div>'
        )
        items.append('<div style="margin-left: 20px; margin-top: 8px;">')
        for dest in observability.log_destinations:
            dest_type = dest.destination_type if hasattr(dest, "destination_type") else "unknown"
            log_format = dest.log_format if hasattr(dest, "log_format") else "unspecified"
            tls_required = dest.tls_required if hasattr(dest, "tls_required") else False
            log_sources = dest.log_sources if hasattr(dest, "log_sources") else []

            tls_icon = "🔒" if tls_required else "○"
            items.append('<div style="margin-bottom: 6px;">')
            items.append(
                f'  <span style="font-family: monospace; background: #e8f4f8; padding: 2px 6px; border-radius: 3px;">{_esc(dest_type)}</span> '
            )
            items.append(f"  {tls_icon} Format: <code>{_esc(log_format)}</code>")
            if log_sources:
                sources_str = _esc_join(log_sources[:3])
                if len(log_sources) > 3:
                    sources_str += f" +{len(log_sources) - 3} more"
                items.append(f" | Sources: {sources_str}")
            items.append("</div>")
        items.append("</div>")
    else:
        items.append(
            '<div class="infra-item"><span class="infra-label">⚠️ Log Destinations:</span> None configured</div>'
        )

    # Log retention policy
    if observability.log_retention_policy:
        items.append(
            f'<div class="infra-item"><span class="infra-label">🗄️ Retention Policy:</span> {_esc(observability.log_retention_policy)}</div>'
        )

    items.append("</div>")  # End logging section

    # =========================================================================
    # SECTION 2: MANAGEMENT INTERFACES
    # =========================================================================
    items.append(
        '<div style="margin-top: 16px; padding: 12px; background: #fff9f0; border-left: 4px solid #ff9800;">'
    )
    items.append('<h4 style="margin: 0 0 10px 0; color: #ff9800;">⚙️ Management Interfaces</h4>')

    if observability.management_interfaces and len(observability.management_interfaces) > 0:
        items.append(
            f'<div class="infra-item"><span class="infra-label">🖥️ Interfaces Available:</span> <strong>{mgmt_if_count} configured</strong></div>'
        )
        items.append('<div style="margin-left: 20px; margin-top: 8px;">')
        for iface in observability.management_interfaces:
            iface_type = iface.interface_type if hasattr(iface, "interface_type") else "unknown"
            enabled = iface.enabled_by_default if hasattr(iface, "enabled_by_default") else False
            port = iface.port if hasattr(iface, "port") else None
            auth_required = (
                iface.requires_authentication
                if hasattr(iface, "requires_authentication")
                else (
                    iface.authentication_required
                    if hasattr(iface, "authentication_required")
                    else False
                )
            )

            status_icon = "✓" if enabled else "○"
            auth_icon = "🔐" if auth_required else "⚠️"
            port_str = f":{port}" if port else ""
            items.append('<div style="margin-bottom: 6px;">')
            items.append(
                f'  <span style="font-family: monospace; background: #fff4e6; padding: 2px 6px; border-radius: 3px;">{_esc(iface_type)}{_esc(port_str)}</span> '
            )
            items.append(
                f"  {status_icon} {'Enabled' if enabled else 'Disabled'} | {auth_icon} {'Auth Required' if auth_required else 'No Auth'}"
            )
            items.append("</div>")
        items.append("</div>")
    else:
        items.append(
            '<div class="infra-item"><span class="infra-label">⚠️ Management Interfaces:</span> None configured</div>'
        )

    # Automation support
    automation_status = (
        "✓ API/Automation Ready"
        if observability.supports_automation
        else "○ Manual Configuration Only"
    )
    items.append(
        f'<div class="infra-item"><span class="infra-label">🤖 Automation:</span> {automation_status}</div>'
    )

    # Read-only monitoring
    if observability.read_only_monitoring_mode:
        items.append(
            '<div class="infra-item"><span class="infra-label">👁️ Read-Only Mode:</span> ✓ Available (monitoring without admin privileges)</div>'
        )

    # Default disabled posture
    if observability.default_management_disabled:
        items.append(
            '<div class="infra-item"><span class="infra-label">🔒 Zero-Trust Posture:</span> ✓ All management disabled by default</div>'
        )

    items.append("</div>")  # End management interfaces section

    # =========================================================================
    # SECTION 3: TIME SYNCHRONIZATION
    # =========================================================================
    items.append(
        '<div style="margin-top: 16px; padding: 12px; background: #f0fff4; border-left: 4px solid #4caf50;">'
    )
    items.append('<h4 style="margin: 0 0 10px 0; color: #4caf50;">⏰ Time Synchronization</h4>')

    if observability.time_sync_config:
        ts = observability.time_sync_config
        protocol = ts.protocol if hasattr(ts, "protocol") else "unknown"
        required = ts.required_for_operation if hasattr(ts, "required_for_operation") else False
        external_source = ts.external_time_source if hasattr(ts, "external_time_source") else None

        items.append(
            f'<div class="infra-item"><span class="infra-label">🕐 Protocol:</span> <code>{_esc(protocol.upper())}</code></div>'
        )

        if required:
            items.append(
                '<div class="infra-item"><span class="infra-label">⚠️ Criticality:</span> <strong>Required for operation</strong></div>'
            )

        if external_source:
            items.append(
                f'<div class="infra-item"><span class="infra-label">🌍 Time Source:</span> {_esc(external_source)}</div>'
            )

        # Clock drift tolerance
        if observability.clock_drift_tolerance_ppm:
            items.append(
                f'<div class="infra-item"><span class="infra-label">📊 Drift Tolerance:</span> {observability.clock_drift_tolerance_ppm} PPM</div>'
            )
    else:
        items.append(
            '<div class="infra-item"><span class="infra-label">⚠️ Time Sync:</span> Not configured</div>'
        )

    # Time zone configurability
    tz_status = "✓ Configurable" if observability.time_zone_configurable else "○ Fixed UTC"
    items.append(
        f'<div class="infra-item"><span class="infra-label">🌍 Time Zone:</span> {tz_status}</div>'
    )

    items.append("</div>")  # End time sync section

    # =========================================================================
    # SECTION 4: MONITORING & TELEMETRY
    # =========================================================================
    items.append(
        '<div style="margin-top: 16px; padding: 12px; background: #fff0f5; border-left: 4px solid #e91e63;">'
    )
    items.append('<h4 style="margin: 0 0 10px 0; color: #e91e63;">📈 Monitoring & Telemetry</h4>')

    # Health check endpoint
    if observability.health_check_endpoint:
        items.append(
            f'<div class="infra-item"><span class="infra-label">❤️ Health Endpoint:</span> <code>{_esc(observability.health_check_endpoint)}</code></div>'
        )

    # Metrics export formats
    if observability.metrics_export_formats:
        formats_str = _esc_join(observability.metrics_export_formats)
        items.append(
            f'<div class="infra-item"><span class="infra-label">📊 Metrics Formats:</span> <code>{formats_str}</code></div>'
        )
    else:
        items.append(
            '<div class="infra-item"><span class="infra-label">⚠️ Metrics Export:</span> Not configured</div>'
        )

    # Distributed tracing
    if observability.supports_distributed_tracing:
        items.append(
            '<div class="infra-item"><span class="infra-label">🔍 Distributed Tracing:</span> ✓ OpenTelemetry/Zipkin supported</div>'
        )

    # Alerting mechanisms
    if observability.alerting_mechanisms and len(observability.alerting_mechanisms) > 0:
        alert_methods = _esc_join(observability.alerting_mechanisms)
        items.append(
            f'<div class="infra-item"><span class="infra-label">🚨 Alerting:</span> {alert_methods}</div>'
        )
    else:
        items.append(
            '<div class="infra-item"><span class="infra-label">○ Alerting:</span> No automated alerting configured</div>'
        )

    items.append("</div>")  # End monitoring section

    # =========================================================================
    # SECTION 5: OPERATIONAL CONTEXT (from OBOM)
    # =========================================================================
    if observability.operational_context:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #fff8e1; border-left: 4px solid #ffc107;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #f57c00;">🏭 Operational Context</h4>')

        op_ctx = observability.operational_context

        if op_ctx.deployment_environment:
            items.append(
                f'<div class="infra-item"><span class="infra-label">🌍 Environment:</span> {_esc(op_ctx.deployment_environment)}</div>'
            )

        if op_ctx.deployment_region:
            items.append(
                f'<div class="infra-item"><span class="infra-label">📍 Region:</span> {_esc(op_ctx.deployment_region)}</div>'
            )

        if op_ctx.backup_strategy:
            items.append(
                f'<div class="infra-item"><span class="infra-label">💾 Backup Strategy:</span> {_esc(op_ctx.backup_strategy)}</div>'
            )

        items.append("</div>")  # End operational context section

    items.append("</div>")  # End padding div
    items.append("</details>")  # Close collapsible section
    items.append("</div>")  # End observability-section
    return "".join(items)


def _build_industrial_protocols_section(component: Component) -> str:
    """Build Industrial Protocols (OT/ICS) section matching Network Infrastructure Requirements format.

    Organized into subsections:
    1. Protocol Configuration - Enabled protocols with roles and security settings
    2. Authentication & Security - Protocol-level security controls
    3. OT/ICS Specific Settings - Industrial-specific configuration details
    """
    if not component.security_profiles:
        return ""

    connectivity = getattr(component.security_profiles, "connectivity", None)
    if not connectivity:
        return ""

    industrial_protos = getattr(connectivity, "industrial_protocols", None)
    if not industrial_protos or len(industrial_protos) == 0:
        return ""

    items = []

    items.append('<div class="industrial-protocols-section">')
    items.append('<details style="cursor: pointer;">')
    items.append(
        '<summary style="list-style: none; padding: 16px; background: #f8f9fa; border: 5px solid #000; margin-bottom: 16px; cursor: pointer;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">🏭 Industrial Protocols (OT/ICS)</h3>'
    )
    items.append(
        f'<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ {len(industrial_protos)} protocols configured</span>'
    )
    items.append("</summary>")
    items.append(
        '<p class="section-description" style="margin-top: 12px;">Industrial automation and control system protocol configuration</p>'
    )

    # Group protocols by status (active vs inactive)
    active_protos = [p for p in industrial_protos if getattr(p, "enabled", False)]
    inactive_protos = [p for p in industrial_protos if not getattr(p, "enabled", False)]

    # =========================================================================
    # SECTION 1: ACTIVE PROTOCOLS
    # =========================================================================
    if active_protos:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #e8f5e9; border-left: 4px solid #4caf50;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #4caf50;">✓ Active Protocols</h4>')

        for proto in active_protos:
            protocol = getattr(proto, "protocol", "Unknown")
            role = getattr(proto, "role", None)
            security_enabled = getattr(proto, "security_enabled", False)
            auth_required = getattr(proto, "authentication_required", False)
            notes = getattr(proto, "notes", None)

            items.append(
                '<div style="margin-bottom: 16px; padding: 10px; background: white; border: 1px solid #ddd; border-radius: 4px;">'
            )
            items.append(
                f'<div style="font-weight: 700; font-size: 1.05em; margin-bottom: 6px;">🏭 {_esc(protocol)}</div>'
            )

            # Role
            if role:
                role_str = role.value if hasattr(role, "value") else str(role)
                items.append(
                    f'<div class="infra-item"><span class="infra-label">Role:</span> {_esc(role_str.replace("_", " ").title())}</div>'
                )

            # Security settings
            security_icon = "🔒" if security_enabled else "🔓"
            security_status = (
                '<span class="status-pass">✓ Enabled</span>'
                if security_enabled
                else '<span class="status-warning">○ Disabled</span>'
            )
            items.append(
                f'<div class="infra-item"><span class="infra-label">{security_icon} Security:</span> {security_status}</div>'
            )

            # Authentication
            auth_icon = "🔑" if auth_required else "○"
            auth_status = (
                '<span class="status-pass">✓ Required</span>'
                if auth_required
                else '<span class="status-warning">Not Required</span>'
            )
            items.append(
                f'<div class="infra-item"><span class="infra-label">{auth_icon} Authentication:</span> {auth_status}</div>'
            )

            # Notes
            if notes:
                items.append(
                    f'<div style="margin-top: 8px; padding: 8px; background: #fff9f0; border-left: 3px solid #f0ad4e; font-size: 0.9em;">📝 {_esc(notes)}</div>'
                )

            items.append("</div>")  # End protocol card

        items.append("</div>")  # End active protocols section

    # =========================================================================
    # SECTION 2: INACTIVE PROTOCOLS (if any)
    # =========================================================================
    if inactive_protos:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #f5f5f5; border-left: 4px solid #9e9e9e;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #757575;">○ Inactive Protocols</h4>')

        for proto in inactive_protos:
            protocol = getattr(proto, "protocol", "Unknown")
            role = getattr(proto, "role", None)
            notes = getattr(proto, "notes", None)

            items.append(
                '<div style="margin-bottom: 12px; padding: 8px; background: white; border: 1px solid #ddd; border-radius: 4px;">'
            )
            items.append(
                f'<div style="font-weight: 600; color: #757575; margin-bottom: 4px;">🏭 {_esc(protocol)} <span style="font-weight: 400; font-size: 0.9em; color: #999;">(disabled)</span></div>'
            )

            if role:
                role_str = role.value if hasattr(role, "value") else str(role)
                items.append(
                    f'<div style="font-size: 0.9em; color: #666;">Role: {_esc(role_str.replace("_", " ").title())}</div>'
                )

            if notes:
                items.append(
                    f'<div style="margin-top: 6px; padding: 6px; background: #fafafa; font-size: 0.85em; color: #666;">📝 {_esc(notes)}</div>'
                )

            items.append("</div>")  # End protocol card

        items.append("</div>")  # End inactive protocols section

    # =========================================================================
    # SECTION 3: SECURITY SUMMARY
    # =========================================================================
    items.append(
        '<div style="margin-top: 16px; padding: 12px; background: #fff0f5; border-left: 4px solid #e91e63;">'
    )
    items.append('<h4 style="margin: 0 0 10px 0; color: #e91e63;">🔒 Security Summary</h4>')

    # Calculate security statistics
    total_count = len(industrial_protos)
    secured_count = len([p for p in industrial_protos if getattr(p, "security_enabled", False)])
    auth_count = len([p for p in industrial_protos if getattr(p, "authentication_required", False)])

    # Security-enabled percentage
    secured_pct = (secured_count / total_count * 100) if total_count > 0 else 0
    secured_class = (
        "status-pass"
        if secured_pct >= 80
        else "status-warning"
        if secured_pct >= 50
        else "status-fail"
    )
    items.append(
        f'<div class="infra-item"><span class="infra-label">🔒 Security Enabled:</span> <span class="{secured_class}">{secured_count}/{total_count} protocols ({secured_pct:.0f}%)</span></div>'
    )

    # Authentication-required percentage
    auth_pct = (auth_count / total_count * 100) if total_count > 0 else 0
    auth_class = (
        "status-pass" if auth_pct >= 80 else "status-warning" if auth_pct >= 50 else "status-fail"
    )
    items.append(
        f'<div class="infra-item"><span class="infra-label">🔑 Authentication Required:</span> <span class="{auth_class}">{auth_count}/{total_count} protocols ({auth_pct:.0f}%)</span></div>'
    )

    # Warning if any unsecured protocols are active
    unsecured_active = [p for p in active_protos if not getattr(p, "security_enabled", False)]
    if unsecured_active:
        unsecured_names = [getattr(p, "protocol", "Unknown") for p in unsecured_active]
        items.append(
            '<div style="margin-top: 8px; padding: 8px; background: #ffebee; border-left: 3px solid #dc3545;">'
        )
        items.append(
            f"<strong>⚠️ Security Warning:</strong> {len(unsecured_active)} active protocol(s) without security: <code>{_esc_join(unsecured_names)}</code>"
        )
        items.append("</div>")

    items.append("</div>")  # End security summary section

    items.append("</details>")  # Close collapsible section
    items.append("</div>")  # End industrial-protocols-section
    return "".join(items)


def _build_vendor_governance_section(artifact: TechFactsArtifact) -> str:
    """Build vendor governance section for procurement compliance (NIS2 Article 21)."""
    if not artifact.vendor_governance:
        return ""

    vg = artifact.vendor_governance
    items = []

    items.append('<div class="vendor-governance">')
    items.append('<h3 class="section-header">🏢 Vendor Governance</h3>')
    items.append(
        '<p class="section-description">Vendor security practices and compliance certifications</p>'
    )

    # Certifications (badges)
    if vg.certifications:
        cert_badges = " ".join(
            [f'<span class="cert-badge">{_esc(cert)}</span>' for cert in vg.certifications]
        )
        items.append(
            f'<div class="gov-item"><span class="gov-label">🏆 Certifications:</span> {cert_badges}</div>'
        )

    # SDLC attestation: the vendor's own answer, so the label says attested, not verified
    sdlc_status = (
        '<span class="status-pass">✓ Attested</span>'
        if vg.sdlc_attestation
        else '<span class="status-fail">✗ Not attested</span>'
    )
    items.append(
        f'<div class="gov-item"><span class="gov-label">🔧 Secure SDLC:</span> {sdlc_status}</div>'
    )

    # Privacy policy
    if vg.privacy_policy:
        policy_href = _safe_href(vg.privacy_policy)
        if policy_href:
            items.append(
                f'<div class="gov-item"><span class="gov-label">🔒 Privacy Policy:</span> <a href="{_esc(policy_href)}" target="_blank" rel="noopener noreferrer">View Policy</a></div>'
            )
        else:
            items.append(
                f'<div class="gov-item"><span class="gov-label">🔒 Privacy Policy:</span> {_esc(vg.privacy_policy)}</div>'
            )

    # Background checks
    if vg.background_checks is not None:
        bg_status = (
            '<span class="status-pass">✓ Required</span>'
            if vg.background_checks
            else '<span class="status-warning">Not Required</span>'
        )
        items.append(
            f'<div class="gov-item"><span class="gov-label">👥 Background Checks:</span> {bg_status}</div>'
        )

    items.append("</div>")
    return "".join(items)


def _build_security_critical_section(
    security: SecurityProfile | None, observability: ObservabilityProfile | None
) -> str:
    """Build security critical items section for security analyst focus with sorted data."""
    items = []

    items.append('<div class="security-critical">')
    items.append('<h3 class="section-header">🔒 Security Critical Items</h3>')
    items.append(
        '<p class="section-description">Immediate security controls requiring analyst attention</p>'
    )

    # Active vulnerabilities (link to detailed section)
    if observability:
        vuln_summary = getattr(observability, "vulnerability_summary", None)
        if vuln_summary:
            total = getattr(vuln_summary, "total_vulnerabilities", 0)
            critical = getattr(vuln_summary, "critical_count", 0)
            high = getattr(vuln_summary, "high_count", 0)

            if total > 0:
                vuln_parts = []
                if critical > 0:
                    vuln_parts.append(
                        f'<span style="color: #dc3545; font-weight: 700;">{critical} critical</span>'
                    )
                if high > 0:
                    vuln_parts.append(
                        f'<span style="color: #fd7e14; font-weight: 600;">{high} high</span>'
                    )

                vuln_text = (
                    f"{total} total ({', '.join(vuln_parts) if vuln_parts else 'low severity'})"
                )
                status_class = (
                    "status-fail"
                    if critical > 0
                    else "status-warning"
                    if high > 0
                    else "status-pass"
                )
                items.append(
                    f'<div class="security-critical-item"><span class="critical-label">🐛 Active Vulnerabilities:</span> <span class="{status_class}">{vuln_text}</span><br><span style="margin-left: 20px; font-size: 0.85em;"><a href="#vulnerability-details">→ View detailed CVE analysis</a></span></div>'
                )

    # Authentication & encryption
    if security:
        auth_req = security.authentication_required
        if auth_req is not None:
            status = (
                '<span class="status-pass">✓ Required</span>'
                if auth_req
                else '<span class="status-fail">✗ Not Required</span>'
            )
            items.append(
                f'<div class="security-critical-item"><span class="critical-label">🔐 Authentication:</span> {status}</div>'
            )

        encryption_rest = security.at_rest_encryption()
        if encryption_rest is not None:
            status = (
                '<span class="status-pass">✓ Enabled</span>'
                if encryption_rest
                else '<span class="status-warning">⚠ Off by default</span>'
            )
            items.append(
                f'<div class="security-critical-item"><span class="critical-label">🔒 Encryption at Rest:</span> {status}</div>'
            )

        encryption_transit = security.tls_enforced
        if encryption_transit is not None:
            status = (
                '<span class="status-pass">✓ Enforced</span>'
                if encryption_transit
                else '<span class="status-warning">⚠ Optional</span>'
            )
            items.append(
                f'<div class="security-critical-item"><span class="critical-label">🔐 TLS in Transit:</span> {status}</div>'
            )

    # Logging capability
    if observability:
        remote_logging = getattr(observability, "supports_remote_logging", None)
        if remote_logging is not None:
            status = (
                '<span class="status-pass">✓ Supported</span>'
                if remote_logging
                else '<span class="status-warning">⚠ Local Only</span>'
            )
            items.append(
                f'<div class="security-critical-item"><span class="critical-label">📝 Remote Logging:</span> {status}</div>'
            )

        # Log destinations count
        log_dests = getattr(observability, "log_destinations", None)
        if log_dests:
            dest_count = len(log_dests) if isinstance(log_dests, list) else 1
            items.append(
                f'<div class="security-critical-item"><span class="critical-label">📊 Log Destinations:</span> {dest_count} configured</div>'
            )

    # Default credentials warning (CRITICAL)
    if security:
        default_creds = security.default_credentials_exist
        if default_creds:
            items.append(
                '<div class="security-critical-item security-critical-warning"><span class="critical-label">⚠️  CRITICAL WARNING:</span> <span class="status-fail">Default credentials present - MUST be changed before deployment</span></div>'
            )

    items.append("</div>")
    return "".join(items)


def _build_infrastructure_requirements_section(component: Component) -> str:
    """Build infrastructure requirements section for NetOps teams (DHCP, QoS, DNS, MTU, routing, VLANs)."""
    if not component.security_profiles:
        return ""

    net_infra = getattr(component.security_profiles, "network_infrastructure", None)
    if not net_infra:
        return ""

    items = []

    items.append('<div class="infrastructure-requirements">')
    items.append('<details style="cursor: pointer;">')
    items.append(
        '<summary style="list-style: none; padding: 16px; background: #f8f9fa; border: 5px solid #000; margin-bottom: 16px; cursor: pointer;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">🌐 Network Infrastructure Requirements</h3>'
    )
    items.append(
        '<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ DHCP, QoS, DNS, MTU, routing, VLANs</span>'
    )
    items.append("</summary>")
    items.append(
        '<p class="section-description" style="margin-top: 12px;">Day 0 configuration requirements for network operations teams</p>'
    )

    # === IP CONFIGURATION ===
    items.append(
        '<div style="margin-top: 16px; padding: 12px; background: #f0f8ff; border-left: 4px solid #0066cc;">'
    )
    items.append('<h4 style="margin: 0 0 10px 0; color: #0066cc;">📍 IP Configuration</h4>')

    # IP Assignment Method
    ip_method = getattr(net_infra, "ip_assignment_method", None)
    if ip_method:
        ip_method_str = ip_method.value if hasattr(ip_method, "value") else str(ip_method)
        ip_class = "status-pass" if "DHCP" in ip_method_str.upper() else "status-warning"
        items.append(
            f'<div class="infra-item"><span class="infra-label">Assignment Method:</span> <span class="{ip_class}">{_esc(ip_method_str.replace("_", " ").title())}</span></div>'
        )

        # Static IP reason if applicable
        if "STATIC" in ip_method_str.upper():
            reason = getattr(net_infra, "static_ip_required_reason", None)
            if reason:
                items.append(
                    f'<div class="infra-item" style="margin-left: 20px; font-size: 0.9em; color: #555;">⚠️ Reason: {_esc(reason)}</div>'
                )

    # IP Protocol Support
    ip_protocol = getattr(net_infra, "ip_protocol_support", None)
    if ip_protocol:
        ip_proto_str = ip_protocol.value if hasattr(ip_protocol, "value") else str(ip_protocol)
        items.append(
            f'<div class="infra-item"><span class="infra-label">Protocol Support:</span> {_esc(ip_proto_str.replace("_", " "))}</div>'
        )

    # Link-Local Addressing
    link_local = getattr(net_infra, "uses_link_local_addressing", None)
    if link_local:
        items.append(
            '<div class="infra-item"><span class="infra-label">Link-Local:</span> <span class="status-pass">✓ Uses 169.254.x.x / fe80::</span></div>'
        )

    items.append("</div>")

    # === DHCP CONFIGURATION ===
    dhcp_opts = getattr(net_infra, "dhcp_options", None)
    dhcp_client_id = getattr(net_infra, "dhcp_client_identifier", None)

    if dhcp_opts or dhcp_client_id:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #fff9f0; border-left: 4px solid #ff9800; border-radius: 4px;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #ff9800;">⚙️ DHCP Configuration</h4>')

        if dhcp_opts:
            items.append(
                '<table style="width: 100%; border-collapse: collapse; font-size: 0.92em;">'
            )

            # Option 6 — DNS Servers
            opt6 = getattr(dhcp_opts, "option_6_dns_servers", None)
            if opt6:
                servers = " ".join(
                    f'<code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px;">{_esc(s)}</code>'
                    for s in opt6
                )
                items.append(
                    f'<tr style="border-bottom: 1px solid #ffe0b2;">'
                    f'<td style="padding: 6px 10px; font-weight: 600; white-space: nowrap; width: 35%;">Option 6 — DNS Servers</td>'
                    f'<td style="padding: 6px 10px;">{servers}</td></tr>'
                )

            # Option 15 — Domain Name
            opt15 = getattr(dhcp_opts, "option_15_domain_name", None)
            if opt15:
                items.append(
                    f'<tr style="border-bottom: 1px solid #ffe0b2;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Option 15 — Domain Name</td>'
                    f'<td style="padding: 6px 10px;"><code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px;">{_esc(opt15)}</code></td></tr>'
                )

            # Option 42 — NTP Servers
            opt42 = getattr(dhcp_opts, "option_42_ntp_servers", None)
            if opt42:
                servers = " ".join(
                    f'<code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px;">{_esc(s)}</code>'
                    for s in opt42
                )
                items.append(
                    f'<tr style="border-bottom: 1px solid #ffe0b2;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Option 42 — NTP Servers</td>'
                    f'<td style="padding: 6px 10px;">{servers}</td></tr>'
                )

            # Option 43 — Vendor-Specific
            opt43 = getattr(dhcp_opts, "option_43_vendor_specific", None)
            if opt43:
                items.append(
                    f'<tr style="border-bottom: 1px solid #ffe0b2;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Option 43 — Vendor-Specific</td>'
                    f'<td style="padding: 6px 10px;"><code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px; font-size: 0.9em;">{_esc(opt43)}</code></td></tr>'
                )

            # Option 66 — TFTP Server
            opt66 = getattr(dhcp_opts, "option_66_tftp_server", None)
            if opt66:
                items.append(
                    f'<tr style="border-bottom: 1px solid #ffe0b2;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Option 66 — TFTP Server</td>'
                    f'<td style="padding: 6px 10px;"><code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px;">{_esc(opt66)}</code></td></tr>'
                )

            # Option 67 — Boot Filename
            opt67 = dhcp_opts.option_67_bootfile_name
            if opt67:
                items.append(
                    f'<tr style="border-bottom: 1px solid #ffe0b2;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Option 67 — Boot Filename</td>'
                    f'<td style="padding: 6px 10px;"><code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px;">{_esc(opt67)}</code></td></tr>'
                )

            # Custom Options (Option 150 and other vendor options live here)
            custom = getattr(dhcp_opts, "custom_options", None)
            if custom and isinstance(custom, dict):
                for opt_num, opt_desc in custom.items():
                    items.append(
                        f'<tr style="border-bottom: 1px solid #ffe0b2;">'
                        f'<td style="padding: 6px 10px; font-weight: 600;">Option {_esc(opt_num)}</td>'
                        f'<td style="padding: 6px 10px;">{_esc(opt_desc)}</td></tr>'
                    )

            items.append("</table>")

        if dhcp_client_id:
            items.append(
                f'<div class="infra-item" style="margin-top: 8px;">'
                f'<span class="infra-label">Client Identifier:</span> '
                f'<code style="background: #fff3e0; padding: 2px 6px; border-radius: 4px;">{_esc(dhcp_client_id)}</code> '
                f"(for DHCP reservation)</div>"
            )

        items.append("</div>")

    # === ROUTING & FORWARDING ===
    requires_forwarding = getattr(net_infra, "requires_ip_forwarding", None)
    requires_gateway = getattr(net_infra, "default_gateway_required", None)

    if requires_forwarding or requires_gateway is not None:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #f0fff4; border-left: 4px solid #28a745;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #28a745;">🔀 Routing & Forwarding</h4>')

        if requires_forwarding:
            items.append(
                '<div class="infra-item"><span class="status-warning">⚠️ IP Forwarding Required</span> (device acts as router/gateway, ip_forward=1)</div>'
            )

        if requires_gateway is not None:
            if requires_gateway:
                items.append(
                    '<div class="infra-item"><span class="infra-label">Default Gateway:</span> <span class="status-pass">✓ Required</span></div>'
                )
            else:
                items.append(
                    '<div class="infra-item"><span class="infra-label">Default Gateway:</span> <span style="color: #999;">○ Not Required (isolated network)</span></div>'
                )

        items.append("</div>")

    # === QoS & TRAFFIC PRIORITIZATION ===
    qos = getattr(net_infra, "qos_requirements", None)
    qos_rows = []
    if qos:
        if qos.dscp_marking_required is not None:
            qos_rows.append(
                f'<div class="infra-item"><span class="infra-label">DSCP Marking:</span> <span class="status-warning">DSCP {qos.dscp_marking_required}</span> (traffic class priority)</div>'
            )
        if qos.jitter_tolerance_ms is not None:
            qos_rows.append(
                f'<div class="infra-item"><span class="infra-label">Jitter Tolerance:</span> ≤{qos.jitter_tolerance_ms} ms (real-time traffic requirement)</div>'
            )
        # latency_sensitive defaults to False, so only a True value is a vendor answer
        if qos.latency_sensitive:
            qos_rows.append(
                '<div class="infra-item"><span class="infra-label">Latency Sensitive:</span> Yes (time-sensitive application)</div>'
            )
        if qos.bandwidth_guarantee_required:
            qos_rows.append(
                f'<div class="infra-item"><span class="infra-label">Minimum Bandwidth:</span> {_esc(qos.bandwidth_guarantee_required)} (guaranteed throughput)</div>'
            )
    if qos_rows:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #fff0f5; border-left: 4px solid #e91e63;">'
        )
        items.append(
            '<h4 style="margin: 0 0 10px 0; color: #e91e63;">📶 QoS & Traffic Prioritization</h4>'
        )
        items.extend(qos_rows)
        items.append("</div>")

    # === DNS REQUIREMENTS ===
    dns_reqs = getattr(net_infra, "dns_requirements", None)
    if dns_reqs:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #f5f5ff; border-left: 4px solid #673ab7; border-radius: 4px;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #673ab7;">🌐 DNS Requirements</h4>')

        if isinstance(dns_reqs, list):
            # Legacy: list of domain strings
            dns_count = len(dns_reqs)
            items.append(
                f'<div class="infra-item"><span class="infra-label">Required Domains:</span> {dns_count} domain(s) must be resolvable</div>'
            )
            for domain in dns_reqs[:10]:
                items.append(
                    f'<div style="margin-left: 20px; font-size: 0.9em; color: #555;">• {_esc(domain)}</div>'
                )
            if dns_count > 10:
                items.append(
                    f'<div style="margin-left: 20px; font-size: 0.9em; color: #999;">... and {dns_count - 10} more</div>'
                )

        elif hasattr(dns_reqs, "requires_dns"):
            # Structured DNSRequirements model — render each field properly
            items.append(
                '<table style="width: 100%; border-collapse: collapse; font-size: 0.92em;">'
            )

            # DNS Resolution
            requires_dns = getattr(dns_reqs, "requires_dns", True)
            dns_icon = "✓" if requires_dns else "✗"
            dns_color = "#28a745" if requires_dns else "#6c757d"
            items.append(
                f'<tr style="border-bottom: 1px solid #e8e0f0;">'
                f'<td style="padding: 6px 10px; font-weight: 600; white-space: nowrap; width: 40%;">DNS Resolution</td>'
                f'<td style="padding: 6px 10px;"><span style="color: {dns_color}; font-weight: 600;">{dns_icon} {"Required" if requires_dns else "Not Required"}</span></td>'
                f"</tr>"
            )

            # Reverse DNS
            reverse_dns = getattr(dns_reqs, "requires_reverse_dns", False)
            if reverse_dns:
                items.append(
                    '<tr style="border-bottom: 1px solid #e8e0f0;">'
                    '<td style="padding: 6px 10px; font-weight: 600;">Reverse DNS (PTR)</td>'
                    '<td style="padding: 6px 10px;"><span style="color: #fd7e14; font-weight: 600;">⚠️ Required</span> — PTR records must resolve</td>'
                    "</tr>"
                )

            # DNSSEC
            dnssec = getattr(dns_reqs, "dnssec_required", False)
            if dnssec:
                items.append(
                    '<tr style="border-bottom: 1px solid #e8e0f0;">'
                    '<td style="padding: 6px 10px; font-weight: 600;">DNSSEC Validation</td>'
                    '<td style="padding: 6px 10px;"><span style="color: #dc3545; font-weight: 600;">🔒 Required</span> — DNS responses must be DNSSEC-signed</td>'
                    "</tr>"
                )

            # Split-Horizon DNS
            split_horizon = getattr(dns_reqs, "split_horizon_dns_required", None)
            if split_horizon is not None:
                sh_text = (
                    '<span style="color: #fd7e14; font-weight: 600;">⚠️ Required</span> — different internal vs external resolution'
                    if split_horizon
                    else '<span style="color: #6c757d;">Not Required</span>'
                )
                items.append(
                    f'<tr style="border-bottom: 1px solid #e8e0f0;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Split-Horizon DNS</td>'
                    f'<td style="padding: 6px 10px;">{sh_text}</td>'
                    f"</tr>"
                )

            # Custom DNS Servers
            custom_servers = getattr(dns_reqs, "custom_dns_servers", None)
            if custom_servers:
                server_badges = " ".join(
                    f'<code style="background: #ede7f6; padding: 2px 6px; border-radius: 4px; font-size: 0.9em;">{_esc(s)}</code>'
                    for s in custom_servers
                )
                items.append(
                    f'<tr style="border-bottom: 1px solid #e8e0f0;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Custom DNS Servers</td>'
                    f'<td style="padding: 6px 10px;">{server_badges}</td>'
                    f"</tr>"
                )

            # Search Domains
            search_domains = getattr(dns_reqs, "dns_search_domains", None)
            if search_domains:
                domain_badges = " ".join(
                    f'<code style="background: #ede7f6; padding: 2px 6px; border-radius: 4px; font-size: 0.9em;">{_esc(d)}</code>'
                    for d in search_domains
                )
                items.append(
                    f'<tr style="border-bottom: 1px solid #e8e0f0;">'
                    f'<td style="padding: 6px 10px; font-weight: 600;">Search Domains</td>'
                    f'<td style="padding: 6px 10px;">{domain_badges}</td>'
                    f"</tr>"
                )

            items.append("</table>")

        elif isinstance(dns_reqs, str):
            items.append(f'<div class="infra-item" style="color: #5d4037;">{_esc(dns_reqs)}</div>')

        items.append("</div>")

    # === MTU & JUMBO FRAMES ===
    mtu = getattr(net_infra, "mtu_requirement", None)
    requires_jumbo = getattr(net_infra, "requires_jumbo_frames", None)

    if mtu or requires_jumbo:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #fff8e1; border-left: 4px solid #ff9800;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #ff9800;">📏 MTU & Frame Size</h4>')

        if mtu:
            if mtu > 1500:
                mtu_class = "status-warning"
                mtu_note = " ⚠️ Jumbo Frames Required - ensure network switches support MTU > 1500"
            elif mtu < 1500:
                mtu_class = "status-warning"
                mtu_note = " ⚠️ Non-standard MTU - may cause fragmentation"
            else:
                mtu_class = "status-pass"
                mtu_note = " ✓ Standard Ethernet"

            items.append(
                f'<div class="infra-item"><span class="infra-label">MTU Requirement:</span> <span class="{mtu_class}">{mtu} bytes</span>{mtu_note}</div>'
            )

        if requires_jumbo:
            items.append(
                '<div class="infra-item"><span class="status-warning">⚠️ Jumbo Frames Enabled</span> (typically for high-throughput storage/video)</div>'
            )

        items.append("</div>")

    # === MULTICAST & BROADCAST ===
    multicast_req = getattr(net_infra, "multicast_requirement", None)
    mcast_groups = getattr(net_infra, "multicast_groups", None)

    if multicast_req or mcast_groups:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #e8f5e9; border-left: 4px solid #4caf50;">'
        )
        items.append(
            '<h4 style="margin: 0 0 10px 0; color: #4caf50;">📡 Multicast & Broadcast</h4>'
        )

        if multicast_req:
            mcast_str = (
                multicast_req.value if hasattr(multicast_req, "value") else str(multicast_req)
            )
            items.append(
                f'<div class="infra-item"><span class="infra-label">Requirement:</span> {_esc(mcast_str.replace("_", " ").title())}</div>'
            )

        if mcast_groups:
            items.append(
                '<div class="infra-item"><span class="infra-label">Multicast Groups:</span></div>'
            )
            for group in mcast_groups:
                items.append(
                    f'<div style="margin-left: 20px; font-size: 0.9em; color: #555;">• {_esc(group)}</div>'
                )

        items.append("</div>")

    # === NAT COMPATIBILITY ===
    nat_compat = getattr(net_infra, "nat_compatibility", None)
    nat_ports = getattr(net_infra, "nat_port_forwarding_required", None)

    if nat_compat or nat_ports:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #fce4ec; border-left: 4px solid #e91e63;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #e91e63;">🔀 NAT Compatibility</h4>')

        if nat_compat:
            nat_str = nat_compat.value if hasattr(nat_compat, "value") else str(nat_compat)
            nat_class = "status-pass" if "COMPATIBLE" in nat_str.upper() else "status-warning"
            items.append(
                f'<div class="infra-item"><span class="infra-label">NAT Support:</span> <span class="{nat_class}">{_esc(nat_str.replace("_", " ").title())}</span></div>'
            )

        if nat_ports:
            items.append(
                f'<div class="infra-item"><span class="infra-label">Port Forwarding Required:</span> {_esc_join(nat_ports)}</div>'
            )

        items.append("</div>")

    # === VLAN SUPPORT ===
    vlan_capable = getattr(net_infra, "vlan_capable", None)
    native_vlan = getattr(net_infra, "native_vlan_id", None)

    if vlan_capable or native_vlan:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #e3f2fd; border-left: 4px solid #2196f3;">'
        )
        items.append('<h4 style="margin: 0 0 10px 0; color: #2196f3;">🏷️ VLAN Support</h4>')

        if vlan_capable:
            items.append(
                '<div class="infra-item"><span class="status-pass">✓ IEEE 802.1Q VLAN tagging supported</span></div>'
            )

            if native_vlan:
                items.append(
                    f'<div class="infra-item"><span class="infra-label">Native/Default VLAN:</span> VLAN {native_vlan}</div>'
                )
        else:
            items.append(
                '<div class="infra-item"><span style="color: #999;">○ VLAN tagging not supported</span></div>'
            )

        items.append("</div>")

    # === ADDITIONAL NOTES ===
    infra_notes = getattr(net_infra, "infrastructure_notes", None)
    if infra_notes:
        items.append(
            '<div style="margin-top: 16px; padding: 12px; background: #fff9c4; border-left: 4px solid #fbc02d;">'
        )
        items.append(
            '<h4 style="margin: 0 0 10px 0; color: #f57f17;">📝 Additional Configuration Notes</h4>'
        )
        items.append(
            f'<div style="font-size: 0.95em; line-height: 1.6; color: #555;">{_esc(infra_notes)}</div>'
        )
        items.append("</div>")

    items.append("</details>")  # Close collapsible section
    items.append("</div>")
    return "".join(items)


def _build_validation_results_rows(baseline_results: dict) -> str:
    """Build validation results rows for each framework with individual check details (no compliance scoring)."""

    rows = []
    for baseline_id, result_data in baseline_results.items():
        result = result_data["result"]
        failed = _failed_count(result)
        total = result.passed + failed + result.manual

        # Main baseline row with objective metrics (no percentage)
        rows.append(f"""
            <div class="nutrient-row" style="border-top: 2px solid #ddd; padding-top: 8px; margin-top: 8px;">
                <span class="nutrient-name" style="font-weight: 700; font-size: 1.05em;">{_esc(baseline_id)}</span>
                <span class="nutrient-value" style="font-weight: 600;">
                    <span style="color: #44cc11;">{result.passed} passed</span>,
                    <span style="color: #e05d44;">{failed} failed</span>,
                    <span style="color: #dfb317;">{result.manual} manual</span>
                    <span class="nutrient-detail" style="color: #666;">({total} total)</span>
                </span>
            </div>
        """)

        # Individual check results (if available)
        if hasattr(result, "check_results") and result.check_results:
            rows.append('<div style="margin-left: 20px; font-size: 0.9em; color: #555;">')

            # Group by status for better organization
            passed_checks = []
            failed_checks = []
            manual_checks = []

            for check in result.check_results:
                control_id = getattr(check, "control_id", "Unknown")
                message = _check_message(check)
                status = getattr(check, "status", "UNKNOWN")
                status_str = status.value if hasattr(status, "value") else str(status)

                # Create a readable check description: "ID: Message"
                check_desc = f"{control_id}: {message}" if message else control_id

                if status_str in ("FAIL", "ERROR"):
                    failed_checks.append(check_desc)
                elif status_str == "MANUAL":
                    manual_checks.append(check_desc)
                elif status_str == "PASS":
                    passed_checks.append(check_desc)

            # Show failed checks first (most important) - each on its own line
            if failed_checks:
                rows.append(
                    '<div style="color: #dc3545; margin: 4px 0; font-weight: 600;">✗ Failed:</div>'
                )
                for check in failed_checks:
                    rows.append(
                        f'<div style="color: #dc3545; margin: 2px 0 2px 15px; font-size: 0.95em;">• {_esc(check)}</div>'
                    )

            # Then manual checks - each on its own line
            if manual_checks:
                rows.append(
                    '<div style="color: #ffc107; margin: 4px 0; font-weight: 600;">⚠ Manual Review:</div>'
                )
                for check in manual_checks:
                    rows.append(
                        f'<div style="color: #856404; margin: 2px 0 2px 15px; font-size: 0.95em;">• {_esc(check)}</div>'
                    )

            # Finally passed checks - always show all checks individually
            if passed_checks:
                rows.append(
                    '<div style="color: #28a745; margin: 4px 0; font-weight: 600;">✓ Passed:</div>'
                )
                for check in passed_checks:
                    rows.append(
                        f'<div style="color: #28a745; margin: 2px 0 2px 15px; font-size: 0.95em;">• {_esc(check)}</div>'
                    )

            rows.append("</div>")
        else:
            # If no individual checks available, show generic note
            rows.append(
                '<div style="margin-left: 20px; font-size: 0.85em; color: #999; font-style: italic;">Individual check details not available</div>'
            )

    return "".join(rows)


# What each SL-C confidence value means, in the label's words. The artifact
# keeps the enum value. VERIFIED only says that every requirement had an
# automated check of the vendor's own declarations, so printing "VERIFIED"
# beside a self-attested score would claim a verification nobody did.
_SL_CONFIDENCE_TEXT = {
    "VERIFIED": "Checked against vendor data",
    "ATTESTED": "Needs manual review",
    "NOT_ASSESSED": "Not assessed",
}


def _sl_confidence_text(confidence: object) -> str:
    """Return the label wording for an SL-C confidence value or its enum name."""
    value = str(getattr(confidence, "value", confidence))
    return _SL_CONFIDENCE_TEXT.get(value, value)


def _build_sl_capability_section(sl_score: IEC62443SLScore | None) -> str:
    """
    Build the collapsible IEC 62443-4-2 SL-C detail section.

    Each Foundational Requirement row is expandable to show per-CR evidence,
    gap-to-next guidance for any FR below SL 4, and a reference footer
    explaining the IEC 62443 security level scale.

    Args:
        sl_score: IEC62443SLScore or None

    Returns:
        HTML string for the section, or empty string if no data
    """
    if sl_score is None:
        return ""

    sl_colors = {0: "#6b7280", 1: "#d97706", 2: "#2563eb", 3: "#16a34a", 4: "#065f46"}
    status_icons = {"PASS": "&#10003;", "FAIL": "&#10007;", "MANUAL": "&#9888;"}
    status_colors = {"PASS": "#16a34a", "FAIL": "#dc3545", "MANUAL": "#d97706"}

    rows = []
    for fr_id in sorted(sl_score.per_fr.keys()):
        fr = sl_score.per_fr[fr_id]
        sl = fr.sl_achieved
        color = sl_colors.get(sl, "#6b7280")
        is_limiting = sl_score.limiting_factor == fr_id

        # 4-segment indicator
        segments = []
        for i in range(1, 5):
            if i <= sl:
                segments.append(
                    f'<span class="sl-filled" style="display: inline-block; width: 12px; height: 12px; '
                    f'background: {color}; border-radius: 2px; margin-right: 2px;"></span>'
                )
            else:
                segments.append(
                    '<span class="sl-empty" style="display: inline-block; width: 12px; height: 12px; '
                    'background: #e5e7eb; border-radius: 2px; margin-right: 2px;"></span>'
                )
        segment_html = "".join(segments)

        # Confidence tag (only if not VERIFIED)
        conf_val = fr.confidence.value if hasattr(fr.confidence, "value") else str(fr.confidence)
        conf_tag = ""
        if conf_val != "VERIFIED":
            conf_tag = (
                f'<span style="margin-left: 8px; font-size: 0.8em; padding: 1px 6px; '
                f'background: #fef3c7; color: #92400e; border-radius: 3px;">'
                f"{_esc(_sl_confidence_text(conf_val))}</span>"
            )

        # Summary row styling
        summary_style = (
            "padding: 8px 12px; display: flex; align-items: center; gap: 12px; "
            "list-style: none; cursor: pointer;"
        )
        if is_limiting:
            summary_style += " border-left: 4px solid #dc3545; background: #fff5f5;"

        row_class = ' class="sl-limiting"' if is_limiting else ""

        # Build per-CR detail rows
        cr_html = _build_sl_cr_details(fr, status_icons, status_colors, sl_colors)

        # Gap text for any FR below SL 4 (not just limiting)
        gap_html = ""
        if fr.gap_to_next:
            gap_bg = "#fff5f5" if is_limiting else "#fffbeb"
            gap_border_color = "#dc3545" if is_limiting else "#d97706"
            gap_html = (
                f'<div class="sl-gap" style="padding: 6px 12px 8px 58px; font-size: 0.85em; color: #666; '
                f'background: {gap_bg}; border-left: 4px solid {gap_border_color};">'
                f'<strong style="color: {gap_border_color};">&#9650; Improvement path:</strong> '
                f"{_esc(fr.gap_to_next)}"
                f"</div>"
            )

        row_html = (
            f'<details{row_class} style="border-bottom: 1px solid #eee;">'
            f'<summary style="{summary_style}">'
            f'<span style="min-width: 30px; font-weight: 600; font-family: monospace;">{_esc(fr_id)}</span>'
            f'<span style="flex: 1; font-size: 0.9em;">{_esc(fr.fr_name)}</span>'
            f'<span style="margin: 0 8px;">{segment_html}</span>'
            f'<span style="min-width: 35px; font-weight: 700;">SL {sl}</span>'
            f"{conf_tag}"
            f"</summary>"
            f"{cr_html}"
            f"{gap_html}"
            f"</details>"
        )

        rows.append(row_html)

    # Footer with CR counts and assessed date
    assessed_date = ""
    if hasattr(sl_score, "assessed_at") and sl_score.assessed_at:
        assessed_date = (
            str(sl_score.assessed_at.date())
            if hasattr(sl_score.assessed_at, "date")
            else str(sl_score.assessed_at)[:10]
        )

    footer = (
        f'<div style="padding: 8px 12px; font-size: 0.85em; color: #666; border-top: 2px solid #ddd;">'
        f"CRs Evaluated: {sl_score.total_crs_evaluated} | "
        f"CRs Passed: {sl_score.total_crs_passed}"
    )
    if assessed_date:
        footer += f" | Assessed: {assessed_date}"
    footer += "</div>"

    # Reference footer explaining SL levels and linking to standard
    reference = (
        '<div class="sl-reference" style="padding: 10px 12px; font-size: 0.82em; color: #555; '
        'background: #f0f4f8; border-top: 1px solid #ddd; line-height: 1.5;">'
        "<strong>About IEC 62443 Security Levels:</strong> "
        "SL 1 = protection against casual/unintentional violation, "
        "SL 2 = intentional violation using simple means, "
        "SL 3 = sophisticated attack with moderate resources, "
        "SL 4 = state-sponsored attack with extended resources. "
        "Overall SL-C equals the lowest FR score. "
        'See <a href="https://www.isa.org/standards-and-publications/isa-standards/'
        'isa-iec-62443-series-of-standards" target="_blank" rel="noopener noreferrer" '
        'style="color: #2563eb;">ISA/IEC 62443 Series</a> for the full standard.'
        "</div>"
    )

    overall_color = sl_colors.get(sl_score.overall_sl, "#6b7280")

    return (
        f'<div class="sl-capability-section">'
        f'<details style="cursor: pointer;">'
        f'<summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #000; cursor: pointer;">'
        f'<p class="section-title" style="display: inline; margin: 0;">IEC 62443-4-2 Security Level Assessment</p>'
        f'<span style="float: right; font-size: 1.1em; font-weight: 600; color: {overall_color};">'
        f"&#9660; Overall SL-C: Level {sl_score.overall_sl}</span>"
        f"</summary>"
        f'<div style="padding: 4px 0;">' + "".join(rows) + footer + reference + "</div>"
        "</details>"
        "</div>"
    )


def _build_sl_cr_details(
    fr: FRScore,
    status_icons: dict[str, str],
    status_colors: dict[str, str],
    sl_colors: dict[int, str],
) -> str:
    """Build the per-CR evidence detail rows for an expanded FR.

    Args:
        fr: FRScore instance with cr_results
        status_icons: Map of status string to HTML entity icon
        status_colors: Map of status string to CSS color
        sl_colors: Map of SL int to CSS color

    Returns:
        HTML string for the CR detail block, or empty string if no CRs
    """
    if not fr.cr_results:
        return (
            '<div style="padding: 6px 12px 8px 58px; font-size: 0.85em; '
            'color: #999; font-style: italic;">No component requirements evaluated</div>'
        )

    cr_rows = []
    for cr in fr.cr_results:
        cr_id = cr.get("cr", "unknown")
        cr_sl = cr.get("sl_achieved", 0)
        cr_status = cr.get("status", "MANUAL")
        cr_evidence = cr.get("evidence", [])
        cr_missing = cr.get("missing", [])
        cr_message = cr.get("message", "")

        icon = status_icons.get(cr_status, "&#9679;")
        icon_color = status_colors.get(cr_status, "#6b7280")
        sl_color = sl_colors.get(cr_sl, "#6b7280")

        # Evidence list (what passed)
        evidence_html = ""
        if cr_evidence:
            evidence_items = "".join(
                f'<li style="margin: 1px 0; color: #555;">'
                f'<span style="color: #16a34a;">&#10003;</span> {_esc(str(e))}</li>'
                for e in cr_evidence
            )
            evidence_html = (
                f'<ul class="sl-evidence" style="margin: 2px 0 4px 16px; padding: 0; '
                f'font-size: 0.9em; list-style: none;">{evidence_items}</ul>'
            )
        elif cr_message:
            evidence_html = (
                f'<div style="margin: 2px 0 4px 16px; font-size: 0.9em; color: #555;">'
                f"{_esc(cr_message)}</div>"
            )

        # Missing list (what's needed for next SL)
        missing_html = ""
        if cr_missing:
            missing_items = "".join(
                f'<li style="margin: 1px 0; color: #b91c1c;">'
                f'<span style="color: #dc3545;">&#10007;</span> {_esc(str(m))}</li>'
                for m in cr_missing
            )
            missing_html = (
                f'<ul class="sl-missing" style="margin: 2px 0 4px 16px; padding: 0; '
                f'font-size: 0.9em; list-style: none;">{missing_items}</ul>'
            )

        cr_rows.append(
            f'<div class="sl-cr-row" style="padding: 4px 12px 4px 58px; font-size: 0.85em;">'
            f'<span style="color: {icon_color}; font-weight: 700; margin-right: 6px;">{icon}</span>'
            f'<span style="font-family: monospace; font-weight: 600; margin-right: 8px;">{_esc(cr_id)}</span>'
            f'<span style="color: {sl_color}; font-weight: 600;">SL {_esc(cr_sl)}</span>'
            f"{evidence_html}"
            f"{missing_html}"
            f"</div>"
        )

    return "".join(cr_rows)


def _build_detailed_findings(baseline_results: dict, component: Component) -> str:
    """Build detailed security control findings with actual check results."""

    findings = []

    for baseline_id, result_data in baseline_results.items():
        validation_result = result_data["result"]

        # Show FAILED controls first (most important), with checks that did not run
        for check_result in validation_result.check_results:
            if check_result.status.value in ("FAIL", "ERROR"):
                findings.append(f"""
                    <div class="finding fail">
                        <div class="finding-header">
                            <span class="finding-icon">✗</span>
                            <span class="finding-id">{_esc(check_result.control_id)}</span>
                            <span class="finding-baseline">[{_esc(baseline_id)}]</span>
                        </div>
                        <p class="finding-message">{_esc(_check_message(check_result))}</p>
                        {_format_finding_details(check_result.details) if check_result.details else ""}
                    </div>
                """)

        # Show DISCLOSED controls (vendor acknowledged non-compliance)
        for check_result in validation_result.check_results:
            if check_result.status.value == "DISCLOSED":
                findings.append(f"""
                    <div class="finding disclosed">
                        <div class="finding-header">
                            <span class="finding-icon">⚠</span>
                            <span class="finding-id">{_esc(check_result.control_id)}</span>
                            <span class="finding-baseline">[{_esc(baseline_id)}]</span>
                            <span class="finding-tag disclosed-tag">DISCLOSED</span>
                        </div>
                        <p class="finding-message">{_esc(check_result.message)}</p>
                        {_format_finding_details(check_result.details) if check_result.details else ""}
                    </div>
                """)

        # Show MANUAL controls (need human review)
        for check_result in validation_result.check_results:
            if check_result.status.value == "MANUAL":
                findings.append(f"""
                    <div class="finding manual">
                        <div class="finding-header">
                            <span class="finding-icon">◐</span>
                            <span class="finding-id">{_esc(check_result.control_id)}</span>
                            <span class="finding-baseline">[{_esc(baseline_id)}]</span>
                        </div>
                        <p class="finding-message">{_esc(check_result.message)}</p>
                        {_format_finding_details(check_result.details) if check_result.details else ""}
                    </div>
                """)

        # Note: PASSED controls are not shown in this section (only failures and manual reviews)

    if not findings:
        return '<p class="no-findings">No security control checks performed</p>'

    return "".join(findings)


# Detail keys that name a BOM file. ControlChecker._create_result keeps the file
# name only, but a result built another way, such as by a plugin checker, can hold
# the path, which names directories on the vendor's machine.
_BOM_FILE_KEYS = frozenset({"sbom_ref", "vex_ref", "cbom_ref"})


def _format_finding_details(details: dict) -> str:
    """Format finding details with structured rendering for nested objects.

    All values are HTML-escaped via ``_esc()`` to prevent XSS injection
    from vendor-supplied data that flows through checker result details.
    A BOM file reference shows its file name only.
    """
    if not details:
        return ""

    items = []
    for key, value in details.items():
        if key in _BOM_FILE_KEYS and isinstance(value, str):
            value = value.replace("\\", "/").rsplit("/", 1)[-1]

        # Format the key as a label
        key_label = _esc(key.replace("_", " ").title())

        # Handle different value types with better formatting
        if isinstance(value, dict):
            # Render dictionaries as structured cards
            dict_items = []
            for k, v in value.items():
                dict_items.append(
                    f'<div style="margin-left: 10px;"><strong>{_esc(k.replace("_", " ").title())}:</strong> {_esc(v)}</div>'
                )
            formatted_value = "".join(dict_items)
            items.append(
                f'<li><strong>{key_label}:</strong><div style="margin: 5px 0; padding: 8px; background: #f8f9fa; border-left: 3px solid #dc3545; border-radius: 3px;">{formatted_value}</div></li>'
            )

        elif isinstance(value, list):
            # Handle lists of dictionaries vs simple lists
            if value and isinstance(value[0], dict):
                # List of dictionaries - render as numbered cards
                list_html = '<div style="margin: 5px 0;">'
                for idx, item in enumerate(value, 1):
                    item_fields = []
                    for k, v in item.items():
                        item_fields.append(
                            f"<div><strong>{_esc(k.replace('_', ' ').title())}:</strong> {_esc(v)}</div>"
                        )
                    list_html += f'<div style="margin: 5px 0; padding: 8px; background: #f8f9fa; border-left: 3px solid #dc3545; border-radius: 3px;"><div style="font-weight: 600; color: #666; margin-bottom: 5px;">Item #{idx}</div>{"".join(item_fields)}</div>'
                list_html += "</div>"
                items.append(f"<li><strong>{key_label}:</strong>{list_html}</li>")
            else:
                # Simple list - comma-separated
                formatted_value = ", ".join(_esc(v) for v in value)
                items.append(f"<li><strong>{key_label}:</strong> {formatted_value}</li>")

        elif isinstance(value, bool):
            # Boolean with color coding
            icon = (
                '<span style="color: #5cb85c; font-weight: 600;">✓</span>'
                if value
                else '<span style="color: #d9534f; font-weight: 600;">✗</span>'
            )
            items.append(f"<li><strong>{key_label}:</strong> {icon}</li>")

        else:
            # Simple value
            items.append(f"<li><strong>{key_label}:</strong> {_esc(value)}</li>")

    return f'<ul class="finding-details">{"".join(items)}</ul>'


def _render_field_value(field_name: str, value: Any, indent_level: int = 0) -> str:
    """Dynamically render a field value based on its type - schema-agnostic with improved readability."""
    if value is None:
        return ""

    margin_left = 20 + (indent_level * 15)
    items = []

    # Boolean fields - use icons for visual clarity
    if isinstance(value, bool):
        icon = "✓" if value else "✗"
        color = "#5cb85c" if value else "#d9534f"
        label = _esc(field_name.replace("_", " ").title())
        return f'<li style="margin-left: {margin_left}px;"><span style="color: {color}; font-weight: bold;">{icon}</span> {label}</li>'

    # List fields
    elif isinstance(value, list):
        if not value:
            return ""
        label = _esc(field_name.replace("_", " ").title())

        # Check if list contains Pydantic models (structured data)
        if hasattr(value[0], "model_dump"):
            items.append(
                f'<li style="margin-left: {margin_left}px; margin-top: 12px;"><strong>{label}</strong> <span style="color: #666;">({len(value)} items)</span>:</li>'
            )
            for idx, item in enumerate(value, 1):
                item_dict = item.model_dump(exclude_none=True)

                # Create a card-style display for each structured item
                card_items = []
                for k, v in item_dict.items():
                    if v is not None and k != "notes":  # Handle notes separately at the end
                        field_label = _esc(k.replace("_", " ").title())

                        if isinstance(v, bool):
                            icon = "✓" if v else "✗"
                            color = "#5cb85c" if v else "#d9534f"
                            card_items.append(
                                f'<div style="margin: 2px 0;"><strong>{field_label}:</strong> <span style="color: {color};">{icon}</span></div>'
                            )
                        elif isinstance(v, (str, int, float)):
                            # Highlight important values
                            if k in ["port_range", "protocol", "direction", "method", "algorithm"]:
                                card_items.append(
                                    f'<div style="margin: 2px 0;"><strong>{field_label}:</strong> <span style="color: #0066cc; font-weight: 600;">{_esc(v)}</span></div>'
                                )
                            else:
                                card_items.append(
                                    f'<div style="margin: 2px 0;"><strong>{field_label}:</strong> {_esc(v)}</div>'
                                )
                        elif isinstance(v, list) and v:
                            if len(v) <= 3:
                                card_items.append(
                                    f'<div style="margin: 2px 0;"><strong>{field_label}:</strong> {_esc_join(v)}</div>'
                                )
                            else:
                                card_items.append(
                                    f'<div style="margin: 2px 0;"><strong>{field_label}:</strong> {len(v)} items ({_esc_join(v[:2])}...)</div>'
                                )

                # Add notes field at the end if present
                if "notes" in item_dict and item_dict["notes"]:
                    card_items.append(
                        f'<div style="margin: 6px 0 2px 0; padding: 6px; background: #fffbf0; border-left: 3px solid #f0ad4e; font-size: 0.9em;"><strong>Note:</strong> {_esc(item_dict["notes"])}</div>'
                    )

                if card_items:
                    items.append(f"""<li style="margin-left: {margin_left + 20}px; margin-bottom: 8px; padding: 10px; background: #f9f9f9; border-left: 4px solid #5cb85c; border-radius: 4px;">
                        <div style="color: #666; font-size: 0.85em; margin-bottom: 4px;">Item #{idx}</div>
                        {"".join(card_items)}
                    </li>""")
        else:
            # Simple list of primitives - sort and use compact inline format if short, bulleted if long
            # Sort strings alphabetically, numbers numerically
            try:
                if all(isinstance(x, str) for x in value):
                    sorted_value = sorted(value, key=str.lower)
                elif all(isinstance(x, (int, float)) for x in value):
                    sorted_value = sorted(value)
                else:
                    sorted_value = value  # Mixed types, keep original order
            except (TypeError, ValueError):
                sorted_value = value  # Sorting failed, keep original

            if len(sorted_value) <= 5:
                items.append(
                    f'<li style="margin-left: {margin_left}px;"><strong>{label}:</strong> {_esc_join(sorted_value)}</li>'
                )
            else:
                items.append(
                    f'<li style="margin-left: {margin_left}px; margin-top: 8px;"><strong>{label}</strong> ({len(sorted_value)} items):</li>'
                )
                for item in sorted_value[:10]:  # Show first 10
                    items.append(
                        f'<li style="margin-left: {margin_left + 15}px; list-style-type: disc;">→ {_esc(item)}</li>'
                    )
                if len(sorted_value) > 10:
                    items.append(
                        f'<li style="margin-left: {margin_left + 15}px; color: #666; font-style: italic;">... and {len(sorted_value) - 10} more</li>'
                    )

    # String/numeric fields - format based on field name patterns
    elif isinstance(value, (str, int, float)):
        label = _esc(field_name.replace("_", " ").title())

        # Special formatting for URLs
        if isinstance(value, str) and (value.startswith("http://") or value.startswith("https://")):
            items.append(
                f'<li style="margin-left: {margin_left}px;"><strong>{label}:</strong> <a href="{_esc(value)}" target="_blank" rel="noopener noreferrer" style="color: #0066cc; text-decoration: underline;">{_esc(value)}</a></li>'
            )
        # Special formatting for file paths
        elif isinstance(value, str) and ("/" in value or "\\" in value):
            items.append(
                f'<li style="margin-left: {margin_left}px;"><strong>{label}:</strong> <code style="background: #f5f5f5; padding: 2px 4px; border-radius: 3px;">{_esc(value)}</code></li>'
            )
        # Regular fields
        else:
            items.append(
                f'<li style="margin-left: {margin_left}px;"><strong>{label}:</strong> {_esc(value)}</li>'
            )

    # Nested Pydantic model - render as sub-section with card layout
    elif hasattr(value, "model_dump"):
        label = _esc(field_name.replace("_", " ").title())
        items.append(
            f'<li style="margin-left: {margin_left}px; margin-top: 10px;"><strong>{label}:</strong></li>'
        )
        items.append(
            f'<li style="margin-left: {margin_left + 10}px; padding: 10px; background: #f5f5f5; border-left: 3px solid #0066cc; border-radius: 3px; list-style: none;">'
        )
        nested_dict = value.model_dump(exclude_none=True)
        nested_items = []
        for k, v in nested_dict.items():
            if v is not None:
                sub_label = _esc(k.replace("_", " ").title())
                if isinstance(v, bool):
                    icon = "✓" if v else "✗"
                    color = "#5cb85c" if v else "#d9534f"
                    nested_items.append(
                        f'<div style="margin: 3px 0;"><strong>{sub_label}:</strong> <span style="color: {color};">{icon}</span></div>'
                    )
                elif isinstance(v, (str, int, float)):
                    nested_items.append(
                        f'<div style="margin: 3px 0;"><strong>{sub_label}:</strong> {_esc(v)}</div>'
                    )
                elif isinstance(v, list) and v:
                    if len(v) <= 3:
                        nested_items.append(
                            f'<div style="margin: 3px 0;"><strong>{sub_label}:</strong> {_esc_join(v)}</div>'
                        )
                    else:
                        nested_items.append(
                            f'<div style="margin: 3px 0;"><strong>{sub_label}:</strong> {len(v)} items</div>'
                        )
                else:
                    # Recurse for deeper nesting
                    sub_render = _render_field_value(k, v, indent_level + 1)
                    if sub_render:
                        nested_items.append(sub_render)
        items.append("".join(nested_items))
        items.append("</li>")

    # Dict fields - render as key-value pairs in a table-like format
    elif isinstance(value, dict):
        label = _esc(field_name.replace("_", " ").title())
        if value:
            items.append(
                f'<li style="margin-left: {margin_left}px; margin-top: 8px;"><strong>{label}</strong> <span style="color: #666;">({len(value)} entries)</span>:</li>'
            )
            items.append(
                f'<li style="margin-left: {margin_left + 10}px; padding: 8px; background: #f9f9f9; border: 1px solid #e0e0e0; border-radius: 3px; list-style: none;">'
            )
            for k, v in value.items():
                items.append(
                    f'<div style="margin: 3px 0; padding: 3px 0; border-bottom: 1px dotted #ddd;"><strong style="color: #0066cc;">{_esc(k)}:</strong> <span style="margin-left: 10px;">{_esc(v)}</span></div>'
                )
            items.append("</li>")

    return "".join(items)


def _render_security_profile(security_obj: SecurityProfile | None) -> str:
    """Custom renderer for Security profile with enhanced certificate display."""
    if not security_obj:
        return ""

    items = []

    # Enhanced certificate display with P0-1 expiration warnings
    certificates = getattr(security_obj, "certificates", None)
    if certificates:
        items.append("<li><strong>Certificates:</strong></li>")
        for cert in certificates:
            # Certificate is a Pydantic model, use dot notation
            cert_name = cert.subject if hasattr(cert, "subject") else "Certificate"
            expiry = cert.not_after if hasattr(cert, "not_after") else None

            if expiry:
                # Parse expiry date and calculate days remaining
                from datetime import datetime

                try:
                    # expiry is already a datetime object (Pydantic model)
                    if isinstance(expiry, datetime):
                        expiry_date = expiry
                    else:
                        expiry_date = datetime.fromisoformat(str(expiry).replace("Z", "+00:00"))

                    days_remaining = (expiry_date - datetime.now(expiry_date.tzinfo)).days

                    if days_remaining < 30:
                        warning_class = "cert-critical"
                        warning_icon = "🔴"
                    elif days_remaining < 90:
                        warning_class = "cert-warning"
                        warning_icon = "⚠️"
                    else:
                        warning_class = "cert-valid"
                        warning_icon = "✓"

                    items.append(
                        f'<li style="margin-left: 20px;">{warning_icon} {_esc(cert_name)} <span class="{warning_class}">expires {expiry_date.date().isoformat()} ({days_remaining} days)</span></li>'
                    )
                except (ValueError, TypeError):
                    items.append(
                        f'<li style="margin-left: 20px;">{_esc(cert_name)} expires {_esc(expiry)}</li>'
                    )
            else:
                items.append(
                    f'<li style="margin-left: 20px;">? {_esc(cert_name)} <span class="cert-undated">no expiry date stated</span></li>'
                )

    # Render remaining security fields (vulnerability_summary is in ObservabilityProfile)
    for field_name in security_obj.__class__.model_fields.keys():
        if field_name not in ["certificates"]:
            value = getattr(security_obj, field_name, None)
            if value is not None:
                rendered = _render_field_value(field_name, value)
                if rendered:
                    items.append(rendered)

    if items:
        return f'<p><strong>Security:</strong></p><ul class="ingredient-list">{"".join(items)}</ul>'
    return ""


def _render_lifecycle_profile(lifecycle_obj: LifecycleProfile | None) -> str:
    """Custom renderer for Lifecycle profile with P0-3 critical components."""
    if not lifecycle_obj:
        return ""

    items = []

    # P0-3: Display critical components with external references (sorted alphabetically)
    critical_components = getattr(lifecycle_obj, "critical_components", None)
    if critical_components:
        # Sort components alphabetically by name
        sorted_components = sorted(critical_components, key=lambda c: c.get("name", "").lower())
        items.append(
            f"<li><strong>Critical Components:</strong> {len(sorted_components)} with supply chain metadata</li>"
        )

        for comp in sorted_components[:10]:  # Show top 10
            comp_name = comp.get("name")
            comp_version = comp.get("version", "")
            comp_license = comp.get("license", "")
            ext_refs = comp.get("external_references", [])
            hashes = comp.get("hashes", [])

            comp_html = f'<li style="margin-left: 20px; margin-top: 4px;"><strong>{_esc(comp_name)}</strong>'
            if comp_version:
                comp_html += f' <span style="color: #666;">v{_esc(comp_version)}</span>'
            if comp_license:
                comp_html += f' <span style="background: #e9ecef; padding: 1px 6px; border-radius: 3px; font-size: 0.85em;">{_esc(comp_license)}</span>'

            # Show VCS links
            vcs_refs = [ref for ref in ext_refs if ref.get("type") == "vcs"]
            vcs_url = _safe_href(vcs_refs[0].get("url")) if vcs_refs else None
            if vcs_url:
                comp_html += f'<br><a href="{_esc(vcs_url)}" target="_blank" rel="noopener noreferrer" class="vcs-link">🔗 Source Repository</a>'

            # Show documentation links
            doc_refs = [ref for ref in ext_refs if ref.get("type") == "documentation"]
            doc_url = _safe_href(doc_refs[0].get("url")) if doc_refs else None
            if doc_url:
                comp_html += f' <a href="{_esc(doc_url)}" target="_blank" rel="noopener noreferrer" class="vcs-link">📚 Docs</a>'

            # Show hash for integrity verification
            if hashes:
                hash_alg = hashes[0].get("algorithm", "SHA-256")
                hash_val = hashes[0].get("value", "")
                if hash_val:
                    comp_html += f'<br><code style="font-size: 0.75em; color: #666;">{_esc(hash_alg)}: {_esc(hash_val[:16])}...</code>'

            comp_html += "</li>"
            items.append(comp_html)

    # Render remaining lifecycle fields
    for field_name in lifecycle_obj.__class__.model_fields.keys():
        if field_name not in ["critical_components"]:
            value = getattr(lifecycle_obj, field_name, None)
            if value is not None:
                rendered = _render_field_value(field_name, value)
                if rendered:
                    items.append(rendered)

    if items:
        return (
            f'<p><strong>Lifecycle:</strong></p><ul class="ingredient-list">{"".join(items)}</ul>'
        )
    return ""


def _render_observability_profile(observability_obj: ObservabilityProfile | None) -> str:
    """Custom renderer for Observability profile with enhanced vulnerability display."""
    if not observability_obj:
        return ""

    items = []

    # Enhanced vulnerability display with P0-2 CVSS vectors and P1-4 CWE
    vulnerability_summary = getattr(observability_obj, "vulnerability_summary", None)
    if vulnerability_summary:
        total_vulns = getattr(vulnerability_summary, "total_vulnerabilities", 0)
        critical = getattr(vulnerability_summary, "critical_count", 0)
        high = getattr(vulnerability_summary, "high_count", 0)
        medium = getattr(vulnerability_summary, "medium_count", 0)
        low = getattr(vulnerability_summary, "low_count", 0)

        if total_vulns > 0:
            # Create a formatted vulnerability summary with severity breakdown
            severity_parts = []
            if critical > 0:
                severity_parts.append(
                    f'<span style="color: #dc3545; font-weight: 700;">{critical} critical</span>'
                )
            if high > 0:
                severity_parts.append(
                    f'<span style="color: #fd7e14; font-weight: 600;">{high} high</span>'
                )
            if medium > 0:
                severity_parts.append(f'<span style="color: #ffc107;">{medium} medium</span>')
            if low > 0:
                severity_parts.append(f'<span style="color: #28a745;">{low} low</span>')

            severity_summary = ", ".join(severity_parts)
            items.append(
                f"<li><strong>Vulnerabilities:</strong> {total_vulns} total ({severity_summary})</li>"
            )

            # Show ecosystem breakdown if available
            ecosystem_breakdown = getattr(vulnerability_summary, "ecosystem_breakdown", None)
            if ecosystem_breakdown:
                eco_parts = []
                for eco, count in sorted(ecosystem_breakdown.items(), key=lambda x: -x[1]):
                    pct = (count / total_vulns * 100) if total_vulns > 0 else 0
                    eco_badge_colors = {
                        "golang": "#00ADD8",
                        "npm": "#CB3837",
                        "pypi": "#3775A9",
                        "maven": "#C71A36",
                        "nuget": "#004880",
                        "cargo": "#DEA584",
                    }
                    color = eco_badge_colors.get(eco, "#6c757d")
                    eco_parts.append(
                        f'<span style="background: {color}; color: #fff; padding: 2px 8px; '
                        f'border-radius: 12px; font-size: 0.85em; font-weight: 600;">'
                        f"{_esc(eco)}: {count} ({pct:.0f}%)</span>"
                    )
                items.append(
                    f'<li style="margin-left: 20px;"><strong>By Ecosystem:</strong> '
                    f"{' '.join(eco_parts)}</li>"
                )

            # Show ecosystem mismatch warnings if present
            mismatch_warnings = getattr(vulnerability_summary, "ecosystem_mismatch_warnings", None)
            if mismatch_warnings:
                for warning in mismatch_warnings:
                    items.append(
                        f'<li style="margin-left: 20px; background: #fff3cd; border-left: 4px solid #ffc107; '
                        f'padding: 8px 12px; margin-top: 6px; border-radius: 4px;">'
                        f"<strong>⚠️ Ecosystem Mismatch:</strong> {_esc(warning)}</li>"
                    )

            # Show detailed vulnerabilities if available (sorted by severity)
            detailed_vulns = getattr(vulnerability_summary, "detailed_vulnerabilities", None)
            if detailed_vulns:
                for vuln in detailed_vulns[:5]:  # Show top 5
                    cve_id = getattr(vuln, "cve_id", "Unknown")
                    cvss_score = getattr(vuln, "cvss_score", None)
                    cvss_vector = getattr(vuln, "cvss_vector", None)
                    cwes = getattr(vuln, "cwes", None)
                    justification = getattr(vuln, "analysis_justification", None)
                    advisory_urls = getattr(vuln, "advisory_urls", None)

                    # Create NVD link for CVE
                    if cve_id.startswith("CVE-"):
                        cve_link = f'<a href="https://nvd.nist.gov/vuln/detail/{_esc(cve_id)}" target="_blank" rel="noopener noreferrer" class="cve-link">{_esc(cve_id)}</a>'
                    else:
                        cve_link = _esc(cve_id)

                    vuln_html = f'<li style="margin-left: 20px; margin-top: 4px;">{cve_link}'

                    # Add CVSS score badge
                    if cvss_score:
                        if cvss_score >= 9.0:
                            score_class = "cvss-critical"
                        elif cvss_score >= 7.0:
                            score_class = "cvss-high"
                        elif cvss_score >= 4.0:
                            score_class = "cvss-medium"
                        else:
                            score_class = "cvss-low"
                        vuln_html += f' <span class="{score_class}">CVSS {cvss_score}</span>'

                    # Add CVSS vector (expandable)
                    if cvss_vector:
                        vuln_html += f'<br><code class="cvss-vector" style="margin-left: 0; font-size: 0.8em;">{_esc(cvss_vector)}</code>'

                    # Add CWE badge
                    if cwes:
                        cwe_links = []
                        for cwe in cwes[:2]:  # Show first 2 CWEs
                            cwe_links.append(
                                f'<a href="https://cwe.mitre.org/data/definitions/{_esc(str(cwe))}.html" target="_blank" rel="noopener noreferrer" class="cwe-badge">CWE-{_esc(str(cwe))}</a>'
                            )
                        vuln_html += " " + " ".join(cwe_links)

                    # Add justification
                    if justification:
                        vuln_html += f'<br><span style="font-size: 0.85em; color: #666; font-style: italic;">→ {_esc(justification)}</span>'

                    # Add advisory links
                    if advisory_urls:
                        for url in advisory_urls[:2]:  # Show first 2 advisory links
                            advisory_href = _safe_href(url)
                            if advisory_href:
                                vuln_html += f'<br><a href="{_esc(advisory_href)}" target="_blank" rel="noopener noreferrer" style="font-size: 0.8em;">📄 Advisory</a>'

                    vuln_html += "</li>"
                    items.append(vuln_html)

    # Render remaining observability fields
    for field_name in observability_obj.__class__.model_fields.keys():
        if field_name not in ["vulnerability_summary"]:
            value = getattr(observability_obj, field_name, None)
            if value is not None:
                rendered = _render_field_value(field_name, value)
                if rendered:
                    items.append(rendered)

    if items:
        return f'<p><strong>Observability:</strong></p><ul class="ingredient-list">{"".join(items)}</ul>'
    return ""


def _render_physical_profile(physical_obj: PhysicalProfile | None) -> str:
    """Custom renderer for Physical profile with enhanced deployment and hardware details."""
    if not physical_obj:
        return ""

    items = []

    # Form factor
    form_factor = getattr(physical_obj, "form_factor", None)
    if form_factor:
        ff_str = form_factor.value if hasattr(form_factor, "value") else str(form_factor)
        items.append(
            f"<li><strong>Form Factor:</strong> {_esc(ff_str.replace('_', ' ').title())}</li>"
        )

    # Deployment environments (enhanced display)
    deploy_env = getattr(physical_obj, "deployment_environment", None)
    if deploy_env:
        if isinstance(deploy_env, list) and deploy_env:
            # Show as badges
            env_badges = " ".join(
                [
                    f'<span style="display: inline-block; padding: 3px 8px; margin: 2px; background: #e3f2fd; border: 1px solid #90caf9; border-radius: 3px; font-size: 0.85em; font-weight: 600;">{_esc(env)}</span>'
                    for env in deploy_env
                ]
            )
            items.append(f"<li><strong>Deployment Environments:</strong><br>{env_badges}</li>")
        else:
            items.append(f"<li><strong>Deployment Environment:</strong> {_esc(deploy_env)}</li>")

    # Hardware requirements (detailed breakdown)
    hw_reqs = getattr(physical_obj, "hardware_requirements", None)
    if hw_reqs:
        items.append(
            '<li><strong>Hardware Requirements:</strong><ul style="margin-left: 20px; margin-top: 5px;">'
        )

        # hw_reqs is a Dict[str, str], not an object
        if isinstance(hw_reqs, dict):
            cpu = hw_reqs.get("cpu")
            if cpu:
                items.append(f"<li><strong>CPU:</strong> {_esc(cpu)}</li>")

            memory = hw_reqs.get("memory")
            if memory:
                items.append(f"<li><strong>Memory:</strong> {_esc(memory)}</li>")

            storage = hw_reqs.get("storage")
            if storage:
                items.append(f"<li><strong>Storage:</strong> {_esc(storage)}</li>")

            network = hw_reqs.get("network")
            if network:
                items.append(f"<li><strong>Network:</strong> {_esc(network)}</li>")

        items.append("</ul></li>")

    # Power requirements
    power = getattr(physical_obj, "power_requirements", None)
    if power:
        items.append(f"<li><strong>Power Requirements:</strong> {_esc(power)}</li>")

    # Environmental requirements
    env_reqs = getattr(physical_obj, "environmental_requirements", None)
    if env_reqs:
        env_parts = []
        temp = getattr(env_reqs, "operating_temperature", None)
        if temp:
            env_parts.append(f"Temp: {_esc(temp)}")
        humidity = getattr(env_reqs, "operating_humidity", None)
        if humidity:
            env_parts.append(f"Humidity: {_esc(humidity)}")
        if env_parts:
            items.append(f"<li><strong>Environmental:</strong> {' | '.join(env_parts)}</li>")

    # Hardware certifications
    certs = getattr(physical_obj, "hardware_certifications", None)
    if certs:
        cert_badges = " ".join([f'<span class="cert-badge">{_esc(c)}</span>' for c in certs])
        items.append(f"<li><strong>Hardware Certifications:</strong> {cert_badges}</li>")

    # Render remaining fields using default renderer
    rendered_fields = {
        "form_factor",
        "deployment_environment",
        "hardware_requirements",
        "power_requirements",
        "environmental_requirements",
        "hardware_certifications",
    }
    for field_name in physical_obj.__class__.model_fields.keys():
        if field_name not in rendered_fields:
            value = getattr(physical_obj, field_name, None)
            if value is not None:
                rendered = _render_field_value(field_name, value)
                if rendered:
                    items.append(rendered)

    if items:
        return f'<p><strong>Physical:</strong></p><ul class="ingredient-list">{"".join(items)}</ul>'
    return ""


def _render_cloud_profile(cloud_obj: CloudProfile | None) -> str:
    """Custom renderer for Cloud profile with semantic context for requires_cloud_connectivity."""
    if not cloud_obj:
        return ""

    items = []
    requires_cloud = getattr(cloud_obj, "requires_cloud_connectivity", None)
    offline_graceful = getattr(cloud_obj, "offline_graceful_degradation", None)

    # Determine connectivity model
    if requires_cloud is False and offline_graceful is True:
        # Optional cloud - works offline
        items.append(
            '<li><strong>Connectivity Model:</strong> <span style="color: #5cb85c; font-weight: 600;">✓ Works Offline</span> (Cloud features are optional)</li>'
        )
    elif requires_cloud is True and offline_graceful is True:
        # Required cloud with fallback
        items.append(
            '<li><strong>Connectivity Model:</strong> <span style="color: #f0ad4e; font-weight: 600;">⚠ Cloud Required</span> (but has offline fallback)</li>'
        )
    elif requires_cloud is True and offline_graceful is False:
        # Strictly cloud-dependent
        items.append(
            '<li><strong>Connectivity Model:</strong> <span style="color: #d9534f; font-weight: 600;">✗ Cloud Required</span> (Cannot operate offline)</li>'
        )
    elif requires_cloud is False and offline_graceful is False:
        # Edge-only device
        items.append(
            '<li><strong>Connectivity Model:</strong> <span style="color: #5cb85c; font-weight: 600;">✓ Edge-Only Device</span> (No cloud dependency)</li>'
        )

    # Show cloud details only if cloud services are actually used
    cloud_providers = getattr(cloud_obj, "cloud_providers", None)
    cloud_services = getattr(cloud_obj, "cloud_services_used", None)

    if cloud_providers or cloud_services:
        # Add separator/context
        if not requires_cloud:
            items.append(
                '<li style="margin-top: 10px; padding: 8px; background: #f0f8ff; border-left: 4px solid #0066cc; border-radius: 3px; list-style: none;"><strong>Optional Cloud Features:</strong> Available when connected to cloud</li>'
            )

        # Render remaining cloud fields
        for field_name in cloud_obj.__class__.model_fields.keys():
            if field_name not in ["requires_cloud_connectivity", "offline_graceful_degradation"]:
                value = getattr(cloud_obj, field_name, None)
                if value is not None:
                    rendered = _render_field_value(field_name, value)
                    if rendered:
                        items.append(rendered)

    if items:
        return f'<p><strong>Cloud:</strong></p><ul class="ingredient-list">{"".join(items)}</ul>'
    return ""


def _render_profile_section(profile_name: str, profile_obj: BaseModel | None) -> str:
    """Dynamically render an entire profile by introspecting its fields."""
    if not profile_obj:
        return ""

    items = []
    # Use model_fields to iterate over Pydantic model fields while preserving original objects
    if hasattr(profile_obj, "__class__") and hasattr(profile_obj.__class__, "model_fields"):
        for field_name in profile_obj.__class__.model_fields.keys():
            value = getattr(profile_obj, field_name, None)
            if value is not None:  # Only render non-None values
                rendered = _render_field_value(field_name, value)
                if rendered:
                    items.append(rendered)
    else:
        # Fallback for non-Pydantic objects
        profile_dict = (
            profile_obj.model_dump(exclude_none=True) if hasattr(profile_obj, "model_dump") else {}
        )
        for field_name, value in profile_dict.items():
            rendered = _render_field_value(field_name, value)
            if rendered:
                items.append(rendered)

    if items:
        title = _esc(profile_name.replace("_", " ").title())
        return f'<p><strong>{title}:</strong></p><ul class="ingredient-list">{"".join(items)}</ul>'
    return ""


def _render_connectivity_profile(connectivity_obj: ConnectivityProfile | None) -> str:
    """Custom renderer for ConnectivityProfile with enhanced display of network requirements,
    industrial protocols, wireless capabilities, and behavior types.

    Ensures 100% field coverage for all ConnectivityProfile fields defined in artifact.py.
    """
    if not connectivity_obj:
        return ""

    items = []

    # ========== TIER 1: CORE - Network Requirements ==========
    network_required = getattr(connectivity_obj, "network_required", None)
    if network_required is not None:
        status = (
            '<span style="color: #5cb85c; font-weight: 600;">✓ Required</span>'
            if network_required
            else '<span style="color: #999;">○ Not Required (Air-gapped)</span>'
        )
        items.append(f"<li><strong>Network Required:</strong> {status}</li>")

    # Network Requirements (v1.0 unified structure) - CRITICAL FOR FIREWALL TEAMS
    net_reqs = getattr(connectivity_obj, "network_requirements", None)
    if net_reqs and len(net_reqs) > 0:
        inbound = [
            r for r in net_reqs if covers_direction(getattr(r, "direction", None), "inbound")
        ]
        outbound = [
            r for r in net_reqs if covers_direction(getattr(r, "direction", None), "outbound")
        ]

        items.append(
            f'<li style="margin-top: 12px;"><strong>Network Requirements</strong> <span style="color: #666;">({len(inbound)} inbound, {len(outbound)} outbound)</span>:</li>'
        )

        # Group by behavior_type for better organization
        behavior_groups: dict[str, list[NetworkRequirement]] = {}
        for req in net_reqs:
            behavior = getattr(req, "behavior_type", "OTHER")
            behavior_str = behavior.value if hasattr(behavior, "value") else str(behavior)
            if behavior_str not in behavior_groups:
                behavior_groups[behavior_str] = []
            behavior_groups[behavior_str].append(req)

        for behavior_type, reqs in sorted(behavior_groups.items()):
            # Behavior type header with icon
            behavior_icons = {
                "WEB_SERVICE": "🌐",
                "INDUSTRIAL_PROTOCOL": "🏭",
                "TIME_SYNC": "⏰",
                "UPDATE_SERVICE": "🔄",
                "DATABASE": "💾",
                "FILE_TRANSFER": "📁",
                "REMOTE_MANAGEMENT": "🖥️",
                "AUTHENTICATION": "🔐",
                "LOG_SHIPPING": "📝",
                "MONITORING": "📊",
                "OTHER": "•",
            }
            icon = behavior_icons.get(behavior_type, "•")
            items.append(
                f'<li style="margin-left: 30px; margin-top: 8px; padding: 6px; background: #f8f9fa; border-left: 3px solid #0066cc; list-style: none;"><strong>{icon} {_esc(behavior_type.replace("_", " ").title())}</strong> ({len(reqs)} rules)</li>'
            )

            for _idx, req in enumerate(reqs, 1):
                direction = getattr(req, "direction", "unknown")
                direction_icon = {"inbound": "↓", "both": "↕"}.get(direction, "↑")
                direction_color = "#28a745" if direction == "inbound" else "#fd7e14"

                port_range = getattr(req, "port_range", "N/A")
                protocol = getattr(req, "protocol", "N/A")
                protocol_str = protocol.value if hasattr(protocol, "value") else str(protocol)
                remote_endpoint = getattr(req, "remote_endpoint", "N/A")
                purpose = getattr(req, "purpose", "N/A")
                business_critical = getattr(req, "business_critical", None)
                frequency = getattr(req, "frequency", None)
                frequency_str = (
                    frequency.value
                    if frequency is not None and hasattr(frequency, "value")
                    else str(frequency)
                    if frequency
                    else "N/A"
                )

                critical_badge = (
                    '<span style="background: #dc3545; color: white; padding: 2px 6px; border-radius: 8px; font-size: 0.85em; margin-left: 6px;">CRITICAL</span>'
                    if business_critical
                    else ""
                )

                items.append(f"""<li style="margin-left: 50px; margin-bottom: 6px; padding: 8px; background: white; border: 1px solid #dee2e6; border-radius: 4px; list-style: none;">
                    <div style="margin-bottom: 4px;">
                        <span style="color: {direction_color}; font-weight: 700;">{direction_icon} {_esc(direction.upper())}</span>
                        <span style="color: #0066cc; font-weight: 600; margin-left: 8px;">{_esc(port_range)}/{_esc(protocol_str)}</span>
                        {critical_badge}
                    </div>
                    <div style="font-size: 0.9em; color: #333;"><strong>Purpose:</strong> {_esc(purpose)}</div>
                    <div style="font-size: 0.85em; color: #666; margin-top: 2px;">
                        <strong>Remote:</strong> {_esc(remote_endpoint)} | <strong>Frequency:</strong> {_esc(frequency_str)}
                    </div>
                </li>""")

    # ========== TIER 2: EXTENDED - Wireless Capabilities ==========
    wireless_caps = getattr(connectivity_obj, "wireless_capabilities", None)
    if wireless_caps and len(wireless_caps) > 0:
        items.append('<li style="margin-top: 12px;"><strong>Wireless Capabilities</strong>:</li>')
        for cap in wireless_caps:
            tech = getattr(cap, "technology", "unknown")
            tech_str = tech.value if hasattr(tech, "value") else str(tech)
            enabled = getattr(cap, "enabled", None)
            version = getattr(cap, "version", None)
            security_modes = getattr(cap, "security_modes", [])
            frequency_bands = getattr(cap, "frequency_bands", [])

            tech_icons = {
                "wifi": "📶",
                "bluetooth": "🔵",
                "zigbee": "🐝",
                "z_wave": "〰️",
                "lora": "📡",
                "cellular_4g_lte": "📱",
                "cellular_5g": "📲",
                "nfc": "💳",
                "thread": "🧵",
                "matter": "🏠",
            }
            icon = tech_icons.get(tech_str, "📡")

            enabled_status = (
                '<span style="color: #5cb85c;">✓ Enabled</span>'
                if enabled
                else '<span style="color: #999;">○ Disabled</span>'
            )

            items.append(f"""<li style="margin-left: 30px; margin-bottom: 8px; padding: 10px; background: #f0f8ff; border-left: 4px solid #0066cc; border-radius: 4px; list-style: none;">
                <div style="margin-bottom: 4px;"><strong>{icon} {_esc(tech_str.replace("_", " ").title())}</strong> - {enabled_status}</div>
                {f'<div style="font-size: 0.9em; color: #333; margin-top: 4px;"><strong>Version:</strong> {_esc(version)}</div>' if version else ""}
                {f'<div style="font-size: 0.9em; color: #333; margin-top: 2px;"><strong>Security:</strong> {_esc_join(security_modes)}</div>' if security_modes else ""}
                {f'<div style="font-size: 0.85em; color: #666; margin-top: 2px;"><strong>Bands:</strong> {_esc_join(frequency_bands)}</div>' if frequency_bands else ""}
            </li>""")

    # ========== TIER 3: ADVANCED - Industrial Protocols ==========
    industrial_protos = getattr(connectivity_obj, "industrial_protocols", None)
    if industrial_protos and len(industrial_protos) > 0:
        items.append(
            '<li style="margin-top: 12px;"><strong>Industrial Protocols</strong> <span style="color: #666;">(OT/ICS)</span>:</li>'
        )
        for proto in industrial_protos:
            protocol = getattr(proto, "protocol", "Unknown")
            enabled = getattr(proto, "enabled", None)
            role = getattr(proto, "role", None)
            security_enabled = getattr(proto, "security_enabled", False)
            auth_required = getattr(proto, "authentication_required", False)
            notes = getattr(proto, "notes", None)

            enabled_status = (
                '<span style="color: #5cb85c;">✓ Active</span>'
                if enabled
                else '<span style="color: #999;">○ Inactive</span>'
            )
            security_icon = "🔒" if security_enabled else "🔓"
            auth_icon = "🔑" if auth_required else "🚫"

            security_class = (
                "secure"
                if (security_enabled and auth_required)
                else ("partial" if security_enabled or auth_required else "insecure")
            )
            security_colors = {"secure": "#28a745", "partial": "#fd7e14", "insecure": "#dc3545"}
            security_color = security_colors[security_class]

            items.append(f"""<li style="margin-left: 30px; margin-bottom: 8px; padding: 10px; background: #fff9f0; border-left: 4px solid {security_color}; border-radius: 4px; list-style: none;">
                <div style="margin-bottom: 4px;"><strong>🏭 {_esc(protocol)}</strong> - {enabled_status}</div>
                {f'<div style="font-size: 0.9em; color: #333; margin-top: 4px;"><strong>Role:</strong> {_esc(role.title())}</div>' if role else ""}
                <div style="font-size: 0.9em; margin-top: 4px;">
                    <span style="margin-right: 12px;">{security_icon} <strong>Security:</strong> {"Enabled" if security_enabled else "Disabled"}</span>
                    <span>{auth_icon} <strong>Auth:</strong> {"Required" if auth_required else "Not Required"}</span>
                </div>
                {f'<div style="margin-top: 6px; padding: 6px; background: #fffbf0; border-left: 3px solid #f0ad4e; font-size: 0.85em;"><strong>Note:</strong> {_esc(notes)}</div>' if notes else ""}
            </li>""")

    # ========== TIER 3: ADVANCED - Multicast & NAT ==========
    multicast_required = getattr(connectivity_obj, "multicast_required", None)
    if multicast_required is not None:
        multicast_purpose = getattr(connectivity_obj, "multicast_purpose", None)
        status = "✓ Required" if multicast_required else "○ Not Required"
        items.append(
            f"<li><strong>Multicast/Broadcast:</strong> {status}{f' ({_esc(multicast_purpose)})' if multicast_purpose else ''}</li>"
        )

    nat_compatible = getattr(connectivity_obj, "nat_compatible", None)
    if nat_compatible is not None:
        nat_class = "status-pass" if nat_compatible else "status-warning"
        nat_text = "✓ NAT Compatible" if nat_compatible else "⚠ Requires Public IP"
        items.append(
            f'<li><strong>NAT Compatibility:</strong> <span class="{nat_class}">{nat_text}</span></li>'
        )

    # IP Assignment Method
    ip_method = getattr(connectivity_obj, "ip_assignment_method", None)
    if ip_method:
        items.append(f"<li><strong>IP Assignment:</strong> {_esc(ip_method)}</li>")

    # IPv6 Support
    ipv6 = getattr(connectivity_obj, "ipv6_supported", None)
    if ipv6 is not None:
        ipv6_status = (
            '<span style="color: #5cb85c;">✓ IPv6 Supported</span>'
            if ipv6
            else '<span style="color: #999;">○ IPv4 Only</span>'
        )
        items.append(f"<li><strong>IP Protocol:</strong> {ipv6_status}</li>")

    # Unrestricted Outbound Flag (Security Risk)
    unrestricted_outbound = getattr(connectivity_obj, "allows_unrestricted_outbound", None)
    if unrestricted_outbound:
        items.append(
            '<li><strong>Outbound Policy:</strong> <span style="color: #dc3545; font-weight: 600;">⚠ Allows Unrestricted Egress (0.0.0.0/0)</span></li>'
        )

    # Firewall Zone Recommendation
    fw_zone = getattr(connectivity_obj, "firewall_zone_recommendation", None)
    if fw_zone:
        items.append(
            f'<li><strong>Recommended Zone:</strong> <span style="background: #e9ecef; padding: 3px 8px; border-radius: 12px; font-weight: 600;">{_esc(fw_zone)}</span></li>'
        )

    # Connectivity Notes
    notes = getattr(connectivity_obj, "notes", None)
    if notes:
        items.append(
            f'<li style="margin-top: 10px; padding: 8px; background: #fffbf0; border-left: 3px solid #f0ad4e; list-style: none;"><strong>Notes:</strong> {_esc(notes)}</li>'
        )

    if items:
        return f'<p><strong>Connectivity:</strong></p><ul class="ingredient-list">{"".join(items)}</ul>'
    return ""


def _build_ingredients_section(
    connectivity: ConnectivityProfile | None,
    security: SecurityProfile | None,
    observability: ObservabilityProfile | None,
    lifecycle: LifecycleProfile | None,
    physical: PhysicalProfile | None = None,
    cloud: CloudProfile | None = None,
    compliance: ComplianceProfile | None = None,
) -> str:
    """Build ingredients section with CSS card format - only non-duplicate data.

    Phase 3 sections already cover:
    - Vulnerabilities (observability.vulnerability_summary) -> Vulnerability Drill-Down
    - Certificates (security.certificates) -> Certificate Table
    - Hardware (physical.hardware_components) -> Hardware Inventory
    - Suppliers (lifecycle.suppliers) -> Supply Chain
    - Cloud Services (cloud.cloud_services) -> Cloud Registry
    - Industrial Protocols (connectivity.industrial_protocols) -> Industrial Protocols (OT/ICS)

    This section covers:
    - Connectivity (network rules, wireless) -> UNIQUE
    - Compliance (framework mappings) -> UNIQUE
    - Other security/physical/lifecycle fields not shown above -> COMPLEMENTARY
    """

    sections = []

    # Add unified section header matching other sections
    sections.append(
        '<div style="background: #f8f9fa; padding: 16px; border: 5px solid #000; margin-bottom: 16px;">'
    )
    sections.append(
        '<h3 class="section-header" style="margin: 0 0 8px 0;">📋 Discovered Components</h3>'
    )
    sections.append(
        '<p class="section-subtitle" style="margin: 0; color: #666; font-size: 0.95em;">Network requirements, protocol support, and compliance framework mappings</p>'
    )
    sections.append("</div>")

    # Each sub-section is a collapsible card (collapsed by default).
    # Network & Connectivity is ALWAYS first — most critical for infosec/netops.

    # 1. CONNECTIVITY SECTION - Always first (critical for Network Engineers)
    if connectivity:
        connectivity_html = _build_connectivity_card_section(connectivity)
        if connectivity_html:
            sections.append(
                _wrap_ingredients_subsection(
                    title="🌐 Network & Connectivity",
                    subtitle="Network requirements, firewall rules, protocols, and wireless capabilities",
                    content=connectivity_html,
                    icon_color="#0066cc",
                )
            )

    # 2. SOFTWARE COMPONENTS SECTION - From SBOM (if available)
    if lifecycle:
        sbom_data = getattr(lifecycle, "sbom_data", None)
        if sbom_data and isinstance(sbom_data, dict):
            components = sbom_data.get("components", [])
            if components and isinstance(components, list) and len(components) > 0:
                sw_html = _build_software_components_section(components)
                if sw_html:
                    sections.append(
                        _wrap_ingredients_subsection(
                            title=f"📦 Software Components ({len(components)})",
                            subtitle="Installed libraries, frameworks, and dependencies from SBOM",
                            content=sw_html,
                            icon_color="#1a7f37",
                        )
                    )

    # 3. COMPLIANCE SECTION - Framework mappings
    if compliance:
        compliance_html = _build_compliance_card_section(compliance)
        if compliance_html:
            sections.append(
                _wrap_ingredients_subsection(
                    title="📋 Compliance & Frameworks",
                    subtitle="Regulatory and standards compliance mappings",
                    content=compliance_html,
                    icon_color="#8250df",
                )
            )

    return "".join(sections)


def _wrap_ingredients_subsection(
    title: str, subtitle: str, content: str, icon_color: str = "#333"
) -> str:
    """Wrap an ingredients sub-section in a collapsible <details> card, collapsed by default."""
    return f"""
    <details class="ingredient-card" style="margin-bottom: 12px; border: 2px solid #e0e0e0; border-radius: 6px; overflow: hidden;">
        <summary style="list-style: none; padding: 14px 16px; background: #fafafa; cursor: pointer; display: flex; align-items: center; justify-content: space-between; user-select: none;">
            <div>
                <span style="font-size: 1.05em; font-weight: 700; color: {icon_color};">{title}</span>
                <span style="display: block; font-size: 0.85em; color: #888; margin-top: 2px;">{subtitle}</span>
            </div>
            <span class="expand-arrow" style="font-size: 1.2em; color: #999; transition: transform 0.2s;">▶</span>
        </summary>
        <div style="padding: 16px; background: #fff;">
            {content}
        </div>
    </details>
    """


def _build_connectivity_card_section(connectivity: ConnectivityProfile | None) -> str:
    """Build connectivity section with CSS cards - network requirements, protocols, wireless."""
    if not connectivity:
        return ""

    html = []
    html.append('<div class="connectivity-section">')

    # Network Requirements
    net_reqs = getattr(connectivity, "network_requirements", None)
    if net_reqs and len(net_reqs) > 0:
        inbound = [
            r for r in net_reqs if covers_direction(getattr(r, "direction", None), "inbound")
        ]
        outbound = [
            r for r in net_reqs if covers_direction(getattr(r, "direction", None), "outbound")
        ]

        html.append(f"""
            <div class="subsection">
                <h4>Network Requirements</h4>
                <p class="data-summary">📊 {len(inbound)} inbound rules, {len(outbound)} outbound rules</p>
                <div class="card-grid">
        """)

        # Group by behavior type
        behavior_groups: dict[str, list[NetworkRequirement]] = {}
        for req in net_reqs:
            behavior = getattr(req, "behavior_type", "OTHER")
            behavior_str = behavior.value if hasattr(behavior, "value") else str(behavior)
            if behavior_str not in behavior_groups:
                behavior_groups[behavior_str] = []
            behavior_groups[behavior_str].append(req)

        for behavior_type, reqs in sorted(behavior_groups.items()):
            behavior_icons = {
                "WEB_SERVICE": "🌐",
                "INDUSTRIAL_PROTOCOL": "🏭",
                "TIME_SYNC": "⏰",
                "UPDATE_SERVICE": "🔄",
                "DATABASE": "💾",
                "FILE_TRANSFER": "📁",
                "REMOTE_MANAGEMENT": "🖥️",
                "AUTHENTICATION": "🔐",
                "LOG_SHIPPING": "📝",
                "MONITORING": "📊",
                "OTHER": "•",
            }
            icon = behavior_icons.get(behavior_type, "•")

            html.append(f"""
                <div class="info-card">
                    <h5>{icon} {_esc(behavior_type.replace("_", " ").title())}</h5>
            """)

            for req in reqs:
                direction = getattr(req, "direction", "unknown")
                direction_icon = {"inbound": "↓", "both": "↕"}.get(direction, "↑")
                direction_color = "green" if direction == "inbound" else "orange"

                port_range = getattr(req, "port_range", "N/A")
                protocol = getattr(req, "protocol", "N/A")
                protocol_str = protocol.value if hasattr(protocol, "value") else str(protocol)
                remote_endpoint = getattr(req, "remote_endpoint", "N/A")
                purpose = getattr(req, "purpose", "N/A")
                business_critical = getattr(req, "business_critical", None)

                critical_badge = (
                    '<span class="badge critical-badge">CRITICAL</span>'
                    if business_critical
                    else ""
                )

                html.append(f"""
                    <div class="network-rule">
                        <div class="rule-header">
                            <span class="direction-badge {direction_color}">{direction_icon} {_esc(direction.upper())}</span>
                            <span class="port-badge">{_esc(port_range)}/{_esc(protocol_str)}</span>
                            {critical_badge}
                        </div>
                        <p class="purpose"><strong>Purpose:</strong> {_esc(purpose)}</p>
                        <p class="endpoint"><strong>Remote:</strong> {_esc(remote_endpoint)}</p>
                    </div>
                """)

            html.append("</div>")  # Close info-card

        html.append("</div></div>")  # Close card-grid and subsection

    # Wireless Capabilities
    wireless_caps = getattr(connectivity, "wireless_capabilities", None)
    if wireless_caps and len(wireless_caps) > 0:
        html.append("""
            <div class="subsection">
                <h4>📶 Wireless Capabilities</h4>
                <div class="card-grid">
        """)

        for cap in wireless_caps:
            tech = getattr(cap, "technology", "unknown")
            tech_str = tech.value if hasattr(tech, "value") else str(tech)
            enabled = getattr(cap, "enabled", None)
            version = getattr(cap, "version", None)
            security_modes = getattr(cap, "security_modes", [])
            frequency_bands = getattr(cap, "frequency_bands", [])

            tech_icons = {
                "wifi": "📶",
                "bluetooth": "🔵",
                "zigbee": "🐝",
                "z_wave": "〰️",
                "lora": "📡",
                "cellular_4g_lte": "📱",
                "cellular_5g": "📲",
                "nfc": "💳",
                "thread": "🧵",
                "matter": "🏠",
            }
            icon = tech_icons.get(tech_str, "📡")

            enabled_badge = (
                '<span class="badge green-badge">✓ Enabled</span>'
                if enabled
                else '<span class="badge gray-badge">○ Disabled</span>'
            )

            html.append(f"""
                <div class="info-card wireless-card">
                    <h5>{icon} {_esc(tech_str.replace("_", " ").title())}</h5>
                    <p>{enabled_badge}</p>
                    {f"<p><strong>Version:</strong> {_esc(version)}</p>" if version else ""}
                    {f"<p><strong>Security:</strong> {_esc_join(security_modes)}</p>" if security_modes else ""}
                    {f"<p><strong>Bands:</strong> {_esc_join(frequency_bands)}</p>" if frequency_bands else ""}
                </div>
            """)

        html.append("</div></div>")  # Close card-grid and subsection

    # Other Connectivity Properties
    other_props = []

    multicast_required = getattr(connectivity, "multicast_required", None)
    if multicast_required is not None:
        multicast_purpose = getattr(connectivity, "multicast_purpose", None)
        status = "✓ Required" if multicast_required else "○ Not Required"
        other_props.append(
            f"<p><strong>Multicast/Broadcast:</strong> {status}{f' ({_esc(multicast_purpose)})' if multicast_purpose else ''}</p>"
        )

    nat_compatible = getattr(connectivity, "nat_compatible", None)
    if nat_compatible is not None:
        nat_text = "✓ NAT Compatible" if nat_compatible else "⚠ Requires Public IP"
        other_props.append(f"<p><strong>NAT Compatibility:</strong> {nat_text}</p>")

    ipv6 = getattr(connectivity, "ipv6_supported", None)
    if ipv6 is not None:
        ipv6_status = "✓ IPv6 Supported" if ipv6 else "○ IPv4 Only"
        other_props.append(f"<p><strong>IP Protocol:</strong> {ipv6_status}</p>")

    fw_zone = getattr(connectivity, "firewall_zone_recommendation", None)
    if fw_zone:
        other_props.append(
            f'<p><strong>Recommended Zone:</strong> <span class="badge">{_esc(fw_zone)}</span></p>'
        )

    if other_props:
        html.append('<div class="subsection"><h4>Additional Properties</h4><div class="info-card">')
        html.extend(other_props)
        html.append("</div></div>")

    html.append("</div>")  # Close gradient-container

    return "".join(html)


def _build_compliance_incident_response_section(compliance: ComplianceProfile | None) -> str:
    """Build dedicated Compliance & Incident Response section (TCA Section 12).

    Renders vulnerability disclosure policy, incident response details,
    patch SLAs, and security standards compliance as a collapsible section.
    """
    if not compliance:
        return ""

    cards = []

    # Security Standards Compliance
    standards = getattr(compliance, "security_standards_compliance", None)
    if standards and len(standards) > 0:
        badges = "".join(
            [
                f'<span style="display: inline-block; background: #e8f0fe; color: #1a56db; '
                f"padding: 4px 10px; border-radius: 12px; margin: 3px 4px; font-size: 0.88em; "
                f'font-weight: 600;">{_esc(s.replace("_", " ").upper() if isinstance(s, str) else s)}</span>'
                for s in standards
            ]
        )
        cards.append(f"""
            <div style="margin-bottom: 16px;">
                <h4 style="margin: 0 0 8px; font-size: 1em; color: #333;">Security Standards</h4>
                <div>{badges}</div>
            </div>
        """)

    # Regulatory Certifications
    reg_certs = getattr(compliance, "regulatory_certifications", None)
    if reg_certs and len(reg_certs) > 0:
        cert_list = "".join([f'<li style="padding: 2px 0;">{_esc(c)}</li>' for c in reg_certs])
        cards.append(f"""
            <div style="margin-bottom: 16px;">
                <h4 style="margin: 0 0 8px; font-size: 1em; color: #333;">Regulatory Certifications</h4>
                <ul style="margin: 0; padding-left: 20px; font-size: 0.95em;">{cert_list}</ul>
            </div>
        """)

    # Assurance Level
    assurance = getattr(compliance, "assurance_level", None)
    if assurance:
        assurance_str = assurance if isinstance(assurance, str) else str(assurance)
        assurance_colors = {
            "certified": ("#1a7f37", "✓ Certified"),
            "third_party_audited": ("#0969da", "✓ Third-Party Audited"),
            "vendor_self_assessed": ("#dfb317", "⚠ Vendor Self-Assessed"),
            "vendor_declared": ("#dfb317", "⚠ Vendor Declared"),
            "self_attested": ("#dfb317", "⚠ Self-Attested"),
            "none": ("#d1242f", "✗ No Assurance"),
        }
        color, label = assurance_colors.get(assurance_str, ("#666", assurance_str))
        cards.append(f"""
            <div style="margin-bottom: 16px;">
                <h4 style="margin: 0 0 8px; font-size: 1em; color: #333;">Assurance Level</h4>
                <span style="color: {color}; font-weight: 700; font-size: 1.05em;">{_esc(label)}</span>
            </div>
        """)

    # Vulnerability Disclosure Policy
    vdp_url = getattr(compliance, "vulnerability_disclosure_policy_url", None)
    security_contact = getattr(compliance, "security_contact", None)
    pgp_key = getattr(compliance, "pgp_key_id", None)
    iso_29147 = getattr(compliance, "iso_29147_compliant", None)
    cve_process = getattr(compliance, "cve_publication_process", None)
    disclosure_window = getattr(compliance, "coordinated_disclosure_window_days", None)

    vdp_parts = []
    if security_contact:
        # A bare address gets a mailto link; a contact that is a web URL links to it.
        contact_href = _safe_href(security_contact) or _safe_href(f"mailto:{security_contact}")
        if contact_href:
            # A web page opens in a new tab, like the label's other links, with
            # no handle on the label's tab
            new_tab = (
                ' target="_blank" rel="noopener noreferrer"'
                if urlsplit(contact_href).scheme.lower() in {"http", "https"}
                else ""
            )
            vdp_parts.append(
                f'<p style="margin: 4px 0;"><strong>Security Contact:</strong> <a href="{_esc(contact_href)}"{new_tab}>{_esc(security_contact)}</a></p>'
            )
        else:
            vdp_parts.append(
                f'<p style="margin: 4px 0;"><strong>Security Contact:</strong> {_esc(security_contact)}</p>'
            )
    vdp_href = _safe_href(vdp_url)
    if vdp_href:
        vdp_parts.append(
            f'<p style="margin: 4px 0;"><strong>Disclosure Policy:</strong> <a href="{_esc(vdp_href)}" target="_blank" rel="noopener noreferrer">View Policy</a></p>'
        )
    elif vdp_url:
        vdp_parts.append(
            f'<p style="margin: 4px 0;"><strong>Disclosure Policy:</strong> {_esc(vdp_url)}</p>'
        )
    if pgp_key:
        vdp_parts.append(
            f'<p style="margin: 4px 0;"><strong>PGP Key:</strong> <code style="background: #f6f8fa; padding: 2px 6px; border-radius: 3px;">{_esc(pgp_key)}</code></p>'
        )
    if iso_29147 is not None:
        iso_badge = (
            '<span style="color: #1a7f37; font-weight: 600;">✓ ISO/IEC 29147 Compliant</span>'
            if iso_29147
            else '<span style="color: #999;">○ Not ISO 29147</span>'
        )
        vdp_parts.append(f'<p style="margin: 4px 0;">{iso_badge}</p>')
    if cve_process:
        vdp_parts.append(
            f'<p style="margin: 4px 0;"><strong>CVE Process:</strong> {_esc(cve_process)}</p>'
        )
    if disclosure_window:
        vdp_parts.append(
            f'<p style="margin: 4px 0;"><strong>Disclosure Window:</strong> {disclosure_window} days</p>'
        )

    if vdp_parts:
        cards.append(f"""
            <div style="margin-bottom: 16px; padding: 12px; background: #f0f8ff; border-left: 4px solid #0969da; border-radius: 4px;">
                <h4 style="margin: 0 0 8px; font-size: 1em; color: #0969da;">Vulnerability Disclosure</h4>
                {"".join(vdp_parts)}
            </div>
        """)

    # Incident Response
    ir_plan = getattr(compliance, "incident_response_plan_url", None)
    ir_hours = getattr(compliance, "incident_notification_hours", None)
    patch_critical = getattr(compliance, "patch_sla_critical_hours", None)
    patch_high = getattr(compliance, "patch_sla_high_hours", None)

    ir_parts = []
    ir_href = _safe_href(ir_plan)
    if ir_href:
        ir_parts.append(
            f'<p style="margin: 4px 0;"><strong>IR Plan:</strong> <a href="{_esc(ir_href)}" target="_blank" rel="noopener noreferrer">View Plan</a></p>'
        )
    elif ir_plan:
        ir_parts.append(f'<p style="margin: 4px 0;"><strong>IR Plan:</strong> {_esc(ir_plan)}</p>')
    if ir_hours is not None:
        ir_color = "#1a7f37" if ir_hours <= 24 else ("#dfb317" if ir_hours <= 72 else "#d1242f")
        ir_parts.append(
            f'<p style="margin: 4px 0;"><strong>Notification SLA:</strong> <span style="color: {ir_color}; font-weight: 600;">{ir_hours} hours</span></p>'
        )
    if patch_critical is not None:
        pc_color = (
            "#1a7f37"
            if patch_critical <= 48
            else ("#dfb317" if patch_critical <= 168 else "#d1242f")
        )
        ir_parts.append(
            f'<p style="margin: 4px 0;"><strong>Critical Patch SLA:</strong> <span style="color: {pc_color}; font-weight: 600;">{patch_critical} hours</span> (CVSS 9.0+)</p>'
        )
    if patch_high is not None:
        ph_color = (
            "#1a7f37" if patch_high <= 168 else ("#dfb317" if patch_high <= 720 else "#d1242f")
        )
        ir_parts.append(
            f'<p style="margin: 4px 0;"><strong>High Patch SLA:</strong> <span style="color: {ph_color}; font-weight: 600;">{patch_high} hours</span> (CVSS 7.0-8.9)</p>'
        )

    if ir_parts:
        cards.append(f"""
            <div style="margin-bottom: 16px; padding: 12px; background: #fff8f0; border-left: 4px solid #e05d44; border-radius: 4px;">
                <h4 style="margin: 0 0 8px; font-size: 1em; color: #e05d44;">Incident Response</h4>
                {"".join(ir_parts)}
            </div>
        """)

    # Third-party attestations
    attestations = getattr(compliance, "third_party_attestations", None)
    if attestations and len(attestations) > 0:
        att_list = "".join([f'<li style="padding: 2px 0;">{_esc(a)}</li>' for a in attestations])
        cards.append(f"""
            <div style="margin-bottom: 16px;">
                <h4 style="margin: 0 0 8px; font-size: 1em; color: #333;">Third-Party Attestations</h4>
                <ul style="margin: 0; padding-left: 20px; font-size: 0.95em;">{att_list}</ul>
            </div>
        """)

    if not cards:
        return ""

    return f"""
    <div class="compliance-ir-section" style="margin: 16px 0;">
        <details style="cursor: pointer;">
            <summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #000; cursor: pointer; display: flex; align-items: center; justify-content: space-between;">
                <span class="section-title" style="margin: 0; font-weight: 700; font-size: 1.1em;">Compliance & Incident Response</span>
                <span style="font-size: 1.0em; font-weight: 600; color: #333; white-space: nowrap; margin-left: 12px;">▼ Standards, VDP, Patch SLAs</span>
            </summary>
            <div style="padding: 16px;">
                {"".join(cards)}
            </div>
        </details>
    </div>
    """


def _build_ai_transparency_section(ai_transparency: AITransparencyProfile | None) -> str:
    """Build AI/ML Transparency section (EU AI Act compliance).

    Renders model purpose, training data source, bias testing, privacy
    preserving techniques, and adversarial robustness as a collapsible section.
    Only displayed when the product includes AI/ML capabilities.
    """
    if not ai_transparency:
        return ""

    cards = []

    # Model Purpose (Tier 1 Core)
    model_purpose = getattr(ai_transparency, "model_purpose", None)
    if model_purpose:
        cards.append(f"""
            <div style="margin-bottom: 16px; padding: 12px; background: #f0f0ff; border-left: 4px solid #8250df; border-radius: 4px;">
                <h4 style="margin: 0 0 8px; font-size: 1em; color: #8250df;">Model Purpose</h4>
                <p style="margin: 0; font-size: 0.95em;">{_esc(model_purpose)}</p>
            </div>
        """)

    # Model Card Reference (Tier 1 Core)
    model_card = getattr(ai_transparency, "model_card_ref", None)
    model_card_href = _safe_href(model_card)
    if model_card_href:
        cards.append(f'''
            <div style="margin-bottom: 12px;">
                <p style="margin: 4px 0;"><strong>Model Card:</strong> <a href="{_esc(model_card_href)}" target="_blank" rel="noopener noreferrer">View Model Card</a></p>
            </div>
        ''')
    elif model_card:
        cards.append(f"""
            <div style="margin-bottom: 12px;">
                <p style="margin: 4px 0;"><strong>Model Card:</strong> {_esc(model_card)}</p>
            </div>
        """)

    # Training Data Source (Tier 2)
    training_source = getattr(ai_transparency, "training_data_source", None)
    if training_source:
        source_str = training_source if isinstance(training_source, str) else str(training_source)
        source_colors = {
            "public_dataset": ("#1a7f37", "Public Dataset"),
            "vendor_proprietary": ("#0969da", "Vendor Proprietary"),
            "customer_data": ("#d1242f", "Customer Data"),
            "synthetic": ("#8250df", "Synthetic Data"),
            "mixed": ("#dfb317", "Mixed Sources"),
        }
        color, label = source_colors.get(source_str, ("#666", source_str.replace("_", " ").title()))
        cards.append(f"""
            <div style="margin-bottom: 12px;">
                <p style="margin: 4px 0;"><strong>Training Data:</strong>
                <span style="color: {color}; font-weight: 600;">{_esc(label)}</span></p>
            </div>
        """)

    # Privacy & Bias row
    privacy = getattr(ai_transparency, "privacy_preserving", None)
    bias_tested = getattr(ai_transparency, "bias_testing_performed", None)

    flags = []
    if privacy is not None:
        if privacy:
            flags.append(
                '<span style="color: #1a7f37; font-weight: 600;">✓ Privacy-Preserving ML</span>'
            )
        else:
            flags.append('<span style="color: #999;">○ No Privacy-Preserving Techniques</span>')
    if bias_tested is not None:
        if bias_tested:
            flags.append(
                '<span style="color: #1a7f37; font-weight: 600;">✓ Bias Testing Performed</span>'
            )
        else:
            flags.append('<span style="color: #dfb317; font-weight: 600;">⚠ No Bias Testing</span>')

    if flags:
        cards.append(f"""
            <div style="margin-bottom: 12px;">
                {"<br>".join([f'<p style="margin: 4px 0;">{f}</p>' for f in flags])}
            </div>
        """)

    # Adversarial Robustness (Tier 3)
    adversarial = getattr(ai_transparency, "adversarial_robustness_tested", None)
    if adversarial is not None:
        if adversarial:
            cards.append(
                '<p style="margin: 4px 0;"><span style="color: #1a7f37; font-weight: 600;">✓ Adversarial Robustness Tested</span></p>'
            )
        else:
            cards.append(
                '<p style="margin: 4px 0;"><span style="color: #dfb317; font-weight: 600;">⚠ No Adversarial Robustness Testing</span></p>'
            )

    # Model Update Mechanism (Tier 3)
    update_mech = getattr(ai_transparency, "model_update_mechanism", None)
    if update_mech:
        update_str = update_mech if isinstance(update_mech, str) else str(update_mech)
        cards.append(
            f'<p style="margin: 4px 0;"><strong>Model Updates:</strong> {_esc(update_str.replace("_", " ").title())}</p>'
        )

    if not cards:
        return ""

    return f"""
    <div class="ai-transparency-section" style="margin: 16px 0;">
        <details style="cursor: pointer;">
            <summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #000; cursor: pointer; display: flex; align-items: center; justify-content: space-between;">
                <span class="section-title" style="margin: 0; font-weight: 700; font-size: 1.1em;">AI/ML Transparency</span>
                <span style="font-size: 1.0em; font-weight: 600; color: #333; white-space: nowrap; margin-left: 12px;">▼ EU AI Act, Model Card, Bias Testing</span>
            </summary>
            <div style="padding: 16px;">
                {"".join(cards)}
            </div>
        </details>
    </div>
    """


def _build_compliance_card_section(compliance: ComplianceProfile | None) -> str:
    """Build compliance section with CSS cards - framework mappings."""
    if not compliance:
        return ""

    html = []
    html.append("""
        <div class="compliance-section">
            <div class="card-grid">
    """)

    # Render all compliance fields dynamically
    if hasattr(compliance, "__class__") and hasattr(compliance.__class__, "model_fields"):
        for field_name in compliance.__class__.model_fields.keys():
            value = getattr(compliance, field_name, None)
            if value is not None:
                field_label = _esc(field_name.replace("_", " ").title())

                if isinstance(value, bool):
                    icon = "✓" if value else "✗"
                    color_class = "green-badge" if value else "red-badge"
                    html.append(f"""
                        <div class="info-card">
                            <h5>{field_label}</h5>
                            <p><span class="badge {color_class}">{icon} {"Compliant" if value else "Non-Compliant"}</span></p>
                        </div>
                    """)
                elif isinstance(value, list) and value:
                    html.append(f"""
                        <div class="info-card">
                            <h5>{field_label}</h5>
                            <ul class="simple-list">
                                {"".join([f"<li>{_esc(item)}</li>" for item in value[:10]])}
                                {f'<li class="more-items">... and {len(value) - 10} more</li>' if len(value) > 10 else ""}
                            </ul>
                        </div>
                    """)
                elif isinstance(value, dict) and value:
                    html.append(f"""
                        <div class="info-card">
                            <h5>{field_label}</h5>
                            {"".join([f"<p><strong>{_esc(k)}:</strong> {_esc(v)}</p>" for k, v in list(value.items())[:5]])}
                            {f'<p class="more-items">... and {len(value) - 5} more</p>' if len(value) > 5 else ""}
                        </div>
                    """)
                elif isinstance(value, (str, int, float)):
                    html.append(f"""
                        <div class="info-card">
                            <h5>{field_label}</h5>
                            <p>{_esc(value)}</p>
                        </div>
                    """)

    html.append("</div></div>")  # Close card-grid and gradient-container

    return "".join(html)


def _build_software_components_section(components: list) -> str:
    """Build software components section from SBOM data."""
    if not components or len(components) == 0:
        return ""

    html = []
    html.append('<div class="software-components-section">')

    html.append(f'<p class="data-summary">📊 {len(components)} components discovered</p>')
    html.append(
        '<div style="margin-top: 12px;"><table class="data-table" style="width: 100%; border-collapse: collapse;">'
    )
    html.append("<thead><tr>")
    html.append(
        '<th style="text-align: left; padding: 8px; background: #f0f0f0; border: 1px solid #ddd;">Component</th>'
    )
    html.append(
        '<th style="text-align: left; padding: 8px; background: #f0f0f0; border: 1px solid #ddd;">Version</th>'
    )
    html.append(
        '<th style="text-align: left; padding: 8px; background: #f0f0f0; border: 1px solid #ddd;">Type</th>'
    )
    html.append(
        '<th style="text-align: left; padding: 8px; background: #f0f0f0; border: 1px solid #ddd;">Package URL</th>'
    )
    html.append("</tr></thead><tbody>")

    for comp in components:
        name = comp.get("name", "Unknown")
        version = comp.get("version", "N/A")
        comp_type = comp.get("type", "N/A")
        purl = comp.get("purl", "")

        # Format type badge
        type_colors = {
            "library": "#0969da",
            "framework": "#8250df",
            "application": "#1a7f37",
            "operating-system": "#bf3989",
            "firmware": "#d1242f",
        }
        type_color = type_colors.get(comp_type, "#666")
        type_badge = f'<span style="background: {type_color}; color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.85em;">{_esc(comp_type)}</span>'

        # Truncate long PURLs (handle None values)
        if purl and len(purl) > 60:
            purl_display = _esc(purl[:57] + "...")
        elif purl:
            purl_display = _esc(purl)
        else:
            purl_display = '<em style="color: #999;">N/A</em>'

        html.append("<tr>")
        html.append(
            f'<td style="padding: 8px; border: 1px solid #ddd;"><strong>{_esc(name)}</strong></td>'
        )
        html.append(
            f'<td style="padding: 8px; border: 1px solid #ddd;"><code style="background: #f6f8fa; padding: 2px 6px; border-radius: 3px;">{_esc(version)}</code></td>'
        )
        html.append(f'<td style="padding: 8px; border: 1px solid #ddd;">{type_badge}</td>')
        html.append(
            f'<td style="padding: 8px; border: 1px solid #ddd; font-size: 0.9em; color: #666;"><code style="word-break: break-all;">{purl_display}</code></td>'
        )
        html.append("</tr>")

    html.append("</tbody></table></div>")
    html.append("</div>")  # Close software-components-section

    return "".join(html)


def _get_compliance_class(percentage: float) -> str:
    """Get CSS class based on compliance percentage."""
    if percentage >= 90:
        return "compliant"
    elif percentage >= 70:
        return "partial"
    else:
        return "non-compliant"


def _build_bom_breakdown_wrapper(
    bom_dir: Path | None,
    product_bom_prefix: str | None,
    bom_documents: Mapping[str, dict[str, Any]] | None = None,
) -> str:
    """Wrapper to call BOM breakdown builder with error handling.

    Loaded documents take precedence over the file-name convention. Returns an
    empty string when the caller supplied neither.
    """
    try:
        if bom_documents:
            from techfacts.reporting.bom_breakdown import build_bom_breakdown_from_documents

            return build_bom_breakdown_from_documents(bom_documents)
        if bom_dir and product_bom_prefix:
            from techfacts.reporting.bom_breakdown import _build_bom_breakdown_section

            return _build_bom_breakdown_section(bom_dir, product_bom_prefix)
        return ""
    except Exception as e:
        # Logged, not printed: a CLI prints techfacts log records without control characters
        logger.warning("Could not build the BOM breakdown section: %s", e)
        return ""


def _get_nutrition_label_css() -> str:
    """Return Nutrition Facts style CSS for the label."""
    return """
        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            font-family: 'Helvetica Neue', Helvetica, Arial, sans-serif;
            background: #f5f5f5;
            padding: 20px;
            display: flex;
            justify-content: center;
            align-items: flex-start;
        }

        /* Nutrition Label Container - Classic black border */
        .nutrition-label {
            width: 800px;
            background: white;
            border: 2px solid black;
            padding: 0;
            font-size: 14px;
            box-shadow: 0 4px 8px rgba(0,0,0,0.1);
        }

        /* Header Section */
        .label-header {
            padding: 10px 15px 5px;
        }

        .label-header h1 {
            font-size: 48px;
            font-weight: 900;
            margin: 0;
            letter-spacing: -1px;
        }

        .serving-info {
            margin-top: 5px;
        }

        .product-name {
            font-size: 20px;
            font-weight: 700;
            margin: 3px 0;
        }

        .description {
            font-size: 12px;
            color: #666;
            margin: 5px 0;
            line-height: 1.4;
        }

        .version {
            font-size: 14px;
            color: #555;
            margin: 2px 0;
        }

        /* Parameter and compliance styling */
        .param-name {
            font-family: 'Courier New', monospace;
            font-weight: 600;
        }

        .param-value {
            font-family: 'Courier New', monospace;
            color: #555;
        }

        .compliance-badge {
            background: #e9ecef;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 11px;
            font-weight: 600;
            margin-left: 8px;
        }

        .compliant {
            color: #28a745;
            font-weight: 700;
        }

        .non-compliant {
            color: #dc3545;
            font-weight: 700;
        }

        /* Divider Lines - Like Nutrition Facts */
        .thick-line {
            height: 10px;
            background: black;
            margin: 5px 0;
        }

        .medium-line {
            height: 5px;
            background: black;
            margin: 3px 0;
        }

        .thin-line {
            height: 1px;
            background: black;
            margin: 3px 0;
        }

        /* Compliance Stat (like "Calories") */
        .compliance-stat {
            padding: 8px 15px;
            display: flex;
            justify-content: space-between;
            align-items: baseline;
        }

        .stat-label {
            font-size: 16px;
            font-weight: 700;
        }

        .stat-value {
            font-size: 36px;
            font-weight: 900;
        }

        .stat-value.compliant { color: #28a745; }
        .stat-value.partial { color: #fd7e14; }
        .stat-value.non-compliant { color: #dc3545; }

        /* Framework Section */
        .framework-section {
            padding: 5px 15px;
        }

        .section-title {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .nutrient-row {
            padding: 4px 0;
            display: flex;
            justify-content: space-between;
            border-top: 1px solid #ddd;
        }

        .nutrient-name {
            font-size: 13px;
            font-weight: 600;
        }

        .nutrient-value {
            font-size: 13px;
            font-weight: 700;
        }

        .nutrient-value.compliant { color: #28a745; }
        .nutrient-value.partial { color: #fd7e14; }
        .nutrient-value.non-compliant { color: #dc3545; }

        .nutrient-detail {
            font-size: 11px;
            font-weight: 400;
            color: #666;
        }

        /* Findings Section */
        .findings-section {
            padding: 10px 15px;
            max-height: 600px;
            overflow-y: auto;
        }

        .finding {
            padding: 8px;
            margin: 5px 0;
            border-left: 4px solid #ddd;
            background: #f9f9f9;
            font-size: 12px;
        }

        .finding.fail {
            border-left-color: #dc3545;
            background: #fff5f5;
        }

        .finding.manual {
            border-left-color: #fd7e14;
            background: #fff8f0;
        }

        .finding.disclosed {
            border-left-color: #e6a817;
            background: #fffbeb;
        }

        .finding.pass {
            border-left-color: #28a745;
            background: #f0fff4;
        }

        .finding-header {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-bottom: 4px;
        }

        .finding-icon {
            font-size: 16px;
            font-weight: bold;
        }

        .finding.fail .finding-icon { color: #dc3545; }
        .finding.manual .finding-icon { color: #fd7e14; }
        .finding.disclosed .finding-icon { color: #e6a817; }
        .finding.pass .finding-icon { color: #28a745; }

        .disclosed-tag {
            font-size: 10px;
            font-weight: 600;
            color: #e6a817;
            border: 1px solid #e6a817;
            border-radius: 3px;
            padding: 1px 5px;
            margin-left: auto;
        }

        .finding-id {
            font-weight: 700;
            font-size: 11px;
            font-family: 'Courier New', monospace;
        }

        .finding-baseline {
            font-size: 10px;
            color: #666;
            font-weight: 500;
        }

        .finding-message {
            margin: 4px 0 4px 24px;
            line-height: 1.4;
            color: #333;
        }

        .finding-details {
            margin: 4px 0 0 24px;
            padding-left: 16px;
            font-size: 11px;
            color: #555;
        }

        .finding-details li {
            margin: 2px 0;
        }

        .no-findings {
            color: #999;
            font-style: italic;
            padding: 10px 0;
        }

        /* Ingredients Section */
        .ingredients-section {
            padding: 10px 15px;
        }

        .ingredients-section p {
            margin: 6px 0;
            line-height: 1.5;
            font-size: 12px;
        }

        .ingredients-section strong {
            font-weight: 700;
        }

        /* Collapsible sub-section cards inside Ingredients */
        .ingredient-card > summary {
            list-style: none;
            cursor: pointer;
            user-select: none;
        }

        .ingredient-card > summary::-webkit-details-marker {
            display: none;
        }

        .ingredient-card[open] > summary .expand-arrow {
            transform: rotate(90deg);
        }

        .ingredient-list {
            list-style: disc;
            padding-left: 20px;
            margin: 8px 0;
            font-size: 11px;
            line-height: 1.6;
        }

        .ingredient-list li {
            margin: 2px 0;
            color: #333;
        }

        .version-tag {
            color: #666;
            font-size: 10px;
            font-family: 'Courier New', monospace;
            background: #f0f0f0;
            padding: 1px 4px;
            border-radius: 3px;
        }

        .lifecycle-section {
            margin: 10px 0;
            padding: 10px;
            background: #fafafa;
            border-radius: 4px;
        }

        .no-ingredients {
            color: #999;
            font-style: italic;
        }

        /* Footer */
        .label-footer {
            padding: 10px 15px;
            font-size: 11px;
            color: #666;
            background: #f9f9f9;
        }

        .label-footer p {
            margin: 3px 0;
        }

        .signature {
            margin-top: 6px;
            font-weight: 700;
            color: #333;
        }

        /* Tier 3 & 4 Sections */
        .tier-section {
            margin: 10px 0;
            padding: 0;
        }

        .tier-header {
            padding: 10px 15px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        }

        .tier-badge {
            display: inline-block;
            color: white;
            font-weight: 700;
            font-size: 14px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .tier3-badge {
            background: none;
        }

        .tier4-badge {
            background: none;
        }

        .tier3 .tier-header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        }

        .tier4 .tier-header {
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
        }

        .tier3-subsection, .tier4-subsection {
            padding: 15px;
            margin: 10px 0;
            background: #fafafa;
            border-left: 4px solid #667eea;
        }

        .tier4-subsection {
            border-left-color: #f5576c;
        }

        .subsection-title {
            font-size: 16px;
            font-weight: 700;
            margin: 0 0 10px 0;
            color: #333;
        }

        /* IDS Signatures */
        .ids-signature {
            background: white;
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 12px;
            margin: 10px 0;
        }

        .sig-header {
            display: flex;
            gap: 10px;
            align-items: center;
            margin-bottom: 8px;
        }

        .sig-type {
            background: #667eea;
            color: white;
            padding: 3px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
        }

        .sig-id {
            font-family: 'Courier New', monospace;
            font-size: 11px;
            font-weight: 600;
            color: #666;
        }

        .sig-description {
            font-size: 13px;
            margin: 8px 0;
            line-height: 1.5;
        }

        .sig-details {
            margin-top: 10px;
        }

        .sig-details summary {
            cursor: pointer;
            font-size: 12px;
            color: #667eea;
            font-weight: 600;
        }

        .sig-code {
            background: #f5f5f5;
            padding: 10px;
            border-radius: 4px;
            font-size: 11px;
            font-family: 'Courier New', monospace;
            overflow-x: auto;
            margin: 8px 0;
            border: 1px solid #e0e0e0;
        }

        .sig-tuning, .sig-fp {
            font-size: 11px;
            color: #666;
            margin: 4px 0;
        }

        /* SIEM Rules */
        .siem-rule {
            background: white;
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 12px;
            margin: 10px 0;
        }

        .rule-header {
            display: flex;
            gap: 10px;
            align-items: center;
            margin-bottom: 8px;
            flex-wrap: wrap;
        }

        .siem-platform {
            background: #764ba2;
            color: white;
            padding: 3px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
        }

        .rule-name {
            font-weight: 700;
            font-size: 13px;
        }

        .rule-description {
            font-size: 13px;
            margin: 8px 0;
            line-height: 1.5;
        }

        .rule-details {
            margin-top: 10px;
        }

        .rule-details summary {
            cursor: pointer;
            font-size: 12px;
            color: #764ba2;
            font-weight: 600;
        }

        .rule-query {
            background: #f5f5f5;
            padding: 10px;
            border-radius: 4px;
            font-size: 11px;
            font-family: 'Courier New', monospace;
            overflow-x: auto;
            margin: 8px 0;
            border: 1px solid #e0e0e0;
        }

        .response-actions {
            list-style: disc;
            padding-left: 20px;
            font-size: 11px;
        }

        /* Severity Badges */
        .severity-badge {
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 10px;
            font-weight: 700;
            text-transform: uppercase;
            color: white;
        }

        .severity-badge.critical { background: #d32f2f; }
        .severity-badge.high { background: #f57c00; }
        .severity-badge.medium { background: #fbc02d; color: #333; }
        .severity-badge.low { background: #7cb342; }
        .severity-badge.info { background: #1976d2; }

        /* Vulnerability Context */
        .vuln-card {
            background: white;
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 12px;
        }

        .vuln-header {
            display: flex;
            gap: 10px;
            align-items: center;
            margin-bottom: 10px;
            flex-wrap: wrap;
        }

        .cve-list {
            font-family: 'Courier New', monospace;
            font-weight: 700;
            font-size: 13px;
            color: #d32f2f;
        }

        .cvss-badge {
            background: #f57c00;
            color: white;
            padding: 3px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }

        .exploit-badge {
            padding: 3px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            background: #fff3cd;
            color: #856404;
        }

        .vuln-body p {
            margin: 6px 0;
            font-size: 12px;
        }

        .exploitability {
            font-weight: 700;
            text-transform: uppercase;
        }

        .exploitability.critical { color: #d32f2f; }
        .exploitability.high { color: #f57c00; }
        .exploitability.medium { color: #fbc02d; }
        .exploitability.low { color: #7cb342; }
        .exploitability.none { color: #1976d2; }

        .mitigation-status {
            font-weight: 700;
            text-transform: uppercase;
        }

        .mitigation-status.patched { color: #7cb342; }
        .mitigation-status.mitigated { color: #1976d2; }
        .mitigation-status.accepted { color: #fbc02d; }
        .mitigation-status.investigating { color: #f57c00; }

        .mitigation-details, .exploit-details {
            background: #f9f9f9;
            padding: 8px;
            border-radius: 4px;
            font-size: 11px;
            margin: 8px 0;
        }

        /* Kubernetes Policies */
        .k8s-policy {
            margin: 10px 0;
        }

        .k8s-policy summary {
            cursor: pointer;
            font-size: 13px;
            font-weight: 600;
            color: #667eea;
            padding: 8px;
            background: white;
            border: 1px solid #ddd;
            border-radius: 4px;
        }

        .k8s-yaml, .k8s-json {
            background: #f5f5f5;
            padding: 10px;
            border-radius: 4px;
            font-size: 11px;
            font-family: 'Courier New', monospace;
            overflow-x: auto;
            margin: 8px 0;
            border: 1px solid #e0e0e0;
            white-space: pre-wrap;
        }

        /* Attack Surface Metrics */
        .attack-surface-card {
            background: white;
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 12px;
        }

        .metrics-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin: 15px 0;
        }

        .metric {
            text-align: center;
            padding: 12px;
            background: #f9f9f9;
            border-radius: 6px;
        }

        .metric-label {
            display: block;
            font-size: 11px;
            color: #666;
            margin-bottom: 6px;
            font-weight: 600;
        }

        .metric-value {
            display: block;
            font-size: 24px;
            font-weight: 700;
            color: #333;
        }

        .metric-value.critical { color: #d32f2f; }
        .metric-value.safe { color: #7cb342; }
        .metric-value.high { color: #f57c00; }
        .metric-value.medium { color: #fbc02d; }
        .metric-value.low { color: #7cb342; }

        .auth-methods, .high-risk {
            margin-top: 15px;
            font-size: 12px;
        }

        .auth-methods ul, .high-risk ul {
            list-style: disc;
            padding-left: 20px;
            margin: 8px 0;
        }

        /* Tier 4 Specific Styles */
        .network-seg-card, .site-config-card {
            background: white;
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 12px;
        }

        .vlan-list, .zone-list {
            list-style: none;
            padding: 0;
            margin: 8px 0;
        }

        .vlan-list li, .zone-list li {
            padding: 4px 0;
            font-size: 12px;
        }

        .vlan-tag, .zone-tag {
            background: #e3f2fd;
            color: #1976d2;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
            font-family: 'Courier New', monospace;
        }

        .dmz-badge {
            background: #fff3cd;
            color: #856404;
            padding: 3px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }

        .topology-link, .runbook-link {
            color: #667eea;
            text-decoration: none;
            font-weight: 600;
            font-size: 12px;
        }

        .topology-link:hover, .runbook-link:hover {
            text-decoration: underline;
        }

        /* SOC Runbooks */
        .runbook {
            background: white;
            border: 1px solid #ddd;
            border-radius: 6px;
            margin: 10px 0;
        }

        .runbook summary {
            cursor: pointer;
            padding: 10px;
            display: flex;
            gap: 10px;
            align-items: center;
            flex-wrap: wrap;
            font-weight: 600;
        }

        .runbook-trigger {
            font-family: 'Courier New', monospace;
            font-size: 11px;
            background: #e3f2fd;
            color: #1976d2;
            padding: 3px 8px;
            border-radius: 4px;
        }

        .runbook-name {
            font-size: 13px;
            flex: 1;
        }

        .runbook-body {
            padding: 10px;
            border-top: 1px solid #eee;
            font-size: 12px;
        }

        .runbook-body p {
            margin: 8px 0;
        }

        .detection-query {
            background: #f5f5f5;
            padding: 10px;
            border-radius: 4px;
            font-size: 11px;
            font-family: 'Courier New', monospace;
            overflow-x: auto;
            margin: 8px 0;
            border: 1px solid #e0e0e0;
        }

        .response-steps {
            list-style: decimal;
            padding-left: 20px;
            margin: 8px 0;
        }

        .response-steps li {
            margin: 6px 0;
            line-height: 1.5;
        }

        /* Site Configuration */
        .site-id {
            font-family: 'Courier New', monospace;
            font-weight: 700;
            background: #f5f5f5;
            padding: 2px 6px;
            border-radius: 4px;
        }

        .env-badge {
            background: #e8f5e9;
            color: #2e7d32;
            padding: 3px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
        }

        .compliance-tag {
            display: inline-block;
            background: #fff3cd;
            color: #856404;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
            margin: 2px 4px;
        }

        .no-data {
            color: #999;
            font-style: italic;
            padding: 10px 0;
            font-size: 12px;
        }

        /* P0-1: Certificate Expiration Warnings */
        .cert-critical {
            color: #dc3545;
            font-weight: 700;
            background: #fff5f5;
            padding: 2px 6px;
            border-radius: 4px;
        }

        .cert-warning {
            color: #fd7e14;
            font-weight: 700;
            background: #fff8f0;
            padding: 2px 6px;
            border-radius: 4px;
        }

        .cert-valid {
            color: #28a745;
            font-weight: 600;
        }

        /* P0-2 & P1-4: Enhanced Vulnerability Display */
        .vuln-card {
            background: #f9f9f9;
            border-left: 4px solid #dc3545;
            padding: 8px 12px;
            margin: 8px 0;
            font-size: 12px;
        }

        .cve-link {
            color: #0066cc;
            text-decoration: none;
            font-weight: 600;
            font-family: 'Courier New', monospace;
        }

        .cve-link:hover {
            text-decoration: underline;
        }

        .cvss-critical {
            background: #dc3545;
            color: white;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 700;
        }

        .cvss-high {
            background: #fd7e14;
            color: white;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 700;
        }

        .cvss-medium {
            background: #ffc107;
            color: #333;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 700;
        }

        .cvss-low {
            background: #28a745;
            color: white;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 600;
        }

        .cvss-vector {
            font-family: 'Courier New', monospace;
            background: #e9ecef;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 0.85em;
            display: inline-block;
            margin-top: 2px;
        }

        .cwe-badge {
            background: #fff3cd;
            color: #856404;
            padding: 2px 6px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 600;
            text-decoration: none;
            display: inline-block;
        }

        .cwe-badge:hover {
            background: #ffc107;
            color: #333;
        }

        /* P0-3: VCS Links */
        .vcs-link {
            color: #0066cc;
            text-decoration: none;
            font-size: 0.85em;
            margin-left: 8px;
        }

        .vcs-link:hover {
            text-decoration: underline;
        }

        /* Executive Summary & Security Critical Sections */
        .executive-summary, .security-critical {
            padding: 15px;
            background: #f8f9fa;
            border-left: 4px solid #007bff;
            margin: 0;
        }

        .security-critical {
            border-left-color: #dc3545;
            background: #fff5f5;
        }

        .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 0 0 12px 0;
            color: #333;
        }

        .exec-summary-item, .security-critical-item {
            padding: 8px 0;
            border-bottom: 1px solid #e9ecef;
            font-size: 13px;
        }

        .exec-summary-item:last-child, .security-critical-item:last-child {
            border-bottom: none;
        }

        .exec-summary-item .label, .critical-label {
            font-weight: 700;
            color: #555;
            min-width: 140px;
            display: inline-block;
        }

        .status-pass {
            color: #28a745;
            font-weight: 700;
        }

        .status-warning {
            color: #fd7e14;
            font-weight: 700;
        }

        .status-fail {
            color: #dc3545;
            font-weight: 700;
        }

        .cert-badge {
            display: inline-block;
            background: #007bff;
            color: white;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            margin: 2px;
        }

        /* Enhanced severity and CVSS badges */
        .severity-critical, .severity-high {
            background: #dc3545;
            color: white;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 700;
            text-transform: uppercase;
            margin-left: 4px;
        }

        .severity-medium {
            background: #fd7e14;
            color: white;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 700;
            text-transform: uppercase;
            margin-left: 4px;
        }

        .severity-low {
            background: #ffc107;
            color: #333;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 700;
            text-transform: uppercase;
            margin-left: 4px;
        }

        .cvss-score {
            background: #e9ecef;
            padding: 2px 6px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 600;
            font-family: 'Courier New', monospace;
            margin-left: 4px;
        }

        .vuln-item {
            line-height: 2;
            margin: 8px 0;
        }

        /* Executive Summary & Security Critical - Enhanced Styles */
        .section-description {
            font-size: 12px;
            color: #666;
            margin: -8px 0 10px 0;
            font-style: italic;
        }

        .baseline-badge {
            display: inline-block;
            background: #667eea;
            color: white;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 10px;
            font-weight: 700;
            margin: 2px;
            text-transform: uppercase;
        }

        .exec-summary-warning {
            background: #fff8f0;
            border-left: 3px solid #fd7e14;
            padding: 8px 12px;
            margin: 4px 0;
        }

        .security-critical-warning {
            background: #fff5f5;
            border: 2px solid #dc3545;
            padding: 10px;
            border-radius: 4px;
            margin: 8px 0;
            font-weight: 700;
        }

        /* Vendor Governance Section */
        .vendor-governance {
            margin-bottom: 15px;
            padding: 10px;
            background: #f8f9fa;
            border-radius: 4px;
        }
        .gov-item {
            margin-bottom: 8px;
            padding: 6px;
            background: white;
            border-left: 3px solid #6c757d;
            border-radius: 3px;
        }
        .gov-label {
            font-weight: 600;
            color: #495057;
            margin-right: 8px;
        }

        /* Infrastructure Requirements Section */
        .infrastructure-requirements {
            margin-bottom: 15px;
            padding: 10px;
            background: #f0f8ff;
            border-radius: 4px;
            border: 1px solid #90caf9;
        }
        .infra-item {
            margin-bottom: 8px;
            padding: 6px;
            background: white;
            border-left: 3px solid #0066cc;
            border-radius: 3px;
        }
        .infra-label {
            font-weight: 600;
            color: #004085;
            margin-right: 8px;
        }

        /* Link styles for internal navigation */
        a {
            color: #007bff;
            text-decoration: none;
        }

        a:hover {
            text-decoration: underline;
            color: #0056b3;
        }


        .vulnerability-drilldown {
            padding: 10px 15px;
            border-top: 5px solid black;
            margin: 0;
        }

        .vulnerability-drilldown .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .vulnerability-drilldown .section-description {
            font-size: 12px;
            color: #666;
            margin: 3px 0 10px 0;
        }

        /* CVE Card Styling */
        .cve-card {
            background: white;
            border: 1px solid #ddd;
            padding: 12px;
            margin: 8px 0;
        }

        .cve-card:hover {
            box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        }

        .severity-critical-card {
            border-left: 6px solid #dc3545;
        }

        .severity-high-card {
            border-left: 6px solid #fd7e14;
        }

        .severity-medium-card {
            border-left: 6px solid #ffc107;
        }

        .severity-low-card {
            border-left: 6px solid #28a745;
        }

        /* CVE Card Header */
        .cve-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 12px;
            padding-bottom: 8px;
            border-bottom: 2px solid #e9ecef;
        }

        .cve-id {
            font-size: 18px;
            font-weight: 700;
            color: #007bff;
            text-decoration: none;
            font-family: 'Courier New', monospace;
        }

        .cve-id:hover {
            text-decoration: underline;
        }

        /* Severity Badge */
        .severity-badge {
            display: inline-block;
            padding: 6px 12px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .severity-badge.severity-critical {
            background: #dc3545;
            color: white;
        }

        .severity-badge.severity-high {
            background: #fd7e14;
            color: white;
        }

        .severity-badge.severity-medium {
            background: #ffc107;
            color: #333;
        }

        .severity-badge.severity-low {
            background: #28a745;
            color: white;
        }

        /* CVSS Vector */
        .cvss-vector {
            background: #f8f9fa;
            padding: 8px 12px;
            border-radius: 4px;
            margin-bottom: 12px;
            border-left: 3px solid #6c757d;
        }

        .cvss-vector code {
            font-family: 'Courier New', monospace;
            font-size: 11px;
            color: #495057;
            word-break: break-all;
        }

        /* CVE Section (Threat, Remediation, Fixed In) */
        .cve-section {
            margin: 12px 0;
            line-height: 1.6;
        }

        .cve-section strong {
            display: block;
            color: #495057;
            font-weight: 700;
            margin-bottom: 4px;
            font-size: 13px;
        }

        .cve-description {
            color: #333;
            font-size: 13px;
            line-height: 1.6;
            margin: 4px 0;
            padding-left: 20px;
        }

        /* Reference Links */
        .cve-references {
            margin-top: 12px;
            padding-top: 12px;
            border-top: 1px solid #e9ecef;
            font-size: 12px;
        }

        .cve-references strong {
            display: inline;
            color: #6c757d;
            font-weight: 600;
            margin-right: 8px;
        }

        .ref-link {
            display: inline-block;
            padding: 4px 10px;
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
            color: #007bff;
            text-decoration: none;
            margin: 2px;
            transition: background 0.2s ease;
        }

        .ref-link:hover {
            background: #e9ecef;
            text-decoration: none;
        }


        .certificate-table {
            padding: 10px 15px;
            border-top: 5px solid black;
            margin: 0;
        }

        .certificate-table .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .certificate-table .section-description {
            font-size: 12px;
            color: #666;
            margin: 3px 0 10px 0;
        }

        /* Certificate Table */
        .cert-table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            border: 1px solid black;
        }

        .cert-table thead {
            background: black;
            color: white;
        }

        .cert-table th {
            padding: 12px 10px;
            text-align: left;
            font-weight: 700;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .cert-table tbody tr {
            border-bottom: 1px solid #e9ecef;
            transition: background 0.2s ease;
        }

        .cert-table tbody tr:hover {
            background: #f8f9fa;
        }

        .cert-table td {
            padding: 10px;
            font-size: 13px;
        }

        /* Certificate Status Colors */
        .cert-table tr.cert-expired {
            background: #f8d7da !important;
            border-left: 6px solid #721c24;
        }

        .cert-table tr.cert-critical {
            background: #fff5f5 !important;
            border-left: 6px solid #dc3545;
        }

        .cert-table tr.cert-warning {
            background: #fff8f0 !important;
            border-left: 6px solid #fd7e14;
        }

        .cert-table tr.cert-ok {
            border-left: 6px solid #28a745;
        }

        /* Certificate Table Cells */
        .cert-status {
            text-align: center;
            font-size: 18px;
            width: 50px;
        }

        .cert-subject {
            font-weight: 600;
            color: #333;
            font-family: 'Courier New', monospace;
            font-size: 12px;
        }

        .cert-issuer {
            color: #6c757d;
            font-size: 12px;
        }

        .cert-date {
            font-family: 'Courier New', monospace;
            font-size: 11px;
            color: #495057;
        }

        .cert-expiry {
            font-weight: 700;
        }

        .cert-key {
            text-align: center;
        }

        .key-badge {
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            font-family: 'Courier New', monospace;
        }

        .key-weak {
            background: #dc3545;
            color: white;
        }

        .key-ok {
            background: #ffc107;
            color: #333;
        }

        .key-strong {
            background: #28a745;
            color: white;
        }

        .cert-days {
            text-align: right;
            font-weight: 700;
            font-family: 'Courier New', monospace;
            font-size: 12px;
        }

        /* Certificate Summary */
        .cert-summary {
            margin-top: 12px;
            padding: 12px;
            background: white;
            border-radius: 6px;
            display: flex;
            gap: 12px;
            justify-content: space-around;
        }

        .cert-summary-item {
            padding: 8px 16px;
            border-radius: 6px;
            font-size: 13px;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 6px;
        }

        .cert-summary-critical {
            background: #f8d7da;
            color: #721c24;
            border: 2px solid #dc3545;
        }

        .cert-summary-warning {
            background: #fff8f0;
            color: #856404;
            border: 2px solid #fd7e14;
        }

        .cert-summary-ok {
            background: #d4edda;
            color: #155724;
            border: 2px solid #28a745;
        }

        /* Hardware Inventory Section (Phase 3 Enhancement) */
        .hardware-inventory {
            padding: 10px 15px;
            border-top: 5px solid black;
            margin: 0;
        }

        .hardware-inventory .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .hardware-inventory .section-description {
            font-size: 12px;
            color: #666;
            margin: 3px 0 10px 0;
        }

        /* Hardware Table */
        .hardware-table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            border-radius: 6px;
            overflow: hidden;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .hardware-table thead {
            background: linear-gradient(135deg, #fd7e14 0%, #d9480f 100%);
            color: white;
        }

        .hardware-table th {
            padding: 12px 10px;
            text-align: left;
            font-weight: 700;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .hardware-table tbody tr {
            border-bottom: 1px solid #e9ecef;
            transition: background 0.2s ease;
        }

        .hardware-table tbody tr:hover {
            background: #fff8f0;
        }

        .hardware-table td {
            padding: 10px;
            font-size: 13px;
            vertical-align: top;
        }

        /* Hardware Table Cells */
        .hw-part {
            width: 180px;
        }

        .part-number {
            font-family: 'Courier New', monospace;
            font-size: 11px;
            font-weight: 700;
            color: #d9480f;
            background: #fff5f0;
            padding: 4px 8px;
            border-radius: 4px;
            border: 1px solid #fd7e14;
            display: inline-block;
        }

        .hw-name {
            font-weight: 600;
            color: #333;
        }

        .hw-supplier {
            color: #6c757d;
            font-size: 12px;
        }

        .hw-version {
            font-family: 'Courier New', monospace;
            font-size: 11px;
            color: #495057;
        }

        .hw-specs {
            font-size: 11px;
            line-height: 1.6;
        }

        .spec-item {
            display: block;
            margin: 2px 0;
            color: #555;
        }

        .spec-item strong {
            color: #333;
            font-weight: 600;
        }

        .spec-none {
            color: #999;
            font-style: italic;
        }

        /* Hardware Summary */
        .hw-summary {
            margin-top: 12px;
            padding: 12px;
            background: white;
            border-radius: 6px;
            display: flex;
            gap: 24px;
            justify-content: center;
        }

        .hw-summary-item {
            font-size: 14px;
            color: #6c757d;
        }

        .hw-summary-item strong {
            color: #333;
            font-weight: 700;
            font-size: 16px;
        }

        /* Supply Chain Transparency Section (Phase 3 Enhancement) */
        .supply-chain {
            padding: 10px 15px;
            border-top: 5px solid black;
            margin: 0;
        }

        .supply-chain .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .supply-chain .section-description {
            font-size: 12px;
            color: #666;
            margin: 3px 0 10px 0;
        }

        .subsection-header {
            font-size: 14px;
            font-weight: 700;
            margin: 12px 0 6px 0;
        }

        /* Supply Chain Table */
        .supply-table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            border-radius: 6px;
            overflow: hidden;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            margin-bottom: 16px;
        }

        .supply-table thead {
            background: linear-gradient(135deg, #28a745 0%, #218838 100%);
            color: white;
        }

        .supply-table th {
            padding: 12px 10px;
            text-align: left;
            font-weight: 700;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .supply-table tbody tr {
            border-bottom: 1px solid #e9ecef;
            transition: background 0.2s ease;
        }

        .supply-table tbody tr:hover {
            background: #f0fff4;
        }

        .supply-table td {
            padding: 10px;
            font-size: 13px;
        }

        .supply-name {
            font-weight: 600;
            color: #333;
        }

        .supply-component {
            color: #6c757d;
            font-size: 12px;
        }

        .supply-part {
            width: 180px;
        }

        .part-number-small {
            font-family: 'Courier New', monospace;
            font-size: 10px;
            font-weight: 600;
            color: #28a745;
            background: #f0fff4;
            padding: 3px 6px;
            border-radius: 3px;
            border: 1px solid #28a745;
            display: inline-block;
        }

        .supply-location {
            color: #495057;
            font-size: 12px;
        }

        /* Manufacturing Processes */
        .mfg-processes {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 12px;
            margin-bottom: 16px;
        }

        .mfg-process-card {
            background: white;
            border: 2px solid #28a745;
            border-radius: 6px;
            padding: 12px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.05);
        }

        .mfg-process-name {
            font-weight: 700;
            color: #155724;
            font-size: 14px;
            margin-bottom: 6px;
        }

        .mfg-process-desc {
            color: #6c757d;
            font-size: 12px;
            margin-bottom: 6px;
            line-height: 1.4;
        }

        /* Supply Chain Summary */
        .supply-summary {
            margin-top: 12px;
            padding: 12px;
            background: white;
            border-radius: 6px;
            display: flex;
            gap: 24px;
            justify-content: center;
        }

        .supply-summary-item {
            font-size: 14px;
            color: #6c757d;
        }

        .supply-summary-item strong {
            color: #155724;
            font-weight: 700;
            font-size: 16px;
        }

        /* Cloud Service Registry Section (Phase 3 Enhancement) */
        .cloud-services {
            padding: 10px 15px;
            border-top: 5px solid black;
            margin: 0;
        }

        .cloud-services .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .cloud-services .section-description {
            font-size: 12px;
            color: #666;
            margin: 3px 0 10px 0;
        }

        /* Cloud Service Card */
        .cloud-service-card {
            background: white;
            border: 1px solid #ddd;
            border-left: 3px solid black;
            padding: 12px;
            margin: 8px 0;
        }

        .cloud-service-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 12px;
            padding-bottom: 8px;
            border-bottom: 2px solid #e3f2fd;
        }

        .cloud-service-name {
            font-size: 16px;
            font-weight: 700;
            color: #0d47a1;
        }

        .cloud-provider-badge {
            display: inline-block;
            background: #2196f3;
            color: white;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 11px;
            font-weight: 700;
        }

        /* Authentication Status */
        .cloud-auth {
            padding: 8px 12px;
            border-radius: 4px;
            font-size: 13px;
            font-weight: 600;
            margin-bottom: 12px;
        }

        .auth-required {
            background: #d4edda;
            color: #155724;
            border-left: 4px solid #28a745;
        }

        .auth-optional {
            background: #fff3cd;
            color: #856404;
            border-left: 4px solid #ffc107;
        }

        /* Endpoints */
        .cloud-endpoints {
            margin: 12px 0;
            padding: 12px;
            background: #f8f9fa;
            border-radius: 4px;
        }

        .cloud-endpoints strong {
            display: block;
            color: #495057;
            font-weight: 700;
            margin-bottom: 8px;
            font-size: 13px;
        }

        .endpoint-list {
            list-style: none;
            padding: 0;
            margin: 0;
        }

        .endpoint-list li {
            margin: 4px 0;
        }

        .endpoint-url {
            font-family: 'Courier New', monospace;
            font-size: 11px;
            color: #0d47a1;
            background: #e3f2fd;
            padding: 4px 8px;
            border-radius: 3px;
            border: 1px solid #2196f3;
            display: inline-block;
            word-break: break-all;
        }

        /* Data Types */
        .cloud-data-types {
            margin: 12px 0;
        }

        .cloud-data-types strong {
            color: #495057;
            font-weight: 600;
            font-size: 13px;
        }

        .data-type-badge {
            display: inline-block;
            background: #fff3cd;
            color: #856404;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 600;
            margin: 2px;
            border: 1px solid #ffc107;
        }

        /* Cloud Service Summary */
        .cloud-summary {
            margin-top: 12px;
            padding: 12px;
            background: white;
            border-radius: 6px;
            display: flex;
            gap: 24px;
            justify-content: center;
        }

        .cloud-summary-item {
            font-size: 14px;
            color: #6c757d;
        }

        .cloud-summary-item strong {
            color: #0d47a1;
            font-weight: 700;
            font-size: 16px;
        }

        /* === Connectivity Section === */

        .connectivity-section {
            padding: 10px 15px;
            border-top: 5px solid black;
        }

        .connectivity-section .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .connectivity-section .section-subtitle {
            font-size: 12px;
            color: #666;
            margin: 3px 0 10px 0;
        }

        .network-rule {
            background: white;
            padding: 8px;
            margin: 6px 0;
            border: 1px solid #ddd;
            border-left: 3px solid black;
        }

        .rule-header {
            display: flex;
            gap: 8px;
            align-items: center;
            margin-bottom: 6px;
        }

        .direction-badge {
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            color: white;
        }

        .direction-badge.green {
            background: #28a745;
        }

        .direction-badge.orange {
            background: #fd7e14;
        }

        .port-badge {
            font-family: 'Courier New', monospace;
            background: #e9ecef;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: 700;
            color: #495057;
            border: 1px solid #ced4da;
        }

        .critical-badge {
            background: #dc3545;
            color: white;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 10px;
            font-weight: 700;
        }

        .network-rule .purpose {
            font-size: 13px;
            margin: 4px 0;
            color: #495057;
        }

        .network-rule .endpoint {
            font-size: 12px;
            color: #6c757d;
        }

        .protocol-card {
            border-left: 3px solid black !important;
        }

        .wireless-card {
            border-left: 3px solid black !important;
        }

        .notes-box {
            background: #fffbf0;
            padding: 8px;
            border-left: 3px solid #f0ad4e;
            border-radius: 4px;
            font-size: 12px;
            margin-top: 8px;
        }

        /* === Compliance Section === */

        .compliance-section {
            padding: 10px 15px;
            border-top: 5px solid black;
        }

        .compliance-section .section-header {
            font-size: 16px;
            font-weight: 700;
            margin: 5px 0;
        }

        .compliance-section .section-subtitle {
            font-size: 12px;
            color: #666;
            margin: 3px 0 10px 0;
        }

        .simple-list {
            list-style: disc;
            padding-left: 20px;
            margin: 0;
        }

        .simple-list li {
            margin: 4px 0;
            font-size: 12px;
            color: #495057;
        }

        .more-items {
            color: #6c757d;
            font-style: italic;
            font-size: 11px;
        }

        /* Generic badge colors */
        .green-badge {
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }

        .red-badge {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }

        .gray-badge {
            background: #e9ecef;
            color: #6c757d;
            border: 1px solid #ced4da;
        }

        /* Enhanced Executive Risk Summary */
        .compliance-gauge {
            background: #e5e7eb;
            border-radius: 8px;
            height: 24px;
            overflow: hidden;
            margin: 8px 0;
        }
        .compliance-gauge-fill {
            height: 100%;
            border-radius: 8px;
            transition: width 0.3s ease;
        }
        .compliance-gauge-fill.green { background: #16a34a; }
        .compliance-gauge-fill.amber { background: #d97706; }
        .compliance-gauge-fill.red { background: #dc2626; }
        .risk-indicator {
            display: flex;
            justify-content: space-between;
            padding: 6px 0;
            border-bottom: 1px solid #e5e7eb;
            font-size: 0.95em;
        }
        .risk-indicator:last-child { border-bottom: none; }
        .risk-indicator .label { font-weight: 600; color: #374151; }
        .risk-indicator .value { color: #111827; }
        .risk-indicator .value.risk-high { color: #dc2626; font-weight: 600; }
        .risk-indicator .value.risk-ok { color: #16a34a; }
        .risk-indicator .value.risk-unknown { color: #b45309; font-weight: 600; }
        .disclosure-list {
            background: #fffbeb;
            border: 1px solid #d97706;
            border-radius: 6px;
            padding: 12px;
            margin: 8px 0;
        }
        .disclosure-list-item {
            padding: 4px 0;
            font-size: 0.9em;
            color: #92400e;
        }
        .eol-green { color: #16a34a; font-weight: 600; }
        .eol-amber { color: #d97706; font-weight: 600; }
        .eol-red { color: #dc2626; font-weight: 700; }
        .code-block {
            background: #1e293b;
            color: #e2e8f0;
            padding: 16px;
            border-radius: 6px;
            font-family: "SF Mono", "Fira Code", "Consolas", monospace;
            font-size: 0.85em;
            overflow-x: auto;
            white-space: pre;
            line-height: 1.5;
        }"""


def _generate_executive_html(
    artifact: TechFactsArtifact,
    component: Component,
    risk_status: str,
    risk_color: str,
    risk_label: str,
    recommendation: str,
    rec_color: str,
    total_passed: int,
    total_failed: int,
    total_manual: int,
    vulnerabilities_list: list[dict[str, Any]],
    control_failures_list: list[dict[str, Any]],
    baseline_results: dict,
    controls_details: list[dict[str, Any]],
) -> str:
    """Generate executive dashboard HTML - one-page board presentation format with expandable controls and detailed risks."""

    product_name = f"{artifact.product_identity.vendor} {artifact.product_identity.product_name}"
    version = artifact.product_identity.version

    # Vulnerability summary
    vuln_html = ""
    if component.security_profiles and component.security_profiles.observability:
        vuln_summary = getattr(
            component.security_profiles.observability, "vulnerability_summary", None
        )
        if vuln_summary:
            total_vulns = getattr(vuln_summary, "total_vulnerabilities", 0)
            critical = getattr(vuln_summary, "critical_count", 0)
            high = getattr(vuln_summary, "high_count", 0)

            if total_vulns > 0:
                vuln_html = f"""
                <div class="metric-card" style="border-left: 4px solid #dc3545;">
                    <div class="metric-value" style="color: #dc3545;">{total_vulns}</div>
                    <div class="metric-label">Known Vulnerabilities</div>
                    <div style="font-size: 0.85rem; color: #6c757d; margin-top: 8px;">
                        {critical} Critical • {high} High
                    </div>
                </div>
                """
            else:
                vuln_html = """
                <div class="metric-card" style="border-left: 4px solid #28a745;">
                    <div class="metric-value" style="color: #28a745;">0</div>
                    <div class="metric-label">Known Vulnerabilities</div>
                    <div style="font-size: 0.85rem; color: #28a745; margin-top: 8px;">✓ None Detected</div>
                </div>
                """

    # Build expandable risks HTML - grouped by type
    risks_html = ""

    # Section 1: Critical/High Vulnerabilities (expandable cards)
    if vulnerabilities_list:
        risks_html += '<div style="margin-bottom: 24px;">'
        risks_html += '<h3 style="font-size: 1.2rem; color: #721c24; margin-bottom: 16px; font-weight: 600;">🛡️ Security Vulnerabilities</h3>'

        for vuln in vulnerabilities_list:
            cve_id = vuln["cve_id"]
            severity = vuln["severity"]
            cvss_score = vuln.get("cvss_score")
            threat = vuln["threat_description"]
            remediation = vuln.get("remediation_guidance")
            cvss_vector = vuln.get("cvss_vector")
            cwes = vuln.get("cwes")
            affected_versions = vuln.get("affected_versions")
            fixed_versions = vuln.get("fixed_versions")

            # Color coding
            if severity == "CRITICAL":
                bg_color = "#fee"
                border_color = "#dc3545"
                text_color = "#721c24"
                badge_color = "#dc3545"
                severity_badge = "🔴 CRITICAL"
            else:  # HIGH
                bg_color = "#fff3cd"
                border_color = "#ffc107"
                text_color = "#856404"
                badge_color = "#ffc107"
                severity_badge = "🟠 HIGH"

            nvd_url = f"https://nvd.nist.gov/vuln/detail/{_esc(cve_id)}"
            cvss_display = f" (CVSS {cvss_score})" if cvss_score else ""

            risks_html += f"""
            <details style="margin-bottom: 12px; border: 1px solid {border_color}; border-radius: 8px; background: white;">
                <summary style="cursor: pointer; padding: 16px; font-weight: 600; font-size: 1.rem; color: {text_color}; list-style: none; user-select: none; background: {bg_color}; border-radius: 8px;">
                    <span style="display: inline-block; margin-right: 8px;">▶</span>
                    {_esc(cve_id)} - {_esc(severity)}{cvss_display}
                    <span style="float: right; background: {badge_color}; color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 600;">
                        {severity_badge}
                    </span>
                </summary>
                <div style="padding: 16px; border-top: 1px solid {border_color};">
                    <div style="margin-bottom: 16px;">
                        <div style="font-weight: 600; color: #212529; margin-bottom: 8px;">📋 Threat Description:</div>
                        <div style="color: #495057; line-height: 1.6; font-size: 0.9rem;">{_esc(threat)}</div>
                    </div>
            """

            if remediation:
                risks_html += f"""
                    <div style="margin-bottom: 16px;">
                        <div style="font-weight: 600; color: #212529; margin-bottom: 8px;">🔧 Remediation Guidance:</div>
                        <div style="color: #495057; line-height: 1.6; font-size: 0.9rem;">{_esc(remediation)}</div>
                    </div>
                """

            if cvss_vector:
                risks_html += f"""
                    <div style="margin-bottom: 12px;">
                        <div style="font-weight: 600; color: #212529; margin-bottom: 4px;">CVSS Vector:</div>
                        <div style="font-family: monospace; font-size: 0.85rem; color: #6c757d; background: #f8f9fa; padding: 8px; border-radius: 4px;">{_esc(cvss_vector)}</div>
                    </div>
                """

            if cwes:
                cwe_list = _esc_join([f"CWE-{cwe}" for cwe in cwes])
                risks_html += f"""
                    <div style="margin-bottom: 12px;">
                        <div style="font-weight: 600; color: #212529; margin-bottom: 4px;">CWE Classifications:</div>
                        <div style="font-size: 0.85rem; color: #495057;">{cwe_list}</div>
                    </div>
                """

            if affected_versions or fixed_versions:
                risks_html += '<div style="margin-bottom: 12px;">'
                if affected_versions:
                    versions_str = _esc_join(affected_versions)
                    risks_html += f'<div style="font-size: 0.85rem; color: #495057;"><strong>Affected:</strong> {versions_str}</div>'
                if fixed_versions:
                    versions_str = _esc_join(fixed_versions)
                    risks_html += f'<div style="font-size: 0.85rem; color: #495057; margin-top: 4px;"><strong>Fixed in:</strong> {versions_str}</div>'
                risks_html += "</div>"

            risks_html += f'''
                    <div style="margin-top: 12px; padding-top: 12px; border-top: 1px solid #e9ecef;">
                        <a href="{nvd_url}" target="_blank" rel="noopener noreferrer" style="color: #007bff; text-decoration: none; font-weight: 600; font-size: 0.9rem;">
                            🔗 View in NVD Database ↗
                        </a>
                    </div>
                </div>
            </details>
            '''

        risks_html += "</div>"

    # Section 2: Failed Controls (expandable cards)
    if control_failures_list:
        risks_html += '<div style="margin-bottom: 24px;">'
        risks_html += '<h3 style="font-size: 1.2rem; color: #856404; margin-bottom: 16px; font-weight: 600;">⚠️ Failed Security Controls</h3>'

        for control in control_failures_list:
            control_id = control["control_id"]
            title = control["title"]
            message = control["message"]
            baseline = control["baseline"]

            risks_html += f"""
            <details style="margin-bottom: 12px; border: 1px solid #ffc107; border-radius: 8px; background: white;">
                <summary style="cursor: pointer; padding: 16px; font-weight: 600; font-size: 1.rem; color: #856404; list-style: none; user-select: none; background: #fff3cd; border-radius: 8px;">
                    <span style="display: inline-block; margin-right: 8px;">▶</span>
                    {_esc(control_id)}: {_esc(title)}
                    <span style="float: right; background: #ffc107; color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 600;">
                        🟠 FAILED
                    </span>
                </summary>
                <div style="padding: 16px; border-top: 1px solid #ffc107;">
                    <div style="margin-bottom: 12px;">
                        <div style="font-weight: 600; color: #212529; margin-bottom: 8px;">📋 Control Failure Details:</div>
                        <div style="color: #495057; line-height: 1.6; font-size: 0.9rem;">{_esc(message)}</div>
                    </div>
                    <div style="margin-top: 12px; padding-top: 12px; border-top: 1px solid #e9ecef; font-size: 0.85rem; color: #6c757d;">
                        <strong>Baseline:</strong> {_esc(baseline)} • <strong>Control:</strong> {_esc(control_id)}
                    </div>
                </div>
            </details>
            """

        risks_html += "</div>"

    # If no risks at all
    if not vulnerabilities_list and not control_failures_list:
        risks_html = '<div style="padding: 20px; text-align: center; color: #28a745;">✓ No critical or high risks identified</div>'

    # Build expandable controls cards HTML
    controls_cards_html = ""
    for baseline_controls in controls_details:
        baseline_id = baseline_controls["baseline_id"]
        passed_controls = baseline_controls["passed"]
        failed_controls = baseline_controls["failed"]
        manual_controls = baseline_controls["manual"]
        _total_baseline_controls = (
            len(passed_controls) + len(failed_controls) + len(manual_controls)
        )

        # Build summary line
        summary_parts = []
        if passed_controls:
            summary_parts.append(
                f'<span style="color: #28a745; font-weight: 600;">{len(passed_controls)} Passed</span>'
            )
        if failed_controls:
            summary_parts.append(
                f'<span style="color: #dc3545; font-weight: 600;">{len(failed_controls)} Failed</span>'
            )
        if manual_controls:
            summary_parts.append(
                f'<span style="color: #ffc107; font-weight: 600;">{len(manual_controls)} Manual Review</span>'
            )

        summary_text = " • ".join(summary_parts)

        # Build detailed controls list
        details_html = ""

        # Failed controls (show first)
        if failed_controls:
            details_html += '<div style="margin-top: 12px;"><div style="font-weight: 600; color: #dc3545; margin-bottom: 8px;">❌ Failed Controls:</div>'
            for ctrl in failed_controls:
                ctrl_id = ctrl["control_id"]
                ctrl_title = ctrl["title"]
                ctrl_msg = ctrl["message"] if ctrl["message"] else "No additional details"
                details_html += f"""
                <div style="padding: 8px; background: #fff5f5; border-left: 3px solid #dc3545; margin-bottom: 6px; font-size: 0.85rem;">
                    <div style="font-weight: 600; color: #dc3545;">{_esc(ctrl_id)}: {_esc(ctrl_title)}</div>
                    <div style="color: #666; margin-top: 4px;">{_esc(ctrl_msg)}</div>
                </div>
                """
            details_html += "</div>"

        # Manual review controls
        if manual_controls:
            details_html += '<div style="margin-top: 12px;"><div style="font-weight: 600; color: #ffc107; margin-bottom: 8px;">⚠️ Requires Manual Review:</div>'
            for ctrl in manual_controls:
                ctrl_id = ctrl["control_id"]
                ctrl_title = ctrl["title"]
                ctrl_msg = ctrl["message"] if ctrl["message"] else "Manual inspection required"
                details_html += f"""
                <div style="padding: 8px; background: #fffbf0; border-left: 3px solid #ffc107; margin-bottom: 6px; font-size: 0.85rem;">
                    <div style="font-weight: 600; color: #856404;">{_esc(ctrl_id)}: {_esc(ctrl_title)}</div>
                    <div style="color: #666; margin-top: 4px;">{_esc(ctrl_msg)}</div>
                </div>
                """
            details_html += "</div>"

        # Passed controls (collapsed by default, just show count)
        if passed_controls:
            details_html += f"""
            <div style="margin-top: 12px;">
                <div style="font-weight: 600; color: #28a745; margin-bottom: 8px;">✓ Passed Controls ({len(passed_controls)}):</div>
                <details style="margin-left: 12px;">
                    <summary style="cursor: pointer; color: #666; font-size: 0.85rem;">Show all passed controls...</summary>
                    <div style="margin-top: 8px;">
            """
            for ctrl in passed_controls:
                ctrl_id = ctrl["control_id"]
                ctrl_title = ctrl["title"]
                details_html += f"""
                <div style="padding: 4px 8px; background: #f0fff4; margin-bottom: 4px; font-size: 0.8rem; color: #666;">
                    ✓ {_esc(ctrl_id)}: {_esc(ctrl_title)}
                </div>
                """
            details_html += "</div></details></div>"

        # Build the card
        controls_cards_html += f"""
        <details style="margin-bottom: 16px; border: 1px solid #e9ecef; border-radius: 8px; background: white;">
            <summary style="cursor: pointer; padding: 16px; font-weight: 600; font-size: 1.05rem; color: #212529; list-style: none; user-select: none;">
                <span style="display: inline-block; margin-right: 8px;">▶</span>
                {_esc(baseline_id)}
                <span style="float: right; font-size: 0.9rem; font-weight: normal;">{summary_text}</span>
            </summary>
            <div style="padding: 0 16px 16px 16px; border-top: 1px solid #e9ecef;">
                {details_html}
            </div>
        </details>
        """

    # Calculate total controls across all baselines
    total_controls = total_passed + total_failed + total_manual

    # Without a VEX the summary must not claim zero known vulnerabilities
    profiles = component.security_profiles
    posture_summary = getattr(
        profiles.observability if profiles else None, "vulnerability_summary", None
    )
    if posture_summary:
        vulnerability_posture = f"""{posture_summary.total_vulnerabilities} known vulnerabilities were identified through industry vulnerability databases (NVD, vendor security advisories).
                Critical and high-severity vulnerabilities are detailed in the "Top Risks" section below."""
    else:
        vulnerability_posture = "The vendor supplied no VEX document, so this report cannot count known vulnerabilities."

    # Build executive narrative
    executive_narrative = f"""
    <div style="background: linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%); padding: 24px; border-radius: 8px; margin-bottom: 40px; border-left: 4px solid {risk_color};">
        <h3 style="margin: 0 0 16px 0; color: #212529; font-size: 1.3rem;">📊 Executive Summary</h3>
        <div style="color: #495057; line-height: 1.7; font-size: 0.95rem;">
            <p style="margin-bottom: 12px;">
                This security assessment evaluated <strong>{_esc(artifact.product_identity.product_name)}</strong> (Version {_esc(version)})
                against <strong>{len(baseline_results)}</strong> industry-standard security baselines. The product was assessed across
                <strong>{total_controls}</strong> automated security controls.
            </p>
            <p style="margin-bottom: 12px;">
                <strong>Current Status:</strong> The system shows a <span style="color: {risk_color}; font-weight: 700;">{risk_label}</span> profile
                with <strong>{total_failed}</strong> control failures requiring immediate attention and <strong>{total_manual}</strong> items
                requiring manual security review by your team.
            </p>
            <p style="margin-bottom: 12px;">
                <strong>Vulnerability Posture:</strong> {vulnerability_posture}
            </p>
            <p style="margin: 0;">
                <strong>Recommended Action:</strong> Review the detailed controls breakdown below and address failed controls before deployment.
                For immediate risk mitigation, focus on the {len(vulnerabilities_list) + len(control_failures_list)} risks identified, prioritizing critical vulnerabilities and control failures.
            </p>
        </div>
    </div>
    """

    # Baselines HTML
    baselines_html = _esc_join(baseline_results.keys(), " • ")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    {_CSP_META}
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TechFacts Executive Dashboard - {_esc(product_name)}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background: #f8f9fa;
            padding: 40px 20px;
        }}

        .dashboard {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            padding: 40px;
        }}

        .header {{
            text-align: center;
            margin-bottom: 40px;
            padding-bottom: 30px;
            border-bottom: 2px solid #e9ecef;
        }}

        .header h1 {{
            font-size: 2.5rem;
            color: #212529;
            margin-bottom: 10px;
        }}

        .header .subtitle {{
            font-size: 1.2rem;
            color: #6c757d;
        }}

        .status-section {{
            display: flex;
            justify-content: center;
            align-items: center;
            gap: 60px;
            margin: 40px 0;
            padding: 40px;
            background: linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%);
            border-radius: 12px;
        }}

        .traffic-light {{
            text-align: center;
        }}

        .traffic-circle {{
            width: 180px;
            height: 180px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 4rem;
            font-weight: bold;
            color: white;
            margin: 0 auto 20px;
            box-shadow: 0 8px 16px rgba(0,0,0,0.2);
        }}

        .traffic-label {{
            font-size: 1.5rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 2px;
        }}

        .recommendation-box {{
            text-align: center;
            padding: 30px;
            background: white;
            border-radius: 12px;
            box-shadow: 0 4px 8px rgba(0,0,0,0.1);
        }}

        .rec-label {{
            font-size: 0.9rem;
            color: #6c757d;
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-bottom: 10px;
        }}

        .rec-value {{
            font-size: 2.5rem;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 3px;
        }}

        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin: 40px 0;
        }}

        .metric-card {{
            padding: 24px;
            background: white;
            border-radius: 8px;
            border: 1px solid #e9ecef;
            box-shadow: 0 2px 4px rgba(0,0,0,0.05);
        }}

        .metric-value {{
            font-size: 3rem;
            font-weight: bold;
            margin-bottom: 8px;
        }}

        .metric-label {{
            font-size: 0.95rem;
            color: #6c757d;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        .risks-section {{
            margin: 40px 0;
        }}

        .section-title {{
            font-size: 1.5rem;
            font-weight: 600;
            color: #212529;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #e9ecef;
        }}

        .footer {{
            margin-top: 50px;
            padding-top: 30px;
            border-top: 2px solid #e9ecef;
            text-align: center;
            color: #6c757d;
            font-size: 0.9rem;
        }}

        /* Expandable controls styles */
        details {{
            margin-bottom: 16px;
            border: 1px solid #e9ecef;
            border-radius: 8px;
            padding: 16px;
            background: white;
        }}

        details[open] {{
            background: #f8f9fa;
        }}

        summary {{
            cursor: pointer;
            font-weight: 600;
            font-size: 1.05rem;
            color: #495057;
            user-select: none;
            list-style: none;
        }}

        summary::-webkit-details-marker {{
            display: none;
        }}

        summary::before {{
            content: "▶ ";
            display: inline-block;
            transition: transform 0.2s;
            margin-right: 8px;
        }}

        details[open] summary::before {{
            transform: rotate(90deg);
        }}

        summary:hover {{
            color: #212529;
        }}

        .control-item {{
            padding: 12px;
            margin: 8px 0;
            border-left: 3px solid #e9ecef;
            background: white;
            border-radius: 4px;
        }}

        .control-id {{
            font-family: monospace;
            font-size: 0.85rem;
            color: #6c757d;
            margin-bottom: 4px;
        }}

        .control-title {{
            font-weight: 600;
            color: #212529;
            margin-bottom: 4px;
        }}

        .control-message {{
            font-size: 0.9rem;
            color: #495057;
            line-height: 1.5;
        }}

        @media print {{
            body {{
                padding: 0;
                background: white;
            }}
            .dashboard {{
                box-shadow: none;
                padding: 20px;
            }}
        }}
    </style>
</head>
<body>
    <div class="dashboard">
        <div class="header">
            <h1>{_esc(product_name)}</h1>
            <div class="subtitle">Version {_esc(version)} • Executive Security Assessment</div>
        </div>

        <div class="status-section">
            <div class="traffic-light">
                <div class="traffic-circle" style="background-color: {risk_color};">
                    {risk_status[0]}
                </div>
                <div class="traffic-label" style="color: {risk_color};">
                    {risk_label}
                </div>
            </div>
        </div>

        {executive_narrative}

        <div class="metrics-grid">
            <div class="metric-card" style="border-left: 4px solid #28a745;">
                <div class="metric-value" style="color: #28a745;">{total_passed}</div>
                <div class="metric-label">Controls Passed</div>
            </div>

            <div class="metric-card" style="border-left: 4px solid #dc3545;">
                <div class="metric-value" style="color: #dc3545;">{total_failed}</div>
                <div class="metric-label">Controls Failed</div>
            </div>

            <div class="metric-card" style="border-left: 4px solid #ffc107;">
                <div class="metric-value" style="color: #ffc107;">{total_manual}</div>
                <div class="metric-label">Manual Review Required</div>
            </div>

            {vuln_html}
        </div>

        {controls_cards_html}

        <div class="risks-section">
            <div class="section-title">⚠️ Top Risks Requiring Attention</div>
            {risks_html}
        </div>

        <div class="footer">
            <div style="margin-bottom: 12px;">
                <strong>Validated Against:</strong> {baselines_html}
            </div>
            <div style="font-size: 0.85rem;">
                TechFacts Executive Dashboard • Generated: {artifact.meta.generated_at.strftime("%Y-%m-%d %H:%M UTC")}
            </div>
            <div style="margin-top: 12px; font-size: 0.8rem;">
                🌀 Powered by <span style="color: #6c757d; font-weight: 600;">TechFacts Open Standard</span>
            </div>
        </div>
    </div>
</body>
</html>"""
