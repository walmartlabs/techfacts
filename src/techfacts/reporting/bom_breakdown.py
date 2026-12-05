# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Build detailed BOM breakdown section for HTML labels.

This module creates collapsible sections for each BOM type (SBOM, VEX, CBOM, HBOM, MBOM, OBOM, SaaSBOM),
providing component-level detail that isn't shown elsewhere in the label.

Two entry points feed it. ``build_bom_breakdown_from_documents`` takes parsed BOM
content keyed by type, which ``load_bom_documents`` builds from files under any name;
tf-generate and tf-wizard use it. ``_build_bom_breakdown_section`` reads files named
``<product>-<type>.json`` from one directory.
"""

import html
import logging
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from techfacts.parsers.cbom_refs import describe_certificate, index_components

logger = logging.getLogger(__name__)


def _bom_type_configs() -> list[dict[str, Any]]:
    """Describe each BOM type the breakdown shows, in display order."""
    return [
        {
            "type": "sbom",
            "title": "Software Bill of Materials (SBOM)",
            "icon": "💾",
            "description": "Complete software component inventory including libraries, dependencies, and versions",
            "parser": _parse_sbom_components,
        },
        {
            "type": "vex",
            "title": "Vulnerability Exploitability eXchange (VEX)",
            "icon": "🔍",
            "description": "Known vulnerabilities (CVEs) with exploitability status and remediation guidance",
            "parser": _parse_vex_components,
        },
        {
            "type": "cbom",
            "title": "Cryptographic Bill of Materials (CBOM)",
            "icon": "🔐",
            "description": "Cryptographic assets including certificates, algorithms, and key management",
            "parser": _parse_cbom_components,
        },
        {
            "type": "hbom",
            "title": "Hardware Bill of Materials (HBOM)",
            "icon": "🔧",
            "description": "Physical components with part numbers, suppliers, and specifications",
            "parser": _parse_hbom_components,
        },
        {
            "type": "mbom",
            "title": "Manufacturing Bill of Materials (MBOM)",
            "icon": "🏭",
            "description": "Supply chain and manufacturing process details for NIS2 compliance",
            "parser": _parse_mbom_components,
        },
        {
            "type": "obom",
            "title": "Operations Bill of Materials (OBOM)",
            "icon": "⚙️",
            "description": "Operational dependencies and runtime requirements",
            "parser": _parse_obom_components,
        },
        {
            "type": "saasbom",
            "title": "Software-as-a-Service BOM (SaaSBOM)",
            "icon": "☁️",
            "description": "External cloud services and SaaS dependencies",
            "parser": _parse_saasbom_components,
        },
    ]


def load_bom_documents(paths: Iterable[str | Path]) -> dict[str, dict[str, Any]]:
    """Load BOM files and key each one by the type its content shows.

    Detection reads the content and never the file name, so an upload stored as
    ``tmpab12cd.json`` classifies the same as ``<product>-sbom.json``. A file that
    cannot be read, is not a JSON object or has no recognized BOM type is skipped
    with a warning. When two files share a type, the first one wins.

    Args:
        paths: BOM file paths.

    Returns:
        Parsed BOM JSON keyed by lowercase type: sbom, vex, cbom, hbom, mbom, obom
        or saasbom.
    """
    from techfacts.bom.aggregator import detect_bom_type
    from techfacts.bom.types import BomType, load_json_with_encoding

    documents: dict[str, dict[str, Any]] = {}
    for path in paths:
        name = Path(path).name
        try:
            data = load_json_with_encoding(str(path))
        except (OSError, ValueError) as exc:
            logger.warning("Skipping %s in the BOM breakdown: %s", name, exc)
            continue
        if not isinstance(data, dict):
            logger.warning("Skipping %s in the BOM breakdown: not a JSON object", name)
            continue

        bom_type = detect_bom_type(data)
        if bom_type is BomType.UNKNOWN:
            logger.warning("Skipping %s in the BOM breakdown: BOM type not recognized", name)
            continue
        key = bom_type.value.lower()
        if key in documents:
            logger.warning(
                "Skipping %s in the BOM breakdown: a %s is already loaded", name, bom_type.value
            )
            continue
        documents[key] = data
    return documents


def build_bom_breakdown_from_documents(documents: Mapping[str, dict[str, Any]]) -> str:
    """Build the BOM breakdown section from BOM documents already in memory.

    Args:
        documents: Parsed BOM JSON keyed by lowercase type (see load_bom_documents).
            A type missing from the mapping gets no panel.

    Returns:
        HTML string with collapsible BOM breakdown sections
    """
    items = []

    items.append('<div class="bom-breakdown">')
    items.append('<details style="cursor: pointer; margin-top: 20px;">')
    items.append(
        '<summary style="list-style: none; padding: 16px; background: #e8f4f8; border: 5px solid #000; margin-bottom: 16px; cursor: pointer;">'
    )
    items.append(
        '<h3 class="section-header" style="display: inline; margin: 0;">📦 Complete BOM Breakdown</h3>'
    )
    items.append(
        '<span style="float: right; font-size: 1.1em; font-weight: 600; color: #333;">▼ Component-level analysis from all BOM files</span>'
    )
    items.append("</summary>")
    items.append(
        '<p class="section-description" style="margin-top: 12px;">Detailed component inventory extracted from Software (SBOM), Vulnerability (VEX), Cryptographic (CBOM), Hardware (HBOM), Manufacturing (MBOM), Operations (OBOM), and SaaS Bill of Materials</p>'
    )

    # Process each BOM type
    for bom_config in _bom_type_configs():
        bom_data = documents.get(bom_config["type"])
        if bom_data is None:
            continue

        try:
            # Parse components using type-specific parser
            components = bom_config["parser"](bom_data)

            if not components or len(components) == 0:
                continue

            # Build collapsible section for this BOM
            items.append('<details style="cursor: pointer; margin-top: 16px;">')
            items.append(
                '<summary style="list-style: none; padding: 12px; background: #f8f9fa; border: 3px solid #666; cursor: pointer; border-radius: 4px;">'
            )
            items.append(
                f'<h4 style="display: inline; margin: 0;">{bom_config["icon"]} {bom_config["title"]}</h4>'
            )
            items.append(
                f'<span style="float: right; font-size: 1.0em; font-weight: 600; color: #555;">▼ {len(components)} components</span>'
            )
            items.append("</summary>")
            items.append(
                f'<p style="margin: 12px 0; color: #666; font-size: 0.95em;">{bom_config["description"]}</p>'
            )

            # Render components in a table
            items.append(
                '<table style="width: 100%; border-collapse: collapse; margin-top: 12px; background: white;">'
            )
            items.append('<thead style="background: #f0f0f0;">')

            # Build header based on component structure
            if components:
                headers = list(components[0].keys())
                items.append("<tr>")
                for header in headers:
                    header_display = html.escape(header.replace("_", " ").title())
                    items.append(
                        f'<th style="padding: 10px; text-align: left; border: 1px solid #ddd; font-weight: 700;">{header_display}</th>'
                    )
                items.append("</tr>")

            items.append("</thead>")
            items.append("<tbody>")

            # Render each component
            for component in components:
                items.append('<tr style="border-bottom: 1px solid #eee;">')
                for _key, value in component.items():
                    # Format value based on type
                    if isinstance(value, list):
                        display_value = (
                            ", ".join(html.escape(str(v)) for v in value) if value else "N/A"
                        )
                    elif isinstance(value, dict):
                        display_value = "<br>".join(
                            f"<strong>{html.escape(str(k))}:</strong> {html.escape(str(v))}"
                            for k, v in value.items()
                        )
                    elif value is None:
                        display_value = "N/A"
                    else:
                        display_value = html.escape(str(value))

                    items.append(
                        f'<td style="padding: 8px; border: 1px solid #ddd; font-size: 0.9em;">{display_value}</td>'
                    )
                items.append("</tr>")

            items.append("</tbody>")
            items.append("</table>")
            items.append("</details>")  # Close BOM type section

        except Exception as e:
            # Skip this BOM if there's an error
            logger.warning("Could not render the %s breakdown: %s", bom_config["type"].upper(), e)
            continue

    items.append("</details>")  # Close main BOM breakdown section
    items.append("</div>")

    return "".join(items)


def _build_bom_breakdown_section(bom_dir: Path, product_bom_prefix: str) -> str:
    """Build the breakdown from BOM files named ``<product_bom_prefix>-<type>.json``.

    A caller that holds BOMs under other names, or that should show only the
    files it loaded, passes ``load_bom_documents`` output to
    ``build_bom_breakdown_from_documents``. A file name here that links to a
    file outside ``bom_dir`` is skipped with a warning.

    Args:
        bom_dir: Directory containing BOM files
        product_bom_prefix: Product-specific BOM file prefix (e.g., 'siemens-s7-1500')

    Returns:
        HTML string with collapsible BOM breakdown sections
    """
    from techfacts.bom.types import load_json_with_encoding

    root = bom_dir.resolve()
    documents: dict[str, dict[str, Any]] = {}
    for bom_config in _bom_type_configs():
        bom_file = bom_dir / f"{product_bom_prefix}-{bom_config['type']}.json"
        if not bom_file.exists():
            continue
        if not bom_file.resolve().is_relative_to(root):
            logger.warning(
                "Skipping %s in the BOM breakdown: it links to a file outside %s",
                bom_file.name,
                root,
            )
            continue
        try:
            documents[bom_config["type"]] = load_json_with_encoding(str(bom_file))
        except Exception as e:
            # Logged, not printed: a CLI prints techfacts log records without control characters
            logger.warning(
                "Skipping %s in the BOM breakdown: cannot parse it: %s", bom_file.name, e
            )

    return build_bom_breakdown_from_documents(documents)


def _parse_sbom_components(sbom_data: dict) -> list[dict[str, Any]]:
    """Parse SBOM (CycloneDX/SPDX) into component list.

    Supports:
    - CycloneDX 1.4+ (has 'components' key)
    - SPDX 2.3 with Document wrapper (has 'Document.packages' keys)
    - SPDX 2.3 without wrapper (has 'packages' key directly)
    """
    components = []

    # Handle SPDX format with Document wrapper (Rockwell format)
    if "Document" in sbom_data:
        sbom_data = sbom_data["Document"]

    # Check for CycloneDX format
    if "components" in sbom_data:
        for comp in sbom_data.get("components", []):
            components.append(
                {
                    "name": comp.get("name", "Unknown"),
                    "version": comp.get("version", "N/A"),
                    "type": comp.get("type", "N/A"),
                    "publisher": comp.get("publisher", "N/A"),
                    "purl": comp.get("purl", "N/A"),
                    "licenses": ", ".join(
                        [
                            lic.get("license", {}).get("id", "Unknown")
                            if isinstance(lic, dict)
                            else str(lic)
                            for lic in comp.get("licenses", [])
                        ]
                    ),
                }
            )

    # Check for SPDX format (with or without Document wrapper)
    elif "packages" in sbom_data:
        for pkg in sbom_data.get("packages", []):
            # Extract supplier (remove "Organization: " prefix)
            supplier = pkg.get("supplier", "N/A")
            if supplier and supplier.startswith("Organization: "):
                supplier = supplier.replace("Organization: ", "")
            elif supplier and supplier.startswith("Person: "):
                supplier = supplier.replace("Person: ", "")

            components.append(
                {
                    "name": pkg.get("name", "Unknown"),
                    "version": pkg.get("versionInfo", "N/A"),
                    "supplier": supplier,
                    "download_location": pkg.get("downloadLocation", "N/A"),
                    "licenses": pkg.get("licenseConcluded", "N/A"),
                }
            )

    return components


def _parse_vex_components(vex_data: dict) -> list[dict[str, Any]]:
    """Parse VEX into vulnerability list (supports both CycloneDX VEX and CSAF VEX formats)."""
    components = []

    # CSAF VEX format (standard format for industrial/OT systems)
    if "vulnerabilities" in vex_data and "document" in vex_data:
        for vuln in vex_data.get("vulnerabilities", []):
            # Extract CVE ID
            cve_id = vuln.get("cve", "Unknown")

            # Extract severity and CVSS score from scores array
            scores = vuln.get("scores", [])
            severity = "Unknown"
            cvss_score = "N/A"

            if scores:
                cvss_v3 = scores[0].get("cvss_v3", {})
                if cvss_v3:
                    severity = cvss_v3.get("baseSeverity", "Unknown")
                    cvss_score = cvss_v3.get("baseScore", "N/A")

            # Extract title/description
            title = vuln.get("title", "N/A")

            # Extract threat details
            threats = vuln.get("threats", [])
            threat_details = "N/A"
            if threats:
                threat_details = (
                    threats[0].get("details", "N/A")[:150] + "..."
                    if len(threats[0].get("details", "")) > 150
                    else threats[0].get("details", "N/A")
                )

            # Extract remediation
            remediations = vuln.get("remediations", [])
            remediation = "N/A"
            if remediations:
                remediation = (
                    remediations[0].get("details", "N/A")[:100] + "..."
                    if len(remediations[0].get("details", "")) > 100
                    else remediations[0].get("details", "N/A")
                )

            # Extract product status (fixed/affected/under_investigation)
            product_status = vuln.get("product_status", {})
            status = "Unknown"
            if product_status.get("fixed"):
                status = "Fixed"
            elif product_status.get("known_affected"):
                status = "Affected"
            elif product_status.get("under_investigation"):
                status = "Under Investigation"

            components.append(
                {
                    "cve_id": cve_id,
                    "title": title[:80] + "..." if len(title) > 80 else title,
                    "severity": severity,
                    "cvss_score": cvss_score,
                    "status": status,
                    "threat": threat_details,
                    "remediation": remediation,
                }
            )

    # CycloneDX VEX format (alternative format)
    elif "vulnerabilities" in vex_data:
        for vuln in vex_data.get("vulnerabilities", []):
            # Extract ratings
            ratings = vuln.get("ratings", [])
            severity = "Unknown"
            cvss_score = "N/A"

            if ratings:
                severity = ratings[0].get("severity", "Unknown")
                cvss_score = ratings[0].get("score", "N/A")

            # Extract affected component
            affects = vuln.get("affects", [])
            affected_component = "Unknown"
            if affects:
                ref = affects[0].get("ref", "")
                affected_component = ref.split("/")[-1] if ref else "Unknown"

            components.append(
                {
                    "cve_id": vuln.get("id", "Unknown"),
                    "severity": severity,
                    "cvss_score": cvss_score,
                    "affected_component": affected_component,
                    "description": vuln.get("description", "N/A")[:100] + "..."
                    if vuln.get("description")
                    else "N/A",
                    "recommendation": vuln.get("recommendation", "N/A")[:80] + "..."
                    if vuln.get("recommendation")
                    else "N/A",
                }
            )

    return components


def _parse_cbom_components(cbom_data: dict) -> list[dict[str, Any]]:
    """Parse CBOM into cryptographic asset list."""
    components = []

    # CycloneDX CBOM format
    if "components" in cbom_data:
        index = index_components(cbom_data)
        for comp in cbom_data.get("components", []):
            crypto_props = comp.get("cryptoProperties", {})

            # Check if it's a certificate
            if crypto_props.get("assetType") == "certificate":
                cert = describe_certificate(comp, index)
                components.append(
                    {
                        "type": "Certificate",
                        "subject": cert["subject"] or "Unknown",
                        "issuer": cert["issuer"] or "Unknown",
                        "algorithm": cert["signatureAlgorithm"] or "Unknown",
                        "key_size": cert["curve"] or cert["keySize"] or "Unknown",
                        "not_after": cert["notAfter"] or "N/A",
                    }
                )

            # Check if it's an algorithm
            elif crypto_props.get("assetType") == "algorithm":
                alg_props = crypto_props.get("algorithmProperties", {})
                components.append(
                    {
                        "type": "Algorithm",
                        "name": alg_props.get("primitive", "Unknown"),
                        "mode": alg_props.get("mode", "N/A"),
                        "key_length": alg_props.get("parameterSetIdentifier", "N/A"),
                        "fips_approved": "Yes" if alg_props.get("nistApproved") else "No",
                    }
                )

    return components


def _parse_hbom_components(hbom_data: dict) -> list[dict[str, Any]]:
    """Parse HBOM into hardware component list."""
    components = []

    if "components" in hbom_data:
        for comp in hbom_data.get("components", []):
            properties = {}
            for prop in comp.get("properties", []):
                properties[prop.get("name", "")] = prop.get("value", "")

            components.append(
                {
                    "part_number": comp.get("name", "Unknown"),
                    "description": comp.get("description", "N/A"),
                    "supplier": comp.get("supplier", {}).get("name", "Unknown")
                    if isinstance(comp.get("supplier"), dict)
                    else comp.get("supplier", "Unknown"),
                    "version": comp.get("version", "N/A"),
                    "specifications": ", ".join(f"{k}={v}" for k, v in properties.items())
                    if properties
                    else "N/A",
                }
            )

    return components


def _parse_mbom_components(mbom_data: dict) -> list[dict[str, Any]]:
    """Parse MBOM into manufacturing/supply chain list."""
    components = []

    # Extract suppliers
    if "components" in mbom_data:
        for comp in mbom_data.get("components", []):
            supplier = comp.get("supplier", {})
            if isinstance(supplier, dict):
                components.append(
                    {
                        "supplier_name": supplier.get("name", "Unknown"),
                        "component": comp.get("name", "Unknown"),
                        "location": supplier.get("url", [{"url": "Unknown"}])[0].get(
                            "url", "Unknown"
                        )
                        if supplier.get("url")
                        else "Unknown",
                        "type": comp.get("type", "N/A"),
                        "description": comp.get("description", "N/A")[:80] + "..."
                        if comp.get("description")
                        else "N/A",
                    }
                )

    return components


def _parse_obom_components(obom_data: dict) -> list[dict[str, Any]]:
    """Parse OBOM into operational dependencies."""
    components = []

    if "components" in obom_data:
        for comp in obom_data.get("components", []):
            components.append(
                {
                    "service_name": comp.get("name", "Unknown"),
                    "type": comp.get("type", "N/A"),
                    "version": comp.get("version", "N/A"),
                    "description": comp.get("description", "N/A")[:100] + "..."
                    if comp.get("description")
                    else "N/A",
                    "purl": comp.get("purl", "N/A"),
                }
            )

    return components


def _parse_saasbom_components(saasbom_data: dict) -> list[dict[str, Any]]:
    """Parse SaaSBOM into cloud service list."""
    components = []

    if "services" in saasbom_data:
        for svc in saasbom_data.get("services", []):
            endpoints = svc.get("endpoints", [])
            endpoint_list = ", ".join(
                [ep if isinstance(ep, str) else ep.get("uri", "Unknown") for ep in endpoints]
            )

            data_types = svc.get("data", [])
            data_classification = ", ".join(
                [
                    d.get("classification", "Unknown") if isinstance(d, dict) else str(d)
                    for d in data_types
                ]
            )

            components.append(
                {
                    "service_name": svc.get("name", "Unknown"),
                    "provider": svc.get("provider", {}).get("name", "Unknown")
                    if isinstance(svc.get("provider"), dict)
                    else "Unknown",
                    "authenticated": "Yes" if svc.get("authenticated", False) else "No",
                    "endpoints": endpoint_list[:100] + "..."
                    if len(endpoint_list) > 100
                    else endpoint_list,
                    "data_classification": data_classification if data_classification else "N/A",
                }
            )

    return components
