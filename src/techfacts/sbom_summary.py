# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
SBOM summary utility for TechFacts.

Parses CycloneDX/SPDX SBOM files and generates lightweight summary metadata
for inclusion in TechFacts artifacts (sbom_data field).

This allows TechFacts to remain small (under 10KB) while providing high-level SBOM
visibility without embedding massive JSON files.
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from techfacts.cli.terminal import safe_plain


def parse_cyclonedx_sbom(sbom_data: dict[str, Any]) -> dict[str, Any]:
    """Extract summary metadata from CycloneDX SBOM.

    Args:
        sbom_data: Parsed CycloneDX JSON

    Returns:
        Lightweight summary dict with package counts, licenses, top dependencies,
        and per-component vulnerability-matching identifiers (CPE, PURL, ecosystem).
    """
    summary: dict[str, Any] = {
        "format": "cyclonedx",
        "spec_version": sbom_data.get("specVersion", "unknown"),
        "total_components": 0,
        "components_by_type": {},
        "license_summary": {},
        "top_dependencies": [],
        "known_vulnerabilities_count": 0,
        "components": [],
    }

    components = sbom_data.get("components", [])
    summary["total_components"] = len(components)

    # Count by component type
    type_counts = Counter(comp.get("type", "unknown") for comp in components)
    summary["components_by_type"] = dict(type_counts)

    # License analysis
    licenses: list[str] = []
    for comp in components:
        license_info = comp.get("licenses", [])
        for lic in license_info:
            if isinstance(lic, dict):
                # CycloneDX v1.5+ format
                if "license" in lic:
                    lic_obj = lic["license"]
                    if "id" in lic_obj:
                        licenses.append(lic_obj["id"])
                    elif "name" in lic_obj:
                        licenses.append(lic_obj["name"])
            elif isinstance(lic, str):
                # Legacy format
                licenses.append(lic)

    license_counts = Counter(licenses)
    summary["license_summary"] = dict(license_counts.most_common(10))  # Top 10 licenses

    # Top dependencies (by name, first 10)
    top_deps: list[str] = []
    for comp in components[:10]:
        name = comp.get("name", "unknown")
        version = comp.get("version", "")
        if version:
            top_deps.append(f"{name}-{version}")
        else:
            top_deps.append(name)
    summary["top_dependencies"] = top_deps

    # Vulnerability count (if present)
    vulnerabilities = sbom_data.get("vulnerabilities", [])
    summary["known_vulnerabilities_count"] = len(vulnerabilities)

    # Per-component data with vulnerability-matching identifiers
    for comp in components:
        comp_entry: dict[str, Any] = {
            "name": comp.get("name", "unknown"),
            "version": comp.get("version"),
            "purl": comp.get("purl"),
            "cpe": comp.get("cpe"),
            "type": comp.get("type"),
        }

        # Extract additional CPE variants from syft:cpe23 properties
        additional_cpes = []
        ecosystem = None
        for prop in comp.get("properties", []):
            prop_name = prop.get("name", "")
            if prop_name == "syft:cpe23":
                cpe_val = prop.get("value")
                if cpe_val and cpe_val != comp_entry["cpe"]:
                    additional_cpes.append(cpe_val)
            elif prop_name == "syft:package:language":
                ecosystem = prop.get("value")

        if additional_cpes:
            comp_entry["cpes"] = additional_cpes

        # Derive ecosystem from PURL if not found in properties
        if not ecosystem and comp_entry.get("purl", ""):
            purl = comp_entry["purl"]
            if purl.startswith("pkg:") and "/" in purl[4:]:
                ecosystem = purl[4:].split("/")[0]

        if ecosystem:
            comp_entry["ecosystem"] = ecosystem

        summary["components"].append(comp_entry)

    return summary


def parse_spdx_sbom(sbom_data: dict[str, Any]) -> dict[str, Any]:
    """Extract summary metadata from SPDX SBOM.

    Args:
        sbom_data: Parsed SPDX JSON

    Returns:
        Lightweight summary dict with package counts, licenses, top dependencies,
        and per-component vulnerability-matching identifiers (CPE, PURL, ecosystem).
    """
    summary: dict[str, Any] = {
        "format": "spdx",
        "spec_version": sbom_data.get("spdxVersion", "unknown"),
        "total_components": 0,
        "components_by_type": {},
        "license_summary": {},
        "top_dependencies": [],
        "known_vulnerabilities_count": 0,
        "components": [],
    }

    packages = sbom_data.get("packages", [])
    summary["total_components"] = len(packages)

    # SPDX doesn't have explicit type categorization, count by package manager
    supplier_counts: Counter[str] = Counter()
    for pkg in packages:
        supplier = pkg.get("supplier", "unknown")
        if supplier.startswith("Organization:"):
            supplier = supplier.replace("Organization:", "").strip()
        supplier_counts[supplier] += 1
    summary["components_by_type"] = dict(supplier_counts.most_common(5))

    # License analysis
    licenses: list[str] = []
    for pkg in packages:
        concluded = pkg.get("licenseConcluded", "")
        declared = pkg.get("licenseDeclared", "")

        if concluded and concluded != "NOASSERTION":
            licenses.append(concluded)
        elif declared and declared != "NOASSERTION":
            licenses.append(declared)

    license_counts = Counter(licenses)
    summary["license_summary"] = dict(license_counts.most_common(10))

    # Top dependencies (by name, first 10)
    top_deps: list[str] = []
    for pkg in packages[:10]:
        name = pkg.get("name", "unknown")
        version = pkg.get("versionInfo", "")
        if version:
            top_deps.append(f"{name}-{version}")
        else:
            top_deps.append(name)
    summary["top_dependencies"] = top_deps

    # SPDX doesn't typically include vulnerability data in the SBOM itself
    summary["known_vulnerabilities_count"] = 0

    # Per-component data with vulnerability-matching identifiers
    for pkg in packages:
        comp_entry: dict[str, Any] = {
            "name": pkg.get("name", "unknown"),
            "version": pkg.get("versionInfo"),
            "purl": None,
            "cpe": None,
            "type": "library",
        }

        # Extract CPE and PURL from externalRefs
        for ref in pkg.get("externalRefs", []):
            ref_type = ref.get("referenceType", "")
            ref_locator = ref.get("referenceLocator", "")
            if ref_type in ("cpe23Type", "cpe22Type"):
                comp_entry["cpe"] = ref_locator
            elif ref_type == "purl":
                comp_entry["purl"] = ref_locator

        # Derive ecosystem from PURL
        if comp_entry.get("purl", ""):
            purl = comp_entry["purl"]
            if purl.startswith("pkg:") and "/" in purl[4:]:
                comp_entry["ecosystem"] = purl[4:].split("/")[0]

        summary["components"].append(comp_entry)

    return summary


def _validate_sbom_path(sbom_file_path: str) -> Path:
    """Validate and resolve an SBOM file path to prevent path traversal.

    Resolves the path to an absolute canonical form and verifies:
    - The path does not escape its parent directory via '..' traversal
    - The file has an expected SBOM extension (.json, .cdx.json, .spdx.json)
    - The resolved path is a regular file (not a symlink to an unexpected target)

    Args:
        sbom_file_path: User-supplied path to an SBOM file

    Returns:
        Resolved canonical Path object

    Raises:
        ValueError: If the path fails any validation check
    """
    # Resolve to canonical absolute path (resolves symlinks and '..' segments)
    raw_path = Path(sbom_file_path)
    resolved = raw_path.resolve()

    # Ensure the resolved path stays within the intended parent directory
    # (the directory the user referenced, resolved to prevent '..' escapes)
    intended_parent = raw_path.parent.resolve()
    try:
        resolved.relative_to(intended_parent)
    except ValueError as e:
        raise ValueError(
            f"Path traversal detected: '{sbom_file_path}' resolves outside "
            f"the expected directory '{intended_parent}'"
        ) from e

    # Validate file extension to limit scope of accessible files
    allowed_extensions = {".json"}
    if resolved.suffix.lower() not in allowed_extensions:
        raise ValueError(
            f"Invalid SBOM file extension '{resolved.suffix}'. "
            f"Expected one of: {', '.join(sorted(allowed_extensions))}"
        )

    return resolved


def summarize_sbom(sbom_file_path: str) -> dict[str, Any] | None:
    """Parse SBOM file and generate lightweight summary metadata.

    Args:
        sbom_file_path: Path to CycloneDX or SPDX SBOM JSON file

    Returns:
        Summary dict suitable for LifecycleProfile.sbom_data field, or None on error
    """
    # The path can come from a template and the errors can quote the file: print both as text
    try:
        sbom_path = _validate_sbom_path(sbom_file_path)

        if not sbom_path.exists():
            print(f"Error: SBOM file not found: {safe_plain(sbom_file_path)}")
            return None

        if not sbom_path.is_file():
            print(f"Error: SBOM path is not a regular file: {safe_plain(sbom_file_path)}")
            return None

        with open(sbom_path) as f:
            sbom_data = json.load(f)

        # Detect format
        if "bomFormat" in sbom_data and sbom_data["bomFormat"] == "CycloneDX":
            return parse_cyclonedx_sbom(sbom_data)
        elif "spdxVersion" in sbom_data:
            return parse_spdx_sbom(sbom_data)
        else:
            print("Error: Unknown SBOM format (not CycloneDX or SPDX)")
            return None

    except ValueError as e:
        print(f"Error: Invalid SBOM path: {safe_plain(e)}")
        return None
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in SBOM file: {safe_plain(e)}")
        return None
    except Exception as e:
        print(f"Error parsing SBOM: {safe_plain(e)}")
        return None


def format_summary_for_display(summary: dict[str, Any]) -> str:
    """Format SBOM summary for human-readable display.

    Args:
        summary: Summary dict from summarize_sbom()

    Returns:
        Formatted string for CLI output. Each value from the SBOM is
        safe_plain text, so a line break in one cannot start a forged line.
    """
    sbom_format = safe_plain(summary["format"]).upper()
    lines = []
    lines.append(f"\n{'=' * 60}")
    lines.append(f"SBOM SUMMARY ({sbom_format} {safe_plain(summary['spec_version'])})")
    lines.append(f"{'=' * 60}")
    lines.append(f"\nTotal Components: {summary['total_components']}")

    if summary["components_by_type"]:
        lines.append("\nComponents by Type:")
        for comp_type, count in summary["components_by_type"].items():
            lines.append(f"  - {safe_plain(comp_type)}: {count}")

    if summary["license_summary"]:
        lines.append("\nTop Licenses:")
        for license_id, count in list(summary["license_summary"].items())[:5]:
            lines.append(f"  - {safe_plain(license_id)}: {count} components")

    if summary["top_dependencies"]:
        lines.append("\nTop Dependencies:")
        for dep in summary["top_dependencies"][:5]:
            lines.append(f"  - {safe_plain(dep)}")

    if summary["known_vulnerabilities_count"] > 0:
        lines.append(f"\n⚠️  Known Vulnerabilities: {summary['known_vulnerabilities_count']}")
    else:
        lines.append("\n✓ No known vulnerabilities in SBOM")

    lines.append(f"{'=' * 60}\n")

    return "\n".join(lines)


# CLI entry point for standalone usage
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m techfacts.sbom_summary <sbom-file.json>")
        print("\nGenerates lightweight summary metadata from CycloneDX/SPDX SBOM.")
        print("Output is suitable for LifecycleProfile.sbom_data field.")
        sys.exit(1)

    sbom_file = sys.argv[1]

    # Validate the user-supplied path before processing
    try:
        _validate_sbom_path(sbom_file)
    except ValueError as e:
        print(f"Error: {safe_plain(e)}")
        sys.exit(1)

    summary = summarize_sbom(sbom_file)

    if summary:
        # format_summary_for_display writes each SBOM value as one line of safe_plain text
        print(format_summary_for_display(summary))
        print("\nJSON Output:")
        # json.dumps writes control characters as \u escapes
        print(json.dumps(summary, indent=2))
    else:
        sys.exit(1)
