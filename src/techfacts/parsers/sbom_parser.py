# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
SBOM Parser - Multi-Format Support (CycloneDX + SPDX)

Parses Software Bill of Materials in industry-standard formats:
- SPDX 2.3/3.0 (https://spdx.github.io/spdx-spec/v2.3/)
- CycloneDX 1.4+ (https://cyclonedx.org/docs/1.6/json/)

SPEC REFERENCES:
- SPDX 2.3 JSON Schema: https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json
- CycloneDX 1.6 JSON Schema: https://cyclonedx.org/schema/bom-1.6.schema.json

DESIGN PRINCIPLES:
1. Zero external dependencies (no cyclonedx-python-lib, no lib4sbom)
2. Spec-driven parsing (follows official JSON schemas)
3. Extract only TechFacts-relevant fields (name, version, supplier, license, CPE, purl)
4. Return flat list of software components (no dependency graphs - use external SBOM reference)

USAGE:
    from techfacts.parsers.sbom_parser import SbomParser

    components = SbomParser.parse_sbom_file("product-sbom.json")
    for component in components:
        print(f"{component['name']} v{component['version']} ({component['supplier']})")
"""

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class SbomParser:
    """Parser for SBOM files (SPDX and CycloneDX formats)."""

    @staticmethod
    def parse_sbom_file(sbom_path: str) -> list[dict[str, Any]]:
        """
        Parse SBOM file and extract software components.

        Auto-detects format (SPDX vs CycloneDX) and extracts:
        - name: Component name
        - version: Version string
        - supplier: Vendor/organization
        - license: License identifier
        - cpe: Common Platform Enumeration (for vulnerability matching)
        - purl: Package URL (for package manager identification)

        Args:
            sbom_path: Path to SBOM JSON file

        Returns:
            List of software component dictionaries with extracted metadata

        Raises:
            FileNotFoundError: If SBOM file doesn't exist
            ValueError: If format is unsupported or invalid
        """
        path = Path(sbom_path)
        if not path.exists():
            raise FileNotFoundError(f"SBOM file not found: {sbom_path}")

        with open(path, encoding="utf-8") as f:
            data = json.load(f)

        # Auto-detect format
        if _is_spdx_format(data):
            logger.info(f"Detected SPDX format SBOM: {path.name}")
            return _parse_spdx_sbom(data)
        elif _is_cyclonedx_format(data):
            logger.info(f"Detected CycloneDX format SBOM: {path.name}")
            return _parse_cyclonedx_sbom(data)
        else:
            raise ValueError(
                f"Unsupported SBOM format in {path.name}. Expected SPDX 2.3/3.0 or CycloneDX 1.4+"
            )


# ============================================================================
# Format Detection
# ============================================================================


def _is_spdx_format(data: dict[str, Any]) -> bool:
    """
    Detect SPDX format by checking for required fields.

    SPDX 2.3 Structure:
    {
      "spdxVersion": "SPDX-2.3",
      "packages": [...]
    }

    SPDX 3.0 Structure (future):
    {
      "spdxVersion": "SPDX-3.0",
      "artifacts": [...]
    }
    """
    # SPDX 2.x format (most common)
    if "spdxVersion" in data and "packages" in data:
        return True

    # SPDX 2.x with Document wrapper (Rockwell format)
    if "Document" in data:
        doc = data["Document"]
        if "spdxVersion" in doc and "packages" in doc:
            return True

    return False


def _is_cyclonedx_format(data: dict[str, Any]) -> bool:
    """
    Detect CycloneDX format by checking for required fields.

    CycloneDX Structure:
    {
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "components": [...]
    }
    """
    return data.get("bomFormat") == "CycloneDX" and "specVersion" in data and "components" in data


# ============================================================================
# SPDX Parser (2.3 + 3.0)
# ============================================================================


def _parse_spdx_sbom(data: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Parse SPDX format SBOM.

    SPEC: https://spdx.github.io/spdx-spec/v2.3/package-information/

    Extracts from each package:
    - name: REQUIRED
    - versionInfo: Version string (OPTIONAL but critical)
    - supplier: Organization or Person (OPTIONAL)
    - licenseConcluded: License ID (OPTIONAL)
    - externalRefs: CPE, purl, etc. (OPTIONAL)
    """
    # Handle Document wrapper (Rockwell format)
    if "Document" in data:
        data = data["Document"]

    packages = data.get("packages", [])
    components = []

    for pkg in packages:
        component = {
            "name": pkg.get("name", "Unknown"),
            "version": pkg.get("versionInfo", "Unknown"),
            "supplier": _extract_spdx_supplier(pkg),
            "license": _extract_spdx_license(pkg),
            "cpe": None,
            "purl": None,
        }

        # Extract CPE and purl from externalRefs
        external_refs = pkg.get("externalRefs", [])
        for ref in external_refs:
            ref_type = ref.get("referenceType", "")
            ref_locator = ref.get("referenceLocator", "")

            if ref_type == "cpe23Type" or ref_type == "cpe22Type":
                component["cpe"] = ref_locator
            elif ref_type == "purl":
                component["purl"] = ref_locator

        components.append(component)

    logger.info(f"Extracted {len(components)} software components from SPDX SBOM")
    return components


def _extract_spdx_supplier(pkg: dict[str, Any]) -> str | None:
    """
    Extract supplier from SPDX package.

    SPDX Format: "Organization: Microsoft Corporation" or "Person: John Doe"
    Extract just the organization/person name.
    """
    supplier = pkg.get("supplier", "")
    if not supplier or supplier == "NOASSERTION":
        return None

    # Remove "Organization: " or "Person: " prefix
    if supplier.startswith("Organization: "):
        return str(supplier.replace("Organization: ", ""))
    elif supplier.startswith("Person: "):
        return str(supplier.replace("Person: ", ""))

    return str(supplier)


def _extract_spdx_license(pkg: dict[str, Any]) -> str | None:
    """
    Extract license from SPDX package.

    Priority: licenseConcluded > licenseDeclared > "Unknown"
    """
    # Prefer the concluded license (after analysis), then the declared one.
    # SPDX license expressions are strings; any other value names no license.
    for key in ("licenseConcluded", "licenseDeclared"):
        value = _as_optional_str(pkg.get(key))
        if value and value != "NOASSERTION":
            return value

    return None


# ============================================================================
# CycloneDX Parser (1.4+)
# ============================================================================


def _parse_cyclonedx_sbom(data: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Parse CycloneDX format SBOM.

    SPEC: https://cyclonedx.org/docs/1.6/json/#components

    Extracts from each component:
    - name: REQUIRED
    - version: Version string (OPTIONAL)
    - supplier: Nested object (OPTIONAL)
    - licenses: Array of license objects (OPTIONAL)
    - purl: Package URL in component (OPTIONAL)
    - cpe: CPE identifier (OPTIONAL)
    """
    components_data = data.get("components", [])
    components = []

    for comp in components_data:
        component = {
            "name": comp.get("name", "Unknown"),
            "version": comp.get("version", "Unknown"),
            "supplier": _extract_cyclonedx_supplier(comp),
            "license": _extract_cyclonedx_license(comp),
            "cpe": comp.get("cpe"),
            "purl": comp.get("purl"),
        }

        components.append(component)

    logger.info(f"Extracted {len(components)} software components from CycloneDX SBOM")
    return components


def _as_optional_str(value: Any) -> str | None:
    """A JSON string value, or None for anything else (an object or list names nothing)."""
    return value if isinstance(value, str) else None


def _extract_cyclonedx_supplier(comp: dict[str, Any]) -> str | None:
    """
    Extract supplier from CycloneDX component.

    CycloneDX Format:
    {
      "supplier": {
        "name": "Microsoft Corporation",
        "url": ["https://microsoft.com"]
      }
    }
    """
    supplier = comp.get("supplier", {})
    if isinstance(supplier, dict):
        return _as_optional_str(supplier.get("name"))
    return None


def _extract_cyclonedx_license(comp: dict[str, Any]) -> str | None:
    """
    Extract license from CycloneDX component.

    CycloneDX Format:
    {
      "licenses": [
        {"license": {"id": "MIT"}},
        {"license": {"name": "Custom License"}}
      ]
    }

    Returns first license ID or name.
    """
    licenses = comp.get("licenses", [])
    if not licenses:
        return None

    # Get first license
    first_license = licenses[0].get("license", {})

    # Prefer license ID (SPDX identifier)
    if "id" in first_license:
        return _as_optional_str(first_license["id"])

    # Fallback to license name
    if "name" in first_license:
        return _as_optional_str(first_license["name"])

    return None


# ============================================================================
# PHASE 2: New SBOM Validation Methods (for enhanced TF_CORE_V1)
# ============================================================================


class SbomParserExtensions:
    """
    Extended SBOM validation methods for supply chain security.

    New methods:
    - find_insecure_libraries(): Detect insecure protocols/libraries
    - validate_completeness(): Check SBOM quality metrics
    - get_license_issues(): Find GPL/proprietary license conflicts
    """

    @staticmethod
    def find_insecure_libraries(sbom_path: str) -> list[dict]:
        """
        Detect insecure protocols and libraries in SBOM.

        Returns list of dicts with: {name, version, reason}
        Used by TF-CORE-001 (No Insecure Protocols) enhancement

        Detects:
        - Telnet (telnetd, libtelnet)
        - FTP (vsftpd, proftpd, pure-ftpd)
        - HTTP-only servers (without TLS) (mini_httpd, thttpd)
        - Weak SSH (dropbear <2020.81, libssh <0.9.5)
        - SNMP v1/v2c (net-snmp without v3)
        """
        components = SbomParser.parse_sbom_file(sbom_path)

        INSECURE_PATTERNS = {
            # Telnet
            "telnetd": "Telnet protocol (unencrypted remote access)",
            "libtelnet": "Telnet library (plaintext authentication)",
            # FTP
            "vsftpd": "FTP server (unencrypted file transfer)",
            "proftpd": "ProFTPD server (supports cleartext)",
            "pure-ftpd": "Pure-FTPd server (unencrypted by default)",
            "ftpd": "FTP daemon (plaintext credentials)",
            # HTTP-only (no TLS)
            "mini_httpd": "Mini HTTP server (no TLS support)",
            "thttpd": "Tiny HTTP server (plaintext only)",
            "boa": "Boa web server (no HTTPS)",
            "lighttpd": "Lighttpd (verify TLS enabled)",  # Can support HTTPS but often misconfigured
            # Weak SSH implementations
            "dropbear": "Dropbear SSH (verify version >= 2020.81 for CVE patches)",
            "libssh": "libssh library (verify version >= 0.9.5 for CVE-2020-16135)",
            # SNMP (if not explicitly v3)
            "net-snmp": "SNMP library (verify SNMPv3 usage, not v1/v2c)",
            # NFS (often insecure by default)
            "nfs-utils": "NFS utilities (verify Kerberos auth, not AUTH_SYS)",
            # Bluetooth (insecure legacy)
            "bluez": "BlueZ Bluetooth stack (verify LE Secure Connections)",
        }

        insecure_found = []

        for component in components:
            name_lower = component["name"].lower()
            version = component["version"]

            # Check for insecure libraries
            for pattern, reason in INSECURE_PATTERNS.items():
                if pattern in name_lower:
                    insecure_found.append(
                        {
                            "name": component["name"],
                            "version": version,
                            "reason": reason,
                            "supplier": component.get("supplier", "Unknown"),
                            "remediation": "Remove or replace with secure alternative",
                        }
                    )

        return insecure_found

    @staticmethod
    def validate_completeness(sbom_path: str) -> dict:
        """
        Validate SBOM completeness and quality.

        Returns dict with: {complete, score, issues}
        Used by internal quality checks

        Quality metrics:
        - All components have versions (not "Unknown")
        - Supplier information present (>80% coverage)
        - License information present (>70% coverage)
        - CPE or purl present (>50% coverage for vulnerability matching)
        """
        components = SbomParser.parse_sbom_file(sbom_path)

        if not components:
            return {"complete": False, "score": 0.0, "issues": ["SBOM contains no components"]}

        total = len(components)
        issues = []

        # Check version coverage
        has_version = sum(1 for c in components if c["version"] not in ["Unknown", "", None])
        version_pct = (has_version / total) * 100
        if version_pct < 100:
            issues.append(f"Only {version_pct:.1f}% of components have version information")

        # Check supplier coverage
        has_supplier = sum(1 for c in components if c.get("supplier"))
        supplier_pct = (has_supplier / total) * 100
        if supplier_pct < 80:
            issues.append(
                f"Only {supplier_pct:.1f}% of components have supplier information (target: 80%)"
            )

        # Check license coverage
        has_license = sum(1 for c in components if c.get("license"))
        license_pct = (has_license / total) * 100
        if license_pct < 70:
            issues.append(
                f"Only {license_pct:.1f}% of components have license information (target: 70%)"
            )

        # Check vulnerability matching data (CPE or purl)
        has_id = sum(1 for c in components if c.get("cpe") or c.get("purl"))
        id_pct = (has_id / total) * 100
        if id_pct < 50:
            issues.append(
                f"Only {id_pct:.1f}% of components have CPE/purl for vulnerability matching (target: 50%)"
            )

        # Calculate completeness score (0.0 to 1.0)
        score = (
            (version_pct / 100) * 0.4  # 40% weight on versions
            + (supplier_pct / 100) * 0.2  # 20% weight on suppliers
            + (license_pct / 100) * 0.2  # 20% weight on licenses
            + (id_pct / 100) * 0.2  # 20% weight on IDs
        )

        complete = len(issues) == 0

        return {
            "complete": complete,
            "score": round(score, 2),
            "issues": issues,
            "metrics": {
                "total_components": total,
                "version_coverage": round(version_pct, 1),
                "supplier_coverage": round(supplier_pct, 1),
                "license_coverage": round(license_pct, 1),
                "id_coverage": round(id_pct, 1),
            },
        }

    @staticmethod
    def get_license_issues(sbom_path: str) -> list[dict]:
        """
        Find license compliance issues (GPL contamination, proprietary conflicts).

        Returns list of dicts with: {component, license, issue}
        Used by compliance validation

        Checks:
        - GPL/LGPL/AGPL in proprietary products (viral licensing)
        - GPL version mixing (GPLv2 vs GPLv3 incompatibility)
        - Missing license information for critical components
        """
        components = SbomParser.parse_sbom_file(sbom_path)

        GPL_LICENSES = ["GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0"]
        _WEAK_COPYLEFT = ["MPL-2.0", "EPL-2.0"]
        _PERMISSIVE = ["MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC"]

        license_issues = []

        gpl_components = []
        proprietary_components = []

        for component in components:
            license_id = component.get("license", "Unknown")
            name = component["name"]

            if not license_id or license_id == "Unknown":
                license_issues.append(
                    {
                        "component": name,
                        "license": "Unknown",
                        "issue": "Missing license information (compliance risk)",
                        "severity": "MEDIUM",
                    }
                )
            elif any(gpl in license_id for gpl in GPL_LICENSES):
                gpl_components.append((name, license_id))
            elif "Proprietary" in license_id or "Commercial" in license_id:
                proprietary_components.append((name, license_id))

        # Check for GPL contamination
        if gpl_components and proprietary_components:
            license_issues.append(
                {
                    "component": ", ".join([c[0] for c in gpl_components[:3]]),
                    "license": ", ".join([c[1] for c in gpl_components[:3]]),
                    "issue": f"GPL components ({len(gpl_components)}) mixed with proprietary code (viral licensing risk)",
                    "severity": "HIGH",
                }
            )

        # Check for GPL version mixing
        gpl_versions = set()
        for _comp, lic in gpl_components:
            if "GPL-2.0" in lic and "GPL-2.0-or-later" not in lic:
                gpl_versions.add("GPLv2-only")
            elif "GPL-3.0" in lic:
                gpl_versions.add("GPLv3")

        if len(gpl_versions) > 1:
            license_issues.append(
                {
                    "component": "Multiple GPL components",
                    "license": ", ".join(gpl_versions),
                    "issue": "GPLv2-only and GPLv3 are incompatible (cannot link in same binary)",
                    "severity": "HIGH",
                }
            )

        return license_issues
