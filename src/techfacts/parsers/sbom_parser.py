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
