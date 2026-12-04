# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unified BOM parser with automatic format detection.

Supports both CycloneDX and SPDX formats with intelligent detection.
Uses official libraries: cyclonedx-python-lib, spdx-tools
"""

import json
from pathlib import Path
from typing import Any, Literal

BomFormat = Literal["cyclonedx", "spdx", "unknown"]


class BomFormatDetector:
    """Detect BOM format (CycloneDX vs SPDX) before parsing."""

    @staticmethod
    def detect_format(bom_path: str) -> BomFormat:
        """
        Detect BOM format by examining file structure.

        Args:
            bom_path: Path to BOM file (JSON or XML)

        Returns:
            Format identifier: "cyclonedx", "spdx", or "unknown"
        """
        file_path = Path(bom_path)
        if not file_path.exists():
            return "unknown"

        try:
            # Try JSON first
            with open(file_path) as f:
                data = json.load(f)

            # CycloneDX indicators
            if "bomFormat" in data and data["bomFormat"] == "CycloneDX":
                return "cyclonedx"
            if "specVersion" in data and "components" in data:
                # CycloneDX has specVersion + components
                return "cyclonedx"

            # SPDX indicators
            if "spdxVersion" in data or "SPDXID" in data:
                return "spdx"
            if "name" in data and "packages" in data:
                # SPDX has name + packages
                return "spdx"

            return "unknown"

        except json.JSONDecodeError:
            # Try XML detection
            try:
                with open(file_path) as f:
                    content = f.read(500)  # Read first 500 chars

                if "http://cyclonedx.org/schema" in content:
                    return "cyclonedx"
                if "http://spdx.org/rdf/terms" in content:
                    return "spdx"

            except Exception:
                pass

        return "unknown"


def load_bom_as_dict(bom_path: str) -> dict[str, Any]:
    """
    Load BOM file and normalize to common dict structure.

    Handles both CycloneDX and SPDX formats automatically.

    Args:
        bom_path: Path to BOM file

    Returns:
        Normalized dict with common structure
    """
    bom_format = BomFormatDetector.detect_format(bom_path)

    if bom_format == "cyclonedx":
        return _load_cyclonedx(bom_path)
    elif bom_format == "spdx":
        return _load_spdx(bom_path)
    else:
        # Fallback to raw JSON
        return _load_raw_json(bom_path)


def _load_raw_json(bom_path: str) -> dict[str, Any]:
    """Load a BOM file as plain JSON."""
    with open(bom_path) as f:
        data: dict[str, Any] = json.load(f)
    return data


def _load_cyclonedx(bom_path: str) -> dict[str, Any]:
    """Load CycloneDX BOM using official library."""
    try:
        # Try using cyclonedx-python-lib if available
        from cyclonedx.model.bom import Bom
        from cyclonedx.parser import JsonParser

        with open(bom_path) as f:
            parser = JsonParser()
            bom: Bom = parser.parse(f.read())

        # Convert to dict for our parsers
        return {
            "bomFormat": "CycloneDX",
            "specVersion": str(bom.version),
            "components": [_cyclonedx_component_to_dict(c) for c in bom.components],
            "services": [_cyclonedx_service_to_dict(s) for s in bom.services],
            "metadata": {
                "timestamp": bom.metadata.timestamp.isoformat()
                if bom.metadata and bom.metadata.timestamp
                else None
            },
        }
    except ImportError:
        # Fallback to raw JSON if library not available
        return _load_raw_json(bom_path)


def _load_spdx(bom_path: str) -> dict[str, Any]:
    """Load SPDX BOM and convert to CycloneDX-like structure."""
    try:
        # Try using spdx-tools if available
        from spdx_tools.spdx.model import Document
        from spdx_tools.spdx.parser.parse_anything import parse_file

        document: Document = parse_file(bom_path)

        # Convert SPDX to CycloneDX-like structure
        return {
            "bomFormat": "SPDX",
            "specVersion": document.creation_info.spdx_version,
            "components": [_spdx_package_to_component(pkg) for pkg in document.packages],
            "metadata": {
                "timestamp": document.creation_info.created.isoformat()
                if document.creation_info.created
                else None
            },
        }
    except ImportError:
        # Fallback to manual SPDX parsing
        with open(bom_path) as f:
            spdx_data = json.load(f)

        # Manual conversion
        components = []
        for pkg in spdx_data.get("packages", []):
            components.append(
                {
                    "name": pkg.get("name"),
                    "version": pkg.get("versionInfo"),
                    "type": "library",  # SPDX doesn't distinguish component types
                    "supplier": {"name": pkg.get("supplier", "").replace("Organization: ", "")},
                    "properties": [
                        {"name": k, "value": str(v)}
                        for k, v in pkg.items()
                        if k not in ["name", "versionInfo", "supplier"]
                    ],
                }
            )

        return {
            "bomFormat": "SPDX",
            "specVersion": spdx_data.get("spdxVersion"),
            "components": components,
            "metadata": {"timestamp": spdx_data.get("creationInfo", {}).get("created")},
        }


def _cyclonedx_component_to_dict(component: Any) -> dict[str, Any]:
    """Convert CycloneDX Component object to dict."""
    return {
        "name": component.name,
        "version": str(component.version) if component.version else None,
        "type": component.type.value if component.type else "library",
        "supplier": {"name": component.supplier.name if component.supplier else None},
        "cryptoProperties": _extract_crypto_properties(component),
        "properties": [{"name": p.name, "value": p.value} for p in component.properties]
        if component.properties
        else [],
    }


def _cyclonedx_service_to_dict(service: Any) -> dict[str, Any]:
    """Convert CycloneDX Service object to dict."""
    return {
        "name": service.name,
        "provider": {"name": service.provider.name if service.provider else None},
        "endpoints": [str(e) for e in service.endpoints] if service.endpoints else [],
        "authenticated": service.authenticated if hasattr(service, "authenticated") else False,
        "data": service.data if hasattr(service, "data") else [],
    }


def _spdx_package_to_component(package: Any) -> dict[str, Any]:
    """Convert SPDX Package to CycloneDX-like component."""
    return {
        "name": package.name,
        "version": package.version if hasattr(package, "version") else None,
        "type": "library",
        "supplier": {"name": package.supplier.value if package.supplier else None},
        "properties": [],
    }


def _extract_crypto_properties(component: Any) -> dict[str, Any] | None:
    """Extract crypto properties from CycloneDX component."""
    # Check if component has crypto properties
    if not hasattr(component, "properties"):
        return None

    crypto_props: dict[str, Any] = {}
    for prop in component.properties:
        if "crypto" in prop.name.lower() or "certificate" in prop.name.lower():
            crypto_props[prop.name] = prop.value

    return crypto_props if crypto_props else None
