# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""BOM Loader Workflow - Multi-BOM aggregation and classification.

Extracted from generate.py (Phase 1, Task 1.2) to enable:
- Reusable BOM loading logic
- Testable BOM classification
- Clear separation of concerns

Responsibilities:
    1. Load BOM files from paths
    2. Classify BOM types (SBOM, VEX, CBOM, HBOM, MBOM, etc.)
    3. Aggregate multiple BOMs into SystemInventory
    4. Extract metadata (versions, timestamps, suppliers)

Usage:
    >>> loader = BOMLoader()
    >>> inventory = loader.load_boms(
    ...     bom_paths=['sbom.json', 'vex.json', 'cbom.json'],
    ...     vendor_template={'product_identity': {...}}
    ... )
    >>> print(f"Loaded {len(inventory.bom_types)} BOM types")
"""

from pathlib import Path
from typing import Any

from techfacts.exceptions import BomError
from techfacts.validation import (
    SystemInventory,
    build_inventory_from_multiple_boms,
)


class BOMLoader:
    """
    BOM file loading and classification workflow.

    This class provides a clean interface for loading and aggregating
    multiple BOM types (SBOM, VEX, CBOM, HBOM, MBOM, SaaS, ML, OBOM).

    Design:
        - Stateless: No internal state (pure functional style)
        - Error handling: Raises descriptive exceptions
        - Performance: Caches parsed BOMs within same method call
    """

    def __init__(self) -> None:
        """Initialize BOM loader."""
        pass

    def load_boms(
        self, bom_paths: list[str], vendor_template: dict[str, Any] | None = None
    ) -> SystemInventory:
        """
        Load and aggregate multiple BOM files into SystemInventory.

        Args:
            bom_paths: List of file paths to BOM files
            vendor_template: Optional vendor-provided metadata

        Returns:
            SystemInventory with aggregated BOM data

        Raises:
            FileNotFoundError: BOM file not found
            ValueError: Invalid BOM format or no valid BOMs

        Example:
            >>> loader = BOMLoader()
            >>> inventory = loader.load_boms(
            ...     bom_paths=['sbom.json', 'vex.json'],
            ...     vendor_template={'product_identity': {'name': 'Device'}}
            ... )
            >>> print(inventory.bom_types)
            ['SBOM', 'VEX']
        """
        if not bom_paths:
            raise BomError("At least one BOM file path must be provided")

        # Validate all files exist before loading
        for bom_path in bom_paths:
            if not Path(bom_path).exists():
                raise FileNotFoundError(f"BOM file not found: {bom_path}")

        # Convert paths to BomFile objects for aggregator
        bom_files = [
            {"path": bom_path, "type": None}  # Auto-detect type
            for bom_path in bom_paths
        ]

        # Use existing build_inventory_from_multiple_boms function
        inventory = build_inventory_from_multiple_boms(
            bom_files=bom_files, vendor_template=vendor_template
        )

        return inventory

    def classify_bom_type(self, bom_path: str) -> str:
        """
        Classify BOM type from file contents.

        Detection logic:
            - SBOM: CycloneDX/SPDX with components
            - VEX: CycloneDX/CSAF with vulnerabilities
            - CBOM: CycloneDX with crypto components
            - HBOM: CycloneDX with hardware components
            - MBOM: CycloneDX with supplier metadata
            - SaaS BOM: CycloneDX with cloud services
            - ML BOM: CycloneDX with ML models
            - OBOM: CycloneDX with operational data

        Args:
            bom_path: Path to BOM file

        Returns:
            BOM type string (e.g., 'SBOM', 'VEX', 'CBOM')

        Raises:
            FileNotFoundError: BOM file not found
            ValueError: Unable to classify BOM type
        """
        from techfacts.bom.types import load_json_with_encoding

        bom_file = Path(bom_path)
        if not bom_file.exists():
            raise FileNotFoundError(f"BOM file not found: {bom_path}")

        # Use encoding-aware loader (handles UTF-16, UTF-32, UTF-8 BOM)
        bom_data = load_json_with_encoding(str(bom_file))

        # CycloneDX format detection
        if "bomFormat" in bom_data and bom_data["bomFormat"] == "CycloneDX":
            # VEX: Has vulnerabilities array
            if "vulnerabilities" in bom_data:
                return "VEX"

            # Check components for type classification
            components = bom_data.get("components", [])
            if not components:
                return "SBOM"  # Default for empty CycloneDX

            # CBOM: Has crypto components
            crypto_types = ["cryptographic-asset", "crypto-material"]
            if any(c.get("type") in crypto_types for c in components):
                return "CBOM"

            # HBOM: Has hardware components
            hardware_types = ["device", "hardware-device", "hardware"]
            if any(c.get("type") in hardware_types for c in components):
                return "HBOM"

            # MBOM: Has supplier metadata
            if any(c.get("supplier") for c in components):
                return "MBOM"

            # SaaS BOM: Has cloud service components
            if any(c.get("type") == "service" for c in components):
                return "SaaSBOM"

            # ML BOM: Has machine learning components
            ml_types = ["machine-learning-model", "ml-model"]
            if any(c.get("type") in ml_types for c in components):
                return "ML-BOM"

            # OBOM: Has operational metadata
            if "operations" in bom_data.get("metadata", {}):
                return "OBOM"

            # Default to SBOM for software components
            return "SBOM"

        # SPDX format detection
        elif "spdxVersion" in bom_data:
            return "SBOM"

        # CSAF VEX detection
        elif "document" in bom_data and "csaf_version" in bom_data.get("document", {}):
            return "VEX"

        else:
            raise BomError(f"Unable to classify BOM type for: {bom_path}")

    def extract_bom_metadata(self, bom_path: str) -> dict[str, Any]:
        """
        Extract metadata from BOM file (version, timestamp, supplier).

        Args:
            bom_path: Path to BOM file

        Returns:
            Dictionary with metadata fields

        Raises:
            FileNotFoundError: BOM file not found
        """
        from techfacts.bom.types import load_json_with_encoding

        bom_file = Path(bom_path)
        if not bom_file.exists():
            raise FileNotFoundError(f"BOM file not found: {bom_path}")

        # Use encoding-aware loader (handles UTF-16, UTF-32, UTF-8 BOM)
        bom_data = load_json_with_encoding(str(bom_file))

        metadata: dict[str, Any] = {}

        # CycloneDX metadata extraction
        if "bomFormat" in bom_data and bom_data["bomFormat"] == "CycloneDX":
            meta = bom_data.get("metadata", {})
            metadata["format"] = "CycloneDX"
            metadata["version"] = bom_data.get("specVersion")
            metadata["timestamp"] = meta.get("timestamp")

            # Component metadata
            component = meta.get("component", {})
            metadata["component_name"] = component.get("name")
            metadata["component_version"] = component.get("version")

            # Supplier metadata
            supplier = meta.get("supplier", {})
            metadata["supplier_name"] = supplier.get("name")
            metadata["supplier_url"] = (
                supplier.get("url", [{}])[0].get("url") if supplier.get("url") else None
            )

        # SPDX metadata extraction
        elif "spdxVersion" in bom_data:
            metadata["format"] = "SPDX"
            metadata["version"] = bom_data.get("spdxVersion")
            metadata["timestamp"] = bom_data.get("created")
            metadata["component_name"] = bom_data.get("name")

            # Creator metadata
            creators = bom_data.get("creationInfo", {}).get("creators", [])
            if creators:
                metadata["supplier_name"] = creators[0]

        return metadata

    def get_bom_statistics(self, inventory: SystemInventory) -> dict[str, Any]:
        """
        Generate statistics about loaded BOMs.

        Args:
            inventory: SystemInventory with loaded BOMs

        Returns:
            Dictionary with statistics

        Example:
            >>> loader = BOMLoader()
            >>> inventory = loader.load_boms(bom_paths=['sbom.json', 'vex.json'])
            >>> stats = loader.get_bom_statistics(inventory)
            >>> print(stats)
            {
                'total_boms': 2,
                'bom_types': ['SBOM', 'VEX'],
                'total_components': 237,
                'total_vulnerabilities': 5,
                'has_crypto': False
            }
        """
        stats = {
            "total_boms": len(inventory.bom_types),
            "bom_types": inventory.bom_types,
            "total_components": 0,
            "total_vulnerabilities": len(inventory.vex_statements),
            "has_crypto": inventory.cbom_ref is not None,
            "has_hardware": "HBOM" in inventory.bom_types,
            "has_manufacturing": "MBOM" in inventory.bom_types,
            "has_cloud_services": "SaaSBOM" in inventory.bom_types,
        }

        # Count components from SBOM summary
        if inventory.sbom_summary:
            stats["total_components"] = inventory.sbom_summary.get("total_components", 0)

        return stats
