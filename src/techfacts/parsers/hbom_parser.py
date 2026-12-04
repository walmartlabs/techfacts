# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""HBOM (CycloneDX) parser for extracting hardware component details."""

import json
from pathlib import Path

from ..models.artifact import HardwareComponent


class HbomParser:
    """Parse CycloneDX HBOM files to extract hardware component data."""

    @staticmethod
    def parse_hbom_file(hbom_path: str) -> list[HardwareComponent]:
        """
        Parse a CycloneDX HBOM file and extract hardware components.

        Args:
            hbom_path: Path to HBOM JSON file (CycloneDX format)

        Returns:
            List of HardwareComponent models
        """
        hbom_file = Path(hbom_path)
        if not hbom_file.exists():
            return []

        try:
            with open(hbom_file) as f:
                hbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        components = []

        # CycloneDX HBOM has components array
        for component in hbom_data.get("components", []):
            hw_component = HbomParser._parse_hardware_component(component)
            if hw_component:
                components.append(hw_component)

        return components

    @staticmethod
    def _parse_hardware_component(component: dict) -> HardwareComponent | None:
        """Parse a single hardware component from HBOM."""
        name = component.get("name")
        if not name:
            return None

        # Extract version/part number
        version = component.get("version")
        part_number = version or "unknown"

        # Look for part number in properties
        for prop in component.get("properties", []):
            prop_name = prop.get("name", "").lower()
            if "part" in prop_name or "partnumber" in prop_name:
                part_number = prop.get("value", part_number)
                break

        # Extract supplier
        supplier = "unknown"
        if "supplier" in component:
            supplier_obj = component["supplier"]
            supplier = supplier_obj.get("name", "unknown")

        # Extract specifications from properties
        specifications = {}
        for prop in component.get("properties", []):
            prop_name = prop.get("name")
            prop_value = prop.get("value")
            if prop_name and prop_value:
                # Skip internal properties
                if not prop_name.startswith("_"):
                    specifications[prop_name] = prop_value

        return HardwareComponent(
            name=name,
            part_number=part_number,
            supplier=supplier,
            version=version,
            specifications=specifications if specifications else None,
        )
