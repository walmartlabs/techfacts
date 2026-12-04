# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""MBOM (CycloneDX) parser for extracting manufacturing/supplier details."""

import json
from pathlib import Path

from ..models.artifact import ManufacturingProcess, Supplier


class MbomParser:
    """Parse CycloneDX MBOM files to extract supplier and manufacturing data."""

    @staticmethod
    def parse_mbom_file(mbom_path: str) -> tuple[list[Supplier], list[ManufacturingProcess]]:
        """
        Parse a CycloneDX MBOM file and extract manufacturing data.

        Args:
            mbom_path: Path to MBOM JSON file (CycloneDX format)

        Returns:
            Tuple of (suppliers, manufacturing_processes)
        """
        mbom_file = Path(mbom_path)
        if not mbom_file.exists():
            return [], []

        try:
            with open(mbom_file) as f:
                mbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return [], []

        suppliers = []
        processes = []

        # CycloneDX MBOM has components array
        for component in mbom_data.get("components", []):
            # Extract supplier data
            supplier = MbomParser._parse_supplier(component)
            if supplier:
                suppliers.append(supplier)

            # Extract manufacturing process data
            process = MbomParser._parse_manufacturing_process(component)
            if process:
                processes.append(process)

        return suppliers, processes

    @staticmethod
    def _parse_supplier(component: dict) -> Supplier | None:
        """Parse supplier information from MBOM component."""
        component_name = component.get("name")
        if not component_name:
            return None

        # Extract supplier details
        supplier_name = "unknown"
        supplier_location = None

        if "supplier" in component:
            supplier_obj = component["supplier"]
            supplier_name = supplier_obj.get("name", "unknown")

            # Extract location from contact or address
            if "contact" in supplier_obj:
                contacts = supplier_obj["contact"]
                if contacts and len(contacts) > 0:
                    contact = contacts[0]
                    if "address" in contact:
                        addr = contact["address"]
                        # Build location string
                        parts = []
                        if "locality" in addr:
                            parts.append(addr["locality"])
                        if "country" in addr:
                            parts.append(addr["country"])
                        if parts:
                            supplier_location = ", ".join(parts)

        # Extract part number
        part_number = component.get("version", "unknown")
        for prop in component.get("properties", []):
            prop_name = prop.get("name", "").lower()
            if "part" in prop_name or "partnumber" in prop_name:
                part_number = prop.get("value", part_number)
                break

        return Supplier(
            name=supplier_name,
            part_number=part_number,
            component_name=component_name,
            location=supplier_location,
        )

    @staticmethod
    def _parse_manufacturing_process(component: dict) -> ManufacturingProcess | None:
        """Parse manufacturing process information from MBOM component."""
        # Look for process information in properties
        for prop in component.get("properties", []):
            prop_name = prop.get("name", "").lower()
            prop_value = prop.get("value", "")

            if "process" in prop_name or "manufacturing" in prop_name:
                return ManufacturingProcess(step=prop_name, description=prop_value)

        # Also check component description
        desc = component.get("description", "")
        if "process" in desc.lower() or "manufactured" in desc.lower():
            return ManufacturingProcess(step=component.get("name", "unknown"), description=desc)

        return None
