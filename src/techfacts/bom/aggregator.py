# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
BOM Aggregator - Core logic for multi-BOM parsing and profile aggregation.

This module provides functionality to:
1. Detect BOM types from CycloneDX JSON files
2. Parse type-specific BOM content
3. Aggregate multiple BOMs into unified TechFacts profile data
"""

import re
from pathlib import Path
from typing import Any

from ..parsers.cbom_refs import describe_certificate, index_components
from ..parsers.claim_text import negates_or_defers
from ..parsers.urls import url_in_domain
from .types import BomFile, BomType, load_json_with_encoding


def detect_bom_type(bom_data: dict[str, Any]) -> BomType:
    """
    Detect BOM type from CycloneDX or SPDX structure.

    Detection strategy (priority order):
    0. SPDX - Check for SPDX format (always SBOM)
    1. VEX - Check for explicit VEX indicators
    2. SaaSBOM - Check for services array
    3. OBOM - Check metadata for operational properties (early, regardless of components)
    4. MBOM - Check for formulation array
    5. CBOM - Check for cryptographic-asset types
    6. HBOM - Check for device types with cdx:device properties (before supplier logic)
    7. MBOM - Check supplier logic with manufacturing keywords
    8. SBOM - Default for library/application components
    9. OBOM - Only data and file components, at least one of them data

    Args:
        bom_data: Parsed CycloneDX or SPDX BOM JSON

    Returns:
        BomType enum value
    """
    # 0. Check for SPDX format first (SPDX BOMs are always SBOMs)
    # SPDX 2.x format with direct spdxVersion field
    if "spdxVersion" in bom_data and "packages" in bom_data:
        return BomType.SBOM

    # SPDX 2.x with Document wrapper (Rockwell format)
    if "Document" in bom_data:
        doc = bom_data["Document"]
        if "spdxVersion" in doc and "packages" in doc:
            return BomType.SBOM

    # 1. Check for VEX documents first (CSAF VEX, CycloneDX VEX, Grype native)
    if "document" in bom_data and bom_data.get("document", {}).get("category") == "csaf_vex":
        return BomType.VEX
    if "vulnerabilities" in bom_data and bom_data.get("bomFormat") == "CycloneDX":
        # CycloneDX BOM with vulnerabilities array
        return BomType.VEX

    # Grype native JSON format: has "matches" array + "descriptor.name" == "grype"
    # Grype can output its own JSON format (not CycloneDX) with vulnerability match data.
    # Structure: {"matches": [...], "source": {...}, "distro": {...}, "descriptor": {"name": "grype", ...}}
    descriptor = bom_data.get("descriptor", {})
    if "matches" in bom_data and isinstance(descriptor, dict) and descriptor.get("name") == "grype":
        return BomType.VEX

    # 2. Check for services[] as PRIMARY content - indicates SaaSBOM
    # NOTE: BOMs can have BOTH components and services (e.g., firmware SBOM with embedded services)
    # Only classify as SaaSBOM if services are the dominant/primary content
    services = bom_data.get("services", [])
    components = bom_data.get("components", [])

    if len(services) > 0:
        # If no components, definitely SaaSBOM
        if len(components) == 0:
            return BomType.SAASBOM
        # If services significantly outnumber components (2:1 ratio), likely SaaSBOM
        if len(services) > len(components) * 2:
            return BomType.SAASBOM
        # Otherwise, defer to component-based detection (SBOM with embedded services)

    # 3. Check OBOM early - metadata OR component-level operational properties
    metadata = bom_data.get("metadata", {})
    meta_component = metadata.get("component", {})
    meta_properties = meta_component.get("properties", [])

    operational_patterns = [
        r"internal\..*\.(logging|monitoring|backup|migration|owners)",
        r"cdx:.*:operational",
    ]

    for prop in meta_properties:
        prop_name = prop.get("name", "")
        if any(re.match(pattern, prop_name) for pattern in operational_patterns):
            return BomType.OBOM

    # Also check component-level properties for operational keywords
    obom_keywords = {
        "monitoring",
        "backup",
        "logging",
        "health",
        "migration",
        "service_type",
        "audit_logging",
        "snmp",
        "watchdog",
    }
    obom_hits = 0
    for comp in components:
        for prop in comp.get("properties", []):
            prop_name = prop.get("name", "").lower()
            if any(kw in prop_name for kw in obom_keywords):
                obom_hits += 1
                break
    if obom_hits >= 2:
        return BomType.OBOM

    # 4. Check for formulation[] - indicates MBOM
    if "formulation" in bom_data and len(bom_data.get("formulation", [])) > 0:
        return BomType.MBOM

    # Components already extracted above for services check
    if not components:
        return BomType.UNKNOWN

    # Analyze component types
    component_types = [comp.get("type") for comp in components]

    # 5. Check for cryptographic-asset - indicates CBOM
    if "cryptographic-asset" in component_types:
        crypto_count = sum(1 for ct in component_types if ct == "cryptographic-asset")
        if crypto_count > len(component_types) * 0.5:  # More than 50% crypto assets
            return BomType.CBOM

    # 6. MBOM vs HBOM disambiguation for device-dominant BOMs
    # Both MBOM and HBOM have device-type components with suppliers and properties.
    # The distinguishing signal is at the property level:
    #   - MBOM properties describe manufacturing processes (part_number, assembly_process,
    #     solder_paste, reflow_profile, coating_type, traceability, material, layers)
    #   - HBOM properties describe hardware specifications (cores, frequency, capacity,
    #     speed, threads, cache, tdp, voltage, bandwidth)
    # Check manufacturing properties FIRST so HBOM's permissive check doesn't claim MBOMs.
    if "device" in component_types:
        device_count = sum(1 for ct in component_types if ct == "device")

        if device_count > len(component_types) * 0.5:
            # Scan device component properties for manufacturing vs hardware signals
            mbom_prop_keywords = {
                "part_number",
                "assembly_process",
                "solder_paste",
                "reflow_profile",
                "coating_type",
                "traceability",
                "material",
                "layers",
                "surface_finish",
                "pcb_thickness",
                "copper_weight",
                "molding_process",
                "aoi_inspection",
            }
            hbom_prop_keywords = {
                "cores",
                "frequency",
                "capacity",
                "speed",
                "threads",
                "cache",
                "tdp",
                "voltage",
                "bandwidth",
                "ram",
                "storage",
                "processor",
                "interface",
                "ports",
                "resolution",
            }

            mbom_prop_hits = 0
            hbom_prop_hits = 0
            for comp in components:
                if comp.get("type") != "device":
                    continue
                for prop in comp.get("properties", []):
                    prop_name = prop.get("name", "").lower()
                    if any(kw in prop_name for kw in mbom_prop_keywords):
                        mbom_prop_hits += 1
                    if any(kw in prop_name for kw in hbom_prop_keywords):
                        hbom_prop_hits += 1

            # MBOM: manufacturing properties dominate
            if mbom_prop_hits >= 2 and mbom_prop_hits > hbom_prop_hits:
                return BomType.MBOM

            # HBOM: hardware-spec properties dominate, or device components with any props
            has_device_props = any(
                any(
                    prop.get("name", "").startswith("cdx:device:")
                    for prop in comp.get("properties", [])
                )
                for comp in components
            )
            has_any_props = any(
                len(comp.get("properties", [])) > 0
                for comp in components
                if comp.get("type") == "device"
            )
            if has_device_props or has_any_props or hbom_prop_hits >= 2:
                return BomType.HBOM

    # 7. Check for supplier information with manufacturing keywords - indicates MBOM
    # Fallback for MBOMs without device-type components
    supplier_count = sum(1 for comp in components if comp.get("supplier"))
    if supplier_count > 0:
        component_names_lower = [comp.get("name", "").lower() for comp in components]
        mfg_keywords = ["assembly", "pcb", "housing", "enclosure", "process", "smt", "integration"]
        mfg_matches = sum(
            1 for name in component_names_lower if any(kw in name for kw in mfg_keywords)
        )
        if mfg_matches > 0:
            return BomType.MBOM

    # 8. Default to SBOM for library/application components
    if any(ct in component_types for ct in ["library", "application", "framework"]):
        return BomType.SBOM

    # 9. OBOM - runtime settings as data components, plus the files that hold
    # them. The Moxa example OBOM names its settings eth0_ip, ntp_enabled and
    # so on, with no operational keyword for step 3 to find.
    if "data" in component_types and all(ct in ("data", "file") for ct in component_types):
        return BomType.OBOM

    return BomType.UNKNOWN


# URL scheme of a SaaSBOM endpoint -> ConnectivityProfile protocol name
_SCHEME_PROTOCOLS = {"https": "HTTPS", "http": "HTTP", "mqtt": "MQTT", "mqtts": "MQTT"}


def _mbom_processes(mbom: dict[str, Any]) -> list[dict[str, str]]:
    """Manufacturing steps the MBOM states.

    Two sources: CycloneDX formulation tasks (name and description), and a
    component property whose name contains "process" (assembly_process,
    molding_process), which describes how the vendor built that component.
    """
    processes: list[dict[str, str]] = []
    for formula in mbom.get("formulation") or []:
        if not isinstance(formula, dict):
            continue
        for workflow in formula.get("workflows") or []:
            if not isinstance(workflow, dict):
                continue
            for task in workflow.get("tasks") or []:
                if (
                    isinstance(task, dict)
                    and isinstance(task.get("name"), str)
                    and task["name"].strip()
                ):
                    description = task.get("description")
                    processes.append(
                        {
                            "step": task["name"].strip(),
                            "description": description.strip()
                            if isinstance(description, str)
                            else "",
                        }
                    )
    for component in mbom.get("components") or []:
        if not isinstance(component, dict) or not isinstance(component.get("name"), str):
            continue
        for prop in component.get("properties") or []:
            if not isinstance(prop, dict):
                continue
            name, value = prop.get("name"), prop.get("value")
            if (
                isinstance(name, str)
                and "process" in name.lower()
                and isinstance(value, str)
                and value.strip()
            ):
                processes.append({"step": component["name"], "description": value.strip()})
    return processes


class BomAggregator:
    """
    Aggregates multiple BOM files into unified TechFacts profile data.

    Usage:
        aggregator = BomAggregator()
        bom_files = [
            {"path": "/path/to/sbom.json", "type": None},
            {"path": "/path/to/hbom.json", "type": "HBOM"}
        ]
        profile_data = aggregator.aggregate_boms(bom_files)
    """

    def __init__(self) -> None:
        self.sboms: list[dict[str, Any]] = []
        self.hboms: list[dict[str, Any]] = []
        self.cboms: list[dict[str, Any]] = []
        self.mboms: list[dict[str, Any]] = []
        self.saasboms: list[dict[str, Any]] = []
        self.oboms: list[dict[str, Any]] = []
        self.vexs: list[dict[str, Any]] = []  # VEX documents (CSAF VEX, CycloneDX VEX)

    def load_bom_file(self, bom_file: BomFile) -> tuple[dict[str, Any], BomType]:
        """
        Load and detect BOM type from file.

        Args:
            bom_file: BOM file specification with path and optional type

        Returns:
            Tuple of (bom_data, detected_type)
        """
        path = Path(bom_file["path"])
        if not path.exists():
            raise FileNotFoundError(f"BOM file not found: {path}")

        # Use encoding-aware loader (handles UTF-16, UTF-32, UTF-8 with BOM)
        bom_data = load_json_with_encoding(str(path))

        # Use explicit type if provided, otherwise detect
        if bom_file.get("type"):
            bom_type = BomType(bom_file["type"])
        else:
            bom_type = detect_bom_type(bom_data)

        return bom_data, bom_type

    def aggregate_boms(self, bom_files: list[BomFile]) -> dict[str, Any]:
        """
        Aggregate multiple BOM files into unified profile data.

        Args:
            bom_files: List of BOM file specifications

        Returns:
            Dictionary with profile data mapped to TechFacts SecurityProfiles:
            {
                "lifecycle": {...},  # From SBOM + MBOM
                "physical": {...},   # From HBOM
                "security": {...},   # From CBOM + SBOM
                "cloud": {...},      # From SaaSBOM
                "observability": {...},  # From OBOM
                "connectivity": {...},  # From SaaSBOM + SBOM
                "components": [...],  # All components across BOMs
                "bom_types": [...],  # List of detected BOM types
            }
        """
        # Reset aggregator state
        self.sboms = []
        self.hboms = []
        self.cboms = []
        self.mboms = []
        self.saasboms = []
        self.oboms = []
        self.vexs = []

        # Load and categorize BOMs
        detected_types = []
        for bom_file in bom_files:
            bom_data, bom_type = self.load_bom_file(bom_file)
            detected_types.append(bom_type.value)

            if bom_type == BomType.SBOM:
                self.sboms.append(bom_data)
            elif bom_type == BomType.HBOM:
                self.hboms.append(bom_data)
            elif bom_type == BomType.CBOM:
                self.cboms.append(bom_data)
            elif bom_type == BomType.MBOM:
                self.mboms.append(bom_data)
            elif bom_type == BomType.SAASBOM:
                self.saasboms.append(bom_data)
            elif bom_type == BomType.OBOM:
                self.oboms.append(bom_data)
            elif bom_type == BomType.VEX:
                self.vexs.append(bom_data)

        # Aggregate profiles from each BOM type
        profile_data = {
            "lifecycle": self._aggregate_lifecycle_profile(),
            "physical": self._aggregate_physical_profile(),
            "security": self._aggregate_security_profile(),
            "cloud": self._aggregate_cloud_profile(),
            "observability": self._aggregate_observability_profile(),
            "vulnerability_summary": self._aggregate_vulnerability_summary(),
            "connectivity": self._aggregate_connectivity_profile(),
            "compliance": self._aggregate_compliance_profile(),
            "components": self._aggregate_all_components(),
            "bom_types": detected_types,
        }

        return profile_data

    def _get_bom_components(self, bom_data: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Extract components/packages from BOM (supports both CycloneDX and SPDX formats).

        Args:
            bom_data: BOM dictionary (CycloneDX or SPDX)

        Returns:
            List of normalized component dictionaries
        """
        # CycloneDX format
        if "components" in bom_data:
            bom_components: list[dict[str, Any]] = bom_data.get("components", [])
            return bom_components

        # SPDX format with direct packages field
        if "packages" in bom_data:
            # Convert SPDX packages to CycloneDX-like component format
            packages = bom_data.get("packages", [])
            components = []
            for pkg in packages:
                component = {
                    "name": pkg.get("name"),
                    "version": pkg.get("versionInfo"),
                    "type": "library",  # SPDX doesn't specify type, default to library
                    "purl": pkg.get("externalRefs", [{}])[0].get("referenceLocator")
                    if pkg.get("externalRefs")
                    else None,
                }
                # Extract license from SPDX format
                license_concluded = pkg.get("licenseConcluded")
                license_declared = pkg.get("licenseDeclared")
                if license_concluded or license_declared:
                    component["licenses"] = [
                        {"license": {"id": license_concluded or license_declared}}
                    ]
                components.append(component)
            return components

        # SPDX format with Document wrapper (Rockwell format)
        if "Document" in bom_data:
            doc = bom_data["Document"]
            if "packages" in doc:
                # Convert SPDX packages to CycloneDX-like component format
                packages = doc.get("packages", [])
                components = []
                for pkg in packages:
                    component = {
                        "name": pkg.get("name"),
                        "version": pkg.get("versionInfo"),
                        "type": "library",  # SPDX doesn't specify type, default to library
                        "purl": pkg.get("externalRefs", [{}])[0].get("referenceLocator")
                        if pkg.get("externalRefs")
                        else None,
                    }
                    # Extract license from SPDX format
                    license_concluded = pkg.get("licenseConcluded")
                    license_declared = pkg.get("licenseDeclared")
                    if license_concluded or license_declared:
                        component["licenses"] = [
                            {"license": {"id": license_concluded or license_declared}}
                        ]
                    components.append(component)
                return components

        return []

    def _aggregate_lifecycle_profile(self) -> dict[str, Any]:
        """Aggregate LifecycleProfile from SBOM + MBOM."""
        profile: dict[str, Any] = {
            "installed_packages": [],
            "licenses": [],
            "critical_components": [],  # P0-3: Component metadata with external refs
            "suppliers": [],  # From MBOM
            "manufacturing_processes": [],  # From MBOM
        }

        # Track all components for criticality ranking
        all_components = []

        # Extract software packages from SBOMs (supports both CycloneDX and SPDX)
        for sbom in self.sboms:
            components = self._get_bom_components(sbom)
            for comp in components:
                if comp.get("type") in ["library", "application", "framework"]:
                    package = {
                        "name": comp.get("name"),
                        "version": comp.get("version"),
                        "purl": comp.get("purl"),
                        "cpe": comp.get("cpe"),
                        "type": comp.get("type"),
                    }

                    # Extract licenses
                    licenses = comp.get("licenses", [])
                    for lic in licenses:
                        if "license" in lic:
                            lic_id = lic["license"].get("id") or lic["license"].get("name")
                            if lic_id and lic_id not in profile["licenses"]:
                                profile["licenses"].append(lic_id)

                    profile["installed_packages"].append(package)

                    # P0-3: Extract component metadata for critical components
                    component_metadata = self._extract_component_metadata(comp)
                    if component_metadata:
                        all_components.append(component_metadata)

        # Select critical components — include all components with vulnerability-matchable
        # identifiers (CPE/PURL), prioritized by enrichment quality.  Limit raised from 20
        # to accommodate real-world SBOMs (100-500+ components).
        critical_components = self._prioritize_critical_components(all_components, limit=500)
        profile["critical_components"] = critical_components

        # Extract suppliers from HBOMs (hardware suppliers)
        for hbom in self.hboms:
            components = hbom.get("components", [])
            for comp in components:
                if comp.get("type") == "device":
                    supplier_obj = comp.get("supplier", {})
                    supplier_name = supplier_obj.get("name")
                    if supplier_name:
                        # Extract part number from bom-ref or name
                        part_number = comp.get("bom-ref", comp.get("name", "N/A"))

                        supplier = {
                            "name": supplier_name,
                            "component_name": comp.get("name", "N/A"),
                            "part_number": part_number,
                            "location": supplier_obj.get("url", ["Unknown"])[0]
                            if isinstance(supplier_obj.get("url"), list)
                            else supplier_obj.get("url", "Unknown"),
                        }
                        profile["suppliers"].append(supplier)

        # Extract suppliers and manufacturing processes from MBOMs
        for mbom in self.mboms:
            # Extract components with suppliers (MBOM uses components, not formulation)
            components = mbom.get("components", [])
            for comp in components:
                supplier_obj = comp.get("supplier", {})
                supplier_name = supplier_obj.get("name")
                if supplier_name:
                    # Extract part number from properties
                    part_number = comp.get("version", "N/A")
                    properties = comp.get("properties", [])
                    for prop in properties:
                        if prop.get("name") == "part_number":
                            part_number = prop.get("value", part_number)
                            break

                    supplier = {
                        "name": supplier_name,
                        "component_name": comp.get("name", "N/A"),
                        "part_number": part_number,
                        "location": supplier_obj.get("url", ["Unknown"])[0]
                        if isinstance(supplier_obj.get("url"), list)
                        else supplier_obj.get("url", "Unknown"),
                    }
                    profile["suppliers"].append(supplier)

            profile["manufacturing_processes"].extend(_mbom_processes(mbom))

        return profile

    def _aggregate_physical_profile(self) -> dict[str, Any]:
        """Aggregate PhysicalProfile from HBOM."""
        profile: dict[str, Any] = {
            "hardware_components": [],
            "power_requirements": [],  # Array of power requirement specs
            "environmental_specs": {},
            "certifications": [],
            "hardware_certifications": [],  # P1-5: Quick cert summary for badges
        }

        # Track unique certifications for badge display
        cert_types = set()

        for hbom in self.hboms:
            components = hbom.get("components", [])
            for comp in components:
                if comp.get("type") == "device":
                    # Map HBOM component to HardwareComponent model schema
                    hw_component = {
                        "name": comp.get("name", "Unknown Component"),
                        "part_number": comp.get(
                            "bom-ref", comp.get("name", "N/A")
                        ),  # Use bom-ref as part number fallback
                        "supplier": comp.get("supplier", {}).get("name", "Unknown Supplier"),
                        "version": comp.get("version", None),
                        "specifications": {},  # Changed from properties to specifications
                    }

                    # Extract device properties into specifications dict
                    # Support both prefixed (cdx:device:*) and non-prefixed property names
                    properties = comp.get("properties", [])
                    for prop in properties:
                        prop_name = prop.get("name", "")
                        prop_value = prop.get("value")

                        # Handle both "cdx:device:processor" and "processor" formats
                        if prop_name.startswith("cdx:device:"):
                            key = prop_name.replace("cdx:device:", "")
                        else:
                            # Accept non-prefixed properties directly
                            key = prop_name

                        # Add to specifications if we have a key and value
                        if key and prop_value is not None:
                            hw_component["specifications"][key] = prop_value

                            # Map to profile-level fields
                            # Note: power_requirements needs structured data (input_type, voltage_range, etc.)
                            # Individual component power specs stay in hardware_components[].specifications
                            # Profile-level power_requirements should come from vendor template or BOM metadata
                            if key in ["temperature", "humidity"]:
                                profile["environmental_specs"][key] = prop_value
                            elif "certification" in key.lower():
                                if prop_value not in profile["certifications"]:
                                    profile["certifications"].append(prop_value)

                                # P1-5: Extract certification type for badges
                                cert_value_lower = str(prop_value).lower()
                                if "fcc" in cert_value_lower:
                                    cert_types.add("FCC")
                                elif "ce" in cert_value_lower:
                                    cert_types.add("CE")
                                elif "ul" in cert_value_lower:
                                    cert_types.add("UL")
                                elif "rohs" in cert_value_lower:
                                    cert_types.add("RoHS")
                                elif "atex" in cert_value_lower:
                                    cert_types.add("ATEX")
                                elif "iecex" in cert_value_lower:
                                    cert_types.add("IECEx")
                                elif "fips" in cert_value_lower:
                                    cert_types.add("FIPS")

                    # Only add hardware component if it has specifications
                    if hw_component["specifications"]:
                        profile["hardware_components"].append(hw_component)

        # Convert set to sorted list for consistent display
        if cert_types:
            profile["hardware_certifications"] = sorted(cert_types)

        return profile

    def _aggregate_security_profile(self) -> dict[str, Any]:
        """Aggregate SecurityProfile from CBOM + SBOM."""
        profile: dict[str, Any] = {
            "encryption_algorithms": [],
            "certificates": [],
            "protocols": [],
            "crypto_libraries": [],
            "cryptographic_assets": [],  # All CBOM components for transparency validation
        }

        # Extract cryptographic assets from CBOMs
        for cbom in self.cboms:
            components = cbom.get("components", [])
            index = index_components(cbom)
            for comp in components:
                if comp.get("type") == "cryptographic-asset":
                    crypto_props = comp.get("cryptoProperties", {})
                    asset_type = crypto_props.get("assetType")

                    # Track all crypto assets for transparency validation (TF-CORE-015)
                    profile["cryptographic_assets"].append(
                        {
                            "bom_ref": comp.get("bom-ref"),
                            "algorithm_name": comp.get("name", ""),
                            "asset_type": asset_type,
                            "description": comp.get("description", ""),
                        }
                    )

                    if asset_type == "algorithm":
                        algo_props = crypto_props.get("algorithmProperties", {})
                        algorithm = {
                            "name": comp.get("name"),
                            "primitive": algo_props.get("primitive"),
                            "parameter_set": algo_props.get("parameterSetIdentifier"),
                            "crypto_functions": algo_props.get("cryptoFunctions", []),
                            "execution_environment": algo_props.get("executionEnvironment"),
                        }
                        profile["encryption_algorithms"].append(algorithm)

                    elif asset_type == "certificate":
                        # Key size, curve and signature algorithm come from the
                        # components the certificate references; values the CBOM
                        # does not state stay None.
                        certificate = describe_certificate(comp, index)
                        if certificate["subject"]:
                            profile["certificates"].append(certificate)

                    elif asset_type == "protocol":
                        protocol = {
                            "name": comp.get("name"),
                            "version": comp.get("version"),
                        }
                        profile["protocols"].append(protocol)

        # Extract crypto libraries from SBOMs
        crypto_lib_patterns = [
            r"openssl",
            r"libgcrypt",
            r"mbedtls",
            r"wolfssl",
            r"botan",
            r"nacl",
            r"libsodium",
            r"cryptography",
            r"bouncy.*castle",
        ]

        for sbom in self.sboms:
            components = sbom.get("components", [])
            for comp in components:
                comp_name = comp.get("name", "").lower()
                if any(re.search(pattern, comp_name) for pattern in crypto_lib_patterns):
                    profile["crypto_libraries"].append(
                        {
                            "name": comp.get("name"),
                            "version": comp.get("version"),
                            "purl": comp.get("purl"),
                        }
                    )

        return profile

    def _aggregate_cloud_profile(self) -> dict[str, Any]:
        """Aggregate CloudProfile from SaaSBOM."""
        profile: dict[str, Any] = {
            "cloud_services": [],  # Changed from "services" to match CloudProfile model
            "data_classifications": [],
            "endpoints": [],
            "authenticated_services": [],  # P1-6
            "trust_boundary_crossing_services": [],  # P1-6
        }

        for saasbom in self.saasboms:
            services = saasbom.get("services", [])
            for service in services:
                service_name = service.get("name")
                authenticated = service.get("authenticated")
                trust_boundary = service.get("x-trust-boundary")

                # Extract provider name from nested provider object
                provider_obj = service.get("provider", {})
                provider_name = (
                    provider_obj.get("name", "Unknown")
                    if isinstance(provider_obj, dict)
                    else str(provider_obj)
                )

                # Extract data types from data array (convert dicts to simple classification strings)
                data_list = service.get("data", [])
                data_types = []
                for data_item in data_list:
                    if isinstance(data_item, dict):
                        # Extract classification field as the data type
                        classification = data_item.get("classification")
                        if classification:
                            data_types.append(classification)
                    elif isinstance(data_item, str):
                        data_types.append(data_item)

                svc = {
                    "name": service_name,
                    "provider": provider_name,  # Now a string, not a dict
                    "endpoints": service.get("endpoints", []),
                    "authenticated": authenticated,
                    "trust_boundary": trust_boundary,
                    "data_types": data_types,  # Now list of strings, not list of dicts
                }

                profile["cloud_services"].append(svc)
                profile["endpoints"].extend(service.get("endpoints", []))

                # P1-6: Track authenticated services
                if authenticated and service_name:
                    profile["authenticated_services"].append(service_name)

                # P1-6: Track trust boundary crossing services
                if trust_boundary and service_name:
                    profile["trust_boundary_crossing_services"].append(service_name)

                # Collect data classifications
                for classification in data_types:
                    if classification and classification not in profile["data_classifications"]:
                        profile["data_classifications"].append(classification)

        return profile

    def _aggregate_observability_profile(self) -> dict[str, Any]:
        """Aggregate ObservabilityProfile from OBOM."""
        profile: dict[str, Any] = {
            "logging": {},
            "monitoring": {},
            "time_sync": {},
            "operational_properties": [],
            "operational_context": {},  # P2-8: Structured operational metadata
        }

        for obom in self.oboms:
            # Extract operational properties from metadata
            metadata = obom.get("metadata", {})
            component = metadata.get("component", {})
            properties = component.get("properties", [])

            for prop in properties:
                prop_name = prop.get("name", "")
                prop_value = prop.get("value")

                profile["operational_properties"].append(
                    {
                        "name": prop_name,
                        "value": prop_value,
                    }
                )

                # P2-8: Extract operational context from internal.* properties
                if prop_name.startswith("internal.deployment."):
                    key = prop_name.replace("internal.deployment.", "")
                    if key == "environment":
                        profile["operational_context"]["deployment_environment"] = prop_value
                    elif key == "region":
                        profile["operational_context"]["deployment_region"] = prop_value
                elif prop_name.startswith("internal.owners."):
                    key = prop_name.replace("internal.owners.", "")
                    if key == "team":
                        profile["operational_context"]["owner_team"] = prop_value
                    elif key == "email":
                        profile["operational_context"]["owner_email"] = prop_value
                elif prop_name.startswith("internal.backup."):
                    key = prop_name.replace("internal.backup.", "")
                    if key == "strategy":
                        profile["operational_context"]["backup_strategy"] = prop_value
                elif prop_name.startswith("internal.migration."):
                    key = prop_name.replace("internal.migration.", "")
                    if key == "plan":
                        profile["operational_context"]["migration_plan"] = prop_value
                elif prop_name == "internal.cost-center":
                    profile["operational_context"]["cost_center"] = prop_value
                elif prop_name == "internal.monitoring-dashboard":
                    profile["operational_context"]["monitoring_dashboard_url"] = prop_value
                elif prop_name == "internal.runbook":
                    profile["operational_context"]["runbook_url"] = prop_value

                # Map to existing structured fields
                elif "logging" in prop_name.lower():
                    key = prop_name.split(".")[-1]
                    profile["logging"][key] = prop_value
                elif "monitoring" in prop_name.lower():
                    key = prop_name.split(".")[-1]
                    profile["monitoring"][key] = prop_value
                elif "ntp" in prop_name.lower() or "time" in prop_name.lower():
                    key = prop_name.split(".")[-1]
                    profile["time_sync"][key] = prop_value

        return profile

    def _aggregate_vulnerability_summary(self) -> dict[str, Any] | None:
        """Aggregate VulnerabilitySummary from VEX documents.

        Parses CSAF VEX and CycloneDX VEX formats to extract vulnerability details.
        Returns None if no VEX documents available.
        """
        if not self.vexs:
            return None

        summary: dict[str, Any] = {
            "total_vulnerabilities": 0,
            "affected": 0,
            "not_affected": 0,
            "under_investigation": 0,
            "fixed": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "sample_cves": [],
            "detailed_vulnerabilities": [],
        }

        for vex in self.vexs:
            # CSAF VEX format (industry standard for vendor security advisories)
            if "document" in vex and vex.get("document", {}).get("category") == "csaf_vex":
                vulnerabilities = vex.get("vulnerabilities", [])
                summary["total_vulnerabilities"] += len(vulnerabilities)

                for vuln in vulnerabilities:
                    cve_id = vuln.get("cve", "UNKNOWN")

                    # Add to sample CVEs (limit to 10)
                    if len(summary["sample_cves"]) < 10 and cve_id != "UNKNOWN":
                        summary["sample_cves"].append(cve_id)

                    # Count by product status
                    product_status = vuln.get("product_status", {})
                    if product_status.get("fixed"):
                        summary["fixed"] += 1
                    elif product_status.get("known_affected"):
                        summary["affected"] += 1
                    elif product_status.get("known_not_affected"):
                        summary["not_affected"] += 1
                    elif product_status.get("under_investigation"):
                        summary["under_investigation"] += 1

                    # Extract CVSS score and severity
                    scores = vuln.get("scores", [])
                    cvss_score = None
                    cvss_vector = None
                    severity = None

                    for score in scores:
                        if "cvss_v3" in score:
                            cvss_data = score["cvss_v3"]
                            cvss_score = cvss_data.get("baseScore")
                            cvss_vector = cvss_data.get("vectorString")
                            severity = cvss_data.get("baseSeverity", "").lower()
                            break

                    # Count by severity
                    if severity == "critical":
                        summary["critical_count"] += 1
                    elif severity == "high":
                        summary["high_count"] += 1
                    elif severity == "medium":
                        summary["medium_count"] += 1
                    elif severity == "low":
                        summary["low_count"] += 1

                    # Extract threat description
                    threats = vuln.get("threats", [])
                    threat_description = None
                    if threats:
                        threat_description = threats[0].get("details")

                    # Extract remediation guidance
                    remediations = vuln.get("remediations", [])
                    remediation_guidance = None
                    for remediation in remediations:
                        if remediation.get("category") == "vendor_fix":
                            remediation_guidance = remediation.get("details")
                            break

                    # Extract references
                    references = []
                    for ref in vuln.get("references", []):
                        ref_url = ref.get("url", "")
                        ref_type = "other"
                        if url_in_domain(ref_url, "nvd.nist.gov"):
                            ref_type = "nvd"
                        elif url_in_domain(ref_url, "cisa.gov") or "ics-cert" in ref_url.lower():
                            ref_type = "ics_cert"
                        elif "cert-portal" in ref_url or "advisory" in ref_url.lower():
                            ref_type = "vendor_advisory"

                        references.append(
                            {
                                "type": ref_type,
                                "summary": ref.get("summary", "Reference"),
                                "url": ref_url,
                            }
                        )

                    # Determine analysis state from product_status
                    analysis_state = None
                    if product_status.get("fixed"):
                        analysis_state = "resolved"
                    elif product_status.get("known_affected"):
                        analysis_state = "affected"
                    elif product_status.get("known_not_affected"):
                        analysis_state = "not_affected"
                    elif product_status.get("under_investigation"):
                        analysis_state = "in_triage"

                    # Build detailed vulnerability
                    detailed_vuln = {
                        "cve_id": cve_id,
                        "severity": severity or "unknown",
                    }

                    # Add optional fields only if present
                    if cvss_score is not None:
                        detailed_vuln["cvss_score"] = cvss_score
                    if cvss_vector:
                        detailed_vuln["cvss_vector"] = cvss_vector
                    if threat_description:
                        detailed_vuln["threat_description"] = threat_description
                    if remediation_guidance:
                        detailed_vuln["remediation_guidance"] = remediation_guidance
                    if references:
                        detailed_vuln["references"] = references
                    if analysis_state:
                        detailed_vuln["analysis_state"] = analysis_state

                    summary["detailed_vulnerabilities"].append(detailed_vuln)

            # CycloneDX VEX format (standard for grype, trivy, syft-generated VEX)
            elif "vulnerabilities" in vex and vex.get("bomFormat") == "CycloneDX":
                vulnerabilities = vex.get("vulnerabilities", [])

                # Deduplicate CVEs: VEX scanners (grype, trivy) create separate entries
                # for each package instance (e.g., 4 Go stdlib instances = 4 entries per CVE).
                # We merge duplicates, combining their affected_components lists.
                seen_cves: dict[str, int] = {}  # CVE ID -> index in detailed_vulnerabilities

                for vuln in vulnerabilities:
                    # Extract basic info from CycloneDX VEX
                    vuln_id = vuln.get("id", "UNKNOWN")

                    # Extract affected components and their ecosystems
                    affects = vuln.get("affects", [])
                    affected_components = []
                    affected_ecosystems = set()
                    for affect in affects:
                        ref = affect.get("ref", "")
                        affected_components.append(ref)
                        # Extract ecosystem from PURL: "pkg:<ecosystem>/..."
                        ecosystem = self._extract_ecosystem_from_purl(ref)
                        if ecosystem:
                            affected_ecosystems.add(ecosystem)

                    # Check if this CVE was already seen (duplicate from different package instance)
                    if vuln_id in seen_cves and vuln_id != "UNKNOWN":
                        # Merge: add new affected_components to existing entry
                        existing = summary["detailed_vulnerabilities"][seen_cves[vuln_id]]
                        existing_components = existing.get("affected_components", [])
                        for comp in affected_components:
                            if comp not in existing_components:
                                existing_components.append(comp)
                        existing["affected_components"] = existing_components[:20]  # Cap at 20
                        # Merge ecosystems
                        existing_ecosystems = set(existing.get("affected_ecosystems", []))
                        existing_ecosystems.update(affected_ecosystems)
                        existing["affected_ecosystems"] = sorted(existing_ecosystems)
                        continue  # Skip duplicate - don't double-count

                    # First occurrence of this CVE
                    if len(summary["sample_cves"]) < 10 and vuln_id != "UNKNOWN":
                        if vuln_id not in summary["sample_cves"]:
                            summary["sample_cves"].append(vuln_id)

                    summary["total_vulnerabilities"] += 1

                    # Extract ratings for severity and CVSS
                    ratings = vuln.get("ratings", [])
                    severity = None
                    cvss_score = None
                    cvss_vector = None
                    if ratings:
                        severity = ratings[0].get("severity", "").lower()
                        cvss_score = ratings[0].get("score")
                        cvss_vector = ratings[0].get("vector")
                        if severity == "critical":
                            summary["critical_count"] += 1
                        elif severity == "high":
                            summary["high_count"] += 1
                        elif severity == "medium":
                            summary["medium_count"] += 1
                        elif severity == "low":
                            summary["low_count"] += 1

                    # Extract analysis state (CycloneDX VEX analysis object)
                    analysis = vuln.get("analysis", {})
                    analysis_state = analysis.get(
                        "state"
                    )  # e.g., "exploitable", "in_triage", "not_affected", "resolved"
                    analysis_justification = analysis.get("justification")
                    # analysis.get("detail") — available for future VEX enrichment

                    # Map CycloneDX analysis.state to normalized states
                    normalized_state = None
                    if analysis_state == "resolved":
                        normalized_state = "resolved"
                        summary["fixed"] += 1
                    elif analysis_state == "exploitable":
                        normalized_state = "affected"
                        summary["affected"] += 1
                    elif analysis_state == "not_affected":
                        normalized_state = "not_affected"
                        summary["not_affected"] += 1
                    elif analysis_state == "in_triage":
                        normalized_state = "in_triage"
                        summary["under_investigation"] += 1
                    elif analysis_state == "false_positive":
                        normalized_state = "not_affected"
                        summary["not_affected"] += 1

                    # Extract description
                    description = vuln.get("description", "")

                    # Extract source info
                    source = vuln.get("source", {})
                    source_name = source.get("name", "")
                    # source.get("url", "") — available for future enrichment

                    # Build references from advisories
                    references = []
                    advisories = vuln.get("advisories", [])
                    for advisory in advisories:
                        ref_url = advisory.get("url", "")
                        ref_type = "other"
                        if url_in_domain(ref_url, "nvd.nist.gov"):
                            ref_type = "nvd"
                        elif url_in_domain(ref_url, "github.com", path="/advisories"):
                            ref_type = "github_advisory"
                        elif url_in_domain(ref_url, "cisa.gov"):
                            ref_type = "ics_cert"
                        references.append(
                            {
                                "type": ref_type,
                                "summary": advisory.get("title", "Advisory"),
                                "url": ref_url,
                            }
                        )

                    # Build detailed vulnerability entry (matching CSAF handler structure)
                    detailed_vuln = {
                        "cve_id": vuln_id,
                        "severity": severity or "unknown",
                    }

                    # Add optional fields only if present
                    if cvss_score is not None:
                        detailed_vuln["cvss_score"] = cvss_score
                    if cvss_vector:
                        detailed_vuln["cvss_vector"] = cvss_vector
                    if description:
                        detailed_vuln["threat_description"] = description[
                            :500
                        ]  # Limit description length
                    if normalized_state:
                        detailed_vuln["analysis_state"] = normalized_state
                    if analysis_justification:
                        detailed_vuln["analysis_justification"] = analysis_justification
                    if affected_components:
                        detailed_vuln["affected_components"] = affected_components[:20]
                    if affected_ecosystems:
                        detailed_vuln["affected_ecosystems"] = sorted(affected_ecosystems)
                    if references:
                        detailed_vuln["references"] = references[:5]  # Limit to 5 refs per vuln
                    if source_name:
                        detailed_vuln["source"] = source_name

                    # Track this CVE for deduplication
                    seen_cves[vuln_id] = len(summary["detailed_vulnerabilities"])
                    summary["detailed_vulnerabilities"].append(detailed_vuln)

                # Build ecosystem breakdown from deduplicated vulnerabilities
                ecosystem_counts: dict[str, int] = {}
                for dv in summary["detailed_vulnerabilities"]:
                    for eco in dv.get("affected_ecosystems", []):
                        ecosystem_counts[eco] = ecosystem_counts.get(eco, 0) + 1
                if ecosystem_counts:
                    summary["ecosystem_breakdown"] = ecosystem_counts

            # Grype native JSON format (grype's own output, not CycloneDX)
            # Structure: {"matches": [...], "descriptor": {"name": "grype"}, "source": {...}}
            elif (
                "matches" in vex
                and isinstance(vex.get("descriptor", {}), dict)
                and vex.get("descriptor", {}).get("name") == "grype"
            ):
                matches = vex.get("matches", [])

                # Deduplicate CVEs (same CVE can match multiple packages)
                seen_cves = {}  # CVE ID -> index in detailed_vulnerabilities

                for match in matches:
                    vulnerability = match.get("vulnerability", {})
                    vuln_id = vulnerability.get("id", "UNKNOWN")

                    # Extract severity and CVSS from vulnerability data
                    severity = vulnerability.get("severity", "").lower()
                    cvss_entries = vulnerability.get("cvss", [])
                    cvss_score = None
                    cvss_vector = None
                    if cvss_entries:
                        # Prefer CVSS v3 over v2
                        for cvss in cvss_entries:
                            version = cvss.get("version", "")
                            if "3" in str(version):
                                cvss_score = cvss.get("metrics", {}).get("baseScore")
                                cvss_vector = cvss.get("vector")
                                break
                        if cvss_score is None and cvss_entries:
                            cvss_score = cvss_entries[0].get("metrics", {}).get("baseScore")
                            cvss_vector = cvss_entries[0].get("vector")

                    # Also check nested fix info
                    fix = vulnerability.get("fix", {})
                    fix_state = fix.get("state", "")  # "fixed", "not-fixed", "wont-fix", "unknown"
                    fix_versions = fix.get("versions", [])

                    # Extract affected package info from artifact
                    artifact = match.get("artifact", {})
                    pkg_name = artifact.get("name", "")
                    pkg_version = artifact.get("version", "")
                    pkg_type = artifact.get("type", "")
                    pkg_purl = artifact.get("purl", "")
                    pkg_language = artifact.get("language", "")

                    # Extract ecosystem from PURL or language
                    affected_ecosystems = set()
                    ecosystem = self._extract_ecosystem_from_purl(pkg_purl)
                    if ecosystem:
                        affected_ecosystems.add(ecosystem)
                    elif pkg_language:
                        affected_ecosystems.add(pkg_language.lower())
                    elif pkg_type:
                        # Map Grype package types to ecosystems
                        type_to_eco = {
                            "rpm": "rpm",
                            "deb": "deb",
                            "apk": "apk",
                            "npm": "npm",
                            "gem": "gem",
                            "python": "pypi",
                            "go-module": "golang",
                            "java-archive": "maven",
                            "dotnet": "nuget",
                            "rust-crate": "cargo",
                        }
                        mapped_eco = type_to_eco.get(pkg_type, pkg_type)
                        affected_ecosystems.add(mapped_eco)

                    affected_component = f"{pkg_name}@{pkg_version}" if pkg_version else pkg_name

                    # Check for dedup (same CVE from different package instances)
                    if vuln_id in seen_cves and vuln_id != "UNKNOWN":
                        existing = summary["detailed_vulnerabilities"][seen_cves[vuln_id]]
                        existing_components = existing.get("affected_components", [])
                        if affected_component and affected_component not in existing_components:
                            existing_components.append(affected_component)
                        existing["affected_components"] = existing_components[:20]
                        existing_ecosystems = set(existing.get("affected_ecosystems", []))
                        existing_ecosystems.update(affected_ecosystems)
                        existing["affected_ecosystems"] = sorted(existing_ecosystems)
                        continue

                    # First occurrence of this CVE
                    summary["total_vulnerabilities"] += 1

                    if len(summary["sample_cves"]) < 10 and vuln_id != "UNKNOWN":
                        if vuln_id not in summary["sample_cves"]:
                            summary["sample_cves"].append(vuln_id)

                    # Count by severity
                    if severity == "critical":
                        summary["critical_count"] += 1
                    elif severity == "high":
                        summary["high_count"] += 1
                    elif severity == "medium":
                        summary["medium_count"] += 1
                    elif severity == "low":
                        summary["low_count"] += 1
                    elif severity == "negligible":
                        summary["low_count"] += 1

                    # Map fix state to analysis state
                    if fix_state == "fixed":
                        summary["fixed"] += 1
                        analysis_state = "resolved"
                    elif fix_state == "not-fixed":
                        summary["affected"] += 1
                        analysis_state = "affected"
                    elif fix_state == "wont-fix":
                        summary["not_affected"] += 1
                        analysis_state = "not_affected"
                    else:
                        summary["under_investigation"] += 1
                        analysis_state = "in_triage"

                    # Extract description
                    description = vulnerability.get("description", "")

                    # Extract data source / match type
                    match_details = match.get("matchDetails", [])
                    source_name = ""
                    if match_details:
                        source_name = match_details[0].get("matcher", "")

                    # Build URLs from related vulnerabilities
                    references = []
                    related = vulnerability.get("relatedVulnerabilities", [])
                    for rel in related[:3]:
                        rel_id = rel.get("id", "")
                        data_source = rel.get("dataSource", "")
                        if data_source:
                            ref_type = "other"
                            if url_in_domain(data_source, "nvd.nist.gov"):
                                ref_type = "nvd"
                            elif url_in_domain(data_source, "github.com", path="/advisories"):
                                ref_type = "github_advisory"
                            references.append(
                                {"type": ref_type, "summary": rel_id, "url": data_source}
                            )

                    # Build detailed vulnerability entry
                    detailed_vuln = {
                        "cve_id": vuln_id,
                        "severity": severity or "unknown",
                    }

                    if cvss_score is not None:
                        detailed_vuln["cvss_score"] = cvss_score
                    if cvss_vector:
                        detailed_vuln["cvss_vector"] = cvss_vector
                    if description:
                        detailed_vuln["threat_description"] = description[:500]
                    if analysis_state:
                        detailed_vuln["analysis_state"] = analysis_state
                    if affected_component:
                        detailed_vuln["affected_components"] = [affected_component]
                    if affected_ecosystems:
                        detailed_vuln["affected_ecosystems"] = sorted(affected_ecosystems)
                    if references:
                        detailed_vuln["references"] = references[:5]
                    if source_name:
                        detailed_vuln["source"] = source_name
                    if fix_versions:
                        detailed_vuln["remediation_guidance"] = (
                            f"Fixed in: {', '.join(fix_versions)}"
                        )

                    seen_cves[vuln_id] = len(summary["detailed_vulnerabilities"])
                    summary["detailed_vulnerabilities"].append(detailed_vuln)

                # Build ecosystem breakdown from deduplicated Grype vulnerabilities
                ecosystem_counts = {}
                for dv in summary["detailed_vulnerabilities"]:
                    for eco in dv.get("affected_ecosystems", []):
                        ecosystem_counts[eco] = ecosystem_counts.get(eco, 0) + 1
                if ecosystem_counts:
                    summary["ecosystem_breakdown"] = ecosystem_counts

        return summary

    @staticmethod
    def _extract_ecosystem_from_purl(purl: str) -> str | None:
        """Extract package ecosystem from a PURL (Package URL).

        PURLs follow the format: pkg:<type>/<namespace>/<name>@<version>?...
        Examples:
            pkg:golang/stdlib@1.20.12 → "golang"
            pkg:npm/express@4.17.1 → "npm"
            pkg:pypi/requests@2.28.0 → "pypi"
            pkg:maven/org.apache/commons@1.0 → "maven"

        Returns the ecosystem type string, or None if PURL is malformed.
        """
        if not purl or not purl.startswith("pkg:"):
            return None
        try:
            # Remove "pkg:" prefix, then split on "/" to get type
            remainder = purl[4:]
            # URL-decode common patterns (e.g., %3A → :, %40 → @)
            ecosystem = remainder.split("/")[0]
            # Strip any query parameters that leaked into the type
            ecosystem = ecosystem.split("?")[0].split("#")[0]
            return ecosystem.lower() if ecosystem else None
        except (IndexError, ValueError):
            return None

    def _aggregate_connectivity_profile(self) -> dict[str, Any]:
        """Aggregate ConnectivityProfile from SaaSBOM + SBOM."""
        profile: dict[str, Any] = {
            "network_protocols": [],
            "exposed_ports": [],
            "services": [],
        }

        # SaaSBOM services are what the product calls: their endpoints name
        # protocols it uses, never ports it listens on. exposed_ports feeds
        # TF-NET-001, which demands an inbound rule for each one.
        for saasbom in self.saasboms:
            for service in saasbom.get("services") or []:
                if not isinstance(service, dict):
                    continue
                for endpoint in service.get("endpoints") or []:
                    if not isinstance(endpoint, str) or "://" not in endpoint:
                        continue
                    protocol = _SCHEME_PROTOCOLS.get(endpoint.split("://", 1)[0].strip().lower())
                    if protocol and protocol not in profile["network_protocols"]:
                        profile["network_protocols"].append(protocol)

        # Extract network libraries from SBOM
        network_lib_patterns = [
            r"libcurl",
            r"requests",
            r"urllib",
            r"axios",
            r"fetch",
            r"grpc",
            r"protobuf",
            r"zeromq",
            r"nanomsg",
        ]

        for sbom in self.sboms:
            components = sbom.get("components", [])
            for comp in components:
                comp_name = comp.get("name", "").lower()
                if any(re.search(pattern, comp_name) for pattern in network_lib_patterns):
                    profile["services"].append(
                        {
                            "library": comp.get("name"),
                            "version": comp.get("version"),
                        }
                    )

        return profile

    def _aggregate_compliance_profile(self) -> dict[str, Any]:
        """Aggregate ComplianceProfile from CBOM + metadata across all BOMs.

        Extracts:
        - Crypto standards compliance from CBOM (FIPS 140-2/3, etc.)
        - Security certifications from metadata
        - Regulatory compliance from metadata
        """
        profile: dict[str, Any] = {
            "regulatory_certifications": [],
            "security_standards_compliance": [],
        }

        # Extract crypto standards compliance from CBOMs
        for cbom in self.cboms:
            components = cbom.get("components", [])
            for comp in components:
                if comp.get("type") == "cryptographic-asset":
                    crypto_props = comp.get("cryptoProperties", {})

                    # Check for FIPS compliance in algorithm properties
                    if crypto_props.get("assetType") == "algorithm":
                        algo_props = crypto_props.get("algorithmProperties", {})
                        cert_level = algo_props.get("certificationLevel")
                        if cert_level:
                            # FIPS 140-2/140-3 certified algorithms
                            # Handle both string and list formats
                            cert_levels = (
                                [cert_level] if isinstance(cert_level, str) else cert_level
                            )
                            for level in cert_levels:
                                if isinstance(level, str) and (
                                    "fips" in level.lower() or "140" in level
                                ):
                                    if "fips_140" not in profile["security_standards_compliance"]:
                                        profile["security_standards_compliance"].append("fips_140")
                                    break

                    # Check for certificate compliance standards
                    if crypto_props.get("assetType") == "certificate":
                        # X.509 certificates — certificateProperties available via
                        # crypto_props.get("certificateProperties", {}) but not added to
                        # security_standards_compliance (X.509 is a format, not a standard).
                        pass

        # Extract certifications from metadata across all BOM types
        all_boms = self.sboms + self.hboms + self.cboms + self.mboms + self.saasboms + self.oboms

        for bom in all_boms:
            metadata = bom.get("metadata", {})

            # Check for certifications in metadata properties
            properties = metadata.get("properties", [])
            for prop in properties:
                prop_name = prop.get("name", "").lower()
                prop_value = prop.get("value", "")

                # Regulatory certifications (FCC, CE, UL, etc.)
                if "certification" in prop_name or "certified" in prop_name:
                    if prop_value and prop_value not in profile["regulatory_certifications"]:
                        profile["regulatory_certifications"].append(prop_value)

                # Security standards (IEC 62443, ISO 27001, etc.). The value
                # becomes a compliance claim, so text that names a standard
                # without claiming it ("not compliant with IEC 62443") is skipped.
                elif "standard" in prop_name or "compliance" in prop_name:
                    if not isinstance(prop_value, str) or negates_or_defers(prop_value):
                        continue
                    # Map to standardized values
                    value_lower = prop_value.lower()
                    if "iec 62443" in value_lower or "iec62443" in value_lower:
                        if "iec_62443" not in profile["security_standards_compliance"]:
                            profile["security_standards_compliance"].append("iec_62443")
                    elif "iso 27001" in value_lower or "iso27001" in value_lower:
                        if "iso_27001" not in profile["security_standards_compliance"]:
                            profile["security_standards_compliance"].append("iso_27001")
                    elif "nist" in value_lower and "800-53" in value_lower:
                        if "nist_800_53" not in profile["security_standards_compliance"]:
                            profile["security_standards_compliance"].append("nist_800_53")
                    elif "cis" in value_lower and "benchmark" in value_lower:
                        if "cis_benchmarks" not in profile["security_standards_compliance"]:
                            profile["security_standards_compliance"].append("cis_benchmarks")

            # Check component-level properties for compliance data
            # IMPORTANT: Only check properties with certification-related names.
            # Do NOT scan arbitrary property values (e.g., syft:package:foundBy,
            # syft:location:0:path) as substring matching causes false positives
            # like "module" matching "ul", "service" matching "ce".
            import re

            cert_property_names = {
                "certification",
                "certified",
                "compliance",
                "regulatory",
                "safety",
            }
            cert_patterns = [
                re.compile(
                    r"\bUL\s*\d", re.IGNORECASE
                ),  # UL followed by number: "UL 60950", "UL508A"
                re.compile(r"\bFCC\b", re.IGNORECASE),  # FCC as whole word
                re.compile(
                    r"\bCE\b"
                ),  # CE as whole word (case-sensitive to avoid "ce" in "service")
                re.compile(r"\bATEX\b", re.IGNORECASE),  # ATEX certification
                re.compile(r"\bIECEx\b", re.IGNORECASE),  # IECEx certification
                re.compile(r"\bRoHS\b", re.IGNORECASE),  # RoHS compliance
                re.compile(r"\bREACH\b", re.IGNORECASE),  # REACH compliance
            ]
            components = bom.get("components", [])
            for comp in components:
                comp_properties = comp.get("properties", [])
                for prop in comp_properties:
                    prop_name = prop.get("name", "").lower()
                    prop_value = prop.get("value", "")

                    # Only check properties whose name indicates certification/compliance
                    if not any(cn in prop_name for cn in cert_property_names):
                        continue

                    # Use regex word-boundary matching to avoid false positives
                    for pattern in cert_patterns:
                        if (
                            pattern.search(prop_value)
                            and prop_value not in profile["regulatory_certifications"]
                        ):
                            profile["regulatory_certifications"].append(prop_value)
                            break

        return profile

    def _aggregate_all_components(self) -> list[dict[str, Any]]:
        """Aggregate all components across all BOM types."""
        all_components = []

        all_boms = self.sboms + self.hboms + self.cboms + self.mboms + self.saasboms + self.oboms

        for bom in all_boms:
            components = bom.get("components", [])
            for comp in components:
                all_components.append(
                    {
                        "name": comp.get("name"),
                        "version": comp.get("version"),
                        "type": comp.get("type"),
                        "bom_ref": comp.get("bom-ref"),
                    }
                )

        return all_components

    def _extract_component_metadata(self, component: dict[str, Any]) -> dict[str, Any] | None:
        """
        Extract component metadata for P0-3, P2-7, P2-9.

        Args:
            component: CycloneDX component dict

        Returns:
            ComponentMetadata dict or None if component lacks enrichment data
        """
        # Extract CPE — primary key for NVD vulnerability matching
        cpe = component.get("cpe")

        # Extract additional CPE variants from syft:cpe23 properties
        # (syft generates alternative vendor/product name CPE combinations
        # that catch more CVEs due to inconsistent NVD naming conventions)
        all_cpes = []
        if cpe:
            all_cpes.append(cpe)
        for prop in component.get("properties", []):
            if prop.get("name") == "syft:cpe23":
                cpe_val = prop.get("value")
                if cpe_val and cpe_val not in all_cpes:
                    all_cpes.append(cpe_val)

        # Extract package ecosystem/language for scoped advisory database lookups
        ecosystem = None
        purl = component.get("purl", "")
        if purl and purl.startswith("pkg:"):
            # Extract ecosystem from PURL scheme (e.g., "pkg:nuget/..." → "nuget")
            ecosystem = purl[4:].split("/")[0] if "/" in purl[4:] else None
        # Fall back to syft:package:language property
        if not ecosystem:
            for prop in component.get("properties", []):
                if prop.get("name") == "syft:package:language":
                    ecosystem = prop.get("value")
                    break

        # P0-3: Extract external references (VCS, docs, issue tracker, distribution)
        external_refs = []
        for ref in component.get("externalReferences", []):
            ref_type = ref.get("type")
            url = ref.get("url")
            comment = ref.get("comment")

            if url and ref_type in [
                "vcs",
                "documentation",
                "issue-tracker",
                "distribution",
                "website",
                "mailing-list",
            ]:
                external_refs.append({"type": ref_type, "url": url, "comment": comment})

        # P2-7: Extract hashes
        hashes = []
        for hash_data in component.get("hashes", []):
            alg = hash_data.get("alg")
            content = hash_data.get("content")

            if alg and content:
                hashes.append({"algorithm": alg, "value": content})

        # P2-9: Extract evidence
        evidence_data = component.get("evidence", {})
        evidence = None
        if evidence_data:
            licenses = []
            for lic in evidence_data.get("licenses", []):
                if "license" in lic:
                    lic_id = lic["license"].get("id") or lic["license"].get("name")
                    if lic_id:
                        licenses.append(lic_id)

            copyright_statements = evidence_data.get("copyright", [])
            occurrence_locations = [
                occ.get("location")
                for occ in evidence_data.get("occurrences", [])
                if occ.get("location")
            ]

            if licenses or copyright_statements or occurrence_locations:
                evidence = {
                    "licenses": licenses if licenses else None,
                    "copyright_statements": copyright_statements if copyright_statements else None,
                    "occurrence_locations": occurrence_locations if occurrence_locations else None,
                }

        # Extract license from component.licenses (primary source)
        license_str = None
        for lic in component.get("licenses", []):
            if "license" in lic:
                license_str = lic["license"].get("id") or lic["license"].get("name")
                break

        # Include component if it has ANY useful identification or enrichment data.
        # Previously this gate required externalReferences/hashes/evidence, which
        # excluded most real-world SBOMs (syft/trivy output rarely has those).
        # CPE and PURL are critical for vulnerability matching and should qualify.
        has_identifiers = bool(cpe or purl or all_cpes)
        has_enrichment = bool(external_refs or hashes or evidence)
        if not (has_identifiers or has_enrichment):
            return None

        return {
            "name": component.get("name"),
            "version": component.get("version"),
            "purl": component.get("purl"),
            "cpe": cpe,
            "cpes": all_cpes if len(all_cpes) > 1 else None,
            "ecosystem": ecosystem,
            "component_type": component.get("type"),
            "license": license_str,
            "external_references": external_refs if external_refs else None,
            "hashes": hashes if hashes else None,
            "evidence": evidence,
        }

    def _prioritize_critical_components(
        self, components: list[dict[str, Any]], limit: int = 500
    ) -> list[dict[str, Any]]:
        """
        Prioritize and rank components for inclusion in TechFacts artifact.

        All components with vulnerability-matchable identifiers (CPE, PURL) are
        included so downstream scanners can perform NVD/OVD lookups against the
        artifact without needing the raw SBOM.

        Ranking criteria (highest priority first):
        1. Components with CPE strings (NVD vulnerability matching)
        2. Components with external VCS references (supply chain verification)
        3. Components with cryptographic hashes (integrity verification)
        4. Components with evidence data (license compliance)
        5. Components with PURL (OSV/GitHub Advisory matching)

        Args:
            components: List of ComponentMetadata dicts
            limit: Maximum components to return (default 500 to cover real-world SBOMs)

        Returns:
            Sorted list of top N critical components
        """

        def score_component(comp: dict[str, Any]) -> int:
            score = 0

            # +10 for VCS reference (supply chain provenance)
            ext_refs = comp.get("external_references") or []
            if any(ref.get("type") == "vcs" for ref in ext_refs):
                score += 10

            # +7 for CPE (NVD vulnerability matching key)
            if comp.get("cpe"):
                score += 7

            # +3 for multiple CPE variants (broader NVD coverage)
            if comp.get("cpes"):
                score += 3

            # +5 for any external reference
            if ext_refs:
                score += 5

            # +8 for hashes (integrity verification)
            if comp.get("hashes"):
                score += 8

            # +3 for evidence (license compliance)
            if comp.get("evidence"):
                score += 3

            # +1 for PURL (OSV/GitHub Advisory matching)
            if comp.get("purl"):
                score += 1

            # +2 for common critical packages (heuristic)
            name = comp.get("name", "").lower()
            critical_patterns = [
                "openssl",
                "gnutls",
                "curl",
                "ssh",
                "crypto",
                "kernel",
                "systemd",
                "glibc",
                "python",
                "node",
                "nginx",
                "apache",
                "postgres",
                "mysql",
                "redis",
            ]
            if any(pattern in name for pattern in critical_patterns):
                score += 2

            return score

        # Score and sort components
        scored_components = [(comp, score_component(comp)) for comp in components]
        scored_components.sort(key=lambda x: x[1], reverse=True)

        # Return top N components with non-zero scores
        return [comp for comp, score in scored_components[:limit] if score > 0]
