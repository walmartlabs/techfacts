# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
File-based data loaders for TechFacts v2.0 (Static Aggregator Architecture).

This module replaces runtime inspection with static file loading.
Vendors pre-generate SBOM/VEX files with their choice of tools (syft, trivy, grype).
TechFacts loads and analyzes these artifacts without requiring Docker/root access.

Architecture: "Embrace and Extend" - reference ecosystem tools, don't replace them.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NoReturn

from techfacts.exceptions import BomError
from techfacts.sbom_summary import parse_cyclonedx_sbom, parse_spdx_sbom


@dataclass
class SystemInventory:
    """
    Inventory of system configuration loaded from static files.

    Replaces runtime discovery - all data comes from pre-generated vendor artifacts:
    - SBOM (syft/trivy/cdxgen) - component inventory
    - VEX (grype/trivy) - vulnerability context
    - Vendor template - product metadata, network intent, governance
    - Network data (optional) - runtime port/connection data
    """

    # Core data sources (file paths)
    sbom_ref: str | None = None  # Path to SBOM file
    sbom_format: str | None = None  # cyclonedx, spdx
    vex_ref: str | None = None  # Path to VEX file
    vex_format: str | None = None  # cyclonedx-vex, csaf, openvex
    cbom_ref: str | None = None  # Path to CBOM file (crypto BOM)

    # Parsed SBOM summary (lightweight)
    sbom_summary: dict[str, Any] | None = None

    # Network data (from SBOM or optional runtime data file)
    listening_ports: list[dict[str, Any]] = field(default_factory=list)
    exposed_ports: list[int] = field(default_factory=list)  # From SBOM metadata

    # Vendor declarations (from vendor template)
    vendor_declarations: dict[str, Any] = field(default_factory=dict)
    declared_network_intent: dict[str, Any] = field(default_factory=dict)
    declared_hardening: dict[str, Any] = field(default_factory=dict)

    # Vulnerability data (from VEX)
    vex_statements: list[dict[str, Any]] = field(default_factory=list)

    # Multi-BOM aggregation data (from BOM aggregator)
    profile_data: dict[str, Any] | None = (
        None  # Aggregated profile data from SBOM+HBOM+CBOM+MBOM+SaaSBOM+OBOM
    )
    bom_types: list[str] = field(default_factory=list)  # List of detected BOM types

    # Legacy fields (deprecated in v2.0 but kept for backward compatibility)
    services: dict[str, Any] = field(default_factory=dict)
    kernel_settings: dict[str, Any] = field(default_factory=dict)
    security_modules: list[str] = field(default_factory=list)

    def declared_profile(self, name: str) -> dict[str, Any]:
        """Return the filled-in fields of one security profile in the vendor template.

        Finds the profile where ``template_profiles`` says the template lists
        it, as ``ArtifactBuilder`` does. Fields left empty or still holding a
        ``TODO`` placeholder are omitted. Returns ``{}`` when the profile is absent.
        """
        profile = template_section(template_profiles(self.vendor_declarations), name)
        return {key: value for key, value in profile.items() if not is_unfilled(value)}


def template_section(container: Any, name: str) -> dict[str, Any]:
    """Return ``container[name]`` when it is an object of fields, else {}.

    A vendor template can hold null, text or a list where a section belongs
    ("cloud": "n/a"). Readers treat such a section as absent.
    """
    value = container.get(name) if isinstance(container, dict) else None
    return value if isinstance(value, dict) else {}


def template_items(container: Any, name: str) -> list[dict[str, Any]]:
    """Return the objects in the ``container[name]`` list, such as network rules.

    Gives [] when the value is not a list and skips items that are not objects.
    """
    value = container.get(name) if isinstance(container, dict) else None
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def template_profiles(template: dict[str, Any]) -> dict[str, Any]:
    """Return the part of a vendor template that lists the security profiles.

    Templates list profiles under ``security_profiles``. A template without
    that section, or with something other than an object there, lists them
    at the top level.
    """
    profiles = template.get("security_profiles")
    return profiles if isinstance(profiles, dict) else template


_UNFILLED_WORDS = frozenset({"tbd", "tba", "to be determined", "unknown"})


def is_unfilled(value: Any) -> bool:
    """Whether a template answer is not filled in.

    None, blank text, text that starts with TODO ("TODO: Your company name"
    is a hint, not a vendor name) and the words TBD, TBA, "to be
    determined" and "unknown" all mean the vendor has not answered. Every
    reader of a template uses this rule, so a placeholder never becomes a
    claim in the artifact or a pass in a checker.
    """
    if value is None:
        return True
    if isinstance(value, str):
        text = value.strip()
        return not text or text.upper().startswith("TODO") or text.casefold() in _UNFILLED_WORDS
    return False


def split_answers(text: str) -> list[str]:
    """The answers in comma-separated text, without the unanswered items.

    "TLSv1.2, TLSv1.3" holds two answers and "TBD" none. A TODO item holds
    none and ends the list: the hint after TODO often lists examples
    ("TODO: e.g., ISO 27001, SOC 2"), and those are not the vendor's answers.
    """
    answers = []
    for item in text.split(","):
        item = item.strip()
        if item.upper().startswith("TODO"):
            break
        if not is_unfilled(item):
            answers.append(item)
    return answers


_YES = frozenset({"true", "yes", "1", "on", "enabled", "supported", "required"})
_NO = frozenset({"false", "no", "0", "off", "disabled", "none", "n/a", "na", "not supported"})
# A note may follow the answer: "true - configurable", "Yes, via security.txt"
_ANSWER_END = re.compile("\\s*[-\u2013\u2014]\\s+|\\s*[,;(]")


def parse_yes_no(value: Any) -> bool | None:
    """Read a yes or no answer from a vendor template.

    Accepts booleans, the numbers 1 and 0, and words such as "Yes", "false"
    or "N/A", alone or followed by a note. Returns None for any other value,
    such as "Planned", "TBD", 2 or an empty string, so an unclear answer
    never counts as yes.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        answers: dict[float, bool] = {1: True, 0: False}
        return answers.get(value)  # NaN and 2 match neither key
    if not isinstance(value, str):
        return None
    answer = _ANSWER_END.split(value.strip().lower(), maxsplit=1)[0].strip()
    if answer in _YES:
        return True
    if answer in _NO:
        return False
    return None


def load_sbom_from_file(sbom_path: str, generate_summary: bool = True) -> dict[str, Any]:
    """
    Load SBOM from file (CycloneDX or SPDX format).

    Args:
        sbom_path: Path to SBOM JSON file
        generate_summary: Whether to generate lightweight summary metadata

    Returns:
        Dict with 'format', 'data', and optionally 'summary' keys

    Raises:
        FileNotFoundError: SBOM file not found
        BomError: The file is not a JSON object (BomError is a ValueError)
        ValueError: Unsupported SBOM format
    """
    from techfacts.bom.types import load_json_with_encoding

    sbom_file = Path(sbom_path)
    if not sbom_file.exists():
        raise FileNotFoundError(f"SBOM file not found: {sbom_path}")

    # Use encoding-aware loader (handles UTF-16, UTF-32, UTF-8 BOM)
    sbom_data = load_json_with_encoding(str(sbom_file))

    # Detect format
    if "bomFormat" in sbom_data and sbom_data["bomFormat"] == "CycloneDX":
        sbom_format = "cyclonedx"
        summary = parse_cyclonedx_sbom(sbom_data) if generate_summary else None
    elif "spdxVersion" in sbom_data:
        sbom_format = "spdx"
        summary = parse_spdx_sbom(sbom_data) if generate_summary else None
    else:
        raise ValueError(f"Unsupported SBOM format in {sbom_path}. Expected CycloneDX or SPDX.")

    return {"format": sbom_format, "data": sbom_data, "summary": summary}


def load_vex_from_file(vex_path: str) -> dict[str, Any]:
    """
    Load VEX document from file.

    Supported formats:
    - CycloneDX VEX (JSON)
    - CSAF VEX 2.0 (JSON)
    - OpenVEX (JSON)

    Args:
        vex_path: Path to VEX JSON file

    Returns:
        Dict with 'format', 'data', and 'statements' keys

    Raises:
        FileNotFoundError: VEX file not found
        BomError: The file is not a JSON object (BomError is a ValueError)
        ValueError: Unsupported VEX format
    """
    from techfacts.bom.types import load_json_with_encoding

    vex_file = Path(vex_path)
    if not vex_file.exists():
        raise FileNotFoundError(f"VEX file not found: {vex_path}")

    # Use encoding-aware loader (handles UTF-16, UTF-32, UTF-8 BOM)
    vex_data = load_json_with_encoding(str(vex_file))

    # Detect VEX format
    if "bomFormat" in vex_data and vex_data["bomFormat"] == "CycloneDX":
        vex_format = "cyclonedx-vex"
        # CycloneDX VEX uses 'vulnerabilities' array
        statements = vex_data.get("vulnerabilities", [])
    elif "document" in vex_data and "csaf_version" in vex_data.get("document", {}):
        vex_format = "csaf"
        # CSAF uses 'vulnerabilities' array at root
        statements = vex_data.get("vulnerabilities", [])
    elif "@context" in vex_data and "openvex" in str(vex_data.get("@context", "")).lower():
        vex_format = "openvex"
        # OpenVEX uses 'statements' array
        statements = vex_data.get("statements", [])
    else:
        raise ValueError(
            f"Unsupported VEX format in {vex_path}. Expected CycloneDX VEX, CSAF, or OpenVEX."
        )

    return {"format": vex_format, "data": vex_data, "statements": statements}


def load_network_data_from_file(network_data_path: str) -> dict[str, Any]:
    """
    Load optional runtime network data from file.

    This is vendor-provided runtime data (not required).
    Useful if vendor captures actual port/connection data in their build pipeline.

    Expected format:
    {
        "listening_ports": [
            {"port": 443, "protocol": "tcp", "service": "https", "process": "nginx"}
        ],
        "connections": [
            {"dest": "time.google.com", "port": 123, "protocol": "udp"}
        ]
    }

    Args:
        network_data_path: Path to network data JSON file

    Returns:
        Dict with listening_ports and connections

    Raises:
        FileNotFoundError: Network data file not found
        json.JSONDecodeError: Invalid JSON format
    """
    network_file = Path(network_data_path)
    if not network_file.exists():
        raise FileNotFoundError(f"Network data file not found: {network_data_path}")

    with open(network_file) as f:
        network_data: dict[str, Any] = json.load(f)
        return network_data


def extract_network_info_from_sbom(sbom_data: dict[str, Any], sbom_format: str) -> dict[str, Any]:
    """
    Extract network-related metadata from SBOM.

    CycloneDX SBOMs may include exposed ports in metadata.
    This provides a baseline for network intent validation.

    Args:
        sbom_data: Parsed SBOM JSON
        sbom_format: 'cyclonedx' or 'spdx'

    Returns:
        Dict with 'exposed_ports' list
    """
    network_info: dict[str, Any] = {"exposed_ports": [], "services": []}

    if sbom_format == "cyclonedx":
        # Check metadata for exposed ports
        metadata = sbom_data.get("metadata", {})
        component = metadata.get("component", {})

        # Some tools add exposed ports to component properties
        properties = component.get("properties", [])
        for prop in properties:
            if prop.get("name") == "exposedPorts":
                # Format: "443/tcp,80/tcp"
                ports_str = prop.get("value", "")
                for port_spec in ports_str.split(","):
                    if "/" in port_spec:
                        port_num, protocol = port_spec.split("/")
                        network_info["exposed_ports"].append(
                            {"port": int(port_num), "protocol": protocol}
                        )

        # Check for service components
        components = sbom_data.get("components", [])
        for comp in components:
            if comp.get("type") == "application":
                network_info["services"].append(comp.get("name", "unknown"))

    return network_info


def build_inventory_from_files(
    sbom_path: str,
    vendor_template: dict[str, Any] | None = None,
    vex_path: str | None = None,
    network_data_path: str | None = None,
    generate_sbom_summary: bool = True,
) -> SystemInventory:
    """
    Build SystemInventory from pre-generated static files.

    This is the core v2.0 function that replaces runtime discovery.
    No Docker daemon, no root access, no subprocess calls.

    Args:
        sbom_path: Path to CycloneDX or SPDX SBOM file (required)
        vendor_template: Vendor-provided product metadata and declarations (optional)
        vex_path: Path to VEX document (optional, Tier 3)
        network_data_path: Path to runtime network data (optional)
        generate_sbom_summary: Whether to generate lightweight SBOM summary

    Returns:
        SystemInventory populated from static files

    Raises:
        FileNotFoundError: Required files not found
        ValueError: Invalid file formats

    Example:
        >>> inventory = build_inventory_from_files(
        ...     sbom_path="sbom.cyclonedx.json",
        ...     vendor_template={"network_intent": {...}},
        ...     vex_path="vex.json"
        ... )
    """
    inventory = SystemInventory()

    # Load SBOM (required)
    sbom_data = load_sbom_from_file(sbom_path, generate_summary=generate_sbom_summary)
    inventory.sbom_ref = sbom_path
    inventory.sbom_format = sbom_data["format"]
    inventory.sbom_summary = sbom_data.get("summary")

    # Extract network info from SBOM
    network_info = extract_network_info_from_sbom(sbom_data["data"], sbom_data["format"])
    inventory.exposed_ports = [p["port"] for p in network_info["exposed_ports"]]

    # Load vendor template (highly recommended)
    if vendor_template:
        inventory.vendor_declarations = vendor_template
        inventory.declared_network_intent = vendor_template.get("network_intent", {})
        inventory.declared_hardening = vendor_template.get("hardening_profile", {})

    # Load VEX (optional, Tier 3)
    if vex_path:
        vex_data = load_vex_from_file(vex_path)
        inventory.vex_ref = vex_path
        inventory.vex_format = vex_data["format"]
        inventory.vex_statements = vex_data["statements"]

    # Load runtime network data (optional)
    if network_data_path:
        network_data = load_network_data_from_file(network_data_path)
        inventory.listening_ports = network_data.get("listening_ports", [])

    return inventory


def _refuse_repeated_bom_types(typed_files: list[tuple[dict[str, Any], str]]) -> None:
    """Raise BomError when two files share a BOM type.

    An inventory describes one component, and a component's
    lifecycle.bom_references names one file of each BOM type. A second file of
    a type would add its packages, parts or vulnerabilities under a reference
    that names only the first. Files of unknown type do not count here.
    """
    from techfacts.bom.types import BomType

    names_by_type: dict[str, list[str]] = {}
    for bom_file, bom_type in typed_files:
        if bom_type != BomType.UNKNOWN.value:
            names_by_type.setdefault(bom_type, []).append(Path(bom_file["path"]).name)
    repeated = [
        f"{len(names)} {bom_type} files ({', '.join(names)})"
        for bom_type, names in names_by_type.items()
        if len(names) > 1
    ]
    if repeated:
        raise BomError(
            f"Got {' and '.join(repeated)}. An artifact reads one file of each BOM type: "
            "pass one of each, or generate a separate artifact for each file."
        )


def build_inventory_from_multiple_boms(
    bom_files: list[dict[str, Any]],
    vendor_template: dict[str, Any] | None = None,
    vex_path: str | None = None,
    network_data_path: str | None = None,
) -> SystemInventory:
    """
    Build SystemInventory from multiple BOM files (SBOM, HBOM, CBOM, MBOM, SaaSBOM, OBOM, VEX).

    This function aggregates multiple BOM types into unified TechFacts SecurityProfiles.
    Use this for complex products with hardware, cryptography, manufacturing, cloud BOMs, and VEX.

    Args:
        bom_files: List of BOM file specifications [{'path': str, 'type': Optional[str]}]
                   type can be: 'SBOM', 'HBOM', 'CBOM', 'MBOM', 'SaaSBOM', 'OBOM', 'VEX', or None (auto-detect)
        vendor_template: Vendor-provided product metadata and declarations (optional)
        vex_path: Path to VEX document (optional, Tier 3)
        network_data_path: Path to runtime network data (optional)

    Returns:
        SystemInventory populated with aggregated profile data from all BOMs

    Raises:
        FileNotFoundError: Required BOM files not found
        ValueError: Invalid BOM formats or no BOMs provided

    Example:
        >>> inventory = build_inventory_from_multiple_boms(
        ...     bom_files=[
        ...         {'path': 'sbom.json', 'type': None},  # Auto-detect
        ...         {'path': 'hbom.json', 'type': 'HBOM'},
        ...         {'path': 'cbom.json', 'type': 'CBOM'},
        ...         {'path': 'vex.json', 'type': 'VEX'}
        ...     ],
        ...     vendor_template={'network_intent': {...}}
        ... )
    """
    from techfacts.bom.aggregator import BomAggregator
    from techfacts.bom.types import BomFile

    if not bom_files:
        raise ValueError("At least one BOM file must be provided")

    inventory = SystemInventory()

    # Aggregate ALL BOMs (including VEX) into unified profile data
    # The aggregator will handle VEX detection and vulnerability parsing
    aggregator = BomAggregator()
    typed_bom_files: list[BomFile] = [
        {"path": bom_file["path"], "type": bom_file.get("type")} for bom_file in bom_files
    ]
    profile_data = aggregator.aggregate_boms(typed_bom_files)

    inventory.profile_data = profile_data
    inventory.bom_types = profile_data.get("bom_types", [])

    # The aggregator detects each file's type from its content (an explicit 'type' in a
    # bom_files entry wins) and lists the types in bom_files order. Pick every reference
    # below by that type and never by file name: uploads sit under temp names and vendors
    # name files as they like, so a name check silently drops the SBOM, VEX or CBOM.
    typed_files = list(zip(bom_files, inventory.bom_types, strict=True))
    _refuse_repeated_bom_types(typed_files)

    # Set the SBOM reference (the only SBOM file, if any)
    # Uses encoding-aware loader to handle UTF-16/UTF-32 encoded files
    from techfacts.bom.types import load_json_with_encoding

    def _detect_sbom_format_and_set(bom_path_str: str) -> None:
        """Detect SBOM format from file and set inventory attributes."""
        inventory.sbom_ref = bom_path_str
        # Detect format using encoding-aware loader (handles UTF-16, UTF-32, UTF-8 BOM)
        bom_data = load_json_with_encoding(bom_path_str)
        if "spdxVersion" in bom_data or (
            "Document" in bom_data and "spdxVersion" in bom_data.get("Document", {})
        ):
            inventory.sbom_format = "spdx"
        elif "bomFormat" in bom_data and bom_data["bomFormat"] == "CycloneDX":
            inventory.sbom_format = "cyclonedx"
        else:
            inventory.sbom_format = "cyclonedx"  # Default fallback

        # Generate SBOM summary from lifecycle profile.
        # Use critical_components (not installed_packages) because it contains the
        # full set of vulnerability-matching identifiers:
        #   - cpe:  primary CPE for NVD lookups
        #   - cpes: additional CPE variants (syft:cpe23) for broader NVD matching
        #   - ecosystem: package ecosystem for scoped advisory lookups (OSV, GitHub)
        #   - purl: Package URL for OSV/GitHub Advisory matching
        # installed_packages only has {name, version, purl, cpe, type} — missing
        # the cpes/ecosystem fields that downstream scanners need to find CVEs
        # beyond the primary CPE match.
        lifecycle = profile_data.get("lifecycle", {})
        critical = lifecycle.get("critical_components", [])
        inventory.sbom_summary = {
            "component_count": len(critical)
            if critical
            else len(lifecycle.get("installed_packages", [])),
            "licenses": lifecycle.get("licenses", []),
            "components": critical if critical else lifecycle.get("installed_packages", []),
        }

    for bom_file, bom_type in typed_files:
        if bom_type == "SBOM":
            _detect_sbom_format_and_set(bom_file["path"])
            break

    # Set VEX reference if VEX BOM was detected
    if "VEX" in inventory.bom_types:
        # Find the VEX file in bom_files
        for bom_file, bom_type in typed_files:
            bom_path = bom_file["path"]
            if bom_type == "VEX":
                inventory.vex_ref = bom_path
                # Get VEX format from aggregator's observability profile
                observability = profile_data.get("observability", {})
                vex_docs = observability.get("vex_documents", [])
                if vex_docs:
                    inventory.vex_format = vex_docs[0].get("format", "CSAF")
                # Set VEX statements from vulnerability summary
                vuln_summary = profile_data.get("vulnerability_summary", {})
                if vuln_summary and vuln_summary.get("detailed_vulnerabilities"):
                    # Convert vulnerability_summary to VEX statements format for checkers
                    inventory.vex_statements = vuln_summary.get("detailed_vulnerabilities", [])
                break

    # Set CBOM reference if CBOM was detected (for crypto validation)
    if "CBOM" in inventory.bom_types:
        # Find the CBOM file in bom_files
        for bom_file, bom_type in typed_files:
            bom_path = bom_file["path"]
            if bom_type == "CBOM":
                inventory.cbom_ref = bom_path
                # Crypto data is in security.cryptographic_assets from aggregator
                break

    # Extract network info from connectivity profile
    connectivity = profile_data.get("connectivity", {})
    inventory.exposed_ports = connectivity.get("exposed_ports", [])

    # Convert exposed ports to listening_ports format (simple dicts)
    inventory.listening_ports = [
        {"port": port, "protocol": "tcp", "service": "unknown"}
        for port in connectivity.get("exposed_ports", [])
    ]

    # Load vendor template (highly recommended)
    if vendor_template:
        inventory.vendor_declarations = vendor_template
        inventory.declared_network_intent = vendor_template.get("network_intent", {})
        inventory.declared_hardening = vendor_template.get("hardening_profile", {})

    # Load runtime network data (optional)
    if network_data_path:
        network_data = load_network_data_from_file(network_data_path)
        inventory.listening_ports = network_data.get("listening_ports", [])

    return inventory


# Backward compatibility alias (deprecated)
def SystemDiscovery(*args: Any, **kwargs: Any) -> NoReturn:
    """
    DEPRECATED: SystemDiscovery is removed.

    Use build_inventory_from_files() instead.

    Previous: SystemDiscovery(target).discover_all()
    Current: build_inventory_from_files(sbom_path, vendor_template)
    """
    raise DeprecationWarning(
        "SystemDiscovery is deprecated. "
        "Use build_inventory_from_files() to load data from pre-generated SBOM files."
    )
